;;;; Header-chain consensus against real mainnet blocks: genesis, LWMA target
;;;; bits, median-time-past, work, and RandomX proof of work (light mode).
;;;; sbcl --dynamic-space-size 8GB --script test/chain.lisp BLOCKS.TXT [POW-STRIDE]
;;;; POW-STRIDE N checks RandomX on every Nth block (default 1 = all).

(require :asdf)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (push root asdf:*central-registry*)
  (push (merge-pathnames "../natrium/" root) asdf:*central-registry*))   ; sibling checkout
(asdf:load-system "apothecary" :verbose nil)

(defpackage #:apothecary.test.chain (:use #:cl #:apothecary.consensus))
(in-package #:apothecary.test.chain)

(defvar *fails* 0)
(defmacro check (name form)
  `(unless ,form
     (incf *fails*)
     (format t "FAIL ~a~%" ,name)))

(defun split (s ch)
  (loop with start = 0
        for pos = (position ch s :start start)
        collect (subseq s start pos)
        while pos do (setf start (1+ pos))))

;;; target codec round trips and spec edge cases
(check "initial bits round trip" (= (target->bits (bits->target #x1e0fffff)) #x1e0fffff))
(check "max bits round trip" (= (target->bits (bits->target #x1f7fffff)) #x1f7fffff))
(check "negative mantissa rejected" (null (bits->target #x1d800000)))
(check "exp 0 rejected" (null (bits->target #x000fffff)))
(check "exp 33 rejected" (null (bits->target #x210fffff)))
(check "zero target encodes as 0x01010000" (= (target->bits 0) #x01010000))
(check "work(0x207fffff) = 2"   ; largest encodable target, just under 2^255
       (= (work-from-bits #x207fffff) 2))

(let* ((path (second sb-ext:*posix-argv*))
       (stride (parse-integer (or (third sb-ext:*posix-argv*) "1")))
       (headers (make-array 0 :adjustable t :fill-pointer 0))
       (hashes (make-array 0 :adjustable t :fill-pointer 0)))
  (with-open-file (in path)
    (loop for line = (read-line in nil) while line
          do (destructuring-bind (height hash raw &rest ignore) (split line #\Space)
               (declare (ignore height ignore))
               (vector-push-extend (header-from-bytes (subseq (unhex raw) 0 +header-len+)) headers)
               (vector-push-extend hash hashes))))
  (let ((genesis (genesis-block *mainnet*)))
    (check "genesis hash" (string= (hex-string (block-hash (block-header-of genesis)))
                                   "d8e64c7500b36853a63af1ce775ab29f8cd748670388ce232f5894d8590da512"))
    (check "genesis matches chain block 0"
           (string= (hex-string (block-hash (block-header-of genesis))) (aref hashes 0))))
  (let ((n (length headers)) (lwma-ok 0) (mtp-ok 0))
    (loop for h from 1 below n
          for hdr = (aref headers h)
          for parents = (coerce (subseq headers (max 0 (- h 61)) h) 'list)
          do (let ((want (next-target-bits *mainnet* parents)))
               (if (= want (header-target-bits hdr))
                   (incf lwma-ok)
                   (check (format nil "~d lwma: header ~x, computed ~x" h (header-target-bits hdr) want) nil)))
             (if (> (header-timestamp hdr) (median-time-past parents))
                 (incf mtp-ok)
                 (check (format nil "~d timestamp <= mtp" h) nil)))
    (format t "LWMA target bits: ~d/~d   MTP: ~d/~d~%" lwma-ok (1- n) mtp-ok (1- n))
    ;; RandomX proof of work, light mode, genesis epoch seed (heights < 2112)
    (check "all heights in genesis epoch" (null (randomx-seed-height (1- n))))
    (let* ((seed (genesis-randomx-seed *mainnet*))
           (cache (apothecary.randomx:make-cache seed))
           (vm (apothecary.randomx:make-vm cache))
           (checked 0) (ok 0)
           (t0 (get-internal-real-time)))
      (loop for h from 1 below n by stride
            do (let ((hash (apothecary.randomx:vm-hash vm (to-bytes (aref headers h)))))
                 (incf checked)
                 (if (hash-meets-target-p hash (header-target-bits (aref headers h)))
                     (incf ok)
                     (check (format nil "~d pow" h) nil))))
      (format t "RandomX PoW (light): ~d/~d in ~,1fs~%" ok checked
              (/ (- (get-internal-real-time) t0) internal-time-units-per-second)))))

(format t "~:[~d FAILED~;all passed~]~%" (zerop *fails*) *fails*)
(sb-ext:exit :code (if (zerop *fails*) 0 1))
