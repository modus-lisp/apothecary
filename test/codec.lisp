;;;; Codec conformance against real mainnet blocks dumped from the reference node.
;;;; sbcl --script test/codec.lisp BLOCKS.TXT
;;;; Each line of BLOCKS.TXT: HEIGHT HASH RAW_HEX TXID,TXID,...  (test/dump-blocks.py makes it)

(require :asdf)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (push root asdf:*central-registry*)
  (push (merge-pathnames "../natrium/" root) asdf:*central-registry*))   ; sibling checkout
(asdf:load-system "apothecary" :verbose nil)

(defpackage #:apothecary.test.codec (:use #:cl #:apothecary.consensus))
(in-package #:apothecary.test.codec)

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

(defun expect-wire-error (kind bytes decoder)
  (handler-case (progn (funcall decoder bytes) nil)
    (wire-error (e) (eq (wire-error-kind e) kind))))

;;; negative vectors (codec.rs tests + spec §3.1)
(check "varint [80 00] non-canonical"
       (expect-wire-error :non-canonical-varint (unhex "8000")
                          (lambda (b) (read-varint (make-decoder b)))))
(check "varint 10th byte payload > 1 overflows"
       (expect-wire-error :varint-overflow (unhex "ffffffffffffffffff02")
                          (lambda (b) (read-varint (make-decoder b)))))
(check "varint u64 max round trips"
       (let ((enc (make-encoder)))
         (write-varint enc (1- (expt 2 64)))
         (= (read-varint (make-decoder (encoder-bytes enc))) (1- (expt 2 64)))))
(check "tx flag 2 rejected"
       (expect-wire-error :out-of-bounds (unhex "02") #'transaction-from-bytes))

(let ((path (second sb-ext:*posix-argv*))
      (prev-hash nil) (blocks 0) (txs 0) (coinbase 0) (single 0) (multi 0) (inputs 0))
  (with-open-file (in path)
    (loop for line = (read-line in nil) while line
          do (destructuring-bind (height hash raw txids) (split line #\Space)
               (let* ((bytes (unhex raw))
                      (blk (block-from-bytes bytes))
                      (header (block-header-of blk))
                      (want-txids (remove "" (split txids #\,) :test #'string=)))
                 (incf blocks)
                 (check (format nil "~a round trip" height) (equalp (to-bytes blk) bytes))
                 (check (format nil "~a block hash" height)
                        (string= (hex-string (block-hash header)) hash))
                 (check (format nil "~a merkle root" height)
                        (equalp (compute-merkle-root (block-transactions blk))
                                (header-merkle-root header)))
                 (check (format nil "~a txids" height)
                        (equal (mapcar (lambda (tx) (hex-string (txid tx))) (block-transactions blk))
                               want-txids))
                 (when prev-hash
                   (check (format nil "~a prev hash links" height)
                          (string= (hex-string (header-prev-hash header)) prev-hash)))
                 (setf prev-hash hash)
                 (dolist (tx (block-transactions blk))
                   (incf txs)
                   (if (coinbase-p tx) (incf coinbase) (incf inputs (length (tx-inputs tx))))
                   (dolist (a (tx-auth tx))
                     (if (typep a 'multisig) (incf multi) (incf single))))))))
  (format t "~d blocks, ~d txs (~d coinbase), ~d inputs, ~d single-sig auth, ~d multisig auth~%"
          blocks txs coinbase inputs single multi))

(format t "~:[~d FAILED~;all passed~]~%" (zerop *fails*) *fails*)
(sb-ext:exit :code (if (zerop *fails*) 0 1))
