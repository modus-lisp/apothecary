;;;; Replay mainnet from genesis through apothecary.chain: every block is fully
;;;; validated (header rules, RandomX PoW in light mode, transaction rules and
;;;; every SQIsign signature) and its hash/txids compared with the fixture.
;;;;   sbcl --script test/replay.lisp [FIXTURE] [MAX-HEIGHT]
;;;; FIXTURE lines: HEIGHT HASH RAW_HEX TXID,... (test/dump-blocks.py); .gz ok.

(require :asdf)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (push root asdf:*central-registry*)
  (push (merge-pathnames "../natrium/" root) asdf:*central-registry*))
(asdf:load-system "apothecary")

(defpackage #:apothecary.replay (:use #:cl #:apothecary.consensus #:apothecary.chain))
(in-package #:apothecary.replay)

(defvar *fails* 0)
(defun check (what ok) (unless ok (incf *fails*) (format t "FAIL ~a~%" what)) ok)

(defun fixture-lines (path)
  (let ((p (namestring path)))
    (if (search ".gz" p)
        (with-input-from-string (s (uiop:run-program (list "gzip" "-dc" p) :output :string))
          (loop for l = (read-line s nil) while l collect l))
        (with-open-file (s p) (loop for l = (read-line s nil) while l collect l)))))

(let* ((args (uiop:command-line-arguments))
       (path (or (let ((a (first args))) (and a (plusp (length a)) a)) (merge-pathnames "fixtures/mainnet-0-2036.txt.gz"
                                               (make-pathname :name nil :type nil :defaults *load-truename*))))
       (max-h (and (second args) (parse-integer (second args))))
       (lines (fixture-lines path))
       (cs (make-chain-state *mainnet*))
       (txs 0) (t0 (get-internal-real-time)))
  ;; Pin the clock just after the last fixture block so the future-time rule holds.
  (let ((*now-function* (constantly (+ 2000000000))))
    (dolist (line lines)
      (destructuring-bind (hs hash raw ids) (uiop:split-string line :separator " ")
        (let ((h (parse-integer hs)))
          (when (and max-h (> h max-h)) (return))
          (let ((b (block-from-bytes (unhex raw))))
            (check (format nil "~d block hash" h) (string= hash (hex-string (block-hash (block-header-of b)))))
            (check (format nil "~d txids" h)
                   (string= ids (format nil "~{~a~^,~}" (mapcar (lambda (tx) (hex-string (txid tx)))
                                                                (block-transactions b)))))
            (if (zerop h)
                (check "genesis" (string= hash (hex-string (chain-genesis-hash cs))))
                (handler-case
                    (multiple-value-bind (height tip-p) (add-block cs b)
                      (check (format nil "~d connected" h) (and (= height h) tip-p))
                      (incf txs (1- (length (block-transactions b)))))
                  (chain-error (e) (check (format nil "~d add-block: ~a" h e) nil))))
            (when (zerop (mod h 250))
              (format t "~5d  utxos ~5d  signed txs ~5d  ~6,1fs~%" h (chain-utxo-count cs) txs
                      (/ (- (get-internal-real-time) t0) internal-time-units-per-second))
              (finish-output)))))))
  (format t "tip ~d ~a~%utxos ~d, signed txs verified ~d, ~,1fs~%" (chain-height cs)
          (hex-string (chain-tip-hash cs)) (chain-utxo-count cs) txs
          (/ (- (get-internal-real-time) t0) internal-time-units-per-second)))

(format t "~:[~d FAILED~;all passed~]~%" (zerop *fails*) *fails*)
(uiop:quit (if (zerop *fails*) 0 1))
