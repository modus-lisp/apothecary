;;;; Persistence for apothecary.chain: an append-only file of validated raw
;;;; blocks (main chain and side branches) in DATA-DIR/blocks.dat, each record
;;;; [u32 little-endian length][raw block].  Opening a store replays the file
;;;; into a fresh chain state with PoW and signature checks off, since every
;;;; record was fully validated before it was written; structure, merkle roots,
;;;; difficulty, timestamps and UTXO rules are still enforced on replay.  A
;;;; torn final record (crash mid-append) is truncated away.

(defpackage #:apothecary.store
  (:use #:cl #:apothecary.consensus #:apothecary.chain)
  (:export #:open-store #:close-store #:store-chain #:store-add-block #:store-add-header
           #:store-directory #:store-block-count #:with-store))

(in-package #:apothecary.store)

(defclass store ()
  ((directory :initarg :directory :reader store-directory)
   (chain :initarg :chain :reader store-chain)
   (stream :initarg :stream :accessor store-stream)
   (count :initform 0 :accessor store-block-count)))

(defun blocks-path (dir) (merge-pathnames "blocks.dat" dir))

(defun u32le (n) (let ((v (make-array 4 :element-type '(unsigned-byte 8))))
                   (dotimes (i 4 v) (setf (aref v i) (ldb (byte 8 (* 8 i)) n)))))

(defun read-records (path)
  "(values list-of-raw-blocks valid-length) from PATH; stops at a torn record."
  (with-open-file (in path :element-type '(unsigned-byte 8) :if-does-not-exist nil)
    (if (null in)
        (values '() 0)
        (let ((out '()) (good 0) (len-buf (make-array 4 :element-type '(unsigned-byte 8))))
          (loop
            (unless (= 4 (read-sequence len-buf in)) (return))
            (let* ((n (loop for i below 4 sum (ash (aref len-buf i) (* 8 i))))
                   (buf (make-array n :element-type '(unsigned-byte 8))))
              (when (or (zerop n) (> n +max-block-size+) (/= n (read-sequence buf in))) (return))
              (push buf out)
              (incf good (+ 4 n))))
          (values (nreverse out) good)))))

(defun truncate-file (path length)
  (sb-posix:truncate (namestring path) length))

(defun replay (cs raws)
  "Add RAWS to CS in an order where parents come first, without PoW or signature
checks. Returns the number of blocks connected or stored."
  (let ((*check-pow* nil) (*verify-signatures* nil) (n 0)
        (pending (mapcar (lambda (raw) (block-from-bytes raw)) raws)))
    ;; Records are written parent-first, but be tolerant of order.
    (loop
      (let ((progress nil) (left '()))
        (dolist (b pending)
          (handler-case (progn (add-block cs b) (incf n) (setf progress t))
            (chain-error (e)
              (case (chain-error-kind e)
                (:unknown-parent (push b left))
                (:duplicate-block)
                (t (warn "store: dropping stored block ~a: ~a"
                         (hex-string (block-hash (block-header-of b))) e))))))
        (setf pending (nreverse left))
        (when (or (null pending) (not progress)) (return))))
    (when pending (warn "store: ~d stored blocks have no known parent" (length pending)))
    n))

(defun open-store (directory params)
  "Open (creating if needed) the store in DIRECTORY for network PARAMS."
  (let* ((dir (uiop:ensure-directory-pathname directory))
         (path (blocks-path dir))
         (cs (make-chain-state params)))
    (ensure-directories-exist dir)
    (multiple-value-bind (raws good) (read-records path)
      (when (and (probe-file path)
                 (/= good (with-open-file (s path :element-type '(unsigned-byte 8)) (file-length s))))
        (warn "store: truncating torn tail of ~a at ~d bytes" path good)
        (truncate-file path good))
      (let ((st (make-instance 'store :directory dir :chain cs
                                      :stream (open path :element-type '(unsigned-byte 8) :direction :output
                                                         :if-exists :append :if-does-not-exist :create))))
        (setf (store-block-count st) (replay cs raws))
        st))))

(defun close-store (st)
  (when (store-stream st)
    (close (store-stream st))
    (setf (store-stream st) nil)))

(defmacro with-store ((var directory params) &body body)
  `(let ((,var (open-store ,directory ,params)))
     (unwind-protect (progn ,@body) (close-store ,var))))

(defun append-record (st raw)
  (let ((s (store-stream st)))
    (write-sequence (u32le (length raw)) s)
    (write-sequence raw s)
    (finish-output s)
    (sb-posix:fsync (sb-sys:fd-stream-fd s))
    (incf (store-block-count st))))

(defun store-add-block (st block)
  "ADD-BLOCK on the store's chain; on success the raw block is appended durably.
Returns ADD-BLOCK's values."
  (multiple-value-prog1 (add-block (store-chain st) block)
    (append-record st (to-bytes block))))

(defun store-add-header (st header)
  "Headers are not persisted: after a restart, headers-first sync fetches them again."
  (add-header (store-chain st) header))
