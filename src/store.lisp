;;;; Persistence for apothecary.chain, two files in DATA-DIR:
;;;;
;;;; blocks.dat      append-only validated raw blocks (main chain and side branches),
;;;;                 each record [u32 little-endian length][raw block].
;;;; chainstate.dat  a snapshot of everything else the reference keeps in redb:
;;;;                 header entries, invalid marks, tip and best header, the UTXO
;;;;                 set, undo logs of kept active blocks, the seen-address set and
;;;;                 pruned_below_height, followed by a BLAKE3 checksum.
;;;;
;;;; Opening loads the snapshot (if any, else the genesis state), attaches bodies of
;;;; blocks it already covers, and adds the remaining records with PoW and signature
;;;; checks off: every record was fully validated before it was written; structure,
;;;; merkle roots, difficulty, timestamps and UTXO rules are still enforced. A torn
;;;; final record (crash mid-append) is truncated away.
;;;;
;;;; Snapshots are written atomically (temp file, fsync, rename) every
;;;; +snapshot-interval+ tip blocks and on close. With --prune, blocks.dat is then
;;;; rewritten to hold only the bodies still kept in memory; a crash between the two
;;;; steps leaves extra old records, which loading skips.

(defpackage #:apothecary.store
  (:use #:cl #:apothecary.consensus #:apothecary.chain)
  (:export #:open-store #:close-store #:store-chain #:store-add-block #:store-add-header
           #:store-directory #:store-block-count #:with-store #:write-snapshot #:+snapshot-interval+))

(in-package #:apothecary.store)

(defclass store ()
  ((directory :initarg :directory :reader store-directory)
   (chain :initarg :chain :reader store-chain)
   (stream :initarg :stream :accessor store-stream)
   (count :initform 0 :accessor store-block-count)
   (snapshot-height :initform 0 :accessor store-snapshot-height)))

(defconstant +snapshot-interval+ 64)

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

;;; --- snapshot encoding ---------------------------------------------------------

(defmacro chain-slot (name cs) `(,(intern (string name) :apothecary.chain) ,cs))

(defclass octet-out () ((buf :initform (make-array 65536 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)
                          :reader out-buf)))
(defun put-bytes (o v) (loop for b across v do (vector-push-extend b (out-buf o) 65536)))
(defun put-u8 (o n) (vector-push-extend n (out-buf o) 65536))
(defun put-uint (o n bytes) (dotimes (i bytes) (put-u8 o (ldb (byte 8 (* 8 i)) n))))
(defun put-big (o n) (let ((len (ceiling (integer-length n) 8))) (put-uint o len 2) (put-uint o n len)))
(defun put-blob (o v) (put-uint o (length v) 4) (put-bytes o v))

(defclass octet-in () ((buf :initarg :buf :reader in-buf) (pos :initform 0 :accessor in-pos)))
(defun get-bytes (i n)
  (let ((p (in-pos i)))
    (when (> (+ p n) (length (in-buf i))) (error "chainstate.dat truncated"))
    (setf (in-pos i) (+ p n))
    (subseq (in-buf i) p (+ p n))))
(defun get-uint (i bytes) (let ((v (get-bytes i bytes))) (loop for k below bytes sum (ash (aref v k) (* 8 k)))))
(defun get-big (i) (get-uint i (get-uint i 2)))
(defun get-blob (i) (get-bytes i (get-uint i 4)))

(defparameter *snapshot-magic* (map '(vector (unsigned-byte 8)) #'char-code "APSN"))
(defconstant +snapshot-version+ 1)

(defun put-utxo (o key u)
  (put-uint o key 16)
  (put-bytes o (utxo-txid u))
  (put-blob o (to-bytes (utxo-output u)))
  (put-u8 o (if (utxo-coinbase-p u) 1 0)))

(defun get-utxo (i)
  (let* ((key (get-uint i 16)) (txid (get-bytes i 32))
         (out (let ((d (make-decoder (get-blob i)))) (prog1 (decode-output d) (ensure-eof d))))
         (cb (= 1 (get-uint i 1))))
    (values key (make-utxo txid out cb))))

(defun encode-snapshot (cs)
  (let ((o (make-instance 'octet-out)))
    (put-bytes o *snapshot-magic*) (put-uint o +snapshot-version+ 4)
    (put-bytes o (chain-genesis-hash cs))
    (put-uint o (chain-pruned-below cs) 8)
    (let ((entries (chain-slot #:chain-entries cs)))
      (put-uint o (hash-table-count entries) 4)
      (loop for e in (sort (loop for e being the hash-values of entries collect e) #'< :key #'entry-height)
            do (put-bytes o (to-bytes (entry-header e)))
               (put-uint o (entry-height e) 8)
               (put-big o (entry-cum-work e))
               (put-u8 o (if (entry-body-validated-p e) 1 0))))
    (let ((inv (chain-slot #:chain-invalid cs)))
      (put-uint o (hash-table-count inv) 4)
      (loop for h being the hash-keys of inv do (put-bytes o h)))
    (put-bytes o (chain-tip-hash cs))
    (put-bytes o (chain-best-header-hash cs))
    (put-u8 o (if (chain-slot #:chain-best-header-body-validated-p cs) 1 0))
    (let ((utxos (chain-slot #:chain-utxo-table cs)))
      (put-uint o (hash-table-count utxos) 4)
      (maphash (lambda (k u) (put-utxo o k u)) utxos))
    (let ((undos (chain-slot #:chain-undos cs)))
      (put-uint o (hash-table-count undos) 4)
      (maphash (lambda (h u)
                 (put-bytes o h)
                 (let ((created (apothecary.chain::undo-created u)) (spent (apothecary.chain::undo-spent u)))
                   (put-uint o (length created) 4) (dolist (k created) (put-uint o k 16))
                   (put-uint o (length spent) 4) (loop for (k . ut) in spent do (put-utxo o k ut))))
               undos))
    (let ((seen (chain-slot #:chain-seen-addrs cs)))
      (put-uint o (hash-table-count seen) 4)
      (loop for a being the hash-keys of seen do (put-bytes o a)))
    (let ((body (coerce (out-buf o) '(simple-array (unsigned-byte 8) (*)))))
      (concatenate '(simple-array (unsigned-byte 8) (*)) body (natrium:blake3 body)))))

(defun decode-snapshot (bytes params)
  "A chain state from snapshot BYTES (block bodies are attached afterwards)."
  (when (< (length bytes) 40) (error "chainstate.dat too short"))
  (let ((body (subseq bytes 0 (- (length bytes) 32))))
    (unless (equalp (natrium:blake3 body) (subseq bytes (- (length bytes) 32)))
      (error "chainstate.dat checksum mismatch"))
    (let ((i (make-instance 'octet-in :buf body)) (cs (make-chain-state params)))
      (unless (equalp (get-bytes i 4) *snapshot-magic*) (error "not a chainstate.dat"))
      (unless (= (get-uint i 4) +snapshot-version+) (error "unsupported chainstate.dat version"))
      (unless (equalp (get-bytes i 32) (chain-genesis-hash cs)) (error "chainstate.dat is for another network"))
      (setf (chain-pruned-below cs) (get-uint i 8))
      (let ((entries (chain-slot #:chain-entries cs)))
        (loop repeat (get-uint i 4)
              do (let* ((hdr (header-from-bytes (get-bytes i +header-len+)))
                        (hash (block-hash hdr))
                        (e (make-instance 'apothecary.chain::entry :height (get-uint i 8) :hash hash
                                                                   :cum-work (get-big i) :header hdr)))
                   (setf (entry-body-validated-p e) (= 1 (get-uint i 1))
                         (gethash hash entries) e))))
      (loop repeat (get-uint i 4) do (setf (gethash (get-bytes i 32) (chain-slot #:chain-invalid cs)) t))
      (let* ((tip (chain-entry cs (get-bytes i 32))) (best (chain-entry cs (get-bytes i 32)))
             (active (chain-slot #:chain-active cs)))
        (unless (and tip best) (error "chainstate.dat tip or best header missing"))
        ;; the active chain is the tip's ancestry
        (let ((path '()) (cursor tip))
          (loop (push (entry-hash cursor) path)
                (when (zerop (entry-height cursor)) (return))
                (setf cursor (or (chain-entry cs (header-prev-hash (entry-header cursor)))
                                 (error "chainstate.dat: broken ancestry"))))
          (setf (fill-pointer active) 0)
          (dolist (h path) (vector-push-extend h active)))
        (setf (chain-slot #:chain-tip cs) tip)
        (setf (fill-pointer (chain-slot #:chain-best cs)) 1)
        (apothecary.chain::set-best-chain cs best)
        (setf (chain-slot #:chain-best-header cs) best
              (chain-slot #:chain-best-header-body-validated-p cs) (= 1 (get-uint i 1))))
      (let ((utxos (chain-slot #:chain-utxo-table cs)) (addr (chain-slot #:chain-addr-utxos cs)))
        (loop repeat (get-uint i 4)
              do (multiple-value-bind (k u) (get-utxo i)
                   (setf (gethash k utxos) u)
                   (let ((a (apothecary.chain::output-addr-hash (utxo-output u))))
                     (setf (gethash k (or (gethash a addr) (setf (gethash a addr) (make-hash-table)))) t)))))
      (let ((undos (chain-slot #:chain-undos cs)))
        (loop repeat (get-uint i 4)
              do (let ((h (get-bytes i 32)) (u (apothecary.chain::make-undo)))
                   (setf (apothecary.chain::undo-created u) (loop repeat (get-uint i 4) collect (get-uint i 16))
                         (apothecary.chain::undo-spent u)
                         (loop repeat (get-uint i 4) collect (multiple-value-bind (k ut) (get-utxo i) (cons k ut))))
                   (setf (gethash h undos) u))))
      (loop repeat (get-uint i 4) do (setf (gethash (get-bytes i 32) (chain-slot #:chain-seen-addrs cs)) t))
      (unless (= (in-pos i) (length body)) (error "chainstate.dat has trailing bytes"))
      cs)))

(defun snapshot-path (dir) (merge-pathnames "chainstate.dat" dir))

(defun write-file-atomically (path bytes)
  (let ((tmp (format nil "~a.tmp" (namestring path))))
    (with-open-file (o tmp :direction :output :element-type '(unsigned-byte 8) :if-exists :supersede)
      (write-sequence bytes o)
      (finish-output o)
      (sb-posix:fsync (sb-sys:fd-stream-fd o)))
    (sb-posix:rename tmp (namestring path))))

(defun write-snapshot (st)
  "Persist the chain state, then (with pruning) compact blocks.dat to the kept bodies."
  (let* ((cs (store-chain st)) (dir (store-directory st)))
    (write-file-atomically (snapshot-path dir) (encode-snapshot cs))
    (setf (store-snapshot-height st) (chain-height cs))
    (when (plusp (chain-pruned-below cs))
      (let* ((blocks (chain-slot #:chain-blocks cs))
             (kept (sort (loop for h being the hash-keys of blocks using (hash-value b)
                               for e = (chain-entry cs h)
                               unless (zerop (entry-height e)) collect (cons (entry-height e) b))
                         #'< :key #'car))
             (o (make-instance 'octet-out)))
        (loop for (nil . b) in kept do (put-blob o (to-bytes b)))
        (close (store-stream st))
        (write-file-atomically (blocks-path dir) (coerce (out-buf o) '(simple-array (unsigned-byte 8) (*))))
        (setf (store-stream st) (open (blocks-path dir) :element-type '(unsigned-byte 8) :direction :output
                                                        :if-exists :append :if-does-not-exist :create)
              (store-block-count st) (length kept))))))

(defun open-store (directory params &key prune)
  "Open (creating if needed) the store in DIRECTORY for network PARAMS. PRUNE is --prune N."
  (let* ((dir (uiop:ensure-directory-pathname directory))
         (path (blocks-path dir))
         (snap (snapshot-path dir))
         (cs (if (probe-file snap)
                 (decode-snapshot (with-open-file (in snap :element-type '(unsigned-byte 8))
                                    (let ((v (make-array (file-length in) :element-type '(unsigned-byte 8))))
                                      (read-sequence v in) v))
                                  params)
                 (make-chain-state params))))
    (ensure-directories-exist dir)
    (multiple-value-bind (raws good) (read-records path)
      (when (and (probe-file path)
                 (/= good (with-open-file (s path :element-type '(unsigned-byte 8)) (file-length s))))
        (warn "store: truncating torn tail of ~a at ~d bytes" path good)
        (truncate-file path good))
      (let ((st (make-instance 'store :directory dir :chain cs
                                      :stream (open path :element-type '(unsigned-byte 8) :direction :output
                                                         :if-exists :append :if-does-not-exist :create)))
            (fresh '()) (attached 0))
        ;; Bodies the snapshot already covers are attached as they are; others are replayed.
        (dolist (raw raws)
          (let* ((b (block-from-bytes raw)) (h (block-hash (block-header-of b))) (e (chain-entry cs h)))
            (cond ((null e) (push raw fresh))
                  ((not (entry-body-validated-p e)) (push raw fresh))
                  ((and (< (entry-height e) (chain-pruned-below cs)) (apothecary.chain::active-p cs e)))
                  (t (setf (gethash h (chain-slot #:chain-blocks cs)) b) (incf attached)))))
        (setf (store-snapshot-height st) (chain-height cs))
        (setf (store-block-count st) (+ attached (replay cs (nreverse fresh))))
        (when prune (set-prune-keep cs prune))
        st))))

(defun close-store (st)
  (when (store-stream st)
    (write-snapshot st)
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
Returns ADD-BLOCK's values. Writes a snapshot every +snapshot-interval+ tip blocks."
  (multiple-value-prog1 (add-block (store-chain st) block)
    (append-record st (to-bytes block))
    (when (>= (- (chain-height (store-chain st)) (store-snapshot-height st)) +snapshot-interval+)
      (write-snapshot st))))

(defun store-add-header (st header)
  "Headers are not persisted: after a restart, headers-first sync fetches them again."
  (add-header (store-chain st) header))
