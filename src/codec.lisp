;;;; Scruple canonical wire format (SPEC.md §3, §4.1, §4.3), mirroring the
;;;; reference node's codec.rs / types.rs decode rules exactly: strict LEB128
;;;; varints, bounded counts, canonical TxAuth, and no trailing bytes.

(defpackage #:apothecary.consensus
  (:use #:cl)
  (:export
   ;; errors
   #:wire-error #:wire-error-kind
   ;; encoder / decoder
   #:make-encoder #:encoder-bytes #:make-decoder #:decoder-remaining #:ensure-eof
   #:write-u8 #:write-u32-le #:write-u64-le #:write-bytes #:write-varint
   #:read-u8 #:read-u32-le #:read-u64-le #:read-bytes #:read-varint #:read-varint-max
   ;; objects
   #:outpoint #:outpoint-height #:outpoint-tx-index #:outpoint-out-index
   #:output #:output-addr-version #:output-addr-hash #:output-amount
   #:single-sig #:auth-pubkey #:auth-sig
   #:multisig #:auth-threshold #:auth-pubkeys #:auth-sigs
   #:transaction #:tx-coinbase-height #:tx-inputs #:tx-outputs #:tx-auth #:coinbase-p
   #:block-header #:header-version #:header-prev-hash #:header-merkle-root
   #:header-timestamp #:header-target-bits #:header-nonce
   #:scruple-block #:block-header-of #:block-transactions
   ;; codec
   #:encode #:encode-body #:to-bytes
   #:decode-outpoint #:decode-output #:decode-tx-auth #:decode-transaction
   #:decode-header #:decode-block
   #:transaction-from-bytes #:block-from-bytes #:header-from-bytes
   ;; off-chain mempool messages (types.rs TxBump / RbfShrinkProof / DoubleSpendProof)
   #:rbf-shrink-proof #:make-rbf-shrink-proof #:shrink-proof-old-txid #:shrink-proof-auth
   #:decode-rbf-shrink-proof #:rbf-shrink-proof-from-bytes #:rbf-shrink-proof-to-bytes
   #:tx-bump #:make-tx-bump #:tx-bump-tx #:tx-bump-shrink-proofs
   #:decode-tx-bump #:tx-bump-from-bytes #:tx-bump-to-bytes
   #:double-spend-proof #:make-double-spend-proof #:dsproof-outpoint #:dsproof-original-txid
   #:dsproof-conflicting-tx #:decode-dsproof #:dsproof-from-bytes #:dsproof-to-bytes
   #:rbf-shrink-sighash #:+max-rbf-shrink-proofs+
   ;; identifiers
   #:txid #:wtxid #:block-hash #:merkle-root #:compute-merkle-root
   ;; helpers
   #:hash-domain #:bytes< #:bytes<= #:hex-string #:unhex
   ;; constants
   #:+pk-len+ #:+sig-len+ #:+max-tx-io+ #:+max-multisig-keys+ #:+max-block-txs+
   #:+header-len+ #:+nonce-offset+ #:+addr-version-v1+ #:+addr-version-v2+))

(in-package #:apothecary.consensus)

(defconstant +pk-len+ 83)
(defconstant +sig-len+ 176)
(defconstant +max-tx-io+ 1024)
(defconstant +max-multisig-keys+ 15)
(defconstant +max-block-txs+ 10000)
(defconstant +header-len+ 85)
(defconstant +nonce-offset+ 77)
(defconstant +addr-version-v1+ 1)
(defconstant +addr-version-v2+ 2)
(defconstant +u32-max+ #xFFFFFFFF)

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

;;; --- errors -----------------------------------------------------------------

(define-condition wire-error (error)
  ((kind :initarg :kind :reader wire-error-kind)
   (detail :initarg :detail :initform nil :reader wire-error-detail))
  (:report (lambda (c s)
             (format s "wire decode error ~(~a~)~@[: ~a~]"
                     (wire-error-kind c) (wire-error-detail c)))))

(defun wire-fail (kind &optional fmt &rest args)
  (error 'wire-error :kind kind :detail (and fmt (apply #'format nil fmt args))))

;;; --- byte helpers -----------------------------------------------------------

(defun hash-domain (domain &rest parts)
  "Scruple's domain-separated hash (SPEC.md §2.1): BLAKE3-256(DOMAIN || PARTS...),
DOMAIN an ASCII string, each PART an octet vector."
  (let ((st (natrium:make-blake3-state)))
    (natrium:blake3-update st (natrium:ascii->bytes domain))
    (dolist (p parts) (natrium:blake3-update st p))
    (natrium:blake3-final st 32)))

(defun hex-string (bytes)
  (format nil "~(~{~2,'0x~}~)" (coerce bytes 'list)))

(defun unhex (s)
  (let ((v (make-array (floor (length s) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length v) v)
      (setf (aref v i) (parse-integer s :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun bytes< (a b)
  "Lexicographic byte order, as Rust compares [u8; N] / Vec<u8>."
  (let ((n (min (length a) (length b))))
    (dotimes (i n (< (length a) (length b)))
      (let ((x (aref a i)) (y (aref b i)))
        (cond ((< x y) (return t))
              ((> x y) (return nil)))))))

(defun bytes<= (a b) (not (bytes< b a)))

;;; --- encoder ----------------------------------------------------------------

(defun make-encoder ()
  (make-array 128 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))

(defun encoder-bytes (enc)
  (coerce enc 'octets))

(defun write-u8 (enc v) (vector-push-extend v enc))

(defun write-u32-le (enc v)
  (dotimes (i 4) (vector-push-extend (ldb (byte 8 (* 8 i)) v) enc)))

(defun write-u64-le (enc v)
  (dotimes (i 8) (vector-push-extend (ldb (byte 8 (* 8 i)) v) enc)))

(defun write-bytes (enc bytes)
  (loop for b across bytes do (vector-push-extend b enc)))

(defun write-varint (enc v)
  (loop
    (let ((byte (logand v #x7f)))
      (setf v (ash v -7))
      (unless (zerop v) (setf byte (logior byte #x80)))
      (vector-push-extend byte enc)
      (when (zerop v) (return)))))

;;; --- decoder ----------------------------------------------------------------

(defclass decoder ()
  ((data :initarg :data :reader decoder-data)
   (pos :initform 0 :accessor decoder-pos)))

(defun make-decoder (bytes)
  (make-instance 'decoder :data (coerce bytes 'octets)))

(defun decoder-remaining (dec)
  (max 0 (- (length (decoder-data dec)) (decoder-pos dec))))

(defun ensure-eof (dec)
  (let ((r (decoder-remaining dec)))
    (unless (zerop r) (wire-fail :trailing-bytes "~d" r))))

(defun read-u8 (dec)
  (let ((pos (decoder-pos dec)) (data (decoder-data dec)))
    (when (>= pos (length data)) (wire-fail :eof))
    (setf (decoder-pos dec) (1+ pos))
    (aref data pos)))

(defun read-bytes (dec n)
  (when (< (decoder-remaining dec) n) (wire-fail :eof))
  (let ((pos (decoder-pos dec)))
    (setf (decoder-pos dec) (+ pos n))
    (subseq (decoder-data dec) pos (+ pos n))))

(defun read-le (dec n)
  (let ((b (read-bytes dec n)) (v 0))
    (dotimes (i n v) (setf v (logior v (ash (aref b i) (* 8 i)))))))

(defun read-u32-le (dec) (read-le dec 4))
(defun read-u64-le (dec) (read-le dec 8))

(defun read-varint (dec)
  "Canonical unsigned LEB128 u64 (codec.rs read_varint): a zero byte after the
first is non-canonical; the 10th byte may carry only 1 payload bit."
  (let ((result 0) (shift 0))
    (loop
      (let* ((byte (read-u8 dec))
             (low (logand byte #x7f)))
        (when (and (> shift 0) (zerop byte)) (wire-fail :non-canonical-varint))
        (when (and (= shift 63) (> low 1)) (wire-fail :varint-overflow))
        (setf result (logior result (ash low shift)))
        (when (zerop (logand byte #x80)) (return result))
        (incf shift 7)
        (when (> shift 63) (wire-fail :varint-overflow))))))

(defun read-varint-max (dec max)
  (let ((v (read-varint dec)))
    (when (> v max) (wire-fail :out-of-bounds "varint ~d > max ~d" v max))
    v))

;;; --- objects ----------------------------------------------------------------

(defgeneric encode (object enc)
  (:documentation "Append OBJECT's canonical encoding to ENC."))

(defun to-bytes (object)
  (let ((enc (make-encoder)))
    (encode object enc)
    (encoder-bytes enc)))

(defclass outpoint ()
  ((height :initarg :height :reader outpoint-height)
   (tx-index :initarg :tx-index :reader outpoint-tx-index)
   (out-index :initarg :out-index :reader outpoint-out-index)))

(defmethod encode ((o outpoint) enc)
  (write-varint enc (outpoint-height o))
  (write-varint enc (outpoint-tx-index o))
  (write-varint enc (outpoint-out-index o)))

(defun decode-outpoint (dec)
  (let* ((height (read-varint dec))
         (tx-index (read-varint-max dec +u32-max+))
         (out-index (read-varint-max dec +u32-max+)))
    (make-instance 'outpoint :height height :tx-index tx-index :out-index out-index)))

(defclass output ()
  ((addr-version :initarg :addr-version :reader output-addr-version)
   (addr-hash :initarg :addr-hash :reader output-addr-hash)
   (amount :initarg :amount :reader output-amount)))

(defmethod encode ((o output) enc)
  (write-u8 enc (output-addr-version o))
  (write-bytes enc (output-addr-hash o))
  (write-varint enc (output-amount o)))

(defun decode-output (dec)
  (let* ((version (read-u8 dec))
         (hash (read-bytes dec 32))
         (amount (read-varint dec)))
    (make-instance 'output :addr-version version :addr-hash hash :amount amount)))

(defclass single-sig ()
  ((pubkey :initarg :pubkey :reader auth-pubkey)
   (sig :initarg :sig :reader auth-sig)))

(defclass multisig ()
  ((threshold :initarg :threshold :reader auth-threshold)
   (pubkeys :initarg :pubkeys :reader auth-pubkeys)
   ;; list of (signer-idx . sig)
   (sigs :initarg :sigs :reader auth-sigs)))

(defmethod encode ((a single-sig) enc)
  (write-u8 enc +addr-version-v1+)
  (write-bytes enc (auth-pubkey a))
  (write-bytes enc (auth-sig a)))

(defmethod encode ((a multisig) enc)
  (write-u8 enc +addr-version-v2+)
  (write-u8 enc (auth-threshold a))
  (write-u8 enc (min 255 (length (auth-pubkeys a))))
  (dolist (pk (auth-pubkeys a)) (write-bytes enc pk))
  (write-u8 enc (min 255 (length (auth-sigs a))))
  (loop for (idx . sig) in (auth-sigs a)
        do (write-u8 enc idx) (write-bytes enc sig)))

(defun decode-tx-auth (dec)
  (let ((tag (read-u8 dec)))
    (case tag
      (#.+addr-version-v1+
       (let* ((pk (read-bytes dec +pk-len+))
              (sig (read-bytes dec +sig-len+)))
         (make-instance 'single-sig :pubkey pk :sig sig)))
      (#.+addr-version-v2+
       (let ((threshold (read-u8 dec))
             (n (read-u8 dec)))
         (when (zerop threshold) (wire-fail :out-of-bounds "multisig threshold cannot be 0"))
         (when (or (zerop n) (> n +max-multisig-keys+))
           (wire-fail :out-of-bounds "multisig key count ~d out of range 1..=~d" n +max-multisig-keys+))
         (when (> threshold n)
           (wire-fail :out-of-bounds "multisig threshold ~d exceeds key count ~d" threshold n))
         (when (< (decoder-remaining dec) (+ (* n +pk-len+) 1 (* threshold (1+ +sig-len+))))
           (wire-fail :eof))
         (let ((pubkeys '()))
           (dotimes (i n)
             (let ((pk (read-bytes dec +pk-len+)))
               (when (and pubkeys (not (bytes< (first pubkeys) pk)))
                 (wire-fail :out-of-bounds "multisig pubkeys must be strictly sorted ascending"))
               (push pk pubkeys)))
           (let ((m (read-u8 dec)))
             (unless (= m threshold)
               (wire-fail :out-of-bounds "multisig signature count ~d != threshold ~d" m threshold))
             (when (< (decoder-remaining dec) (* m (1+ +sig-len+))) (wire-fail :eof))
             (let ((sigs '()))
               (dotimes (i m)
                 (let ((idx (read-u8 dec)))
                   (when (>= idx n)
                     (wire-fail :out-of-bounds "multisig signer index ~d >= key count ~d" idx n))
                   (when (and sigs (>= (car (first sigs)) idx))
                     (wire-fail :out-of-bounds "multisig signer indices must be strictly sorted ascending"))
                   (push (cons idx (read-bytes dec +sig-len+)) sigs)))
               (make-instance 'multisig :threshold threshold
                                        :pubkeys (nreverse pubkeys)
                                        :sigs (nreverse sigs)))))))
      (t (wire-fail :out-of-bounds "unsupported TxAuth tag ~d" tag)))))

(defclass transaction ()
  ((coinbase-height :initarg :coinbase-height :initform nil :reader tx-coinbase-height)
   (inputs :initarg :inputs :initform '() :reader tx-inputs)
   (outputs :initarg :outputs :initform '() :reader tx-outputs)
   (auth :initarg :auth :initform '() :reader tx-auth)))

(defun coinbase-p (tx) (not (null (tx-coinbase-height tx))))

(defun encode-body (tx enc)
  (if (coinbase-p tx)
      (progn (write-u8 enc 1) (write-varint enc (tx-coinbase-height tx)))
      (progn (write-u8 enc 0)
             (write-varint enc (length (tx-inputs tx)))
             (dolist (i (tx-inputs tx)) (encode i enc))))
  (write-varint enc (length (tx-outputs tx)))
  (dolist (o (tx-outputs tx)) (encode o enc)))

(defmethod encode ((tx transaction) enc)
  (encode-body tx enc)
  (unless (coinbase-p tx)
    (write-varint enc (length (tx-auth tx)))
    (dolist (a (tx-auth tx)) (encode a enc))))

(defun decode-transaction (dec)
  (let* ((flag (read-u8 dec))
         (coinbase-height nil)
         (inputs '()))
    (case flag
      (1 (setf coinbase-height (read-varint dec)))
      (0 (let ((n (read-varint-max dec +max-tx-io+)))
           (setf inputs (loop repeat n collect (decode-outpoint dec)))))
      (t (wire-fail :out-of-bounds "invalid tx type flag ~d" flag)))
    (let* ((nout (read-varint-max dec +max-tx-io+))
           (outputs (loop repeat nout collect (decode-output dec)))
           (auth (unless coinbase-height
                   (let ((n (read-varint-max dec +max-tx-io+)))
                     (loop repeat n collect (decode-tx-auth dec))))))
      (make-instance 'transaction :coinbase-height coinbase-height
                                  :inputs inputs :outputs outputs :auth auth))))

(defun transaction-from-bytes (bytes)
  (let* ((dec (make-decoder bytes))
         (tx (decode-transaction dec)))
    (ensure-eof dec)
    tx))

(defun txid (tx)
  "Non-malleable id over the unsigned body (excludes auth)."
  (let ((enc (make-encoder)))
    (encode-body tx enc)
    (hash-domain "scruple-txid-v1" (encoder-bytes enc))))

(defun wtxid (tx)
  (hash-domain "scruple-wtxid-v1" (to-bytes tx)))

(defclass block-header ()
  ((version :initarg :version :reader header-version)
   (prev-hash :initarg :prev-hash :reader header-prev-hash)
   (merkle-root :initarg :merkle-root :reader header-merkle-root)
   (timestamp :initarg :timestamp :reader header-timestamp)
   (target-bits :initarg :target-bits :reader header-target-bits)
   (nonce :initarg :nonce :reader header-nonce)))

(defmethod encode ((h block-header) enc)
  (write-u8 enc (header-version h))
  (write-bytes enc (header-prev-hash h))
  (write-bytes enc (header-merkle-root h))
  (write-u64-le enc (header-timestamp h))
  (write-u32-le enc (header-target-bits h))
  (write-u64-le enc (header-nonce h)))

(defun decode-header (dec)
  (let* ((version (read-u8 dec))
         (prev (read-bytes dec 32))
         (merkle (read-bytes dec 32))
         (ts (read-u64-le dec))
         (bits (read-u32-le dec))
         (nonce (read-u64-le dec)))
    (make-instance 'block-header :version version :prev-hash prev :merkle-root merkle
                                 :timestamp ts :target-bits bits :nonce nonce)))

(defun header-from-bytes (bytes)
  (let* ((dec (make-decoder bytes))
         (h (decode-header dec)))
    (ensure-eof dec)
    h))

(defun block-hash (header)
  (hash-domain "scruple-header-v1" (to-bytes header)))

(defclass scruple-block ()
  ((header :initarg :header :reader block-header-of)
   (transactions :initarg :transactions :reader block-transactions)))

(defmethod encode ((b scruple-block) enc)
  (encode (block-header-of b) enc)
  (write-varint enc (length (block-transactions b)))
  (dolist (tx (block-transactions b)) (encode tx enc)))

(defun decode-block (dec)
  (let* ((header (decode-header dec))
         (n (read-varint-max dec +max-block-txs+))
         (txs (loop repeat n collect (decode-transaction dec))))
    (make-instance 'scruple-block :header header :transactions txs)))

(defun block-from-bytes (bytes)
  (let* ((dec (make-decoder bytes))
         (b (decode-block dec)))
    (ensure-eof dec)
    b))

;;; --- merkle (SPEC §4.3) -----------------------------------------------------

(defun merkle-root (leaves)
  "Binary BLAKE3 merkle root of 32-byte LEAVES; odd levels duplicate the last node."
  (if (null leaves)
      (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)
      (let ((level (mapcar (lambda (leaf) (hash-domain "scruple-merkle-leaf" leaf)) leaves)))
        (loop while (rest level)
              do (setf level
                       (loop for (left right) on level by #'cddr
                             collect (hash-domain "scruple-merkle-node" left (or right left)))))
        (first level))))

(defun compute-merkle-root (txs)
  "Dual commitment over txids and wtxids, as committed in the block header."
  (hash-domain "scruple-block-root-v1"
               (merkle-root (mapcar #'txid txs))
               (merkle-root (mapcar #'wtxid txs))))

;;; --- off-chain mempool messages (types.rs) ----------------------------------

(defconstant +max-rbf-shrink-proofs+ 4
  "Maximum output-ownership shrink proofs in one TxBump (types.rs MAX_RBF_SHRINK_PROOFS).")

(defun rbf-shrink-sighash (old-txid new-txid)
  "BLAKE3(\"scruple-rbf-shrink-v1\" || old_txid || new_txid): what an RbfShrinkProof signs."
  (hash-domain "scruple-rbf-shrink-v1" old-txid new-txid))

(defclass rbf-shrink-proof ()
  ((old-txid :initarg :old-txid :reader shrink-proof-old-txid)
   (auth :initarg :auth :reader shrink-proof-auth))
  (:documentation "Owner authorisation to shrink or drop an output of OLD-TXID in a fee bump."))

(defun make-rbf-shrink-proof (old-txid auth)
  (make-instance 'rbf-shrink-proof :old-txid old-txid :auth auth))

(defmethod encode ((p rbf-shrink-proof) enc)
  (write-bytes enc (shrink-proof-old-txid p))
  (encode (shrink-proof-auth p) enc))

(defun decode-rbf-shrink-proof (dec)
  (let* ((old (read-bytes dec 32))
         (auth (decode-tx-auth dec)))
    (make-rbf-shrink-proof old auth)))

(defclass tx-bump ()
  ((tx :initarg :tx :reader tx-bump-tx)
   (shrink-proofs :initarg :shrink-proofs :initform '() :reader tx-bump-shrink-proofs))
  (:documentation "MSG_TX_BUMP payload: a replacement transaction plus shrink proofs."))

(defun make-tx-bump (tx &optional shrink-proofs)
  (make-instance 'tx-bump :tx tx :shrink-proofs shrink-proofs))

(defmethod encode ((b tx-bump) enc)
  (encode (tx-bump-tx b) enc)
  (write-varint enc (length (tx-bump-shrink-proofs b)))
  (dolist (p (tx-bump-shrink-proofs b)) (encode p enc)))

(defun decode-tx-bump (dec)
  (let* ((tx (decode-transaction dec))
         (n (read-varint-max dec +max-rbf-shrink-proofs+))
         (proofs (loop repeat n collect (decode-rbf-shrink-proof dec))))
    (make-tx-bump tx proofs)))

(defclass double-spend-proof ()
  ((outpoint :initarg :outpoint :reader dsproof-outpoint)
   (original-txid :initarg :original-txid :reader dsproof-original-txid)
   (conflicting-tx :initarg :conflicting-tx :reader dsproof-conflicting-tx))
  (:documentation "0-conf alert: CONFLICTING-TX, validly signed, also spends OUTPOINT of ORIGINAL-TXID."))

(defun make-double-spend-proof (outpoint original-txid conflicting-tx)
  (make-instance 'double-spend-proof :outpoint outpoint :original-txid original-txid
                                     :conflicting-tx conflicting-tx))

(defmethod encode ((p double-spend-proof) enc)
  (encode (dsproof-outpoint p) enc)
  (write-bytes enc (dsproof-original-txid p))
  (encode (dsproof-conflicting-tx p) enc))

(defun decode-dsproof (dec)
  (let* ((op (decode-outpoint dec))
         (orig (read-bytes dec 32))
         (tx (decode-transaction dec)))
    (make-double-spend-proof op orig tx)))

(macrolet ((def-bytes (from to decoder)
             `(progn
                (defun ,from (bytes)
                  (let* ((dec (make-decoder bytes))
                         (x (,decoder dec)))
                    (ensure-eof dec)
                    x))
                (defun ,to (object) (to-bytes object)))))
  (def-bytes rbf-shrink-proof-from-bytes rbf-shrink-proof-to-bytes decode-rbf-shrink-proof)
  (def-bytes tx-bump-from-bytes tx-bump-to-bytes decode-tx-bump)
  (def-bytes dsproof-from-bytes dsproof-to-bytes decode-dsproof))
