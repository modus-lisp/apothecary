;;;; Scruple consensus validation and chain state (SPEC.md §4.2-§4.5), mirroring
;;;; the reference node's chain.rs: addresses, sighash, transaction and block
;;;; rules, the UTXO set with per-block undo logs, the header index with
;;;; cumulative work, fork choice and reorganisations.  In memory for now;
;;;; persistence comes with the storage layer.

(defpackage #:apothecary.chain
  (:use #:cl #:apothecary.consensus)
  (:export
   ;; errors
   #:chain-error #:chain-error-kind #:chain-error-detail
   ;; addresses / sighash / signatures
   #:address-hash-v1 #:multisig-address-hash #:auth-addr-version #:auth-addr-hash
   #:validate-auth-structure #:sighash #:verify-signature
   ;; utxos
   #:utxo #:make-utxo #:utxo-txid #:utxo-output #:utxo-coinbase-p #:utxo=
   #:outpoint-key #:key-outpoint
   ;; validation
   #:check-tx-without-sigs #:verify-tx-sigs #:validate-tx
   #:+max-tx-size+ #:+consensus-min-output+
   ;; chain state
   #:chain-state #:make-chain-state #:chain-params #:chain-height #:chain-tip-hash
   #:chain-header-height #:chain-best-header-hash #:chain-genesis-hash
   #:chain-utxo-count #:chain-get-utxo #:chain-utxos
   #:chain-hash-at-height #:chain-header-at-height #:chain-block-at-height #:chain-get-block
   #:chain-has-block-p #:chain-has-header-p #:chain-entry
   #:entry-height #:entry-hash #:entry-cum-work #:entry-header #:entry-body-validated-p
   #:add-header #:add-block #:block-locator #:header-locator #:get-headers-after
   #:missing-blocks-with-heights #:*verify-signatures* #:*check-pow* #:*now-function*
   #:signature-error #:*signature-stub* #:median-time-past-at #:randomx-seed-for
   ;; mempool (mempool.lisp)
   #:+max-mempool-bytes+ #:+default-mempool-ttl-secs+ #:+dust-floor+ #:+max-standard-tx-outputs+
   #:+min-relay-fee-per-byte+
   #:mempool-entry #:mempool-entry-tx #:mempool-entry-txid #:mempool-entry-fee #:mempool-entry-size
   #:mempool-entry-spent-utxos #:mempool-entry-received-at #:mempool-entry-verified-alt-wtxids
   #:mempool-add #:mempool-add-bump #:mempool-add-dsproof
   #:mempool-preflight-tx #:verify-preverified-tx #:mempool-preflight-bump #:verify-preverified-bump
   #:mempool-preflight-dsproof
   #:take-pending-dsproofs #:mempool-dsproofs #:has-dsproof-for-tx-p
   #:mempool-entries #:mempool-txs #:mempool-get #:mempool-contains-p #:mempool-len #:mempool-bytes
   #:mempool-max-bytes #:mempool-ttl #:prune-expired-mempool #:mempool-entry-still-valid-p
   #:take-reorg-requeued-txs #:take-confirmed-txids #:confirmed-txids-in-block
   #:check-signature-hints-fast #:validate-public-key-curve
   #:build-block-template #:try-build-block-template #:template-timestamp-wait-secs
   ;; RPC-side indexes and lookups (rpc.lisp)
   #:chain-utxos-for-addresses #:chain-seen-addresses #:chain-txindex-enabled-p
   #:chain-tx-location #:chain-resolve-block-prevouts #:chain-next-target-bits
   #:chain-clock-skew-warnings #:note-clock-skew-warning #:chain-undo-spent
   #:chain-prune-keep #:chain-pruned-below #:set-prune-keep))

(in-package #:apothecary.chain)

(defconstant +max-tx-size+ 100000)
(defconstant +consensus-min-output+ 1)
(defconstant +u64-max+ (1- (expt 2 64)))
(defconstant +u256-max+ (1- (expt 2 256)))

(defvar *verify-signatures* t "Verify SQIsign signatures (turn off only for benchmarking).")
(defvar *check-pow* t "Verify RandomX proof of work.")
(defvar *now-function* (lambda () (- (get-universal-time) #.(encode-universal-time 0 0 0 1 1 1970 0)))
  "Unix time now; a variable so replays and tests can pin the clock.")

(defun now-unix () (funcall *now-function*))

;;; --- errors (chain.rs ChainError) -------------------------------------------

(define-condition chain-error (error)
  ((kind :initarg :kind :reader chain-error-kind)
   (detail :initarg :detail :initform nil :reader chain-error-detail))
  (:report (lambda (c s)
             (format s "chain error ~(~a~)~@[: ~a~]" (chain-error-kind c) (chain-error-detail c)))))

(defun chain-fail (kind &optional fmt &rest args)
  (error 'chain-error :kind kind :detail (and fmt (apply #'format nil fmt args))))

(defun invalid-tx (fmt &rest args) (apply #'chain-fail :invalid-tx fmt args))
(defun bad-coinbase (fmt &rest args) (apply #'chain-fail :bad-coinbase fmt args))

;;; --- addresses (crypto.rs) ----------------------------------------------------

(defun supported-addr-version-p (v) (or (= v +addr-version-v1+) (= v +addr-version-v2+)))

(defun address-hash-v1 (pubkey) (hash-domain "scruple-addr-v1" pubkey))

(defun multisig-preimage (threshold pubkeys)
  (let ((enc (make-encoder)))
    (write-u8 enc threshold)
    (write-u8 enc (min 255 (length pubkeys)))
    (dolist (pk pubkeys) (write-bytes enc pk))
    (encoder-bytes enc)))

(defun multisig-address-hash (threshold pubkeys)
  (hash-domain "scruple-addr-v2" (multisig-preimage threshold pubkeys)))

(defgeneric auth-addr-version (auth))
(defmethod auth-addr-version ((a single-sig)) +addr-version-v1+)
(defmethod auth-addr-version ((a multisig)) +addr-version-v2+)

(defgeneric auth-addr-hash (auth))
(defmethod auth-addr-hash ((a single-sig)) (address-hash-v1 (auth-pubkey a)))
(defmethod auth-addr-hash ((a multisig))
  ;; types.rs falls back to the same preimage when the structure is invalid.
  (multisig-address-hash (auth-threshold a) (auth-pubkeys a)))

(defgeneric validate-auth-structure (auth)
  (:documentation "Signal :invalid-tx unless AUTH is canonical (types.rs validate_structure)."))
(defmethod validate-auth-structure ((a single-sig)) t)
(defmethod validate-auth-structure ((a multisig))
  (let ((pks (auth-pubkeys a)) (th (auth-threshold a)) (sigs (auth-sigs a)))
    (unless (<= 1 (length pks) +max-multisig-keys+)
      (invalid-tx "multisig key count ~d out of range 1..=~d" (length pks) +max-multisig-keys+))
    (unless (<= 1 th (length pks))
      (invalid-tx "multisig threshold ~d out of range 1..=~d" th (length pks)))
    (loop for (x y) on pks while y
          unless (bytes< x y)
            do (invalid-tx "multisig pubkeys must be strictly sorted ascending without duplicates"))
    (unless (= (length sigs) th)
      (invalid-tx "multisig signature count ~d != threshold ~d" (length sigs) th))
    (loop with n = (length pks)
          for prev = nil then idx
          for (idx . nil) in sigs
          do (when (>= idx n) (invalid-tx "multisig signer index ~d >= key count ~d" idx n))
             (when (and prev (>= prev idx))
               (invalid-tx "multisig signer indices must be strictly sorted ascending without duplicates")))
    t))

;;; --- UTXOs ------------------------------------------------------------------

(defclass utxo ()
  ((txid :initarg :txid :reader utxo-txid)
   (output :initarg :output :reader utxo-output)
   (coinbase-p :initarg :coinbase-p :reader utxo-coinbase-p)))

(defun make-utxo (txid output coinbase-p)
  (make-instance 'utxo :txid txid :output output :coinbase-p coinbase-p))

(defun output= (a b)
  (and (= (output-addr-version a) (output-addr-version b))
       (equalp (output-addr-hash a) (output-addr-hash b))
       (= (output-amount a) (output-amount b))))

(defun utxo= (a b)
  (and (equalp (utxo-txid a) (utxo-txid b))
       (output= (utxo-output a) (utxo-output b))
       (eq (utxo-coinbase-p a) (utxo-coinbase-p b))))

(defun outpoint-key (op)
  "OutPoint -> integer key preserving the derived (height, tx_index, out_index) order."
  (logior (ash (outpoint-height op) 64) (ash (outpoint-tx-index op) 32) (outpoint-out-index op)))

(defun key-outpoint (k)
  (make-instance 'outpoint :height (ash k -64) :tx-index (ldb (byte 32 32) k)
                           :out-index (ldb (byte 32 0) k)))

(defun output< (a b)
  "Derived Ord on Output: (addr_version, addr_hash, amount)."
  (cond ((/= (output-addr-version a) (output-addr-version b))
         (< (output-addr-version a) (output-addr-version b)))
        ((not (equalp (output-addr-hash a) (output-addr-hash b)))
         (bytes< (output-addr-hash a) (output-addr-hash b)))
        (t (< (output-amount a) (output-amount b)))))

;;; --- sighash and signatures (types.rs, crypto.rs) ---------------------------

(defun sighash (tx spent-utxos)
  "BLAKE3(\"scruple-sighash-v1\" || txid || (utxo.txid || encode(utxo.output))*)."
  (assert (= (length (tx-inputs tx)) (length spent-utxos)))
  (let ((enc (make-encoder)))
    (write-bytes enc (txid tx))
    (dolist (u spent-utxos)
      (write-bytes enc (utxo-txid u))
      (encode (utxo-output u) enc))
    (hash-domain "scruple-sighash-v1" (encoder-bytes enc))))

(defvar *signature-stub* nil
  "Tests only. When non-NIL, a function (pubkey msg sig) -> NIL or error text that
replaces SQIsign verification; the mempool's hint and cosigner-curve checks then pass.")

(defun signature-error (pubkey msg sig)
  "crypto.rs verify_signature: NIL when SIG (176-byte compressed) verifies over MSG
under the 83-byte PUBKEY, else the CryptoError text."
  (when *signature-stub* (return-from signature-error (funcall *signature-stub* pubkey msg sig)))
  (let ((pk (natrium.sqisign:public-key-from-bytes pubkey)))
    (if (null pk)
        "invalid public key encoding"
        (let ((c (natrium.sqisign:compressed-from-bytes sig)))
          (cond ((null c) "invalid signature encoding")
                ((natrium.sqisign:sqisign-verify-compressed pk c msg) nil)
                (t "signature verification failed"))))))

(defun verify-signature (pubkey msg sig)
  "verify_compressed under the 83-byte PUBKEY over MSG; true or false."
  (null (signature-error pubkey msg sig)))

(defun verify-tx-sigs (tx spent-utxos)
  (let ((digest (sighash tx spent-utxos)))
    (dolist (a (tx-auth tx) t)
      (etypecase a
        (single-sig
         (let ((e (signature-error (auth-pubkey a) digest (auth-sig a))))
           (when e (invalid-tx "SQIsign verification failed: ~a" e))))
        (multisig
         (let ((pks (auth-pubkeys a)) (th (auth-threshold a)))
           (when (or (zerop th) (null pks) (> (length pks) +max-multisig-keys+)
                     (> th (length pks)) (/= (length (auth-sigs a)) th))
             (invalid-tx "invalid multisig auth structure"))
           (loop for (idx . sig) in (auth-sigs a)
                 do (let ((pk (nth idx pks)))
                      (unless pk (invalid-tx "multisig signer index ~d out of bounds" idx))
                      (let ((e (signature-error pk digest sig)))
                        (when e
                          (invalid-tx "SQIsign multisig verification failed for signer ~d: ~a" idx e)))))))))))

;;; --- transaction rules (chain.rs check_tx_without_sigs) ----------------------

(defun auth-key< (a b)
  "(addr_version, addr_hash) lexicographic order."
  (if (/= (car a) (car b)) (< (car a) (car b)) (bytes< (cdr a) (cdr b))))

(defun check-tx-without-sigs (params tx spend-height lookup)
  "Every consensus check except SQIsign verification. LOOKUP maps an outpoint to a
UTXO or NIL. Returns (values fee spent-utxos); signals CHAIN-ERROR otherwise."
  (when (coinbase-p tx) (invalid-tx "unexpected coinbase tx"))
  (let ((inputs (tx-inputs tx)) (outputs (tx-outputs tx)) (auth (tx-auth tx)))
    (unless (<= 1 (length inputs) +max-tx-io+) (invalid-tx "invalid input count"))
    (unless (<= 1 (length outputs) +max-tx-io+) (invalid-tx "invalid output count"))
    (unless (<= 1 (length auth) (length inputs)) (invalid-tx "invalid auth count"))
    (let ((len (length (to-bytes tx))))
      (when (> len +max-tx-size+) (invalid-tx "tx size ~d exceeds max ~d" len +max-tx-size+)))
    (loop for (a b) on inputs while b
          unless (< (outpoint-key a) (outpoint-key b))
            do (invalid-tx "inputs must be strictly sorted ascending"))
    (loop for (a b) on outputs while b
          when (output< b a) do (invalid-tx "outputs must be canonically sorted"))
    (let ((total-out 0))
      (dolist (o outputs)
        (unless (supported-addr-version-p (output-addr-version o))
          (invalid-tx "unsupported output address version ~d" (output-addr-version o)))
        (when (< (output-amount o) +consensus-min-output+)
          (invalid-tx "output amount ~d below consensus minimum ~d" (output-amount o) +consensus-min-output+))
        (incf total-out (output-amount o))
        (when (> total-out +u64-max+) (invalid-tx "output sum overflow")))
      (let ((spent '()) (required '()) (total-in 0))
        (dolist (op inputs)
          (let ((u (or (funcall lookup op) (invalid-tx "missing or already-spent UTXO ~a" (op-string op))))
                (maturity (network-coinbase-maturity params)))
            (unless (supported-addr-version-p (output-addr-version (utxo-output u)))
              (invalid-tx "unsupported spent UTXO address version ~d" (output-addr-version (utxo-output u))))
            (when (and (utxo-coinbase-p u)
                       (< spend-height (min +u64-max+ (+ (outpoint-height op) maturity))))
              (invalid-tx "immature coinbase UTXO at height ~d (spend height ~d)" (outpoint-height op) spend-height))
            (incf total-in (output-amount (utxo-output u)))
            (when (> total-in +u64-max+) (invalid-tx "input sum overflow"))
            (let ((key (cons (output-addr-version (utxo-output u)) (output-addr-hash (utxo-output u)))))
              (unless (member key required :test #'equalp) (push key required)))
            (push u spent)))
        (when (< total-in total-out) (invalid-tx "insufficient input value (~d < ~d)" total-in total-out))
        (let ((auth-addrs (mapcar (lambda (a)
                                    (validate-auth-structure a)
                                    (cons (auth-addr-version a) (auth-addr-hash a)))
                                  auth)))
          (loop for (a b) on auth-addrs while b
                unless (auth-key< a b)
                  do (invalid-tx "auth entries must be strictly sorted by (addr_version, addr_hash)"))
          (unless (equalp auth-addrs (sort required #'auth-key<))
            (invalid-tx "auth entries do not match spent UTXO addresses")))
        (values (- total-in total-out) (nreverse spent))))))

(defun op-string (op)
  "Rust's derived Debug for OutPoint, as interpolated into chain.rs error messages."
  (format nil "OutPoint { height: ~d, tx_index: ~d, out_index: ~d }"
          (outpoint-height op) (outpoint-tx-index op) (outpoint-out-index op)))

(defun validate-tx (params tx spend-height lookup)
  "Full consensus validation of a non-coinbase TX; returns its fee."
  (multiple-value-bind (fee spent) (check-tx-without-sigs params tx spend-height lookup)
    (when *verify-signatures* (verify-tx-sigs tx spent))
    fee))

;;; --- UTXO overlay and undo logs (chain.rs UtxoOverlay, storage.rs BlockUndo) --

(defstruct (undo (:constructor make-undo ()))
  (created '())   ; outpoint keys created by the block
  (spent '()))    ; (key . utxo) spent by the block

(defclass utxo-overlay ()
  ((base :initarg :base :reader overlay-base)          ; hash table key -> utxo
   (added :initform (make-hash-table) :reader overlay-added)
   (removed :initform (make-hash-table) :reader overlay-removed)))

(defun make-overlay (base) (make-instance 'utxo-overlay :base base))

(defun overlay-get (ov key)
  (or (gethash key (overlay-added ov))
      (unless (gethash key (overlay-removed ov)) (gethash key (overlay-base ov)))))

(defun overlay-insert (ov key u)
  (remhash key (overlay-removed ov))
  (setf (gethash key (overlay-added ov)) u))

(defun overlay-remove (ov key)
  (let ((u (gethash key (overlay-added ov))))
    (cond (u (remhash key (overlay-added ov))
             (setf (gethash key (overlay-removed ov)) t)
             u)
          ((gethash key (overlay-removed ov)) nil)
          ((setf u (gethash key (overlay-base ov)))
           (setf (gethash key (overlay-removed ov)) t)
           u))))

(defun overlay-rollback (ov undo)
  ;; Same order as Rust: remove created, then restore spent.
  (dolist (k (reverse (undo-created undo))) (overlay-remove ov k))
  (dolist (pair (reverse (undo-spent undo))) (overlay-insert ov (car pair) (cdr pair))))

(defun overlay-commit (ov &optional addr-index)
  "Apply the overlay's diff to its base table.  ADDR-INDEX (address hash -> table of
outpoint keys, the ADDR_UTXOS_TABLE of storage.rs) is kept in step when given."
  (let ((base (overlay-base ov)))
    (flet ((unindex (k u)
             (when (and addr-index u)
               (let* ((a (output-addr-hash (utxo-output u))) (set (gethash a addr-index)))
                 (when set
                   (remhash k set)
                   (when (zerop (hash-table-count set)) (remhash a addr-index)))))))
      (maphash (lambda (k v) (declare (ignore v))
                 (unindex k (gethash k base))
                 (remhash k base))
               (overlay-removed ov))
      (maphash (lambda (k u)
                 (unindex k (gethash k base))
                 (setf (gethash k base) u)
                 (when addr-index
                   (let ((a (output-addr-hash (utxo-output u))))
                     (setf (gethash k (or (gethash a addr-index)
                                          (setf (gethash a addr-index) (make-hash-table))))
                           t))))
               (overlay-added ov)))))

;;; --- block transactions (chain.rs apply_block_txs_overlay) -------------------

(defun apply-block-txs (params block height ov)
  "Validate BLOCK's transactions at HEIGHT against the overlay OV and apply them.
Returns the undo log."
  (let* ((txs (block-transactions block))
         (cb (first txs))
         (cb-sum 0))
    (unless (eql (tx-coinbase-height cb) height)
      (bad-coinbase "coinbase height ~a != block height ~d" (tx-coinbase-height cb) height))
    (when (or (tx-inputs cb) (tx-auth cb)) (bad-coinbase "coinbase must have empty inputs and auth"))
    (unless (<= 1 (length (tx-outputs cb)) +max-tx-io+) (bad-coinbase "invalid coinbase outputs"))
    (dolist (o (tx-outputs cb))
      (unless (supported-addr-version-p (output-addr-version o)) (bad-coinbase "unsupported address version"))
      (when (< (output-amount o) +consensus-min-output+)
        (bad-coinbase "coinbase output below consensus minimum ~d" +consensus-min-output+))
      (incf cb-sum (output-amount o))
      (when (> cb-sum +u64-max+) (bad-coinbase "coinbase sum overflow")))
    (let ((total-fees 0) (created '()) (undo (make-undo)) (sig-jobs '()))
      ;; pass 1: everything but signatures, spends applied immediately
      (loop for tx in (rest txs)
            for tx-idx from 1
            do (multiple-value-bind (fee spent)
                   (check-tx-without-sigs params tx height (lambda (op) (overlay-get ov (outpoint-key op))))
                 (incf total-fees fee)
                 (when (> total-fees +u64-max+) (invalid-tx "total fee overflow"))
                 (dolist (op (tx-inputs tx))
                   (let* ((k (outpoint-key op)) (u (overlay-remove ov k)))
                     (when u (push (cons k u) (undo-spent undo)))))
                 (push (cons tx spent) sig-jobs)
                 (let ((id (txid tx)))
                   (loop for o in (tx-outputs tx)
                         for out-idx from 0
                         do (push (cons (outpoint-key (make-instance 'outpoint :height height :tx-index tx-idx
                                                                               :out-index out-idx))
                                        (make-utxo id o nil))
                                  created)))))
      (let ((max-reward (+ +block-reward+ total-fees)))
        (when (> max-reward +u64-max+) (bad-coinbase "reward overflow"))
        (when (> cb-sum max-reward) (bad-coinbase "coinbase ~d exceeds reward+fees ~d" cb-sum max-reward)))
      ;; pass 2: signatures, in block order
      (when *verify-signatures*
        (dolist (job (reverse sig-jobs)) (verify-tx-sigs (car job) (cdr job))))
      ;; insert coinbase outputs, then created outputs
      (let ((cb-id (txid cb)))
        (loop for o in (tx-outputs cb)
              for out-idx from 0
              do (let ((k (outpoint-key (make-instance 'outpoint :height height :tx-index 0 :out-index out-idx))))
                   (push k (undo-created undo))
                   (overlay-insert ov k (make-utxo cb-id o t)))))
      (dolist (c (nreverse created))
        (push (car c) (undo-created undo))
        (overlay-insert ov (car c) (cdr c)))
      (setf (undo-created undo) (nreverse (undo-created undo))
            (undo-spent undo) (nreverse (undo-spent undo)))
      undo)))

;;; --- merkle malleability (chain.rs has_merkle_malleability) -------------------

(defun tree-malleated-p (leaves)
  (when (> (length leaves) 2)
    (let ((level (mapcar (lambda (l) (hash-domain "scruple-merkle-leaf" l)) leaves)))
      (loop while (> (length level) 2)
            do (setf level
                     (loop for (left right) on level by #'cddr
                           when (and right (equalp left right)) do (return-from tree-malleated-p t)
                           collect (hash-domain "scruple-merkle-node" left (or right left)))))
      nil)))

(defun merkle-malleable-p (txs)
  (or (tree-malleated-p (mapcar #'txid txs)) (tree-malleated-p (mapcar #'wtxid txs))))

;;; --- chain state ------------------------------------------------------------

(defclass entry ()
  ((height :initarg :height :reader entry-height)
   (hash :initarg :hash :reader entry-hash)
   (cum-work :initarg :cum-work :reader entry-cum-work)
   (header :initarg :header :reader entry-header)
   (body-validated-p :initarg :body-validated-p :initform nil :accessor entry-body-validated-p)))

(defclass chain-state ()
  ((params :initarg :params :reader chain-params)
   (entries :initform (make-hash-table :test 'equalp) :reader chain-entries)   ; hash -> entry
   (blocks :initform (make-hash-table :test 'equalp) :reader chain-blocks)     ; hash -> block
   (undos :initform (make-hash-table :test 'equalp) :reader chain-undos)       ; hash -> undo
   (active :initform (make-array 0 :adjustable t :fill-pointer t) :reader chain-active)
   (best-chain :initform (make-array 0 :adjustable t :fill-pointer t) :reader chain-best)
   (utxos :initform (make-hash-table) :reader chain-utxo-table)
   (invalid :initform (make-hash-table :test 'equalp) :reader chain-invalid)
   (tip :initform nil :accessor chain-tip)
   (best-header :initform nil :accessor chain-best-header)
   (best-header-body-validated-p :initform t :accessor chain-best-header-body-validated-p)
   (rx-cache :initform nil :accessor chain-rx-cache)    ; (seed . vm)
   ;; mempool state (chain.rs ChainState mempool fields; logic in mempool.lisp)
   (mempool :initform (make-hash-table :test 'equalp) :reader chain-mempool)       ; txid -> mempool-entry
   (mempool-spent :initform (make-hash-table) :reader chain-mempool-spent)         ; outpoint key -> txid
   (mempool-bytes :initform 0 :accessor chain-mempool-bytes)
   (max-mempool-bytes :initform 50000000 :accessor mempool-max-bytes)
   (mempool-ttl :initform (* 72 3600) :accessor mempool-ttl)                       ; seconds
   (dsproofs :initform (make-hash-table) :reader chain-dsproofs)                   ; outpoint key -> (proof . spent-utxos)
   (dsproof-order :initform (make-fifo) :reader chain-dsproof-order)               ; outpoint keys, oldest first
   (pending-dsproofs :initform '() :accessor chain-pending-dsproofs)               ; newest first
   (rbf-superseded :initform (make-hash-table :test 'equalp) :reader chain-rbf-superseded)
   (rbf-superseded-order :initform (make-fifo) :reader chain-rbf-superseded-order)
   (reorg-requeued-txs :initform '() :accessor chain-reorg-requeued-txs)           ; newest first
   (newly-confirmed-txids :initform (make-fifo) :reader chain-newly-confirmed-txids)
   ;; RPC indexes (storage.rs ADDR_UTXOS_TABLE / SEEN_ADDRS_TABLE / TX_INDEX_TABLE)
   (addr-utxos :initform (make-hash-table :test 'equalp) :reader chain-addr-utxos)   ; addr hash -> {outpoint key}
   (seen-addrs :initform (make-hash-table :test 'equalp) :reader chain-seen-addrs)   ; addr hash -> t
   (txindex :initform nil :accessor chain-txindex)                                    ; nil or txid -> (height . tx-index)
   (clock-skew-warnings :initform 0 :accessor chain-clock-skew-warnings)
   ;; --prune N (chain.rs prune_keep_blocks / storage.rs META_PRUNED_BELOW_HEIGHT)
   (prune-keep :initform nil :accessor chain-prune-keep)
   (pruned-below :initform 0 :accessor chain-pruned-below)))

;;; A small FIFO queue (Rust VecDeque) for the mempool's bounded order lists.
(defclass fifo ()
  ((head :initform '() :accessor fifo-head)
   (tail :initform '() :accessor fifo-tail)
   (count :initform 0 :accessor fifo-count)))

(defun make-fifo () (make-instance 'fifo))

(defun fifo-push (q x)
  (let ((cell (list x)))
    (if (fifo-head q) (setf (cdr (fifo-tail q)) cell) (setf (fifo-head q) cell))
    (setf (fifo-tail q) cell)
    (incf (fifo-count q))
    x))

(defun fifo-pop (q)
  "(values oldest-item present-p)."
  (let ((cell (fifo-head q)))
    (if (null cell)
        (values nil nil)
        (progn (setf (fifo-head q) (cdr cell))
               (unless (fifo-head q) (setf (fifo-tail q) '()))
               (decf (fifo-count q))
               (values (car cell) t)))))

(defun fifo-list (q) (copy-list (fifo-head q)))

(defun fifo-replace (q items)
  (setf (fifo-head q) (copy-list items)
        (fifo-tail q) (last (fifo-head q))
        (fifo-count q) (length (fifo-head q)))
  q)

(defun make-chain-state (params)
  "A chain state holding only PARAMS' genesis block."
  (let* ((cs (make-instance 'chain-state :params params))
         (genesis (genesis-block params))
         (hash (block-hash (block-header-of genesis)))
         ;; As storage.rs ensure_initialized: genesis has cum_work 1, an empty undo, and its
         ;; burn output never enters the UTXO set.
         (e (make-instance 'entry :height 0 :hash hash :header (block-header-of genesis)
                                  :cum-work 1 :body-validated-p t)))
    (setf (gethash hash (chain-entries cs)) e
          (gethash hash (chain-blocks cs)) genesis
          (gethash hash (chain-undos cs)) (make-undo))
    (vector-push-extend hash (chain-active cs))
    (vector-push-extend hash (chain-best cs))
    (setf (chain-tip cs) e (chain-best-header cs) e)
    cs))

(defun chain-entry (cs hash) (gethash hash (chain-entries cs)))
(defun chain-height (cs) (entry-height (chain-tip cs)))
(defun chain-tip-hash (cs) (entry-hash (chain-tip cs)))
(defun chain-header-height (cs) (entry-height (chain-best-header cs)))
(defun chain-best-header-hash (cs) (entry-hash (chain-best-header cs)))
(defun chain-genesis-hash (cs) (aref (chain-active cs) 0))
(defun chain-utxo-count (cs) (hash-table-count (chain-utxo-table cs)))
(defun chain-get-utxo (cs op) (gethash (outpoint-key op) (chain-utxo-table cs)))
(defun chain-utxos (cs) (chain-utxo-table cs))
(defun chain-hash-at-height (cs h) (when (< -1 h (length (chain-active cs))) (aref (chain-active cs) h)))
(defun best-hash-at (cs h) (when (< -1 h (length (chain-best cs))) (aref (chain-best cs) h)))
(defun chain-header-at-height (cs h) (let ((x (chain-hash-at-height cs h))) (and x (entry-header (chain-entry cs x)))))
(defun chain-get-block (cs hash) (gethash hash (chain-blocks cs)))
(defun chain-block-at-height (cs h) (let ((x (chain-hash-at-height cs h))) (and x (chain-get-block cs x))))
(defun chain-has-header-p (cs hash) (and (chain-entry cs hash) t))
(defun chain-has-block-p (cs hash)
  "Body validated and still stored (chain.rs has_block: false once pruned)."
  (let ((e (chain-entry cs hash))) (and e (entry-body-validated-p e) (gethash hash (chain-blocks cs)) t)))

(defun active-p (cs e) (equalp (chain-hash-at-height cs (entry-height e)) (entry-hash e)))
(defun on-best-p (cs e) (equalp (best-hash-at cs (entry-height e)) (entry-hash e)))

(defun ancestor-hash (cs cursor target-height)
  (let ((e (chain-entry cs cursor)))
    (when (and e (<= target-height (entry-height e)))
      (cond ((active-p cs e) (return-from ancestor-hash (chain-hash-at-height cs target-height)))
            ((on-best-p cs e) (return-from ancestor-hash (best-hash-at cs target-height)))))
    (loop for e = (chain-entry cs cursor)
          while e
          do (cond ((= (entry-height e) target-height) (return (entry-hash e)))
                   ((or (< (entry-height e) target-height) (zerop (entry-height e))) (return nil)))
             (setf cursor (header-prev-hash (entry-header e))))))

(defun randomx-seed-for (cs height parent-hash)
  (let ((sh (randomx-seed-height height)))
    (or (and sh (ancestor-hash cs parent-hash sh))
        (genesis-randomx-seed (chain-params cs)))))

(defun recent-headers-ending-at (cs cursor count)
  (let ((rev '()))
    (loop while (< (length rev) count)
          do (let ((e (chain-entry cs cursor)))
               (unless e (return))
               (push (entry-header e) rev)
               (when (zerop (entry-height e)) (return))
               (setf cursor (header-prev-hash (entry-header e)))))
    rev))   ; oldest first

(defun pow-ok-p (cs header seed)
  (let ((cache (chain-rx-cache cs)))
    (unless (and cache (equalp (car cache) seed))
      (setf cache (cons seed (apothecary.randomx:make-vm (apothecary.randomx:make-cache seed)))
            (chain-rx-cache cs) cache))
    (let ((hash (apothecary.randomx:vm-hash (cdr cache) (to-bytes header))))
      (hash-meets-target-p hash (header-target-bits header)))))


(defun validate-header-against-parent (cs header)
  "(values height cum-work) for HEADER, or signal."
  (unless (= (header-version header) +block-version+) (chain-fail :bad-version "~d" (header-version header)))
  (let ((parent (or (chain-entry cs (header-prev-hash header)) (chain-fail :unknown-parent))))
    (let* ((height (1+ (entry-height parent)))
           (mtp (median-time-past (recent-headers-ending-at cs (entry-hash parent) 11)))
           (now (now-unix)))
      (when (<= (header-timestamp header) mtp)
        (chain-fail :bad-timestamp "timestamp ~d <= median-time-past ~d" (header-timestamp header) mtp))
      (when (> (header-timestamp header) (+ now +max-future-block-time+))
        (chain-fail :bad-timestamp "timestamp ~d too far in future (now ~d)" (header-timestamp header) now))
      (let ((expected (next-target-bits (chain-params cs)
                                        (recent-headers-ending-at cs (entry-hash parent) (1+ +lwma-window+)))))
        (unless (= (header-target-bits header) expected)
          (chain-fail :bad-target-bits "got ~8,'0x expected ~8,'0x" (header-target-bits header) expected)))
      (when (and *check-pow*
                 (not (pow-ok-p cs header (randomx-seed-for cs height (entry-hash parent)))))
        (chain-fail :invalid-pow))
      (let ((work (or (work-from-bits (header-target-bits header)) (chain-fail :bad-target-bits "invalid bits"))))
        (values height (min +u256-max+ (+ (entry-cum-work parent) work)))))))

(defun has-invalid-ancestor-p (cs cursor)
  (when (plusp (hash-table-count (chain-invalid cs)))
    (loop
      (when (gethash cursor (chain-invalid cs)) (return t))
      (let ((e (chain-entry cs cursor)))
        (when (or (null e) (active-p cs e) (zerop (entry-height e))) (return nil))
        (setf cursor (header-prev-hash (entry-header e)))))))

(defun set-best-chain (cs e)
  "Point the best-header chain at E (compute_best_header_updates)."
  (let ((updates (list (cons (entry-height e) (entry-hash e))))
        (cursor (header-prev-hash (entry-header e))))
    (loop for p = (chain-entry cs cursor)
          while (and p (not (on-best-p cs p)))
          do (push (cons (entry-height p) (entry-hash p)) updates)
             (when (zerop (entry-height p)) (return))
             (setf cursor (header-prev-hash (entry-header p))))
    (let ((best (chain-best cs)))
      (setf (fill-pointer best) (min (fill-pointer best) (1+ (entry-height e))))
      (dolist (u updates)
        (if (< (car u) (fill-pointer best))
            (setf (aref best (car u)) (cdr u))
            (vector-push-extend (cdr u) best))))
    (setf (chain-best-header cs) e)))

(defun mark-header-invalid (cs hash)
  "storage.rs mark_header_invalid: record HASH as invalid; when it is on the best
header chain, re-pick the best header as the greatest (cum_work, body_validated,
is_tip, height, hash) among entries with no invalid ancestor."
  (unless (equalp hash (chain-genesis-hash cs))
    (setf (gethash hash (chain-invalid cs)) t)
    (let ((e (chain-entry cs hash)))
      (when (or (equalp hash (chain-best-header-hash cs)) (and e (on-best-p cs e)))
        (let ((validity (make-hash-table :test 'equalp)) (best nil))
          (labels ((valid-p (start)
                     (let ((path '()) (cur start) result)
                       (setf result
                             (loop
                               (multiple-value-bind (v found) (gethash cur validity)
                                 (when found (return v)))
                               (when (gethash cur (chain-invalid cs)) (return nil))
                               (let ((x (chain-entry cs cur)))
                                 (unless x (return nil))
                                 (push cur path)
                                 (when (zerop (entry-height x)) (return t))
                                 (let ((p (chain-entry cs (header-prev-hash (entry-header x)))))
                                   (when (and p (>= (entry-height p) (entry-height x))) (return nil)))
                                 (setf cur (header-prev-hash (entry-header x))))))
                       (dolist (n path) (setf (gethash n validity) result))
                       result))
                   (key (x) (list (entry-cum-work x) (if (entry-body-validated-p x) 1 0)
                                  (if (equalp (entry-hash x) (chain-tip-hash cs)) 1 0)
                                  (entry-height x) (entry-hash x)))
                   (key> (a b)
                     (loop for x in a for y in b
                           do (cond ((and (numberp x) (> x y)) (return t))
                                    ((and (numberp x) (< x y)) (return nil))
                                    ((vectorp x) (return (bytes< y x))))
                           finally (return nil))))
            (maphash (lambda (h x)
                       (when (and (valid-p h) (or (null best) (key> (key x) (key best))))
                         (setf best x)))
                     (chain-entries cs))
            (set-best-chain cs best)
            (setf (chain-best-header-body-validated-p cs) (entry-body-validated-p best))))))))

(defun add-header (cs header)
  "Validate and index HEADER (headers-first). (values height became-best-p)."
  (let ((hash (block-hash header)))
    (when (gethash hash (chain-invalid cs))
      (chain-fail :invalid-block "header belongs to a previously invalidated block"))
    (when (has-invalid-ancestor-p cs (header-prev-hash header))
      (chain-fail :invalid-block "header builds on an invalidated ancestor"))
    (when (chain-entry cs hash) (chain-fail :duplicate-block))
    (multiple-value-bind (height cum-work) (validate-header-against-parent cs header)
      (let ((e (make-instance 'entry :height height :hash hash :cum-work cum-work :header header))
            (became-best (> cum-work (entry-cum-work (chain-best-header cs)))))
        (setf (gethash hash (chain-entries cs)) e)
        (when became-best
          (set-best-chain cs e)
          (setf (chain-best-header-body-validated-p cs) nil))
        (values height became-best)))))

(defun find-reorg-path (cs parent-hash)
  "(values fork-height rollback-hashes-newest-first side-hashes-oldest-first)."
  (let ((side '()) (cursor parent-hash) fork-height)
    (loop
      (let ((e (or (chain-entry cs cursor) (chain-fail :unknown-parent))))
        (when (active-p cs e) (setf fork-height (entry-height e)) (return))
        (push (entry-hash e) side)
        (when (zerop (entry-height e)) (chain-fail :unknown-parent))
        (setf cursor (header-prev-hash (entry-header e)))))
    (values fork-height
            (loop for h from (chain-height cs) above fork-height collect (chain-hash-at-height cs h))
            side)))

(defun add-block (cs block)
  "Validate BLOCK and connect it if it makes the most-work chain.
(values height became-tip-p confirmed-txids requeued-txs), mirroring chain.rs add_block.
When BLOCK becomes the tip, the mempool is pruned of confirmed and conflicting
transactions and the non-coinbase transactions of disconnected blocks are
resubmitted to it; CONFIRMED-TXIDS (non-coinbase txids newly on the active chain)
and REQUEUED-TXS (resubmitted transactions that were re-admitted) report this
call's share of what take-confirmed-txids / take-reorg-requeued-txs drain."
  (let* ((raw (to-bytes block))
         (header (block-header-of block))
         (hash (block-hash header))
         (txs (block-transactions block))
         (params (chain-params cs)))
    (when (> (length raw) +max-block-size+) (chain-fail :block-too-large "~d" (length raw)))
    (when (gethash hash (chain-invalid cs)) (chain-fail :invalid-block "block was previously marked invalid"))
    (when (has-invalid-ancestor-p cs (header-prev-hash header))
      (chain-fail :invalid-block "block builds on an invalidated ancestor"))
    (let ((existing (chain-entry cs hash)))
      (when (and existing (entry-body-validated-p existing)) (chain-fail :duplicate-block))
      (let ((parent (chain-entry cs (header-prev-hash header))))
        (unless (and parent (entry-body-validated-p parent)) (chain-fail :unknown-parent))
        (multiple-value-bind (height cum-work)
            (if existing
                (if (equalp (to-bytes (entry-header existing)) (to-bytes header))
                    (values (entry-height existing) (entry-cum-work existing))
                    (chain-fail :invalid-pow))
                (validate-header-against-parent cs header))
          (unless (equalp (header-merkle-root header) (compute-merkle-root txs))
            (chain-fail :bad-merkle-root))
          (when (null txs)
            (mark-header-invalid cs hash)
            (bad-coinbase "block has no transactions"))
          (let ((seen (make-hash-table :test 'equalp)))
            (dolist (tx txs)
              (let ((id (txid tx)))
                (when (gethash id seen)
                  (unless (merkle-malleable-p txs) (mark-header-invalid cs hash))
                  (invalid-tx "duplicate txid in block"))
                (setf (gethash id seen) t))))
          (let* ((extends-tip (equalp (entry-hash parent) (chain-tip-hash cs)))
                 (became-tip (> cum-work (entry-cum-work (chain-tip cs))))
                 (ov (make-overlay (chain-utxo-table cs)))
                 (fork-height (1- height))
                 (side '())
                 (rolled-back '())
                 (new-undos '())
                 (disconnected '())
                 (confirmed '()))
            (flet ((apply-incoming ()
                     (handler-bind ((chain-error
                                      (lambda (c)
                                        (when (member (chain-error-kind c) '(:bad-coinbase :invalid-tx))
                                          (mark-header-invalid cs hash)))))
                       (apply-block-txs params block height ov))))
              (unless extends-tip
                (multiple-value-bind (fh rollback sides) (find-reorg-path cs (entry-hash parent))
                  (setf fork-height fh side sides rolled-back rollback)
                  (flet ((pruned-reorg ()
                           (chain-fail :pruned-reorg "cannot reorg to height ~d below pruned height ~d"
                                       fh (chain-pruned-below cs))))
                    (when (and rollback (< (1+ fh) (chain-pruned-below cs))) (pruned-reorg))
                    (dolist (x (append rollback sides))
                      (unless (and (gethash x (chain-blocks cs)) (or (member x sides) (gethash x (chain-undos cs))))
                        (pruned-reorg))))
                  (dolist (rb rollback)
                    (overlay-rollback ov (gethash rb (chain-undos cs)))
                    (when became-tip
                      (dolist (tx (rest (block-transactions (chain-get-block cs rb))))
                        (push tx disconnected))))
                  (loop for sh in side
                        for h from (1+ fork-height)
                        do (let ((sblk (chain-get-block cs sh)))
                             (push (cons sh (apply-block-txs params sblk h ov)) new-undos)
                             (when became-tip
                               (setf confirmed (revappend (confirmed-txids-in-block sblk) confirmed)))))))
              (push (cons hash (apply-incoming)) new-undos)
              (when became-tip
                (setf confirmed (revappend (confirmed-txids-in-block block) confirmed))))
            (let ((e (or existing (make-instance 'entry :height height :hash hash :cum-work cum-work
                                                         :header header))))
              (setf (entry-body-validated-p e) t
                    (gethash hash (chain-entries cs)) e
                    (gethash hash (chain-blocks cs)) block)
              (let ((became-best-header
                      (and (not (equalp hash (chain-best-header-hash cs)))
                           (or (> cum-work (entry-cum-work (chain-best-header cs)))
                               (and (= cum-work (entry-cum-work (chain-best-header cs)))
                                    (not (chain-best-header-body-validated-p cs)))))))
                (cond (became-best-header
                       (set-best-chain cs e)
                       (setf (chain-best-header-body-validated-p cs) t))
                      ((equalp hash (chain-best-header-hash cs))
                       (setf (chain-best-header-body-validated-p cs) t))))
              (when became-tip
                ;; Undo logs are kept for active blocks only, as in chain.rs.
                (dolist (u new-undos) (setf (gethash (car u) (chain-undos cs)) (cdr u)))
                (overlay-commit ov (chain-addr-utxos cs))
                (note-connected-blocks cs rolled-back new-undos fork-height)
                (let ((active (chain-active cs)))
                  (setf (fill-pointer active) (1+ fork-height))
                  (dolist (sh side) (vector-push-extend sh active))
                  (vector-push-extend hash active))
                (setf (chain-tip cs) e)
                (prune-active-blocks cs))
              (if became-tip
                  (let ((confirmed (nreverse confirmed)))
                    (values height t confirmed
                            (mempool-after-connect cs confirmed (nreverse disconnected))))
                  (values height nil '() '())))))))))

(defun prune-active-blocks (cs)
  "storage.rs commit: with --prune N keep the last N active bodies (plus genesis); drop
older bodies and undo logs and advance pruned-below."
  (let ((keep (chain-prune-keep cs)) (tip (chain-height cs)))
    (when keep
      (let ((keep (max 1 keep)))
        (when (> tip keep)
          (let ((target (1+ (- tip keep))))
            (when (> target (chain-pruned-below cs))
              (loop for h from (max 1 (chain-pruned-below cs)) below target
                    for x = (chain-hash-at-height cs h)
                    when x do (remhash x (chain-blocks cs)) (remhash x (chain-undos cs)))
              (setf (chain-pruned-below cs) target))))))))

(defun set-prune-keep (cs keep)
  "Enable --prune KEEP and prune now (chain.rs open: reopened with a tighter window)."
  (setf (chain-prune-keep cs) keep)
  (prune-active-blocks cs))

(defun confirmed-txids-in-block (block)
  "Txids of BLOCK's non-coinbase transactions (chain.rs confirmed_txids_in_block)."
  (loop for tx in (block-transactions block) unless (coinbase-p tx) collect (txid tx)))

(defun median-time-past-at (cs hash)
  "Median time past of the 11 headers ending at HASH (chain.rs median_time_past)."
  (median-time-past (recent-headers-ending-at cs hash 11)))

;;; --- locators and header serving (chain.rs) ----------------------------------

(defun %locator (cs top hash-at)
  (let ((loc '()) (h top) (step 1) (count 0))
    (loop
      (let ((x (funcall hash-at h))) (when x (push x loc)))
      (when (zerop h) (return))
      (incf count)
      (when (>= count 10) (setf step (* step 2)))
      (setf h (max 0 (- h step))))
    (nreverse loc)))

(defun block-locator (cs) (%locator cs (chain-height cs) (lambda (h) (chain-hash-at-height cs h))))
(defun header-locator (cs) (%locator cs (chain-header-height cs) (lambda (h) (best-hash-at cs h))))

(defun get-headers-after (cs locator limit)
  (when (plusp limit)
    (let ((start 1))
      (dolist (hash locator)
        (let ((e (chain-entry cs hash)))
          (when (and e (on-best-p cs e))
            (setf start (1+ (entry-height e)))
            (return))))
      (let ((best (chain-header-height cs)))
        (when (<= start best)
          (loop for h from start to (min best (+ start limit -1))
                for x = (best-hash-at cs h)
                when x collect (entry-header (chain-entry cs x))))))))

(defun missing-blocks-with-heights (cs limit)
  "Up to LIMIT (height . hash) on the best header chain whose bodies are missing."
  (when (and (plusp limit) (not (equalp (chain-best-header-hash cs) (chain-tip-hash cs))))
    (let* ((tip-h (chain-height cs)) (best-h (chain-header-height cs))
           (start (if (equalp (best-hash-at cs tip-h) (chain-tip-hash cs))
                      (1+ tip-h)
                      (let ((lo 0) (hi (min tip-h best-h)))
                        (loop while (< lo hi)
                              do (let* ((mid (+ lo (ceiling (- hi lo) 2)))
                                        (a (chain-hash-at-height cs mid)))
                                   (if (and a (equalp a (best-hash-at cs mid))) (setf lo mid) (setf hi (1- mid)))))
                        (1+ lo)))))
      (loop for h from start to best-h
            for x = (best-hash-at cs h)
            while (< (length out) limit)
            when (and x (not (entry-body-validated-p (chain-entry cs x))))
              collect (cons h x) into out
            finally (return out)))))

;;; --- RPC-side indexes and lookups (storage.rs / chain.rs, for rpc.lisp) -------
;;; The address -> UTXO index is maintained by overlay-commit; the seen-address set
;;; and the optional txindex by note-connected-blocks, both only when a block
;;; connection is committed, so they always describe the active chain exactly as
;;; the reference's tables do.  Costs: one hash entry per UTXO (address index), one
;;; per distinct address ever paid on the active chain (seen set, insert-only like
;;; SEEN_ADDRS_TABLE), and with the txindex on, one per active-chain transaction.

(defun note-connected-blocks (cs rolled-back new-undos fork-height)
  "Update the seen-address set and txindex after a committed connection:
ROLLED-BACK are the disconnected block hashes, NEW-UNDOS the (hash . undo) of the
connected blocks."
  (declare (ignore fork-height))
  (let ((seen (chain-seen-addrs cs)) (txi (chain-txindex cs)))
    (when txi
      (dolist (rb rolled-back)
        (dolist (tx (block-transactions (chain-get-block cs rb)))
          (remhash (txid tx) txi))))
    (dolist (u (reverse new-undos))
      (let* ((hash (car u)) (blk (chain-get-block cs hash)) (h (entry-height (chain-entry cs hash))))
        (dolist (pair (undo-spent (cdr u)))
          (setf (gethash (output-addr-hash (utxo-output (cdr pair))) seen) t))
        (loop for tx in (block-transactions blk)
              for i from 0
              do (dolist (o (tx-outputs tx)) (setf (gethash (output-addr-hash o) seen) t))
                 (when txi (setf (gethash (txid tx) txi) (cons h i))))))))

(defun chain-txindex-enabled-p (cs) (and (chain-txindex cs) t))

(defun (setf chain-txindex-enabled-p) (on cs)
  "Enable (building it from the active chain, like ChainState::set_txindex) or drop
the txid -> (height . tx-index) index."
  (if on
      (unless (chain-txindex cs)
        (let ((txi (make-hash-table :test 'equalp)))
          (loop for h from 0 to (chain-height cs)
                do (loop for tx in (block-transactions (chain-block-at-height cs h))
                         for i from 0
                         do (setf (gethash (txid tx) txi) (cons h i))))
          (setf (chain-txindex cs) txi)))
      (setf (chain-txindex cs) nil))
  on)

(defun chain-tx-location (cs txid)
  "(height . tx-index) of TXID on the active chain, or NIL (also when the txindex is off)."
  (let ((txi (chain-txindex cs))) (and txi (values (gethash txid txi)))))

(defun chain-utxos-for-addresses (cs addr-hashes)
  "storage.rs utxos_for_addresses: (outpoint-key . utxo) for each distinct address in
request order, each address's outpoints ascending."
  (let ((out '()) (done (make-hash-table :test 'equalp)))
    (dolist (a addr-hashes (nreverse out))
      (unless (gethash a done)
        (setf (gethash a done) t)
        (let ((set (gethash a (chain-addr-utxos cs))))
          (when set
            (dolist (k (sort (loop for k being the hash-keys of set collect k) #'<))
              (let ((u (gethash k (chain-utxo-table cs))))
                (when u (push (cons k u) out))))))))))

(defun chain-seen-addresses (cs addr-hashes)
  "chain.rs seen_addresses: the distinct ADDR-HASHES (request order) ever paid by a
confirmed output on the active chain or by an output of a mempool transaction."
  (let ((seen (chain-seen-addrs cs)) (mem (make-hash-table :test 'equalp))
        (emitted (make-hash-table :test 'equalp)) (out '()))
    (loop for e being the hash-values of (chain-mempool cs)
          do (dolist (o (tx-outputs (mempool-entry-tx e))) (setf (gethash (output-addr-hash o) mem) t)))
    (dolist (a addr-hashes (nreverse out))
      (when (and (or (gethash a seen) (gethash a mem)) (not (gethash a emitted)))
        (setf (gethash a emitted) t)
        (push a out)))))

(defun chain-undo-spent (cs hash)
  "The (outpoint-key . utxo) pairs block HASH spent, from its undo log, or NIL."
  (let ((u (gethash hash (chain-undos cs)))) (and u (undo-spent u))))

(defun chain-resolve-block-prevouts (cs block)
  "chain.rs resolve_block_prevouts: outpoint key -> spent output for BLOCK's inputs,
from the undo log with ancestor-block fallback (side branches)."
  (let* ((prevouts (make-hash-table))
         (header (block-header-of block))
         (ancestors (make-hash-table)))
    (dolist (pair (chain-undo-spent cs (block-hash header)))
      (setf (gethash (car pair) prevouts) (utxo-output (cdr pair))))
    (dolist (tx (block-transactions block) prevouts)
      (unless (coinbase-p tx)
        (dolist (op (tx-inputs tx))
          (let ((k (outpoint-key op)))
            (unless (nth-value 1 (gethash k prevouts))
              (let ((blk (multiple-value-bind (b found) (gethash (outpoint-height op) ancestors)
                           (if found b
                               (setf (gethash (outpoint-height op) ancestors)
                                     (let ((ah (ancestor-hash cs (header-prev-hash header) (outpoint-height op))))
                                       (and ah (chain-get-block cs ah))))))))
                (when blk
                  (let* ((tx2 (nth (outpoint-tx-index op) (block-transactions blk)))
                         (o (and tx2 (nth (outpoint-out-index op) (tx-outputs tx2)))))
                    (when o (setf (gethash k prevouts) o))))))))))))

(defun chain-next-target-bits (cs)
  "Compact target required of the block after the active tip."
  (next-target-bits (chain-params cs) (recent-headers-ending-at cs (chain-tip-hash cs) (1+ +lwma-window+))))

(defun note-clock-skew-warning (cs)
  "Count a peer header/block rejected as too far in the future (chain.rs note_clock_skew_warning)."
  (incf (chain-clock-skew-warnings cs)))
