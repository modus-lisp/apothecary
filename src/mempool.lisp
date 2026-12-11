;;;; The DoS-hardened mempool of the reference node (chain.rs: MempoolEntry,
;;;; check_mempool_policy, add_to_mempool, add_rbf_bump, add_dsproof,
;;;; plan_mempool_evictions, prune_mempool, build_block_template), ported rule for
;;;; rule so acceptance, error messages, eviction choices, Ownership-Proven
;;;; FSS-RBF and 0-conf double-spend proofs match.  The state lives in
;;;; chain-state slots (chain.lisp); this file is all of the behaviour.
;;;;
;;;; API (package apothecary.chain)
;;;;   (mempool-add cs tx &key now preverified)        -> (values txid fee)
;;;;   (mempool-add-bump cs bump &key now preverified) -> (values txid fee replaced-txids)
;;;;   (mempool-add-dsproof cs proof &key preverified) -> T if newly stored, NIL if known/irrelevant
;;;;   All signal CHAIN-ERROR with kind :invalid-tx, :fee-too-low or :mempool-full and,
;;;;   for :invalid-tx, the exact chain.rs message as CHAIN-ERROR-DETAIL (the P2P ban
;;;;   classification keys on it: "non-standard tx:" prefix, "SQIsign ... failed", ...).
;;;;   A validly signed transaction that conflicts with the mempool records a
;;;;   double-spend proof (queued for relay, drained by take-pending-dsproofs) before
;;;;   :invalid-tx "double-spend conflict in mempool" is signalled, as in Rust.
;;;;   Off-lock verification, as the Rust P2P layer does it: mempool-preflight-tx /
;;;;   -bump / -dsproof under the lock, verify-preverified-tx / -bump outside it,
;;;;   then pass the result as :preverified.
;;;;
;;;;   (take-pending-dsproofs cs) (mempool-dsproofs cs) (has-dsproof-for-tx-p cs txid)
;;;;   (mempool-entries cs) (mempool-txs cs) (mempool-get cs txid) (mempool-contains-p cs txid)
;;;;   (mempool-len cs) (mempool-bytes cs) (mempool-max-bytes cs) (mempool-ttl cs) [setf-able]
;;;;   (prune-expired-mempool cs &key now) -> number removed
;;;;   (build-block-template cs reward-hash &key now reward-version)
;;;;       -> (values block randomx-seed next-height); try-build-block-template signals
;;;;       :bad-timestamp instead when MTP+1 is beyond now + MAX_FUTURE_BLOCK_TIME.
;;;;
;;;; add-block (chain.lisp) reports what Rust's add_block leaves for the P2P layer:
;;;;   (values height became-tip-p confirmed-txids requeued-txs)
;;;; CONFIRMED-TXIDS are the non-coinbase txids this call put on the active chain
;;;; (side-branch blocks then the new block, block order); REQUEUED-TXS are the
;;;; transactions of disconnected blocks that were re-admitted to the mempool.
;;;; The same items also go to the bounded queues drained by
;;;; (take-confirmed-txids cs) and (take-reorg-requeued-txs cs), exactly like
;;;; ChainState::take_confirmed_txids / take_reorg_requeued_txs.
;;;;
;;;; Deviations, all where Rust's behaviour is unspecified or clock-based:
;;;; - Time is Unix seconds from *now-function* (or :now), not a monotonic Instant;
;;;;   an entry expires when now - received-at >= mempool-ttl.
;;;; - Rust iterates HashMaps here.  Where that order is observable we fix one:
;;;;   block templates break equal fee rates by ascending txid (Rust: arbitrary);
;;;;   mempool-dsproofs lists proofs oldest first.  Eviction order is fully
;;;;   specified in Rust (fee rate, then larger size, then txid) and matched.
;;;; - With *verify-signatures* NIL every signature-related step (hint checks,
;;;;   SQIsign verification, multisig cosigner-curve checks, shrink-proof
;;;;   verification) is skipped and treated as passing.

(in-package #:apothecary.chain)

(defconstant +max-mempool-bytes+ 50000000)
(defconstant +default-mempool-ttl-secs+ (* 72 3600))
(defconstant +dust-floor+ 5000)
(defconstant +max-standard-tx-outputs+ 64)
(defconstant +min-relay-fee-per-byte+ 1)
(defconstant +max-template-time-wait-secs+ 5)
(defconstant +max-reorg-requeued-txs+ 4096)
(defconstant +max-confirmed-txids-queue+ 16384)
(defconstant +max-dsproofs+ 4096)
(defconstant +max-pending-dsproofs+ 1024)
(defconstant +max-rbf-superseded+ 8192)
(defconstant +max-alt-auth-rechecks-per-tx+ 2)

;;; --- entries ------------------------------------------------------------------

(defclass mempool-entry ()
  ((tx :initarg :tx :reader mempool-entry-tx)
   (txid :initarg :txid :reader mempool-entry-txid)
   (fee :initarg :fee :reader mempool-entry-fee)
   (size :initarg :size :reader mempool-entry-size)
   ;; exact UTXOs (input order) the tx was validated against
   (spent-utxos :initarg :spent-utxos :reader mempool-entry-spent-utxos)
   (received-at :initarg :received-at :reader mempool-entry-received-at)
   ;; distinct alternate wtxids already verified for this txid (capped)
   (verified-alt-wtxids :initform '() :accessor mempool-entry-verified-alt-wtxids)))

(defun tx-size (tx) (length (to-bytes tx)))
(defun tx= (a b) (equalp (to-bytes a) (to-bytes b)))
(defun auth= (a b) (equalp (to-bytes a) (to-bytes b)))
(defun sat+ (a b) (min +u64-max+ (+ a b)))
(defun sat- (a b) (max 0 (- a b)))

(defun utxos= (a b)
  (and (= (length a) (length b)) (every #'utxo= a b)))

;;; --- accessors (chain.rs "Mempool accessors") --------------------------------

(defun mempool-get (cs txid) (gethash txid (chain-mempool cs)))
(defun mempool-contains-p (cs txid) (nth-value 1 (gethash txid (chain-mempool cs))))
(defun mempool-len (cs) (hash-table-count (chain-mempool cs)))
(defun mempool-bytes (cs) (chain-mempool-bytes cs))

(defun mempool-entries (cs)
  (loop for e being the hash-values of (chain-mempool cs) collect e))

(defun mempool-txs (cs) (mapcar #'mempool-entry-tx (mempool-entries cs)))

(defun mempool-dsproofs (cs)
  "Active 0-conf double-spend proofs, oldest first."
  (loop for k in (fifo-list (chain-dsproof-order cs))
        for stored = (gethash k (chain-dsproofs cs))
        when stored collect (car stored)))

(defun has-dsproof-for-tx-p (cs txid)
  "True if an active double-spend proof targets TXID or one of its mempool inputs."
  (let ((e (mempool-get cs txid)))
    (or (and e (some (lambda (op) (gethash (outpoint-key op) (chain-dsproofs cs)))
                     (tx-inputs (mempool-entry-tx e))))
        (loop for stored being the hash-values of (chain-dsproofs cs)
              thereis (let ((p (car stored)))
                        (or (equalp (dsproof-original-txid p) txid)
                            (equalp (txid (dsproof-conflicting-tx p)) txid)))))))

(defun take-pending-dsproofs (cs)
  "Drain newly generated double-spend proofs awaiting P2P broadcast (oldest first)."
  (prog1 (reverse (chain-pending-dsproofs cs))
    (setf (chain-pending-dsproofs cs) '())))

(defun take-reorg-requeued-txs (cs)
  "Drain transactions re-added to the mempool by reorgs, still present, deduplicated."
  (let ((seen (make-hash-table :test 'equalp)) (out '()))
    (dolist (tx (reverse (chain-reorg-requeued-txs cs)))
      (let ((id (txid tx)))
        (when (and (mempool-contains-p cs id) (not (gethash id seen)))
          (setf (gethash id seen) t)
          (push tx out))))
    (setf (chain-reorg-requeued-txs cs) '())
    (nreverse out)))

(defun take-confirmed-txids (cs)
  "Drain non-coinbase txids newly confirmed on the active chain, deduplicated."
  (let ((seen (make-hash-table :test 'equalp)) (out '()) (q (chain-newly-confirmed-txids cs)))
    (dolist (id (fifo-list q))
      (unless (gethash id seen)
        (setf (gethash id seen) t)
        (push id out)))
    (fifo-replace q '())
    (nreverse out)))

(defun remove-mempool-entry (cs txid)
  "Remove TXID and release its inputs; returns the entry or NIL."
  (let ((e (mempool-get cs txid)))
    (when e
      (remhash txid (chain-mempool cs))
      (setf (chain-mempool-bytes cs) (sat- (chain-mempool-bytes cs) (mempool-entry-size e)))
      (dolist (op (tx-inputs (mempool-entry-tx e)))
        (remhash (outpoint-key op) (chain-mempool-spent cs)))
      e)))

(defun insert-mempool-entry (cs txid tx fee size spent now)
  (dolist (op (tx-inputs tx))
    (setf (gethash (outpoint-key op) (chain-mempool-spent cs)) txid))
  (setf (chain-mempool-bytes cs) (sat+ (chain-mempool-bytes cs) size))
  (setf (gethash txid (chain-mempool cs))
        (make-instance 'mempool-entry :tx tx :txid txid :fee fee :size size
                                      :spent-utxos spent :received-at now)))

(defun record-rbf-superseded (cs txid)
  (let ((set (chain-rbf-superseded cs)) (order (chain-rbf-superseded-order cs)))
    (unless (gethash txid set)
      (setf (gethash txid set) t)
      (loop while (> (hash-table-count set) +max-rbf-superseded+)
            do (multiple-value-bind (oldest found) (fifo-pop order)
                 (if found (remhash oldest set) (return))))
      (fifo-push order txid))))

(defun record-dsproof (cs proof spent-utxos queue-relay)
  "Store PROOF unless its outpoint already has one; T if stored."
  (let ((key (outpoint-key (dsproof-outpoint proof)))
        (table (chain-dsproofs cs))
        (order (chain-dsproof-order cs)))
    (unless (nth-value 1 (gethash key table))
      (loop while (>= (hash-table-count table) +max-dsproofs+)
            do (multiple-value-bind (oldest found) (fifo-pop order)
                 (if found (remhash oldest table) (return))))
      (fifo-push order key)
      (setf (gethash key table) (cons proof spent-utxos))
      (when (and queue-relay (< (length (chain-pending-dsproofs cs)) +max-pending-dsproofs+))
        (push proof (chain-pending-dsproofs cs)))
      t)))

(defun prune-expired-mempool (cs &key now)
  "Evict entries older than mempool-ttl; returns how many were removed."
  (let* ((now (or now (now-unix)))
         (ttl (mempool-ttl cs))
         (expired (loop for id being the hash-keys of (chain-mempool cs) using (hash-value e)
                        when (>= (- now (mempool-entry-received-at e)) ttl) collect id)))
    (loop for id in expired count (remove-mempool-entry cs id))))

;;; --- SQIsign relay checks (crypto.rs) ---------------------------------------

(defun crypto-error-text (kind)
  (ecase kind
    (:invalid-public-key "invalid public key encoding")
    (:invalid-signature-encoding "invalid signature encoding")
    (:non-canonical-hint "non-canonical SQIsign basis hint")))

(defun check-signature-hints-fast (pubkey sig)
  "crypto.rs check_signature_hints_fast: NIL if PUBKEY and SIG decode strictly and
carry canonical basis hints, else :invalid-public-key, :invalid-signature-encoding
or :non-canonical-hint."
  (when *signature-stub* (return-from check-signature-hints-fast nil))
  (let ((pk (natrium.sqisign:public-key-from-bytes pubkey)))
    (if (null pk)
        :invalid-public-key
        (let ((c (natrium.sqisign:compressed-from-bytes sig)))
          (cond ((null c) :invalid-signature-encoding)
                ((and (not (natrium.sqisign:fp2-zero-p
                            (natrium.sqisign:ec-curve-a (natrium.sqisign:sqisign-public-key-curve pk))))
                      (zerop (ash (natrium.sqisign:sqisign-public-key-hint pk) -1)))
                 :non-canonical-hint)
                ((and (not (natrium.sqisign:fp2-zero-p (natrium.sqisign::%cs-e-aux-a c)))
                      (zerop (ash (natrium.sqisign::%cs-hint-aux c) -1)))
                 :non-canonical-hint)
                ((zerop (ash (natrium.sqisign::%cs-hint-chall c) -1)) :non-canonical-hint)
                (t nil))))))

(defun validate-public-key-curve (pubkey)
  "crypto.rs validate_public_key_curve: true iff PUBKEY encodes a genuine
supersingular curve with full E[2^(lambda+2)] torsion and its canonical hint."
  (when *signature-stub* (return-from validate-public-key-curve t))
  (let ((pk (natrium.sqisign:public-key-from-bytes pubkey)))
    (when pk
      (let* ((a (natrium.sqisign:ec-curve-a (natrium.sqisign:sqisign-public-key-curve pk)))
             (hint (natrium.sqisign:sqisign-public-key-hint pk))
             (f (+ natrium.sqisign:+lambda+ natrium.sqisign:+extra-torsion+)))
        (cond ((not (natrium.sqisign:ec-curve-verify-a a)) nil)
              ((natrium.sqisign:fp2-zero-p a) (zerop hint))
              ((or (zerop (ash hint -1))
                   (not (eq (= 1 (logand hint 1)) (and (natrium.sqisign:fp2-square-p a) t))))
               nil)
              (t
               (let* ((curve (natrium.sqisign:copy-ec-curve (natrium.sqisign:sqisign-public-key-curve pk)))
                      (basis (natrium.sqisign:ec-curve-to-basis-2f-from-hint curve f hint)))
                 (and basis
                      (let ((p-half (natrium.sqisign:ec-dbl-iter (natrium.sqisign:ec-basis-p basis) (1- f) curve))
                            (q-half (natrium.sqisign:ec-dbl-iter (natrium.sqisign:ec-basis-q basis) (1- f) curve)))
                        (and (natrium.sqisign:ec-point-two-torsion-p p-half curve)
                             (natrium.sqisign:ec-point-two-torsion-p q-half curve)
                             (not (natrium.sqisign:ec-point= p-half q-half))))
                      (multiple-value-bind (b expected)
                          (natrium.sqisign:ec-curve-to-basis-2f-to-hint
                           (natrium.sqisign:copy-ec-curve (natrium.sqisign:sqisign-public-key-curve pk)) f 0)
                        (and b (eql hint expected)))))))))))

;;; --- relay policy (chain.rs check_mempool_policy & friends) -----------------

(defun check-mempool-policy (tx)
  (let ((n (length (tx-outputs tx))))
    (when (> n +max-standard-tx-outputs+)
      (invalid-tx "non-standard tx: output count ~d exceeds standard limit ~d" n +max-standard-tx-outputs+)))
  (dolist (o (tx-outputs tx))
    (when (< (output-amount o) +dust-floor+)
      (invalid-tx "output amount ~d below dust floor ~d" (output-amount o) +dust-floor+))))

(defun check-auth-sig-hints (a)
  (validate-auth-structure a)
  (etypecase a
    (single-sig
     (let ((e (check-signature-hints-fast (auth-pubkey a) (auth-sig a))))
       (case e
         ((nil))
         (:non-canonical-hint (invalid-tx "non-standard tx: non-canonical SQIsign basis hint"))
         (t (invalid-tx "SQIsign verification failed: ~a" (crypto-error-text e))))))
    (multisig
     (loop for (idx . sig) in (auth-sigs a)
           do (let ((pk (nth idx (auth-pubkeys a))))
                (unless pk (invalid-tx "multisig signer index ~d out of bounds" idx))
                (let ((e (check-signature-hints-fast pk sig)))
                  (case e
                    ((nil))
                    (:non-canonical-hint
                     (invalid-tx "non-standard tx: non-canonical SQIsign basis hint for signer ~d" idx))
                    (t (invalid-tx "SQIsign multisig verification failed for signer ~d: ~a"
                                   idx (crypto-error-text e))))))))))

(defun check-mempool-sig-hints (tx)
  (when *verify-signatures*
    (dolist (a (tx-auth tx)) (check-auth-sig-hints a))))

(defun check-mempool-multisig-pubkeys (tx)
  "Anti-inscription: every non-signing multisig cosigner key must be a genuine curve."
  (when *verify-signatures*
    (dolist (a (tx-auth tx))
      (when (typep a 'multisig)
        (loop for pk in (auth-pubkeys a)
              for idx from 0
              unless (or (assoc idx (auth-sigs a)) (validate-public-key-curve pk))
                do (invalid-tx "non-standard tx: invalid SQIsign curve in cosigner pubkey #~d" idx))))))

(defun mempool-verify-sigs (tx spent)
  (when *verify-signatures* (verify-tx-sigs tx spent)))

(defun verify-single-auth (a digest)
  "Verify one TxAuth over an arbitrary DIGEST (chain.rs verify_single_auth)."
  (when *verify-signatures*
    (check-auth-sig-hints a)
    (etypecase a
      (single-sig
       (let ((e (signature-error (auth-pubkey a) digest (auth-sig a))))
         (when e (invalid-tx "SQIsign verification failed: ~a" e))))
      (multisig
       (loop for (idx . sig) in (auth-sigs a)
             do (let ((pk (nth idx (auth-pubkeys a))))
                  (unless pk (invalid-tx "multisig signer index ~d out of bounds" idx))
                  (let ((e (signature-error pk digest sig)))
                    (when e (invalid-tx "SQIsign multisig verification failed for signer ~d: ~a" idx e))))))))
  t)

(defun fee-too-low (fee min-fee size)
  (chain-fail :fee-too-low "transaction fee too low: ~d grains < minimum ~d grains for ~d B (~d grain/B)"
              fee min-fee size +min-relay-fee-per-byte+))

(defun mempool-full ()
  (chain-fail :mempool-full "mempool full: transaction fee rate too low to displace existing entries"))

(defmacro chain-error-of (&body body)
  "Run BODY; return the CHAIN-ERROR it signalled, or NIL."
  `(handler-case (progn ,@body nil) (chain-error (c) c)))

(defun check-against-utxos (cs tx spend-height)
  (check-tx-without-sigs (chain-params cs) tx spend-height (lambda (op) (chain-get-utxo cs op))))

(defun tx-inputs-match-recorded (cs inputs recorded spend-height)
  "Every input still resolves to the exact recorded UTXO and coinbase maturity holds."
  (and (= (length inputs) (length recorded))
       (loop with maturity = (network-coinbase-maturity (chain-params cs))
             for op in inputs
             for rec in recorded
             always (let ((cur (chain-get-utxo cs op)))
                      (and cur (utxo= cur rec)
                           (not (and (utxo-coinbase-p rec)
                                     (< spend-height (min +u64-max+ (+ (outpoint-height op) maturity))))))))))

(defun mempool-entry-still-valid-p (cs entry spend-height)
  (tx-inputs-match-recorded cs (tx-inputs (mempool-entry-tx entry)) (mempool-entry-spent-utxos entry)
                            spend-height))

(defun conflicts-of (cs tx)
  "List of (outpoint . mempool-txid) for TX's inputs already spent in the mempool."
  (loop for op in (tx-inputs tx)
        for orig = (gethash (outpoint-key op) (chain-mempool-spent cs))
        when orig collect (cons op orig)))

;;; --- off-lock verification (PreverifiedTx / PreverifiedRbfBump) -------------

(defclass preverified-tx ()
  ((wtxid :initarg :wtxid :reader pv-wtxid)
   (spent-utxos :initarg :spent-utxos :reader pv-spent-utxos)
   (multisig-curves-checked :initarg :multisig-curves-checked :reader pv-multisig-curves-checked)))

(defclass preverified-shrink ()
  ((old-txid :initarg :old-txid :reader pvs-old-txid)
   (digest :initarg :digest :reader pvs-digest)
   (auth :initarg :auth :reader pvs-auth)
   (error :initarg :error :reader pvs-error)))   ; NIL = verified, else the message

(defclass preverified-bump ()
  ((tx :initarg :tx :reader pvb-tx)
   (shrink-proofs :initarg :shrink-proofs :reader pvb-shrink-proofs)))

(defun pv-matches-p (pv wtxid spent)
  (and pv (equalp (pv-wtxid pv) wtxid) (utxos= (pv-spent-utxos pv) spent)))

(defun verify-preverified-tx (tx spent-utxos check-multisig-curves)
  "Expensive verification outside the chain lock; returns a PREVERIFIED-TX for :preverified."
  (unless (= (length (tx-inputs tx)) (length spent-utxos))
    (invalid-tx "spent_utxos length does not match transaction inputs"))
  (check-mempool-sig-hints tx)
  (mempool-verify-sigs tx spent-utxos)
  (when check-multisig-curves (check-mempool-multisig-pubkeys tx))
  (make-instance 'preverified-tx :wtxid (wtxid tx) :spent-utxos spent-utxos
                                 :multisig-curves-checked (and check-multisig-curves t)))

(defun verify-preverified-bump (bump spent-utxos check-multisig-curves shrink-checks)
  "SHRINK-CHECKS: list of (old-txid auth digest) from mempool-preflight-bump."
  (let ((any-failed nil) (verified '()))
    (loop for (old-txid auth digest) in shrink-checks
          do (let ((err (chain-error-of (verify-single-auth auth digest))))
               (when err (setf any-failed t))
               (push (make-instance 'preverified-shrink :old-txid old-txid :digest digest :auth auth
                                                        :error (and err (or (chain-error-detail err)
                                                                            (princ-to-string err))))
                     verified)))
    (make-instance 'preverified-bump
                   :tx (verify-preverified-tx (tx-bump-tx bump) spent-utxos
                                              (and check-multisig-curves (not any-failed)))
                   :shrink-proofs (nreverse verified))))

(defun mempool-preflight-tx (cs tx)
  "Cheap read-only classification before off-lock verification:
(values :already-known txid fee) or (values :needs-verify spent-utxos check-multisig-curves)."
  (let* ((id (txid tx)) (wid (wtxid tx)) (existing (mempool-get cs id))
         (next-height (1+ (chain-height cs))))
    (when existing
      (when (or (tx= (mempool-entry-tx existing) tx)
                (member wid (mempool-entry-verified-alt-wtxids existing) :test #'equalp))
        (return-from mempool-preflight-tx (values :already-known id (mempool-entry-fee existing))))
      (when (>= (length (mempool-entry-verified-alt-wtxids existing)) +max-alt-auth-rechecks-per-tx+)
        (invalid-tx "non-standard tx: excessive alternate signatures for mempool txid"))
      (multiple-value-bind (fee spent) (check-against-utxos cs tx next-height)
        (declare (ignore fee))
        (check-mempool-sig-hints tx)
        (return-from mempool-preflight-tx (values :needs-verify spent nil))))
    (let ((conflicts (conflicts-of cs tx)))
      (when conflicts
        (when (or (gethash id (chain-rbf-superseded cs))
                  (every (lambda (c) (nth-value 1 (gethash (outpoint-key (car c)) (chain-dsproofs cs))))
                         conflicts)
                  (> (tx-size tx) +max-tx-size+))
          (invalid-tx "double-spend conflict in mempool"))
        (let ((spent nil) (ok nil))
          (unless (chain-error-of (setf spent (nth-value 1 (check-against-utxos cs tx next-height)) ok t))
            (when ok
              (check-mempool-sig-hints tx)
              (return-from mempool-preflight-tx (values :needs-verify spent nil)))))
        (invalid-tx "double-spend conflict in mempool")))
    (let ((size (tx-size tx)))
      (when (> size (mempool-max-bytes cs)) (mempool-full))
      (multiple-value-bind (fee spent) (check-against-utxos cs tx next-height)
        (check-mempool-policy tx)
        (let ((min-fee (* size +min-relay-fee-per-byte+)))
          (when (< fee min-fee) (fee-too-low fee min-fee size)))
        (plan-mempool-evictions cs size fee (chain-mempool-bytes cs) nil)
        (check-mempool-sig-hints tx)
        (values :needs-verify spent t)))))

;;; --- eviction (chain.rs plan_mempool_evictions) ------------------------------

(defun plan-mempool-evictions (cs size fee bytes-after-conflicts exclude)
  "Lowest-fee-rate entries (not in the EXCLUDE txid table) to evict so SIZE bytes at
FEE fit in mempool-max-bytes; signals :mempool-full when that is impossible."
  (let ((max (mempool-max-bytes cs)))
    (if (<= (+ bytes-after-conflicts size) max)
        '()
        (let* ((needed (- (+ bytes-after-conflicts size) max))
               (size1 (max size 1))
               (victims
                 (loop for id being the hash-keys of (chain-mempool cs) using (hash-value e)
                       when (and (not (and exclude (gethash id exclude)))
                                 (< (* (mempool-entry-fee e) size1)
                                    (* fee (max (mempool-entry-size e) 1))))
                         collect e)))
          (setf victims
                (sort victims
                      (lambda (a b)
                        (let ((lhs (* (mempool-entry-fee a) (max (mempool-entry-size b) 1)))
                              (rhs (* (mempool-entry-fee b) (max (mempool-entry-size a) 1))))
                          (cond ((/= lhs rhs) (< lhs rhs))
                                ((/= (mempool-entry-size a) (mempool-entry-size b))
                                 (> (mempool-entry-size a) (mempool-entry-size b)))
                                (t (bytes< (mempool-entry-txid a) (mempool-entry-txid b))))))))
          (let ((freed 0) (out '()))
            (dolist (v victims (mempool-full))
              (push (mempool-entry-txid v) out)
              (incf freed (mempool-entry-size v))
              (when (>= freed needed) (return (nreverse out)))))))))

;;; --- double-spend proofs on conflicts ---------------------------------------

(defun missing-dsproof-conflicts (cs conflicts)
  (remove-if (lambda (c) (nth-value 1 (gethash (outpoint-key (car c)) (chain-dsproofs cs)))) conflicts))

(defun record-conflict-dsproofs (cs missing tx spent)
  (loop for (op . original) in missing
        do (record-dsproof cs (make-double-spend-proof op original tx) spent t)))

(defun maybe-record-conflict-dsproofs (cs conflicts tx next-height pv)
  "If TX is a validly signed conflicting spend, record a proof for each unrecorded
conflict. Signature/hint failures propagate so forged conflicts are penalised."
  (let ((missing (missing-dsproof-conflicts cs conflicts)))
    (when (and missing (<= (tx-size tx) +max-tx-size+))
      (let ((spent nil) (ok nil))
        (chain-error-of (setf spent (nth-value 1 (check-against-utxos cs tx next-height)) ok t))
        (when ok
          (check-mempool-sig-hints tx)
          (unless (pv-matches-p pv (wtxid tx) spent)
            (mempool-verify-sigs tx spent))
          (record-conflict-dsproofs cs missing tx spent))))))

(defun maybe-record-checked-conflict-dsproofs (cs conflicts tx spent pv)
  (let ((missing (missing-dsproof-conflicts cs conflicts)))
    (when missing
      (check-mempool-sig-hints tx)
      (unless (pv-matches-p pv (wtxid tx) spent)
        (mempool-verify-sigs tx spent))
      (record-conflict-dsproofs cs missing tx spent))))

;;; --- admission (chain.rs add_to_mempool_preverified) -------------------------

(defun add-alternate-witness (cs tx id wid existing next-height pv)
  "Same txid, different auth: verify fully, then remember the alternate wtxid."
  (when (>= (length (mempool-entry-verified-alt-wtxids existing)) +max-alt-auth-rechecks-per-tx+)
    (invalid-tx "non-standard tx: excessive alternate signatures for mempool txid"))
  (let ((spent (nth-value 1 (check-against-utxos cs tx next-height))))
    (check-mempool-sig-hints tx)
    (unless (pv-matches-p pv wid spent)
      (mempool-verify-sigs tx spent))
    (let ((e (mempool-get cs id)))
      (when (and e (not (member wid (mempool-entry-verified-alt-wtxids e) :test #'equalp)))
        (setf (mempool-entry-verified-alt-wtxids e)
              (append (mempool-entry-verified-alt-wtxids e) (list wid)))))
    (mempool-entry-fee existing)))

(defun mempool-add (cs tx &key now preverified)
  "Submit TX to the mempool: (values txid fee), or signal CHAIN-ERROR.
Enforces the dust floor, standard output cap, minimum relay fee rate and the byte
cap (evicting strictly lower fee-rate entries only if that frees enough room), and
records a 0-conf double-spend proof when a validly signed conflicting TX arrives."
  (let* ((now (or now (now-unix)))
         (id (txid tx)) (wid (wtxid tx))
         (existing (mempool-get cs id))
         (next-height (1+ (chain-height cs))))
    (when existing
      (when (or (tx= (mempool-entry-tx existing) tx)
                (member wid (mempool-entry-verified-alt-wtxids existing) :test #'equalp))
        (return-from mempool-add (values id (mempool-entry-fee existing))))
      (return-from mempool-add
        (values id (add-alternate-witness cs tx id wid existing next-height preverified))))
    (let ((conflicts (conflicts-of cs tx)))
      (when conflicts
        ;; no false proofs from an ancestor legitimately superseded by an RBF bump
        (unless (gethash id (chain-rbf-superseded cs))
          (maybe-record-conflict-dsproofs cs conflicts tx next-height preverified))
        (invalid-tx "double-spend conflict in mempool")))
    (let ((size (tx-size tx)))
      (when (> size (mempool-max-bytes cs)) (mempool-full))
      (multiple-value-bind (fee spent) (check-against-utxos cs tx next-height)
        (check-mempool-policy tx)
        (let ((min-fee (* size +min-relay-fee-per-byte+)))
          (when (< fee min-fee) (fee-too-low fee min-fee size)))
        (let ((to-evict (plan-mempool-evictions cs size fee (chain-mempool-bytes cs) nil)))
          (check-mempool-sig-hints tx)
          (let ((pv (and (pv-matches-p preverified wid spent) preverified)))
            (unless pv (mempool-verify-sigs tx spent))
            (unless (and pv (pv-multisig-curves-checked pv))
              (check-mempool-multisig-pubkeys tx)))
          (dolist (v to-evict) (remove-mempool-entry cs v))
          (insert-mempool-entry cs id tx fee size spent now)
          (values id fee))))))

;;; --- Ownership-Proven FSS-RBF (chain.rs add_rbf_bump_preverified) -----------

(defclass rbf-plan ()
  ((size :initarg :size :reader plan-size)
   (fee :initarg :fee :reader plan-fee)
   (spent :initarg :spent :reader plan-spent)
   (sum-old-bytes :initarg :sum-old-bytes :reader plan-sum-old-bytes)
   (proofs :initarg :proofs :reader plan-proofs)                 ; ((proof . digest) ...)
   (first-shrink-error :initarg :first-shrink-error :reader plan-first-shrink-error)
   (unauthorized :initarg :unauthorized :reader plan-unauthorized)))   ; equalp table of old txids

(defun shrink-key< (a b)
  "BTreeSet<(Hash32, u8, Hash32)> order."
  (destructuring-bind (ia va ha) a
    (destructuring-bind (ib vb hb) b
      (cond ((not (equalp ia ib)) (bytes< ia ib))
            ((/= va vb) (< va vb))
            (t (bytes< ha hb))))))

(defun evaluate-rbf-bump-policy (cs bump new-txid conflicted-ids)
  "Non-signature RBF rules: size/UTXO/policy, fee-rate and absolute-fee increase over
every conflicted entry, multiset output preservation, shrink-proof matching."
  (let* ((tx (tx-bump-tx bump))
         (size (tx-size tx))
         (next-height (1+ (chain-height cs))))
    (when (> size (mempool-max-bytes cs)) (mempool-full))
    (multiple-value-bind (fee spent) (check-against-utxos cs tx next-height)
      (check-mempool-policy tx)
      (let ((min-relay-fee (* size +min-relay-fee-per-byte+))
            (sum-old-fees 0) (sum-old-bytes 0))
        (when (< fee min-relay-fee) (fee-too-low fee min-relay-fee size))
        ;; 1. strict fee-rate and absolute-fee improvement over all conflicted entries
        (dolist (old-id conflicted-ids)
          (let ((old (or (mempool-get cs old-id) (invalid-tx "missing conflicted mempool entry"))))
            (setf sum-old-fees (sat+ sum-old-fees (mempool-entry-fee old))
                  sum-old-bytes (+ sum-old-bytes (mempool-entry-size old)))
            (let* ((os (max (mempool-entry-size old) 1)) (ns (max size 1))
                   (lhs (* fee os))
                   (rhs (+ (* (mempool-entry-fee old) ns) (* +min-relay-fee-per-byte+ ns os))))
              (when (< lhs rhs)
                (invalid-tx "RBF bump fee rate too low: must exceed replaced tx by at least ~d grain/B"
                            +min-relay-fee-per-byte+)))))
        (let ((min-abs-fee (sat+ sum-old-fees min-relay-fee)))
          (when (< fee min-abs-fee) (fee-too-low fee min-abs-fee size)))
        ;; 2. exact multiset preservation; anything else needs an owner shrink proof
        (let ((remaining (make-hash-table :test 'equalp)) (required '()))
          (dolist (o (tx-outputs tx))
            (incf (gethash (list (output-addr-version o) (output-addr-hash o) (output-amount o)) remaining 0)))
          (dolist (old-id conflicted-ids)
            (dolist (o (tx-outputs (mempool-entry-tx (mempool-get cs old-id))))
              (let ((key (list (output-addr-version o) (output-addr-hash o) (output-amount o))))
                (if (plusp (gethash key remaining 0))
                    (decf (gethash key remaining))
                    (push (list old-id (output-addr-version o) (output-addr-hash o)) required)))))
          (setf required (remove-duplicates (sort required #'shrink-key<) :test #'equalp))
          (let ((proofs '()) (first-err nil) (unauthorized (make-hash-table :test 'equalp)))
            (loop for (old-id ver addr-hash) in required
                  do (let ((matched nil) (struct-err nil))
                       (dolist (p (tx-bump-shrink-proofs bump))
                         (let ((a (shrink-proof-auth p)))
                           (when (and (equalp (shrink-proof-old-txid p) old-id)
                                      (= (auth-addr-version a) ver)
                                      (equalp (auth-addr-hash a) addr-hash))
                             (setf struct-err (chain-error-of (validate-auth-structure a)))
                             (unless struct-err (setf matched p))
                             (return))))
                       (cond (struct-err
                              (setf (gethash old-id unauthorized) t)
                              (unless first-err (setf first-err struct-err)))
                             ((null matched)
                              (setf (gethash old-id unauthorized) t)
                              (unless first-err
                                (setf first-err
                                      (chain-error-of
                                        (invalid-tx "RBF bump modifies or removes a payment output without valid owner shrink proof")))))
                             (t (push (cons matched (rbf-shrink-sighash old-id new-txid)) proofs)))))
            (make-instance 'rbf-plan :size size :fee fee :spent spent :sum-old-bytes sum-old-bytes
                                     :proofs (nreverse proofs) :first-shrink-error first-err
                                     :unauthorized unauthorized)))))))

(defun bump-conflicts (cs tx)
  "(values conflicts conflicted-ids conflicted-set) for a bump's inputs."
  (let ((conflicts '()) (ids '()) (set (make-hash-table :test 'equalp)))
    (dolist (op (tx-inputs tx))
      (let ((old (gethash (outpoint-key op) (chain-mempool-spent cs))))
        (when old
          (push (cons op old) conflicts)
          (unless (gethash old set)
            (setf (gethash old set) t)
            (push old ids)))))
    (values (nreverse conflicts) (nreverse ids) set)))

(defun check-shrink-proof-count (bump)
  (let ((n (length (tx-bump-shrink-proofs bump))))
    (when (> n +max-rbf-shrink-proofs+)
      (invalid-tx "too many RBF shrink proofs (~d > ~d)" n +max-rbf-shrink-proofs+))))

(defun mempool-preflight-bump (cs bump)
  "(values :already-known txid fee) or
(values :needs-verify spent-utxos check-multisig-curves shrink-checks), SHRINK-CHECKS
a list of (old-txid auth digest) for verify-preverified-bump."
  (check-shrink-proof-count bump)
  (let* ((tx (tx-bump-tx bump)) (id (txid tx)) (wid (wtxid tx))
         (existing (mempool-get cs id)))
    (when existing
      (when (or (tx= (mempool-entry-tx existing) tx)
                (member wid (mempool-entry-verified-alt-wtxids existing) :test #'equalp))
        (return-from mempool-preflight-bump (values :already-known id (mempool-entry-fee existing))))
      (when (>= (length (mempool-entry-verified-alt-wtxids existing)) +max-alt-auth-rechecks-per-tx+)
        (invalid-tx "non-standard tx: excessive alternate signatures for mempool txid"))
      (let ((spent (nth-value 1 (check-against-utxos cs tx (1+ (chain-height cs))))))
        (check-mempool-sig-hints tx)
        (return-from mempool-preflight-bump (values :needs-verify spent nil '()))))
    (multiple-value-bind (conflicts ids set) (bump-conflicts cs tx)
      (declare (ignore conflicts))
      (when (null ids)
        (return-from mempool-preflight-bump
          (multiple-value-bind (kind a b) (mempool-preflight-tx cs tx)
            (if (eq kind :already-known) (values kind a b) (values kind a b '())))))
      (let* ((plan (evaluate-rbf-bump-policy cs bump id ids))
             (bad (plan-first-shrink-error plan)))
        (unless bad
          (plan-mempool-evictions cs (plan-size plan) (plan-fee plan)
                                  (sat- (chain-mempool-bytes cs) (plan-sum-old-bytes plan)) set))
        (check-mempool-sig-hints tx)
        (values :needs-verify (plan-spent plan) (not bad)
                (if bad
                    '()
                    (loop for (p . digest) in (plan-proofs plan)
                          collect (list (shrink-proof-old-txid p) (shrink-proof-auth p) digest))))))))

(defun mempool-add-bump (cs bump &key now preverified)
  "Submit an Ownership-Proven First-Seen-Safe RBF fee bump:
(values new-txid fee replaced-txids). With no mempool conflict the bump's tx is
admitted like mempool-add. Otherwise it must beat every conflicted tx's fee rate by
+1 grain/B and pay sum(old fees) + its own relay fee, and keep every conflicted
output unless that output's owner signed a shrink proof; unauthorised changes by a
validly signed bump record double-spend proofs."
  (check-shrink-proof-count bump)
  (let* ((now (or now (now-unix)))
         (tx (tx-bump-tx bump))
         (new-id (txid tx)) (new-wid (wtxid tx))
         (pv-tx (and preverified (pvb-tx preverified)))
         (existing (mempool-get cs new-id)))
    (when existing
      (when (or (tx= (mempool-entry-tx existing) tx)
                (member new-wid (mempool-entry-verified-alt-wtxids existing) :test #'equalp))
        (return-from mempool-add-bump (values new-id (mempool-entry-fee existing) '())))
      (return-from mempool-add-bump
        (values new-id
                (add-alternate-witness cs tx new-id new-wid existing (1+ (chain-height cs)) pv-tx)
                '())))
    (multiple-value-bind (conflicts conflicted-ids conflicted-set) (bump-conflicts cs tx)
      (when (null conflicted-ids)
        (multiple-value-bind (id fee) (mempool-add cs tx :now now :preverified pv-tx)
          (return-from mempool-add-bump (values id fee '()))))
      (let* ((plan (evaluate-rbf-bump-policy cs bump new-id conflicted-ids))
             (spent (plan-spent plan))
             (superseded-p (gethash new-id (chain-rbf-superseded cs))))
        (flet ((fail-recording (err failed-set)
                 ;; a validly signed bump that changes outputs without authority is a double spend
                 (unless superseded-p
                   (maybe-record-checked-conflict-dsproofs
                    cs (remove-if-not (lambda (c) (gethash (cdr c) failed-set)) conflicts) tx spent pv-tx))
                 (error err)))
          (let ((err (plan-first-shrink-error plan)))
            (when err (fail-recording err (plan-unauthorized plan))))
          ;; 3. byte budget after removing the conflicted entries
          (let ((to-evict (plan-mempool-evictions cs (plan-size plan) (plan-fee plan)
                                                  (sat- (chain-mempool-bytes cs) (plan-sum-old-bytes plan))
                                                  conflicted-set))
                (first-sig-err nil)
                (failed (make-hash-table :test 'equalp)))
            ;; 4. shrink proofs, reusing off-lock results
            (loop for (proof . digest) in (plan-proofs plan)
                  do (let* ((cached (and preverified
                                         (find-if (lambda (sp)
                                                    (and (equalp (pvs-old-txid sp) (shrink-proof-old-txid proof))
                                                         (equalp (pvs-digest sp) digest)
                                                         (auth= (pvs-auth sp) (shrink-proof-auth proof))))
                                                  (pvb-shrink-proofs preverified))))
                            (err (if cached
                                     (and (pvs-error cached)
                                          (chain-error-of (invalid-tx "~a" (pvs-error cached))))
                                     (chain-error-of (verify-single-auth (shrink-proof-auth proof) digest)))))
                       (when err
                         (setf (gethash (shrink-proof-old-txid proof) failed) t)
                         (unless first-sig-err (setf first-sig-err err)))))
            (when first-sig-err (fail-recording first-sig-err failed))
            (check-mempool-sig-hints tx)
            (let ((pv (and (pv-matches-p pv-tx new-wid spent) pv-tx)))
              (unless pv (mempool-verify-sigs tx spent))
              (unless (and pv (pv-multisig-curves-checked pv))
                (check-mempool-multisig-pubkeys tx)))
            ;; 5. replace atomically
            (dolist (old-id conflicted-ids)
              (when (remove-mempool-entry cs old-id)
                (record-rbf-superseded cs old-id)))
            (dolist (v to-evict) (remove-mempool-entry cs v))
            (insert-mempool-entry cs new-id tx (plan-fee plan) (plan-size plan) spent now)
            (values new-id (plan-fee plan) conflicted-ids)))))))

;;; --- incoming double-spend proofs (chain.rs add_dsproof_preverified) --------

(defun dsproof-precheck (cs proof)
  "Shared head of preflight_dsproof / add_dsproof: :known, :irrelevant or :check."
  (let* ((op (dsproof-outpoint proof))
         (ctx (dsproof-conflicting-tx proof))
         (key (outpoint-key op)))
    (when (nth-value 1 (gethash key (chain-dsproofs cs))) (return-from dsproof-precheck :known))
    (when (> (tx-size ctx) +max-tx-size+) (invalid-tx "dsproof tx exceeds max size"))
    (let ((conflicting-id (txid ctx)))
      (when (equalp conflicting-id (dsproof-original-txid proof))
        (invalid-tx "dsproof conflicting_tx has same txid as original"))
      (unless (member key (tx-inputs ctx) :key #'outpoint-key)
        (invalid-tx "dsproof conflicting_tx does not spend declared outpoint"))
      (unless (chain-get-utxo cs op) (return-from dsproof-precheck :irrelevant))
      (let ((mem-txid (gethash key (chain-mempool-spent cs))))
        (cond ((null mem-txid) :irrelevant)
              ((or (not (equalp mem-txid (dsproof-original-txid proof)))
                   (equalp mem-txid conflicting-id))
               :irrelevant)
              ((gethash conflicting-id (chain-rbf-superseded cs)) :irrelevant)
              (t :check))))))

(defun mempool-preflight-dsproof (cs proof)
  "Spent UTXOs needing off-lock verification, or NIL if known/irrelevant."
  (when (eq (dsproof-precheck cs proof) :check)
    (let* ((ctx (dsproof-conflicting-tx proof))
           (spent (nth-value 1 (check-against-utxos cs ctx (1+ (chain-height cs))))))
      (check-mempool-sig-hints ctx)
      spent)))

(defun mempool-add-dsproof (cs proof &key preverified)
  "Validate and store an incoming 0-conf double-spend proof. T if newly stored (relay
it), NIL if already known or no longer relevant; signals on invalid proofs."
  (when (eq (dsproof-precheck cs proof) :check)
    (let* ((ctx (dsproof-conflicting-tx proof))
           (spent (nth-value 1 (check-against-utxos cs ctx (1+ (chain-height cs))))))
      (check-mempool-sig-hints ctx)
      (unless (pv-matches-p preverified (wtxid ctx) spent)
        (mempool-verify-sigs ctx spent))
      (record-dsproof cs proof spent nil))))

;;; --- block connection (chain.rs add_block tail, prune_mempool) --------------

(defun prune-mempool (cs now)
  "Drop expired, conflicting and no-longer-valid entries after the tip moved, and
stale double-spend proofs."
  (let* ((next-height (1+ (chain-height cs)))
         (ttl (mempool-ttl cs))
         (entries (mempool-entries cs)))
    (clrhash (chain-mempool cs))
    (clrhash (chain-mempool-spent cs))
    (setf (chain-mempool-bytes cs) 0)
    (dolist (e entries)
      (let ((tx (mempool-entry-tx e)))
        (unless (or (>= (- now (mempool-entry-received-at e)) ttl)
                    (some (lambda (op) (gethash (outpoint-key op) (chain-mempool-spent cs))) (tx-inputs tx))
                    (not (mempool-entry-still-valid-p cs e next-height)))
          (dolist (op (tx-inputs tx))
            (setf (gethash (outpoint-key op) (chain-mempool-spent cs)) (mempool-entry-txid e)))
          (setf (chain-mempool-bytes cs) (sat+ (chain-mempool-bytes cs) (mempool-entry-size e)))
          (setf (gethash (mempool-entry-txid e) (chain-mempool cs)) e))))
    (when (chain-reorg-requeued-txs cs)
      (setf (chain-reorg-requeued-txs cs)
            (remove-if-not (lambda (tx) (mempool-contains-p cs (txid tx))) (chain-reorg-requeued-txs cs))))
    (let ((table (chain-dsproofs cs)))
      (when (plusp (hash-table-count table))
        (let ((drop '()))
          (maphash (lambda (k stored)
                     (unless (tx-inputs-match-recorded cs (tx-inputs (dsproof-conflicting-tx (car stored)))
                                                       (cdr stored) next-height)
                       (push k drop)))
                   table)
          (when drop
            (dolist (k drop) (remhash k table))
            (fifo-replace (chain-dsproof-order cs)
                          (remove-if-not (lambda (k) (nth-value 1 (gethash k table)))
                                         (fifo-list (chain-dsproof-order cs))))))))))

(defun mempool-after-connect (cs confirmed disconnected)
  "add-block's mempool upkeep once a block became the tip: queue CONFIRMED txids,
prune, then resubmit DISCONNECTED txs. Returns the re-admitted transactions."
  (let ((q (chain-newly-confirmed-txids cs)) (now (now-unix)) (requeued '()))
    (dolist (id confirmed)
      (when (>= (fifo-count q) +max-confirmed-txids-queue+)
        (loop repeat (floor +max-confirmed-txids-queue+ 2) do (fifo-pop q)))
      (fifo-push q id))
    (prune-mempool cs now)
    (dolist (tx disconnected)
      (let ((was-absent (not (mempool-contains-p cs (txid tx)))))
        (when (and (handler-case (progn (mempool-add cs tx :now now) t)
                     (error () nil))
                   was-absent
                   (< (length (chain-reorg-requeued-txs cs)) +max-reorg-requeued-txs+))
          (push tx (chain-reorg-requeued-txs cs))
          (push tx requeued))))
    (nreverse requeued)))

;;; --- block templates (chain.rs build_block_template_with_time) --------------

(defun template-timestamp-wait-secs (cs &key now)
  "Seconds until MTP+1 is within now + MAX_FUTURE_BLOCK_TIME (0 = mine now)."
  (let ((min-ts (1+ (median-time-past-at cs (chain-tip-hash cs))))
        (max-allowed (+ (or now (now-unix)) +max-future-block-time+)))
    (max 0 (- min-ts max-allowed))))

(defun build-block-template (cs reward-address-hash &key now (reward-version +addr-version-v1+))
  "Candidate block on the tip packing mempool txs by descending fee per byte (ties by
ascending txid) under MAX_BLOCK_SIZE, coinbase paying reward + fees to
REWARD-ADDRESS-HASH, timestamp max(now, MTP+1), nonce 0.
(values block randomx-seed next-height)."
  (let ((min-ts (1+ (median-time-past-at cs (chain-tip-hash cs)))))
    (build-block-template-with-time cs reward-version reward-address-hash (max (or now (now-unix)) min-ts))))

(defun try-build-block-template (cs reward-address-hash &key now (reward-version +addr-version-v1+))
  "build-block-template, but signal :bad-timestamp when MTP+1 > now + MAX_FUTURE_BLOCK_TIME."
  (let* ((now (or now (now-unix)))
         (min-ts (1+ (median-time-past-at cs (chain-tip-hash cs))))
         (max-allowed (+ now +max-future-block-time+)))
    (when (> min-ts max-allowed)
      (chain-fail :bad-timestamp
                  "minimum valid block timestamp ~d (MTP+1) exceeds local max future timestamp ~d (wait ~ds)"
                  min-ts max-allowed (- min-ts max-allowed)))
    (build-block-template-with-time cs reward-version reward-address-hash (max now min-ts))))

(defun build-block-template-with-time (cs reward-version reward-hash timestamp)
  (let* ((params (chain-params cs))
         (parent (chain-tip-hash cs))
         (next-height (1+ (chain-height cs)))
         (bits (next-target-bits params (recent-headers-ending-at cs parent (1+ +lwma-window+))))
         (seed (randomx-seed-for cs next-height parent))
         (candidates (sort (mempool-entries cs)
                           (lambda (a b)
                             (let ((ra (* (mempool-entry-fee a) (max (mempool-entry-size b) 1)))
                                   (rb (* (mempool-entry-fee b) (max (mempool-entry-size a) 1))))
                               (if (/= ra rb)
                                   (> ra rb)
                                   (bytes< (mempool-entry-txid a) (mempool-entry-txid b)))))))
         (used (make-hash-table))
         (selected '())
         (total-fees 0)
         ;; header (85 B) + tx count varint + coinbase allowance
         (running (+ +header-len+ 128)))
    (dolist (e candidates)
      (let ((tx (mempool-entry-tx e)))
        (unless (or (> (+ running (mempool-entry-size e)) +max-block-size+)
                    (some (lambda (op) (gethash (outpoint-key op) used)) (tx-inputs tx))
                    (not (mempool-entry-still-valid-p cs e next-height)))
          (let ((new-total (+ total-fees (mempool-entry-fee e))))
            (unless (or (> new-total +u64-max+) (> (+ +block-reward+ new-total) +u64-max+))
              (dolist (op (tx-inputs tx)) (setf (gethash (outpoint-key op) used) t))
              (incf running (mempool-entry-size e))
              (setf total-fees new-total)
              (push tx selected))))))
    (let* ((coinbase (make-instance 'transaction
                                    :coinbase-height next-height
                                    :outputs (list (make-instance 'output :addr-version reward-version
                                                                          :addr-hash reward-hash
                                                                          :amount (+ +block-reward+ total-fees)))))
           (txs (cons coinbase (nreverse selected)))
           (header (make-instance 'block-header :version +block-version+ :prev-hash parent
                                                :merkle-root (compute-merkle-root txs)
                                                :timestamp timestamp :target-bits bits :nonce 0)))
      (values (make-instance 'scruple-block :header header :transactions txs) seed next-height))))
