;;;; Chain-state behaviour on devnet with PoW checks off: forks, fork choice by
;;;; cumulative work, reorgs (UTXO set always equal to a from-scratch rebuild of
;;;; the active chain), header-only entries, invalid blocks and their
;;;; descendants, and the coinbase/merkle/duplicate rules.
;;;;   sbcl --script test/chain-state.lisp

(require :asdf)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (push root asdf:*central-registry*)
  (push (merge-pathnames "../natrium/" root) asdf:*central-registry*))
(asdf:load-system "apothecary")

(defpackage #:apothecary.chain-test (:use #:cl #:apothecary.consensus #:apothecary.chain))
(in-package #:apothecary.chain-test)

(defvar *pass* 0)
(defvar *fails* 0)
(defun check (what ok)
  (if ok (incf *pass*) (progn (incf *fails*) (format t "FAIL ~a~%" what)))
  ok)

(defmacro signals-kind (kind form)
  `(handler-case (progn ,form nil)
     (chain-error (e) (eq (chain-error-kind e) ,kind))))

(defparameter *p* *devnet*)
(setf *check-pow* nil)

(defun addr (n) (let ((v (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
                  (setf (aref v 31) n) v))

(defun coinbase (height &key (amount +block-reward+) (to 1) (outputs nil))
  (make-instance 'transaction :coinbase-height height
                 :outputs (or outputs
                              (list (make-instance 'output :addr-version 1 :addr-hash (addr to) :amount amount)))))

(defun recent (cs parent-hash n)
  (loop with out = '() with h = parent-hash
        repeat n
        do (let ((e (chain-entry cs h)))
             (unless e (return out))
             (push (entry-header e) out)
             (when (zerop (entry-height e)) (return out))
             (setf h (header-prev-hash (entry-header e))))
        finally (return out)))

(defun make-child (cs parent-hash &key (dt 300) txs (tag 0) (bits nil))
  "A block on PARENT-HASH whose header satisfies MTP and LWMA."
  (let* ((pe (chain-entry cs parent-hash))
         (height (1+ (entry-height pe)))
         (txs (or txs (list (coinbase height :to tag))))
         (bits (or bits (next-target-bits *p* (recent cs parent-hash 61)))))
    (make-instance 'scruple-block
                   :header (make-instance 'block-header :version 1 :prev-hash parent-hash
                                                        :merkle-root (compute-merkle-root txs)
                                                        :timestamp (+ (header-timestamp (entry-header pe)) dt)
                                                        :target-bits bits :nonce tag)
                   :transactions txs)))

(defun hash-of (b) (block-hash (block-header-of b)))

(defun extend (cs parent-hash n &key (tag 0) (dt 300))
  "Add N blocks on PARENT-HASH; return the list of their hashes."
  (loop repeat n
        collect (let ((b (make-child cs parent-hash :tag tag :dt dt)))
                  (add-block cs b)
                  (setf parent-hash (hash-of b)))))

(defun utxo-snapshot (table)
  (sort (loop for k being the hash-keys of table using (hash-value u)
              collect (list k (hex-string (utxo-txid u)) (output-amount (utxo-output u)) (utxo-coinbase-p u)))
        #'< :key #'first))

(defun rebuilt-utxos (cs)
  "Replay CS's active chain into a fresh chain state and return its UTXO snapshot."
  (let ((fresh (make-chain-state *p*)))
    (loop for h from 1 to (chain-height cs)
          do (add-block fresh (chain-block-at-height cs h)))
    (utxo-snapshot (chain-utxos fresh))))

(defun consistent-p (cs) (equal (utxo-snapshot (chain-utxos cs)) (rebuilt-utxos cs)))

(let ((*now-function* (constantly 4000000000)))
  ;; linear growth
  (let* ((cs (make-chain-state *p*))
         (g (chain-genesis-hash cs))
         (a (extend cs g 5 :tag 1)))
    (check "height 5" (= (chain-height cs) 5))
    (check "tip is a5" (equalp (chain-tip-hash cs) (car (last a))))
    (check "5 coinbase utxos (genesis burn output is not a UTXO)" (= (chain-utxo-count cs) 5))
    (check "consistent after linear" (consistent-p cs))
    (check "duplicate block" (signals-kind :duplicate-block (add-block cs (chain-get-block cs (third a)))))
    ;; a shorter side branch does not move the tip
    (let ((b (extend cs (second a) 2 :tag 2)))
      (check "side branch not tip" (equalp (chain-tip-hash cs) (car (last a))))
      (check "side bodies stored" (every (lambda (h) (chain-has-block-p cs h)) b))
      (check "consistent with side branch" (consistent-p cs))
      ;; extend the side branch past the main chain: reorg
      (let ((b2 (extend cs (car (last b)) 3 :tag 2)))
        (check "reorg to b" (equalp (chain-tip-hash cs) (car (last b2))))
        (check "reorg height 7" (= (chain-height cs) 7))
        (check "active chain follows b" (equalp (chain-hash-at-height cs 3) (first b)))
        (check "consistent after reorg" (consistent-p cs))
        ;; and back again
        (let ((a2 (extend cs (car (last a)) 3 :tag 3)))
          (check "reorg back to a" (equalp (chain-tip-hash cs) (car (last a2))))
          (check "height 8" (= (chain-height cs) 8))
          (check "consistent after second reorg" (consistent-p cs))))))

  ;; equal work does not reorg; block rules
  (let* ((cs (make-chain-state *p*))
         (g (chain-genesis-hash cs))
         (a (extend cs g 3 :tag 1))
         (b (extend cs (first a) 2 :tag 2)))
    (check "equal work keeps first-seen tip" (equalp (chain-tip-hash cs) (car (last a))))
    (check "side branch has 2" (= 2 (length b)))
    (let ((tip (chain-tip-hash cs)))
      (check "bad coinbase height"
             (signals-kind :bad-coinbase
                           (add-block cs (make-child cs tip :txs (list (coinbase 99 :to 5))))))
      (check "coinbase over reward"
             (signals-kind :bad-coinbase
                           (add-block cs (make-child cs tip :txs (list (coinbase 4 :amount (1+ +block-reward+)))))))
      (check "zero-amount output"
             (signals-kind :bad-coinbase
                           (add-block cs (make-child cs tip :txs (list (coinbase 4 :amount 0))))))
      (check "bad version"
             (signals-kind :bad-version
                           (let ((b (make-child cs tip :tag 7)))
                             (add-block cs (make-instance 'scruple-block
                                                          :header (let ((h (block-header-of b)))
                                                                    (make-instance 'block-header :version 2
                                                                                   :prev-hash (header-prev-hash h)
                                                                                   :merkle-root (header-merkle-root h)
                                                                                   :timestamp (header-timestamp h)
                                                                                   :target-bits (header-target-bits h)
                                                                                   :nonce 7))
                                                          :transactions (block-transactions b))))))
      (check "bad target bits"
             (signals-kind :bad-target-bits (add-block cs (make-child cs tip :tag 8 :bits #x1f00ffff))))
      (check "timestamp at MTP"
             (signals-kind :bad-timestamp (add-block cs (make-child cs tip :tag 9 :dt -300))))
      (check "merkle mismatch"
             (signals-kind :bad-merkle-root
                           (let ((b (make-child cs tip :tag 10)))
                             (add-block cs (make-instance 'scruple-block :header (block-header-of b)
                                                                         :transactions (list (coinbase 4 :to 11)))))))
      (check "unknown parent"
             (signals-kind :unknown-parent
                           (add-block cs (make-instance 'scruple-block
                                                        :header (make-instance 'block-header :version 1 :prev-hash (addr 77)
                                                                               :merkle-root (addr 0) :timestamp 1
                                                                               :target-bits 0 :nonce 0)
                                                        :transactions nil))))
      ;; an invalid body marks the header; descendants are refused
      (let ((bad (make-child cs tip :txs (list (coinbase 99 :to 12)))))
        (signals-kind :bad-coinbase (add-block cs bad))
        (check "re-adding invalid block refused" (signals-kind :invalid-block (add-block cs bad)))
        (check "header of invalid block refused" (signals-kind :invalid-block (add-header cs (block-header-of bad)))))
      (check "tip unchanged after rejects" (equalp (chain-tip-hash cs) tip))
      (check "consistent after rejects" (consistent-p cs))))

  ;; headers first, then bodies
  (let* ((src (make-chain-state *p*))
         (hashes (extend src (chain-genesis-hash src) 6 :tag 4))
         (cs (make-chain-state *p*)))
    (loop for h from 1 to 6 do (add-header cs (block-header-of (chain-block-at-height src h))))
    (check "header height 6" (= (chain-header-height cs) 6))
    (check "block height 0" (= (chain-height cs) 0))
    (check "6 missing" (= (length (missing-blocks-with-heights cs 100)) 6))
    (check "locator reaches genesis" (equalp (car (last (header-locator cs))) (chain-genesis-hash cs)))
    (check "headers after genesis"
           (= 6 (length (get-headers-after cs (list (chain-genesis-hash cs)) 2000))))
    (loop for h from 1 to 6 do (add-block cs (chain-block-at-height src h)))
    (check "synced to tip" (equalp (chain-tip-hash cs) (car (last hashes))))
    (check "no missing" (null (missing-blocks-with-heights cs 100)))
    (check "duplicate header" (signals-kind :duplicate-block (add-header cs (block-header-of (chain-block-at-height src 3)))))))


;;; store round trip
(let ((*now-function* (constantly 4000000000))
      (dir (format nil "/tmp/apothecary-store-test-~d/" (random 1000000 (make-random-state t)))))
  (unwind-protect
       (let (tip utxos active)
         (apothecary.store:with-store (st dir *p*)
           (let* ((cs (apothecary.store:store-chain st))
                  (g (chain-genesis-hash cs))
                  (a (loop with h = g repeat 4
                           collect (let ((b (make-child cs h :tag 1)))
                                     (apothecary.store:store-add-block st b)
                                     (setf h (hash-of b))))))
             (loop with h = (first a) repeat 2
                   do (let ((b (make-child cs h :tag 2)))
                        (apothecary.store:store-add-block st b)
                        (setf h (hash-of b))))
             (setf tip (chain-tip-hash cs) utxos (utxo-snapshot (chain-utxos cs))
                   active (loop for h from 0 to (chain-height cs) collect (chain-hash-at-height cs h)))))
         (apothecary.store:with-store (st dir *p*)
           (let ((cs (apothecary.store:store-chain st)))
             (check "store: 6 records replayed" (= 6 (apothecary.store:store-block-count st)))
             (check "store: same tip" (equalp tip (chain-tip-hash cs)))
             (check "store: same active chain"
                    (equalp active (loop for h from 0 to (chain-height cs) collect (chain-hash-at-height cs h))))
             (check "store: same utxos" (equal utxos (utxo-snapshot (chain-utxos cs))))
             (check "store: side branch kept" (= 7 (hash-table-count (apothecary.chain::chain-blocks cs))))))
         ;; tear the tail: append a partial record
         (with-open-file (s (merge-pathnames "blocks.dat" dir) :element-type '(unsigned-byte 8)
                                                              :direction :output :if-exists :append)
           (write-sequence (make-array 7 :element-type '(unsigned-byte 8) :initial-contents '(200 0 0 0 1 2 3)) s))
         (let ((warned nil))
           (handler-bind ((warning (lambda (w) (setf warned t) (muffle-warning w))))
             (apothecary.store:with-store (st dir *p*)
               (check "store: torn tail tolerated" (equalp tip (chain-tip-hash (apothecary.store:store-chain st))))))
           (check "store: torn tail warned" warned))
         (apothecary.store:with-store (st dir *p*)
           (check "store: clean after truncation" (= 6 (apothecary.store:store-block-count st)))))
    (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore)))

;;; snapshots and --prune (storage.rs pruning; chainstate.dat)
(defun addr-index-snapshot (cs)
  (sort (loop for a being the hash-keys of (apothecary.chain::chain-addr-utxos cs) using (hash-value set)
              collect (cons (hex-string a) (sort (loop for k being the hash-keys of set collect k) #'<)))
        #'string< :key #'car))

(let ((*now-function* (constantly 4000000000))
      (dir (format nil "/tmp/apothecary-prune-test-~d/" (random 1000000 (make-random-state t))))
      (ref (make-chain-state *p*)))
  (flet ((feed (st b) (apothecary.store:store-add-block st b) (add-block ref b))
         (records () (with-open-file (s (merge-pathnames "blocks.dat" dir) :element-type '(unsigned-byte 8))
                       (let ((n 0) (len (make-array 4 :element-type '(unsigned-byte 8))))
                         (loop while (= 4 (read-sequence len s))
                               do (incf n) (file-position s (+ (file-position s) (loop for i below 4 sum (ash (aref len i) (* 8 i))))))
                         n))))
    (unwind-protect
         (let (tip)
           (let ((st (apothecary.store:open-store dir *p* :prune 5)))
             (let* ((cs (apothecary.store:store-chain st)) (h (chain-genesis-hash cs)) (hashes '()))
               (loop for i from 1 to 30
                     do (let ((b (make-child cs h :tag (mod i 7))))
                          (feed st b) (setf h (hash-of b)) (push h hashes)))
               (setf hashes (nreverse hashes))
               (check "prune: pruned_below = tip - keep + 1" (= 26 (chain-pruned-below cs)))
               (check "prune: old body gone" (and (null (chain-block-at-height cs 10)) (not (chain-has-block-p cs (nth 9 hashes)))))
               (check "prune: kept bodies" (loop for x from 26 to 30 always (chain-block-at-height cs x)))
               (check "prune: genesis kept" (chain-block-at-height cs 0))
               (check "prune: headers kept" (chain-entry cs (nth 9 hashes)))
               (check "prune: undo logs only for kept (+ genesis's empty one)" (= 6 (hash-table-count (apothecary.chain::chain-undos cs))))
               (check "prune: utxos match unpruned" (equal (utxo-snapshot (chain-utxos cs)) (utxo-snapshot (chain-utxos ref))))
               (check "prune: deep reorg refused"
                      (signals-kind :pruned-reorg (add-block cs (make-child cs (nth 19 hashes) :tag 9))))
               (setf tip (chain-tip-hash cs)))
             (apothecary.store:close-store st))
           (check "prune: blocks.dat compacted to kept bodies" (= 5 (records)))
           ;; reopen from the snapshot
           (let ((st (apothecary.store:open-store dir *p* :prune 5)))
             (let ((cs (apothecary.store:store-chain st)))
               (check "snapshot: same tip" (equalp tip (chain-tip-hash cs)))
               (check "snapshot: pruned_below restored" (= 26 (chain-pruned-below cs)))
               (check "snapshot: utxos" (equal (utxo-snapshot (chain-utxos cs)) (utxo-snapshot (chain-utxos ref))))
               (check "snapshot: address index" (equal (addr-index-snapshot cs) (addr-index-snapshot ref)))
               (check "snapshot: seen addresses" (= (hash-table-count (apothecary.chain::chain-seen-addrs cs))
                                                    (hash-table-count (apothecary.chain::chain-seen-addrs ref))))
               (check "snapshot: best header" (equalp (chain-best-header-hash cs) (chain-best-header-hash ref)))
               (check "snapshot: kept bodies attached" (loop for x from 26 to 30 always (chain-block-at-height cs x)))
               ;; a shallow reorg needs the restored undo logs
               (let ((h (chain-hash-at-height cs 28)))
                 (loop repeat 3 do (let ((b (make-child cs h :tag 11))) (feed st b) (setf h (hash-of b))))
                 (check "snapshot: reorg onto side branch" (equalp h (chain-tip-hash cs)))
                 (check "snapshot: reorg utxos match unpruned"
                        (equal (utxo-snapshot (chain-utxos cs)) (utxo-snapshot (chain-utxos ref))))
                 (check "snapshot: address index after reorg" (equal (addr-index-snapshot cs) (addr-index-snapshot ref)))
                 ;; periodic snapshot after +snapshot-interval+ more tip blocks
                 (loop repeat apothecary.store:+snapshot-interval+
                       do (let ((b (make-child cs h :tag 3))) (feed st b) (setf h (hash-of b))))
                 (check "snapshot: periodic write" (>= (apothecary.store::store-snapshot-height st) (+ 30 apothecary.store:+snapshot-interval+)))
                 (setf tip h)))
             (apothecary.store:close-store st))
           (let ((st (apothecary.store:open-store dir *p* :prune 5)))
             (let ((cs (apothecary.store:store-chain st)))
               (check "snapshot: second reopen tip" (equalp tip (chain-tip-hash cs)))
               (check "snapshot: second reopen utxos" (equal (utxo-snapshot (chain-utxos cs)) (utxo-snapshot (chain-utxos ref))))
               (check "snapshot: pruned_below advanced" (= (chain-pruned-below cs) (- (chain-height cs) 4))))
             (apothecary.store:close-store st))
           ;; a corrupted snapshot is refused loudly, not silently replaced
           (with-open-file (s (merge-pathnames "chainstate.dat" dir) :element-type '(unsigned-byte 8)
                                                                     :direction :io :if-exists :overwrite)
             (file-position s 100) (write-byte (logxor 1 (progn (file-position s 100) (read-byte s))) s))
           (check "snapshot: checksum mismatch refused"
                  (handler-case (progn (apothecary.store:open-store dir *p* :prune 5) nil) (error () t))))
      (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore))))

(format t "chain-state: ~d passed, ~d failed~%" *pass* *fails*)
(uiop:quit (if (zerop *fails*) 0 1))
