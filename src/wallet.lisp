;;;; The Scruple wallet (the reference's wallet.rs): HD SQIsign wallets on BIP-39
;;;; seeds, the wallet.json file (plaintext or Argon2id + ChaCha20-Poly1305
;;;; envelopes, exactly as serde writes them), the sidecar file lock, pending-spend
;;;; tracking and reconciliation, labels and frozen coins, and transaction building
;;;; (coin selection, fees, change, FSS-RBF bumps).
;;;;
;;;; Key generation and signing are SQIsign (natrium.sqisign).  They are reached
;;;; through KEYGEN-FROM-SEED and SIGN-MESSAGE below, which fail loudly when natrium
;;;; does not provide them yet, so everything else works without them.
;;;;
;;;; Rust HashSet / HashMap fields serialize in random order there; here they are
;;;; written sorted (OutPoints by (height, tx_index, out_index), map keys as
;;;; strings).  Either order loads in both.

(defpackage #:apothecary.wallet
  (:use #:cl #:apothecary.consensus #:apothecary.chain #:apothecary.bip39)
  (:import-from #:apothecary.rpc #:hex #:hex-decode #:rust-trim)
  (:export
   ;; errors
   #:wallet-error #:wallet-error-text #:wallet-error-kind #:wallet-fail
   ;; SQIsign indirection
   #:keygen-from-seed #:sign-message #:keygen-available-p #:signing-available-p
   ;; model
   #:wallet #:make-wallet #:key-record #:tx-history-entry
   #:wallet-master-seed-hex #:wallet-mnemonic-entropy-hex #:wallet-next-index
   #:wallet-next-receive-index #:wallet-next-change-index #:wallet-keys #:wallet-pending-spent
   #:wallet-tx-history #:wallet-frozen-outpoints #:wallet-labels #:wallet-pending-tx-raw
   #:wallet-tx-statuses #:wallet-multisig-vaults
   #:key-index #:key-address #:key-addr-hash-hex #:key-pubkey-hex #:key-secret-key-hex
   #:key-addr-hash #:key-pubkey-bytes #:key-secret-key-bytes #:key-change-p
   #:entry-txid-hex #:entry-direction #:entry-recipient-address #:entry-amount #:entry-fee
   #:entry-timestamp #:entry-confirmed #:entry-spent-outpoints
   ;; addresses
   #:derive-child-seed #:format-address #:format-address-bech32m
   ;; wallet operations
   #:wallet-hd-p #:create-from-entropy-32 #:create-new #:from-mnemonic #:recovery-mnemonic
   #:derive-key-at #:try-next-receive-address #:try-next-change-address
   #:try-next-unused-receive-address #:try-next-unused-change-address
   #:rescan-with-seen-query #:address-hashes #:record-pending-tx-with-label #:record-rbf-bump
   #:reconcile-with-utxos #:clear-pending-spent #:freeze-outpoint #:unfreeze-outpoint #:frozen-p
   #:set-label #:get-label #:remove-label #:available-balance #:pending-p
   ;; files
   #:load-wallet #:save-wallet #:save-wallet-encrypted #:save-with-passphrase
   #:encrypted-file-p #:acquire-wallet-lock #:release-wallet-lock #:with-wallet-lock
   #:wallet-to-json-string
   ;; BYOE entropy
   #:estimate-dice-entropy-bits #:estimate-coin-entropy-bits #:entropy-from-dice-rolls
   #:entropy-from-coin-flips #:entropy-from-hex #:entropy-from-text
   ;; transactions
   #:tx-preview #:preview-exact-bytes #:preview-fee #:preview-send-amount #:preview-change-amount
   #:preview-change-absorbed-as-fee #:preview-input-count #:preview-output-count #:preview-effective-fee-rate
   #:select-coins-for-fee-rate #:select-max-fitting-coins #:preview-coin-control-tx
   #:build-and-sign-tx-coin-control #:build-and-sign-multi-recipient-tx #:build-fee-bump-tx
   #:exact-v1-tx-bytes #:*unsigned-hook*
   ;; constants
   #:+default-gap-limit+ #:+max-unused-skip+ #:+dust-floor+ #:+min-relay-fee-per-byte+
   ;; multisig (multisig.lisp)
   #:+default-vault-pool-size+ #:+default-backup-reserve-total+ #:+max-vault-pool-size+
   #:+default-vault-gap-limit+ #:+vault-backup-format-v1+
   #:base64url-encode #:base64url-decode-strict #:sanitize-label #:vault-security-code #:role-display-name
   #:derive-multisig-child-seed #:derive-multisig-keypair #:derive-multisig-pubkey #:derive-multisig-pubkey-pool
   #:*keygen-threads*
   #:multisig-descriptor #:make-multisig-descriptor #:descriptor-from-hex #:descriptor-threshold
   #:descriptor-pubkeys #:descriptor-validate #:descriptor-addr-hash #:descriptor-address
   #:descriptor-auth-encoded-len
   #:pack-pubkey-pool-b64 #:unpack-pubkey-pool-b64
   #:multisig-cosigner #:cosigner-label #:cosigner-role #:cosigner-pubkey-hex #:cosigner-pubkey-pool-b64
   #:cosigner-backup-reserve-b64 #:cosigner-pubkey-bytes #:cosigner-pubkey-pool #:cosigner-backup-reserve
   #:cosigner-pool-size #:cosigner-reserve-size #:cosigner-pubkey-at
   #:multisig-vault #:vault-id #:vault-name #:vault-threshold #:vault-cosigners #:vault-created-at
   #:vault-account #:vault-next-receive-index #:vault-next-change-index
   #:make-vault #:make-vault-with-pools #:validate-vault #:vault-json #:vault-pool-size #:vault-rotating-p
   #:vault-backup-reserve-size #:vault-descriptor #:vault-descriptor-at #:vault-addr-hash #:vault-addr-hash-at
   #:vault-address-bech32m-at #:vault-address-legacy-at #:vault-security-code-for #:vault-scan-window-end
   #:vault-all-descriptors-up-to #:vault-next-unused-receive-index #:vault-next-unused-change-index
   #:vault-find-address-index #:vault-extend-pool
   #:wallet-derive-multisig-pubkey-pool #:ensure-primary-cosigner-key #:upsert-multisig-vault
   #:remove-multisig-vault
   #:compute-vault-backup-checksum #:vault-backup-config #:vault-backup-from-vault #:vault-backup-json-string
   #:vault-backup-from-json #:vault-backup-validated-vault #:save-vault-backup #:load-vault-backup
   #:backup-format #:backup-network #:backup-vault #:backup-security-code #:backup-checksum-hex
   #:recover-vault-from-mnemonics
   #:partial-sig #:psig-addr-hash-hex #:psig-pubkey-hex #:psig-sig-hex
   #:partial-tx #:ptx-spent-inputs #:ptx-outputs #:ptx-descriptors #:ptx-signatures #:ptx-inputs
   #:ptx-spent-utxos #:ptx-unsigned-tx #:ptx-txid #:ptx-validate #:ptx-sighash #:new-partial-tx
   #:propose-partial-tx #:propose-with-fee-rate #:propose-multi-with-fee-rate
   #:ptx-sign-with-wallet #:ptx-sign-with-ephemeral-mnemonic #:ptx-merge-signatures
   #:ptx-signature-progress #:ptx-finalize #:save-partial-tx #:load-partial-tx #:partial-tx-from-json
   #:partial-tx-json #:json-string))

(in-package #:apothecary.wallet)

;; defined in multisig.lisp, which builds on this file
(declaim (ftype function alist->vault vault-json validate-vault))

(deftype octets () '(simple-array (unsigned-byte 8) (*)))
(defun make-octets (n) (make-array n :element-type '(unsigned-byte 8) :initial-element 0))
(defun utf8 (s) (sb-ext:string-to-octets s :external-format :utf-8))

(defconstant +wallet-format-version+ 1)
(defconstant +default-gap-limit+ 20)
(defconstant +max-unused-skip+ 1000)
(defconstant +u32-max+ #xFFFFFFFF)
(defconstant +u64-max+ (1- (expt 2 64)))
(defconstant +argon2-m-cost+ 19456)
(defconstant +argon2-t-cost+ 2)
(defconstant +argon2-p-cost+ 1)
(defconstant +max-argon2-m-cost+ 1048576)
(defconstant +max-argon2-t-cost+ 100)
(defconstant +max-argon2-p-cost+ 16)
(defconstant +salt-len+ 16)
(defconstant +nonce-len+ 12)
(defconstant +min-dice-rolls-pure+ 99)
(defconstant +min-coin-flips-pure+ 256)

;;; --- errors: WalletError's Display texts --------------------------------------------

(define-condition wallet-error (error)
  ((kind :initarg :kind :initform :msg :reader wallet-error-kind)
   (text :initarg :text :reader wallet-error-text))
  (:report (lambda (c s) (write-string (wallet-error-text c) s))))

(defun wallet-error (kind fmt &rest args)
  "Signal a WalletError variant KIND with its Display text."
  (let ((detail (apply #'format nil fmt args)))
    (error 'wallet-error
           :kind kind
           :text (ecase kind
                   (:io (format nil "wallet I/O error: ~a" detail))
                   (:json (format nil "wallet JSON error: ~a" detail))
                   (:crypto (format nil "crypto error: ~a" detail))
                   (:invalid-mnemonic (format nil "invalid BIP-39 mnemonic: ~a" detail))
                   (:requires-passphrase "wallet is encrypted; passphrase required")
                   (:decryption-failed "decryption failed (wrong passphrase or corrupted wallet file)")
                   (:encryption-failed (format nil "encryption error: ~a" detail))
                   (:locked (format nil "wallet file ~a is already open in another process (close scruple-gui or the other scruple process first)" detail))
                   (:msg (format nil "wallet error: ~a" detail))
                   ;; not a WalletError: SQIsign keygen/signing missing from natrium
                   (:unavailable detail)))))

(defun wallet-fail (fmt &rest args)
  "WalletError::Msg."
  (apply #'wallet-error :msg fmt args))

(defun io-error-text (errno)
  "std::io::Error's Display for an OS error."
  (format nil "~a (os error ~d)" (sb-int:strerror errno) errno))

(defmacro with-io-errors (&body body)
  "Run BODY, turning OS errors into WalletError::Io."
  `(handler-case (progn ,@body)
     (sb-posix:syscall-error (e)
       (wallet-error :io "~a" (io-error-text (sb-posix:syscall-errno e))))
     (file-error (e) (wallet-error :io "~a" e))))

;;; --- SQIsign: key generation and signing (natrium.sqisign) ------------------------

(defun natrium-fn (name)
  (let* ((pkg (find-package "NATRIUM.SQISIGN"))
         (sym (and pkg (find-symbol name pkg))))
    (and sym (fboundp sym) (symbol-function sym))))

(defun keygen-available-p () (and (natrium-fn "SQISIGN-KEYGEN-FROM-SEED") t))
(defun signing-available-p () (and (natrium-fn "SQISIGN-SIGN") t))

(defun keygen-from-seed (seed32)
  "crypto.rs generate_keypair_from_seed: ChaCha20Rng::from_seed(SEED32) feeding
sqisign_rs::generate.  (values pk-83 sk-bytes)."
  (let ((f (natrium-fn "SQISIGN-KEYGEN-FROM-SEED")))
    (unless f
      (wallet-error :unavailable "SQIsign key generation is not available yet (natrium.sqisign:sqisign-keygen-from-seed is not in this natrium); deriving new wallet addresses needs it"))
    (multiple-value-bind (pk sk) (funcall f (coerce seed32 'octets))
      (unless (= (length pk) +pk-len+) (error "SQIsign keygen returned a ~d-byte public key" (length pk)))
      (values (coerce pk 'octets) (coerce sk 'octets)))))

(defun generate-keypair ()
  "crypto.rs generate_keypair (legacy non-HD wallets): a keypair from fresh OS randomness."
  (keygen-from-seed (natrium:random-bytes 32)))

(defconstant +max-sign-attempts+ 4)

(defun sign-message (sk-bytes msg)
  "crypto.rs sign_message: a 176-byte compressed SQIsign signature over MSG, retrying
the rare internal rejections up to 4 times."
  (let ((f (natrium-fn "SQISIGN-SIGN")))
    (unless f
      (wallet-error :unavailable "SQIsign signing is not available yet (natrium.sqisign:sqisign-sign is not in this natrium); signing transactions needs it"))
    (dotimes (i +max-sign-attempts+)
      (let ((sig (ignore-errors (funcall f (coerce sk-bytes 'octets) (coerce msg 'octets)))))
        (when (and sig (= (length sig) +sig-len+))
          (return-from sign-message (coerce sig 'octets)))))
    (wallet-error :crypto "signing failed")))

;;; --- addresses (crypto.rs) -----------------------------------------------------------

(defun derive-child-seed (master-seed index)
  "BLAKE3(\"scruple-hd-v1\" || master_seed[64] || index_u32_le)."
  (let ((le (make-octets 4)))
    (dotimes (i 4) (setf (aref le i) (ldb (byte 8 (* 8 i)) index)))
    (hash-domain "scruple-hd-v1" master-seed le)))

(defun format-address (version hash)
  "Legacy `xsl<version>:<64-hex>`."
  (format nil "xsl~d:~a" version (hex hash)))

(defun bech32m-checksum (hrp data)
  (let* ((values (append (apothecary.rpc::bech32-hrp-expand hrp) data (list 0 0 0 0 0 0)))
         (polymod (logxor (apothecary.rpc::bech32-polymod values) #x2bc830a3)))
    (loop for i below 6 collect (ldb (byte 5 (* 5 (- 5 i))) polymod))))

(defun format-address-bech32m (network version hash)
  "format_address_bech32m: network-scoped HRP, version word, 5-bit hash words, checksum."
  (let* ((hrp (apothecary.rpc::network-hrp network))
         (data (cons (logand version 31) (apothecary.rpc::convert-bits (coerce hash 'list) 8 5 t))))
    (with-output-to-string (s)
      (write-string hrp s)
      (write-char #\1 s)
      (dolist (d (append data (bech32m-checksum hrp data)))
        (write-char (char apothecary.rpc::+bech32-charset+ d) s)))))

(defun parse-address (s)
  "crypto.rs parse_address: (values version hash) or (values NIL message)."
  (let ((trimmed (rust-trim s)))
    (if (find #\: trimmed)
        (apothecary.rpc::parse-legacy-hex-address trimmed)
        (multiple-value-bind (net v h) (apothecary.rpc::parse-bech32m-address trimmed)
          (if net (values v h) (values nil v))))))

;;; --- JSON in: serde_json's typed deserialization -------------------------------------
;;; Wallet files are read the way serde-derived structs read them: unknown fields
;;; ignored, duplicate fields and missing required fields rejected, integer ranges
;;; checked, with serde_json's messages and positions.  Built on rpc.lisp's port of
;;; serde_json's parser.  Types: :u32 :u64 :bool :string :value, (:option T),
;;; (:vec T), (:set T), (:map) string->string, (:struct NAME), (:enum NAME VARIANTS),
;;; :ordered-value (a Value keeping object key order, for data passed through).

(defmacro with-jp-fix ((p) &body body) `(apothecary.rpc::with-fix (,p) ,@body))

(defun de-uint (p max expected)
  (with-jp-fix (p)
    (let ((b (apothecary.rpc::parse-ws p)))
      (flet ((check (n)
               (cond ((floatp n)
                      (apothecary.rpc::jcustom
                       (format nil "invalid type: ~a, expected ~a" (apothecary.rpc::describe-number n) expected)))
                     ((<= 0 n max) n)
                     (t (apothecary.rpc::jcustom
                         (format nil "invalid value: integer `~d`, expected ~a" n expected))))))
        (cond ((null b) (apothecary.rpc::jpeek-err p "EOF while parsing a value"))
              ((= b 45) (apothecary.rpc::jeat p) (check (apothecary.rpc::parse-integer* p nil)))
              ((<= 48 b 57) (check (apothecary.rpc::parse-integer* p t)))
              (t (error (apothecary.rpc::peek-invalid-type p expected))))))))

(defun de-bool (p)
  (with-jp-fix (p)
    (let ((b (apothecary.rpc::parse-ws p)))
      (cond ((null b) (apothecary.rpc::jpeek-err p "EOF while parsing a value"))
            ((= b 116) (apothecary.rpc::jeat p) (apothecary.rpc::parse-ident p "rue") t)
            ((= b 102) (apothecary.rpc::jeat p) (apothecary.rpc::parse-ident p "alse") nil)
            (t (error (apothecary.rpc::peek-invalid-type p "a boolean")))))))

(defun de-container (p open-byte expected visit)
  (with-jp-fix (p)
    (let ((b (apothecary.rpc::parse-ws p)))
      (cond ((null b) (apothecary.rpc::jpeek-err p "EOF while parsing a value"))
            ((= b open-byte)
             (apothecary.rpc::with-recursion (p)
               (apothecary.rpc::jeat p)
               (apothecary.rpc::paired visit (if (= open-byte 91)
                                                 (lambda () (apothecary.rpc::end-seq p))
                                                 (lambda () (apothecary.rpc::end-map p))))))
            (t (error (apothecary.rpc::peek-invalid-type p expected)))))))

(defun de-seq (p elt-type)
  (de-container p 91 "a sequence"
                (lambda ()
                  (let ((state (list t)) (items '()))
                    (loop (multiple-value-bind (v present)
                              (apothecary.rpc::seq-next p state (lambda (p) (de p elt-type)))
                            (unless present (return (nreverse items)))
                            (push v items)))))))

(defun de-str-map (p)
  (de-container p 123 "a map"
                (lambda ()
                  (let ((state (list t)) (table (make-hash-table :test #'equal)))
                    (loop (multiple-value-bind (k present) (apothecary.rpc::map-next-key p state)
                            (unless present (return table))
                            (setf (gethash k table)
                                  (apothecary.rpc::map-next-value p #'apothecary.rpc::de-string))))))))

(defun de-option (p type)
  (let ((b (apothecary.rpc::parse-ws p)))
    (if (eql b 110)
        (with-jp-fix (p) (apothecary.rpc::jeat p) (apothecary.rpc::parse-ident p "ull") nil)
        (de p type))))

(defun de-enum (p rust-name variants)
  (declare (ignore rust-name))
  (with-jp-fix (p)
    (let ((b (apothecary.rpc::parse-ws p)))
      (cond ((null b) (apothecary.rpc::jpeek-err p "EOF while parsing a value"))
            ((= b 34)
             (apothecary.rpc::jeat p)
             (let ((s (apothecary.rpc::parse-str p)))
               (or (find s variants :test #'string=)
                   (apothecary.rpc::jcustom
                    (format nil "unknown variant `~a`, expected one of ~{`~a`~^, ~}" s variants)))))
            (t (apothecary.rpc::jpeek-err p "expected value"))))))

(defun de-ordered-value (p)
  "A serde_json::Value with object keys in document order (preserve_order)."
  (labels ((fix (v)
             (cond ((and (consp v) (eq (car v) :obj))
                    (cons :obj (mapcar (lambda (kv) (cons (car kv) (fix (cdr kv))))
                                       (remove-duplicates (reverse (cdr v)) :key #'car :test #'string=
                                                                            :from-end nil))))
                   ((and (consp v) (eq (car v) :arr)) (cons :arr (mapcar #'fix (cdr v))))
                   (t v))))
    (fix (apothecary.rpc::de-any p))))

(defvar *schemas* (make-hash-table))

(defmacro defschema (name rust-name &rest fields)
  "FIELDS: (json-name type &optional (default :required)).  Option types default to NIL.
A leading :DENY-UNKNOWN-FIELDS makes unknown fields an error (#[serde(deny_unknown_fields)])."
  (let ((deny (eq (first fields) :deny-unknown-fields)))
    `(setf (gethash ',name *schemas*) (list ,rust-name ',(if deny (rest fields) fields) ,deny))))

(defun serde-one-of (names)
  "serde's OneOf: `a`, `a` or `b`, one of `a`, `b`, `c`."
  (case (length names)
    (0 "there are no fields")
    (1 (format nil "`~a`" (first names)))
    (2 (format nil "`~a` or `~a`" (first names) (second names)))
    (t (format nil "one of ~{`~a`~^, ~}" names))))

(defun field-default (field)
  (destructuring-bind (name type &optional (default :required)) field
    (declare (ignore name))
    (cond ((not (eq default :required)) (values (if (functionp default) (funcall default) (copy-tree default)) t))
          ((and (consp type) (eq (first type) :option)) (values nil t))
          (t (values nil nil)))))

(defun default-value (spec)
  (case spec
    (:empty-table (make-hash-table :test #'equal))
    (t spec)))

(defun struct-visit-map (p rust-name fields &optional deny-unknown)
  (declare (ignore rust-name))
  (let ((state (list t)) (found (make-hash-table :test #'equal)))
    (loop
      (multiple-value-bind (key present) (apothecary.rpc::map-next-key p state)
        (unless present (return))
        (let ((field (find key fields :key #'first :test #'string=)))
          (cond ((and (null field) deny-unknown)
                 (apothecary.rpc::jcustom (format nil "unknown field `~a`, expected ~a" key
                                                  (serde-one-of (mapcar #'first fields)))))
                ((null field) (apothecary.rpc::map-next-value p #'apothecary.rpc::ignore-value))
                ((nth-value 1 (gethash key found))
                 (apothecary.rpc::jcustom (format nil "duplicate field `~a`" key)))
                (t (setf (gethash key found)
                         (apothecary.rpc::map-next-value p (lambda (p) (de p (second field))))))))))
    (loop for field in fields
          collect (cons (first field)
                        (multiple-value-bind (v present) (gethash (first field) found)
                          (if present
                              v
                              (multiple-value-bind (d ok) (field-default field)
                                (unless ok (apothecary.rpc::jcustom (format nil "missing field `~a`" (first field))))
                                (default-value d))))))))

(defun struct-visit-seq (p rust-name fields)
  (let ((state (list t)) (n (length fields)))
    (loop for field in fields for i from 0
          collect (cons (first field)
                        (multiple-value-bind (v present)
                            (apothecary.rpc::seq-next p state (lambda (p) (de p (second field))))
                          (if present
                              v
                              (destructuring-bind (name type &optional (default :required)) field
                                (declare (ignore name type))
                                (if (eq default :required)
                                    (apothecary.rpc::jcustom
                                     (format nil "invalid length ~d, expected struct ~a with ~d element~:p"
                                             i rust-name n))
                                    (default-value (field-default field))))))))))

(defun de-struct (p name)
  (destructuring-bind (rust-name fields deny) (or (gethash name *schemas*) (error "no schema ~s" name))
    (with-jp-fix (p)
      (let ((b (apothecary.rpc::parse-ws p)))
        (cond ((null b) (apothecary.rpc::jpeek-err p "EOF while parsing a value"))
              ((= b 123)
               (apothecary.rpc::with-recursion (p)
                 (apothecary.rpc::jeat p)
                 (apothecary.rpc::paired (lambda () (struct-visit-map p rust-name fields deny))
                                         (lambda () (apothecary.rpc::end-map p)))))
              ((= b 91)
               (apothecary.rpc::with-recursion (p)
                 (apothecary.rpc::jeat p)
                 (apothecary.rpc::paired (lambda () (struct-visit-seq p rust-name fields))
                                         (lambda () (apothecary.rpc::end-seq p)))))
              (t (error (apothecary.rpc::peek-invalid-type p (format nil "struct ~a" rust-name)))))))))

(defun de-hash32 (p)
  "A serde [u8; 32]: a sequence of exactly 32 u8s."
  (de-container p 91 "an array of length 32"
                (lambda ()
                  (let ((state (list t)) (out (make-octets 32)))
                    (dotimes (i 32 out)
                      (multiple-value-bind (v present)
                          (apothecary.rpc::seq-next p state (lambda (p) (de-uint p 255 "u8")))
                        (unless present
                          (apothecary.rpc::jcustom (format nil "invalid length ~d, expected an array of length 32" i)))
                        (setf (aref out i) v)))))))

(defun de-btree-map (p elt-type)
  "A BTreeMap<String, T>: an alist sorted by key (duplicate keys: the last wins)."
  (de-container p 123 "a map"
                (lambda ()
                  (let ((state (list t)) (table (make-hash-table :test #'equal)))
                    (loop (multiple-value-bind (k present) (apothecary.rpc::map-next-key p state)
                            (unless present
                              (return (sort (loop for k being the hash-keys of table using (hash-value v)
                                                  collect (cons k v))
                                            #'string< :key #'car)))
                            (setf (gethash k table)
                                  (apothecary.rpc::map-next-value p (lambda (p) (de p elt-type))))))))))

(defvar *custom-types* (make-hash-table)
  "Types with a hand-written Deserialize: NAME -> (function (p) value).")

(defun de (p type)
  (cond ((eq type :u8) (de-uint p 255 "u8"))
        ((eq type :u32) (de-uint p +u32-max+ "u32"))
        ((eq type :hash32) (de-hash32 p))
        ((eq type :u64) (de-uint p +u64-max+ "u64"))
        ((eq type :bool) (de-bool p))
        ((eq type :string) (apothecary.rpc::de-string p))
        ((eq type :value) (apothecary.rpc::de-any p))
        ((eq type :ordered-value) (de-ordered-value p))
        (t (ecase (first type)
             (:option (de-option p (second type)))
             ((:vec :set) (de-seq p (second type)))
             (:map (de-str-map p))
             (:btree-map (de-btree-map p (second type)))
             (:custom (funcall (or (gethash (second type) *custom-types*) (error "no custom type ~s" type)) p))
             (:struct (de-struct p (second type)))
             (:enum (de-enum p (second type) (third type)))))))

(defun json-from-bytes (bytes type)
  "serde_json::from_slice::<TYPE>: the decoded value, or signals JSON-ERROR."
  (let ((p (apothecary.rpc::make-jp (coerce bytes 'octets))))
    (prog1 (de p type)
      (when (apothecary.rpc::parse-ws p) (apothecary.rpc::jpeek-err p "trailing characters")))))

(defun json-error->wallet (thunk &optional (kind :json))
  (handler-case (funcall thunk)
    (apothecary.rpc::json-error (e)
      (if (eq kind :decryption-failed)
          (wallet-error :decryption-failed "")
          (wallet-error :json "~a" (apothecary.rpc::json-error-string e))))))

;;; --- JSON out: serde_json's compact and pretty writers, fields in struct order -----

(defun jw (v out pretty indent)
  (flet ((nl (n) (when pretty (terpri out) (loop repeat n do (write-char #\Space out)))))
    (cond ((eq v :null) (write-string "null" out))
          ((eq v :true) (write-string "true" out))
          ((eq v :false) (write-string "false" out))
          ((integerp v) (format out "~d" v))
          ((stringp v) (apothecary.rpc::json-write-string v out))
          ((and (consp v) (eq (car v) :arr))
           (if (null (cdr v))
               (write-string "[]" out)
               (progn (write-char #\[ out)
                      (loop for (x . more) on (cdr v)
                            do (nl (+ indent 2)) (jw x out pretty (+ indent 2))
                               (when more (write-char #\, out)))
                      (nl indent) (write-char #\] out))))
          ((and (consp v) (eq (car v) :obj))
           (if (null (cdr v))
               (write-string "{}" out)
               (progn (write-char #\{ out)
                      (loop for ((k . x) . more) on (cdr v)
                            do (nl (+ indent 2)) (apothecary.rpc::json-write-string k out)
                               (write-string (if pretty ": " ":") out) (jw x out pretty (+ indent 2))
                               (when more (write-char #\, out)))
                      (nl indent) (write-char #\} out))))
          (t (error "cannot write ~s as JSON" v)))))

(defun json-string (v &key pretty)
  (with-output-to-string (s) (jw v s pretty 0)))

(defun jb (x) (if x :true :false))

;;; --- the model ----------------------------------------------------------------------

(defclass key-record ()
  ((index :initarg :index :initform nil :accessor key-index
          :documentation "HD derivation index, NIL for legacy random keys.")
   (address :initarg :address :accessor key-address)
   (addr-hash-hex :initarg :addr-hash-hex :accessor key-addr-hash-hex)
   (pubkey-hex :initarg :pubkey-hex :accessor key-pubkey-hex)
   (secret-key-hex :initarg :secret-key-hex :accessor key-secret-key-hex)))

(defclass tx-history-entry ()
  ((txid-hex :initarg :txid-hex :accessor entry-txid-hex)
   (direction :initarg :direction :accessor entry-direction :documentation "\"sent\", \"received\" or \"mined\".")
   (recipient-address :initarg :recipient-address :accessor entry-recipient-address)
   (amount :initarg :amount :accessor entry-amount)
   (fee :initarg :fee :accessor entry-fee)
   (timestamp :initarg :timestamp :accessor entry-timestamp)
   (confirmed :initarg :confirmed :accessor entry-confirmed)
   (spent-outpoints :initarg :spent-outpoints :initform '() :accessor entry-spent-outpoints
                    :documentation "Outpoint keys (see OUTPOINT-KEY), in order.")))

(defclass wallet ()
  ((master-seed-hex :initarg :master-seed-hex :initform nil :accessor wallet-master-seed-hex)
   (mnemonic-entropy-hex :initarg :mnemonic-entropy-hex :initform nil :accessor wallet-mnemonic-entropy-hex)
   (next-index :initarg :next-index :initform 0 :accessor wallet-next-index)
   (next-receive-index :initarg :next-receive-index :initform 0 :accessor wallet-next-receive-index)
   (next-change-index :initarg :next-change-index :initform 0 :accessor wallet-next-change-index)
   (keys :initarg :keys :initform '() :accessor wallet-keys :documentation "KEY-RECORDs in order.")
   (pending-spent :initarg :pending-spent :initform (make-hash-table) :accessor wallet-pending-spent
                  :documentation "Set of outpoint keys spent by unconfirmed local transactions.")
   (tx-history :initarg :tx-history :initform '() :accessor wallet-tx-history)
   (frozen-outpoints :initarg :frozen-outpoints :initform (make-hash-table) :accessor wallet-frozen-outpoints)
   (labels :initarg :labels :initform (make-hash-table :test #'equal) :accessor wallet-labels)
   (pending-tx-raw :initarg :pending-tx-raw :initform (make-hash-table :test #'equal) :accessor wallet-pending-tx-raw)
   (tx-statuses :initarg :tx-statuses :initform (make-hash-table :test #'equal) :accessor wallet-tx-statuses)
   (multisig-vaults :initarg :multisig-vaults :initform '() :accessor wallet-multisig-vaults
                    :documentation "MULTISIG-VAULTs (multisig.lisp), in order.")))

(defun make-wallet (&rest initargs) (apply #'make-instance 'wallet initargs))

(defschema :outpoint "OutPoint" ("height" :u64) ("tx_index" :u32) ("out_index" :u32))
(defschema :key-record "KeyRecord"
  ("index" (:option :u32) nil) ("address" :string) ("addr_hash_hex" :string)
  ("pubkey_hex" :string) ("secret_key_hex" :string))
(defschema :tx-history-entry "TxHistoryEntry"
  ("txid_hex" :string) ("direction" (:enum "TxDirection" ("sent" "received" "mined")))
  ("recipient_address" :string) ("amount" :u64) ("fee" :u64) ("timestamp" :u64) ("confirmed" :bool)
  ("spent_outpoints" (:vec (:struct :outpoint)) ()))
(defschema :wallet "Wallet"
  ("master_seed_hex" (:option :string) nil) ("mnemonic_entropy_hex" (:option :string) nil)
  ("next_index" :u32 0) ("next_receive_index" :u32 0) ("next_change_index" :u32 0)
  ("keys" (:vec (:struct :key-record)))
  ("pending_spent" (:set (:struct :outpoint)) ()) ("tx_history" (:vec (:struct :tx-history-entry)) ())
  ("frozen_outpoints" (:set (:struct :outpoint)) ()) ("labels" (:map) :empty-table)
  ("pending_tx_raw" (:map) :empty-table) ("tx_statuses" (:map) :empty-table)
  ("multisig_vaults" (:vec (:struct :multisig-vault)) ()))
(defschema :envelope "WalletFileEnvelope"
  ("version" :u32) ("encrypted" :bool) ("kdf" (:option :string) nil)
  ("kdf_m_cost" (:option :u32) nil) ("kdf_t_cost" (:option :u32) nil) ("kdf_p_cost" (:option :u32) nil)
  ("salt_hex" (:option :string) nil) ("nonce_hex" (:option :string) nil)
  ("ciphertext_hex" (:option :string) nil) ("wallet" (:option (:struct :wallet)) nil))
(defschema :envelope-probe "EnvelopeProbe" ("encrypted" (:option :value) nil))

(defun fget (alist name) (cdr (assoc name alist :test #'string=)))

(defun alist->outpoint-key (a)
  (logior (ash (fget a "height") 64) (ash (fget a "tx_index") 32) (fget a "out_index")))

(defun key-set (keys)
  (let ((h (make-hash-table))) (dolist (k keys h) (setf (gethash k h) t))))

(defun alist->wallet (a)
  (make-instance
   'wallet
   :master-seed-hex (fget a "master_seed_hex")
   :mnemonic-entropy-hex (fget a "mnemonic_entropy_hex")
   :next-index (fget a "next_index") :next-receive-index (fget a "next_receive_index")
   :next-change-index (fget a "next_change_index")
   :keys (mapcar (lambda (k)
                   (make-instance 'key-record :index (fget k "index") :address (fget k "address")
                                              :addr-hash-hex (fget k "addr_hash_hex")
                                              :pubkey-hex (fget k "pubkey_hex")
                                              :secret-key-hex (fget k "secret_key_hex")))
                 (fget a "keys"))
   :pending-spent (key-set (mapcar #'alist->outpoint-key (fget a "pending_spent")))
   :tx-history (mapcar (lambda (e)
                         (make-instance 'tx-history-entry
                                        :txid-hex (fget e "txid_hex") :direction (fget e "direction")
                                        :recipient-address (fget e "recipient_address")
                                        :amount (fget e "amount") :fee (fget e "fee")
                                        :timestamp (fget e "timestamp") :confirmed (fget e "confirmed")
                                        :spent-outpoints (mapcar #'alist->outpoint-key (fget e "spent_outpoints"))))
                       (fget a "tx_history"))
   :frozen-outpoints (key-set (mapcar #'alist->outpoint-key (fget a "frozen_outpoints")))
   :labels (fget a "labels") :pending-tx-raw (fget a "pending_tx_raw") :tx-statuses (fget a "tx_statuses")
   :multisig-vaults (mapcar #'alist->vault (fget a "multisig_vaults"))))

(defun outpoint-key-json (k)
  (list :obj (cons "height" (ash k -64)) (cons "tx_index" (ldb (byte 32 32) k))
        (cons "out_index" (ldb (byte 32 0) k))))

(defun sorted-keys (set) (sort (loop for k being the hash-keys of set collect k) #'<))

(defun string-map-json (table)
  (cons :obj (sort (loop for k being the hash-keys of table using (hash-value v) collect (cons k v))
                   #'string< :key #'car)))

(defun key-record-json (k)
  (cons :obj (append (and (key-index k) (list (cons "index" (key-index k))))
                     (list (cons "address" (key-address k)) (cons "addr_hash_hex" (key-addr-hash-hex k))
                           (cons "pubkey_hex" (key-pubkey-hex k)) (cons "secret_key_hex" (key-secret-key-hex k))))))

(defun entry-json (e)
  (list :obj (cons "txid_hex" (entry-txid-hex e)) (cons "direction" (entry-direction e))
        (cons "recipient_address" (entry-recipient-address e)) (cons "amount" (entry-amount e))
        (cons "fee" (entry-fee e)) (cons "timestamp" (entry-timestamp e))
        (cons "confirmed" (jb (entry-confirmed e)))
        (cons "spent_outpoints" (cons :arr (mapcar #'outpoint-key-json (entry-spent-outpoints e))))))

(defun wallet-json (w)
  "The Wallet struct as serde serializes it (skip_serializing_if honoured)."
  (cons :obj
        (append
         (and (wallet-master-seed-hex w) (list (cons "master_seed_hex" (wallet-master-seed-hex w))))
         (and (wallet-mnemonic-entropy-hex w) (list (cons "mnemonic_entropy_hex" (wallet-mnemonic-entropy-hex w))))
         (list (cons "next_index" (wallet-next-index w))
               (cons "next_receive_index" (wallet-next-receive-index w))
               (cons "next_change_index" (wallet-next-change-index w))
               (cons "keys" (cons :arr (mapcar #'key-record-json (wallet-keys w))))
               (cons "pending_spent" (cons :arr (mapcar #'outpoint-key-json (sorted-keys (wallet-pending-spent w)))))
               (cons "tx_history" (cons :arr (mapcar #'entry-json (wallet-tx-history w))))
               (cons "frozen_outpoints" (cons :arr (mapcar #'outpoint-key-json (sorted-keys (wallet-frozen-outpoints w)))))
               (cons "labels" (string-map-json (wallet-labels w))))
         (and (plusp (hash-table-count (wallet-pending-tx-raw w)))
              (list (cons "pending_tx_raw" (string-map-json (wallet-pending-tx-raw w)))))
         (and (plusp (hash-table-count (wallet-tx-statuses w)))
              (list (cons "tx_statuses" (string-map-json (wallet-tx-statuses w)))))
         (and (wallet-multisig-vaults w)
              (list (cons "multisig_vaults" (cons :arr (mapcar #'vault-json (wallet-multisig-vaults w)))))))))

(defun wallet-to-json-string (w &key pretty) (json-string (wallet-json w) :pretty pretty))

;;; --- key records -----------------------------------------------------------------

(defun hex-to-fixed (s n what-hex what-len)
  (multiple-value-bind (b err) (hex-decode s)
    (when err (wallet-fail "bad ~a hex: ~a" what-hex err))
    (unless (= (length b) n) (wallet-fail "~a" what-len))
    b))

(defun key-addr-hash (k) (hex-to-fixed (key-addr-hash-hex k) 32 "addr" "addr hash must be 32 bytes"))
(defun key-pubkey-bytes (k) (hex-to-fixed (key-pubkey-hex k) +pk-len+ "pubkey" "pubkey must be 83 bytes"))
(defun key-secret-key-bytes (k)
  (multiple-value-bind (b err) (hex-decode (key-secret-key-hex k))
    (when err (wallet-fail "bad secret key hex: ~a" err))
    b))
(defun key-change-p (k) (let ((i (key-index k))) (and i (oddp i))))

(defun make-key-record (index pk sk)
  (let ((hash (address-hash-v1 pk)))
    (make-instance 'key-record :index index :address (format-address +addr-version-v1+ hash)
                               :addr-hash-hex (hex hash) :pubkey-hex (hex pk) :secret-key-hex (hex sk))))

(defun copy-key-record (k)
  (make-instance 'key-record :index (key-index k) :address (key-address k) :addr-hash-hex (key-addr-hash-hex k)
                             :pubkey-hex (key-pubkey-hex k) :secret-key-hex (key-secret-key-hex k)))

;;; --- wallet construction and HD derivation ------------------------------------------

(defun wallet-hd-p (w) (and (wallet-master-seed-hex w) t))

(defun sync-next-index (w)
  (setf (wallet-next-index w) (max (wallet-next-receive-index w) (wallet-next-change-index w))))

(defun decode-master-seed (w)
  (let ((h (wallet-master-seed-hex w)))
    (when h
      (multiple-value-bind (raw err) (hex-decode h)
        (when err (wallet-fail "invalid master_seed_hex: ~a" err))
        (unless (= (length raw) 64) (wallet-fail "master_seed_hex must decode to 64 bytes"))
        raw))))

(defmacro with-mnemonic-errors (&body body)
  `(handler-case (progn ,@body)
     (bip39-error (e) (wallet-error :invalid-mnemonic "~a" (bip39-error-text e)))))

(defun hd-wallet-from-words (words entropy)
  (make-instance 'wallet :master-seed-hex (hex (mnemonic-to-seed words))
                         :mnemonic-entropy-hex (hex entropy)
                         :next-index 0 :next-receive-index 0 :next-change-index 1))

(defun create-from-entropy-32 (entropy)
  "Wallet::create_from_entropy_32: (values wallet phrase), receive index 0 derived."
  (let* ((words (with-mnemonic-errors (mnemonic-from-entropy entropy)))
         (w (hd-wallet-from-words words (coerce entropy 'octets))))
    (try-next-receive-address w)
    (values w (format nil "~{~a~^ ~}" words))))

(defun create-new ()
  "Wallet::create_new: a fresh 24-word wallet from OS entropy."
  (create-from-entropy-32 (natrium:random-bytes 32)))

(defun from-mnemonic (phrase gap-limit)
  "Wallet::from_mnemonic: recover and pre-derive GAP-LIMIT receive addresses."
  (multiple-value-bind (words entropy) (with-mnemonic-errors (mnemonic-parse (rust-trim phrase)))
    (let ((w (hd-wallet-from-words words entropy)))
      (dotimes (i gap-limit) (try-next-receive-address w))
      w)))

(defun recovery-mnemonic (w)
  "Wallet::recovery_mnemonic: the phrase from stored entropy, checked against the
master seed; NIL when the wallet stores no entropy."
  (let ((h (wallet-mnemonic-entropy-hex w)))
    (when h
      (multiple-value-bind (raw err) (hex-decode h)
        (when err (wallet-fail "invalid mnemonic_entropy_hex: ~a" err))
        (let ((words (with-mnemonic-errors (mnemonic-from-entropy raw)))
              (expected (decode-master-seed w)))
          (when (and expected (not (equalp (mnemonic-to-seed words) expected)))
            (wallet-fail "corrupt wallet: mnemonic_entropy_hex does not match master_seed_hex"))
          (format nil "~{~a~^ ~}" words))))))

(defun checked+ (a b)
  (let ((s (+ a b)))
    (when (> s +u32-max+) (wallet-fail "HD index overflow"))
    s))

(defun validate-and-normalize (w)
  "Wallet::validate_and_normalize: check every key record and fix up the HD indices."
  (decode-master-seed w)
  (recovery-mnemonic w)
  (loop for rec in (wallet-keys w) for i from 0
        do (let* ((pk (handler-case (key-pubkey-bytes rec)
                        (wallet-error (e) (wallet-fail "corrupt wallet key[~d] pubkey: ~a" i (wallet-error-text e)))))
                  (hash (handler-case (key-addr-hash rec)
                          (wallet-error (e) (wallet-fail "corrupt wallet key[~d] addr_hash: ~a" i (wallet-error-text e))))))
             (unless (equalp hash (address-hash-v1 pk))
               (wallet-fail "corrupt wallet key[~d]: addr_hash_hex does not match pubkey_hex" i))
             (let ((expected (format-address +addr-version-v1+ hash)))
               (unless (string= (key-address rec) expected)
                 (wallet-fail "corrupt wallet key[~d]: address ~a does not match derived address ~a" i
                              (apothecary.rpc::rust-debug-str (key-address rec))
                              (apothecary.rpc::rust-debug-str expected))))
             (handler-case (key-secret-key-bytes rec)
               (wallet-error (e) (wallet-fail "corrupt wallet key[~d] secret key: ~a" i (wallet-error-text e))))))
  (if (wallet-hd-p w)
      (let* ((indices (remove nil (mapcar #'key-index (wallet-keys w))))
             (max-even (loop for i in indices when (evenp i) maximize i into m finally (return (and (some #'evenp indices) m))))
             (max-odd (loop for i in indices when (oddp i) maximize i into m finally (return (and (some #'oddp indices) m))))
             (next (wallet-next-index w)))
        (if (and (zerop (wallet-next-change-index w))
                 (or (zerop (wallet-next-receive-index w)) (wallet-keys w)))
            ;; legacy files without next_receive_index / next_change_index
            (setf (wallet-next-receive-index w)
                  (max (if max-even (checked+ max-even 2) 0)
                       (if (evenp next) next (checked+ next 1)))
                  (wallet-next-change-index w)
                  (max (if max-odd (checked+ max-odd 2) 1)
                       (if (oddp next) next (checked+ next 1))))
            (progn
              (when (oddp (wallet-next-receive-index w))
                (setf (wallet-next-receive-index w) (checked+ (wallet-next-receive-index w) 1)))
              (when (evenp (wallet-next-change-index w))
                (setf (wallet-next-change-index w) (checked+ (wallet-next-change-index w) 1)))
              (when (and (zerop (wallet-next-receive-index w)) max-even)
                (setf (wallet-next-receive-index w) (checked+ max-even 2)))))
        (sync-next-index w))
      (let ((indices (remove nil (mapcar #'key-index (wallet-keys w)))))
        (when indices
          (let ((min-next (checked+ (reduce #'max indices) 1)))
            (when (< (wallet-next-index w) min-next) (setf (wallet-next-index w) min-next))))))
  (loop for v in (wallet-multisig-vaults w) for i from 0
        do (handler-case (validate-vault v)
             (wallet-error (e) (wallet-fail "corrupt multisig_vaults[~d]: ~a" i (wallet-error-text e)))))
  w)

(defun derive-key-at (w index)
  "Wallet::derive_key_at: the SQIsign keypair at HD INDEX (needs keygen)."
  (let ((seed (or (decode-master-seed w) (wallet-fail "wallet has no HD master seed"))))
    (multiple-value-bind (pk sk) (keygen-from-seed (derive-child-seed seed index))
      (make-key-record index pk sk))))

(defun find-key-by-index (w index)
  (find index (wallet-keys w) :key #'key-index :test #'eql))

(defun append-key (w rec)
  (setf (wallet-keys w) (append (wallet-keys w) (list rec)))
  rec)

(defun derive-or-get-hd-key (w index)
  (let ((existing (find-key-by-index w index)))
    (if existing
        (copy-key-record existing)
        (copy-key-record (append-key w (derive-key-at w index))))))

(defun generate-legacy-random-key (w)
  (multiple-value-bind (pk sk) (generate-keypair)
    (copy-key-record (append-key w (make-key-record nil pk sk)))))

(defun try-next-receive-address (w)
  "Wallet::try_next_receive_address: the next even HD index (or a random legacy key)."
  (if (wallet-master-seed-hex w)
      (let ((idx (wallet-next-receive-index w)))
        (when (oddp idx) (wallet-fail "HD receive index must be even"))
        (let ((next (+ idx 2)))
          (when (> next +u32-max+) (wallet-fail "HD derivation index overflow"))
          (let ((rec (derive-or-get-hd-key w idx)))
            (setf (wallet-next-receive-index w) next)
            (sync-next-index w)
            rec)))
      (generate-legacy-random-key w)))

(defun try-next-change-address (w)
  "Wallet::try_next_change_address: the next odd HD index (or a random legacy key)."
  (if (wallet-master-seed-hex w)
      (let ((idx (if (zerop (wallet-next-change-index w)) 1 (wallet-next-change-index w))))
        (when (evenp idx) (wallet-fail "HD change index must be odd"))
        (let ((next (+ idx 2)))
          (when (> next +u32-max+) (wallet-fail "HD derivation index overflow"))
          (let ((rec (derive-or-get-hd-key w idx)))
            (setf (wallet-next-change-index w) next)
            (sync-next-index w)
            rec)))
      (generate-legacy-random-key w)))

(defun try-next-unused (w used-p change)
  (unless (wallet-hd-p w)
    (loop repeat (1+ +max-unused-skip+)
          do (multiple-value-bind (pk sk) (generate-keypair)
               (let ((rec (make-key-record nil pk sk)))
                 (unless (funcall used-p (key-addr-hash rec))
                   (return-from try-next-unused (copy-key-record (append-key w rec)))))))
    (wallet-fail "exceeded MAX_UNUSED_SKIP (~d) already-used addresses without finding an unused address"
                 +max-unused-skip+))
  (let ((orig-recv (wallet-next-receive-index w)) (orig-chg (wallet-next-change-index w))
        (orig-next (wallet-next-index w)) (orig-keys (copy-list (wallet-keys w))))
    (flet ((rollback ()
             (if change
                 (setf (wallet-next-change-index w) orig-chg)
                 (setf (wallet-next-receive-index w) orig-recv))
             (setf (wallet-next-index w) orig-next (wallet-keys w) orig-keys)))
      (handler-bind ((error (lambda (e) (declare (ignore e)) (rollback))))
        (loop repeat (1+ +max-unused-skip+)
              do (let ((rec (if change (try-next-change-address w) (try-next-receive-address w))))
                   (unless (funcall used-p (key-addr-hash rec))
                     (return-from try-next-unused rec)))))
      (rollback)
      (wallet-fail "exceeded MAX_UNUSED_SKIP (~d) already-used HD ~a addresses without finding an unused address"
                   +max-unused-skip+ (if change "change" "receive")))))

(defun try-next-unused-receive-address (w used-p)
  "Wallet::try_next_unused_receive_address: skip receive addresses USED-P (hash) says are used."
  (try-next-unused w used-p nil))

(defun try-next-unused-change-address (w used-p)
  (try-next-unused w used-p t))

(defun address-hashes (w) (mapcar #'key-addr-hash (wallet-keys w)))

;;; --- rescan (Wallet::rescan_with_seen_query) ------------------------------------------

(defun rescan-with-seen-query (w gap-limit query-utxos query-seen)
  "Expand both HD chains until each has GAP-LIMIT consecutive unused addresses.
QUERY-UTXOS: list of hashes -> list of (outpoint-key . utxo); QUERY-SEEN: list of
hashes -> list of hashes.  Returns a plist :derived-keys :matched-utxos
:total-balance :highest-used-index, and reconciles pending state."
  (let ((all-found (make-hash-table)) (used (make-hash-table :test #'equalp))
        (derived 0) (highest-used nil))
    (flet ((absorb (hashes)
             (loop for (k . u) in (funcall query-utxos hashes)
                   do (setf (gethash (output-addr-hash (utxo-output u)) used) t
                            (gethash k all-found) u))
             (dolist (h (funcall query-seen hashes)) (setf (gethash h used) t))))
      (let ((existing (address-hashes w)))
        (when existing (absorb existing)))
      (when (wallet-hd-p w)
        (let ((by-idx (make-hash-table))
              (cur-even 0) (cur-odd 1) (unused-even 0) (unused-odd 0)
              (hi-even nil) (hi-odd nil))
          (dolist (k (wallet-keys w))
            (when (key-index k) (setf (gethash (key-index k) by-idx) (key-addr-hash k))))
          (let ((max-even (loop for i being the hash-keys of by-idx when (evenp i) maximize i into m
                                finally (return (and (plusp m) m))))
                (max-odd (loop for i being the hash-keys of by-idx when (oddp i) maximize i into m
                               finally (return (and (plusp m) m)))))
            (when (nth-value 1 (gethash 0 by-idx)) (setf max-even (or max-even 0)))
            (flet ((step2 (x) (let ((n (+ x 2))) (when (> n +u32-max+) (wallet-fail "HD derivation index overflow")) n)))
              (loop for h = (gethash cur-even by-idx) while h
                    do (if (gethash h used) (setf unused-even 0 hi-even cur-even) (incf unused-even))
                       (setf cur-even (step2 cur-even)))
              (loop for h = (gethash cur-odd by-idx) while h
                    do (if (gethash h used) (setf unused-odd 0 hi-odd cur-odd) (incf unused-odd))
                       (setf cur-odd (step2 cur-odd)))
              (loop while (or (< unused-even gap-limit) (< unused-odd gap-limit)
                              (and max-even (<= cur-even max-even)) (and max-odd (<= cur-odd max-odd)))
                    do (let ((need-even (cond ((< unused-even gap-limit) (- gap-limit unused-even))
                                              ((and max-even (<= cur-even max-even)) (1+ (floor (- max-even cur-even) 2)))
                                              (t 0)))
                             (need-odd (cond ((< unused-odd gap-limit) (- gap-limit unused-odd))
                                             ((and max-odd (<= cur-odd max-odd)) (1+ (floor (- max-odd cur-odd) 2)))
                                             (t 0)))
                             (even-batch '()) (odd-batch '()) (query '()))
                         (flet ((take (idx)
                                  (or (gethash idx by-idx)
                                      (let* ((rec (derive-key-at w idx)) (h (key-addr-hash rec)))
                                        (append-key w rec)
                                        (setf (gethash idx by-idx) h)
                                        (incf derived)
                                        (push h query)
                                        h))))
                           (loop repeat need-even
                                 do (push (cons cur-even (take cur-even)) even-batch)
                                    (setf cur-even (step2 cur-even)))
                           (loop repeat need-odd
                                 do (push (cons cur-odd (take cur-odd)) odd-batch)
                                    (setf cur-odd (step2 cur-odd))))
                         (when query (absorb (nreverse query)))
                         (loop for (idx . h) in (nreverse even-batch)
                               do (if (gethash h used) (setf unused-even 0 hi-even idx) (incf unused-even)))
                         (loop for (idx . h) in (nreverse odd-batch)
                               do (if (gethash h used) (setf unused-odd 0 hi-odd idx) (incf unused-odd)))))))
          ;; keys sorted by index, legacy (NIL) keys last, stable
          (setf (wallet-keys w)
                (stable-sort (copy-list (wallet-keys w))
                             (lambda (a b)
                               (let ((ia (key-index a)) (ib (key-index b)))
                                 (cond ((null ia) nil) ((null ib) t) (t (< ia ib)))))))
          (setf (wallet-next-receive-index w)
                (cond (hi-even (checked+ hi-even 2)) ((nth-value 1 (gethash 0 by-idx)) 2) (t 0))
                (wallet-next-change-index w) (if hi-odd (checked+ hi-odd 2) 1))
          (sync-next-index w)
          (setf highest-used (cond ((and hi-even hi-odd) (max hi-even hi-odd)) (t (or hi-even hi-odd)))))))
    (reconcile-with-utxos w all-found)
    (list :derived-keys derived :matched-utxos (hash-table-count all-found)
          :total-balance (min +u64-max+ (loop for u being the hash-values of all-found sum (output-amount (utxo-output u))))
          :highest-used-index highest-used)))

;;; --- pending transactions, reconciliation, freezing, labels -------------------------

(defun now-secs () (- (get-universal-time) #.(encode-universal-time 0 0 0 1 1 1970 0)))

(defun pending-p (w key) (nth-value 1 (gethash key (wallet-pending-spent w))))
(defun frozen-p (w key) (nth-value 1 (gethash key (wallet-frozen-outpoints w))))

(defun find-entry (w txid-hex) (find txid-hex (wallet-tx-history w) :key #'entry-txid-hex :test #'string=))

(defun push-history (w e) (setf (wallet-tx-history w) (append (wallet-tx-history w) (list e))))

(defun record-pending-tx-with-label (w tx recipient-address amount fee)
  "Wallet::record_pending_tx_with_label: lock TX's inputs and log it (idempotent by txid)."
  (dolist (op (tx-inputs tx)) (setf (gethash (outpoint-key op) (wallet-pending-spent w)) t))
  (let ((txid-hex (hex (txid tx))))
    (setf (gethash txid-hex (wallet-pending-tx-raw w)) (hex (to-bytes tx)))
    (unless (find-entry w txid-hex)
      (push-history w (make-instance 'tx-history-entry
                                     :txid-hex txid-hex :direction "sent" :recipient-address recipient-address
                                     :amount amount :fee fee :timestamp (now-secs) :confirmed nil
                                     :spent-outpoints (mapcar #'outpoint-key (tx-inputs tx)))))))

(defun record-rbf-bump (w old-txid new-tx recipient-address amount fee)
  "Wallet::record_rbf_bump."
  (let ((old-hex (hex old-txid)) (new-hex (hex (txid new-tx))))
    (remhash old-hex (wallet-pending-tx-raw w))
    (setf (gethash old-hex (wallet-tx-statuses w)) (format nil "replaced:~a" new-hex))
    (dolist (op (tx-inputs new-tx)) (setf (gethash (outpoint-key op) (wallet-pending-spent w)) t))
    (setf (gethash new-hex (wallet-pending-tx-raw w)) (hex (to-bytes new-tx)))
    (unless (find-entry w new-hex)
      (push-history w (make-instance 'tx-history-entry
                                     :txid-hex new-hex :direction "sent" :recipient-address recipient-address
                                     :amount amount :fee fee :timestamp (now-secs) :confirmed nil
                                     :spent-outpoints (mapcar #'outpoint-key (tx-inputs new-tx)))))))

(defun reconcile-with-utxos (w utxos &optional (tx-confirmed-p (constantly nil)))
  "Wallet::reconcile_with_utxos_and_check.  UTXOS: hash table outpoint-key -> utxo.
TX-CONFIRMED-P: txid-hex -> :yes, :no or NIL (unknown)."
  (let ((owned (make-hash-table :test #'equalp))
        (live-txids (make-hash-table :test #'equalp))
        (live-pending (make-hash-table)) (dead (make-hash-table))
        (statuses (wallet-tx-statuses w)) (raw (wallet-pending-tx-raw w)))
    (dolist (k (wallet-keys w))
      (let ((h (ignore-errors (key-addr-hash k)))) (when h (setf (gethash h owned) t))))
    (loop for u being the hash-values of utxos do (setf (gethash (utxo-txid u) live-txids) t))
    (flet ((mark-dead (e) (dolist (op (entry-spent-outpoints e)) (setf (gethash op dead) t))))
      (dolist (e (wallet-tx-history w))
        (block entry
          (let* ((ops (entry-spent-outpoints e))
                 (txid (entry-txid-hex e)))
            (when (null ops) (return-from entry))
            (let* ((live (count-if (lambda (op) (nth-value 1 (gethash op utxos))) ops))
                   (all-live (= live (length ops)))
                   (all-gone (zerop live)))
              (when (entry-confirmed e)
                (let ((probe (funcall tx-confirmed-p txid)))
                  (when (or (plusp live) (eq probe :no))
                    (setf (entry-confirmed e) nil)
                    (cond ((not all-live)
                           (setf (gethash txid statuses) "dropped_reorg")
                           (remhash txid raw)
                           (mark-dead e))
                          ((equal (gethash txid statuses) "dropped_reorg")
                           (remhash txid statuses)))))
                (return-from entry))
              (let ((status (gethash txid statuses)))
                (when (and status (or (and (>= (length status) 9) (string= "replaced:" status :end2 9))
                                      (string= status "dropped_reorg")))
                  (remhash txid raw)
                  (mark-dead e)
                  (return-from entry)))
              (when all-live
                (dolist (op ops) (setf (gethash op live-pending) t))
                (return-from entry))
              (unless all-gone
                (setf (gethash txid statuses) "dropped_reorg")
                (remhash txid raw)
                (mark-dead e)
                (return-from entry))
              (case (funcall tx-confirmed-p txid)
                (:yes (setf (entry-confirmed e) t) (remhash txid raw) (return-from entry))
                (:no (setf (gethash txid statuses) "dropped_reorg") (remhash txid raw) (return-from entry)))
              (let ((confirmed-ok t)
                    (txid-bytes (multiple-value-bind (b err) (hex-decode txid) (and (not err) (= (length b) 32) b)))
                    (raw-hex (gethash txid raw)))
                (when (and txid-bytes raw-hex)
                  (multiple-value-bind (rb err) (hex-decode raw-hex)
                    (unless err
                      (let ((tx (ignore-errors (transaction-from-bytes rb))))
                        (when (and tx
                                   (some (lambda (o) (gethash (output-addr-hash o) owned)) (tx-outputs tx))
                                   (not (gethash txid-bytes live-txids)))
                          (setf confirmed-ok nil)
                          (setf (gethash txid statuses) "dropped_reorg"))))))
                (when confirmed-ok (setf (entry-confirmed e) t))
                (remhash txid raw)))))))
    (let ((ps (wallet-pending-spent w)))
      (loop for op in (loop for k being the hash-keys of ps collect k)
            unless (and (nth-value 1 (gethash op utxos))
                        (or (not (gethash op dead)) (gethash op live-pending)))
              do (remhash op ps)))
    w))

(defun clear-pending-spent (w)
  (clrhash (wallet-pending-spent w))
  (clrhash (wallet-pending-tx-raw w)))

(defun freeze-outpoint (w key)
  (prog1 (not (frozen-p w key)) (setf (gethash key (wallet-frozen-outpoints w)) t)))
(defun unfreeze-outpoint (w key) (remhash key (wallet-frozen-outpoints w)))

(defun normalize-label-key (key)
  (let* ((trimmed (rust-trim key))
         (lower (map 'string (lambda (c) (if (char<= #\A c #\Z) (char-downcase c) c)) trimmed)))
    (if (some (lambda (p) (and (>= (length lower) (length p)) (string= p lower :end2 (length p))))
              '("xsl1:" "xsl2:" "xsl1" "txsl1" "dxsl1"))
        lower
        trimmed)))

(defun set-label (w key label)
  (let ((norm (normalize-label-key key)) (trimmed (rust-trim label)) (labels (wallet-labels w)))
    (unless (string= key norm) (remhash key labels))
    (if (zerop (length trimmed)) (remhash norm labels) (setf (gethash norm labels) trimmed))))

(defun get-label (w key)
  (multiple-value-bind (v present) (gethash key (wallet-labels w))
    (if present v (values (gethash (normalize-label-key key) (wallet-labels w))))))

(defun remove-label (w key)
  (let ((labels (wallet-labels w)))
    (multiple-value-bind (v present) (gethash key labels)
      (if present
          (progn (remhash key labels) v)
          (let ((norm (normalize-label-key key)))
            (prog1 (gethash norm labels) (remhash norm labels)))))))

(defun available-balance (w utxos current-height coinbase-maturity)
  "Wallet::available_balance: plist :spendable :immature :pending-outgoing :utxo-count."
  (let ((owned (make-hash-table :test #'equalp)) (spendable 0) (immature 0) (pending 0) (count 0)
        (next-h (1+ current-height)))
    (dolist (h (address-hashes w)) (setf (gethash h owned) t))
    (loop for op being the hash-keys of utxos using (hash-value u)
          when (gethash (output-addr-hash (utxo-output u)) owned)
            do (incf count)
               (let ((amt (output-amount (utxo-output u))))
                 (cond ((pending-p w op) (incf pending amt))
                       ((or (not (utxo-coinbase-p u)) (>= next-h (+ (ash op -64) coinbase-maturity)))
                        (incf spendable amt))
                       (t (incf immature amt)))))
    (list :spendable (min spendable +u64-max+) :immature (min immature +u64-max+)
          :pending-outgoing (min pending +u64-max+) :utxo-count count)))

;;; --- BYOE entropy (wallet.rs entropy_from_*) ----------------------------------------

(defun dice-char-p (c) (char<= #\1 c #\6))
(defun coin-char-p (c) (find c "01HTht"))

(defun estimate-dice-entropy-bits (rolls)
  (let ((n 0))
    (loop for c across rolls
          unless (apothecary.rpc::rust-whitespace-p c)
            do (if (dice-char-p c)
                   (incf n)
                   (wallet-fail "invalid dice roll character ~a: expected digits '1'..'6' (whitespace ignored)"
                                (apothecary.rpc::rust-debug-char c))))
    (values n (* n (log 6d0 2)))))

(defun estimate-coin-entropy-bits (flips)
  (let ((n 0))
    (loop for c across flips
          unless (apothecary.rpc::rust-whitespace-p c)
            do (if (coin-char-p c)
                   (incf n)
                   (wallet-fail "invalid coin flip character ~a: expected '0', '1', 'H', 'T', 'h', or 't' (whitespace ignored)"
                                (apothecary.rpc::rust-debug-char c))))
    (values n (float n 1d0))))

(defun blake3-of (&rest parts)
  (let ((st (natrium:make-blake3-state)))
    (dolist (p parts) (natrium:blake3-update st (if (stringp p) (utf8 p) (coerce p 'octets))))
    (natrium:blake3-final st)))

(defun entropy-from-dice-rolls (rolls mix-os-rng)
  (let ((normalized (with-output-to-string (s)
                      (loop for c across rolls
                            unless (apothecary.rpc::rust-whitespace-p c)
                              do (if (dice-char-p c)
                                     (write-char c s)
                                     (wallet-fail "invalid dice roll character ~a: expected digits '1'..'6' (whitespace ignored)"
                                                  (apothecary.rpc::rust-debug-char c)))))))
    (when (zerop (length normalized)) (wallet-fail "dice entropy input cannot be empty"))
    (when (and (not mix-os-rng) (< (length normalized) +min-dice-rolls-pure+))
      (wallet-fail "pure dice entropy requires at least ~d rolls (~~256 bits), got ~d (~,1f bits)"
                   +min-dice-rolls-pure+ (length normalized) (* (length normalized) (log 6d0 2))))
    (if mix-os-rng
        (blake3-of "scruple-byoe-dice-v1" normalized (make-octets 1) (natrium:random-bytes 32))
        (blake3-of "scruple-byoe-dice-v1" normalized))))

(defun entropy-from-coin-flips (flips mix-os-rng)
  (let ((normalized (with-output-to-string (s)
                      (loop for c across flips
                            unless (apothecary.rpc::rust-whitespace-p c)
                              do (cond ((find c "0Tt") (write-char #\0 s))
                                       ((find c "1Hh") (write-char #\1 s))
                                       (t (wallet-fail "invalid coin flip character ~a: expected '0', '1', 'H', 'T', 'h', or 't' (whitespace ignored)"
                                                       (apothecary.rpc::rust-debug-char c))))))))
    (when (zerop (length normalized)) (wallet-fail "coin flip entropy input cannot be empty"))
    (when (and (not mix-os-rng) (< (length normalized) +min-coin-flips-pure+))
      (wallet-fail "pure coin flip entropy requires at least ~d flips (256 bits), got ~d"
                   +min-coin-flips-pure+ (length normalized)))
    (if mix-os-rng
        (blake3-of "scruple-byoe-coins-v1" normalized (make-octets 1) (natrium:random-bytes 32))
        (blake3-of "scruple-byoe-coins-v1" normalized))))

(defun entropy-from-hex (hex-str mix-os-rng)
  (let* ((trimmed (rust-trim hex-str))
         (cleaned (if (and (>= (length trimmed) 2) (or (string= "0x" trimmed :end2 2) (string= "0X" trimmed :end2 2)))
                      (subseq trimmed 2) trimmed))
         (len (length (utf8 cleaned))))
    (unless (= len 64)
      (wallet-fail "hex entropy must be exactly 64 hex characters (32 bytes), got ~d characters" len))
    (multiple-value-bind (raw err) (hex-decode cleaned)
      (when err (wallet-fail "invalid hex entropy: ~a" err))
      (if mix-os-rng
          (blake3-of "scruple-byoe-hex-v1" raw (natrium:random-bytes 32))
          raw))))

(defun entropy-from-text (text mix-os-rng)
  (let ((bytes (utf8 text)))
    (when (zerop (length bytes)) (wallet-fail "text entropy input cannot be empty"))
    (when (and (not mix-os-rng) (< (length bytes) 32))
      (wallet-fail "pure text entropy requires at least 32 bytes, got ~d bytes (or enable OS RNG mixing)" (length bytes)))
    (if mix-os-rng
        (let ((le (make-octets 8)))
          (dotimes (i 8) (setf (aref le i) (ldb (byte 8 (* 8 i)) (length bytes))))
          (blake3-of "scruple-byoe-text-v1-mixed" le bytes (natrium:random-bytes 32)))
        (blake3-of "scruple-byoe-text-v1" bytes))))

;;; --- files: reading, atomic 0600 writes, the sidecar lock ---------------------------

(defun read-file-bytes (path)
  "fs::read: the bytes of PATH, or WalletError::Io with the OS error."
  (with-io-errors
    (let ((fd (sb-posix:open (native path) sb-posix:o-rdonly)))
      (unwind-protect
           (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
                 (buf (make-octets 65536)))
             (loop
               (let ((n (sb-sys:with-pinned-objects (buf)
                          (sb-unix:unix-read fd (sb-sys:vector-sap buf) (length buf)))))
                 (cond ((null n) (error 'sb-posix:syscall-error :errno (sb-alien:extern-alien "errno" sb-alien:int)
                                                                :name "read"))
                       ((zerop n) (return (coerce out 'octets)))
                       (t (loop for i below n do (vector-push-extend (aref buf i) out)))))))
        (sb-posix:close fd)))))

(defun read-file-string-bytes (path)
  "fs::read_to_string: the file's bytes (validated UTF-8), or WalletError::Io."
  (let ((bytes (read-file-bytes path)))
    (unless (apothecary.rpc::utf8-decode-strict bytes)
      (wallet-error :io "stream did not contain valid UTF-8"))
    bytes))

(defun native (path) (sb-ext:native-namestring path))

(defun path-parent (path)
  (let ((s (native path)))
    (let ((slash (position #\/ s :from-end t)))
      (and slash (if (zerop slash) "/" (subseq s 0 slash))))))

(defun path-file-name (path)
  (let* ((s (native path)) (slash (position #\/ s :from-end t)))
    (if slash (subseq s (1+ slash)) s)))

(defun write-file-atomic-0600 (path data)
  "write_file_atomic_0600: write a 0600 temp file beside PATH, fsync, rename over PATH."
  (let* ((parent (path-parent path))
         (name (let ((n (path-file-name path))) (if (plusp (length n)) n "wallet.json")))
         (tmp-name (format nil ".~a.tmp.~d.~a" name (sb-posix:getpid) (hex (natrium:random-bytes 8))))
         (tmp (if (and parent (plusp (length parent)))
                  (concatenate 'string (string-right-trim "/" parent) "/" tmp-name)
                  tmp-name)))
    (when (and parent (plusp (length parent)))
      (with-io-errors (ensure-directories-exist (concatenate 'string (string-right-trim "/" parent) "/"))))
    (handler-case
        (let ((fd (sb-posix:open tmp (logior sb-posix:o-wronly sb-posix:o-creat sb-posix:o-excl) #o600)))
          (unwind-protect
               (let ((pos 0) (n (length data)))
                 (sb-sys:with-pinned-objects (data)
                   (loop while (< pos n)
                         do (let ((w (sb-unix:unix-write fd data pos (- n pos))))
                              (unless (and w (plusp w))
                                (error 'sb-posix:syscall-error :errno (sb-alien:extern-alien "errno" sb-alien:int)
                                                               :name "write"))
                              (incf pos w))))
                 (sb-posix:fsync fd))
            (sb-posix:close fd))
          (sb-posix:rename tmp (native path)))
      (sb-posix:syscall-error (e)
        (ignore-errors (sb-posix:unlink tmp))
        (wallet-error :io "~a" (io-error-text (sb-posix:syscall-errno e)))))))

(defun lock-path-for (wallet-path) (concatenate 'string (native wallet-path) ".lock"))

(defun acquire-wallet-lock (wallet-path)
  "WalletFileLock::acquire: an exclusive non-blocking flock on <wallet>.lock (0600).
Returns the lock (pass it to RELEASE-WALLET-LOCK), or signals :locked."
  (let* ((lock-path (lock-path-for wallet-path))
         (parent (path-parent lock-path)))
    (when (and parent (plusp (length parent)))
      (with-io-errors (ensure-directories-exist (concatenate 'string (string-right-trim "/" parent) "/"))))
    (let ((fd (handler-case (sb-posix:open lock-path (logior sb-posix:o-rdwr sb-posix:o-creat) #o600)
                (sb-posix:syscall-error (e) (wallet-error :io "~a" (io-error-text (sb-posix:syscall-errno e)))))))
      (let ((r (sb-alien:alien-funcall (sb-alien:extern-alien "flock" (function sb-alien:int sb-alien:int sb-alien:int))
                                       fd 6)))                          ; LOCK_EX | LOCK_NB
        (if (zerop r)
            (list :fd fd :path lock-path)
            (let ((errno (sb-alien:extern-alien "errno" sb-alien:int)))
              (sb-posix:close fd)
              (if (= errno sb-posix:ewouldblock)
                  (wallet-error :locked "~a" (native wallet-path))
                  (wallet-error :io "~a" (io-error-text errno)))))))))

(defun release-wallet-lock (lock)
  (when lock
    (let ((fd (getf lock :fd)))
      (when fd
        (ignore-errors (sb-alien:alien-funcall
                        (sb-alien:extern-alien "flock" (function sb-alien:int sb-alien:int sb-alien:int)) fd 8))
        (ignore-errors (sb-posix:close fd))
        (setf (getf lock :fd) nil)))))

(defmacro with-wallet-lock ((var path) &body body)
  `(let ((,var (acquire-wallet-lock ,path)))
     (unwind-protect (progn ,@body) (release-wallet-lock ,var))))

;;; --- load / save --------------------------------------------------------------------

(defun encrypted-file-p (path)
  "Wallet::is_encrypted_file: parse as a JSON Value and read `encrypted` as a bool."
  (let* ((bytes (read-file-string-bytes path))
         (v (json-error->wallet (lambda () (json-from-bytes bytes :value)))))
    (eq (apothecary.rpc::jget v "encrypted") :true)))

(defun load-wallet (path &optional passphrase)
  "Wallet::load: encrypted envelopes (with PASSPHRASE), plaintext envelopes, and
legacy raw wallet JSON."
  (let* ((bytes (read-file-string-bytes path))
         (probe (json-error->wallet (lambda () (json-from-bytes bytes '(:struct :envelope-probe))))))
    (if (fget probe "encrypted")
        (let ((env (json-error->wallet (lambda () (json-from-bytes bytes '(:struct :envelope))))))
          (cond ((fget env "encrypted")
                 (unless passphrase (wallet-error :requires-passphrase ""))
                 (decrypt-envelope env passphrase))
                (t
                 (unless (= (fget env "version") +wallet-format-version+)
                   (wallet-fail "unsupported wallet format version ~d" (fget env "version")))
                 (let ((a (or (fget env "wallet") (wallet-fail "unencrypted wallet envelope missing payload"))))
                   (validate-and-normalize (alist->wallet a))))))
        (validate-and-normalize
         (alist->wallet (json-error->wallet (lambda () (json-from-bytes bytes '(:struct :wallet)))))))))

(defun envelope-aad (version m-cost t-cost p-cost salt-hex)
  (format nil "scruple-wallet-v~d:argon2id:~d:~d:~d:~a" version m-cost t-cost p-cost salt-hex))

(defun derive-argon2id-key (passphrase salt m-cost t-cost p-cost)
  "derive_argon2id_key: a 32-byte Argon2id v0x13 key.  natrium:argon2id is looked up
at run time so apothecary still builds against a natrium without Argon2."
  (let ((f (let ((s (find-symbol "ARGON2ID" "NATRIUM"))) (and s (fboundp s) (symbol-function s)))))
    (unless f
      (wallet-error :unavailable "encrypted wallets need Argon2id, which this natrium does not have (natrium branch argon2id)"))
    (funcall f (utf8 passphrase) salt :memory m-cost :iterations t-cost :parallelism p-cost :tag-length 32)))

(defun decrypt-envelope (env passphrase)
  (flet ((fail () (wallet-error :decryption-failed "")))
    (unless (= (fget env "version") +wallet-format-version+)
      (wallet-fail "unsupported wallet format version ~d" (fget env "version")))
    (unless (equal (fget env "kdf") "argon2id") (fail))
    (let ((m (or (fget env "kdf_m_cost") (fail))) (tc (or (fget env "kdf_t_cost") (fail)))
          (pc (or (fget env "kdf_p_cost") (fail))))
      (unless (and (<= 1 m +max-argon2-m-cost+) (<= 1 tc +max-argon2-t-cost+) (<= 1 pc +max-argon2-p-cost+))
        (fail))
      (let* ((salt-hex (or (fget env "salt_hex") (fail)))
             (nonce-hex (or (fget env "nonce_hex") (fail)))
             (ct-hex (or (fget env "ciphertext_hex") (fail)))
             (salt (multiple-value-bind (b err) (hex-decode salt-hex) (if (or err (/= (length b) +salt-len+)) (fail) b)))
             (nonce (multiple-value-bind (b err) (hex-decode nonce-hex) (if (or err (/= (length b) +nonce-len+)) (fail) b)))
             (ct (multiple-value-bind (b err) (hex-decode ct-hex) (if err (fail) b))))
        (when (< (length ct) 16) (fail))
        (let* ((key (handler-case (derive-argon2id-key passphrase salt m tc pc)
                      (wallet-error (e) (error e))
                      (error () (fail))))
               (aad (utf8 (envelope-aad (fget env "version") m tc pc salt-hex)))
               (plain (natrium:chacha20-poly1305-decrypt key nonce (subseq ct 0 (- (length ct) 16))
                                                         (subseq ct (- (length ct) 16)) aad)))
          (fill key 0)
          (unless plain (fail))
          (let ((a (json-error->wallet (lambda () (json-from-bytes plain '(:struct :wallet))) :decryption-failed)))
            (fill plain 0)
            (validate-and-normalize (alist->wallet a))))))))

(defun save-wallet (w path)
  "Wallet::save: the plaintext envelope, pretty JSON, atomic 0600."
  (write-file-atomic-0600
   path (utf8 (json-string (list :obj (cons "version" +wallet-format-version+) (cons "encrypted" :false)
                                 (cons "wallet" (wallet-json w)))
                           :pretty t))))

(defun save-wallet-encrypted (w path passphrase)
  "Wallet::save_encrypted: Argon2id(19456 KiB, 2, 1) + ChaCha20-Poly1305, fresh salt
and nonce, header bound as AAD."
  (when (zerop (length passphrase)) (wallet-error :encryption-failed "passphrase cannot be empty"))
  (let* ((salt (natrium:random-bytes +salt-len+))
         (nonce (natrium:random-bytes +nonce-len+))
         (key (derive-argon2id-key passphrase salt +argon2-m-cost+ +argon2-t-cost+ +argon2-p-cost+))
         (salt-hex (hex salt))
         (aad (utf8 (envelope-aad +wallet-format-version+ +argon2-m-cost+ +argon2-t-cost+ +argon2-p-cost+ salt-hex)))
         (plain (utf8 (json-string (wallet-json w)))))
    (multiple-value-bind (ct tag) (natrium:chacha20-poly1305-encrypt key nonce plain aad)
      (fill key 0) (fill plain 0)
      (write-file-atomic-0600
       path (utf8 (json-string (list :obj (cons "version" +wallet-format-version+) (cons "encrypted" :true)
                                     (cons "kdf" "argon2id") (cons "kdf_m_cost" +argon2-m-cost+)
                                     (cons "kdf_t_cost" +argon2-t-cost+) (cons "kdf_p_cost" +argon2-p-cost+)
                                     (cons "salt_hex" salt-hex) (cons "nonce_hex" (hex nonce))
                                     (cons "ciphertext_hex" (concatenate 'string (hex ct) (hex tag))))
                               :pretty t))))))

(defun save-with-passphrase (w path passphrase)
  (if passphrase (save-wallet-encrypted w path passphrase) (save-wallet w path)))

;;; --- transaction building -------------------------------------------------------------
;;; Spendable coins are (outpoint-key . utxo) pairs.  Building stops short of nothing:
;;; it signs through SIGN-MESSAGE, so it needs SQIsign signing; everything up to the
;;; signature (selection, fees, change, the unsigned transaction and its sighash) is
;;; plain Lisp.

(defconstant +dust-floor+ 5000)
(defconstant +min-relay-fee-per-byte+ 1)
(defconstant +max-standard-tx-outputs+ 64)
(defconstant +max-tx-size+ 100000)
(defconstant +min-tx-auth-bytes+ (+ 1 +pk-len+ +sig-len+))

(defclass tx-preview ()
  ((exact-bytes :initarg :exact-bytes :reader preview-exact-bytes)
   (fee :initarg :fee :reader preview-fee)
   (send-amount :initarg :send-amount :reader preview-send-amount)
   (change-amount :initarg :change-amount :initform 0 :reader preview-change-amount)
   (change-absorbed-as-fee :initarg :change-absorbed-as-fee :initform 0 :reader preview-change-absorbed-as-fee)
   (input-count :initarg :input-count :reader preview-input-count)
   (output-count :initarg :output-count :reader preview-output-count))
  (:documentation "TxBuildPreview: exact size, fee, amounts and I/O counts."))

(defun preview-effective-fee-rate (p)
  "fee / exact_bytes as an exact rational (the reference's f64 division, before {:.2})."
  (/ (preview-fee p) (max 1 (preview-exact-bytes p))))

(defun make-preview (bytes fee send change absorbed nin nout)
  (make-instance 'tx-preview :exact-bytes bytes :fee fee :send-amount send :change-amount change
                             :change-absorbed-as-fee absorbed :input-count nin :output-count nout))

(defun op-string (key) (format nil "~d:~d:~d" (ash key -64) (ldb (byte 32 32) key) (ldb (byte 32 0) key)))
(defun coin-amount (c) (output-amount (utxo-output (cdr c))))
(defun coin-hash (c) (output-addr-hash (utxo-output (cdr c))))
(defun coin-version (c) (output-addr-version (utxo-output (cdr c))))

(defun amount-desc< (a b)
  "Largest amount first, ties by outpoint ascending."
  (let ((x (coin-amount a)) (y (coin-amount b)))
    (or (> x y) (and (= x y) (< (car a) (car b))))))

(defun make-output (version hash amount)
  (make-instance 'output :addr-version version :addr-hash hash :amount amount))

(defun zero-hash () (make-octets 32))

(defun sort-outputs (outputs) (sort (copy-list outputs) #'apothecary.chain::output<))

(defun exact-v1-tx-bytes (input-keys outputs signer-count)
  "exact_v1_tx_bytes_with_outputs: the body encoding plus one auth record per signer."
  (let ((enc (make-encoder)))
    (write-u8 enc 0)
    (write-varint enc (length input-keys))
    (dolist (k input-keys) (encode (key-outpoint k) enc))
    (write-varint enc (length outputs))
    (dolist (o outputs) (encode o enc))
    (write-varint enc signer-count)
    (+ (length (encoder-bytes enc)) (* signer-count +min-tx-auth-bytes+))))

(defun dedupe-coins (coins)
  (let ((seen (make-hash-table)))
    (remove-if (lambda (c) (prog1 (gethash (car c) seen) (setf (gethash (car c) seen) t))) coins)))

(defun owned-key-map (w)
  (let ((h (make-hash-table :test #'equalp)))
    (dolist (k (wallet-keys w) h) (setf (gethash (key-addr-hash k) h) k))))

(defun signers-of (key-map coins)
  "BTreeMap<Hash32, KeyRecord> of the coins' owners: an alist sorted by hash."
  (let ((h (make-hash-table :test #'equalp)))
    (dolist (c coins)
      (setf (gethash (coin-hash c) h)
            (or (gethash (coin-hash c) key-map) (wallet-fail "missing key for selected UTXO"))))
    (sort (loop for k being the hash-keys of h using (hash-value v) collect (cons k v)) #'bytes< :key #'car)))

(defun u64-add (a b what)
  (let ((s (+ a b))) (when (> s +u64-max+) (wallet-fail "~a" what)) s))

(defun sum-coins (coins)
  (reduce (lambda (acc c) (u64-add acc (coin-amount c) "input sum overflow")) coins :initial-value 0))

(defun fee-for (bytes rate)
  (let ((f (* bytes rate))) (when (> f +u64-max+) (wallet-fail "fee calculation overflow")) f))

(defun locked-notes (pending frozen)
  (format nil "~{~a~^, ~}"
          (append (and (plusp pending) (list (format nil "~d grains locked in pending outgoing txs" pending)))
                  (and (plusp frozen) (list (format nil "~d grains frozen" frozen))))))

(defun check-recipient-version (v)
  (unless (apothecary.chain::supported-addr-version-p v) (wallet-fail "unsupported recipient address version ~d" v)))

(defun coin-control-plan (w selected rver rhash amount fee-rate fee-override)
  "prepare_coin_control_plan: (values input-keys spent-utxos signers preview)."
  (check-recipient-version rver)
  (let ((key-map (owned-key-map w)) (picked '()))
    (dolist (c (dedupe-coins selected))
      (let ((op (op-string (car c))))
        (cond ((frozen-p w (car c)) (wallet-fail "selected UTXO ~a is frozen; unfreeze it before spending" op))
              ((pending-p w (car c)) (wallet-fail "selected UTXO ~a is already locked in a pending outgoing transaction" op))
              ((/= (coin-version c) +addr-version-v1+)
               (wallet-fail "selected UTXO ~a is not a v1 single-sig output (version ~d)" op (coin-version c)))
              ((zerop (coin-amount c)) (wallet-fail "selected UTXO ~a has zero value" op))
              ((not (gethash (coin-hash c) key-map)) (wallet-fail "wallet does not own key for selected UTXO ~a" op)))
        (push c picked)))
    (when (null picked) (wallet-fail "no UTXOs selected for transaction"))
    (when (> (length picked) +max-tx-io+)
      (wallet-fail "transaction requires ~d inputs, exceeding MAX_TX_IO (~d)" (length picked) +max-tx-io+))
    (let* ((sorted (sort (nreverse picked) #'< :key #'car))
           (inputs (mapcar #'car sorted))
           (spent (mapcar #'cdr sorted))
           (total-in (sum-coins sorted))
           (signers (signers-of key-map sorted))
           (nsig (length signers))
           (rate (max fee-rate +min-relay-fee-per-byte+))
           (override (or fee-override 0)))
      (flet ((bytes (outs) (exact-v1-tx-bytes inputs outs nsig))
             (too-big (b) (wallet-fail "transaction size ~d bytes exceeds MAX_TX_SIZE (~d)" b +max-tx-size+)))
        (values
         inputs spent signers
         (if (null amount)
             ;; send max: one output, zero change, converge on the exact size
             (let ((send-est total-in) (best nil))
               (loop repeat 4
                     do (let ((b (bytes (list (make-output rver rhash send-est)))))
                          (when (> b +max-tx-size+) (too-big b))
                          (let ((fee (max (fee-for b rate) override)))
                            (when (<= total-in fee)
                              (wallet-fail "insufficient selected funds for send-max fee: have ~d, fee ~d" total-in fee))
                            (let* ((cand (- total-in fee))
                                   (actual (bytes (list (make-output rver rhash cand)))))
                              (if (<= actual b)
                                  (progn (setf best (list actual fee cand))
                                         (when (= actual b) (return))
                                         (setf send-est cand))
                                  (return))))))
               (unless best (wallet-fail "failed to converge on exact send-max transaction size"))
               (destructuring-bind (b fee send) best
                 (when (< send +dust-floor+)
                   (wallet-fail "send-max amount ~d after fee ~d is below dust floor ~d" send fee +dust-floor+))
                 (make-preview b fee send 0 0 (length inputs) 1)))
             (progn
               (when (< amount +dust-floor+)
                 (wallet-fail "send amount ~d is below dust floor ~d" amount +dust-floor+))
               (let ((recip (make-output rver rhash amount)) (best-two nil) (blocked nil))
                 (when (> total-in amount)
                   (let ((change-est (- total-in amount)))
                     (loop repeat 4
                           do (let ((b2 (bytes (list recip (make-output 1 (zero-hash) change-est)))))
                                (when (> b2 +max-tx-size+) (setf blocked t) (return))
                                (let* ((fee2 (max (fee-for b2 rate) override))
                                       (target2 (u64-add amount fee2 "amount + fee overflow")))
                                  (when (< total-in target2) (return))
                                  (let ((rem (- total-in target2)))
                                    (when (< rem +dust-floor+) (return))
                                    (let ((actual (bytes (list recip (make-output 1 (zero-hash) rem)))))
                                      (if (<= actual b2)
                                          (progn (setf best-two (list actual fee2 rem))
                                                 (when (= actual b2) (return))
                                                 (setf change-est rem))
                                          (return)))))))))
                 (if best-two
                     (destructuring-bind (b fee change) best-two
                       (make-preview b fee amount change 0 (length inputs) 2))
                     (let ((b1 (bytes (list recip))))
                       (when (> b1 +max-tx-size+) (too-big b1))
                       (let* ((req (max (fee-for b1 rate) override))
                              (target (u64-add amount req "amount + fee overflow")))
                         (when (< total-in target)
                           (wallet-fail "insufficient selected funds: have ~d, need ~d (amount ~d + fee ~d)"
                                        total-in target amount req))
                         (let* ((total-fee (- total-in amount)) (absorbed (- total-fee req)))
                           (when (and blocked (>= absorbed +dust-floor+))
                             (wallet-fail "adding a change output exceeds MAX_TX_SIZE (~d); refusing to burn ~d grains as excess fee (use fewer inputs or Send Max)"
                                          +max-tx-size+ absorbed))
                           (make-preview b1 total-fee amount 0 absorbed (length inputs) 1)))))))))))))

(defun preview-coin-control-tx (w selected rver rhash amount fee-rate fee-override)
  (nth-value 3 (coin-control-plan w selected rver rhash amount fee-rate fee-override)))

(defun split-owned (w coins key-map)
  "Owned, non-pending, non-frozen v1 coins; (values owned pending-total frozen-total)."
  (let ((owned '()) (pending 0) (frozen 0))
    (dolist (c (dedupe-coins coins))
      (when (and (= (coin-version c) +addr-version-v1+) (plusp (coin-amount c)) (gethash (coin-hash c) key-map))
        (cond ((pending-p w (car c)) (incf pending (coin-amount c)))
              ((frozen-p w (car c)) (incf frozen (coin-amount c)))
              (t (push c owned)))))
    (values (nreverse owned) (min pending +u64-max+) (min frozen +u64-max+))))

(defun economical-coins (owned rate)
  "Drop address groups that cannot pay their own marginal fee: (values coins uneconomical-count)."
  (let ((by-addr (make-hash-table :test #'equalp)) (economical '()) (dust 0)
        (same-cost (* 5 rate)))
    (dolist (c owned) (push c (gethash (coin-hash c) by-addr)))
    (loop for grp being the hash-values of by-addr
          do (let ((positive '()) (sum 0))
               (dolist (c (sort (copy-list grp) #'amount-desc<))
                 (if (> (coin-amount c) same-cost)
                     (progn (incf sum (coin-amount c)) (push c positive))
                     (incf dust)))
               (setf positive (nreverse positive))
               (if (and positive (> (min sum +u64-max+) (+ (* +min-tx-auth-bytes+ rate) (* (length positive) same-cost))))
                   (setf economical (append economical positive))
                   (incf dust (length positive)))))
    (values economical dust)))

(defun greedy-pick-best (remaining selected-addrs rate)
  "The coin with the largest effective value (amount - marginal fee), then the larger
amount, then the smaller outpoint."
  (let ((new-cost (* (+ +min-tx-auth-bytes+ 5) rate)) (same-cost (* 5 rate)) (best nil) (best-key nil))
    (dolist (c remaining best)
      (let* ((eff (- (coin-amount c) (if (gethash (coin-hash c) selected-addrs) same-cost new-cost)))
             (key (list eff (coin-amount c) (- (car c)))))
        (when (or (null best-key)
                  (let ((a key) (b best-key))
                    (or (> (first a) (first b))
                        (and (= (first a) (first b))
                             (or (> (second a) (second b))
                                 (and (= (second a) (second b)) (> (third a) (third b))))))))
          (setf best c best-key key))))))

(defun select-coins-for-fee-rate (w spendable rver rhash amount fee-rate fee-override)
  "select_coins_for_fee_rate: (values picked preview)."
  (check-recipient-version rver)
  (when (and amount (< amount +dust-floor+))
    (wallet-fail "send amount ~d is below dust floor ~d" amount +dust-floor+))
  (multiple-value-bind (owned pending frozen) (split-owned w spendable (owned-key-map w))
    (when (null owned)
      (if (or (plusp pending) (plusp frozen))
          (wallet-fail "no spendable UTXOs available (~a)" (locked-notes pending frozen))
          (wallet-fail "no spendable mature UTXOs available")))
    (let ((rate (max fee-rate +min-relay-fee-per-byte+)))
      (multiple-value-bind (economical dust) (economical-coins owned rate)
        (when (null economical)
          (wallet-fail "no economical UTXOs at ~d gr/B (~d dust UTXO(s) cost more in fee than their value)" rate dust))
        (when (null amount)
          (let ((sorted (sort (copy-list economical) #'amount-desc<)))
            (return-from select-coins-for-fee-rate
              (values sorted (preview-coin-control-tx w sorted rver rhash nil fee-rate fee-override)))))
        (let ((remaining (copy-list economical)) (selected (make-hash-table :test #'equalp))
              (picked '()) (total 0) (last-err nil))
          (loop while remaining
                do (let ((c (greedy-pick-best remaining selected rate)))
                     (setf remaining (remove c remaining :test #'eq))
                     (setf (gethash (coin-hash c) selected) t)
                     (setf total (u64-add total (coin-amount c) "input sum overflow"))
                     (setf picked (append picked (list c)))
                     (when (> (length picked) +max-tx-io+)
                       (wallet-fail "transaction requires ~d inputs, exceeding MAX_TX_IO (~d)" (length picked) +max-tx-io+))
                     (when (>= total amount)
                       (handler-case
                           (return-from select-coins-for-fee-rate
                             (values picked (preview-coin-control-tx w picked rver rhash amount fee-rate fee-override)))
                         (wallet-error (e)
                           (if (search "insufficient" (wallet-error-text e)) (setf last-err e) (error e)))))))
          (when (or (plusp pending) (plusp frozen))
            (wallet-fail "insufficient spendable funds: have ~d (~a)" total (locked-notes pending frozen)))
          (if last-err
              (error last-err)
              (wallet-fail "insufficient mature funds: have ~d, need at least ~d plus fee" total amount)))))))

(defun unsigned-tx (input-keys outputs)
  (make-instance 'transaction :inputs (mapcar #'key-outpoint input-keys) :outputs outputs :auth '()))

(defun sign-tx (tx spent signers)
  "Sign TX's sighash with every signer (sorted by address hash) -> a new transaction."
  (let ((digest (sighash tx spent)))
    (make-instance 'transaction
                   :inputs (tx-inputs tx) :outputs (tx-outputs tx)
                   :auth (loop for (nil . rec) in signers
                               collect (make-instance 'single-sig :pubkey (key-pubkey-bytes rec)
                                                                  :sig (sign-message (key-secret-key-bytes rec) digest))))))

(defvar *unsigned-hook* nil
  "Tests: when non-NIL, called with (unsigned-tx spent-utxos signers) before signing.")

(defun finish-tx (inputs outputs spent signers)
  (let ((tx (unsigned-tx inputs (sort-outputs outputs))))
    (when *unsigned-hook* (funcall *unsigned-hook* tx spent signers))
    (sign-tx tx spent signers)))

(defun build-and-sign-tx-coin-control (w selected rver rhash amount fee-rate fee-override used-p)
  "build_and_sign_tx_coin_control: (values tx preview)."
  (multiple-value-bind (inputs spent signers preview)
      (coin-control-plan w selected rver rhash amount fee-rate fee-override)
    (let ((outputs (list (make-output rver rhash (preview-send-amount preview)))))
      (when (>= (preview-change-amount preview) +dust-floor+)
        (let ((chg (try-next-unused-change-address w used-p)))
          (push (make-output 1 (key-addr-hash chg) (preview-change-amount preview)) outputs)))
      (values (finish-tx inputs outputs spent signers) preview))))

(defun select-max-fitting-coins (w spendable rver rhash fee-rate fee-override)
  "select_max_fitting_coins: (values picked preview skipped-count)."
  (check-recipient-version rver)
  (let* ((key-map (owned-key-map w)) (rate (max fee-rate +min-relay-fee-per-byte+)) (same-cost (* 5 rate))
         (by-addr (make-hash-table :test #'equalp)) (eligible 0) (groups '()))
    (dolist (c (dedupe-coins spendable))
      (when (and (= (coin-version c) +addr-version-v1+) (plusp (coin-amount c)) (gethash (coin-hash c) key-map)
                 (not (pending-p w (car c))) (not (frozen-p w (car c))))
        (incf eligible)
        (push c (gethash (coin-hash c) by-addr))))
    (when (zerop eligible) (wallet-fail "no spendable mature UTXOs available"))
    (loop for grp being the hash-values of by-addr
          do (let ((pos (remove-if-not (lambda (c) (> (coin-amount c) same-cost)) (sort (copy-list grp) #'amount-desc<))))
               (let ((sum (min +u64-max+ (reduce #'+ pos :key #'coin-amount)))
                     (cost (+ (* +min-tx-auth-bytes+ rate) (* (length pos) same-cost))))
                 (when (and pos (> sum cost)) (push (cons (- sum cost) pos) groups)))))
    (when (null groups) (wallet-fail "no economical UTXOs available at ~d gr/B" rate))
    (setf groups (stable-sort groups #'> :key #'car))
    (let ((picked '()) (addrs (make-hash-table :test #'equalp)) (est 55))
      (dolist (g groups)
        (dolist (c (cdr g))
          (when (>= (length picked) +max-tx-io+) (return))
          (let* ((new (not (gethash (coin-hash c) addrs)))
                 (delta (+ 8 (if new +min-tx-auth-bytes+ 0))))
            (if (> (+ est delta) +max-tx-size+)
                (if new (return) nil)
                (progn (when new (setf (gethash (coin-hash c) addrs) t))
                       (incf est delta)
                       (setf picked (append picked (list c))))))))
      (loop while picked
            do (handler-case
                   (let ((p (preview-coin-control-tx w picked rver rhash nil fee-rate fee-override)))
                     (return-from select-max-fitting-coins (values picked p (max 0 (- eligible (length picked))))))
                 (wallet-error (e)
                   (if (search "MAX_TX_SIZE" (wallet-error-text e)) (setf picked (butlast picked)) (error e)))))
      (wallet-fail "unable to fit any UTXO within MAX_TX_SIZE"))))

(defun build-and-sign-multi-recipient-tx (w spendable explicit recipients fee-rate fee-override used-p)
  "build_and_sign_multi_recipient_tx.  RECIPIENTS: list of (version hash amount);
EXPLICIT: coins to spend exclusively, or NIL.  (values tx preview)."
  (when (or (null recipients) (> (length recipients) +max-standard-tx-outputs+))
    (wallet-fail "recipient count ~d out of range 1..=~d" (length recipients) +max-standard-tx-outputs+))
  (let ((total-send 0) (base '()))
    (loop for (ver hash amt) in recipients
          do (check-recipient-version ver)
             (when (< amt +dust-floor+) (wallet-fail "recipient amount ~d is below dust floor ~d" amt +dust-floor+))
             (setf total-send (u64-add total-send amt "recipient output sum overflow"))
             (push (make-output ver hash amt) base))
    (setf base (nreverse base))
    (let* ((key-map (owned-key-map w)) (rate (max fee-rate +min-relay-fee-per-byte+)) (override (or fee-override 0)))
      (labels ((plan (sel)
                 (when (null sel) (wallet-fail "no UTXOs selected"))
                 (when (> (length sel) +max-tx-io+)
                   (wallet-fail "transaction requires ~d inputs, exceeding MAX_TX_IO (~d)" (length sel) +max-tx-io+))
                 (let* ((sorted (sort (copy-list sel) #'< :key #'car))
                        (inputs (mapcar #'car sorted)) (spent (mapcar #'cdr sorted))
                        (total-in (sum-coins sorted)) (signers (signers-of key-map sorted)) (nsig (length signers))
                        (best nil) (blocked nil))
                   (flet ((bytes (outs) (exact-v1-tx-bytes inputs outs nsig)))
                     (when (> total-in total-send)
                       (if (>= (length base) +max-standard-tx-outputs+)
                           (setf blocked "MAX_STANDARD_TX_OUTPUTS")
                           (let ((change-est (- total-in total-send)))
                             (loop repeat 4
                                   do (let ((b (bytes (append base (list (make-output 1 (zero-hash) change-est))))))
                                        (when (> b +max-tx-size+) (setf blocked "MAX_TX_SIZE") (return))
                                        (let* ((fee (max (let ((f (* b rate))) (when (> f +u64-max+) (wallet-fail "fee overflow")) f)
                                                         override))
                                               (target (u64-add total-send fee "amount + fee overflow")))
                                          (when (< total-in target) (return))
                                          (let ((rem (- total-in target)))
                                            (when (< rem +dust-floor+) (return))
                                            (let ((actual (bytes (append base (list (make-output 1 (zero-hash) rem))))))
                                              (if (<= actual b)
                                                  (progn (setf best (list actual fee rem))
                                                         (when (= actual b) (return))
                                                         (setf change-est rem))
                                                  (return))))))))))
                     (values inputs spent signers
                             (if best
                                 (destructuring-bind (b fee chg) best
                                   (make-preview b fee total-send chg 0 (length inputs) (1+ (length base))))
                                 (let ((b0 (bytes base)))
                                   (when (> b0 +max-tx-size+)
                                     (wallet-fail "transaction size ~d bytes exceeds MAX_TX_SIZE (~d)" b0 +max-tx-size+))
                                   (let* ((req (max (let ((f (* b0 rate))) (when (> f +u64-max+) (wallet-fail "fee overflow")) f)
                                                    override))
                                          (target (u64-add total-send req "amount + fee overflow")))
                                     (when (< total-in target)
                                       (wallet-fail "insufficient selected funds: have ~d, need ~d" total-in target))
                                     (let* ((total-fee (- total-in total-send)) (absorbed (- total-fee req)))
                                       (when (and blocked (>= absorbed +dust-floor+))
                                         (wallet-fail "adding a change output exceeds ~a; refusing to burn ~d grains as excess fee (use fewer recipients or exact-match inputs)"
                                                      blocked absorbed))
                                       (make-preview b0 total-fee total-send 0 absorbed (length inputs) (length base)))))))))))
        (multiple-value-bind (inputs spent signers preview)
            (if explicit
                (let ((checked '()))
                  (dolist (c (dedupe-coins explicit))
                    (let ((op (op-string (car c))))
                      (cond ((frozen-p w (car c)) (wallet-fail "selected UTXO ~a is frozen" op))
                            ((pending-p w (car c)) (wallet-fail "selected UTXO ~a is locked in a pending outgoing transaction" op))
                            ((or (/= (coin-version c) +addr-version-v1+) (not (gethash (coin-hash c) key-map)))
                             (wallet-fail "wallet does not own v1 key for UTXO ~a" op)))
                      (push c checked)))
                  (plan (nreverse checked)))
                (let ((owned (split-owned w spendable key-map)))
                  (when (null owned)
                    (wallet-fail "insufficient spendable mature funds: have 0, need ~d plus fee" total-send))
                  (multiple-value-bind (economical dust) (economical-coins owned rate)
                    (when (null economical)
                      (wallet-fail "no economical UTXOs at ~d gr/B (~d dust UTXO(s) cost more in fee than their value)" rate dust))
                    (let ((selected (make-hash-table :test #'equalp)) (picked '()) (total 0))
                      (loop while economical
                            do (let ((c (greedy-pick-best economical selected rate)))
                                 (setf economical (remove c economical :test #'eq))
                                 (setf (gethash (coin-hash c) selected) t)
                                 (setf total (u64-add total (coin-amount c) "input sum overflow"))
                                 (setf picked (append picked (list c)))
                                 (when (> (length picked) +max-tx-io+)
                                   (wallet-fail "transaction requires ~d inputs, exceeding MAX_TX_IO (~d)" (length picked) +max-tx-io+))
                                 (when (>= total total-send)
                                   (handler-case (return-from build-and-sign-multi-recipient-tx
                                                   (multiple-value-call #'finish-multi w base used-p (plan picked)))
                                     (wallet-error (e)
                                       (unless (search "insufficient" (wallet-error-text e)) (error e)))))))
                      (wallet-fail "insufficient spendable mature funds: have ~d, need ~d plus fee" total total-send)))))
          (finish-multi w base used-p inputs spent signers preview))))))

(defun finish-multi (w base used-p inputs spent signers preview)
  (let ((outputs (copy-list base)))
    (when (>= (preview-change-amount preview) +dust-floor+)
      (let ((chg (try-next-unused-change-address w used-p)))
        (setf outputs (append outputs (list (make-output 1 (key-addr-hash chg) (preview-change-amount preview)))))))
    (values (finish-tx inputs outputs spent signers) preview)))

(defun build-fee-bump-tx (w old-tx spendable new-fee-rate used-p)
  "build_fee_bump_tx (Ownership-Proven FSS-RBF): (values tx-bump preview)."
  (when (or (coinbase-p old-tx) (null (tx-inputs old-tx)) (null (tx-outputs old-tx)))
    (wallet-fail "cannot fee-bump invalid or coinbase tx"))
  (let ((key-map (owned-key-map w)) (by-op (make-hash-table)))
    (dolist (c spendable) (setf (gethash (car c) by-op) (cdr c)))
    (let ((old-spent '()) (old-in 0))
      (dolist (op (tx-inputs old-tx))
        (let* ((k (outpoint-key op))
               (u (or (gethash k by-op)
                      (wallet-fail "original input ~a is no longer unspent (tx may already be confirmed)" (op-string k)))))
          (unless (= (output-addr-version (utxo-output u)) +addr-version-v1+)
            (wallet-fail "fee bump helper currently supports v1 single-sig wallet inputs"))
          (unless (gethash (output-addr-hash (utxo-output u)) key-map)
            (wallet-fail "wallet does not own original input key"))
          (setf old-in (u64-add old-in (output-amount (utxo-output u)) "input sum overflow"))
          (push (cons k u) old-spent)))
      (setf old-spent (nreverse old-spent))
      (let* ((old-signers (signers-of key-map old-spent))
             (old-out (reduce (lambda (a o) (u64-add a (output-amount o) "output sum overflow")) (tx-outputs old-tx)
                              :initial-value 0)))
        (when (< old-in old-out) (wallet-fail "original tx input sum < output sum"))
        (let* ((old-fee (- old-in old-out))
               (old-size (max 1 (length (to-bytes old-tx))))
               (old-txid (txid old-tx))
               (rate (max new-fee-rate +min-relay-fee-per-byte+)))
          (labels ((required-fee (size)
                     (let ((by-rate (* size rate)))
                       (when (> by-rate +u64-max+) (wallet-fail "fee overflow"))
                       (max by-rate
                            (min +u64-max+ (+ old-fee (* size +min-relay-fee-per-byte+)))
                            (ceiling (+ (* old-fee size) (* +min-relay-fee-per-byte+ size old-size)) old-size))))
                   (owned-v1-p (o) (and (= (output-addr-version o) +addr-version-v1+) (gethash (output-addr-hash o) key-map)))
                   (sign-all (inputs outputs spent signers)
                     (sign-tx (let ((tx (unsigned-tx inputs outputs)))
                                (when *unsigned-hook* (funcall *unsigned-hook* tx spent signers))
                                tx)
                              spent signers)))
            ;; strategy 1: shrink (or drop) our own change output, other outputs untouched
            (let ((chg-idx nil) (chg-key nil))
              (loop for o in (tx-outputs old-tx) for i from 0
                    when (owned-v1-p o)
                      do (let ((key (list (if (key-change-p (gethash (output-addr-hash o) key-map)) 1 0) (output-amount o))))
                           ;; max_by_key keeps the LAST maximum
                           (when (or (null chg-key) (not (or (< (first key) (first chg-key))
                                                             (and (= (first key) (first chg-key)) (< (second key) (second chg-key))))))
                             (setf chg-idx i chg-key key))))
              (when chg-idx
                (let* ((chg-out (nth chg-idx (tx-outputs old-tx)))
                       (chg-rec (gethash (output-addr-hash chg-out) key-map))
                       (others (loop for o in (tx-outputs old-tx) for i from 0 unless (= i chg-idx) collect o))
                       (other-sum (- old-out (output-amount chg-out)))
                       (inputs (mapcar #'outpoint-key (tx-inputs old-tx)))
                       (spent (mapcar #'cdr old-spent))
                       (nsig (length old-signers))
                       (candidate nil))
                  (let* ((b-keep (exact-v1-tx-bytes inputs (append others (list chg-out)) nsig))
                         (req-keep (required-fee b-keep)))
                    (when (and (<= b-keep +max-tx-size+) (>= old-in (min +u64-max+ (+ other-sum req-keep))))
                      (let ((new-chg (- old-in other-sum req-keep)))
                        (when (and (>= new-chg +dust-floor+) (< new-chg (output-amount chg-out)))
                          (let* ((outs (sort-outputs (append others (list (make-output 1 (output-addr-hash chg-out) new-chg)))))
                                 (exact (exact-v1-tx-bytes inputs outs nsig))
                                 (final-fee (- old-in other-sum new-chg)))
                            (when (and (<= exact +max-tx-size+) (>= final-fee (required-fee exact)))
                              (setf candidate (list outs exact final-fee new-chg 0))))))))
                  (when (and (null candidate) others)
                    (let* ((outs (sort-outputs others))
                           (b-drop (exact-v1-tx-bytes inputs outs nsig))
                           (req-drop (required-fee b-drop)))
                      (when (and (<= b-drop +max-tx-size+) (>= old-in (min +u64-max+ (+ other-sum req-drop))))
                        (let ((final-fee (- old-in other-sum)))
                          (setf candidate (list outs b-drop final-fee 0 (- final-fee req-drop)))))))
                  (when candidate
                    (destructuring-bind (outs exact fee chg absorbed) candidate
                      (let* ((new-tx (sign-all inputs outs spent old-signers))
                             (digest (rbf-shrink-sighash old-txid (txid new-tx)))
                             (proof (make-rbf-shrink-proof
                                     old-txid (make-instance 'single-sig :pubkey (key-pubkey-bytes chg-rec)
                                                                         :sig (sign-message (key-secret-key-bytes chg-rec) digest)))))
                        (return-from build-fee-bump-tx
                          (values (make-tx-bump new-tx (list proof))
                                  (make-preview exact fee other-sum chg absorbed
                                                (length (tx-inputs new-tx)) (length (tx-outputs new-tx)))))))))))
            ;; strategy 2: keep every output, add confirmed coins of ours
            (let* ((old-set (key-set (mapcar #'outpoint-key (tx-inputs old-tx))))
                   (allow-change (< (length (tx-outputs old-tx)) +max-standard-tx-outputs+))
                   (extras (sort (copy-list (remove-if-not (lambda (c) (and (not (gethash (car c) old-set))
                                                                 (not (pending-p w (car c))) (not (frozen-p w (car c)))
                                                                 (= (coin-version c) +addr-version-v1+) (plusp (coin-amount c))
                                                                 (gethash (coin-hash c) key-map)))
                                                spendable))
                                 (if allow-change
                                     #'amount-desc<
                                     (lambda (a b) (let ((x (coin-amount a)) (y (coin-amount b)))
                                                     (or (< x y) (and (= x y) (< (car a) (car b)))))))))
                   (combined (copy-list old-spent)) (combined-in old-in) (burn-blocked nil))
              (dolist (extra extras)
                (setf combined-in (u64-add combined-in (coin-amount extra) "input sum overflow"))
                (setf combined (append combined (list extra)))
                (when (> (length combined) +max-tx-io+) (wallet-fail "fee bump exceeds MAX_TX_IO (~d)" +max-tx-io+))
                (let* ((sorted (sort (copy-list combined) #'< :key #'car))
                       (inputs (mapcar #'car sorted)) (spent (mapcar #'cdr sorted))
                       (signers (signers-of key-map combined)) (nsig (length signers))
                       (blocked nil))
                  (if (not allow-change)
                      (setf blocked "MAX_STANDARD_TX_OUTPUTS")
                      (let ((b2 (exact-v1-tx-bytes inputs (append (tx-outputs old-tx)
                                                                  (list (make-output 1 (zero-hash) (- combined-in old-out))))
                                                   nsig)))
                        (if (> b2 +max-tx-size+)
                            (setf blocked "MAX_TX_SIZE")
                            (let ((req (required-fee b2)))
                              (when (>= combined-in (min +u64-max+ (+ old-out req)))
                                (let ((chg (- combined-in old-out req)))
                                  (when (>= chg +dust-floor+)
                                    (let* ((chg-rec (try-next-unused-change-address w used-p))
                                           (outs (sort-outputs (append (tx-outputs old-tx)
                                                                       (list (make-output 1 (key-addr-hash chg-rec) chg)))))
                                           (exact (exact-v1-tx-bytes inputs outs nsig))
                                           (new-tx (sign-all inputs outs spent signers)))
                                      (return-from build-fee-bump-tx
                                        (values (make-tx-bump new-tx '())
                                                (make-preview exact req old-out chg 0
                                                              (length (tx-inputs new-tx)) (length (tx-outputs new-tx)))))))))))))
                  (let ((b1 (exact-v1-tx-bytes inputs (tx-outputs old-tx) nsig)))
                    (when (<= b1 +max-tx-size+)
                      (let ((req (required-fee b1)))
                        (when (>= combined-in (min +u64-max+ (+ old-out req)))
                          (let* ((final-fee (- combined-in old-out)) (absorbed (- final-fee req)))
                            (when (and blocked (>= absorbed +dust-floor+))
                              (setf burn-blocked (list blocked absorbed))
                              (return))
                            (let ((new-tx (sign-all inputs (sort-outputs (tx-outputs old-tx)) spent signers)))
                              (return-from build-fee-bump-tx
                                (values (make-tx-bump new-tx '())
                                        (make-preview b1 final-fee old-out 0 absorbed
                                                      (length (tx-inputs new-tx)) (length (tx-outputs new-tx)))))))))))))
              (when burn-blocked
                (wallet-fail "cannot add change output for fee bump (blocked by ~a) and refusing to burn ~d grains (>= DUST_FLOOR ~d) as excess fee"
                             (first burn-blocked) (second burn-blocked) +dust-floor+))
              (wallet-fail "insufficient change or extra confirmed UTXOs to fund fee bump without altering payment outputs"))))))))
