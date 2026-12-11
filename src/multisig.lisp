;;;; Native M-of-N SQIsign multisig (`xsl2:`), the reference's wallet.rs multisig half:
;;;; the canonical MultisigDescriptor, persisted MultisigVault records (the wallet's
;;;; `multisig_vaults`, with rotating pubkey pools packed as base64url), the
;;;; self-verifying `.scruple-vault.json` backup, vault recovery from cosigner
;;;; mnemonics, and the offline-cosigning PartialTx (propose, sign, merge, finalize,
;;;; the partial.json file).
;;;;
;;;; The xslms1: QR pairing protocol (multisig_qr.rs) is not ported; only the pieces
;;;; the vault model uses from it (roles, label sanitizing, base64url, the security
;;;; code) are here.

(in-package #:apothecary.wallet)

(defconstant +default-vault-pool-size+ 500)
(defconstant +default-backup-reserve-total+ 2500)
(defconstant +max-vault-pool-size+ 20000)
(defconstant +default-vault-gap-limit+ 20)
(defparameter +vault-backup-format-v1+ "scruple-vault-config-v1")
(defconstant +max-label-bytes+ 32)

;;; --- small helpers -----------------------------------------------------------------

(defun u32-le (n)
  (let ((b (make-octets 4))) (dotimes (i 4 b) (setf (aref b i) (ldb (byte 8 (* 8 i)) n)))))

(defun sat32 (n) (min n +u32-max+))

(defun hash-equalp (a b) (equalp a b))

(defun sorted-pubkeys (pubkeys) (sort (copy-list pubkeys) #'bytes<))

(defun network-wire (network) (ecase network (:mainnet 0) (:testnet 1) (:devnet 2)))

(defun network-config-name (network) (ecase network (:mainnet "mainnet") (:testnet "testnet") (:devnet "devnet")))

(defun parse-network-config-name (s)
  (let ((l (string-downcase (rust-trim s))))
    (cond ((string= l "mainnet") :mainnet) ((string= l "testnet") :testnet) ((string= l "devnet") :devnet)
          (t (wallet-fail "unknown vault config network ~a" (apothecary.rpc::rust-debug-str l))))))

;;; --- base64url (multisig_qr.rs: RFC 4648 §5, no padding, canonical bits only) -------

(defparameter +b64url-alphabet+ "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

(defun base64url-encode (bytes)
  (with-output-to-string (s)
    (let ((n (length bytes)) (i 0))
      (flet ((put (v shift) (write-char (char +b64url-alphabet+ (ldb (byte 6 shift) v)) s)))
        (loop while (<= (+ i 3) n)
              do (let ((v (logior (ash (aref bytes i) 16) (ash (aref bytes (+ i 1)) 8) (aref bytes (+ i 2)))))
                   (put v 18) (put v 12) (put v 6) (put v 0))
                 (incf i 3))
        (case (- n i)
          (1 (let ((v (ash (aref bytes i) 16))) (put v 18) (put v 12)))
          (2 (let ((v (logior (ash (aref bytes i) 16) (ash (aref bytes (1+ i)) 8)))) (put v 18) (put v 12) (put v 6))))))))

(defun base64url-decode-strict (s)
  "(values octets NIL) or (values NIL MultisigQrError::Base64 text)."
  (let* ((bytes (utf8 s)) (n (length bytes)) (rem (mod n 4)))
    (flet ((err (fmt &rest args)
             (return-from base64url-decode-strict
               (values nil (format nil "invalid base64url encoding: ~?" fmt args)))))
      (when (= rem 1) (err "invalid base64url length"))
      (let ((vals (make-octets n)))
        (dotimes (i n)
          (let* ((b (aref bytes i))
                 (v (cond ((<= 65 b 90) (- b 65)) ((<= 97 b 122) (+ 26 (- b 97))) ((<= 48 b 57) (+ 52 (- b 48)))
                          ((= b 45) 62) ((= b 95) 63))))
            (unless v
              (cond ((= b 61) (err "padding '=' is not allowed"))
                    ((member b '(32 9 10 12 13)) (err "whitespace is not allowed"))
                    (t (err "invalid character 0x~(~2,'0x~)" b))))
            (setf (aref vals i) v)))
        (let* ((full (- n rem))
               (out (make-array (+ (* 3 (floor full 4)) (case rem (2 1) (3 2) (t 0)))
                                :element-type '(unsigned-byte 8)))
               (o 0))
          (loop for i from 0 below full by 4
                do (let ((v (logior (ash (aref vals i) 18) (ash (aref vals (+ i 1)) 12)
                                    (ash (aref vals (+ i 2)) 6) (aref vals (+ i 3)))))
                     (setf (aref out o) (ldb (byte 8 16) v) (aref out (+ o 1)) (ldb (byte 8 8) v)
                           (aref out (+ o 2)) (ldb (byte 8 0) v))
                     (incf o 3)))
          (case rem
            (2 (unless (zerop (logand (aref vals (1+ full)) #x0f))
                 (err "non-canonical trailing bits in 2-char tail"))
               (setf (aref out o) (ldb (byte 8 16) (logior (ash (aref vals full) 18) (ash (aref vals (1+ full)) 12)))))
            (3 (unless (zerop (logand (aref vals (+ full 2)) #x03))
                 (err "non-canonical trailing bits in 3-char tail"))
               (let ((v (logior (ash (aref vals full) 18) (ash (aref vals (1+ full)) 12) (ash (aref vals (+ full 2)) 6))))
                 (setf (aref out o) (ldb (byte 8 16) v) (aref out (1+ o)) (ldb (byte 8 8) v)))))
          (values out nil))))))

;;; --- cosigner roles and labels (multisig_qr.rs) ---------------------------------------

(defparameter +cosigner-roles+ '("desktop" "phone" "offline_backup" "other")
  "CosignerRole as serde writes it (snake_case).")

(defun role-display-name (role)
  (cond ((string= role "desktop") "Desktop PC") ((string= role "phone") "Phone")
        ((string= role "offline_backup") "Paper Backup") (t "Cosigner")))

(defun sanitize-label (raw)
  "sanitize_label: drop control characters, truncate to 32 UTF-8 bytes on a char boundary."
  (let ((out (make-string-output-stream)) (len 0))
    (loop for ch across (rust-trim raw)
          for code = (char-code ch)
          unless (or (< code #x20) (= code #x7f))
            do (let ((n (cond ((< code #x80) 1) ((< code #x800) 2) ((< code #x10000) 3) (t 4))))
                 (when (> (+ len n) +max-label-bytes+) (return))
                 (write-char ch out)
                 (incf len n)))
    (get-output-stream-string out)))

(defun vault-security-code (network threshold total-keys addr-hash)
  "vault_security_code: `XXXX-XXXX` from BLAKE3(scruple-ms-fingerprint-v1 || net || M || N || hash)."
  (let* ((data (concatenate 'octets (vector (network-wire network) threshold total-keys) addr-hash))
         (fp (hash-domain "scruple-ms-fingerprint-v1" data))
         (hi (mod (logior (ash (aref fp 0) 24) (ash (aref fp 1) 16) (ash (aref fp 2) 8) (aref fp 3)) 10000))
         (lo (mod (logior (ash (aref fp 4) 24) (ash (aref fp 5) 16) (ash (aref fp 6) 8) (aref fp 7)) 10000)))
    (format nil "~4,'0d-~4,'0d" hi lo)))

;;; --- keys: multisig HD derivation and curve checks (crypto.rs) -------------------------

(defun derive-multisig-child-seed (master-seed account index)
  "derive_multisig_child_seed: (0, 0) is the wallet's HD index 0, everything else
BLAKE3(scruple-ms-hd-v1 || seed || account_le || index_le)."
  (if (and (zerop account) (zerop index))
      (derive-child-seed master-seed 0)
      (hash-domain "scruple-ms-hd-v1" master-seed (u32-le account) (u32-le index))))

(defun derive-multisig-keypair (master-seed account index)
  "(values pk sk) at multisig HD (ACCOUNT, INDEX)."
  (keygen-from-seed (derive-multisig-child-seed master-seed account index)))

(defun derive-multisig-pubkey (master-seed account index)
  (values (derive-multisig-keypair master-seed account index)))

(defvar *keygen-threads* 0
  "Worker threads for pubkey pools; 0 means one per CPU (as the reference parallelizes).")

(defun cpu-count ()
  (or (ignore-errors
       (with-open-file (s "/proc/cpuinfo")
         (loop for line = (read-line s nil) while line
               count (and (>= (length line) 9) (string= "processor" line :end2 9)))))
      1))

(defun derive-multisig-pubkey-pool (master-seed account start-index count)
  "derive_multisig_pubkey_pool: the COUNT public keys at START-INDEX.. (saturating)."
  (let* ((threads (max 1 (min count (if (plusp *keygen-threads*) *keygen-threads* (cpu-count)))))
         (out (make-array count :initial-element nil)))
    (flet ((one (i) (setf (aref out i) (derive-multisig-pubkey master-seed account (sat32 (+ start-index i))))))
      (if (or (= threads 1) (< count 4))
          (dotimes (i count) (one i))
          (progn
            (one 0)                         ; builds natrium's lazily initialised tables first
            (let* ((chunk (ceiling (1- count) threads))
                   (workers (loop for start from 1 below count by chunk
                                  collect (let ((s start) (e (min count (+ start chunk))))
                                            (sb-thread:make-thread
                                             (lambda () (loop for i from s below e do (one i)) t)
                                             :name "multisig keypool")))))
              (dolist (th workers) (sb-thread:join-thread th))))))
    (coerce out 'list)))

(defun multisig-address-hash-checked (threshold pubkeys)
  "crypto.rs multisig_address_hash, with its parameter checks (CryptoError texts)."
  (let ((n (length pubkeys)))
    (unless (<= 1 n +max-multisig-keys+)
      (wallet-error :crypto "invalid multisig parameters: key count ~d out of range 1..=~d" n +max-multisig-keys+))
    (unless (<= 1 threshold n)
      (wallet-error :crypto "invalid multisig parameters: threshold ~d out of range 1..=~d" threshold n))
    (loop for (a b) on pubkeys while b
          unless (bytes< a b)
            do (wallet-error :crypto "invalid multisig parameters: multisig pubkeys must be strictly sorted ascending without duplicates"))
    (multisig-address-hash threshold pubkeys)))

(defun check-public-key-curve (pk)
  "validate_public_key_curve, as a WalletError::Crypto."
  (unless (validate-public-key-curve pk) (wallet-error :crypto "invalid public key encoding")))

;;; --- MultisigDescriptor -------------------------------------------------------------

(defclass multisig-descriptor ()
  ((threshold :initarg :threshold :reader descriptor-threshold)
   (pubkeys :initarg :pubkeys :reader descriptor-pubkeys
            :documentation "83-byte public keys, sorted strictly ascending."))
  (:documentation "Canonical M-of-N SQIsign descriptor; every cosigner derives the same xsl2: address."))

(defun descriptor-validate (d)
  (multisig-address-hash-checked (descriptor-threshold d) (descriptor-pubkeys d))
  t)

(defun make-multisig-descriptor (threshold pubkeys)
  "MultisigDescriptor::new: sort PUBKEYS and validate."
  (let ((d (make-instance 'multisig-descriptor :threshold threshold
                                               :pubkeys (mapcar (lambda (p) (coerce p 'octets)) (sorted-pubkeys pubkeys)))))
    (descriptor-validate d)
    d))

(defun descriptor-from-hex (threshold pubkey-hexes)
  "MultisigDescriptor::from_hex."
  (make-multisig-descriptor
   threshold
   (mapcar (lambda (h)
             (multiple-value-bind (raw err) (hex-decode (rust-trim h))
               (when err (wallet-fail "invalid pubkey hex: ~a" err))
               (unless (= (length raw) +pk-len+)
                 (wallet-fail "pubkey must be exactly ~d bytes (~d hex chars), got ~d bytes"
                              +pk-len+ (* 2 +pk-len+) (length raw)))
               raw))
           pubkey-hexes)))

(defun descriptor-addr-hash (d) (multisig-address-hash-checked (descriptor-threshold d) (descriptor-pubkeys d)))
(defun descriptor-address (d) (format-address +addr-version-v2+ (descriptor-addr-hash d)))
(defun descriptor-auth-encoded-len (d)
  (+ 3 (* (length (descriptor-pubkeys d)) +pk-len+) 1 (* (descriptor-threshold d) (1+ +sig-len+))))
(defun descriptor= (a b)
  (and (= (descriptor-threshold a) (descriptor-threshold b))
       (= (length (descriptor-pubkeys a)) (length (descriptor-pubkeys b)))
       (every #'equalp (descriptor-pubkeys a) (descriptor-pubkeys b))))

(defun descriptor-json (d)
  (list :obj (cons "threshold" (descriptor-threshold d))
        (cons "pubkeys" (cons :arr (mapcar #'hex (descriptor-pubkeys d))))))

(defschema :descriptor-proxy "MultisigDescriptorSerde" ("threshold" :u8) ("pubkeys" (:vec :string)))

(setf (gethash :descriptor *custom-types*)
      (lambda (p)
        ;; Deserialize for MultisigDescriptor: the proxy, then each pubkey hex-decoded
        ;; (no sorting or validation here; PartialTx::validate does that).
        (let ((a (de-struct p :descriptor-proxy)))
          (make-instance 'multisig-descriptor
                         :threshold (fget a "threshold")
                         :pubkeys (mapcar (lambda (h)
                                            (multiple-value-bind (raw err) (hex-decode h)
                                              (when err (apothecary.rpc::jcustom err))
                                              (unless (= (length raw) +pk-len+)
                                                (apothecary.rpc::jcustom
                                                 (format nil "multisig pubkey must be ~d bytes" +pk-len+)))
                                              raw))
                                          (fget a "pubkeys"))))))

;;; --- pubkey pools -------------------------------------------------------------------

(defun pack-pubkey-pool-b64 (pubkeys)
  (base64url-encode (apply #'concatenate 'octets pubkeys)))

(defun unpack-pubkey-pool-b64 (b64)
  (multiple-value-bind (raw err) (base64url-decode-strict (rust-trim b64))
    (when err (wallet-fail "invalid pubkey pool base64url: ~a" err))
    (unless (zerop (mod (length raw) +pk-len+))
      (wallet-fail "pubkey pool byte length ~d is not a multiple of ~d" (length raw) +pk-len+))
    (let ((count (floor (length raw) +pk-len+)))
      (when (> count +max-vault-pool-size+)
        (wallet-fail "pubkey pool count ~d exceeds max ~d" count +max-vault-pool-size+))
      (loop for i below count collect (subseq raw (* i +pk-len+) (* (1+ i) +pk-len+))))))

;;; --- MultisigCosigner ------------------------------------------------------------------

(defclass multisig-cosigner ()
  ((label :initarg :label :accessor cosigner-label)
   (role :initarg :role :accessor cosigner-role :documentation "A string of +COSIGNER-ROLES+.")
   (pubkey-hex :initarg :pubkey-hex :accessor cosigner-pubkey-hex)
   (pubkey-pool-b64 :initarg :pubkey-pool-b64 :initform nil :accessor cosigner-pubkey-pool-b64
                    :documentation "Packed keys 0..pool_size (index 0 = pubkey_hex); NIL for single-address vaults.")
   (backup-reserve-b64 :initarg :backup-reserve-b64 :initform nil :accessor cosigner-backup-reserve-b64
                       :documentation "Packed reserve keys pool_size.., for Paper Backup cosigners."))
  (:documentation "A saved vault's cosigner: public metadata only."))

(defun copy-cosigner (c)
  (make-instance 'multisig-cosigner :label (cosigner-label c) :role (cosigner-role c)
                                    :pubkey-hex (cosigner-pubkey-hex c) :pubkey-pool-b64 (cosigner-pubkey-pool-b64 c)
                                    :backup-reserve-b64 (cosigner-backup-reserve-b64 c)))

(defun cosigner-pubkey-bytes (c)
  (multiple-value-bind (raw err) (hex-decode (rust-trim (cosigner-pubkey-hex c)))
    (when err (wallet-fail "invalid cosigner pubkey hex: ~a" err))
    (unless (= (length raw) +pk-len+)
      (wallet-fail "cosigner pubkey must be ~d bytes, got ~d bytes" +pk-len+ (length raw)))
    raw))

(defun blank-p (s) (zerop (length (rust-trim s))))

(defun cosigner-pubkey-pool (c)
  "decode_pubkey_pool: the active pool (a single-key cosigner's is (pubkey))."
  (let ((pk0 (cosigner-pubkey-bytes c)) (b64 (cosigner-pubkey-pool-b64 c)))
    (if (or (null b64) (blank-p b64))
        (list pk0)
        (let ((pool (unpack-pubkey-pool-b64 b64)))
          (when (null pool) (wallet-fail "cosigner pubkey_pool_b64 is empty"))
          (unless (equalp (first pool) pk0) (wallet-fail "cosigner pubkey_pool_b64[0] does not match pubkey_hex"))
          pool))))

(defun cosigner-backup-reserve (c)
  (let ((b64 (cosigner-backup-reserve-b64 c)))
    (if (or (null b64) (blank-p b64)) '() (unpack-pubkey-pool-b64 b64))))

(defun cosigner-pool-size (c) (handler-case (length (cosigner-pubkey-pool c)) (wallet-error () 1)))
(defun cosigner-reserve-size (c) (handler-case (length (cosigner-backup-reserve c)) (wallet-error () 0)))

(defun cosigner-pubkey-at (c index)
  (if (zerop index)
      (cosigner-pubkey-bytes c)
      (let ((pool (cosigner-pubkey-pool c)))
        (or (nth index pool)
            (wallet-fail "cosigner ~a keypool index ~d out of bounds (pool size ~d)"
                         (apothecary.rpc::rust-debug-str (cosigner-label c)) index (length pool))))))

(defun cosigner-json (c)
  (cons :obj (append (list (cons "label" (cosigner-label c)) (cons "role" (cosigner-role c))
                           (cons "pubkey_hex" (cosigner-pubkey-hex c)))
                     (and (cosigner-pubkey-pool-b64 c) (list (cons "pubkey_pool_b64" (cosigner-pubkey-pool-b64 c))))
                     (and (cosigner-backup-reserve-b64 c)
                          (list (cons "backup_reserve_b64" (cosigner-backup-reserve-b64 c)))))))

;;; --- MultisigVault ---------------------------------------------------------------------

(defclass multisig-vault ()
  ((id :initarg :id :accessor vault-id :documentation "Lowercase hex of the index-0 address hash.")
   (name :initarg :name :accessor vault-name)
   (threshold :initarg :threshold :accessor vault-threshold)
   (cosigners :initarg :cosigners :accessor vault-cosigners
              :documentation "MULTISIG-COSIGNERs sorted by index-0 pubkey.")
   (created-at :initarg :created-at :accessor vault-created-at)
   (account :initarg :account :initform 0 :accessor vault-account)
   (next-receive-index :initarg :next-receive-index :initform 0 :accessor vault-next-receive-index)
   (next-change-index :initarg :next-change-index :initform 1 :accessor vault-next-change-index))
  (:documentation "A saved M-of-N vault (Wallet.multisig_vaults; zero secrets)."))

(defun copy-vault (v)
  (make-instance 'multisig-vault :id (vault-id v) :name (vault-name v) :threshold (vault-threshold v)
                                 :cosigners (mapcar #'copy-cosigner (vault-cosigners v))
                                 :created-at (vault-created-at v) :account (vault-account v)
                                 :next-receive-index (vault-next-receive-index v)
                                 :next-change-index (vault-next-change-index v)))

(defschema :cosigner "MultisigCosigner"
  ("label" :string) ("role" (:enum "CosignerRole" ("desktop" "phone" "offline_backup" "other"))) ("pubkey_hex" :string)
  ("pubkey_pool_b64" (:option :string) nil) ("backup_reserve_b64" (:option :string) nil))
(defschema :multisig-vault "MultisigVault"
  ("id" :string) ("name" :string) ("threshold" :u8) ("cosigners" (:vec (:struct :cosigner)))
  ("created_at" :u64) ("account" :u32 0) ("next_receive_index" :u32 0) ("next_change_index" :u32 1))
(defschema :vault-backup "VaultBackupConfig"
  ("format" :string) ("network" :string) ("vault" (:struct :multisig-vault)) ("security_code" :string)
  ("checksum_hex" :string))

(defun alist->vault (a)
  (make-instance 'multisig-vault
                 :id (fget a "id") :name (fget a "name") :threshold (fget a "threshold")
                 :cosigners (mapcar (lambda (c)
                                      (make-instance 'multisig-cosigner
                                                     :label (fget c "label") :role (fget c "role")
                                                     :pubkey-hex (fget c "pubkey_hex")
                                                     :pubkey-pool-b64 (fget c "pubkey_pool_b64")
                                                     :backup-reserve-b64 (fget c "backup_reserve_b64")))
                                    (fget a "cosigners"))
                 :created-at (fget a "created_at") :account (fget a "account")
                 :next-receive-index (fget a "next_receive_index") :next-change-index (fget a "next_change_index")))

(defun vault-json (v)
  (list :obj (cons "id" (vault-id v)) (cons "name" (vault-name v)) (cons "threshold" (vault-threshold v))
        (cons "cosigners" (cons :arr (mapcar #'cosigner-json (vault-cosigners v))))
        (cons "created_at" (vault-created-at v)) (cons "account" (vault-account v))
        (cons "next_receive_index" (vault-next-receive-index v))
        (cons "next_change_index" (vault-next-change-index v))))

(defun check-cosigner-count (n)
  (unless (<= 1 n +max-multisig-keys+)
    (wallet-fail "cosigner count ~d out of range 1..=~d" n +max-multisig-keys+)))

(defun validate-vault (v)
  "MultisigVault::validate: structure, pool consistency, id, per-index distinct keys."
  (check-cosigner-count (length (vault-cosigners v)))
  (let ((pools '()) (expected nil))
    (dolist (c (vault-cosigners v))
      (let ((pool (cosigner-pubkey-pool c)) (res (cosigner-backup-reserve c)))
        (when (> (+ (length pool) (length res)) +max-vault-pool-size+)
          (wallet-fail "cosigner pool + backup_reserve exceeds MAX_VAULT_POOL_SIZE"))
        (if expected
            (unless (= (length pool) expected)
              (wallet-fail "mismatched cosigner pool sizes (~d vs ~d)" (length pool) expected))
            (setf expected (length pool)))
        (push pool pools)))
    (setf pools (nreverse pools))
    (let ((want (hex (multisig-address-hash-checked (vault-threshold v) (mapcar #'first pools)))))
      (unless (string= (vault-id v) want)
        (wallet-fail "multisig vault id ~a does not match derived hash ~a"
                     (apothecary.rpc::rust-debug-str (vault-id v)) (apothecary.rpc::rust-debug-str want))))
    (let ((vecs (mapcar (lambda (p) (coerce p 'vector)) pools)))
      (loop for idx from 1 below (or expected 1)
            do (loop for (pi-vec . rest) on vecs
                     do (let ((pk (aref pi-vec idx)))
                          (dolist (pj rest)
                            (when (equalp pk (aref pj idx))
                              (wallet-fail "duplicate cosigner public key at rotated pool index ~d" idx)))))))
    t))

(defun make-vault-with-pools (name threshold account cosigners created-at)
  "MultisigVault::new_with_pools. COSIGNERS: list of (label role pool reserve-or-NIL)."
  (check-cosigner-count (length cosigners))
  (let ((expected (length (third (first cosigners)))))
    (unless (<= 1 expected +max-vault-pool-size+)
      (wallet-fail "vault pool size ~d out of range 1..=~d" expected +max-vault-pool-size+))
    (dolist (c cosigners)
      (unless (= (length (third c)) expected)
        (wallet-fail "mismatched cosigner pool lengths (~d vs ~d)" (length (third c)) expected))
      (when (and (fourth c) (> (+ expected (length (fourth c))) +max-vault-pool-size+))
        (wallet-fail "vault pool + backup reserve exceeds MAX_VAULT_POOL_SIZE")))
    (let* ((entries (stable-sort (copy-list cosigners) #'bytes< :key (lambda (c) (first (third c)))))
           (out (loop for (label role pool reserve) in entries
                      do (dolist (pk pool) (check-public-key-curve pk))
                         (dolist (pk reserve) (check-public-key-curve pk))
                      collect (make-instance 'multisig-cosigner
                                             :label (let ((s (sanitize-label label)))
                                                      (if (zerop (length s)) (role-display-name role) s))
                                             :role role :pubkey-hex (hex (first pool))
                                             :pubkey-pool-b64 (and (> (length pool) 1) (pack-pubkey-pool-b64 pool))
                                             :backup-reserve-b64 (and reserve (pack-pubkey-pool-b64 reserve)))))
           (hash (multisig-address-hash-checked threshold (mapcar (lambda (c) (first (third c))) entries)))
           (v (make-instance 'multisig-vault
                             :id (hex hash)
                             :name (let ((s (sanitize-label name)))
                                     (if (zerop (length s)) (format nil "~d-of-~d Vault" threshold (length out)) s))
                             :threshold threshold :cosigners out :created-at created-at :account account
                             :next-receive-index 0 :next-change-index 1)))
      (validate-vault v)
      v)))

(defun make-vault (name threshold cosigners created-at)
  "MultisigVault::new: a single-address vault. COSIGNERS: list of (label role pubkey)."
  (make-vault-with-pools name threshold 0 (mapcar (lambda (c) (list (first c) (second c) (list (third c)) nil)) cosigners)
                         created-at))

(defun vault-pool-size (v) (if (vault-cosigners v) (cosigner-pool-size (first (vault-cosigners v))) 1))
(defun vault-rotating-p (v) (> (vault-pool-size v) 1))

(defun vault-backup-reserve-size (v)
  (let ((sizes (loop for c in (vault-cosigners v)
                     when (string= (cosigner-role c) "offline_backup") collect (cosigner-reserve-size c))))
    (if sizes (reduce #'min sizes) 0)))

(defun vault-descriptor-at (v index)
  (make-multisig-descriptor (vault-threshold v) (mapcar (lambda (c) (cosigner-pubkey-at c index)) (vault-cosigners v))))
(defun vault-descriptor (v) (vault-descriptor-at v 0))
(defun vault-addr-hash-at (v index) (descriptor-addr-hash (vault-descriptor-at v index)))
(defun vault-addr-hash (v) (vault-addr-hash-at v 0))
(defun vault-address-bech32m-at (v network index)
  (format-address-bech32m network +addr-version-v2+ (vault-addr-hash-at v index)))
(defun vault-address-legacy-at (v index) (format-address +addr-version-v2+ (vault-addr-hash-at v index)))

(defun vault-security-code-for (v network)
  (vault-security-code network (vault-threshold v) (length (vault-cosigners v)) (vault-addr-hash v)))

(defun vault-scan-window-end (v highest-used gap-limit)
  "scan_window_end: the exclusive index bound to scan for HIGHEST-USED and GAP-LIMIT."
  (let ((pool (vault-pool-size v)))
    (if (<= pool 1)
        1
        (let* ((gap-span (max 2 (sat32 (* gap-limit 2))))
               (from-used (sat32 (+ (if highest-used (sat32 (1+ highest-used)) 0) gap-span)))
               (from-next (sat32 (+ (max (vault-next-receive-index v) (vault-next-change-index v)) gap-span))))
          (min (max from-used from-next) pool)))))

(defun vault-pools (v) (mapcar (lambda (c) (coerce (cosigner-pubkey-pool c) 'vector)) (vault-cosigners v)))

(defun pools-hash-at (threshold pools idx)
  (descriptor-addr-hash (make-multisig-descriptor threshold (mapcar (lambda (p) (aref p idx)) pools))))

(defun vault-all-descriptors-up-to (v limit)
  "all_descriptors_up_to: (index addr-hash descriptor) for 0..min(LIMIT, pool)."
  (let* ((pools (vault-pools v))
         (cap (min limit (if pools (length (first pools)) 0))))
    (loop for idx below cap
          collect (let ((d (make-multisig-descriptor (vault-threshold v) (mapcar (lambda (p) (aref p idx)) pools))))
                    (list idx (descriptor-addr-hash d) d)))))

(defun vault-next-unused-receive-index (v used-p)
  "next_unused_receive_index; USED-P: hash -> generalized boolean."
  (let ((pool (vault-pool-size v)))
    (if (<= pool 1)
        0
        (let ((pools (vault-pools v)))
          (loop for idx from (min (logandc2 (vault-next-receive-index v) 1) (logandc2 (1- pool) 1)) below pool by 2
                unless (funcall used-p (pools-hash-at (vault-threshold v) pools idx))
                  do (return-from vault-next-unused-receive-index idx))
          (logandc2 (1- pool) 1)))))

(defun vault-next-unused-change-index (v used-p)
  (let ((pool (vault-pool-size v)))
    (if (<= pool 1)
        0
        (let ((pools (vault-pools v)) (n (vault-next-change-index v)))
          (loop for idx from (if (oddp n) n (sat32 (1+ n))) below pool by 2
                unless (funcall used-p (pools-hash-at (vault-threshold v) pools idx))
                  do (return-from vault-next-unused-change-index idx))
          (min (logior (1- pool) 1) (1- pool))))))

(defun vault-find-address-index (v addr-hash)
  (first (find addr-hash (vault-all-descriptors-up-to v (vault-pool-size v)) :key #'second :test #'equalp)))

(defun vault-extend-pool (v extra-by-pk0 extra-count)
  "extend_pool: grow the active pool by EXTRA-COUNT keys per cosigner, from
EXTRA-BY-PK0 (an EQUALP table index-0 pubkey -> keys) or the cosigner's backup
reserve.  Updates V in place; returns the new pool size."
  (when (zerop extra-count) (return-from vault-extend-pool (vault-pool-size v)))
  (let* ((old (vault-pool-size v)) (new (+ old extra-count)))
    (when (> new +u32-max+) (wallet-fail "vault pool size overflow"))
    (when (> new +max-vault-pool-size+)
      (wallet-fail "extended pool size ~d exceeds max ~d" new +max-vault-pool-size+))
    (let ((updated (mapcar #'copy-cosigner (vault-cosigners v))))
      (dolist (c updated)
        (let* ((pk0 (cosigner-pubkey-bytes c))
               (pool (cosigner-pubkey-pool c))
               (reserve (cosigner-backup-reserve c))
               (provided (gethash pk0 extra-by-pk0))
               (addition
                 (cond (provided
                        (unless (= (length provided) extra-count)
                          (wallet-fail "cosigner ~a provided ~d extension keys, expected ~d"
                                       (apothecary.rpc::rust-debug-str (cosigner-label c)) (length provided) extra-count))
                        (dolist (pk provided) (check-public-key-curve pk))
                        provided)
                       ((>= (length reserve) extra-count)
                        (let ((rest (nthcdr extra-count reserve)))
                          (setf (cosigner-backup-reserve-b64 c) (and rest (pack-pubkey-pool-b64 rest)))
                          (subseq reserve 0 extra-count)))
                       (t (wallet-fail "missing ~d extension public keys for cosigner ~a (reserve has ~d)"
                                       extra-count (apothecary.rpc::rust-debug-str (cosigner-label c)) (length reserve))))))
          (setf (cosigner-pubkey-pool-b64 c) (pack-pubkey-pool-b64 (append pool addition)))))
      (let ((candidate (copy-vault v)))
        (setf (vault-cosigners candidate) updated)
        (validate-vault candidate)
        (setf (vault-cosigners v) updated)
        new))))

;;; --- the wallet's vaults ------------------------------------------------------------

(defun wallet-derive-multisig-pubkey-pool (w account start-index count)
  (let ((seed (or (decode-master-seed w) (wallet-fail "rotating multisig keypool requires an HD wallet"))))
    (derive-multisig-pubkey-pool seed account start-index count)))

(defun ensure-primary-cosigner-key (w)
  "The cosigner key for multisig setup: HD index 0, or a legacy wallet's first key."
  (cond ((wallet-hd-p w)
         (let ((rec (derive-or-get-hd-key w 0)))
           (when (zerop (wallet-next-receive-index w))
             (setf (wallet-next-receive-index w) 2)
             (sync-next-index w))
           rec))
        ((wallet-keys w) (copy-key-record (first (wallet-keys w))))
        (t (generate-legacy-random-key w))))

(defun upsert-multisig-vault (w vault)
  (validate-vault vault)
  (let ((cell (member (vault-id vault) (wallet-multisig-vaults w) :key #'vault-id :test #'string=)))
    (if cell
        (setf (car cell) vault)
        (setf (wallet-multisig-vaults w) (append (wallet-multisig-vaults w) (list vault)))))
  t)

(defun remove-multisig-vault (w id)
  (let ((before (length (wallet-multisig-vaults w))))
    (setf (wallet-multisig-vaults w) (remove id (wallet-multisig-vaults w) :key #'vault-id :test #'string=))
    (/= before (length (wallet-multisig-vaults w)))))

;;; --- the .scruple-vault.json backup ------------------------------------------------------

(defun compute-vault-backup-checksum (network v)
  "compute_vault_backup_checksum: BLAKE3 over the vault's cryptographic parameters
(not its names or labels), lowercase hex."
  (validate-vault v)
  (let ((parts (list (vector (network-wire network)) (vector (vault-threshold v)) (u32-le (vault-account v))
                     (u32-le (length (vault-cosigners v))) (u32-le (vault-pool-size v)))))
    (dolist (c (vault-cosigners v))
      (setf parts (append parts (cosigner-pubkey-pool c)))
      (let ((reserve (cosigner-backup-reserve c)))
        (setf parts (append parts (list (u32-le (length reserve))) reserve))))
    (hex (apply #'hash-domain "scruple-vault-backup-v1" (mapcar (lambda (x) (coerce x 'octets)) parts)))))

(defclass vault-backup-config ()
  ((format :initarg :format :reader backup-format)
   (network :initarg :network :reader backup-network)
   (vault :initarg :vault :reader backup-vault)
   (security-code :initarg :security-code :reader backup-security-code)
   (checksum-hex :initarg :checksum-hex :reader backup-checksum-hex))
  (:documentation "A .scruple-vault.json: public keys, threshold, labels and a BLAKE3 checksum."))

(defun vault-backup-from-vault (network v)
  (validate-vault v)
  (make-instance 'vault-backup-config :format +vault-backup-format-v1+ :network (network-config-name network)
                                      :vault (copy-vault v) :security-code (vault-security-code-for v network)
                                      :checksum-hex (compute-vault-backup-checksum network v)))

(defun vault-backup-json-string (b)
  (json-string (list :obj (cons "format" (backup-format b)) (cons "network" (backup-network b))
                     (cons "vault" (vault-json (backup-vault b))) (cons "security_code" (backup-security-code b))
                     (cons "checksum_hex" (backup-checksum-hex b)))
               :pretty t))

(defun vault-backup-from-json (bytes)
  (let ((a (json-error->wallet (lambda () (json-from-bytes (if (stringp bytes) (utf8 bytes) bytes)
                                                           '(:struct :vault-backup))))))
    (make-instance 'vault-backup-config :format (fget a "format") :network (fget a "network")
                                        :vault (alist->vault (fget a "vault"))
                                        :security-code (fget a "security_code") :checksum-hex (fget a "checksum_hex"))))

(defun vault-backup-validated-vault (b expected-network)
  "into_validated_vault: format, network, vault, security code, checksum, curves."
  (unless (string= (backup-format b) +vault-backup-format-v1+)
    (wallet-fail "unsupported vault backup format ~a (expected ~a)" (apothecary.rpc::rust-debug-str (backup-format b))
                 (apothecary.rpc::rust-debug-str +vault-backup-format-v1+)))
  (let ((net (parse-network-config-name (backup-network b))) (v (backup-vault b)))
    (unless (eq net expected-network)
      (wallet-fail "vault backup is for ~a, but active network is ~a"
                   (apothecary.rpc::network-debug net) (apothecary.rpc::network-debug expected-network)))
    (validate-vault v)
    (let ((code (vault-security-code-for v expected-network)))
      (unless (string= (rust-trim (backup-security-code b)) code)
        (wallet-fail "vault backup security code mismatch (got ~a, expected ~a)"
                     (apothecary.rpc::rust-debug-str (backup-security-code b)) (apothecary.rpc::rust-debug-str code))))
    (unless (string-equal (rust-trim (backup-checksum-hex b)) (compute-vault-backup-checksum expected-network v))
      (wallet-fail "vault backup checksum mismatch (file corrupted or modified)"))
    (dolist (c (vault-cosigners v))
      (dolist (pk (cosigner-pubkey-pool c)) (check-public-key-curve pk))
      (dolist (pk (cosigner-backup-reserve c)) (check-public-key-curve pk)))
    v))

(defun save-vault-backup (b path)
  (write-file-atomic-0600 path (utf8 (vault-backup-json-string b))))

(defun load-vault-backup (path expected-network)
  "VaultBackupConfig::load: the validated MULTISIG-VAULT."
  (vault-backup-validated-vault (vault-backup-from-json (read-file-string-bytes path)) expected-network))

;;; --- recovery from the cosigners' mnemonics ------------------------------------------

(defun normalized-phrase (phrase)
  (string-downcase (format nil "~{~a~^ ~}" (apothecary.rpc::rust-split-whitespace phrase))))

(defun phrase-seed (phrase)
  "Mnemonic::parse_in_normalized(English, normalized PHRASE).to_seed(\"\")."
  (mnemonic-to-seed (mnemonic-parse (normalized-phrase phrase))))

(defun recover-vault-from-mnemonics (name threshold account cosigner-phrases min-pool-size gap-limit created-at
                                     find-used-hashes)
  "recover_vault_from_mnemonics: COSIGNER-PHRASES is a list of (label role phrase);
FIND-USED-HASHES maps a list of address hashes to the used ones.  Derives every
cosigner's pool, gap-scans it (growing in batches of 500 while activity nears the
end), and returns (values vault highest-used-index used-address-count)."
  (check-cosigner-count (length cosigner-phrases))
  (unless (<= 1 threshold (length cosigner-phrases))
    (wallet-fail "threshold ~d out of range 1..=~d" threshold (length cosigner-phrases)))
  (let* ((seeds (loop for (label role phrase) in cosigner-phrases for i from 1
                      collect (list label role
                                    (handler-case (phrase-seed phrase)
                                      (bip39-error (e)
                                        (wallet-error :invalid-mnemonic "cosigner #~d phrase invalid: ~a"
                                                      i (bip39-error-text e)))))))
         (initial (max 1 (min min-pool-size +max-vault-pool-size+)))
         (step (min +default-vault-pool-size+ +max-vault-pool-size+))
         (gap-span (max 2 (sat32 (* gap-limit 2))))
         (pools (make-list (length seeds) :initial-element '()))
         (used (make-hash-table :test #'equalp))
         (highest nil)
         (derived 0))
    (loop
      (let ((batch (if (zerop derived) initial (min step (max 0 (- +max-vault-pool-size+ derived))))))
        (when (zerop batch) (return))
        (setf pools (loop for (nil nil seed) in seeds for pool in pools
                          collect (append pool (derive-multisig-pubkey-pool seed account derived batch))))
        (when (zerop derived)
          (loop for (a b) on (sorted-pubkeys (mapcar #'first pools)) while b
                when (equalp a b)
                  do (wallet-fail "duplicate cosigner seed phrases detected — each cosigner must have a distinct 24-word phrase")))
        (let* ((vecs (mapcar (lambda (p) (coerce p 'vector)) pools))
               (hashes (loop for off below batch collect (pools-hash-at threshold vecs (+ derived off))))
               (found (funcall find-used-hashes hashes)))
          (loop for h in hashes for off from 0
                when (member h found :test #'equalp)
                  do (setf (gethash h used) t
                           highest (max (or highest 0) (+ derived off)))))
        (incf derived batch)
        (unless (and highest (>= (sat32 (+ highest gap-span)) derived) (< derived +max-vault-pool-size+))
          (return))))
    (let ((v (make-vault-with-pools name threshold account
                                    (loop for (label role nil) in seeds for pool in pools
                                          collect (list label role pool nil))
                                    created-at))
          (used-p (lambda (h) (gethash h used))))
      (setf (vault-next-receive-index v) (vault-next-unused-receive-index v used-p)
            (vault-next-change-index v) (vault-next-unused-change-index v used-p))
      (values v highest (hash-table-count used)))))

;;; --- PartialTx: offline cosigning ------------------------------------------------------
;;; Spent inputs are (outpoint-key . utxo) pairs strictly sorted by outpoint; outputs are
;;; chain OUTPUTs in canonical order.

(defclass partial-sig ()
  ((addr-hash-hex :initarg :addr-hash-hex :reader psig-addr-hash-hex)
   (pubkey-hex :initarg :pubkey-hex :reader psig-pubkey-hex)
   (sig-hex :initarg :sig-hex :reader psig-sig-hex))
  (:documentation "One collected SQIsign signature over the sighash."))

(defclass partial-tx ()
  ((spent-inputs :initarg :spent-inputs :accessor ptx-spent-inputs)
   (outputs :initarg :outputs :accessor ptx-outputs)
   (descriptors :initarg :descriptors :accessor ptx-descriptors)
   (signatures :initarg :signatures :initform '() :accessor ptx-signatures))
  (:documentation "An offline-cosignable unsigned transaction (partial.json)."))

(defschema :output "Output" ("addr_version" :u8) ("addr_hash" :hash32) ("amount" :u64))
(defschema :utxo "Utxo" ("txid" :hash32) ("output" (:struct :output)) ("is_coinbase" :bool))
(defschema :partial-input "PartialInput" :deny-unknown-fields ("outpoint" (:struct :outpoint)) ("utxo" (:struct :utxo)))
(defschema :partial-sig "PartialSig" ("addr_hash_hex" :string) ("pubkey_hex" :string) ("sig_hex" :string))
(defschema :partial-tx "PartialTx" :deny-unknown-fields
  ("spent_inputs" (:vec (:struct :partial-input))) ("outputs" (:vec (:struct :output)))
  ("multisig_descriptors" (:vec (:custom :descriptor))) ("signatures" (:vec (:struct :partial-sig)) ()))

(defun alist->output (o) (make-output (fget o "addr_version") (fget o "addr_hash") (fget o "amount")))
(defun alist->utxo (u) (make-utxo (fget u "txid") (alist->output (fget u "output")) (fget u "is_coinbase")))

(defun alist->partial-tx (a)
  (make-instance 'partial-tx
                 :spent-inputs (mapcar (lambda (i) (cons (alist->outpoint-key (fget i "outpoint"))
                                                         (alist->utxo (fget i "utxo"))))
                                       (fget a "spent_inputs"))
                 :outputs (mapcar #'alist->output (fget a "outputs"))
                 :descriptors (fget a "multisig_descriptors")
                 :signatures (mapcar (lambda (s) (make-instance 'partial-sig :addr-hash-hex (fget s "addr_hash_hex")
                                                                             :pubkey-hex (fget s "pubkey_hex")
                                                                             :sig-hex (fget s "sig_hex")))
                                     (fget a "signatures"))))

(defun bytes-json (b) (cons :arr (coerce b 'list)))
(defun output-json (o)
  (list :obj (cons "addr_version" (output-addr-version o)) (cons "addr_hash" (bytes-json (output-addr-hash o)))
        (cons "amount" (output-amount o))))
(defun utxo-json (u)
  (list :obj (cons "txid" (bytes-json (utxo-txid u))) (cons "output" (output-json (utxo-output u)))
        (cons "is_coinbase" (jb (utxo-coinbase-p u)))))

(defun partial-tx-json (p)
  (list :obj
        (cons "spent_inputs" (cons :arr (mapcar (lambda (i) (list :obj (cons "outpoint" (outpoint-key-json (car i)))
                                                                  (cons "utxo" (utxo-json (cdr i)))))
                                                (ptx-spent-inputs p))))
        (cons "outputs" (cons :arr (mapcar #'output-json (ptx-outputs p))))
        (cons "multisig_descriptors" (cons :arr (mapcar #'descriptor-json (ptx-descriptors p))))
        (cons "signatures" (cons :arr (mapcar (lambda (s) (list :obj (cons "addr_hash_hex" (psig-addr-hash-hex s))
                                                                (cons "pubkey_hex" (psig-pubkey-hex s))
                                                                (cons "sig_hex" (psig-sig-hex s))))
                                              (ptx-signatures p))))))

(defun ptx-inputs (p) (mapcar #'car (ptx-spent-inputs p)))
(defun ptx-spent-utxos (p) (mapcar #'cdr (ptx-spent-inputs p)))

(defun ptx-unsigned-tx (p)
  (make-instance 'transaction :inputs (mapcar #'key-outpoint (ptx-inputs p)) :outputs (copy-list (ptx-outputs p))
                              :auth '()))

(defun ptx-txid (p) (txid (ptx-unsigned-tx p)))

(defun required-addrs (p)
  "BTreeSet<(u8, Hash32)> of the spent UTXOs' addresses, as sorted (version . hash) pairs."
  (let ((out '()))
    (dolist (i (ptx-spent-inputs p))
      (let ((o (utxo-output (cdr i))))
        (pushnew (cons (output-addr-version o) (output-addr-hash o)) out :test #'equalp)))
    (sort out (lambda (a b) (if (/= (car a) (car b)) (< (car a) (car b)) (bytes< (cdr a) (cdr b)))))))

(defun descriptor-map (descriptors &key check-conflicts)
  "BTreeMap<Hash32, MultisigDescriptor>: an EQUALP table hash -> descriptor (first wins
when CHECK-CONFLICTS, which rejects differing descriptors for one hash; else last wins)."
  (let ((h (make-hash-table :test #'equalp)))
    (dolist (d descriptors h)
      (descriptor-validate d)
      (let* ((hash (descriptor-addr-hash d)) (prev (gethash hash h)))
        (cond ((and prev check-conflicts)
               (unless (descriptor= prev d) (wallet-fail "conflicting multisig descriptors for same address hash")))
              (t (setf (gethash hash h) d)))))))

(defun ptx-validate (p)
  "PartialTx::validate: counts, canonical order, values, descriptors, size."
  (let ((ins (ptx-spent-inputs p)) (outs (ptx-outputs p)))
    (unless (<= 1 (length ins) +max-tx-io+)
      (wallet-fail "input count ~d out of range 1..=~d" (length ins) +max-tx-io+))
    (unless (<= 1 (length outs) +max-standard-tx-outputs+)
      (wallet-fail "output count ~d out of range 1..=~d" (length outs) +max-standard-tx-outputs+))
    (loop for (a b) on ins while b
          unless (< (car a) (car b))
            do (wallet-fail "PartialTx spent_inputs must be strictly sorted ascending by outpoint"))
    (loop for (a b) on outs while b
          when (apothecary.chain::output< b a)
            do (wallet-fail "PartialTx outputs must be canonically sorted"))
    (let ((total-out 0) (total-in 0))
      (dolist (o outs)
        (unless (apothecary.chain::supported-addr-version-p (output-addr-version o))
          (wallet-fail "unsupported output address version ~d" (output-addr-version o)))
        (when (< (output-amount o) +dust-floor+)
          (wallet-fail "output amount ~d is below dust floor ~d" (output-amount o) +dust-floor+))
        (setf total-out (u64-add total-out (output-amount o) "output sum overflow")))
      (dolist (i ins)
        (let ((o (utxo-output (cdr i))))
          (unless (apothecary.chain::supported-addr-version-p (output-addr-version o))
            (wallet-fail "unsupported spent UTXO address version ~d" (output-addr-version o)))
          (setf total-in (u64-add total-in (output-amount o) "input sum overflow"))))
      (when (< total-in total-out) (wallet-fail "insufficient input value (~d < ~d)" total-in total-out)))
    (let* ((dmap (descriptor-map (ptx-descriptors p) :check-conflicts t))
           (required (required-addrs p))
           (auth-bytes 0))
      (loop for (ver . hash) in required
            do (incf auth-bytes
                     (if (= ver +addr-version-v1+)
                         +min-tx-auth-bytes+
                         (descriptor-auth-encoded-len
                          (or (gethash hash dmap)
                              (wallet-fail "missing multisig descriptor for ~a" (format-address ver hash)))))))
      (let ((enc (make-encoder)))
        (encode-body (ptx-unsigned-tx p) enc)
        (write-varint enc (length required))
        (let ((size (+ (length (encoder-bytes enc)) auth-bytes)))
          (when (> size +max-tx-size+)
            (wallet-fail "transaction size ~d bytes exceeds MAX_TX_SIZE (~d)" size +max-tx-size+)))))
    t))

(defun ptx-sighash (p)
  (ptx-validate p)
  (sighash (ptx-unsigned-tx p) (ptx-spent-utxos p)))

(defun new-partial-tx (selected outputs descriptors)
  "PartialTx::new_custom: dedupe and sort SELECTED coins, sort OUTPUTS, dedupe DESCRIPTORS, validate."
  (let* ((ins (sort (copy-list (dedupe-coins selected)) #'< :key #'car))
         (dmap (descriptor-map descriptors :check-conflicts t))
         (p (make-instance 'partial-tx
                           :spent-inputs ins :outputs (sort-outputs outputs)
                           :descriptors (sort (loop for d being the hash-values of dmap collect d) #'bytes<
                                              :key #'descriptor-addr-hash)
                           :signatures '())))
    (ptx-validate p)
    p))

(defun owned-multisig-coins (spendable owns-p)
  (let ((seen (make-hash-table)) (out '()))
    (dolist (c spendable (nreverse out))
      (unless (gethash (car c) seen)
        (setf (gethash (car c) seen) t)
        (when (and (= (coin-version c) +addr-version-v2+) (funcall owns-p (coin-hash c)) (plusp (coin-amount c)))
          (push c out))))))

(defun propose-partial-tx (descriptor spendable rver rhash amount fee)
  "PartialTx::propose: the fixed-fee spend from one vault, largest coins first."
  (descriptor-validate descriptor)
  (let ((ms-hash (descriptor-addr-hash descriptor)))
    (check-recipient-version rver)
    (when (< amount +dust-floor+) (wallet-fail "send amount ~d is below dust floor ~d" amount +dust-floor+))
    (let* ((target (u64-add amount fee "amount + fee overflow"))
           (owned (sort (owned-multisig-coins spendable (lambda (h) (equalp h ms-hash))) #'amount-desc<))
           (selected '()) (total 0))
      (dolist (c owned)
        (setf total (u64-add total (coin-amount c) "input sum overflow"))
        (push c selected)
        (when (>= total target) (return)))
      (when (< total target) (wallet-fail "insufficient mature multisig funds: have ~d, need ~d" total target))
      (when (> (length selected) +max-tx-io+)
        (wallet-fail "transaction requires ~d inputs, exceeding MAX_TX_IO (~d)" (length selected) +max-tx-io+))
      (let ((change (- total target)))
        (new-partial-tx (nreverse selected)
                        (append (list (make-output rver rhash amount))
                                (and (>= change +dust-floor+) (list (make-output +addr-version-v2+ ms-hash change))))
                        (list descriptor))))))

(defun ms-exact-bytes (dmap sel sorted-keys outputs)
  "The serialized size with one multisig auth per distinct spent vault address."
  (let ((addrs '()))
    (dolist (c sel) (pushnew (coin-hash c) addrs :test #'equalp))
    (let ((auth (loop for h in addrs for d = (gethash h dmap) when d sum (descriptor-auth-encoded-len d)))
          (enc (make-encoder)))
      (write-u8 enc 0)
      (write-varint enc (length sorted-keys))
      (dolist (k sorted-keys) (encode (key-outpoint k) enc))
      (write-varint enc (length outputs))
      (dolist (o outputs) (encode o enc))
      (write-varint enc (length addrs))
      (+ (length (encoder-bytes enc)) auth))))

(defun ms-plan (dmap change-hash sel rver rhash amount eff-rate override-fee)
  "propose_*_with_fee_rate's plan_for: (values outputs preview) for the coins SEL."
  (when (> (length sel) +max-tx-io+)
    (wallet-fail "transaction requires ~d inputs, exceeding MAX_TX_IO (~d)" (length sel) +max-tx-io+))
  (let* ((keys (sort (mapcar #'car sel) #'<))
         (total (sum-coins sel))
         (nin (length keys)))
    (flet ((bytes (outs) (ms-exact-bytes dmap sel keys outs))
           (fee-of (b) (max (fee-for b eff-rate) override-fee)))
      (if (null amount)
          (let ((send-est total) (best nil))
            (dotimes (i 4)
              (let ((b (bytes (list (make-output rver rhash send-est)))))
                (when (> b +max-tx-size+)
                  (wallet-fail "transaction size ~d bytes exceeds MAX_TX_SIZE (~d)" b +max-tx-size+))
                (let ((fee (fee-of b)))
                  (when (<= total fee)
                    (wallet-fail "insufficient multisig funds for send-max fee: have ~d, fee ~d" total fee))
                  (let* ((cand (- total fee)) (actual (bytes (list (make-output rver rhash cand)))))
                    (if (<= actual b)
                        (progn (setf best (list actual fee cand))
                               (when (= actual b) (return))
                               (setf send-est cand))
                        (return))))))
            (unless best (wallet-fail "failed to converge on exact multisig send-max size"))
            (destructuring-bind (exact fee send) best
              (when (< send +dust-floor+)
                (wallet-fail "send-max amount ~d after fee ~d is below dust floor ~d" send fee +dust-floor+))
              (values (list (make-output rver rhash send)) (make-preview exact fee send 0 0 nin 1))))
          (let ((recip (make-output rver rhash amount)) (best-two nil) (blocked nil))
            (when (> total amount)
              (let ((chg-est (- total amount)))
                (dotimes (i 4)
                  (let ((b2 (bytes (list recip (make-output +addr-version-v2+ change-hash chg-est)))))
                    (when (> b2 +max-tx-size+) (setf blocked t) (return))
                    (let* ((fee (fee-of b2)) (target (u64-add amount fee "amount + fee overflow")))
                      (when (< total target) (return))
                      (let ((rem (- total target)))
                        (when (< rem +dust-floor+) (return))
                        (let ((actual (bytes (list recip (make-output +addr-version-v2+ change-hash rem)))))
                          (if (<= actual b2)
                              (progn (setf best-two (list actual fee rem))
                                     (when (= actual b2) (return))
                                     (setf chg-est rem))
                              (return)))))))))
            (if best-two
                (destructuring-bind (exact fee change) best-two
                  (values (list recip (make-output +addr-version-v2+ change-hash change))
                          (make-preview exact fee amount change 0 nin 2)))
                (let ((b1 (bytes (list recip))))
                  (when (> b1 +max-tx-size+)
                    (wallet-fail "transaction size ~d bytes exceeds MAX_TX_SIZE (~d)" b1 +max-tx-size+))
                  (let* ((req (fee-of b1)) (target (u64-add amount req "amount + fee overflow")))
                    (when (< total target)
                      (wallet-fail "insufficient mature multisig funds: have ~d, need ~d" total target))
                    (let* ((total-fee (- total amount)) (absorbed (- total-fee req)))
                      (when (and blocked (>= absorbed +dust-floor+))
                        (wallet-fail "adding a multisig change output exceeds MAX_TX_SIZE (~d); refusing to burn ~d grains as excess fee (use fewer inputs or Send Max)"
                                     +max-tx-size+ absorbed))
                      (values (list recip) (make-preview b1 total-fee amount 0 absorbed nin 1)))))))))))

(defun propose-multi-with-fee-rate (dmap change-hash spendable rver rhash amount fee-rate fee-override explicit)
  "PartialTx::propose_multi_with_fee_rate: spend from the vault addresses in DMAP
(an EQUALP table hash -> descriptor), change to CHANGE-HASH.  AMOUNT NIL is send-max.
EXPLICIT spends every given coin.  (values partial-tx preview)."
  (when (zerop (hash-table-count dmap)) (wallet-fail "no multisig descriptors supplied for vault spend"))
  (loop for h being the hash-keys of dmap using (hash-value d)
        do (descriptor-validate d)
           (unless (equalp (descriptor-addr-hash d) h)
             (wallet-fail "descriptor map key does not match descriptor addr_hash")))
  (check-recipient-version rver)
  (when (and amount (< amount +dust-floor+))
    (wallet-fail "send amount ~d is below dust floor ~d" amount +dust-floor+))
  (let ((owned (owned-multisig-coins spendable (lambda (h) (gethash h dmap))))
        (eff-rate (max fee-rate +min-relay-fee-per-byte+))
        (override (or fee-override 0)))
    (unless owned (wallet-fail "no mature multisig UTXOs available"))
    (setf owned (sort owned #'amount-desc<))
    (multiple-value-bind (selected outputs preview)
        (if (and (not explicit) amount)
            (let ((picked '()) (total 0) (last-err nil))
              (dolist (c owned
                         (if last-err
                             (error last-err)
                             (wallet-fail "insufficient mature multisig funds: have ~d, need at least ~d plus fee"
                                          total amount)))
                (setf total (u64-add total (coin-amount c) "input sum overflow"))
                (setf picked (append picked (list c)))
                (when (> (length picked) +max-tx-io+)
                  (wallet-fail "transaction requires ~d inputs, exceeding MAX_TX_IO (~d)" (length picked) +max-tx-io+))
                (when (>= total amount)
                  (handler-case
                      (multiple-value-bind (outs pv) (ms-plan dmap change-hash picked rver rhash amount eff-rate override)
                        (return (values picked outs pv)))
                    (wallet-error (e)
                      (if (search "insufficient" (wallet-error-text e)) (setf last-err e) (error e)))))))
            (multiple-value-bind (outs pv) (ms-plan dmap change-hash owned rver rhash amount eff-rate override)
              (values owned outs pv)))
      (let ((used (make-hash-table :test #'equalp)))
        (dolist (c selected)
          (let ((d (gethash (coin-hash c) dmap))) (when d (setf (gethash (coin-hash c) used) d))))
        (values (new-partial-tx selected outputs (loop for d being the hash-values of used collect d)) preview)))))

(defun propose-with-fee-rate (descriptor spendable rver rhash amount fee-rate fee-override explicit)
  "PartialTx::propose_with_fee_rate: the spend from one vault address, change back to it."
  (descriptor-validate descriptor)
  (let* ((ms-hash (descriptor-addr-hash descriptor))
         (dmap (make-hash-table :test #'equalp)))
    (setf (gethash ms-hash dmap) descriptor)
    (check-recipient-version rver)
    (propose-multi-with-fee-rate dmap ms-hash spendable rver rhash amount fee-rate fee-override explicit)))

;;; signatures

(defun decode-partial-sig (s)
  "(values addr-hash pubkey sig), or NIL for a malformed entry."
  (flet ((fixed (h n)
           (multiple-value-bind (raw err) (hex-decode (rust-trim h))
             (and (null err) (= (length raw) n) raw))))
    (let ((ah (fixed (psig-addr-hash-hex s) 32)) (pk (fixed (psig-pubkey-hex s) +pk-len+))
          (sig (fixed (psig-sig-hex s) +sig-len+)))
      (and ah pk sig (values ah pk sig)))))

(defun parsed-sigs (p)
  (loop for s in (ptx-signatures p)
        for (ah pk sig) = (multiple-value-list (decode-partial-sig s))
        when ah collect (list ah pk sig)))

(defun has-valid-partial-sig (sigs addr-hash pk digest)
  (loop for s in sigs
        thereis (multiple-value-bind (ah spk sig) (decode-partial-sig s)
                  (and ah (equalp ah addr-hash) (equalp spk pk) (verify-signature spk digest sig)))))

(defun replace-partial-sig (p addr-hex pk-hex sig)
  "Drop any entry for (address, pubkey) and append a fresh one."
  (setf (ptx-signatures p)
        (append (remove-if (lambda (s) (and (string-equal (rust-trim (psig-addr-hash-hex s)) addr-hex)
                                            (string-equal (rust-trim (psig-pubkey-hex s)) pk-hex)))
                           (ptx-signatures p))
                (list (make-instance 'partial-sig :addr-hash-hex addr-hex :pubkey-hex pk-hex :sig-hex (hex sig))))))

(defun ptx-descriptor-table (p)
  (let ((h (make-hash-table :test #'equalp)))
    (dolist (d (ptx-descriptors p) h)
      (descriptor-validate d)
      (setf (gethash (descriptor-addr-hash d) h) d))))

(defun vault-hd-lookup (w seed pk-map)
  "pubkey -> (account . index) over this HD wallet's own keys in its rotating vaults."
  (let ((lookup (make-hash-table :test #'equalp)))
    (dolist (v (wallet-multisig-vaults w) lookup)
      (when (vault-rotating-p v)
        (let ((my-pk0 (if (zerop (vault-account v))
                          (or (loop for pk being the hash-keys of pk-map
                                    when (some (lambda (c) (equalp (ignore-errors (cosigner-pubkey-bytes c)) pk))
                                               (vault-cosigners v))
                                      return pk)
                              (derive-multisig-pubkey seed 0 0))
                          (derive-multisig-pubkey seed (vault-account v) 0))))
          (dolist (c (vault-cosigners v))
            (when (equalp (ignore-errors (cosigner-pubkey-bytes c)) my-pk0)
              (let ((pool (ignore-errors (cosigner-pubkey-pool c))))
                (loop for pk in pool for idx from 0
                      unless (gethash pk pk-map)
                        do (setf (gethash pk lookup) (cons (vault-account v) idx)))))))))))

(defun ptx-sign-with-wallet (p w)
  "PartialTx::sign_with_wallet: sign with every matching key of W (single-sig inputs,
cosigner keys, and HD keys in W's rotating vaults).  Returns the number of signatures
added or refreshed."
  (let ((digest (ptx-sighash p))
        (pk-map (make-hash-table :test #'equalp))
        (addr-map (make-hash-table :test #'equalp)))
    (dolist (k (wallet-keys w))
      (setf (gethash (key-pubkey-bytes k) pk-map) k
            (gethash (key-addr-hash k) addr-map) k))
    (let* ((dmap (ptx-descriptor-table p))
           (seed (decode-master-seed w))
           (lookup (if seed (vault-hd-lookup w seed pk-map) (make-hash-table)))
           (added 0))
      (loop for (ver . addr-hash) in (required-addrs p)
            for addr-hex = (hex addr-hash)
            do (cond
                 ((= ver +addr-version-v1+)
                  (let ((rec (gethash addr-hash addr-map)))
                    (when rec
                      (let ((pk (key-pubkey-bytes rec)))
                        (unless (has-valid-partial-sig (ptx-signatures p) addr-hash pk digest)
                          (replace-partial-sig p addr-hex (hex pk) (sign-message (key-secret-key-bytes rec) digest))
                          (incf added))))))
                 ((= ver +addr-version-v2+)
                  (let ((d (gethash addr-hash dmap)))
                    (when d
                      (dolist (pk (descriptor-pubkeys d))
                        (let ((rec (gethash pk pk-map)) (slot (gethash pk lookup)))
                          (cond (rec
                                 (unless (has-valid-partial-sig (ptx-signatures p) addr-hash pk digest)
                                   (replace-partial-sig p addr-hex (hex pk)
                                                        (sign-message (key-secret-key-bytes rec) digest))
                                   (incf added)))
                                ((and seed slot)
                                 (unless (has-valid-partial-sig (ptx-signatures p) addr-hash pk digest)
                                   (multiple-value-bind (dpk sk) (derive-multisig-keypair seed (car slot) (cdr slot))
                                     (when (equalp dpk pk)
                                       (replace-partial-sig p addr-hex (hex pk) (sign-message sk digest))
                                       (fill sk 0)
                                       (incf added)))))))))))))
      added)))

(defun ptx-sign-with-ephemeral-mnemonic (p phrase vault)
  "PartialTx::sign_with_ephemeral_mnemonic: cosign with a Paper Backup PHRASE of VAULT."
  (validate-vault vault)
  (let* ((digest (ptx-sighash p))
         (seed (with-mnemonic-errors (phrase-seed phrase)))
         (pk0 (derive-multisig-pubkey seed (vault-account vault) 0))
         (cosigner (or (find-if (lambda (c) (equalp (ignore-errors (cosigner-pubkey-bytes c)) pk0)) (vault-cosigners vault))
                       (wallet-fail "That recovery phrase does not match any cosigner key in this vault.")))
         (index (let ((h (make-hash-table :test #'equalp)))
                  (loop for pk in (cosigner-pubkey-pool cosigner) for i from 0 do (setf (gethash pk h) i))
                  h))
         (dmap (ptx-descriptor-table p))
         (added 0))
    (loop for (ver . addr-hash) in (required-addrs p)
          for d = (and (= ver +addr-version-v2+) (gethash addr-hash dmap))
          when d
            do (dolist (pk (descriptor-pubkeys d))
                 (let ((idx (gethash pk index)))
                   (when (and idx (not (has-valid-partial-sig (ptx-signatures p) addr-hash pk digest)))
                     (multiple-value-bind (dpk sk) (derive-multisig-keypair seed (vault-account vault) idx)
                       (unless (equalp dpk pk)
                         (wallet-fail "derived key at index ~d did not match vault pool pubkey" idx))
                       (replace-partial-sig p (hex addr-hash) (hex pk) (sign-message sk digest))
                       (fill sk 0)
                       (incf added))))))
    (fill seed 0)
    added))

(defun ptx-merge-signatures (p other)
  "PartialTx::merge_signatures: take OTHER's valid signatures for the same transaction."
  (let ((digest (ptx-sighash p)))
    (unless (and (equalp digest (ptx-sighash other)) (equalp (ptx-txid p) (ptx-txid other)))
      (wallet-fail "cannot merge signatures from a different PartialTx"))
    (let ((added 0))
      (dolist (s (ptx-signatures other) added)
        (multiple-value-bind (ah pk sig) (decode-partial-sig s)
          (when (and ah (verify-signature pk digest sig)
                     (not (has-valid-partial-sig (ptx-signatures p) ah pk digest)))
            (let ((addr-hex (hex ah)) (pk-hex (hex pk)))
              (setf (ptx-signatures p)
                    (append (remove-if (lambda (x) (and (string-equal (rust-trim (psig-addr-hash-hex x)) addr-hex)
                                                        (string-equal (rust-trim (psig-pubkey-hex x)) pk-hex)))
                                       (ptx-signatures p))
                            (list s))))
            (incf added)))))))

(defun descriptor-index-of (d pk)
  (position pk (descriptor-pubkeys d) :test #'equalp))

(defun ptx-signature-progress (p)
  "signature_progress: (address valid-count needed) per spent address."
  (let ((digest (ptx-sighash p)) (dmap (ptx-descriptor-table p)) (sigs (parsed-sigs p)))
    (loop for (ver . hash) in (required-addrs p)
          collect (if (= ver +addr-version-v2+)
                      (let ((d (gethash hash dmap)) (valid '()))
                        (when d
                          (loop for (ah pk sig) in sigs
                                for idx = (and (equalp ah hash) (descriptor-index-of d pk))
                                when (and idx (not (member idx valid)) (verify-signature pk digest sig))
                                  do (push idx valid)))
                        (list (format-address ver hash) (length valid) (if d (descriptor-threshold d) 0)))
                      (list (format-address ver hash)
                            (if (loop for (ah pk sig) in sigs
                                      thereis (and (equalp ah hash) (equalp (address-hash-v1 pk) hash)
                                                   (verify-signature pk digest sig)))
                                1 0)
                            1)))))

(defun ptx-finalize (p)
  "PartialTx::finalize: verify the collected signatures and assemble the signed transaction."
  (let ((digest (ptx-sighash p)) (dmap (ptx-descriptor-table p)) (sigs (parsed-sigs p)) (auth '()))
    (loop for (ver . hash) in (required-addrs p)
          do (if (= ver +addr-version-v1+)
                 (let ((found (loop for (ah pk sig) in sigs
                                    when (and (equalp ah hash) (equalp (address-hash-v1 pk) hash)
                                              (verify-signature pk digest sig))
                                      return (cons pk sig))))
                   (unless found (wallet-fail "missing valid signature for ~a" (format-address ver hash)))
                   (push (make-instance 'single-sig :pubkey (car found) :sig (cdr found)) auth))
                 (let ((d (or (gethash hash dmap)
                              (wallet-fail "missing multisig descriptor for ~a" (format-address ver hash))))
                       (valid '()))
                   (loop for (ah pk sig) in sigs
                         for idx = (and (equalp ah hash) (descriptor-index-of d pk))
                         when (and idx (not (assoc idx valid)) (verify-signature pk digest sig))
                           do (push (cons idx sig) valid))
                   (let ((need (descriptor-threshold d)))
                     (when (< (length valid) need)
                       (wallet-fail "insufficient valid multisig signatures for ~a: have ~d, need ~d"
                                    (format-address ver hash) (length valid) need))
                     (push (make-instance 'multisig :threshold need :pubkeys (descriptor-pubkeys d)
                                                    :sigs (subseq (sort valid #'< :key #'car) 0 need))
                           auth)))))
    (let* ((tx (make-instance 'transaction :inputs (mapcar #'key-outpoint (ptx-inputs p))
                                           :outputs (copy-list (ptx-outputs p)) :auth (nreverse auth)))
           (n (length (to-bytes tx))))
      (when (> n +max-tx-size+)
        (wallet-fail "finalized transaction size ~d bytes exceeds MAX_TX_SIZE (~d)" n +max-tx-size+))
      tx)))

;;; files

(defun save-partial-tx (p path)
  (write-file-atomic-0600 path (utf8 (json-string (partial-tx-json p) :pretty t))))

(defun partial-tx-from-json (bytes)
  (alist->partial-tx (json-error->wallet (lambda () (json-from-bytes bytes '(:struct :partial-tx))))))

(defun load-partial-tx (path)
  "PartialTx::load: read, parse and validate."
  (let ((p (partial-tx-from-json (read-file-string-bytes path))))
    (ptx-validate p)
    p))
