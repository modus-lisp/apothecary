;;;; Multisig (src/multisig.lisp and `scruple multisig` in src/client.lisp) against the
;;;; reference crate: test/fixtures/wallet/ms/ holds what the wallet oracle computed with
;;;; the reference's own vault, backup, recovery and PartialTx code for three throwaway
;;;; HD wallets (ms-a/b/c.json; see regenerate.sh).  Files must match byte for byte;
;;;; signatures are random, so signed files are checked by verifying them.
;;;;   sbcl --dynamic-space-size 4096 --script test/multisig.lisp

(require :asdf)
(require :sb-posix)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*)))
      (env (sb-posix:getenv "APOTHECARY_NATRIUM")))
  (push root asdf:*central-registry*)
  (push (if (and env (plusp (length env)))
            (pathname (if (char= (char env (1- (length env))) #\/) env (concatenate 'string env "/")))
            (merge-pathnames "../natrium/" root))
        asdf:*central-registry*))
(let ((*error-output* (make-broadcast-stream))) (asdf:load-system "apothecary"))
(in-package :apothecary.client)

(defvar *fails* 0)
(defvar *passes* 0)
(defmacro check (name form)
  `(let ((ok (handler-case ,form
               (error (e) (format t "~&  ~a: ~a~%" ,name e) nil))))
     (if ok (incf *passes*) (progn (incf *fails*) (format t "~&FAIL ~a~%" ,name)))))

(defparameter *fixtures*
  (merge-pathnames "fixtures/wallet/" (make-pathname :name nil :type nil :defaults *load-truename*)))
(defun fixture (name) (merge-pathnames name *fixtures*))
(defun slurp (path)
  (with-open-file (s path :external-format :utf-8)
    (let ((str (make-string (file-length s)))) (subseq str 0 (read-sequence str s)))))
(defun slurp-bytes (path)
  (with-open-file (s path :element-type '(unsigned-byte 8))
    (let ((v (make-array (file-length s) :element-type '(unsigned-byte 8)))) (read-sequence v s) v)))
(defparameter *tmp* (format nil "/tmp/apothecary-multisig-test-~d/" (sb-posix:getpid)))
(ensure-directories-exist *tmp*)
(defun tmp (name) (concatenate 'string *tmp* name))

(unless (w:keygen-available-p)
  (format t "natrium has no SQIsign keygen; multisig tests need it~%")
  (sb-ext:exit :code 1))

;;; --- the facts the reference crate printed, recomputed here ------------------------------

(defparameter *facts*
  (with-open-file (s (fixture "ms/facts.txt"))
    (loop for line = (read-line s nil) while line
          collect (let ((sp (position #\Space line))) (cons (subseq line 0 sp) (subseq line (1+ sp)))))))
(defun fact (key) (or (cdr (assoc key *facts* :test #'string=)) (error "no fact ~a" key)))

(defmacro check-fact (key form)
  `(let ((want (fact ,key)) (got (handler-case ,form (error (e) (format nil "ERROR ~a" e)))))
     (check (format nil "fact ~a" ,key)
            (or (string= want got) (progn (format t "~&  want: ~a~%  got:  ~a~%" want got) nil)))))

(defun same-file (name bytes)
  (check (format nil "~a byte-identical" name)
         (or (equalp (slurp-bytes (fixture (concatenate 'string "ms/" name))) bytes)
             (progn (format t "~&  ~a differs~%" name) nil))))

(defun octets-of (s) (sb-ext:string-to-octets s :external-format :utf-8))
(defun rust-option (x) (if x (format nil "Some(~d)" x) "None"))

(let* ((a (w:load-wallet (fixture "ms-a.json")))
       (b (w:load-wallet (fixture "ms-b.json")))
       (c (w:load-wallet (fixture "ms-c.json")))
       (pa (w:wallet-derive-multisig-pubkey-pool a 0 0 8))
       (pb (w:wallet-derive-multisig-pubkey-pool b 0 0 8))
       (pc-all (w:wallet-derive-multisig-pubkey-pool c 0 0 12))
       (pc (subseq pc-all 0 8)))
  (loop for (n pool) in (list (list "a" pa) (list "b" pb) (list "c" pc-all))
        do (loop for pk in pool for i from 0
                 do (check-fact (format nil "pool_~a_~d" n i) (hex-string pk))))
  (check "pool derivation is the same on one thread"
         (equalp pb (let ((w:*keygen-threads* 1)) (w:wallet-derive-multisig-pubkey-pool b 0 0 8))))
  (check-fact "account1_a_0" (hex-string (first (w:wallet-derive-multisig-pubkey-pool a 1 0 1))))
  (check-fact "account1_a_3" (hex-string (first (w:wallet-derive-multisig-pubkey-pool a 1 3 1))))
  (check-fact "packed_b" (w:pack-pubkey-pool-b64 pb))
  (check "pool unpacks" (equalp (w:unpack-pubkey-pool-b64 (fact "packed_b")) pb))
  (let ((v (w:make-vault-with-pools "" 2 0
                                    (list (list (format nil "  Desk~ctop PC with a label that is far too long ~c" #\Tab (code-char #x2713))
                                                "desktop" pa nil)
                                          (list "" "phone" pb nil)
                                          (list "Paper" "offline_backup" pc (subseq pc-all 8)))
                                    1700000000)))
    (same-file "vault.json" (octets-of (w:json-string (w:vault-json v) :pretty t)))
    (dotimes (i 8)
      (check-fact (format nil "addr_~d" i)
                  (format nil "~a ~a" (w:vault-address-legacy-at v i) (w:vault-address-bech32m-at v :devnet i))))
    (dolist (net '(:mainnet :testnet :devnet))
      (check-fact (format nil "seccode_~(~a~)" net) (w:vault-security-code-for v net))
      (check-fact (format nil "checksum_~(~a~)" net) (w:compute-vault-backup-checksum net v)))
    (w:save-vault-backup (w:vault-backup-from-vault :devnet v) (tmp "backup.json"))
    (same-file "backup.json" (slurp-bytes (tmp "backup.json")))
    (check "backup loads back as the same vault"
           (string= (w:json-string (w:vault-json (w:load-vault-backup (fixture "ms/backup.json") :devnet)))
                    (w:json-string (w:vault-json v))))
    (check-fact "pool_size" (format nil "~d rotating ~a reserve ~d" (w:vault-pool-size v) (if (w:vault-rotating-p v) "true" "false")
                                    (w:vault-backup-reserve-size v)))
    (check-fact "scan" (format nil "~d ~d ~d" (w:vault-scan-window-end v nil 20) (w:vault-scan-window-end v 3 1)
                               (w:vault-scan-window-end v 0 0)))
    (flet ((h (i) (w:vault-addr-hash-at v i)))
      (let ((used (list (h 0) (h 2) (h 1)))
            (all (loop for i below 8 collect (h i))))
        (flet ((used-p (set) (lambda (x) (member x set :test #'equalp))))
          (check-fact "unused" (format nil "~d ~d" (w:vault-next-unused-receive-index v (used-p used))
                                       (w:vault-next-unused-change-index v (used-p used))))
          (check-fact "unused_all" (format nil "~d ~d" (w:vault-next-unused-receive-index v (used-p all))
                                           (w:vault-next-unused-change-index v (used-p all))))))
      (check-fact "find" (format nil "~a ~a" (rust-option (w:vault-find-address-index v (h 5)))
                                 (rust-option (w:vault-find-address-index
                                               v (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7)))))
      ;; extend: a and b supply keys 8..11, c draws from its reserve
      (let ((ext (w::copy-vault v)) (extra (make-hash-table :test #'equalp)))
        (setf (gethash (first pa) extra) (w:wallet-derive-multisig-pubkey-pool a 0 8 4)
              (gethash (first pb) extra) (w:wallet-derive-multisig-pubkey-pool b 0 8 4))
        (check-fact "extend" (format nil "~d" (w:vault-extend-pool ext extra 4)))
        (same-file "extended.json" (octets-of (w:json-string (w:vault-json ext) :pretty t))))
      (check-fact "extend_err" (handler-case (progn (w:vault-extend-pool (w::copy-vault v) (make-hash-table :test #'equalp) 4) "ok")
                                 (w:wallet-error (e) (w:wallet-error-text e))))
      ;; recovery from the three phrases, indices 2 and 5 used on chain
      (multiple-value-bind (rv hi cnt)
          (w:recover-vault-from-mnemonics
           "Recovered" 2 0
           (list (list "A" "desktop" (string-upcase (w:recovery-mnemonic a)))
                 (list "B" "phone" (format nil "  ~a  " (w:recovery-mnemonic b)))
                 (list "C" "offline_backup" (w:recovery-mnemonic c)))
           8 1 1700000001
           (lambda (hashes) (remove-if-not (lambda (x) (or (equalp x (h 2)) (equalp x (h 5)))) hashes)))
        (same-file "recovered.json" (octets-of (w:json-string (w:vault-json rv) :pretty t)))
        (check-fact "recovered" (format nil "~a ~d" (rust-option hi) cnt)))
      (check "recovery rejects a bad phrase like the reference"
             (handler-case (progn (w:recover-vault-from-mnemonics "x" 1 0 (list (list "A" "desktop" "abandon abandon")) 1 1 0
                                                                  (constantly nil))
                                  nil)
               (w:wallet-error (e) (string= (w:wallet-error-text e)
                                            "invalid BIP-39 mnemonic: cosigner #1 phrase invalid: mnemonic has an invalid word count: 2. Word count must be 12, 15, 18, 21, or 24"))))
      ;; the wallet with the vault saved in it: Rust-written, CL round trip byte-identical
      (let ((aw (w:load-wallet (fixture "ms/a-vault.json"))))
        (check "wallet with a vault loads the vault"
               (and (= 1 (length (w:wallet-multisig-vaults aw)))
                    (string= (w:vault-id (first (w:wallet-multisig-vaults aw))) (w:vault-id v))))
        (w:save-wallet aw (tmp "a-vault.json"))
        (same-file "a-vault.json" (slurp-bytes (tmp "a-vault.json")))
        (let ((a2 (w:load-wallet (fixture "ms-a.json"))))
          (w:upsert-multisig-vault a2 v)
          (w:upsert-multisig-vault a2 v)
          (w:save-wallet a2 (tmp "a-vault2.json"))
          (same-file "a-vault.json" (slurp-bytes (tmp "a-vault2.json"))))
        ;; mixed spends from vault addresses 2, 4 and 6
        (let* ((a0 (w:key-addr-hash (first (w:wallet-keys a))))
               (b0 (w:key-addr-hash (first (w:wallet-keys b))))
               (mk (lambda (height ver hash amt)
                     (cons (logior (ash height 64))
                           (make-utxo (make-array 32 :element-type '(unsigned-byte 8) :initial-element height)
                                      (make-instance 'output :addr-version ver :addr-hash hash :amount amt)
                                      (= height 9)))))
               (coins (list (funcall mk 5 2 (h 2) 70000) (funcall mk 9 2 (h 4) 50000) (funcall mk 7 2 (h 6) 9000)))
               (dmap (make-hash-table :test #'equalp)))
          (dolist (i '(2 4 6)) (setf (gethash (h i) dmap) (w:vault-descriptor-at v i)))
          (loop for (name amt rate fee explicit) in '(("m1" 60000 1 nil nil) ("m2" nil 3 nil nil)
                                                      ("m3" 100000 1 20000 t) ("m4" 129000 1 nil nil))
                do (check-fact name
                               (handler-case
                                   (multiple-value-bind (p pv)
                                       (w:propose-multi-with-fee-rate dmap (h 3) coins 1 b0 amt rate fee explicit)
                                     (same-file (format nil "~a.json" name) (octets-of (w:json-string (w:partial-tx-json p) :pretty t)))
                                     (format nil "~d ~d ~d ~d ~d ~a" (w:preview-fee pv) (w:preview-exact-bytes pv)
                                             (w:preview-send-amount pv) (w:preview-change-amount pv)
                                             (w:preview-change-absorbed-as-fee pv) (hex-string (w:ptx-txid p))))
                                 (w:wallet-error (e) (format nil "ERR ~a" (w:wallet-error-text e))))))
          (let ((mixed (w:new-partial-tx (list (first coins) (funcall mk 3 1 a0 40000))
                                         (list (make-instance 'output :addr-version 1 :addr-hash b0 :amount 100000))
                                         (list (w:vault-descriptor-at v 2)))))
            (same-file "mixed.json" (octets-of (w:json-string (w:partial-tx-json mixed) :pretty t)))
            (check-fact "mixed" (hex-string (w:ptx-txid mixed)))
            (check "the reference's mixed.json loads to the same PartialTx"
                   (string= (w:json-string (w:partial-tx-json (w:load-partial-tx (fixture "ms/mixed.json"))))
                            (w:json-string (w:partial-tx-json mixed))))
            (flet ((progress () (format nil "[~{~a~^, ~}]"
                                        (loop for (addr have need) in (w:ptx-signature-progress mixed)
                                              collect (format nil "(~s, ~d, ~d)" addr have need)))))
              (check-fact "sign_a" (format nil "~d" (w:ptx-sign-with-wallet mixed aw)))
              (check-fact "sign_a_again" (format nil "~d" (w:ptx-sign-with-wallet mixed aw)))
              (check "progress after a" (string= (progress) (cdr (nth 0 (remove "progress" *facts* :key #'car :test-not #'string=)))))
              (check-fact "ephemeral_c" (format nil "~d" (w:ptx-sign-with-ephemeral-mnemonic mixed (w:recovery-mnemonic c) v)))
              (check "progress after c" (string= (progress) (cdr (nth 1 (remove "progress" *facts* :key #'car :test-not #'string=))))))
            (let ((tx (w:ptx-finalize mixed)))
              (check-fact "finalized" (hex-string (txid tx)))
              (check "CL-finalized transaction verifies under the node's rules"
                     (verify-tx-sigs tx (w:ptx-spent-utxos mixed))))
            (let ((rs (w:load-partial-tx (fixture "ms/mixed-signed.json"))))
              (check "the reference's signatures verify and finalize here"
                     (verify-tx-sigs (w:ptx-finalize rs) (w:ptx-spent-utxos rs)))
              (let ((fresh (w:load-partial-tx (fixture "ms/mixed.json"))))
                (check "merge takes the reference's 3 signatures" (= 3 (w:ptx-merge-signatures fresh rs)))
                (check "merge again adds none" (= 0 (w:ptx-merge-signatures fresh rs)))))))))))

;;; --- base64url ----------------------------------------------------------------------

(check "base64url round trips every tail length"
       (loop for n below 9
             always (let ((b (coerce (loop for i below n collect (mod (* 37 (1+ i)) 256)) '(simple-array (unsigned-byte 8) (*)))))
                      (equalp (w:base64url-decode-strict (w:base64url-encode b)) b))))
(dolist (case '(("A" "invalid base64url encoding: invalid base64url length")
                ("AB==" "invalid base64url encoding: padding '=' is not allowed")
                ("AB C" "invalid base64url encoding: whitespace is not allowed")
                ("AB+C" "invalid base64url encoding: invalid character 0x2b")
                ("AB" "invalid base64url encoding: non-canonical trailing bits in 2-char tail")
                ("ABC" "invalid base64url encoding: non-canonical trailing bits in 3-char tail")))
  (check (format nil "base64url rejects ~s" (first case))
         (equal (nth-value 1 (w:base64url-decode-strict (first case))) (second case))))
(check "sanitize-label keeps whole characters within 32 bytes"
       (string= (w:sanitize-label (format nil " ab~ccd~a " (code-char 7) (make-string 40 :initial-element (code-char #xe9))))
                (concatenate 'string "abcd" (make-string 14 :initial-element (code-char #xe9)))))

(format t "~&multisig: ~d passed, ~d failed~%" *passes* *fails*)
(sb-ext:exit :code (if (zerop *fails*) 0 1))
