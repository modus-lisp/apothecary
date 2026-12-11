;;;; The wallet (src/wallet.lisp, src/bip39.lisp) and the wallet commands of
;;;; src/client.lisp, against files and outputs from the reference binary
;;;; (test/fixtures/wallet, see regenerate.sh there).
;;;;   sbcl --dynamic-space-size 4096 --script test/wallet.lisp
;;;; natrium comes from ../natrium, or $APOTHECARY_NATRIUM (it needs Argon2).
;;;;
;;;; Key generation: when natrium.sqisign provides sqisign-keygen-from-seed, the HD
;;;; checks run on it and so test it against the reference's keys.  Until then a
;;;; stub answers from hd-a.txt (keys the reference crate derived for a.json's
;;;; seed), so the derivation logic is still checked end to end.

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
    (let ((str (make-string (file-length s))))
      (subseq str 0 (read-sequence str s)))))
(defun slurp-bytes (path)
  (with-open-file (s path :element-type '(unsigned-byte 8))
    (let ((v (make-array (file-length s) :element-type '(unsigned-byte 8)))) (read-sequence v s) v)))

(defun replace-all (s old new)
  (with-output-to-string (out)
    (loop with start = 0
          for pos = (search old s :start2 start)
          do (write-string s out :start start :end (or pos (length s)))
             (if pos (progn (write-string new out) (setf start (+ pos (length old)))) (return)))))

(defparameter *tmp* (format nil "/tmp/apothecary-wallet-test-~d/" (sb-posix:getpid)))
(ensure-directories-exist *tmp*)
(defun tmp (name) (concatenate 'string *tmp* name))
(defun copy-to-tmp (src name)
  (let ((dst (tmp name)))
    (with-open-file (o dst :direction :output :element-type '(unsigned-byte 8) :if-exists :supersede)
      (write-sequence (slurp-bytes src) o))
    (sb-posix:chmod dst #o600)
    dst))

(defun run-cli (thunk)
  "(list exit-code stdout stderr) of a command run in process, like main."
  (let* ((code 0)
         (err (make-string-output-stream))
         (out (with-output-to-string (*standard-output*)
                (let ((*error-output* err))
                  (handler-case (funcall thunk)
                    (cli-error (e) (format *error-output* "error: ~a~%" (cli-error-text e))
                      (setf code (cli-error-code e))))))))
    (list code out (get-output-stream-string err))))

(sb-posix:setenv "SCRUPLE_PASSPHRASE" "hunter2" 1)

;;; --- the HD key table the reference crate derived for a.json's master seed ------------

(defparameter *hd-a*
  (with-open-file (s (fixture "hd-a.txt"))
    (loop for line = (read-line s nil) while line
          collect (apothecary.rpc::rust-split-whitespace line))))

(defparameter *real-keygen* (w:keygen-available-p))

(unless *real-keygen*
  (let ((table (make-hash-table :test #'equal)))
    (dolist (row *hd-a*) (setf (gethash (second row) table) (list (fourth row) (fifth row))))
    (setf (symbol-function (intern "SQISIGN-KEYGEN-FROM-SEED" "NATRIUM.SQISIGN"))
          (lambda (seed)
            (let ((hit (gethash (hex-string seed) table)))
              (unless hit (error "test keygen stub: seed ~a is not in hd-a.txt" (hex-string seed)))
              (values (unhex (first hit)) (unhex (second hit))))))))
(format t "~&keygen: ~a~%" (if *real-keygen* "natrium.sqisign (checked against the reference's keys)"
                               "stub from hd-a.txt (natrium has no keygen yet)"))

;;; --- file format: Rust-written files load, and CL writes them back byte for byte -------

(let ((w (w:load-wallet (fixture "a.json"))))
  (check "plaintext wallet loads" (= 1 (length (w:wallet-keys w))))
  (check "plaintext round trip is byte-identical"
         (progn (w:save-wallet w (tmp "a-rt.json"))
                (equalp (slurp-bytes (tmp "a-rt.json")) (slurp-bytes (fixture "a.json")))))
  (check "saved file is mode 0600"
         (= #o600 (logand #o777 (sb-posix:stat-mode (sb-posix:stat (tmp "a-rt.json"))))))
  (check "recovery mnemonic re-derives the stored master seed (BIP-39 + PBKDF2)"
         (string= (w:recovery-mnemonic w)
                  "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch range attend journey unaware")))

(check "encrypted file is detected" (w:encrypted-file-p (fixture "e.json")))
(let ((w (w:load-wallet (fixture "e.json") "hunter2")))
  (check "encrypted wallet decrypts (Argon2id + ChaCha20-Poly1305)"
         (string= (w:key-address (first (w:wallet-keys w)))
                  "xsl1:62a2c7408173d3f9d989b86a1bf611dd8fbdc2a37c61435c35779bd0dd1ad0ae"))
  (w:save-wallet-encrypted w (tmp "e-rt.json") "hunter2")
  (check "CL-encrypted wallet decrypts again"
         (string= (w:wallet-to-json-string (w:load-wallet (tmp "e-rt.json") "hunter2"))
                  (w:wallet-to-json-string w)))
  (check "fresh salt and nonce per save"
         (string/= (slurp (tmp "e-rt.json")) (progn (w:save-wallet-encrypted w (tmp "e-rt2.json") "hunter2")
                                                    (slurp (tmp "e-rt2.json"))))))
(check "wrong passphrase"
       (handler-case (progn (w:load-wallet (fixture "e.json") "wrong") nil)
         (w:wallet-error (e) (string= (w:wallet-error-text e)
                                      "decryption failed (wrong passphrase or corrupted wallet file)"))))
(check "no passphrase"
       (handler-case (progn (w:load-wallet (fixture "e.json")) nil)
         (w:wallet-error (e) (string= (w:wallet-error-text e) "wallet is encrypted; passphrase required"))))

;;; --- `wallet list` over the corrupt / edge-case corpus, against the reference ------------

(dolist (f (directory (merge-pathnames "bad/*.json" *fixtures*)))
  (let* ((name (pathname-name f))
         (expected (slurp (merge-pathnames (format nil "expected/~a.out" name) *fixtures*)))
         (path (copy-to-tmp f "w.json"))
         (got (run-cli (lambda () (cmd-wallet-list (list "--wallet" path)))))
         (text (replace-all (format nil "exit ~d~%~a--- stderr~%~a" (first got) (second got) (third got))
                            path "@W@")))
    (check (format nil "wallet list: bad/~a.json" name)
           (or (string= text expected)
               (progn (format t "~&  want: ~s~%  got:  ~s~%" expected text) nil)))))

;;; --- BIP-39 ---------------------------------------------------------------------------

(check "BIP-39 vector: 00*16 -> abandon x11 about"
       (equal (apothecary.bip39:mnemonic-from-entropy (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0))
              (append (make-list 11 :initial-element "abandon") (list "about"))))
(check "BIP-39 vector: seed with passphrase TREZOR"
       (string= (hex-string (apothecary.bip39:mnemonic-to-seed
                             (apothecary.rpc::rust-split-whitespace "legal winner thank year wave sausage worth useful legal winner thank yellow")
                             "TREZOR"))
                "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607"))
(check "BIP-39 vector: 24 words from ff*32"
       (string= (format nil "~{~a~^ ~}" (apothecary.bip39:mnemonic-from-entropy
                                         (make-array 32 :element-type '(unsigned-byte 8) :initial-element 255)))
                "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"))
(dolist (case '(("abandon abandon" "mnemonic has an invalid word count: 2. Word count must be 12, 15, 18, 21, or 24")
                ("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
                 "the mnemonic has an invalid checksum")
                ("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zzz"
                 "mnemonic contains an unknown word (word 11)")))
  (check (format nil "BIP-39 error: ~a" (second case))
         (handler-case (progn (apothecary.bip39:mnemonic-parse (first case)) nil)
           (apothecary.bip39:bip39-error (e) (string= (apothecary.bip39:bip39-error-text e) (second case))))))

;;; --- HD derivation: child seeds, keys, addresses ------------------------------------

(let ((seed (unhex (w:wallet-master-seed-hex (w:load-wallet (fixture "a.json"))))))
  (check "child seeds 0..47 = BLAKE3(scruple-hd-v1 || seed || index) as the reference derives them"
         (every (lambda (row) (string= (hex-string (w:derive-child-seed seed (parse-integer (first row)))) (second row)))
                *hd-a*))
  (check "keygen from child seeds gives the reference's public keys and address hashes"
         (every (lambda (row)
                  (multiple-value-bind (pk sk) (w:keygen-from-seed (unhex (second row)))
                    (and (string= (hex-string pk) (fourth row)) (string= (hex-string sk) (fifth row))
                         (string= (hex-string (address-hash-v1 pk)) (third row)))))
                (if *real-keygen* *hd-a* (subseq *hd-a* 0 4)))))

(multiple-value-bind (w phrase)
    (w:create-from-entropy-32 (unhex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
  (check "create_from_entropy_32 writes the reference's file byte for byte"
         (progn (w:save-wallet w (tmp "a-new.json"))
                (equalp (slurp-bytes (tmp "a-new.json")) (slurp-bytes (fixture "a.json")))))
  (let ((r (w:from-mnemonic phrase 20)))
    (check "recover derives receive indices 0,2,..,38"
           (equal (mapcar #'w:key-index (w:wallet-keys r)) (loop for i below 40 by 2 collect i)))
    (check "recovered addresses match the reference's"
           (every (lambda (k) (string= (w:key-addr-hash-hex k) (third (nth (w:key-index k) *hd-a*))))
                  (w:wallet-keys r)))
    (check "next indices after recovery" (and (= (w:wallet-next-receive-index r) 40)
                                              (= (w:wallet-next-change-index r) 1)
                                              (= (w:wallet-next-index r) 40))))
  (let ((c (w:try-next-change-address w)))
    (check "first change address is HD index 1" (and (= 1 (w:key-index c)) (w:key-change-p c)
                                                      (= 3 (w:wallet-next-change-index w))))))

;;; rescan: receive 6 and change 3 used -> both chains extended past them by the gap
(let* ((w (w:create-from-entropy-32 (unhex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")))
       (h (lambda (i) (unhex (third (nth i *hd-a*)))))
       (utxos (list (cons (outpoint-key (make-instance 'outpoint :height 7 :tx-index 0 :out-index 0))
                          (make-utxo (make-array 32 :element-type '(unsigned-byte 8) :initial-element 1)
                                     (make-instance 'output :addr-version 1 :addr-hash (funcall h 6) :amount 500)
                                     t))))
       (summary (w:rescan-with-seen-query
                 w 5
                 (lambda (hashes) (remove-if-not (lambda (u) (member (output-addr-hash (utxo-output (cdr u))) hashes :test #'equalp))
                                                 utxos))
                 (lambda (hashes) (remove-if-not (lambda (x) (equalp x (funcall h 3))) hashes)))))
  (check "rescan summary" (and (= (getf summary :matched-utxos) 1) (= (getf summary :total-balance) 500)
                               (= (getf summary :highest-used-index) 6)))
  (check "rescan next indices" (and (= (w:wallet-next-receive-index w) 8) (= (w:wallet-next-change-index w) 5)))
  (check "rescan derived both chains to the gap, keys sorted by index"
         (equal (mapcar #'w:key-index (w:wallet-keys w))
                (sort (append (loop for i to 16 by 2 collect i) (loop for i from 1 to 13 by 2 collect i)) #'<))))

;;; --- the sidecar lock ---------------------------------------------------------------

(let ((lock (w:acquire-wallet-lock (tmp "locked.json"))))
  (check "second lock on the same wallet is refused"
         (handler-case (progn (w:acquire-wallet-lock (tmp "locked.json")) nil)
           (w:wallet-error (e) (and (eq (w:wallet-error-kind e) :locked)
                                    (search "is already open in another process" (w:wallet-error-text e))))))
  (w:release-wallet-lock lock)
  (check "lock is free again after release"
         (let ((l (w:acquire-wallet-lock (tmp "locked.json")))) (w:release-wallet-lock l) t)))

;;; --- labels, freezing ----------------------------------------------------------------

(let ((w (w:make-wallet)))
  (w:set-label w "  XSL1:ABCD " " shop ")
  (check "address labels normalise case" (equal (w:get-label w "xsl1:abcd") "shop"))
  (w:set-label w "7:0:1" "coinbase")
  (check "outpoint labels kept verbatim" (equal (w:get-label w "7:0:1") "coinbase"))
  (w:set-label w "xsl1:abcd" "   ")
  (check "blank label removes" (null (w:get-label w "xsl1:abcd")))
  (check "freeze is idempotent" (and (w:freeze-outpoint w 5) (not (w:freeze-outpoint w 5)) (w:frozen-p w 5))))

(format t "~&wallet: ~d passed, ~d failed~%" *passes* *fails*)
(sb-ext:exit :code (if (zerop *fails*) 0 1))
