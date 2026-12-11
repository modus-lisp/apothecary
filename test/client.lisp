;;;; The `scruple` command line (src/client.lisp) against outputs captured from the
;;;; reference binary (test/fixtures/cli), plus the pieces that need no node.
;;;;   sbcl --dynamic-space-size 4096 --script test/client.lisp

(require :asdf)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (push root asdf:*central-registry*)
  (push (merge-pathnames "../natrium/" root) asdf:*central-registry*))
(let ((*error-output* (make-broadcast-stream))) (asdf:load-system "apothecary"))
(in-package :apothecary.client)

(defvar *fails* 0)
(defvar *passes* 0)
(defmacro check (name form)
  `(let ((ok (ignore-errors ,form)))
     (if ok (incf *passes*) (progn (incf *fails*) (format t "~&FAIL ~a~%" ,name)))))

(defparameter *fixtures*
  (merge-pathnames "fixtures/cli/" (make-pathname :name nil :type nil :defaults *load-truename*)))

(defun slurp (name)
  (with-open-file (s (merge-pathnames name *fixtures*) :external-format :utf-8)
    (let ((str (make-string (file-length s))))
      (subseq str 0 (read-sequence str s)))))

(defun captured (thunk)
  "stdout of THUNK, with CLI-ERROR turned into (:error code text)."
  (let ((err nil))
    (let ((out (with-output-to-string (*standard-output*)
                 (handler-case (funcall thunk)
                   (cli-error (e) (setf err (list :error (cli-error-code e) (cli-error-text e))))))))
      (or err out))))

;;; genesis and help match the reference byte for byte
(dolist (n '("mainnet" "testnet" "devnet"))
  (check (format nil "genesis --network ~a" n)
         (string= (captured (lambda () (cmd-genesis (list "--network" n))))
                  (slurp (format nil "genesis-~a.txt" n)))))
(check "genesis defaults to mainnet"
       (string= (captured (lambda () (cmd-genesis '()))) (slurp "genesis-mainnet.txt")))
(check "help texts: top level and every subcommand are present"
       (every (lambda (path) (search (format nil "Usage: scruple~{ ~a~}" path) (help-text path)))
              '(("genesis") ("info") ("node") ("mine") ("balance") ("send") ("bump-fee")
                ("wallet" "new") ("wallet" "list") ("multisig" "sign"))))
(check "usage line from help text"
       (string= (command-usage '("send")) "scruple send [OPTIONS] --to <TO>"))

;;; serde_json::to_string_pretty
(check "pretty: nested, keys sorted"
       (string= (with-output-to-string (s)
                  (json-pretty '(:obj ("mined" . (:arr (:obj ("txs" . 1) ("bytes" . 126) ("full_mem" . t)))))
                               s))
                (format nil "{~%  \"mined\": [~%    {~%      \"bytes\": 126,~%      \"full_mem\": true,~%      \"txs\": 1~%    }~%  ]~%}")))
(check "pretty: empty containers"
       (string= (with-output-to-string (s) (json-pretty '(:obj ("a" . (:arr)) ("b" . (:obj))) s))
                (format nil "{~%  \"a\": [],~%  \"b\": {}~%}")))

;;; argument parsing (clap-shaped errors, exit 2)
(check "unknown flag is a usage error"
       (equal (captured (lambda () (cmd-genesis '("--frob")))) '(:error 2 "unexpected argument '--frob' found")))
(check "bad network is a usage error"
       (eql 2 (second (captured (lambda () (cmd-genesis '("--network" "moon")))))))
(check "repeated single-value flag is a usage error"
       (eql 2 (second (captured (lambda () (cmd-genesis '("--network" "devnet" "--network" "devnet")))))))
(check "--address is --to"
       (equal (opt (parse-args '("--address" "x") +mine-flags+) "to") "x"))
(check "--rpc-cookie is --cookie"
       (equal (opt (parse-args '("--rpc-cookie=abc") +client-flags+) "cookie") "abc"))

;;; RPC address and client errors
(check "client RPC address defaults per network"
       (and (string= (resolve-client-rpc-addr nil nil) "127.0.0.1:18332")
            (string= (resolve-client-rpc-addr nil :testnet) "127.0.0.1:28332")
            (string= (resolve-client-rpc-addr "10.0.0.2:1" :testnet) "10.0.0.2:1")))
(check "refused connection: the reference's text"
       (equal (nth-value 1 (call-rpc "127.0.0.1:1" "info" '(:obj) "x"))
              "failed to connect to node at 127.0.0.1:1: Connection refused (os error 111)"))
(check "missing cookie: the reference's text"
       (equal (captured (lambda () (resolve-rpc-auth nil "/nonexistent-apothecary-dir")))
              '(:error 1 "failed to read RPC cookie /nonexistent-apothecary-dir/.cookie: No such file or directory (os error 2)")))

;;; mine refuses a pool, and takes the wallet lock before the cookie, before touching the network
(let* ((dir (format nil "/tmp/apothecary-client-test-~d/" (sb-posix:getpid)))
       (wallet (concatenate 'string dir "w.json")))
  (ensure-directories-exist dir)
  (check "mine to a wallet locks it, then needs the node's cookie"
         (and (equal (captured (lambda () (cmd-mine (list "--rpc" "127.0.0.1:1" "--wallet" wallet
                                                          "--data-dir" "/nonexistent-apothecary-dir"))))
                     '(:error 1 "failed to read RPC cookie /nonexistent-apothecary-dir/.cookie: No such file or directory (os error 2)"))
              (probe-file (concatenate 'string wallet ".lock"))
              (not (probe-file wallet))))
  (ignore-errors (delete-file (concatenate 'string wallet ".lock")))
  (ignore-errors (sb-posix:rmdir dir)))
(check "mine --pool is unsupported"
       (eql 1 (second (captured (lambda () (cmd-mine '("--pool" "ws://x" "--to" "y")))))))
(check "--blocks conflicts with --pool"
       (eql 2 (second (captured (lambda () (cmd-mine '("--pool" "ws://x" "--blocks" "1")))))))
(check "address check: the reference's text"
       (equal (captured (lambda () (parse-recipient-checked "nope" nil)))
              '(:error 1 "invalid address format (expected Bech32m xsl1.../txsl1.../dxsl1... or xsl1:<64-hex>)")))

(format t "~&client: ~d passed, ~d failed~%" *passes* *fails*)
(sb-ext:exit :code (if (zerop *fails*) 0 1))
