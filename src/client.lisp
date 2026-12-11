;;;; The `scruple` command line on the CL node (the reference's main.rs): `node`,
;;;; `genesis`, `info`, `mine` (synchronous RPC `mine`, or the continuous
;;;; get_block_template / submit_block solo miner of rpc.rs, paying an explicit
;;;; --to address or a rotating wallet address), and the wallet commands (`wallet`,
;;;; `balance`, `send`, `bump-fee`) over src/wallet.lisp.  Key generation and
;;;; signing are natrium's SQIsign; until natrium provides them, the commands that
;;;; need them fail loudly.  `multisig` (address / propose / sign / finalize, over
;;;; src/multisig.lisp, with <data-dir>/pending-multisig.json) is ported; `mine --pool`
;;;; is not.
;;;;
;;;; One deliberate difference: `node` listens only with an explicit --p2p (the
;;;; reference binds 0.0.0.0:<port> by default).

(defpackage #:apothecary.client
  (:use #:cl #:apothecary.consensus #:apothecary.chain #:apothecary.store #:apothecary.p2p)
  (:local-nicknames (#:w #:apothecary.wallet))
  (:export #:main #:call-rpc #:json-pretty))

(in-package #:apothecary.client)

;;; --- errors and exit codes (clap usage errors exit 2, run() errors exit 1) ---------

;; clap's parse errors print `error: <text>`, then (for some kinds) `Usage: <usage>`,
;; then "For more information, try '--help'."; help text is the reference's, verbatim
;; (src/cli-help, captured from the reference binary), read in at compile time.

(define-condition cli-error (error)
  ((text :initarg :text :reader cli-error-text)
   (code :initarg :code :initform 1 :reader cli-error-code)
   (usage :initarg :usage :initform nil :reader cli-error-usage)
   (clap :initarg :clap :initform nil :reader cli-error-clap))
  (:report (lambda (c s) (write-string (cli-error-text c) s))))

(defparameter *help-texts*
  (let ((h (make-hash-table :test 'equal)))
    (loop for (k . v) in '#.(let ((dir (merge-pathnames "cli-help/" (or *compile-file-truename* *load-truename*))))
                              (mapcar (lambda (p)
                                        (with-open-file (s p :external-format :utf-8)
                                          (let ((str (make-string (file-length s))))
                                            (cons (pathname-name p) (subseq str 0 (read-sequence str s))))))
                                      (directory (merge-pathnames "*.txt" dir))))
          do (setf (gethash k h) v))
    h)
  "The reference's --help / -h texts, keyed help[-<command>...][-short].")

(defvar *command-path* '() "The subcommand being parsed, e.g. (\"wallet\" \"list\").")

(defun help-text (path &optional short)
  (let ((key (format nil "help~{-~a~}" path)))
    (or (and short (gethash (concatenate 'string key "-short") *help-texts*))
        (gethash key *help-texts*))))

(defun command-usage (&optional (path *command-path*))
  "The usage line of PATH's help text, without the `Usage: ` prefix."
  (let* ((text (or (help-text path) ""))
         (start (search "Usage: " text)))
    (and start (subseq text (+ start 7) (position #\Newline text :start start)))))

(defun print-help (path &key short (stream *standard-output*))
  (write-string (or (help-text path short) "") stream)
  (finish-output stream))

(defun fail (fmt &rest args)
  "run() returned Err: `error: <text>`, exit 1."
  (error 'cli-error :text (apply #'format nil fmt args) :code 1))

(defun usage-fail (fmt &rest args)
  "A clap value error: exit 2, no usage line."
  (error 'cli-error :text (apply #'format nil fmt args) :code 2 :clap t))

(defun usage-fail* (fmt &rest args)
  "A clap error that shows the command's usage line (unexpected argument, repeat, ...)."
  (error 'cli-error :text (apply #'format nil fmt args) :code 2 :clap t :usage (command-usage)))

(defun required-usage-args (&optional (path *command-path*))
  "The required arguments of PATH's usage line (everything after [OPTIONS])."
  (let* ((usage (or (command-usage path) ""))
         (p (search "[OPTIONS]" usage))
         (prefix (format nil "scruple~{ ~a~}" path)))
    (string-trim " " (cond (p (subseq usage (+ p 9)))
                           ((and (>= (length usage) (length prefix)) (string= prefix usage :end2 (length prefix)))
                            (subseq usage (length prefix)))
                           (t "")))))

(defun smart-usage (used)
  "clap's usage once arguments were matched: the required arguments, then USED (a
list of `--flag <VALUE>` labels in first-use order) that are not among them."
  (let* ((req (required-usage-args))
         (extra (remove-if (lambda (l) (search l req)) (remove-duplicates used :test #'string= :from-end t))))
    (format nil "scruple~{ ~a~}~:[~; ~a~]~{ ~a~}" *command-path* (plusp (length req)) req extra)))

(defvar *used-labels* '() "Labels of the arguments PARSE-ARGS matched, in order (for usage lines).")

(defun missing-required (missing &optional (used *used-labels*))
  "clap's missing-required-arguments error. MISSING: list of \"--flag <VALUE>\" strings."
  (error 'cli-error :code 2 :clap t :usage (smart-usage used)
                    :text (format nil "the following required arguments were not provided:~{~%  ~a~}" missing)))

(defun warn* (fmt &rest args)
  (format *error-output* "~?~%" fmt args)
  (finish-output *error-output*))

;;; --- argument parsing (clap-shaped) ---------------------------------------------

(defun flag-label (canon)
  "clap's `--flag <VALUE_NAME>` for CANON, read off the command's help text."
  (let* ((text (or (help-text *command-path*) ""))
         (key (format nil "--~a <" canon))
         (p (search key text)))
    (if p
        (subseq text p (1+ (position #\> text :start p)))
        (format nil "--~a <~:@(~a~)>" canon (substitute #\_ #\- canon)))))

(defparameter +network-values+ "  [possible values: mainnet, testnet, devnet]")

(defun parse-args (args flags &key values)
  "FLAGS: list of (name kind &rest aliases), kind :value, :multi or :flag.
Returns an alist keyed by canonical name.  -h / --help print the command's help.
VALUES: alist canonical name -> :string (an empty value is a value) or a function
of the raw value that signals clap's invalid-value error; other values must be
non-empty (clap's PathBuf and enum parsers).  As clap does, a value is checked when
the next known argument starts (or at the end), so an unknown argument wins over a
bad value before it, and a bad value wins over a repeat after it."
  (setf *used-labels* '())
  (let ((opts '()) (pending nil))
    (labels ((spec-of (name)
               (and name (find-if (lambda (f) (member name (cons (first f) (cddr f)) :test #'string=)) flags)))
             (long-name (a)
               (and (> (length a) 2) (string= "--" a :end2 2) (subseq a 2 (position #\= a))))
             (known-p (a)
               (or (member a '("-h" "--help" "--") :test #'string=) (spec-of (long-name a))))
             (label-of (spec)
               (if (eq (second spec) :flag) (format nil "--~a" (first spec)) (flag-label (first spec))))
             (resolve ()
               (when pending
                 (destructuring-bind (canon . v) pending
                   (setf pending nil)
                   (let ((check (cdr (assoc canon values :test #'string=))))
                     (cond ((functionp check) (funcall check v))
                           ((eq check :string))
                           ((zerop (length v))
                            (usage-fail "a value is required for '~a' but none was supplied~:[~;~%~a~]"
                                        (flag-label canon) (string= canon "network") +network-values+))))))))
      (loop while args
            do (let* ((a (pop args))
                      (eq (position #\= a))
                      (name (long-name a))
                      (spec (spec-of name)))
                 (when (and (null eq) (member a '("-h" "--help") :test #'string=))
                   (print-help *command-path* :short (string= a "-h"))
                   (sb-ext:exit :code 0))
                 (when (string= a "--")
                   ;; end of options: anything after it is a positional, and there are none
                   (resolve)
                   (when args (usage-fail* "unexpected argument '~a' found" (first args)))
                   (return))
                 (unless spec
                   (error 'cli-error :code 2 :clap t
                                     :text (format nil "unexpected argument '~a' found" (if (and name eq) (subseq a 0 eq) a))
                                     :usage (if (and name *used-labels*) (smart-usage (reverse *used-labels*)) (command-usage))))
                 (resolve)
                 (let* ((canon (first spec))
                        (label (flag-label canon)))
                   (ecase (second spec)
                     (:flag (when eq
                              (error 'cli-error :code 2 :clap t
                                                :usage (smart-usage (reverse (cons (format nil "--~a" canon) *used-labels*)))
                                                :text (format nil "unexpected value '~a' for '--~a' found; no more were expected"
                                                              (subseq a (1+ eq)) canon)))
                      (push (cons canon t) opts))
                     ((:value :multi)
                      (when (and (eq (second spec) :value) (assoc canon opts :test #'string=))
                        (usage-fail* "the argument '~a' cannot be used multiple times" label))
                      (let ((v (if eq (subseq a (1+ eq)) (pop args))))
                        (cond ((and (null eq) (or (null v) (zerop (length v)) (known-p v)))
                               (usage-fail "a value is required for '~a' but none was supplied~:[~;~%~a~]"
                                           label (string= canon "network") +network-values+))
                              ((and (null eq) (> (length v) 1) (char= (char v 0) #\-))
                               (usage-fail* "unexpected argument '~a' found"
                                            (let ((n (long-name v))) (if n (subseq v 0 (+ 2 (length n))) v)))))
                        (setf pending (cons canon v))
                        (push (cons canon v) opts))))
                   (push (label-of spec) *used-labels*))))
      (resolve)
      (setf *used-labels* (reverse *used-labels*))
      (values (nreverse opts) *used-labels*))))

(defun opt (opts name) (cdr (assoc name opts :test #'string=)))
(defun opts (opts name) (loop for (k . v) in opts when (string= k name) collect v))

(defun parse-network (s &optional (flag "--network <NETWORK>"))
  (cond ((null s) nil)
        ((string= s "mainnet") :mainnet) ((string= s "testnet") :testnet) ((string= s "devnet") :devnet)
        (t (usage-fail "invalid value '~a' for '~a'~%  [possible values: mainnet, testnet, devnet]" s flag))))

(defun parse-uint (s flag &optional (max (1- (expt 2 64))))
  (let ((n (and (plusp (length s)) (every #'digit-char-p s) (parse-integer s))))
    (unless (and n (<= n max))
      (usage-fail "invalid value '~a' for '~a': invalid digit found in string" s flag))
    n))

(defun params-for (network) (find-network network))

;;; --- JSON: serde_json::to_string_pretty ----------------------------------------------

(defun json-pretty (v &optional (out *standard-output*) (indent 0))
  "serde_json's PrettyFormatter over a parsed value (objects' keys sorted, as a
serde_json::Value map is)."
  (flet ((nl (n) (terpri out) (loop repeat n do (write-char #\Space out))))
    (cond ((or (eq v t) (eq v :true)) (write-string "true" out))
          ((eq v :false) (write-string "false" out))
          ((eq v :null) (write-string "null" out))
          ((integerp v) (format out "~d" v))
          ((stringp v) (apothecary.rpc::json-write-string v out))
          ((and (consp v) (eq (car v) :arr))
           (if (null (cdr v))
               (write-string "[]" out)
               (progn (write-char #\[ out)
                      (loop for (x . more) on (cdr v)
                            do (nl (+ indent 2)) (json-pretty x out (+ indent 2))
                               (when more (write-char #\, out)))
                      (nl indent) (write-char #\] out))))
          ((and (consp v) (eq (car v) :obj))
           (if (null (cdr v))
               (write-string "{}" out)
               (progn (write-char #\{ out)
                      (loop for ((k . x) . more) on (sort (copy-list (cdr v)) #'string< :key #'car)
                            do (nl (+ indent 2)) (apothecary.rpc::json-write-string k out)
                               (write-string ": " out) (json-pretty x out (+ indent 2))
                               (when more (write-char #\, out)))
                      (nl indent) (write-char #\} out))))
          (t (error "cannot print ~s as JSON" v)))))

(defun print-pretty (v)
  (json-pretty v) (terpri) (finish-output))

(defun jfield (v key)
  (and (consp v) (eq (car v) :obj) (cdr (assoc key (cdr v) :test #'string=))))

;;; --- the RPC client (rpc.rs call_rpc_with_timeout) ----------------------------------------

(defun io-error-text (e)
  "Rust's io::Error Display for a socket error."
  (let ((errno (and (typep e 'sb-bsd-sockets:socket-error)
                    (ignore-errors (sb-bsd-sockets::socket-error-errno e)))))
    (cond ((and (stringp e) (string= e "connect timeout")) "connection timed out")
          ((integerp errno) (format nil "~a (os error ~d)" (sb-int:strerror errno) errno))
          (t (princ-to-string e)))))

(defun call-rpc (rpc-addr method params cookie &key (timeout 300))
  "POST {method, params} to RPC-ADDR with the X-Scruple-Cookie header.  TIMEOUT is
the read timeout in seconds, NIL for none.  (values result NIL), or (values NIL
error-text) with the reference's texts."
  (let* ((addr (let ((a (if (and (>= (length rpc-addr) 7) (string= "http://" rpc-addr :end2 7))
                            (subseq rpc-addr 7) rpc-addr)))
                 (string-right-trim "/" a)))
         (target (first (resolve-all addr))))
    (unless target
      (return-from call-rpc (values nil (format nil "failed to resolve RPC address ~a" addr))))
    (let ((sock (make-tcp-socket (car target))))
      (unwind-protect
           (handler-case
               (progn
                 (handler-case (apothecary.p2p::connect-with-timeout sock (car target) (cdr target) 5)
                   (error (e) (return-from call-rpc
                                (values nil (format nil "failed to connect to node at ~a: ~a" addr (io-error-text e))))))
                 (let* ((body (apothecary.rpc::json-encode
                               (cons :obj (list (cons "method" method) (cons "params" params)))))
                        (blen (length (sb-ext:string-to-octets body :external-format :utf-8)))
                        (crlf (format nil "~c~c" #\Return #\Newline))
                        (auth (if cookie
                                  (format nil "X-Scruple-Cookie: ~a~a"
                                          (string-trim '(#\Space #\Tab #\Newline #\Return) cookie) crlf)
                                  ""))
                        (http (format nil "POST / HTTP/1.1~aHost: ~a~aContent-Type: application/json~a~aContent-Length: ~d~aConnection: close~a~a~a"
                                      crlf addr crlf crlf auth blen crlf crlf crlf body)))
                   (let ((stream (sb-bsd-sockets:socket-make-stream
                                  sock :input t :output t :element-type '(unsigned-byte 8)
                                       :timeout timeout)))
                     (write-sequence (sb-ext:string-to-octets http :external-format :utf-8) stream)
                     (finish-output stream)
                     (let* ((raw (let ((buf (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
                                   (loop for b = (read-byte stream nil) while b do (vector-push-extend b buf))
                                   (sb-ext:octets-to-string (coerce buf '(simple-array (unsigned-byte 8) (*)))
                                                            :external-format :utf-8)))
                            (sep (search (format nil "~c~c~c~c" #\Return #\Newline #\Return #\Newline) raw)))
                       (unless sep (return-from call-rpc (values nil "malformed HTTP response")))
                       (let* ((headers (subseq raw 0 sep))
                              (status-line (subseq headers 0 (or (position #\Return headers) (length headers))))
                              (resp (handler-case (apothecary.p2p::json-parse (subseq raw (+ sep 4)))
                                      (error (e) (return-from call-rpc
                                                   (values nil (format nil "bad RPC response JSON (~a): ~a" status-line e)))))))
                         (if (eq (jfield resp "ok") t)
                             (values (or (jfield resp "result") :null) nil)
                             (values nil (or (let ((e (jfield resp "error"))) (and (stringp e) e))
                                             (format nil "RPC error (~a)" status-line)))))))))
             (sb-sys:io-timeout () (values nil "Resource temporarily unavailable (os error 11)"))
             (error (e) (values nil (io-error-text e))))
        (ignore-errors (sb-bsd-sockets:socket-close sock))))))

(defun call-rpc! (rpc method params cookie &key (timeout 300))
  "call-rpc, failing the command with the error text."
  (multiple-value-bind (r err) (call-rpc rpc method params cookie :timeout timeout)
    (if err (fail "~a" err) r)))

;;; --- client RPC address and auth (main.rs / rpc.rs) ----------------------------------

(defun resolve-client-rpc-addr (rpc network)
  (or rpc (format nil "127.0.0.1:~d" (network-rpc-port (params-for (or network :mainnet))))))

(defun warn-if-cookie-file-permissive (path)
  (let ((mode (ignore-errors (logand #o777 (sb-posix:stat-mode (sb-posix:stat path))))))
    (when (and mode (/= 0 (logand mode #o077)))
      (warn* "[warn] RPC token/cookie file ~a has permissive mode ~4,'0o; recommend `chmod 600 ~a`"
             path mode path))))

(defun resolve-credential (raw label)
  (let ((p (probe-file (apothecary.rpc::rust-trim raw))))
    (when (and p (pathname-name p)) (warn-if-cookie-file-permissive (apothecary.rpc::rust-trim raw))))
  (handler-case (apothecary.rpc::resolve-file-or-literal-credential raw label)
    (error (e) (fail "~a" e))))

(defun resolve-rpc-auth (cookie-arg data-dir)
  "resolve_rpc_client_auth: (values token cookie-path-or-NIL)."
  (when cookie-arg (return-from resolve-rpc-auth (resolve-credential cookie-arg "--cookie")))
  (let ((env (sb-posix:getenv "SCRUPLE_RPC_TOKEN")))
    (when (and env (plusp (length (apothecary.rpc::rust-trim env))))
      (return-from resolve-rpc-auth (resolve-credential env "$SCRUPLE_RPC_TOKEN"))))
  (let ((path (concatenate 'string (string-right-trim "/" data-dir) "/.cookie")))
    (warn-if-cookie-file-permissive path)
    (multiple-value-bind (tok err) (apothecary.rpc::read-rpc-cookie-file path)
      (when err (fail "~a" err))
      (values tok path))))

(defun rpc-detect-network (rpc cookie)
  (let ((info (call-rpc rpc "info" (cons :obj nil) cookie)))
    (let ((n (jfield info "network")))
      (and (stringp n)
           (let ((l (string-downcase n)))
             (cond ((string= l "mainnet") :mainnet) ((string= l "testnet") :testnet)
                   ((string= l "devnet") :devnet)))))))

(defun parse-address-any (s)
  "crypto.rs parse_address: (values version hash) or (values NIL message)."
  (let ((trimmed (apothecary.rpc::rust-trim s)))
    (if (find #\: trimmed)
        (apothecary.rpc::parse-legacy-hex-address trimmed)
        (multiple-value-bind (net v h) (apothecary.rpc::parse-bech32m-address trimmed)
          (if net (values v h) (values nil v))))))

(defun parse-recipient-checked (addr network)
  (multiple-value-bind (v h) (if network
                                 (apothecary.rpc::parse-address-for-network addr network)
                                 (parse-address-any addr))
    (unless v (fail "~a" h))
    (when (find #\: (apothecary.rpc::rust-trim addr))
      (warn* "[warn] recipient ~a uses legacy unchecksummed hex format; prefer checksummed Bech32m (`xsl1...`/`txsl1...`/`dxsl1...`) to prevent typos" addr))
    (values v h)))

;;; --- stop signals (main.rs signals::install_stop_handlers) ---------------------------------

(defvar *stop-requested* nil)

(defun install-stop-handlers ()
  (setf *stop-requested* nil)
  (flet ((handler (signal info context)
           (declare (ignore signal info context))
           (setf *stop-requested* t)))
    (sb-sys:enable-interrupt sb-unix:sigint #'handler)
    (sb-sys:enable-interrupt sb-unix:sigterm #'handler)))

;;; --- genesis ----------------------------------------------------------------------

(defun cmd-genesis (args)
  (let* ((o (parse-args args '(("network" :value))))
         (network (or (parse-network (opt o "network")) :mainnet))
         (params (params-for network))
         (gen (genesis-block params))
         (hd (block-header-of gen)))
    (format t "network:              ~a~%" (apothecary.rpc::network-debug network))
    (format t "genesis_timestamp:    ~d~%" (network-genesis-timestamp params))
    (format t "initial_target_bits:  0x~(~8,'0x~)~%" (network-initial-target-bits params))
    (format t "genesis_commitment:   ~a~%" (hex-string (genesis-commitment params)))
    (format t "genesis_merkle_root:  ~a~%" (hex-string (header-merkle-root hd)))
    (format t "genesis_hash:         ~a~%" (hex-string (block-hash hd)))
    (format t "randomx_epoch0_seed:  ~a~%" (hex-string (genesis-randomx-seed params)))
    (format t "genesis_bytes:        ~d bytes~%" (length (to-bytes gen)))))

;;; --- info -------------------------------------------------------------------------

(defparameter +client-flags+
  '(("network" :value) ("rpc" :value) ("data-dir" :value) ("cookie" :value "rpc-cookie")))

(defun rust-debug-strings (list)
  (format nil "[~{~a~^, ~}]" (mapcar #'apothecary.rpc::rust-debug-str list)))

(defun cmd-info (args)
  (let* ((o (parse-args args +client-flags+))
         (rpc (resolve-client-rpc-addr (opt o "rpc") (parse-network (opt o "network"))))
         (cookie (resolve-rpc-auth (opt o "cookie") (or (opt o "data-dir") "./data")))
         (info (call-rpc! rpc "info" (cons :obj nil) cookie)))
    (flet ((f (k) (jfield info k))
           (n (k) (or (jfield info k) 0)))
      (let ((net (f "network")))
        (when (and (stringp net) (plusp (length net))) (format t "network:         ~a~%" net)))
      (format t "height:          ~d~%" (n "height"))
      (format t "header_height:   ~d~%" (n "header_height"))
      (format t "genesis_hash:    ~a~%" (f "genesis_hash"))
      (format t "tip_hash:        ~a~%" (f "tip_hash"))
      (format t "target_bits:     ~a~%" (f "next_target_bits"))
      (format t "utxos:           ~d~%" (n "utxo_count"))
      (format t "mempool:         ~d txs (~d bytes)~%" (n "mempool_len") (n "mempool_bytes"))
      (format t "pruned_below:    ~d~%" (n "pruned_below_height"))
      (format t "txindex:         ~a~%" (if (eq (f "txindex") t) "true" "false"))
      (let ((peers (cdr (f "peers"))))
        (format t "peers:           ~d connected / ~d known (~a)~%" (n "connected_peers") (length peers)
                (rust-debug-strings peers)))
      (format t "banned_ips:      ~d~%" (n "ban_count"))
      (when (plusp (n "dsproof_count"))
        (format t "dsproofs:        ~d (0-conf double-spend alerts)~%" (n "dsproof_count")))
      (when (plusp (n "clock_skew_warnings"))
        (warn* "[warn] ~d peer block(s) rejected for future timestamps — check system clock / NTP sync"
               (n "clock_skew_warnings"))))))

;;; --- the continuous solo miner (rpc.rs run_continuous_miner_with_payout) -----------------

(defun read-cookie-file! (path)
  (multiple-value-bind (tok err) (apothecary.rpc::read-rpc-cookie-file path)
    (if err (fail "~a" err) tok)))

(defun sleep-interruptible (secs &optional extra)
  (let ((deadline (+ (get-internal-real-time) (* secs internal-time-units-per-second))))
    (loop while (and (< (get-internal-real-time) deadline)
                     (not *stop-requested*) (not (and extra (car extra))))
          do (sleep (min 0.1 (/ (max 0 (- deadline (get-internal-real-time))) internal-time-units-per-second))))))

(defun prefix (s n) (subseq s 0 (min n (length s))))

(defconstant +max-cookie-reload-retries+ 5)

(defun run-continuous-miner (&key rpc cookie cookie-path reward-address threads full-mem max-blocks
                                  (poll-interval 2) (stats-interval 5) on-block-found)
  "Mine until *STOP-REQUESTED* (or MAX-BLOCKS accepted blocks).  ON-BLOCK-FOUND, when
given, is called with (accepted-height payout-address) after each accepted block and
returns the next payout address or NIL (it may signal CLI-ERROR).
(values blocks-found total-hashes stale-restarts); signals CLI-ERROR on fatal errors."
  (multiple-value-bind (v h) (parse-address-any reward-address)
    (declare (ignore h))
    (unless v (fail "~a" (nth-value 1 (parse-address-any reward-address)))))
  (when (eql max-blocks 0) (fail "max_blocks must be >= 1"))
  (let* ((threads (max 1 (min 64 threads)))
         (mode-label (if full-mem "Full-Memory 2 GB" "Light 256 MB"))
         (poll-interval (max 0.2 poll-interval))
         (stats-interval (max 1 stats-interval))
         (active-cookie (or cookie (and cookie-path (read-cookie-file! cookie-path))))
         (cookie-lock (sb-thread:make-mutex :name "miner cookie"))
         (miner (make-rx-miner :full-mem full-mem))
         (counter (make-hash-counter))
         (blocks-found 0) (stale-restarts 0)
         (current-height 0) (initializing nil) (done (list nil))
         (fatal nil) (unauth-retries 0) (last-seed nil))
    (labels ((current-cookie () (sb-thread:with-mutex (cookie-lock) active-cookie))
             (try-reload-cookie ()
               (when cookie-path
                 (multiple-value-bind (fresh err) (apothecary.rpc::read-rpc-cookie-file cookie-path)
                   (and (not err)
                        (sb-thread:with-mutex (cookie-lock)
                          (unless (equal fresh active-cookie) (setf active-cookie fresh) t)))))))
      (warn* "[miner] starting continuous solo miner -> rpc=~a addr=~a threads=~d mode=~a"
             rpc reward-address threads mode-label)
      (let ((stats-thread
              (sb-thread:make-thread
               (lambda ()
                 (let ((last-hashes 0) (last-tick (get-internal-real-time)))
                   (loop until (or *stop-requested* (car done))
                         do (sleep-interruptible 0.2 done)
                            (when (or *stop-requested* (car done)) (return))
                            (let ((elapsed (/ (- (get-internal-real-time) last-tick) internal-time-units-per-second)))
                              (when (>= elapsed stats-interval)
                                (let* ((now (hash-count counter))
                                       (hps (/ (- now last-hashes) (float elapsed 1d0))))
                                  (if initializing
                                      (warn* "[miner] initializing RandomX dataset... (height=~d, blocks_found=~d)"
                                             current-height blocks-found)
                                      (warn* "[miner] height=~d  hashrate=~,1f H/s  total_hashes=~d  blocks_found=~d"
                                             current-height hps now blocks-found))
                                  (setf last-hashes now last-tick (get-internal-real-time))))))))
               :name "miner stats")))
        (unwind-protect
             (loop
               (when *stop-requested* (return))
               (when (and max-blocks (>= blocks-found max-blocks)) (return))
               (multiple-value-bind (tpl err)
                   (call-rpc rpc "get_block_template" (apothecary.rpc::obj "address" reward-address) (current-cookie))
                 (block template
                   (when err
                     (when (search "unauthorized" err)
                       (when cookie-path
                         (if (try-reload-cookie)
                             (progn (warn* "[miner] reloaded updated RPC cookie from ~a; retrying..." cookie-path)
                                    (setf unauth-retries 0)
                                    (return-from template))
                             (progn
                               (incf unauth-retries)
                               (when (<= unauth-retries +max-cookie-reload-retries+)
                                 (warn* "[miner] RPC unauthorized (cookie reload ~d/~d from ~a); retrying..."
                                        unauth-retries +max-cookie-reload-retries+ cookie-path)
                                 (sleep-interruptible (min poll-interval 2))
                                 (return-from template)))))
                       (setf fatal (format nil "get_block_template failed: ~a" err))
                       (return))
                     (when (or (search "invalid" err) (search "missing" err))
                       (setf fatal (format nil "get_block_template failed: ~a" err))
                       (return))
                     (warn* "[miner] get_block_template error: ~a; retrying in 2s..." err)
                     (sleep-interruptible 2)
                     (return-from template))
                   (setf unauth-retries 0)
                   (let* ((height (let ((x (jfield tpl "height"))) (if (integerp x) x 0)))
                          (prev-hash (let ((x (jfield tpl "prev_hash"))) (if (stringp x) x "")))
                          (seed-hex (let ((x (jfield tpl "seed_hash"))) (if (stringp x) x "")))
                          (block-hex (let ((x (jfield tpl "block_hex"))) (if (stringp x) x "")))
                          (seed (multiple-value-bind (raw e) (apothecary.rpc::hex-decode seed-hex)
                                  (cond (e (setf fatal (format nil "invalid seed_hash in template: ~a" e)) (return))
                                        ((/= (length raw) 32) (setf fatal "template seed_hash is not 32 bytes") (return))
                                        (t raw))))
                          (block-raw (multiple-value-bind (raw e) (apothecary.rpc::hex-decode block-hex)
                                       (when e (setf fatal (format nil "invalid block_hex in template: ~a" e)) (return))
                                       raw)))
                     (handler-case (block-from-bytes block-raw)
                       (error (e) (setf fatal (format nil "failed to decode template block: ~a" e)) (return)))
                     (setf current-height height)
                     (unless (equalp seed last-seed)
                       (when full-mem
                         (warn* "[miner] initializing RandomX Full-Memory dataset (~~2 GB) for seed ~a.."
                                (prefix seed-hex 12)))
                       (setf initializing t)
                       (handler-case (rx-miner-ensure-seed miner seed :threads threads)
                         (error (e) (setf initializing nil fatal (format nil "RandomX initialization failed: ~a" e))
                           (return)))
                       (setf initializing nil last-seed seed))
                     (when *stop-requested* (return))
                     ;; tip & freshness watcher: polls info, refreshes every 45 s
                     (let* ((cancel (list nil)) (stale (list nil)) (wdone (list nil))
                            (watcher
                              (sb-thread:make-thread
                               (lambda ()
                                 (let ((started (get-internal-real-time)) (last-poll (get-internal-real-time)))
                                   (flet ((since (t0) (/ (- (get-internal-real-time) t0) internal-time-units-per-second)))
                                     (loop until (car wdone)
                                           do (when *stop-requested* (setf (car cancel) t) (return))
                                              (when (>= (since started) 45) (setf (car cancel) t) (return))
                                              (when (>= (since last-poll) poll-interval)
                                                (setf last-poll (get-internal-real-time))
                                                (multiple-value-bind (info e) (call-rpc rpc "info" (cons :obj nil) (current-cookie))
                                                  (cond ((null e)
                                                         (let ((tip (jfield info "tip_hash")))
                                                           (when (and (stringp tip) (plusp (length prev-hash))
                                                                      (string/= tip prev-hash))
                                                             (warn* "[miner] tip changed (~a.. -> ~a..); refreshing template for height ~d"
                                                                    (prefix prev-hash 12) (prefix tip 12) height)
                                                             (setf (car stale) t (car cancel) t)
                                                             (return))))
                                                        ((search "unauthorized" e)
                                                         (when (try-reload-cookie)
                                                           (warn* "[miner] watcher reloaded updated RPC cookie from ~a" cookie-path))))))
                                              (sleep 0.1)))))
                               :name "miner tip watcher"))
                            (header (subseq block-raw 0 +header-len+)))
                       ;; a fresh random start nonce, so LAN rigs never duplicate work
                       (replace header (apothecary.rpc::random-octets 8) :start1 +nonce-offset+)
                       (multiple-value-bind (nonce pow-hash)
                           (handler-case
                               (unwind-protect
                                    (rx-miner-mine miner seed header (header-target-bits (header-from-bytes header))
                                                   threads cancel :counter counter)
                                 (setf (car wdone) t)
                                 (sb-thread:join-thread watcher :default nil))
                             (error (e) (setf fatal (format nil "RandomX mining error: ~a" e)) (return)))
                         (cond
                           (nonce
                            (let ((solved (copy-seq block-raw)))
                              (dotimes (i 8) (setf (aref solved (+ +nonce-offset+ i)) (ldb (byte 8 (* 8 i)) nonce)))
                              (let* ((block-hash-hex (hex-string (block-hash (header-from-bytes (subseq solved 0 +header-len+)))))
                                     (payload (apothecary.rpc::obj "block_hex" (hex-string solved))))
                                (multiple-value-bind (resp e) (call-rpc rpc "submit_block" payload (current-cookie))
                                  (when (and e (search "unauthorized" e) cookie-path (try-reload-cookie))
                                    (warn* "[miner] reloaded updated RPC cookie from ~a; retrying submit_block..." cookie-path)
                                    (multiple-value-setq (resp e) (call-rpc rpc "submit_block" payload (current-cookie))))
                                  (if e
                                      (warn* "[miner] submit_block rejected (stale/orphan): ~a" e)
                                      (let ((became-tip (eq (jfield resp "became_tip") t))
                                            (accepted-h (let ((x (jfield resp "height"))) (if (integerp x) x height))))
                                        (incf blocks-found)
                                        (warn* "[miner] FOUND BLOCK! height=~d hash=~a.. pow=~a.. payout=~a became_tip=~a (total_found=~d)"
                                               accepted-h (prefix block-hash-hex 16) (hex-string (subseq pow-hash 0 8))
                                               reward-address (if became-tip "true" "false") blocks-found)
                                        (when on-block-found
                                          (handler-case
                                              (let ((next (funcall on-block-found accepted-h reward-address)))
                                                (when next
                                                  (unless (parse-address-any next)
                                                    (setf fatal (format nil "invalid rotated payout address ~a: ~a"
                                                                        (apothecary.rpc::rust-debug-str next)
                                                                        (nth-value 1 (parse-address-any next))))
                                                    (return))
                                                  (unless (string= next reward-address)
                                                    (warn* "[miner] rotated next payout address -> ~a" next))
                                                  (setf reward-address next)))
                                            (cli-error (c)
                                              (setf fatal (format nil "failed to rotate mining payout address after block #~d: ~a"
                                                                  accepted-h (cli-error-text c)))
                                              (return))))))))))
                           ((car stale) (incf stale-restarts)))))))))
          (setf (car done) t)
          (sb-thread:join-thread stats-thread :default nil)
          (free-rx-miner miner))
        (when fatal (fail "~a" fatal))
        (warn* "[miner] stopped cleanly (blocks_found=~d, total_hashes=~d, stale_restarts=~d)"
               blocks-found (hash-count counter) stale-restarts)
        (values blocks-found (hash-count counter) stale-restarts)))))

;;; --- mine ----------------------------------------------------------------------------

(defparameter +mine-flags+
  (append +client-flags+
          '(("wallet" :value) ("passphrase" :value) ("to" :value "address") ("blocks" :value)
            ("continuous" :flag) ("pool" :value) ("worker" :value) ("threads" :value) ("full-mem" :flag))))

;;; --- wallet plumbing (main.rs helpers) ------------------------------------------------

(defparameter +symbol+ (string (code-char #x2108)) "℈")
(defparameter +ticker+ "XSL")
(defconstant +grains-per-scruple+ 100000000)
(defconstant +max-addr-hash-filter+ 1000)
(defconstant +u32-max+ #xFFFFFFFF)
(defparameter +passphrase-env+ "SCRUPLE_PASSPHRASE")

(defun format-scruples (grains)
  (multiple-value-bind (q r) (floor grains +grains-per-scruple+) (format nil "~d.~8,'0d" q r)))

(defmacro with-wallet-errors (&body body)
  "map_err(|e| e.to_string())?: a WalletError fails the command with its text."
  `(handler-case (progn ,@body)
     (w:wallet-error (e) (fail "~a" (w:wallet-error-text e)))))

(defun path-exists-p (path)
  "Path::exists (follows symlinks)."
  (handler-case (progn (sb-posix:stat path) t) (sb-posix:syscall-error () nil)))

(defun isatty-stdin-p ()
  (= 1 (sb-alien:alien-funcall (sb-alien:extern-alien "isatty" (function sb-alien:int sb-alien:int)) 0)))

(defun set-tty-echo (on)
  (handler-case
      (zerop (sb-ext:process-exit-code
              (sb-ext:run-program "stty" (list (if on "echo" "-echo")) :search t :input t :output nil :error nil)))
    (error () nil)))

(defun read-secret-line (prompt)
  "read_secret_line: prompt on stderr, read one line from stdin with echo off on a TTY."
  (let* ((tty (isatty-stdin-p))
         (echo-off nil))
    (format *error-output* "~a" prompt) (finish-output *error-output*)
    (setf echo-off (and tty (set-tty-echo nil)))
    (when (and tty (not echo-off))
      (format *error-output* "(warning: input will be visible) ") (finish-output *error-output*))
    (let ((line (handler-case (read-line *standard-input* nil)
                  (error (e) (when echo-off (set-tty-echo t))
                    (fail "failed to read from stdin: ~a" e)))))
      (when echo-off (set-tty-echo t) (terpri *error-output*) (finish-output *error-output*))
      (unless line (fail "no input received on stdin"))
      (string-right-trim '(#\Return #\Newline) line))))

(defun explicit-passphrase (arg)
  "--passphrase, else a non-empty $SCRUPLE_PASSPHRASE; never prompts."
  (or arg (let ((env (sb-posix:getenv +passphrase-env+))) (and env (plusp (length env)) env))))

(defun new-wallet-passphrase (arg encrypt)
  (let ((p (explicit-passphrase arg)))
    (cond (p (when (zerop (length p)) (fail "passphrase cannot be empty")) p)
          ((not encrypt) nil)
          (t (let ((first (read-secret-line "New wallet passphrase: ")))
               (when (zerop (length first)) (fail "passphrase cannot be empty"))
               (unless (string= first (read-secret-line "Confirm passphrase: "))
                 (fail "passphrases do not match"))
               first)))))

(defun load-existing-wallet (path passphrase-arg)
  "load_existing_wallet: (values wallet encrypted-p passphrase-for-saving)."
  (unless (path-exists-p path)
    (fail "wallet file ~a does not exist (create one with `scruple wallet new --wallet ~a`)" path path))
  (with-wallet-errors
    (let* ((encrypted (w:encrypted-file-p path))
           (pass (or (explicit-passphrase passphrase-arg)
                     (and encrypted (read-secret-line (format nil "Passphrase for ~a: " path))))))
      (values (w:load-wallet path pass) encrypted pass))))

(defun acquire-lock (path)
  (with-wallet-errors (w:acquire-wallet-lock path)))

(defmacro with-lock ((path) &body body)
  (let ((l (gensym "LOCK")))
    `(let ((,l (acquire-lock ,path)))
       (unwind-protect (progn ,@body) (w:release-wallet-lock ,l)))))

(defun save-wallet! (wallet path pass)
  (with-wallet-errors (w:save-with-passphrase wallet path pass)))

(defun print-mnemonic-backup (mnemonic)
  (let ((rule (make-string 72 :initial-element #\=))
        (words (apothecary.rpc::rust-split-whitespace mnemonic)))
    (format t "~a~%" rule)
    (format t "  WRITE DOWN THIS 24-WORD RECOVERY PHRASE AND STORE IT OFFLINE!~%")
    (format t "  It recovers EVERY receiving and change address in this HD wallet.~%")
    (format t "~a~%" rule)
    (loop for row from 0 for chunk = (subseq words (* row 6) (min (length words) (* (1+ row) 6)))
          while chunk
          do (format t "  ~{~a~^ ~}~%"
                     (loop for word in chunk for i from 0
                           collect (format nil "~2@a. ~12a" (+ (* row 6) i 1) word))))
    (format t "~a~%" (make-string 72 :initial-element #\-))
    (format t "  Mnemonic: ~a~%" mnemonic)
    (format t "~a~%" rule)))

;;; utxos / seen_addresses over RPC

(defun hash32-from-json (v)
  "A serde [u8; 32]: a JSON array of 32 integers."
  (let ((items (and (consp v) (eq (car v) :arr) (cdr v))))
    (unless (and (= (length items) 32) (every (lambda (x) (and (integerp x) (<= 0 x 255))) items))
      (fail "invalid type: expected an array of 32 bytes"))
    (coerce items '(simple-array (unsigned-byte 8) (*)))))

(defun spendable-from-json (v)
  "SpendableUtxo: (list outpoint-key utxo mature-p)."
  (let* ((op (jfield v "outpoint")) (u (jfield v "utxo")) (o (jfield u "output")))
    (list (logior (ash (jfield op "height") 64) (ash (jfield op "tx_index") 32) (jfield op "out_index"))
          (make-utxo (hash32-from-json (jfield u "txid"))
                     (make-instance 'output :addr-version (jfield o "addr_version")
                                            :addr-hash (hash32-from-json (jfield o "addr_hash"))
                                            :amount (jfield o "amount"))
                     (eq (jfield u "is_coinbase") t))
          (eq (jfield v "mature") t))))

(defun rpc-fetch-utxos-chunked (rpc cookie hashes-hex)
  (let ((out '()) (seen (make-hash-table)))
    (loop for start from 0 below (length hashes-hex) by +max-addr-hash-filter+
          do (let ((chunk (subseq hashes-hex start (min (length hashes-hex) (+ start +max-addr-hash-filter+)))))
               (dolist (item (cdr (call-rpc! rpc "utxos" (apothecary.rpc::obj "addr_hashes" (cons :arr chunk)) cookie)))
                 (let ((s (spendable-from-json item)))
                   (unless (gethash (first s) seen)
                     (setf (gethash (first s) seen) t)
                     (push s out))))))
    (nreverse out)))

(defun rpc-fetch-seen-addresses-chunked (rpc cookie hashes)
  "(values list-of-hashes supported-p)."
  (let ((seen '()))
    (loop for start from 0 below (length hashes) by +max-addr-hash-filter+
          do (let ((chunk (mapcar #'hex-string (subseq hashes start (min (length hashes) (+ start +max-addr-hash-filter+))))))
               (multiple-value-bind (r err)
                   (call-rpc rpc "seen_addresses" (apothecary.rpc::obj "addr_hashes" (cons :arr chunk)) cookie)
                 (cond ((and err (search "unknown method" err)) (return-from rpc-fetch-seen-addresses-chunked (values nil nil)))
                       (err (fail "~a" err))
                       (t (dolist (h (cdr r))
                            (multiple-value-bind (raw e) (and (stringp h) (apothecary.rpc::hex-decode h))
                              (when (and raw (not e) (= (length raw) 32)) (push raw seen)))))))))
    (values (remove-duplicates (nreverse seen) :test #'equalp) t)))

(defun live-utxo-table (list)
  (let ((h (make-hash-table))) (dolist (s list h) (setf (gethash (first s) h) (second s)))))

(defun wallet-hash-hexes (wallet) (mapcar #'w:key-addr-hash-hex (w:wallet-keys wallet)))

;;; --- wallet subcommands ------------------------------------------------------------------



(defun cmd-wallet-new (args)
  (let* ((o (parse-args args '(("wallet" :value) ("encrypt" :flag) ("passphrase" :value) ("entropy-dice" :value)
                               ("entropy-coins" :value) ("entropy-hex" :value) ("entropy-text" :value)
                               ("no-mix-os-rng" :flag))))
         (path (or (opt o "wallet") "./wallet.json"))
         (dice (opt o "entropy-dice")) (coins (opt o "entropy-coins"))
         (hexent (opt o "entropy-hex")) (text (opt o "entropy-text"))
         (no-mix (opt o "no-mix-os-rng"))
         (byoe (count-if #'identity (list dice coins hexent text))))
    (when (> byoe 1)
      (fail "specify at most one of --entropy-dice, --entropy-coins, --entropy-hex, or --entropy-text"))
    (when (and no-mix (zerop byoe))
      (fail "--no-mix-os-rng requires one of --entropy-dice, --entropy-coins, --entropy-hex, or --entropy-text"))
    (with-lock (path)
      (if (not (path-exists-p path))
          (let ((mix (not no-mix)))
            (multiple-value-bind (wallet mnemonic note)
                (with-wallet-errors
                  (cond (dice (multiple-value-bind (cnt bits) (w:estimate-dice-entropy-bits dice)
                                (multiple-value-bind (wl m) (w:create-from-entropy-32 (w:entropy-from-dice-rolls dice mix))
                                  (values wl m (format nil "dice (~d rolls, ~,1f bits, ~a)" cnt bits
                                                       (if mix "mixed with 32 B OS RNG" "pure BYOE"))))))
                        (coins (multiple-value-bind (cnt bits) (w:estimate-coin-entropy-bits coins)
                                 (multiple-value-bind (wl m) (w:create-from-entropy-32 (w:entropy-from-coin-flips coins mix))
                                   (values wl m (format nil "coins (~d flips, ~,1f bits, ~a)" cnt bits
                                                        (if mix "mixed with 32 B OS RNG" "pure BYOE"))))))
                        (hexent (multiple-value-bind (wl m) (w:create-from-entropy-32 (w:entropy-from-hex hexent mix))
                                  (values wl m (format nil "hex (~a)" (if mix "mixed with 32 B OS RNG" "pure 256-bit hex")))))
                        (text (multiple-value-bind (wl m) (w:create-from-entropy-32 (w:entropy-from-text text mix))
                                (values wl m (format nil "text (~d bytes, ~a)" (length (apothecary.rpc::utf8 text))
                                                     (if mix "mixed with 32 B OS RNG" "pure BYOE")))))
                        (t (w:create-new))))
              (let ((pass (new-wallet-passphrase (opt o "passphrase") (opt o "encrypt"))))
                (save-wallet! wallet path pass)
                (format t "Created new SQIsign Level 1 HD wallet in ~a (~a):~%" path
                        (if pass "encrypted (Argon2id + ChaCha20-Poly1305)" "unencrypted"))
                (when note (format t "  entropy: ~a~%" note))
                (print-mnemonic-backup mnemonic)
                (format t "  [0] ~a~%" (w:key-address (first (w:wallet-keys wallet)))))))
          (progn
            (when (opt o "encrypt")
              (fail "wallet already exists; `--encrypt` only applies when creating a new wallet"))
            (when (or (plusp byoe) no-mix)
              (fail "wallet already exists; BYOE entropy flags only apply when creating a new wallet"))
            (multiple-value-bind (wallet encrypted pass) (load-existing-wallet path (opt o "passphrase"))
              (declare (ignore encrypted))
              (let ((rec (with-wallet-errors (w:try-next-receive-address wallet))))
                (save-wallet! wallet path pass)
                (format t "Derived new SQIsign Level 1 address in ~a:~%" path)
                (format t "  [~d] ~a~%" (or (w:key-index rec) (max 0 (1- (length (w:wallet-keys wallet)))))
                        (w:key-address rec)))))))))

(defun cmd-wallet-recover (args)
  (let* ((o (parse-args args '(("mnemonic" :value) ("wallet" :value) ("encrypt" :flag) ("passphrase" :value)
                               ("gap-limit" :value))))
         (path (or (opt o "wallet") "./wallet.json"))
         (gap (let ((g (opt o "gap-limit"))) (if g (parse-uint g "--gap-limit <GAP_LIMIT>" +u32-max+) w:+default-gap-limit+))))
    (flet ((refuse () (fail "wallet file ~a already exists; refusing to overwrite it (choose another --wallet path)" path)))
      (when (path-exists-p path) (refuse))
      (with-lock (path)
        (when (path-exists-p path) (refuse))
        (let* ((mnemonic (or (opt o "mnemonic") (read-secret-line "Enter 24-word recovery phrase: ")))
               (wallet (with-wallet-errors (w:from-mnemonic mnemonic gap)))
               (pass (new-wallet-passphrase (opt o "passphrase") (opt o "encrypt"))))
          (save-wallet! wallet path pass)
          (format t "Recovered SQIsign HD wallet to ~a (~a, ~d initial addresses derived).~%" path
                  (if pass "encrypted (Argon2id + ChaCha20-Poly1305)" "unencrypted")
                  (length (w:wallet-keys wallet)))
          (let ((first (first (w:wallet-keys wallet))))
            (when first (format t "  [0] ~a~%" (w:key-address first))))
          (format t "Next: run `scruple wallet rescan --wallet ~a` against a synced node to discover all UTXOs.~%" path))))))

(defun cmd-wallet-rescan (args)
  (let* ((o (parse-args args (append +client-flags+ '(("wallet" :value) ("passphrase" :value) ("gap-limit" :value)))))
         (rpc (resolve-client-rpc-addr (opt o "rpc") (parse-network (opt o "network"))))
         (path (or (opt o "wallet") "./wallet.json"))
         (gap (let ((g (opt o "gap-limit"))) (if g (parse-uint g "--gap-limit <GAP_LIMIT>" +u32-max+) w:+default-gap-limit+))))
    (with-lock (path)
      (let ((cookie (resolve-rpc-auth (opt o "cookie") (or (opt o "data-dir") "./data"))))
        (multiple-value-bind (wallet encrypted pass) (load-existing-wallet path (opt o "passphrase"))
          (declare (ignore encrypted))
          (let ((summary
                  (with-wallet-errors
                    (w:rescan-with-seen-query
                     wallet gap
                     (lambda (hashes)
                       (mapcar (lambda (s) (cons (first s) (second s)))
                               (rpc-fetch-utxos-chunked rpc cookie (mapcar #'hex-string hashes))))
                     (lambda (hashes) (values (rpc-fetch-seen-addresses-chunked rpc cookie hashes)))))))
            (save-wallet! wallet path pass)
            (let ((total (getf summary :total-balance)))
              (format t "Rescan complete for ~a:~%" path)
              (format t "  total_addresses:    ~d~%" (length (w:wallet-keys wallet)))
              (format t "  newly_derived:      ~d~%" (getf summary :derived-keys))
              (format t "  matched_utxos:      ~d~%" (getf summary :matched-utxos))
              (format t "  total_balance:      ~a~a ~a (~d grains)~%" +symbol+ (format-scruples total) +ticker+ total)
              (when (getf summary :highest-used-index)
                (format t "  highest_used_index: ~d~%" (getf summary :highest-used-index))))))))))

(defun cmd-wallet-clear-pending (args)
  (let* ((o (parse-args args '(("wallet" :value) ("passphrase" :value))))
         (path (or (opt o "wallet") "./wallet.json")))
    (with-lock (path)
      (multiple-value-bind (wallet encrypted pass) (load-existing-wallet path (opt o "passphrase"))
        (declare (ignore encrypted))
        (let ((utxos (hash-table-count (w:wallet-pending-spent wallet)))
              (raw (hash-table-count (w:wallet-pending-tx-raw wallet))))
          (w:clear-pending-spent wallet)
          (save-wallet! wallet path pass)
          (format t "Cleared ~d pending outgoing UTXO lock(s) and ~d pending raw tx(s) in ~a.~%" utxos raw path))))))

(defun direction-debug (d)
  (cond ((string= d "sent") "Sent") ((string= d "received") "Received") (t "Mined")))

(defun cmd-wallet-list (args)
  (let* ((o (parse-args args '(("network" :value) ("wallet" :value) ("passphrase" :value))))
         (network (parse-network (opt o "network")))
         (path (or (opt o "wallet") "./wallet.json")))
    (unless (path-exists-p path)
      (format t "Wallet file ~a does not exist yet.~%" path)
      (return-from cmd-wallet-list))
    (multiple-value-bind (wallet encrypted) (load-existing-wallet path (opt o "passphrase"))
      (format t "Wallet: ~a (type=~a, encrypted=~a, keys=~d, pending_outgoing_utxos=~d)~%" path
              (if (w:wallet-hd-p wallet) "HD" "legacy") (if encrypted "true" "false")
              (length (w:wallet-keys wallet)) (hash-table-count (w:wallet-pending-spent wallet)))
      (if (null (w:wallet-keys wallet))
          (format t "  (no addresses)~%")
          (loop for k in (w:wallet-keys wallet) for i from 0
                do (let ((idx (let ((x (w:key-index k)))
                                (cond ((null x) (format nil "[legacy-~d]" i))
                                      ((oddp x) (format nil "[~d] (change)" x))
                                      (t (format nil "[~d] (receive)" x)))))
                         (h (and network (ignore-errors (w:key-addr-hash k)))))
                     (if h
                         (format t "  ~a ~a  (legacy: ~a)~%" idx
                                 (w:format-address-bech32m network +addr-version-v1+ h) (w:key-address k))
                         (format t "  ~a ~a~%" idx (w:key-address k))))))
      (when (w:wallet-tx-history wallet)
        (format t "Recent local transactions:~%")
        (loop for e in (reverse (w:wallet-tx-history wallet)) repeat 10
              do (let* ((txid (w:entry-txid-hex e))
                        (status (or (gethash txid (w:wallet-tx-statuses wallet))
                                    (if (w:entry-confirmed e) "confirmed" "pending"))))
                   (format t "  ~a..  ~a  ~a~a ~a  fee=~a~a  [~a]~%"
                           (subseq txid 0 (min 16 (length txid))) (direction-debug (w:entry-direction e))
                           +symbol+ (format-scruples (w:entry-amount e)) +ticker+
                           +symbol+ (format-scruples (w:entry-fee e)) status)))))))

(defun cmd-wallet-pubkey (args)
  (let* ((o (parse-args args '(("wallet" :value) ("index" :value) ("passphrase" :value))))
         (path (or (opt o "wallet") "./wallet.json"))
         (index (let ((i (opt o "index"))) (if i (parse-uint i "--index <INDEX>" +u32-max+) 0))))
    (let* ((wallet (load-existing-wallet path (opt o "passphrase")))
           (keys (w:wallet-keys wallet))
           (rec (or (find index keys :key #'w:key-index :test #'eql) (nth index keys))))
      (unless rec
        (fail "wallet ~a has no key at index ~d (has ~d key(s))" path index (length keys)))
      (format t "~a~%" (w:key-pubkey-hex rec)))))

(defun cmd-wallet (args)
  (let ((sub (first args)) (rest (rest args)))
    (dispatch-group '("wallet") sub rest
                    `(("new" . cmd-wallet-new) ("recover" . cmd-wallet-recover) ("rescan" . cmd-wallet-rescan)
                      ("clear-pending" . cmd-wallet-clear-pending) ("list" . cmd-wallet-list)
                      ("pubkey" . cmd-wallet-pubkey)))))

(defun dispatch-group (path sub rest table)
  "clap subcommand dispatch for the group PATH: help forms, no subcommand (help on
stderr, exit 2), unknown subcommand."
  (let ((*command-path* path))
    (cond ((null sub) (print-help path :stream *error-output*) (sb-ext:exit :code 2 :abort t))
          ((member sub '("-h" "--help") :test #'string=) (print-help path :short (string= sub "-h")))
          ((and (> (length sub) 1) (char= (char sub 0) #\-))
           (usage-fail* "unexpected argument '~a' found" (subseq sub 0 (or (position #\= sub) (length sub)))))
          ((string= sub "help")
           (if (null rest)
               (print-help path)
               (let ((full (append path rest)))
                 (unless (help-text full) (usage-fail* "unrecognized subcommand '~a'" (first rest)))
                 (print-help full))))
          ((assoc sub table :test #'string=)
           (let ((*command-path* (append path (list sub))))
             (funcall (cdr (assoc sub table :test #'string=)) rest)))
          (t (usage-fail* "unrecognized subcommand '~a'" sub)))))

;;; --- balance -----------------------------------------------------------------------------

(defun cmd-balance (args)
  (let* ((o (parse-args args (append +client-flags+ '(("wallet" :value) ("passphrase" :value)))))
         (rpc (resolve-client-rpc-addr (opt o "rpc") (parse-network (opt o "network"))))
         (path (or (opt o "wallet") "./wallet.json"))
         (cookie (resolve-rpc-auth (opt o "cookie") (or (opt o "data-dir") "./data"))))
    (multiple-value-bind (wallet encrypted pass) (load-existing-wallet path (opt o "passphrase"))
      (declare (ignore encrypted))
      (let ((hashes (wallet-hash-hexes wallet)))
        (when (null hashes)
          (format t "Wallet has no addresses yet.~%")
          (return-from cmd-balance))
        (let* ((list (rpc-fetch-utxos-chunked rpc cookie hashes))
               (live (live-utxo-table list))
               (prev-pending (hash-table-count (w:wallet-pending-spent wallet)))
               (prev-statuses (hash-table-count (w:wallet-tx-statuses wallet)))
               (prev-raw (hash-table-count (w:wallet-pending-tx-raw wallet))))
          (w:reconcile-with-utxos wallet live)
          (when (or (/= prev-pending (hash-table-count (w:wallet-pending-spent wallet)))
                    (/= prev-statuses (hash-table-count (w:wallet-tx-statuses wallet)))
                    (/= prev-raw (hash-table-count (w:wallet-pending-tx-raw wallet))))
            (handler-case
                (let ((lock (w:acquire-wallet-lock path)))
                  (unwind-protect
                       (handler-case (w:save-with-passphrase wallet path pass)
                         (w:wallet-error (e) (warn* "[warn] failed to persist reconciled wallet ~a: ~a" path
                                                    (w:wallet-error-text e))))
                    (w:release-wallet-lock lock)))
              (w:wallet-error (e)
                (unless (eq (w:wallet-error-kind e) :locked)
                  (warn* "[warn] failed to lock wallet ~a for reconciliation: ~a" path (w:wallet-error-text e))))))
          (let ((spendable 0) (immature 0) (pending 0) (frozen 0) (count 0))
            (loop for (key u mature) in list
                  for amt = (output-amount (utxo-output u))
                  do (cond ((w:pending-p wallet key) (incf pending amt))
                           ((w:frozen-p wallet key) (incf frozen amt))
                           (mature (incf spendable amt) (incf count))
                           (t (incf immature amt))))
            (format t "spendable: ~a~a ~a (~d grains, ~d UTXOs)~%" +symbol+ (format-scruples spendable) +ticker+ spendable count)
            (when (plusp immature)
              (format t "immature:  ~a~a ~a (~d grains)~%" +symbol+ (format-scruples immature) +ticker+ immature))
            (when (plusp frozen)
              (format t "frozen:    ~a~a ~a (~d grains)~%" +symbol+ (format-scruples frozen) +ticker+ frozen))
            (when (plusp pending)
              (format t "pending:   ~a~a ~a (~d grains locked in unconfirmed outgoing tx)~%"
                      +symbol+ (format-scruples pending) +ticker+ pending))))))))

;;; --- send / bump-fee ---------------------------------------------------------------------

(defun parse-scruples (input)
  "parse_scruples: an exact decimal XSL amount -> grains, or fail with the reference's text."
  (let* ((s (apothecary.rpc::rust-trim input))
         (dot (position #\. s))
         (int (if dot (subseq s 0 dot) s))
         (frac (if dot (subseq s (1+ dot)) ""))
         (q (apothecary.rpc::rust-debug-str input)))
    (flet ((digits-p (p) (every (lambda (c) (char<= #\0 c #\9)) p)))
      (when (or (and (zerop (length int)) (zerop (length frac))) (not (digits-p int)) (not (digits-p frac)))
        (fail "invalid amount ~a: expected a plain decimal XSL value like 0.5" q))
      (when (> (length frac) 8)
        (fail "invalid amount ~a: at most 8 decimal places (1 grain = 0.00000001 XSL)" q))
      (let* ((whole (if (zerop (length int)) 0 (parse-integer int)))
             (f (parse-integer (concatenate 'string frac (make-string (- 8 (length frac)) :initial-element #\0))))
             (g (+ (* whole +grains-per-scruple+) f)))
        (when (or (> whole w::+u64-max+) (> g w::+u64-max+)) (fail "invalid amount ~a: too large" q))
        g))))

(defun split-colon (s)
  (loop for start = 0 then (1+ end)
        for end = (position #\: s :start start)
        collect (subseq s start end)
        while end))

(defun parse-outpoint-arg (input)
  "parse_outpoint_arg: `<height>:<tx_index>:<out_index>` -> outpoint key."
  (let* ((s (apothecary.rpc::rust-trim input))
         (q (apothecary.rpc::rust-debug-str input))
         (parts (split-colon s)))
    (unless (= (length parts) 3) (fail "invalid outpoint ~a: expected <height>:<tx>:<out>" q))
    (flet ((num (str max what)
             (let ((n (and (plusp (length str))
                           (let ((d (if (char= (char str 0) #\+) (subseq str 1) str)))
                             (and (plusp (length d)) (every (lambda (c) (char<= #\0 c #\9)) d)))
                           (parse-integer str))))
               (unless (and n (<= n max)) (fail "invalid outpoint ~a in ~a" what q))
               n)))
      (let ((h (num (first parts) w::+u64-max+ "height"))
            (tx (num (second parts) #xFFFFFFFF "tx_index"))
            (out (num (third parts) #xFFFFFFFF "out_index")))
        (logior (ash h 64) (ash tx 32) out)))))

(defun format-fixed-2 (x)
  "Rust `{:.2}` of an f64: the exact binary value rounded half-to-even at 2 places."
  (let* ((r (rational x))
         (neg (minusp r))
         (n (round (* (abs r) 100))))   ; CL ROUND is half-to-even on exact rationals
    (multiple-value-bind (q m) (floor n 100)
      (format nil "~:[~;-~]~d.~2,'0d" (and neg (plusp n)) q m))))

(defun preview-rate-string (p)
  (format-fixed-2 (/ (coerce (w:preview-fee p) 'double-float)
                     (coerce (w:preview-exact-bytes p) 'double-float))))

(defun rpc-is-addr-used (rpc cookie hash)
  "rpc_is_addr_used: seen_addresses, then utxos, then address_history (errors read as unused)."
  (multiple-value-bind (seen supported)
      (handler-case (rpc-fetch-seen-addresses-chunked rpc cookie (list hash))
        (cli-error () (values nil nil)))
    (when supported
      (return-from rpc-is-addr-used (and (member hash seen :test #'equalp) t))))
  (let ((hx (hex-string hash)))
    (multiple-value-bind (r err) (call-rpc rpc "utxos" (apothecary.rpc::obj "addr_hashes" (list :arr hx)) cookie)
      (when (and (not err) (consp r) (eq (car r) :arr) (cdr r)
                 (handler-case (progn (mapc #'spendable-from-json (cdr r)) t) (error () nil)))
        (return-from rpc-is-addr-used t)))
    (multiple-value-bind (r err)
        (call-rpc rpc "address_history"
                  (apothecary.rpc::obj "addr_hashes" (list :arr hx) "include_mempool" t "limit" 1) cookie)
      (and (not err) (consp r) (eq (car r) :arr) (cdr r) t))))

(defun copy-table (h)
  (let ((new (make-hash-table :test (hash-table-test h))))
    (maphash (lambda (k v) (setf (gethash k new) v)) h)
    new))

(defun check-fee-rate (o)
  (let ((r (if (opt o "fee-rate") (parse-uint (opt o "fee-rate") "--fee-rate <FEE_RATE>") 1)))
    r))

(defun cmd-send (args)
  (let* ((o (parse-args args (append +client-flags+
                                     '(("wallet" :value) ("passphrase" :value) ("to" :multi) ("amount" :value)
                                       ("send-max" :flag) ("fit-max" :flag) ("fast-fluff" :flag)
                                       ("fee-rate" :value) ("fee" :value) ("coin" :multi)))))
         (_ (unless (opts o "to")
              (missing-required '("--to <TO>"))))
         (fee-rate (check-fee-rate o))
         (network (parse-network (opt o "network")))
         (rpc (resolve-client-rpc-addr (opt o "rpc") network))
         (path (or (opt o "wallet") "./wallet.json"))
         (to (opts o "to")) (amount (opt o "amount"))
         (send-max (opt o "send-max")) (fit-max (opt o "fit-max")))
    (declare (ignore _))
    (with-lock (path)
      (when (< fee-rate w:+min-relay-fee-per-byte+)
        (fail "--fee-rate must be >= ~d grain/byte" w:+min-relay-fee-per-byte+))
      (let* ((fee-override (and (opt o "fee") (parse-scruples (opt o "fee"))))
             (explicit (let ((seen '()))
                         (dolist (raw (opts o "coin") (nreverse seen))
                           (let ((k (parse-outpoint-arg raw))) (pushnew k seen)))))
             (cookie (resolve-rpc-auth (opt o "cookie") (or (opt o "data-dir") "./data")))
             (detected (or network (rpc-detect-network rpc cookie)))
             (batch (or (> (length to) 1) (some (lambda (s) (find #\= s)) to))))
        (if batch
            (when (or amount send-max fit-max)
              (fail "multi-recipient `--to <addr>=<XSL>` cannot be combined with --amount, --send-max, or --fit-max"))
            (progn
              (when (and send-max amount) (fail "cannot combine --send-max with --amount"))
              (when (and fit-max (not send-max)) (fail "--fit-max requires --send-max"))))
        (multiple-value-bind (wallet encrypted pass) (load-existing-wallet path (opt o "passphrase"))
          (declare (ignore encrypted))
          (let* ((list (rpc-fetch-utxos-chunked rpc cookie (wallet-hash-hexes wallet)))
                 (explicit-pool nil)
                 (used-p (lambda (h) (rpc-is-addr-used rpc cookie h))))
            (w:reconcile-with-utxos wallet (live-utxo-table list))
            (let ((mature
                    (if explicit
                        (let ((by-op (make-hash-table)) (picked '()))
                          (dolist (s list) (setf (gethash (first s) by-op) s))
                          (dolist (k explicit)
                            (let ((item (gethash k by-op)))
                              (unless item (fail "selected coin ~a not found among wallet UTXOs" (w::op-string k)))
                              (remhash k by-op)
                              (unless (third item)
                                (fail "selected coin ~a is an immature coinbase UTXO and cannot be spent yet" (w::op-string k)))
                              (push (cons k (second item)) picked)))
                          (setf explicit-pool (nreverse picked)))
                        (loop for (k u m) in list when m collect (cons k u)))))
              (multiple-value-bind (tx preview summary remaining)
                  (with-wallet-errors
                    (if batch
                        (let ((recipients
                                (loop for spec in to
                                      collect (let ((eqp (position #\= spec)))
                                                (unless eqp
                                                  (fail "invalid batch recipient ~a: expected <address>=<XSL>"
                                                        (apothecary.rpc::rust-debug-str spec)))
                                                (let ((addr (subseq spec 0 eqp)))
                                                  (multiple-value-bind (v h)
                                                      (parse-recipient-checked (apothecary.rpc::rust-trim addr) detected)
                                                    (let ((amt (parse-scruples (apothecary.rpc::rust-trim (subseq spec (1+ eqp))))))
                                                      (when (zerop amt) (fail "recipient amount for ~a must be > 0" addr))
                                                      (list v h amt))))))))
                          (multiple-value-bind (tx pv)
                              (w:build-and-sign-multi-recipient-tx wallet mature explicit-pool recipients fee-rate fee-override used-p)
                            (values tx pv (format nil "batch (~d recipients)" (length recipients)) 0)))
                        (multiple-value-bind (rv rh) (parse-recipient-checked (first to) detected)
                          (let ((amt (unless send-max
                                       (let ((p (parse-scruples (or amount (fail "specify --amount <XSL> or --send-max")))))
                                         (when (zerop p) (fail "amount must be greater than zero"))
                                         p))))
                            (multiple-value-bind (selected rem)
                                (cond (explicit-pool (values explicit-pool 0))
                                      ((and send-max fit-max)
                                       (multiple-value-bind (picked pv rem)
                                           (w:select-max-fitting-coins wallet mature rv rh fee-rate fee-override)
                                         (declare (ignore pv))
                                         (values picked rem)))
                                      (t (handler-case (values (w:select-coins-for-fee-rate wallet mature rv rh amt fee-rate fee-override) 0)
                                           (w:wallet-error (e)
                                             (if (and send-max (search "MAX_TX" (w:wallet-error-text e)))
                                                 (fail "~a (tip: re-run with `--send-max --fit-max` to sweep the maximum batch of UTXOs that fits in one transaction)"
                                                       (w:wallet-error-text e))
                                                 (error e))))))
                              (multiple-value-bind (tx pv)
                                  (w:build-and-sign-tx-coin-control wallet selected rv rh amt fee-rate fee-override used-p)
                                (values tx pv (w:format-address rv rh) rem)))))))
                (when (plusp (w:preview-change-absorbed-as-fee preview))
                  (warn* "[warn] sub-dust change (~d grains / ~a~a ~a) was absorbed into the miner fee (total fee = ~d grains)"
                         (w:preview-change-absorbed-as-fee preview) +symbol+
                         (format-scruples (w:preview-change-absorbed-as-fee preview)) +ticker+ (w:preview-fee preview)))
                (let ((prev-pending (copy-table (w:wallet-pending-spent wallet)))
                      (prev-raw (copy-table (w:wallet-pending-tx-raw wallet)))
                      (prev-history (copy-list (w:wallet-tx-history wallet))))
                  (w:record-pending-tx-with-label wallet tx summary (w:preview-send-amount preview) (w:preview-fee preview))
                  (handler-case (w:save-with-passphrase wallet path pass)
                    (w:wallet-error (e)
                      (fail "failed to persist pending spend to wallet before broadcast: ~a" (w:wallet-error-text e))))
                  (let ((raw (to-bytes tx)))
                    (multiple-value-bind (res err)
                        (call-rpc rpc "submit_tx" (apothecary.rpc::obj "tx_hex" (hex-string raw)
                                                                       "fast_fluff" (if (opt o "fast-fluff") :true :false))
                                  cookie)
                      (when err
                        (setf (w:wallet-pending-spent wallet) prev-pending
                              (w:wallet-pending-tx-raw wallet) prev-raw
                              (w:wallet-tx-history wallet) prev-history)
                        (ignore-errors (w:save-with-passphrase wallet path pass))
                        (fail "~a" err))
                      (format t "Broadcasted SQIsign transaction (~d bytes, ~d in / ~d out, amount ~a~a ~a, fee ~a~a ~a / ~d grains, ~a gr/B):~%"
                              (length raw) (w:preview-input-count preview) (w:preview-output-count preview)
                              +symbol+ (format-scruples (w:preview-send-amount preview)) +ticker+
                              +symbol+ (format-scruples (w:preview-fee preview)) +ticker+ (w:preview-fee preview)
                              (preview-rate-string preview))
                      (when (plusp remaining)
                        (format t "  note: ~d additional UTXO(s) remain in wallet; run `--send-max --fit-max` again after confirmation to sweep the rest.~%"
                                remaining))
                      (print-pretty res))))))))))))

(defun cmd-bump-fee (args)
  (let* ((o (parse-args args (append +client-flags+
                                     '(("wallet" :value) ("passphrase" :value) ("txid" :value) ("fee-rate" :value)))))
         (_ (let ((missing (remove-if (lambda (n) (opt o n)) '("txid" "fee-rate"))))
              (when missing
                (missing-required
                 (mapcar (lambda (n) (if (string= n "txid") "--txid <TXID>" "--fee-rate <FEE_RATE>")) missing)))))
         (fee-rate (parse-uint (opt o "fee-rate") "--fee-rate <FEE_RATE>"))
         (network (parse-network (opt o "network")))
         (rpc (resolve-client-rpc-addr (opt o "rpc") network))
         (path (or (opt o "wallet") "./wallet.json")))
    (declare (ignore _))
    (with-lock (path)
      (when (< fee-rate w:+min-relay-fee-per-byte+)
        (fail "--fee-rate must be >= ~d grain/byte" w:+min-relay-fee-per-byte+))
      (let* ((txid (string-downcase (apothecary.rpc::rust-trim (opt o "txid"))))
             (old-txid (multiple-value-bind (raw err) (apothecary.rpc::hex-decode txid)
                         (when err (fail "invalid --txid hex: ~a" err))
                         (unless (= (length raw) 32) (fail "--txid must be 32 bytes (64 hex chars)"))
                         raw))
             (cookie (resolve-rpc-auth (opt o "cookie") (or (opt o "data-dir") "./data"))))
        (multiple-value-bind (wallet encrypted pass) (load-existing-wallet path (opt o "passphrase"))
          (declare (ignore encrypted))
          (let* ((old-hex (or (gethash txid (w:wallet-pending-tx-raw wallet))
                              (let* ((info (call-rpc! rpc "get_tx" (apothecary.rpc::obj "txid" txid) cookie))
                                     (status (let ((s (jfield info "status"))) (if (stringp s) s ""))))
                                (unless (string= status "mempool")
                                  (fail "transaction ~a is already ~a; only unconfirmed mempool transactions can be fee-bumped"
                                        txid status))
                                (let ((r (jfield info "raw_hex")))
                                  (unless (stringp r) (fail "node get_tx response missing raw_hex"))
                                  r))))
                 (old-raw (multiple-value-bind (raw err) (apothecary.rpc::hex-decode old-hex)
                            (when err (fail "corrupt raw tx hex for ~a: ~a" txid err))
                            raw))
                 (old-tx (handler-case (transaction-from-bytes old-raw)
                           (error (e) (fail "failed to decode original tx ~a: ~a" txid e)))))
            (unless (equalp (txid old-tx) old-txid) (fail "decoded transaction txid does not match --txid"))
            (let* ((list (rpc-fetch-utxos-chunked rpc cookie (wallet-hash-hexes wallet)))
                   (mature (loop for (k u m) in list when m collect (cons k u))))
              (multiple-value-bind (bump preview)
                  (with-wallet-errors
                    (w:build-fee-bump-tx wallet old-tx mature fee-rate (lambda (h) (rpc-is-addr-used rpc cookie h))))
                (let* ((label (let ((e (find txid (w:wallet-tx-history wallet) :key #'w:entry-txid-hex :test #'string=)))
                                (if e (w:entry-recipient-address e) "rbf-bump")))
                       (prev-pending (copy-table (w:wallet-pending-spent wallet)))
                       (prev-raw (copy-table (w:wallet-pending-tx-raw wallet)))
                       (prev-statuses (copy-table (w:wallet-tx-statuses wallet)))
                       (prev-history (copy-list (w:wallet-tx-history wallet))))
                  (w:record-rbf-bump wallet old-txid (tx-bump-tx bump) label (w:preview-send-amount preview) (w:preview-fee preview))
                  (handler-case (w:save-with-passphrase wallet path pass)
                    (w:wallet-error (e)
                      (fail "failed to persist RBF fee bump to wallet before broadcast: ~a" (w:wallet-error-text e))))
                  (multiple-value-bind (res err)
                      (call-rpc rpc "bump_tx" (apothecary.rpc::obj "bump_hex" (hex-string (tx-bump-to-bytes bump))) cookie)
                    (when err
                      (setf (w:wallet-pending-spent wallet) prev-pending
                            (w:wallet-pending-tx-raw wallet) prev-raw
                            (w:wallet-tx-statuses wallet) prev-statuses
                            (w:wallet-tx-history wallet) prev-history)
                      (ignore-errors (w:save-with-passphrase wallet path pass))
                      (fail "~a" err))
                    (format t "Broadcasted Ownership-Proven FSS-RBF fee bump (~a, ~d bytes, fee ~a~a ~a / ~d grains, ~a gr/B~a):~%"
                            (if (tx-bump-shrink-proofs bump) "ownership-proven change shrink" "extra-input (0 shrink proofs)")
                            (length (to-bytes (tx-bump-tx bump)))
                            +symbol+ (format-scruples (w:preview-fee preview)) +ticker+ (w:preview-fee preview)
                            (preview-rate-string preview)
                            (if (plusp (w:preview-change-absorbed-as-fee preview))
                                (format nil ", includes ~d grains sub-dust absorbed" (w:preview-change-absorbed-as-fee preview))
                                ""))
                    (print-pretty res)))))))))))

;;; --- mine (wallet payout mode) --------------------------------------------------------

(defun cmd-mine (args)
  (let* ((o (parse-args args +mine-flags+))
         (network (parse-network (opt o "network")))
         (blocks (let ((b (opt o "blocks"))) (and b (parse-uint b "--blocks <BLOCKS>"))))
         (threads (let ((x (opt o "threads"))) (if x (parse-uint x "--threads <THREADS>") 1)))
         (full-mem (and (opt o "full-mem") t))
         (to (opt o "to")))
    (when (and (opt o "pool") blocks)
      (error 'cli-error :code 2 :clap t :usage "scruple mine --blocks <BLOCKS>"
                        :text "the argument '--blocks <BLOCKS>' cannot be used with '--pool <POOL>'"))
    (when (opt o "pool")
      (fail "--pool mining is not supported by the CL node yet (needs the scruple-pool-v1 WebSocket client)"))
    (let ((rpc (resolve-client-rpc-addr (opt o "rpc") network))
          (thread-count (max 1 threads))
          (path nil) (lock nil) (wallet nil) (pass nil) (token nil) (cookie-path nil) (address to))
      (unwind-protect
           (progn
             (if to
                 (progn
                   (multiple-value-setq (token cookie-path) (resolve-rpc-auth (opt o "cookie") (or (opt o "data-dir") "./data")))
                   (parse-recipient-checked to (or network (rpc-detect-network rpc token))))
                 (progn
                   (setf path (or (opt o "wallet") "./wallet.json")
                         ;; the lock comes before the cookie, so contention reports cleanly
                         lock (acquire-lock path))
                   (multiple-value-setq (token cookie-path) (resolve-rpc-auth (opt o "cookie") (or (opt o "data-dir") "./data")))
                   (if (not (path-exists-p path))
                       (let ((save-pass (new-wallet-passphrase (opt o "passphrase") nil)))
                         (multiple-value-bind (wl mnemonic) (with-wallet-errors (w:create-new))
                           (setf wallet wl pass save-pass
                                 address (resolve-unused-mining-address-rpc wallet rpc token))
                           (save-wallet! wallet path pass)
                           (unless pass
                             (warn* "[warn] auto-created UNENCRYPTED mining wallet at ~a (mode 0600); for encrypted storage create one first with `scruple wallet new --wallet ~a --encrypt` or set $~a"
                                    path path +passphrase-env+))
                           (format t "Created new HD mining wallet in ~a:~%" path)
                           (print-mnemonic-backup mnemonic)
                           (format t "Mining to fresh receive address: ~a~%" address)))
                       (multiple-value-bind (wl enc save-pass) (load-existing-wallet path (opt o "passphrase"))
                         (declare (ignore enc))
                         (setf wallet wl pass save-pass)
                         (multiple-value-bind (addr derived) (resolve-unused-mining-address-rpc wallet rpc token)
                           (setf address addr)
                           (when derived (save-wallet! wallet path pass)))
                         (format t "Mining to fresh receive address (rotates per block): ~a~%" address)))
                   (finish-output)))
             (if (opt o "continuous")
                 (progn
                   ;; hashing runs without the wallet lock; rotation re-takes it briefly
                   (when lock (w:release-wallet-lock lock) (setf lock nil))
                   (install-stop-handlers)
                   (multiple-value-bind (found hashes stale)
                       (run-continuous-miner
                        :rpc rpc :cookie token :cookie-path cookie-path
                        :reward-address address :threads thread-count :full-mem full-mem
                        :max-blocks blocks
                        :on-block-found
                        (and wallet
                             (lambda (height used-addr)
                               (let ((rl (acquire-wallet-lock-with-retry path 5)))
                                 (unwind-protect
                                      (progn
                                        (let ((fresh (ignore-errors (w:load-wallet path pass))))
                                          (when fresh (setf wallet fresh)))
                                        (let* ((latest (or (and cookie-path
                                                                (multiple-value-bind (tok err)
                                                                    (apothecary.rpc::read-rpc-cookie-file cookie-path)
                                                                  (and (not err) tok)))
                                                           token))
                                               (next (rotate-mining-address-after-block-rpc wallet used-addr height rpc latest)))
                                          (save-wallet! wallet path pass)
                                          next))
                                   (w:release-wallet-lock rl))))))
                     (print-pretty (apothecary.rpc::obj "blocks_found" found "total_hashes" hashes
                                                        "stale_restarts" stale))))
                 (let ((target-blocks (or blocks 1)))
                   (warn* "[mine] requesting synchronous RPC mine (blocks=~d, threads=~d); tip: on mainnet/testnet prefer `scruple mine --continuous` for live H/s, 2s stale-tip cancellation, and Ctrl-C shutdown"
                          target-blocks thread-count)
                   (if wallet
                       (let ((all '()))
                         (dotimes (i target-blocks)
                           (let* ((res (call-rpc! rpc "mine" (apothecary.rpc::obj "address" address "blocks" 1
                                                                                  "threads" thread-count
                                                                                  "full_mem" (apothecary.rpc::jbool full-mem))
                                                  token :timeout nil))
                                  (accepted 0)
                                  (mined (jfield res "mined")))
                             (when (and (consp mined) (eq (car mined) :arr))
                               (dolist (entry (cdr mined))
                                 (let ((h (jfield entry "height")))
                                   (when (and (integerp h) (<= 0 h w::+u64-max+)) (setf accepted h)))
                                 (push entry all)))
                             (setf address (rotate-mining-address-after-block-rpc wallet address accepted rpc token))
                             (save-wallet! wallet path pass)))
                         (print-pretty (apothecary.rpc::obj "mined" (cons :arr (nreverse all)))))
                       (print-pretty
                        (call-rpc! rpc "mine" (apothecary.rpc::obj "address" to "blocks" target-blocks
                                                                   "threads" thread-count
                                                                   "full_mem" (apothecary.rpc::jbool full-mem))
                                   token :timeout nil))))))
        (when lock (w:release-wallet-lock lock))))))

;;; mining payout addresses (main.rs resolve_unused_mining_address & co.)

(defun acquire-wallet-lock-with-retry (path max-wait)
  (let ((start (get-internal-real-time)))
    (loop
      (handler-case (return (w:acquire-wallet-lock path))
        (w:wallet-error (e)
          (if (and (eq (w:wallet-error-kind e) :locked)
                   (< (/ (- (get-internal-real-time) start) internal-time-units-per-second) max-wait))
              (sleep 0.05)
              (fail "~a" (w:wallet-error-text e))))))))

(defun resolve-unused-mining-address (wallet used-p)
  "(values address derived-p): the first unused receive key above the highest used HD index,
else a newly derived one."
  (let ((receive '()) (highest nil) (statuses '()))
    (dolist (k (w:wallet-keys wallet))
      (unless (w:key-change-p k)
        (let ((h (ignore-errors (w:key-addr-hash k))))
          (when h (push (list (w:key-index k) h (w:key-address k)) receive)))))
    (setf receive (stable-sort (nreverse receive) #'<
                               :key (lambda (r) (if (first r) (first r) (1+ +u32-max+)))))
    (loop for (idx h addr) in receive
          for used = (funcall used-p h)
          do (when (and used idx) (setf highest (if highest (max highest idx) idx)))
             (push (list idx addr used) statuses))
    (loop for (idx addr used) in (nreverse statuses)
          unless (or used (and idx highest (<= idx highest)))
            do (return-from resolve-unused-mining-address (values addr nil)))
    (values (w:key-address (with-wallet-errors (w:try-next-unused-receive-address wallet used-p))) t)))

(defun rotate-mining-address-after-block (wallet mined-addr height used-p)
  (when (plusp height)
    (let ((label (format nil "Mined block #~d" height)))
      (unless (w:get-label wallet mined-addr) (w:set-label wallet mined-addr label))
      (let ((op (format nil "~d:0:0" height)))
        (unless (w:get-label wallet op) (w:set-label wallet op label)))))
  (let ((mined-hash (multiple-value-bind (v h) (parse-address-any mined-addr) (and v h))))
    (values (resolve-unused-mining-address
             wallet (lambda (h) (or (and mined-hash (equalp mined-hash h)) (funcall used-p h)))))))

(defun prefetched-used-p (wallet rpc cookie)
  "seen_addresses for every receive key in one chunked pass, per-address RPC for the rest."
  (let* ((existing (loop for k in (w:wallet-keys wallet)
                         unless (w:key-change-p k)
                           append (let ((h (ignore-errors (w:key-addr-hash k)))) (and h (list h)))))
         (set (let ((tb (make-hash-table :test #'equalp))) (dolist (h existing tb) (setf (gethash h tb) t))))
         (seen (multiple-value-bind (list supported)
                   (handler-case (rpc-fetch-seen-addresses-chunked rpc cookie existing)
                     (cli-error () (values nil nil)))
                 (and supported
                      (let ((tb (make-hash-table :test #'equalp))) (dolist (h list tb) (setf (gethash h tb) t)))))))
    (lambda (h)
      (if (and seen (gethash h set))
          (and (gethash h seen) t)
          (rpc-is-addr-used rpc cookie h)))))

(defun resolve-unused-mining-address-rpc (wallet rpc cookie)
  (resolve-unused-mining-address wallet (prefetched-used-p wallet rpc cookie)))

(defun rotate-mining-address-after-block-rpc (wallet mined-addr height rpc cookie)
  (rotate-mining-address-after-block wallet mined-addr height (prefetched-used-p wallet rpc cookie)))

;;; --- node -----------------------------------------------------------------------------

(defparameter +node-flags+
  '(("network" :value) ("data-dir" :value) ("p2p" :value) ("rpc" :value) ("external-addr" :value)
    ("no-listen" :flag) ("peer" :multi) ("seed" :multi) ("no-dns-seeds" :flag)
    ("max-inbound" :value) ("seed-mode" :flag) ("prune" :value) ("txindex" :flag)
    ("rpc-cookie" :value) ("rpc-token" :value) ("log-level" :value)))

(defconstant +min-prune-keep+ 288)

(defun cmd-node (args)
  (let* ((o (parse-args args +node-flags+))
         (network (or (parse-network (opt o "network")) :mainnet))
         (data-dir (let ((d (or (opt o "data-dir") "./data")))
                     (if (char= (char d (1- (length d))) #\/) d (concatenate 'string d "/"))))
         (no-listen (opt o "no-listen"))
         (prune (let ((p (opt o "prune"))) (and p (parse-uint p "--prune <PRUNE>"))))
         (max-inbound (let ((m (opt o "max-inbound"))) (and m (parse-uint m "--max-inbound <MAX_INBOUND>" 65535)))))
    ;; check_storage_flags
    (when prune
      (when (< prune +min-prune-keep+)
        (fail "--prune ~d is too small: must be >= ~d blocks (deeper reorgs would be impossible)" prune +min-prune-keep+))
      (when (opt o "txindex")
        (fail "--txindex cannot be combined with --prune (pruned nodes discard historical block bodies needed by get_tx)")))
    (multiple-value-bind (rpc-token inline)
        (handler-case (apothecary.rpc:resolve-static-rpc-token (opt o "rpc-token") (sb-posix:getenv "SCRUPLE_RPC_TOKEN"))
          (error (e) (fail "~a" e)))
      (when inline
        (warn* "[warn] passing --rpc-token inline exposes the secret in `ps`/shell history; prefer passing a 0600 file path or setting $SCRUPLE_RPC_TOKEN"))
      (when (opt o "log-level") (setf *log-level* (parse-uint (opt o "log-level") "--log-level <LOG_LEVEL>")))
      (setf *log-stream* *standard-output*
            apothecary.rpc::*rpc-log-stream* *error-output*)
      (ensure-directories-exist data-dir)
      (let* ((peers (remove-duplicates (remove "" (mapcar (lambda (p) (string-trim " " p)) (opts o "peer")) :test #'string=)
                                       :test #'string= :from-end t))
             (node (start-node :network network :data-dir data-dir :peers peers
                               :listen (and (not no-listen) (opt o "p2p"))
                               :external-addr (opt o "external-addr")
                               :max-inbound max-inbound
                               :seed-mode (and (not no-listen) (opt o "seed-mode"))
                               :seeds (opts o "seed") :no-dns-seeds (opt o "no-dns-seeds")
                               :prune prune))
             (cs (node-chain node)))
        (when (and (opt o "txindex") (plusp (chain-pruned-below cs)))
          (stop-node node)
          (fail "--txindex cannot be enabled on a pruned database (pruned_below_height=~d)" (chain-pruned-below cs)))
        (with-chain (node)
          (warn* "[node] started (~a) height=~d header_height=~d tip=~a.. genesis=~a.. prune=~a txindex=~a"
                 (apothecary.rpc::network-debug network) (chain-height cs) (apothecary.chain::chain-header-height cs)
                 (prefix (hex-string (chain-tip-hash cs)) 12) (prefix (hex-string (apothecary.chain::chain-genesis-hash cs)) 12)
                 (if prune (format nil "Some(~d)" prune) "None")
                 (if (opt o "txindex") "true" "false")))
        (let ((rpc-bind (opt o "rpc")))
          (when rpc-bind
            (multiple-value-bind (ip port) (apothecary.p2p::parse-socket-addr rpc-bind)
              (when (and ip (not (apothecary.p2p::ip-loopback-p ip)))
                (warn* "[warn] JSON-RPC is bound to non-loopback address ~a; RPC traffic is plaintext HTTP"
                       (apothecary.p2p::socket-addr-string ip port))))))
        (let ((srv (handler-case
                       (apothecary.rpc:start-rpc node :bind (opt o "rpc") :data-dir data-dir :token rpc-token
                                                      :cookie-path (opt o "rpc-cookie") :txindex (opt o "txindex"))
                     (error (e) (stop-node node) (fail "~a" e)))))
          (install-stop-handlers)
          (loop until *stop-requested* do (sleep 0.2))
          (warn* "[node] shutdown signal received; saving peers and stopping...")
          (ignore-errors (apothecary.rpc::stop-rpc srv))
          (stop-node node))))))

;;; --- multisig (main.rs Commands::Multisig, PendingMultisigStore) -----------------------

(defun rust-parse-int (s &key signed)
  "Rust's i64 / u64 from_str: (values n NIL) or (values NIL ParseIntError text)."
  (let* ((neg (and signed (plusp (length s)) (char= (char s 0) #\-)))
         (digits (if (and (plusp (length s)) (or (char= (char s 0) #\+) neg)) (subseq s 1) s)))
    (cond ((zerop (length s)) (values nil "cannot parse integer from empty string"))
          ((or (zerop (length digits)) (notevery (lambda (c) (char<= #\0 c #\9)) digits))
           (values nil "invalid digit found in string"))
          (t (let ((n (* (if neg -1 1) (parse-integer digits))))
               (cond ((and signed (> n (1- (expt 2 63)))) (values nil "number too large to fit in target type"))
                     ((and signed (< n (- (expt 2 63)))) (values nil "number too small to fit in target type"))
                     ((and (not signed) (> n w::+u64-max+)) (values nil "number too large to fit in target type"))
                     (t (values n nil))))))))

(defun clap-u8 (canon)
  "value_parser!(u8): an i64, then the range 0..=255."
  (lambda (v)
    (multiple-value-bind (n err) (rust-parse-int v :signed t)
      (cond (err (usage-fail "invalid value '~a' for '~a': ~a" v (flag-label canon) err))
            ((not (<= 0 n 255)) (usage-fail "invalid value '~a' for '~a': ~d is not in 0..=255" v (flag-label canon) n))
            (t n)))))

(defun clap-u64 (canon)
  (lambda (v)
    (multiple-value-bind (n err) (rust-parse-int v)
      (if err (usage-fail "invalid value '~a' for '~a': ~a" v (flag-label canon) err) n))))

(defun check-network (v)
  (if (zerop (length v))
      (usage-fail "a value is required for '--network <NETWORK>' but none was supplied~%~a" +network-values+)
      (parse-network v)))

(defun require-args (o specs)
  "clap's missing-required check: SPECS is a list of (canonical-name label)."
  (let ((missing (loop for (name label) in specs unless (assoc name o :test #'string=) collect label)))
    (when missing (missing-required missing))))

;;; <data-dir>/pending-multisig.json: vault outpoints reserved by proposals and broadcasts

(defparameter +pending-multisig-filename+ "pending-multisig.json")

(defun path-join (dir name)
  "Path::join for a relative NAME."
  (cond ((zerop (length dir)) name)
        ((char= (char dir (1- (length dir))) #\/) (concatenate 'string dir name))
        (t (concatenate 'string dir "/" name))))

(defun pending-store-path (data-dir) (path-join data-dir +pending-multisig-filename+))

(w::defschema :pending-store "PendingMultisigStore"
  ("by_vault" (:btree-map (:vec (:struct :outpoint))) ()))

(defun io-text-of (e)
  "The io::Error text inside a WalletError::Io."
  (let ((text (w:wallet-error-text e)) (prefix "wallet I/O error: "))
    (if (and (>= (length text) (length prefix)) (string= prefix text :end2 (length prefix)))
        (subseq text (length prefix))
        text)))

(defun load-pending-store (data-dir)
  "PendingMultisigStore::load: an EQUAL table vault-hash-hex -> sorted outpoint keys,
or (values NIL error-text)."
  (let ((path (pending-store-path data-dir)) (store (make-hash-table :test #'equal)))
    (unless (path-exists-p path) (return-from load-pending-store store))
    (let ((bytes (handler-case (w::read-file-string-bytes path)
                   (w:wallet-error (e)
                     (return-from load-pending-store (values nil (format nil "failed to read ~a: ~a" path (io-text-of e))))))))
      (handler-case
          (let ((a (w::json-from-bytes bytes '(:struct :pending-store))))
            (loop for (k . ops) in (w::fget a "by_vault")
                  do (setf (gethash k store) (mapcar #'w::alist->outpoint-key ops)))
            store)
        (apothecary.rpc::json-error (e)
          (values nil (format nil "failed to parse ~a: ~a" path (apothecary.rpc::json-error-string e))))))))

(defun load-pending-store! (data-dir)
  (multiple-value-bind (store err) (load-pending-store data-dir)
    (if err (fail "~a" err) store)))

(defvar *pending-tmp-seq* 0)

(defun pending-store-json (store)
  (list :obj (cons "by_vault"
                   (cons :obj (loop for k in (sort (loop for k being the hash-keys of store collect k) #'string<)
                                    collect (cons k (cons :arr (mapcar #'w::outpoint-key-json (gethash k store)))))))))

(defun save-pending-store (store data-dir)
  "PendingMultisigStore::save: atomic 0600 pretty JSON.  NIL, or the error text."
  (let* ((path (pending-store-path data-dir))
         (slash (position #\/ path :from-end t))
         (parent (and slash (if (zerop slash) "/" (subseq path 0 slash))))
         (data (sb-ext:string-to-octets (w:json-string (pending-store-json store) :pretty t) :external-format :utf-8))
         (tmp (path-join data-dir (multiple-value-bind (sec usec) (sb-ext:get-time-of-day)
                                    (format nil ".~a.tmp.~d.~d.~d" +pending-multisig-filename+ (sb-posix:getpid)
                                            (+ (* sec 1000000000) (* usec 1000)) (prog1 *pending-tmp-seq* (incf *pending-tmp-seq*)))))))
    (flet ((errno-text (e) (w::io-error-text (sb-posix:syscall-errno e))))
      (when (and parent (plusp (length parent)))
        (handler-case (ensure-directories-exist (concatenate 'string (string-right-trim "/" parent) "/"))
          (error (e) (return-from save-pending-store
                       (format nil "failed to create directory ~a: ~a" parent
                               (if (typep e 'sb-posix:syscall-error) (errno-text e) e))))))
      (handler-case
          (let ((fd (sb-posix:open tmp (logior sb-posix:o-wronly sb-posix:o-creat sb-posix:o-excl) #o600)))
            (unwind-protect
                 (let ((pos 0))
                   (sb-sys:with-pinned-objects (data)
                     (loop while (< pos (length data))
                           do (let ((n (sb-unix:unix-write fd data pos (- (length data) pos))))
                                (unless (and n (plusp n))
                                  (error 'sb-posix:syscall-error :errno (sb-alien:extern-alien "errno" sb-alien:int)
                                                                 :name "write"))
                                (incf pos n))))
                   (sb-posix:fsync fd))
              (sb-posix:close fd)))
        (sb-posix:syscall-error (e)
          (ignore-errors (sb-posix:unlink tmp))
          (return-from save-pending-store (format nil "failed to write ~a: ~a" path (errno-text e)))))
      (handler-case (progn (sb-posix:rename tmp path) nil)
        (sb-posix:syscall-error (e)
          (ignore-errors (sb-posix:unlink tmp))
          (format nil "failed to replace ~a: ~a" path (errno-text e)))))))

(defun pending-reconcile-vault (store vault-hex live)
  "Drop VAULT-HEX's tracked outpoints that are no longer live UTXOs; T if any changed."
  (multiple-value-bind (entries present) (gethash vault-hex store)
    (when present
      (let ((kept (remove-if-not (lambda (k) (gethash k live)) entries)))
        (if kept (setf (gethash vault-hex store) kept) (remhash vault-hex store))
        (/= (length kept) (length entries))))))

(defun pending-record (store vault-hex keys)
  (let ((entry (gethash vault-hex store)))
    (dolist (k keys) (unless (member k entry) (setf entry (append entry (list k)))))
    (setf (gethash vault-hex store) (sort entry #'<))))

;;; the commands

(defparameter +multisig-address-flags+ '(("network" :value) ("threshold" :value) ("pubkey" :multi)))

(defun cmd-multisig-address (args)
  (let ((o (parse-args args +multisig-address-flags+
                       :values `(("network" . ,#'check-network) ("threshold" . ,(clap-u8 "threshold"))
                                 ("pubkey" . :string)))))
    (require-args o '(("threshold" "--threshold <THRESHOLD>") ("pubkey" "--pubkey <PUBKEYS>")))
    (let* ((network (parse-network (opt o "network")))
           (d (with-wallet-errors (w:descriptor-from-hex (funcall (clap-u8 "threshold") (opt o "threshold"))
                                                         (opts o "pubkey")))))
      (format t "~a~%" (if network
                           (w:format-address-bech32m network +addr-version-v2+ (w:descriptor-addr-hash d))
                           (w:descriptor-address d))))))

(defun cmd-multisig-propose (args)
  (let* ((o (parse-args args (append +client-flags+
                                     '(("threshold" :value) ("pubkey" :multi) ("to" :value) ("amount" :value)
                                       ("send-max" :flag) ("fee-rate" :value) ("fee" :value) ("out" :value)
                                       ("coin" :multi) ("exclude" :multi) ("ignore-pending" :flag)))
                        :values `(("network" . ,#'check-network) ("threshold" . ,(clap-u8 "threshold"))
                                  ("fee-rate" . ,(clap-u64 "fee-rate"))
                                  ("rpc" . :string) ("cookie" . :string) ("pubkey" . :string) ("to" . :string)
                                  ("amount" . :string) ("fee" . :string) ("coin" . :string) ("exclude" . :string)))))
    (require-args o '(("threshold" "--threshold <THRESHOLD>") ("pubkey" "--pubkey <PUBKEYS>") ("to" "--to <TO>")
                      ("out" "--out <OUT>")))
    (let* ((network (parse-network (opt o "network")))
           (threshold (funcall (clap-u8 "threshold") (opt o "threshold")))
           (pubkeys (opts o "pubkey"))
           (fee-rate (if (opt o "fee-rate") (funcall (clap-u64 "fee-rate") (opt o "fee-rate")) w:+min-relay-fee-per-byte+))
           (data-dir (or (opt o "data-dir") "./data"))
           (out (opt o "out"))
           (amount (opt o "amount"))
           (send-max (opt o "send-max"))
           (rpc (resolve-client-rpc-addr (opt o "rpc") network))
           (cookie (resolve-rpc-auth (opt o "cookie") data-dir))
           (detected (or network (rpc-detect-network rpc cookie)))
           (desc (with-wallet-errors (w:descriptor-from-hex threshold pubkeys)))
           (ms-hash (with-wallet-errors (w:descriptor-addr-hash desc)))
           (ms-hex (hex-string ms-hash))
           (ms-addr (with-wallet-errors (w:descriptor-address desc))))
      (multiple-value-bind (rver rhash) (parse-recipient-checked (opt o "to") detected)
        (when (and send-max amount) (fail "cannot combine --send-max with --amount"))
        (let* ((amount-grains (unless send-max
                                (let ((g (parse-scruples (or amount (fail "specify --amount <XSL> or --send-max")))))
                                  (when (zerop g) (fail "amount must be greater than zero"))
                                  g)))
               (_ (when (< fee-rate w:+min-relay-fee-per-byte+)
                    (fail "--fee-rate must be >= ~d grain/byte" w:+min-relay-fee-per-byte+)))
               (fee-override (and (opt o "fee") (parse-scruples (opt o "fee"))))
               (explicit (let ((seen '()))
                           (dolist (raw (opts o "coin") (nreverse seen))
                             (pushnew (parse-outpoint-arg raw) seen))))
               (excluded (let ((h (make-hash-table)))
                           (dolist (raw (opts o "exclude") h) (setf (gethash (parse-outpoint-arg raw) h) t))))
               (list (mapcar #'spendable-from-json
                             (cdr (call-rpc! rpc "utxos" (apothecary.rpc::obj "addr_hashes" (list :arr ms-hex)) cookie))))
               (live (live-utxo-table list))
               (store (load-pending-store! data-dir))
               (store-path (pending-store-path data-dir))
               (tracked (progn
                          (when (pending-reconcile-vault store ms-hex live) (save-pending-store store data-dir))
                          (if (opt o "ignore-pending") '() (gethash ms-hex store))))
               (skipped-count 0) (skipped-grains 0))
          (declare (ignore _))
          (let ((pool
                  (if explicit
                      (let ((by-op (make-hash-table)))
                        (dolist (s list) (setf (gethash (first s) by-op) s))
                        (loop for k in explicit
                              collect (let ((item (gethash k by-op)))
                                        (unless item (fail "selected vault coin ~a not found" (w::op-string k)))
                                        (remhash k by-op)
                                        (unless (third item) (fail "selected vault coin ~a is immature" (w::op-string k)))
                                        (unless (= (output-addr-version (utxo-output (second item))) +addr-version-v2+)
                                          (fail "selected coin ~a is not a multisig output" (w::op-string k)))
                                        (cons k (second item)))))
                      (loop for (k u mature) in list
                            when (and mature (= (output-addr-version (utxo-output u)) +addr-version-v2+)
                                      (not (gethash k excluded))
                                      (or (not (member k tracked))
                                          (progn (incf skipped-count)
                                                 (setf skipped-grains (min w::+u64-max+ (+ skipped-grains (output-amount (utxo-output u)))))
                                                 nil)))
                              collect (cons k u)))))
            (multiple-value-bind (partial preview)
                (handler-case (w:propose-with-fee-rate desc pool rver rhash amount-grains fee-rate fee-override (and explicit t))
                  (w:wallet-error (e)
                    (if (plusp skipped-count)
                        (fail "~a (~d grains across ~d UTXO(s) reserved in ~a; pass --ignore-pending if an earlier proposal was abandoned)"
                              (w:wallet-error-text e) skipped-grains skipped-count store-path)
                        (fail "~a" (w:wallet-error-text e)))))
              (when (plusp (w:preview-change-absorbed-as-fee preview))
                (warn* "[warn] sub-dust change (~d grains / ~a~a ~a) was absorbed into the miner fee (total fee = ~d grains)"
                       (w:preview-change-absorbed-as-fee preview) +symbol+
                       (format-scruples (w:preview-change-absorbed-as-fee preview)) +ticker+ (w:preview-fee preview)))
              (with-wallet-errors (w:save-partial-tx partial out))
              (let ((inputs (w:ptx-inputs partial)))
                (pending-record store ms-hex inputs)
                (let ((err (save-pending-store store data-dir))) (when err (fail "~a" err)))
                (format t "Proposed ~d-of-~d multisig PartialTx to ~a:~%" threshold (length pubkeys) out)
                (format t "  vault:   ~a~%" ms-addr)
                (format t "  txid:    ~a~%" (hex-string (w:ptx-txid partial)))
                (format t "  amount:  ~a~a ~a (~d grains)~%" +symbol+ (format-scruples (w:preview-send-amount preview))
                        +ticker+ (w:preview-send-amount preview))
                (format t "  fee:     ~a~a ~a (~d grains, ~d bytes, ~a gr/B)~%" +symbol+
                        (format-scruples (w:preview-fee preview)) +ticker+ (w:preview-fee preview)
                        (w:preview-exact-bytes preview) (preview-rate-string preview))
                (format t "  inputs:  ~d~%" (length (w:ptx-spent-inputs partial)))
                (dolist (k inputs) (format t "    - ~a~%" (w::op-string k)))
                (format t "  outputs: ~d~%" (length (w:ptx-outputs partial)))
                (when (plusp skipped-count)
                  (format t "  skipped: ~d pending UTXO(s) tracked in ~a~%" skipped-count store-path))))))))))

(defun cmd-multisig-sign (args)
  ;; Read-only on the wallet: no wallet lock, so cosigning can run beside other tools.
  (let ((o (parse-args args '(("in" :value) ("wallet" :value) ("passphrase" :value) ("out" :value))
                       :values '(("passphrase" . :string)))))
    (require-args o '(("in" "--in <INPUT>")))
    (let* ((in (opt o "in"))
           (partial (with-wallet-errors (w:load-partial-tx in)))
           (wallet (load-existing-wallet (or (opt o "wallet") "./wallet.json") (opt o "passphrase")))
           (added (with-wallet-errors (w:ptx-sign-with-wallet partial wallet)))
           (out (or (opt o "out") in)))
      (with-wallet-errors (w:save-partial-tx partial out))
      (let ((progress (with-wallet-errors (w:ptx-signature-progress partial))))
        (format t "Signed PartialTx (~d new signature(s) added) -> ~a:~%" added out)
        (format t "  txid: ~a~%" (hex-string (w:ptx-txid partial)))
        (loop for (addr have need) in progress do (format t "  ~a: ~d/~d signatures~%" addr have need))))))

(defun cmd-multisig-finalize (args)
  (let ((o (parse-args args (append '(("network" :value) ("in" :value) ("broadcast" :flag) ("fast-fluff" :flag))
                                    +client-flags+)
                       :values `(("network" . ,#'check-network) ("rpc" . :string) ("cookie" . :string)))))
    (require-args o '(("in" "--in <INPUT>")))
    (let* ((network (parse-network (opt o "network")))
           (partial (with-wallet-errors (w:load-partial-tx (opt o "in"))))
           (tx (with-wallet-errors (w:ptx-finalize partial)))
           (raw (to-bytes tx))
           (tx-hex (hex-string raw)))
      (if (opt o "broadcast")
          (let* ((data-dir (or (opt o "data-dir") "./data"))
                 (rpc (resolve-client-rpc-addr (opt o "rpc") network))
                 (cookie (resolve-rpc-auth (opt o "cookie") data-dir))
                 (res (call-rpc! rpc "submit_tx"
                                 (apothecary.rpc::obj "tx_hex" tx-hex "fast_fluff" (if (opt o "fast-fluff") :true :false))
                                 cookie)))
            (multiple-value-bind (store err) (load-pending-store data-dir)
              (if err
                  (warn* "[warn] failed to load pending multisig store ~a: ~a" (pending-store-path data-dir) err)
                  (progn
                    (dolist (i (w:ptx-spent-inputs partial))
                      (pending-record store (hex-string (output-addr-hash (utxo-output (cdr i)))) (list (car i))))
                    (let ((err (save-pending-store store data-dir)))
                      (when err
                        (warn* "[warn] failed to record pending multisig outpoints in ~a: ~a"
                               (pending-store-path data-dir) err))))))
            (format t "Broadcasted SQIsign multisig transaction (~d bytes):~%" (length raw))
            (print-pretty res))
          (print-pretty (apothecary.rpc::obj "txid" (hex-string (txid tx)) "wtxid" (hex-string (wtxid tx))
                                             "bytes" (length raw) "tx_hex" tx-hex))))))

(defun cmd-multisig (args)
  (dispatch-group '("multisig") (first args) (rest args)
                  '(("address" . cmd-multisig-address) ("propose" . cmd-multisig-propose)
                    ("sign" . cmd-multisig-sign) ("finalize" . cmd-multisig-finalize))))

;;; --- dispatch -------------------------------------------------------------------------

(defparameter +reference-version+ "0.0.6"
  "The reference release whose command line this one follows.")


(defun run (args)
  (let ((cmd (first args)))
    (if (and cmd (member cmd '("-V" "--version") :test #'string=))
        (format t "scruple ~a (apothecary)~%" +reference-version+)
        (dispatch-group '() cmd (rest args)
                        `(("node" . cmd-node) ("genesis" . cmd-genesis) ("info" . cmd-info)
                          ("mine" . cmd-mine) ("wallet" . cmd-wallet-group) ("balance" . cmd-balance)
                          ("send" . cmd-send) ("bump-fee" . cmd-bump-fee)
                          ("multisig" . cmd-multisig-group))))))

(defun cmd-wallet-group (args) (cmd-wallet args))

(defun cmd-multisig-group (args) (cmd-multisig args))

(defun main (args)
  "Run the scruple command line on ARGS and exit like the reference."
  (handler-case (progn (run args) (finish-output) (sb-ext:exit :code 0))
    (cli-error (e)
      (finish-output)
      (format *error-output* "error: ~a~%" (cli-error-text e))
      (when (cli-error-usage e)
        (format *error-output* "~%Usage: ~a~%" (cli-error-usage e)))
      (when (cli-error-clap e)
        (format *error-output* "~%For more information, try '--help'.~%"))
      (finish-output *error-output*)
      (sb-ext:exit :code (cli-error-code e) :abort t))))
