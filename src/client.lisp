;;;; The `scruple` command line on the CL node (the reference's main.rs): `node`,
;;;; `genesis`, `info`, and `mine` with an explicit reward address (synchronous RPC
;;;; `mine`, or the continuous get_block_template / submit_block solo miner of rpc.rs
;;;; run_continuous_miner).  The wallet commands (wallet, multisig, balance, send,
;;;; bump-fee, and mine without --to) need the wallet layer and SQIsign signing,
;;;; which apothecary does not have yet; they fail loudly.
;;;;
;;;; One deliberate difference: `node` listens only with an explicit --p2p (the
;;;; reference binds 0.0.0.0:<port> by default).

(defpackage #:apothecary.client
  (:use #:cl #:apothecary.consensus #:apothecary.chain #:apothecary.store #:apothecary.p2p)
  (:export #:main #:call-rpc #:json-pretty))

(in-package #:apothecary.client)

;;; --- errors and exit codes (clap usage errors exit 2, run() errors exit 1) ---------

(define-condition cli-error (error)
  ((text :initarg :text :reader cli-error-text)
   (code :initarg :code :initform 1 :reader cli-error-code))
  (:report (lambda (c s) (write-string (cli-error-text c) s))))

(defun fail (fmt &rest args)
  "run() returned Err: `error: <text>`, exit 1."
  (error 'cli-error :text (apply #'format nil fmt args) :code 1))

(defun usage-fail (fmt &rest args)
  "A clap parse error: exit 2."
  (error 'cli-error :text (apply #'format nil fmt args) :code 2))

(defun warn* (fmt &rest args)
  (format *error-output* "~&~?~%" fmt args)
  (finish-output *error-output*))

;;; --- argument parsing (clap-shaped) ---------------------------------------------

(defun parse-args (args flags)
  "FLAGS: list of (name kind &rest aliases), kind :value, :multi or :flag.
Returns an alist keyed by canonical name."
  (let ((opts '()))
    (loop while args
          do (let* ((a (pop args))
                    (eq (position #\= a))
                    (name (and (> (length a) 2) (string= "--" a :end2 2) (subseq a 2 eq)))
                    (spec (and name (find-if (lambda (f) (member name (cons (first f) (cddr f)) :test #'string=))
                                             flags))))
               (unless spec
                 (usage-fail "unexpected argument '~a' found" a))
               (let ((canon (first spec)))
                 (ecase (second spec)
                   (:flag (when eq (usage-fail "unexpected value for '--~a'" canon))
                    (push (cons canon t) opts))
                   ((:value :multi)
                    (let ((v (if eq (subseq a (1+ eq)) (or (pop args) (usage-fail "a value is required for '--~a <~:@(~a~)>' but none was supplied" canon canon)))))
                      (when (and (eq (second spec) :value) (assoc canon opts :test #'string=))
                        (usage-fail "the argument '--~a <~:@(~a~)>' cannot be used multiple times" canon canon))
                      (push (cons canon v) opts)))))))
    (nreverse opts)))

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
                                  (poll-interval 2) (stats-interval 5))
  "Mine until *STOP-REQUESTED* (or MAX-BLOCKS accepted blocks).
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
                                               reward-address (if became-tip "true" "false") blocks-found)))))))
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

(defun cmd-mine (args)
  (let* ((o (parse-args args +mine-flags+))
         (network (parse-network (opt o "network")))
         (blocks (let ((b (opt o "blocks"))) (and b (parse-uint b "--blocks <BLOCKS>"))))
         (threads (let ((x (opt o "threads"))) (if x (parse-uint x "--threads <THREADS>") 1)))
         (full-mem (and (opt o "full-mem") t))
         (to (opt o "to")))
    (when (and (opt o "pool") blocks)
      (usage-fail "the argument '--blocks <BLOCKS>' cannot be used with '--pool <POOL>'"))
    (when (opt o "pool")
      (fail "--pool mining is not supported by the CL node yet (needs the scruple-pool-v1 WebSocket client)"))
    (unless to
      (fail "mining to a wallet is not supported by the CL node yet (needs the wallet layer and SQIsign signing); pass --to <address>"))
    (let ((rpc (resolve-client-rpc-addr (opt o "rpc") network)))
      (multiple-value-bind (token cookie-path) (resolve-rpc-auth (opt o "cookie") (or (opt o "data-dir") "./data"))
        (parse-recipient-checked to (or network (rpc-detect-network rpc token)))
        (let ((thread-count (max 1 threads)))
          (if (opt o "continuous")
              (progn
                (install-stop-handlers)
                (multiple-value-bind (found hashes stale)
                    (run-continuous-miner :rpc rpc :cookie token :cookie-path cookie-path
                                          :reward-address to :threads thread-count :full-mem full-mem
                                          :max-blocks blocks)
                  (print-pretty (apothecary.rpc::obj "blocks_found" found "total_hashes" hashes
                                                     "stale_restarts" stale))))
              (let ((target-blocks (or blocks 1)))
                (warn* "[mine] requesting synchronous RPC mine (blocks=~d, threads=~d); tip: on mainnet/testnet prefer `scruple mine --continuous` for live H/s, 2s stale-tip cancellation, and Ctrl-C shutdown"
                       target-blocks thread-count)
                (print-pretty
                 (call-rpc! rpc "mine" (apothecary.rpc::obj "address" to "blocks" target-blocks
                                                            "threads" thread-count
                                                            "full_mem" (apothecary.rpc::jbool full-mem))
                            token :timeout nil)))))))))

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

;;; --- dispatch -------------------------------------------------------------------------

(defparameter +reference-version+ "0.0.6"
  "The reference release whose command line this one follows.")

(defparameter +unsupported+
  '(("wallet" . "wallet management") ("multisig" . "multisig vaults") ("balance" . "wallet balances")
    ("send" . "sending") ("bump-fee" . "fee bumping")))

(defparameter +usage+
  "Scruple (XSL / ℈) — minimalist post-quantum (SQIsign Round-3 + RandomX) UTXO cryptocurrency node

Usage: scruple <COMMAND>

Commands:
  wallet    Manage local SQIsign Round-3 HD & encrypted wallets
  multisig  Native M-of-N SQIsign multisig (`xsl2:`) address derivation & offline JSON cosigning
  node      Run a full validating node (redb storage + RandomX PoW + SQIsign + P2P + cookie-auth JSON-RPC)
  genesis   Inspect the deterministic Genesis block & RandomX Epoch-0 seed for a network
  info      Query live chain status from a running node
  mine      Mine RandomX blocks on a running node (multi-threaded, Light or 2 GB Full-Memory mode)
  balance   Show mature, immature, and pending outgoing balances for a wallet
  send      Build, sign (SQIsign Round-3), and broadcast a single or multi-recipient batch transaction
  bump-fee  Bump the fee of a stuck unconfirmed transaction via Ownership-Proven FSS-RBF (preserves all recipient outputs)
  help      Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
")

(defun run (args)
  (let ((cmd (first args)) (rest (rest args)))
    (cond ((or (null cmd) (member cmd '("help" "-h" "--help") :test #'string=))
           (write-string +usage+)
           (when (null cmd) (sb-ext:exit :code 2 :abort t)))
          ((member cmd '("-V" "--version") :test #'string=)
           (format t "scruple ~a (apothecary)~%" +reference-version+))
          ((string= cmd "node") (cmd-node rest))
          ((string= cmd "genesis") (cmd-genesis rest))
          ((string= cmd "info") (cmd-info rest))
          ((string= cmd "mine") (cmd-mine rest))
          ((assoc cmd +unsupported+ :test #'string=)
           (fail "~a is not supported by the CL node yet (needs the wallet layer and SQIsign signing)"
                 (cdr (assoc cmd +unsupported+ :test #'string=))))
          (t (usage-fail "unrecognized subcommand '~a'" cmd)))))

(defun main (args)
  "Run the scruple command line on ARGS and exit like the reference."
  (handler-case (progn (run args) (finish-output) (sb-ext:exit :code 0))
    (cli-error (e)
      (finish-output)
      (format *error-output* "~&error: ~a~%" (cli-error-text e))
      (finish-output *error-output*)
      (sb-ext:exit :code (cli-error-code e) :abort t))))
