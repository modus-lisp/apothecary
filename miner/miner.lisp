;;;; Solo miner for Scruple (XSL) on top of apothecary's native RandomX.
;;;;
;;;; Talks to a local Scruple node over its JSON-RPC (cookie auth), the same
;;;; get_block_template / submit_block interface as `scruple mine`.
;;;; Scruple's proof of work: RandomX(key = seed_hash, data = 85-byte header),
;;;; nonce = little-endian u64 at header offset 77, success when the hash read
;;;; big-endian is <= the compact target.

(defpackage #:apothecary.miner
  (:use #:cl #:apothecary.randomx)
  (:import-from #:apothecary.randomx
                #:octets #:words #:u64 #:store64 #:load64 #:to-octets
                #:make-jit-vm #:jit-vm-free #:jit-hash-octets #:make-cache #:make-dataset #:dataset-free)
  (:export #:mine #:verify-chain #:*rpc-port* #:*data-dir*))

(in-package #:apothecary.miner)

(defparameter *rpc-host* #(127 0 0 1))
(defparameter *rpc-port* 18332)
(defparameter *data-dir* #p"/home/claude/scruple-mining/mainnet-data/")
(defconstant +header-bytes+ 85)
(defconstant +nonce-offset+ 77)

;;; --- JSON-RPC over plain HTTP/1.1 ------------------------------------------

(defun cookie ()
  (with-open-file (s (merge-pathnames ".cookie" *data-dir*))
    (string-trim '(#\Space #\Newline #\Return) (read-line s))))

(defun http-post (body)
  (let ((sock (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (progn
           (sb-bsd-sockets:socket-connect sock *rpc-host* *rpc-port*)
           (let ((s (sb-bsd-sockets:socket-make-stream sock :input t :output t
                                                            :element-type :default
                                                            :external-format :utf-8)))
             (format s "POST / HTTP/1.1~c~cHost: 127.0.0.1~c~cX-Scruple-Cookie: ~a~c~cContent-Type: application/json~c~cContent-Length: ~d~c~cConnection: close~c~c~c~c~a"
                     #\Return #\Newline #\Return #\Newline (cookie) #\Return #\Newline
                     #\Return #\Newline (length (sb-ext:string-to-octets body :external-format :utf-8))
                     #\Return #\Newline #\Return #\Newline #\Return #\Newline body)
             (finish-output s)
             (let ((text (with-output-to-string (o)
                           (loop for line = (read-line s nil) while line do (write-line line o)))))
               (let ((p (search (format nil "~c~c~c~c" #\Return #\Newline #\Return #\Newline) text)))
                 (if p (subseq text (+ p 4)) text)))))
      (sb-bsd-sockets:socket-close sock))))

(defun json-field (json key)
  "Value of KEY in a flat JSON object: a string, or an integer.  Minimal on purpose."
  (let* ((k (format nil "\"~a\":" key))
         (p (search k json)))
    (when p
      (let ((i (+ p (length k))))
        (loop while (member (char json i) '(#\Space #\Tab)) do (incf i))
        (if (char= (char json i) #\")
            (subseq json (1+ i) (position #\" json :start (1+ i)))
            (parse-integer json :start i :junk-allowed t))))))

(defun rpc (method params-json)
  (let ((resp (http-post (format nil "{\"method\":\"~a\",\"params\":~a}" method params-json))))
    (unless (search "\"ok\":true" resp)
      (error "RPC ~a failed: ~a" method (subseq resp 0 (min 300 (length resp)))))
    resp))

;;; --- target ----------------------------------------------------------------

(defun bits->target (bits)
  "Scruple's compact target -> integer (as in pow.rs bits_to_target)."
  (let ((exp (ash bits -24)) (mant (logand bits #xffffff)))
    (assert (and (<= 1 exp 32) (plusp mant) (not (logbitp 23 mant))))
    (if (>= exp 3)
        (ash mant (* 8 (- exp 3)))
        (ash mant (- (* 8 (- 3 exp)))))))

(defun target-words (target)
  "Big-endian 64-bit limbs, most significant first."
  (let ((w (make-array 4 :element-type 'u64)))
    (dotimes (i 4 w)
      (setf (aref w i) (ldb (byte 64 (* 64 (- 3 i))) target)))))

(declaim (inline be64))
(defun be64 (o i)
  (declare (type octets o) (type fixnum i))
  (let ((x (load64 o i)))
    (declare (type u64 x))
    ;; byte-swap
    (logior (ash (ldb (byte 8 0) x) 56) (ash (ldb (byte 8 8) x) 48)
            (ash (ldb (byte 8 16) x) 40) (ash (ldb (byte 8 24) x) 32)
            (ash (ldb (byte 8 32) x) 24) (ash (ldb (byte 8 40) x) 16)
            (ash (ldb (byte 8 48) x) 8) (ldb (byte 8 56) x))))

(defun meets-target-p (hash tw)
  "HASH (32 octets) read big-endian <= target limbs TW."
  (declare (type octets hash) (type (simple-array u64 (4)) tw) (optimize speed))
  (dotimes (i 4 t)
    (let ((h (be64 hash (* 8 i))) (g (aref tw i)))
      (cond ((< h g) (return t))
            ((> h g) (return nil))))))

;;; --- jobs ------------------------------------------------------------------

(defstruct job
  id height seed target-bits
  (header nil :type octets)
  (block nil :type octets)
  (target nil))

(defun fetch-job (address id)
  (let* ((r (rpc "get_block_template" (format nil "{\"address\":\"~a\"}" address)))
         (bits (json-field r "target_bits_u32")))
    (make-job :id id :height (json-field r "height")
              :seed (unhex (json-field r "seed_hash"))
              :target-bits bits
              :header (unhex (json-field r "header_hex"))
              :block (unhex (json-field r "block_hex"))
              :target (target-words (bits->target bits)))))

(defun submit (job nonce)
  (let ((block (copy-seq (job-block job))))
    (store64 block +nonce-offset+ nonce)
    (rpc "submit_block" (format nil "{\"block_hex\":\"~a\"}" (hex block)))))

;;; --- verification against the live chain ------------------------------------

(defun verify-chain (heights &key (seed nil))
  "Check that real blocks' headers hash under their own target with apothecary
(light mode, so no 2 GiB dataset is needed).  Uses the current template seed
unless SEED is given, which is right while all HEIGHTS share an epoch."
  (let* ((seed (or seed (error "verify-chain needs :seed")))
         (cache (make-cache seed))
         (vm (apothecary.randomx::make-vm cache)))
    (loop for h in heights
          collect (let* ((r (rpc "get_block" (format nil "{\"height\":~d}" h)))
                         (raw (unhex (json-field r "raw_hex")))
                         (header (subseq raw 0 +header-bytes+))
                         (bits (parse-integer (json-field r "target_bits") :start 2 :radix 16))
                         (hash (apothecary.randomx::vm-hash vm header)))
                    (list h (meets-target-p hash (target-words (bits->target bits))) (hex hash))))))

;;; --- the miner ---------------------------------------------------------------

(defun log* (fmt &rest args)
  (multiple-value-bind (s m h) (get-decoded-time)
    (format t "~&[~2,'0d:~2,'0d:~2,'0d] ~?~%" h m s fmt args)
    (finish-output)))

(defparameter *scruple-bin* "/home/claude/scruple-mining/bin/scruple")

(defun next-payout-address (wallet)
  "Derive WALLET's next receive address with `scruple wallet new`, the same
rotation the Rust miner does after each block.  Reads SCRUPLE_PASSPHRASE from
the environment (inherited by the child process)."
  (let* ((out (with-output-to-string (s)
                (let ((p (sb-ext:run-program *scruple-bin*
                                             (list "wallet" "new" "--wallet" wallet)
                                             :output s :error nil :search nil :wait t)))
                  (unless (eql 0 (sb-ext:process-exit-code p))
                    (error "scruple wallet new exited ~a" (sb-ext:process-exit-code p))))))
         (start (or (search "xsl1:" out) (error "no address in wallet new output")))
         (end (or (position-if (lambda (c) (member c '(#\Space #\Newline #\Return #\Tab)))
                               out :start start)
                  (length out)))
         (addr (subseq out start end)))
    (unless (= (length addr) 69) (error "unexpected address ~s" addr))
    addr))

(defun mine (&key address wallet (threads 64) (poll-seconds 2) (refresh-seconds 30) (stats-seconds 30))
  "Mine Scruple with THREADS native RandomX workers until interrupted.  Pays
ADDRESS for the first block; if WALLET (a wallet file path) is given, pays a
fresh derived address after each accepted block."
  (assert address () "need a payout address")
  (let* ((job (fetch-job address 0))
         (seed nil) (cache nil) (dataset nil)
         (lock (sb-thread:make-mutex :name "apothecary solutions"))
         (solutions '())
         (counts (make-array threads :element-type 'fixnum :initial-element 0))
         (generation 0)                 ; bumped to stop workers (new dataset)
         (workers '())
         (found 0) (accepted 0))
    (labels ((start-workers ()
               (let ((gen generation) (ds dataset) (c cache))
                 (setf workers
                       (loop for k below threads
                             collect
                             (let ((k k))
                               (sb-thread:make-thread
                                (lambda ()
                                  (let ((vm (make-jit-vm c ds))
                                        (input (octets +header-bytes+))
                                        (my-job nil)
                                        (nonce 0))
                                    (declare (type u64 nonce))
                                    (loop while (= gen generation)
                                          do (let ((j job))
                                               (unless (eq j my-job)
                                                 (setf my-job j)
                                                 (replace input (job-header j))
                                                 ;; disjoint nonce ranges per thread
                                                 (setf nonce (ldb (byte 64 0)
                                                                  (+ (load64 input +nonce-offset+)
                                                                     (ash k 48))))))
                                             (store64 input +nonce-offset+ nonce)
                                             (let ((h (jit-hash-octets vm input +header-bytes+)))
                                               (when (meets-target-p h (job-target my-job))
                                                 (sb-thread:with-mutex (lock)
                                                   (push (cons my-job nonce) solutions))))
                                             (incf (aref counts k))
                                             (setf nonce (ldb (byte 64 0) (1+ nonce))))
                                    (jit-vm-free vm)))
                                :name (format nil "apothecary miner ~d" k)))))))
             (stop-workers ()
               (incf generation)
               (mapc #'sb-thread:join-thread workers)
               (setf workers '()))
             (ensure-seed (s)
               (unless (equalp s seed)
                 (when workers (stop-workers))
                 (when dataset (dataset-free dataset))
                 (log* "new RandomX seed ~a: building cache and dataset" (hex s))
                 (let ((t0 (get-internal-real-time)))
                   (setf cache (make-cache s)
                         dataset (make-dataset cache :threads threads)
                         seed s)
                   (log* "dataset ready in ~,1fs" (/ (- (get-internal-real-time) t0)
                                                     internal-time-units-per-second)))
                 (start-workers))))
      (log* "apothecary miner: ~d threads, payout ~a" threads address)
      (ensure-seed (job-seed job))
      (let ((last-refresh (get-universal-time))
            (last-stats (get-internal-real-time))
            (last-count 0))
        (unwind-protect
             (loop
               (sleep poll-seconds)
               ;; submit solutions: at most one per template, then refetch at once
               (let ((sols (sb-thread:with-mutex (lock) (prog1 solutions (setf solutions '()))))
                     (submitted-for nil))
                 (dolist (s (reverse sols))
                   (let ((j (car s)))
                     (unless (or (eq j submitted-for) (/= (job-id j) (job-id job)))
                       (setf submitted-for j)
                       (incf found)
                       (handler-case
                           (let ((r (submit j (cdr s))))
                             (incf accepted)
                             (log* "BLOCK FOUND at height ~d (nonce ~d): accepted, became_tip=~a"
                                   (job-height j) (cdr s)
                                   (if (search "\"became_tip\":true" r) "true" "false"))
                             (when wallet
                               (handler-case
                                   (progn (setf address (next-payout-address wallet))
                                          (log* "next block pays fresh address ~a" address))
                                 (error (e)
                                   (log* "address rotation failed, still paying ~a: ~a"
                                         address e)))))
                         (error (e) (log* "submit failed: ~a" e))))))
                 (when submitted-for (setf last-refresh 0)))
               ;; new tip, or periodic refresh
               (handler-case
                   (let ((next (fetch-job address (1+ (job-id job)))))
                     (when (or (/= (job-height next) (job-height job))
                               (> (- (get-universal-time) last-refresh) refresh-seconds))
                       (setf (job-id next) (1+ (job-id job)))
                       (when (/= (job-height next) (job-height job))
                         (log* "new tip: mining height ~d" (job-height next)))
                       (ensure-seed (job-seed next))
                       (setf job next last-refresh (get-universal-time))))
                 (error (e) (log* "template fetch failed: ~a" e)))
               ;; stats
               (let ((now (get-internal-real-time)))
                 (when (> (- now last-stats) (* stats-seconds internal-time-units-per-second))
                   (let ((total (reduce #'+ counts)))
                     (log* "height=~d  hashrate=~,1f H/s  total=~d  found=~d accepted=~d"
                           (job-height job)
                           (/ (- total last-count) (/ (- now last-stats) internal-time-units-per-second))
                           total found accepted)
                     (setf last-stats now last-count total)))))
          (stop-workers))))))
