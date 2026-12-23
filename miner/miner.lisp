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
  (:export #:mine #:verify-chain #:*rpc-port* #:*data-dir*
           #:numa-nodes #:numa-node-cpus #:allowed-cpus #:set-cpu-affinity))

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

;;; --- NUMA placement -----------------------------------------------------------
;;; One miner process per NUMA node: its Dataset, scratchpads and threads all on
;;; that node.  The process is bound to the node's CPUs before anything is
;;; allocated, so the Dataset fill threads (which inherit the binding) first-touch
;;; its pages there; each worker then pins itself to one CPU.  CPUs come from the
;;; process's allowed set (a container's cpuset can be any subset), ordered one per
;;; physical core first, SMT siblings after.

(defconstant +cpu-set-words+ 16)        ; cpu_set_t: 1024 bits

(defun %parse-cpulist (s)
  "\"0-3,8,10-11\" -> (0 1 2 3 8 10 11)."
  (loop for part in (uiop:split-string (string-trim '(#\Space #\Newline) s) :separator ",")
        unless (string= part "")
          append (let ((dash (position #\- part)))
                   (if dash
                       (loop for c from (parse-integer part :end dash)
                               to (parse-integer part :start (1+ dash))
                             collect c)
                       (list (parse-integer part))))))

(defun %file-string (path)
  (with-open-file (s path) (read-line s nil "")))

(defun allowed-cpus ()
  "The CPUs this thread may run on (sched_getaffinity), ascending."
  (sb-alien:with-alien ((mask (array (sb-alien:unsigned 64) #.+cpu-set-words+)))
    (dotimes (i +cpu-set-words+) (setf (sb-alien:deref mask i) 0))
    (unless (zerop (sb-alien:alien-funcall
                    (sb-alien:extern-alien "sched_getaffinity"
                                           (function sb-alien:int sb-alien:int sb-alien:unsigned-long
                                                     (* (array (sb-alien:unsigned 64) #.+cpu-set-words+))))
                    0 (* 8 +cpu-set-words+) (sb-alien:addr mask)))
      (error "sched_getaffinity failed"))
    (loop for c below (* 64 +cpu-set-words+)
          when (logbitp (mod c 64) (sb-alien:deref mask (floor c 64))) collect c)))

(defun set-cpu-affinity (cpus)
  "Bind the calling thread to CPUS (threads it creates inherit the binding)."
  (sb-alien:with-alien ((mask (array (sb-alien:unsigned 64) #.+cpu-set-words+)))
    (dotimes (i +cpu-set-words+) (setf (sb-alien:deref mask i) 0))
    (dolist (c cpus)
      (setf (sb-alien:deref mask (floor c 64))
            (logior (sb-alien:deref mask (floor c 64)) (ash 1 (mod c 64)))))
    (unless (zerop (sb-alien:alien-funcall
                    (sb-alien:extern-alien "sched_setaffinity"
                                           (function sb-alien:int sb-alien:int sb-alien:unsigned-long
                                                     (* (array (sb-alien:unsigned 64) #.+cpu-set-words+))))
                    0 (* 8 +cpu-set-words+) (sb-alien:addr mask)))
      (error "sched_setaffinity to ~a failed" cpus))))

(defun numa-node-cpus (node &key pairs-first)
  "NODE's CPUs that this process may use: one per physical core first (ascending),
then their SMT siblings.  With PAIRS-FIRST, both threads of every core that has
both in the allowed set come first (sibling next to sibling), then the cores
with only one."
  (let* ((allowed (allowed-cpus))
         (cpus (remove-if-not (lambda (c) (member c allowed))
                              (%parse-cpulist (%file-string
                                               (format nil "/sys/devices/system/node/node~d/cpulist" node)))))
         (seen (make-hash-table :test 'equal)))
    (flet ((core (c) (let ((d (format nil "/sys/devices/system/cpu/cpu~d/topology/" c)))
                       (cons (%file-string (concatenate 'string d "physical_package_id"))
                             (%file-string (concatenate 'string d "core_id"))))))
      (if pairs-first
          (let ((by-core (make-hash-table :test 'equal)) (order '()))
            (dolist (c cpus)
              (let ((k (core c)))
                (unless (gethash k by-core) (push k order))
                (push c (gethash k by-core))))
            (let ((groups (mapcar (lambda (k) (sort (copy-list (gethash k by-core)) #'<))
                                  (nreverse order))))
              (append (loop for g in groups when (cdr g) append g)
                      (loop for g in groups unless (cdr g) append g))))
          (let ((ranked (loop for c in cpus
                              collect (let ((k (core c)))
                                        (prog1 (cons (gethash k seen 0) c) (incf (gethash k seen 0)))))))
            (mapcar #'cdr (stable-sort ranked #'< :key #'car)))))))

(defun numa-nodes ()
  "Node numbers that have CPUs this process may use."
  (loop for n in (%parse-cpulist (%file-string "/sys/devices/system/node/online"))
        when (numa-node-cpus n) collect n))

;;; --- the miner ---------------------------------------------------------------

(defun log* (fmt &rest args)
  (multiple-value-bind (s m h) (get-decoded-time)
    (format t "~&[~2,'0d:~2,'0d:~2,'0d] ~?~%" h m s fmt args)
    (finish-output)))

(defparameter *scruple-bin* "/home/claude/scruple-mining/bin/scruple")

(defun next-payout-address (wallet &key (attempts 8))
  "Derive WALLET's next receive address with `scruple wallet new`, the same
rotation the Rust miner does after each block.  Reads SCRUPLE_PASSPHRASE from
the environment (inherited by the child process).  The wallet's lock is
exclusive and non-blocking, so with one miner process per NUMA node two
derivations can collide: retry a few times, backing off."
  (loop for k from 1
        do (handler-case (return (%next-payout-address wallet))
             (error (e)
               (when (>= k attempts) (error e))
               (sleep (+ 1 (random 2.0) k))))))

(defun %next-payout-address (wallet)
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

(defun %read-active (path threads)
  "The worker count in the file PATH, clamped to 0..THREADS; THREADS when PATH is
NIL, missing or unreadable."
  (or (and path
           (ignore-errors
            (with-open-file (s path :if-does-not-exist nil)
              (and s (let ((n (parse-integer (or (read-line s nil) "") :junk-allowed t)))
                       (and n (max 0 (min threads n))))))))
      threads))

(defun mine (&key address wallet (threads 64) numa-node cpus (pin t) pairs-first thread-stats
                  (nonce-lane (or numa-node 0)) active-file
                  (poll-seconds 2) (refresh-seconds 30) (stats-seconds 30))
  "Mine Scruple with THREADS native RandomX workers until interrupted.  Pays
ADDRESS for the first block; if WALLET (a wallet file path) is given, pays a
fresh derived address after each accepted block.

NUMA-NODE (or an explicit CPUS list) places the miner: the process is bound to
those CPUs before the Dataset is built, and worker K is pinned to the K-th CPU
(wrapping when THREADS exceeds them), or with PIN nil left to the scheduler
within that set.  PAIRS-FIRST orders the node's CPUs so both hyperthreads of
cores that have both come first.  THREAD-STATS adds each worker's CPU and H/s to
the stats line.  Run one process per node.  ACTIVE-FILE, if given, is read every
poll for how many of the THREADS workers should hash (the rest sleep), so a
governor can follow memory temperature without restarts.  NONCE-LANE
(0-255, default the node) keeps processes on disjoint nonces: thread K of lane L
starts at the template nonce + (256L + K) * 2^48."
  (assert address () "need a payout address")
  (assert (<= 1 threads 256) () "THREADS must be 1-256")
  (assert (<= 0 nonce-lane 255) () "NONCE-LANE must be 0-255")
  (let ((cpus (or cpus (and numa-node (numa-node-cpus numa-node :pairs-first pairs-first)))))
    (when (and numa-node (null cpus)) (error "no usable CPUs on NUMA node ~d" numa-node))
    ;; pinned: only the CPUs the workers use, so the process stays off the rest
    (when (and cpus pin) (setf cpus (subseq cpus 0 (min threads (length cpus)))))
    (when cpus (set-cpu-affinity cpus))
    (%mine address wallet threads cpus pin thread-stats nonce-lane active-file
           poll-seconds refresh-seconds stats-seconds)))

(defun %mine (address wallet threads cpus pin thread-stats nonce-lane active-file
              poll-seconds refresh-seconds stats-seconds)
  (let* ((job (fetch-job address 0))
         (seed nil) (cache nil) (dataset nil)
         (lock (sb-thread:make-mutex :name "apothecary solutions"))
         (solutions '())
         (counts (make-array threads :element-type 'fixnum :initial-element 0))
         (last-counts (make-array threads :element-type 'fixnum :initial-element 0))
         (generation 0)                 ; bumped to stop workers (new dataset)
         (active (%read-active active-file threads)) ; workers below this index hash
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
                                  ;; pin before MAKE-JIT-VM: its scratchpad is first-touched here
                                  (when (and cpus pin) (set-cpu-affinity (list (nth (mod k (length cpus)) cpus))))
                                  (let ((vm (make-jit-vm c ds))
                                        (input (octets +header-bytes+))
                                        (my-job nil)
                                        (nonce 0))
                                    (declare (type u64 nonce))
                                    (loop while (= gen generation)
                                          do (if (>= k active)
                                                 (sleep 0.5)   ; parked by ACTIVE-FILE
                                                 (let ((j job))
                                                   (unless (eq j my-job)
                                                     (setf my-job j)
                                                     (replace input (job-header j))
                                                     ;; disjoint nonce ranges per thread and lane
                                                     (setf nonce (ldb (byte 64 0)
                                                                      (+ (load64 input +nonce-offset+)
                                                                         (ash (+ (* 256 nonce-lane) k) 48)))))
                                                   (store64 input +nonce-offset+ nonce)
                                                   (let ((h (jit-hash-octets vm input +header-bytes+)))
                                                     (when (meets-target-p h (job-target my-job))
                                                       (sb-thread:with-mutex (lock)
                                                         (push (cons my-job nonce) solutions))))
                                                   (incf (aref counts k))
                                                   (setf nonce (ldb (byte 64 0) (1+ nonce))))))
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
      (log* "apothecary miner: ~d threads~@[ on CPUs ~a~]~:[~; (one per CPU)~], nonce lane ~d, payout ~a"
            threads cpus (and cpus pin) nonce-lane address)
      (when (< active threads) (log* "active threads: ~d of ~d" active threads))
      (ensure-seed (job-seed job))
      (let ((last-refresh (get-universal-time))
            (last-stats (get-internal-real-time))
            (last-count 0))
        (unwind-protect
             (loop
               (sleep poll-seconds)
               (let ((a (%read-active active-file threads)))
                 (unless (= a active)
                   (log* "active threads: ~d of ~d" a threads)
                   (setf active a)))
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
                     (log* "height=~d  hashrate=~,1f H/s  total=~d  found=~d accepted=~d~@[  active=~d~]"
                           (job-height job)
                           (/ (- total last-count) (/ (- now last-stats) internal-time-units-per-second))
                           total found accepted (and active-file active))
                     (when thread-stats
                       (log* "per thread (cpu:H/s):~{ ~a~}"
                             (loop for k below threads
                                   collect (format nil "~@[~d:~]~,1f"
                                                   (and cpus pin (nth (mod k (length cpus)) cpus))
                                                   (/ (- (aref counts k) (aref last-counts k))
                                                      (/ (- now last-stats) internal-time-units-per-second))))))
                     (replace last-counts counts)
                     (setf last-stats now last-count total)))))
          (stop-workers))))))
