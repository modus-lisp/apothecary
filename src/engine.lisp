;;;; RandomX for the node, on the fastest path this build has.
;;;;
;;;; HASHER: one RandomX VM.  Full mode (with a Dataset) runs on the native JIT
;;;; wherever apothecary has one (jit-x86-64 on SBCL x86-64, jit-a64-vm on SBCL
;;;; arm64, jit-modus on modus x86-64); light mode runs on the native JIT where it
;;;; has a light mode (SBCL arm64) and on the interpreted VM elsewhere.
;;;;
;;;; RX-ENGINE: pow.rs's RandomXEngine, the validating node's light-mode hasher -- a
;;;; 2-seed LRU of hashers, so validating a fork across an epoch boundary never
;;;; rebuilds a cache (~256 MB and seconds of Argon2 per seed).

(in-package #:apothecary.consensus)

(export '(+native-full+ +native-light+
          hasher hasher-kind hasher-cache make-hasher hasher-hash free-hasher
          rx-engine make-rx-engine rx-engine-hash rx-engine-cache rx-engine-seeds
          rx-engine-install free-rx-engine
          rx-miner make-rx-miner rx-miner-ensure-seed rx-miner-cache rx-miner-dataset
          rx-miner-full-mem free-rx-miner rx-miner-mine make-hash-counter hash-count
          target-octets hash<=target-p))

(defconstant +native-full+
  #+(or (and sbcl x86-64) (and sbcl arm64) (and modus x86-64)) t
  #-(or (and sbcl x86-64) (and sbcl arm64) (and modus x86-64)) nil
  "This build has a native (JIT) RandomX VM for full mode.")

(defconstant +native-light+
  #+(and sbcl arm64) t
  #-(and sbcl arm64) nil
  "This build has a native (JIT) RandomX VM for light mode.")

(defclass hasher ()
  ((kind :initarg :kind :reader hasher-kind
         :documentation ":native-full, :native-light, :interpreted-full or :interpreted")
   (cache :initarg :cache :reader hasher-cache)
   (vm :initarg :vm :accessor hasher-vm)))

(defmethod print-object ((h hasher) stream)
  (print-unreadable-object (h stream :type t :identity t)
    (princ (hasher-kind h) stream)))

(defun make-hasher (cache &key dataset (native t))
  "A RandomX hasher on CACHE: full mode when DATASET is given, else light mode.
Native when this build has a native VM for the mode and NATIVE is true."
  (flet ((make (kind vm) (make-instance 'hasher :kind kind :cache cache :vm vm)))
    (cond ((and dataset native +native-full+)
           (make :native-full (funcall 'apothecary.randomx::make-jit-vm cache dataset)))
          (dataset
           (make :interpreted-full (apothecary.randomx:make-vm cache dataset)))
          ((and native +native-light+)
           (make :native-light (funcall 'apothecary.randomx::make-jit-vm cache nil)))
          (t
           (make :interpreted (apothecary.randomx:make-vm cache))))))

(defun hasher-hash (hasher data)
  "RandomX hash (32 octets) of the octet vector DATA.  A native hasher returns its
own result buffer, overwritten by the next call: copy it to keep it."
  (let ((vm (hasher-vm hasher))
        (data (if (typep data 'apothecary.randomx::octets)
                  data
                  (coerce data 'apothecary.randomx::octets))))
    (case (hasher-kind hasher)
      ((:native-full :native-light)
       (funcall 'apothecary.randomx::jit-hash-octets vm data (length data)))
      (t (apothecary.randomx:vm-hash vm data)))))

(defun free-hasher (hasher)
  "Release HASHER's native memory (a no-op for the interpreted VM).  It must not
be used afterwards."
  (case (hasher-kind hasher)
    ((:native-full :native-light)
     (funcall 'apothecary.randomx::jit-vm-free (hasher-vm hasher))))
  (setf (hasher-vm hasher) nil)
  nil)

;;; --- RandomXEngine ------------------------------------------------------------

(defconstant +max-cached-randomx-vms+ 2)

(defclass rx-engine ()
  ((entries :initform '() :accessor rx-engine-entries
            :documentation "((seed . hasher) ...), most recently used first")
   (lock :initform (sb-thread:make-mutex :name "randomx engine") :reader rx-engine-lock)
   (native :initarg :native :initform t :reader rx-engine-native)))

(defun make-rx-engine (&key (native t))
  (make-instance 'rx-engine :native native))

(defun %engine-promote (engine entry)
  (setf (rx-engine-entries engine)
        (cons entry (remove entry (rx-engine-entries engine) :test #'eq))))

(defun %engine-add (engine seed cache)
  "Hold a hasher for SEED on CACHE as the most recently used entry, evicting (and
freeing) the least recently used past the limit.  Engine lock held."
  (let ((entry (cons (copy-seq seed) (make-hasher cache :native (rx-engine-native engine)))))
    (push entry (rx-engine-entries engine))
    (loop while (> (length (rx-engine-entries engine)) +max-cached-randomx-vms+)
          do (let ((old (car (last (rx-engine-entries engine)))))
               (setf (rx-engine-entries engine) (butlast (rx-engine-entries engine)))
               (free-hasher (cdr old))))
    entry))

(defun %engine-entry (engine seed)
  (find seed (rx-engine-entries engine) :key #'car :test #'equalp))

(defun rx-engine-hash (engine seed data)
  "RandomX hash (fresh 32 octets) of DATA under SEED, building SEED's cache when
the engine does not hold it."
  (sb-thread:with-recursive-lock ((rx-engine-lock engine))
    (let ((entry (or (%engine-entry engine seed)
                     (%engine-add engine seed (apothecary.randomx:make-cache seed)))))
      (%engine-promote engine entry)
      (copy-seq (hasher-hash (cdr entry) data)))))

(defun rx-engine-cache (engine seed)
  "The RandomX cache the engine holds for SEED, or NIL.  Read-only once built, so
mining threads may share it."
  (sb-thread:with-recursive-lock ((rx-engine-lock engine))
    (let ((entry (%engine-entry engine seed)))
      (and entry (hasher-cache (cdr entry))))))

(defun rx-engine-seeds (engine)
  (sb-thread:with-recursive-lock ((rx-engine-lock engine))
    (mapcar #'car (rx-engine-entries engine))))

(defun rx-engine-install (engine seed cache)
  "Hold CACHE (built by the caller, e.g. off the chain lock) for SEED, unless the
engine already has SEED.  Returns T when installed."
  (sb-thread:with-recursive-lock ((rx-engine-lock engine))
    (unless (%engine-entry engine seed)
      (%engine-add engine seed cache)
      t)))

(defun free-rx-engine (engine)
  (sb-thread:with-recursive-lock ((rx-engine-lock engine))
    (mapc (lambda (e) (free-hasher (cdr e))) (rx-engine-entries engine))
    (setf (rx-engine-entries engine) '())))

;;; --- RandomXMiner's allocation state ---------------------------------------------

(defclass rx-miner ()
  ((full-mem :initarg :full-mem :reader rx-miner-full-mem)
   (seed :initform nil :accessor rx-miner-seed)
   (cache :initform nil :accessor rx-miner-cache)
   (dataset :initform nil :accessor rx-miner-dataset)))

(defun make-rx-miner (&key full-mem)
  "pow.rs RandomXMiner: holds the active seed's cache (and, in full-memory mode, its
Dataset) so successive templates of one epoch share them across workers."
  (make-instance 'rx-miner :full-mem full-mem))

(defun rx-miner-ensure-seed (miner seed &key (make-cache #'apothecary.randomx:make-cache) (threads 1))
  "Make MINER ready for SEED: on a new seed drop the old Dataset first, then take a
cache from MAKE-CACHE (called with SEED) and, in full-memory mode, build the
Dataset with THREADS threads."
  (unless (and (rx-miner-cache miner) (equalp (rx-miner-seed miner) seed))
    (free-rx-miner miner)
    (setf (rx-miner-cache miner) (funcall make-cache seed)
          (rx-miner-seed miner) (copy-seq seed)))
  (when (and (rx-miner-full-mem miner) (null (rx-miner-dataset miner)))
    (setf (rx-miner-dataset miner)
          (apothecary.randomx:make-dataset (rx-miner-cache miner) :threads threads)))
  miner)

(defun free-rx-miner (miner)
  "Release MINER's Dataset and forget its seed (the cache is left to the GC: it
may be shared with the validating engine)."
  (when (rx-miner-dataset miner)
    (apothecary.randomx:dataset-free (rx-miner-dataset miner)))
  (setf (rx-miner-dataset miner) nil (rx-miner-cache miner) nil (rx-miner-seed miner) nil))

(defconstant +header-nonce-offset+ 77)

(defun target-octets (target)
  "TARGET (an integer) as 32 big-endian octets."
  (let ((o (make-array 32 :element-type '(unsigned-byte 8))))
    (dotimes (i 32 o) (setf (aref o i) (ldb (byte 8 (* 8 (- 31 i))) target)))))

(declaim (inline hash<=target-p))
(defun hash<=target-p (hash target)
  "HASH read big-endian <= TARGET, both 32 octets; conses nothing."
  (declare (type (simple-array (unsigned-byte 8) (*)) hash target))
  (dotimes (i 32 t)
    (let ((h (aref hash i)) (g (aref target i)))
      (cond ((< h g) (return t))
            ((> h g) (return nil))))))

(defun make-hash-counter ()
  "A live hash count shared by mining workers (read with HASH-COUNT)."
  (make-array 1 :element-type 'sb-ext:word :initial-element 0))

(defun hash-count (counter) (aref counter 0))

(defun rx-miner-mine (miner seed header target-bits threads cancel
                      &key (make-cache #'apothecary.randomx:make-cache) (counter (make-hash-counter))
                           (native-light t))
  "pow.rs RandomXMiner::mine_header: search nonces of the 85-octet HEADER (its nonce
field is the start) under SEED with THREADS workers -- worker I tries start+I,
start+I+THREADS, ... -- until one meets TARGET-BITS or (CAR CANCEL) becomes true.
Each hash bumps COUNTER.  (values nonce pow-hash) or NIL when cancelled."
  (let ((target (target-octets (bits->target target-bits))))
    (when (car cancel) (return-from rx-miner-mine nil))
    (rx-miner-ensure-seed miner seed :make-cache make-cache :threads threads)
    (let* ((cache (rx-miner-cache miner))
           (dataset (rx-miner-dataset miner))
           (native (or dataset native-light))
           (template (coerce header '(simple-array (unsigned-byte 8) (*))))
           (start (loop for i below 8 sum (ash (aref template (+ +header-nonce-offset+ i)) (* 8 i))))
           (found nil)
           (lock (sb-thread:make-mutex :name "randomx miner")))
      (flet ((worker (k)
               ;; allocation-free: a consing loop made the workers wait on
               ;; stop-the-world collections
               (let ((input (copy-seq template))
                     (nonce (ldb (byte 64 0) (+ start k)))
                     (step threads)
                     (hasher (make-hasher cache :dataset dataset :native native)))
                 (declare (type (unsigned-byte 64) nonce) (type fixnum step)
                          (type (simple-array (unsigned-byte 8) (*)) input))
                 (unwind-protect
                      (loop until (or found (car cancel))
                            do (dotimes (i 8)
                                 (setf (aref input (+ +header-nonce-offset+ i)) (ldb (byte 8 (* 8 i)) nonce)))
                               (let ((h (hasher-hash hasher input)))
                                 (sb-ext:atomic-incf (aref counter 0))
                                 (when (hash<=target-p h target)
                                   (let ((win (cons nonce (copy-seq h))))
                                     (sb-thread:with-mutex (lock) (unless found (setf found win))))
                                   (return)))
                               (setf nonce (logand (+ nonce step) #xFFFFFFFFFFFFFFFF)))
                   (free-hasher hasher)))))
        (if (= threads 1)
            (worker 0)
            (mapc #'sb-thread:join-thread
                  (loop for k below threads
                        collect (let ((k k))
                                  (sb-thread:make-thread (lambda () (worker k)) :name "randomx miner"))))))
      (and found (values (car found) (cdr found))))))
