;;;; The node's RandomX layer (src/engine.lisp): every hasher kind this build has
;;;; reproduces the official RandomX vectors, and the 2-seed engine behaves like
;;;; pow.rs's RandomXEngine.  With APOTHECARY_FULL=1 also builds the 2 GB Dataset and
;;;; checks native full mode against the interpreted VM.
;;;;   sbcl --dynamic-space-size 8GB --script test/engine.lisp

(require :asdf)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (push root asdf:*central-registry*)
  (push (merge-pathnames "../natrium/" root) asdf:*central-registry*))
(let ((*error-output* (make-broadcast-stream))) (asdf:load-system "apothecary"))
(in-package :apothecary.consensus)

(defvar *fails* 0)
(defmacro check (name form)
  `(let ((ok (ignore-errors ,form)))
     (format t "~&~:[FAIL~;ok  ~] ~a~%" ok ,name)
     (finish-output)
     (unless ok (incf *fails*))))

(defun octs (x) (apothecary.randomx::to-octets x))
(defun hx (o) (apothecary.randomx:hex o))

(defparameter *vectors*
  `(("test key 000" "This is a test" "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f")
    ("test key 000" "Lorem ipsum dolor sit amet" "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969")
    ("test key 001" "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua"
     "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc")
    ("test key 001" ,(apothecary.randomx:unhex "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416")
     "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1")))

(format t "~&native full ~a, native light ~a~%" +native-full+ +native-light+)

(defparameter *caches* (make-hash-table :test 'equal))
(defun cache-for (key)
  (or (gethash key *caches*)
      (setf (gethash key *caches*) (apothecary.randomx:make-cache key))))

;;; light hashers: interpreted always; native where the build has it
(dolist (native (if +native-light+ '(nil t) '(nil)))
  (loop for (key input expect) in *vectors* for i from 1
        do (let ((h (make-hasher (cache-for key) :native native)))
             (check (format nil "light ~(~a~) vector ~d" (hasher-kind h) i)
                    (string= (hx (hasher-hash h (octs input))) expect))
             (free-hasher h))))

;;; RandomXEngine: 2-seed LRU, MRU first, caches kept per seed, results fresh
(let ((e (make-rx-engine))
      (k0 (octs "test key 000")) (k1 (octs "test key 001")) (k2 (octs "test key 002")))
  (rx-engine-install e k0 (cache-for "test key 000"))
  (rx-engine-install e k1 (cache-for "test key 001"))
  (check "engine holds two seeds, MRU first"
         (equalp (rx-engine-seeds e) (list k1 k0)))
  (check "engine hashes a vector under seed 0"
         (string= (hx (rx-engine-hash e k0 (octs "This is a test")))
                  "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f"))
  (check "hashing promotes the seed" (equalp (rx-engine-seeds e) (list k0 k1)))
  (check "install of a held seed is a no-op"
         (null (rx-engine-install e k0 (cache-for "test key 000"))))
  (check "engine shares the cache it holds"
         (eq (rx-engine-cache e k1) (cache-for "test key 001")))
  (let ((a (rx-engine-hash e k1 (octs "Lorem ipsum dolor sit amet")))
        (b (rx-engine-hash e k1 (octs "This is a test"))))
    (check "engine results are fresh vectors" (not (equalp a b))))
  ;; a third seed evicts the least recently used (k0 after the k1 hashes)
  (rx-engine-hash e k2 (octs "x"))
  (check "third seed evicts the LRU" (equalp (rx-engine-seeds e) (list k2 k1)))
  (check "evicted seed's cache is gone" (null (rx-engine-cache e k0)))
  (check "re-validating the evicted seed rebuilds it"
         (string= (hx (rx-engine-hash e k0 (octs "This is a test")))
                  "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f"))
  (free-rx-engine e)
  (check "freed engine holds nothing" (null (rx-engine-seeds e))))

;;; RandomXMiner allocation state: one cache per seed across templates
(let* ((m (make-rx-miner)) (calls 0)
       (mk (lambda (seed) (incf calls) (cache-for (map 'string #'code-char seed))))
       (k0 (octs "test key 000")) (k1 (octs "test key 001")))
  (rx-miner-ensure-seed m k0 :make-cache mk)
  (rx-miner-ensure-seed m k0 :make-cache mk)
  (check "miner keeps its cache across templates of a seed"
         (and (= calls 1) (eq (rx-miner-cache m) (cache-for "test key 000"))))
  (check "light miner builds no Dataset" (null (rx-miner-dataset m)))
  (rx-miner-ensure-seed m k1 :make-cache mk)
  (check "a new seed replaces the cache"
         (and (= calls 2) (eq (rx-miner-cache m) (cache-for "test key 001"))))
  (free-rx-miner m)
  (check "freed miner holds nothing" (null (rx-miner-cache m))))

;;; full mode (2 GB, opt-in)
(when (equal (sb-posix:getenv "APOTHECARY_FULL") "1")
  (let* ((cache (cache-for "test key 000"))
         (t0 (get-internal-real-time))
         (ds (apothecary.randomx:make-dataset cache :threads 32)))
    (format t "~&dataset built in ~,1fs~%" (/ (- (get-internal-real-time) t0) internal-time-units-per-second))
    (let ((full (make-hasher cache :dataset ds)))
      (format t "~&full hasher: ~a~%" (hasher-kind full))
      (loop for (key input expect) in *vectors* for i from 1
            when (string= key "test key 000")
              do (check (format nil "full ~(~a~) vector ~d" (hasher-kind full) i)
                        (string= (hx (hasher-hash full (octs input))) expect)))
      ;; random headers: native full == interpreted light
      (let ((light (make-hasher cache :native nil))
            (rs (sb-ext:seed-random-state 7)))
        (check "full == light on 16 random 85-byte headers"
               (loop repeat 16
                     always (let ((hd (make-array 85 :element-type '(unsigned-byte 8))))
                              (dotimes (i 85) (setf (aref hd i) (random 256 rs)))
                              (equalp (copy-seq (hasher-hash full hd)) (hasher-hash light hd))))))
      (let ((n 200) (hd (make-array 85 :element-type '(unsigned-byte 8) :initial-element 1))
            (t1 (get-internal-real-time)))
        (dotimes (i n) (setf (aref hd 77) (ldb (byte 8 0) i)) (hasher-hash full hd))
        (format t "~&full mode: ~,1f H/s on one thread~%"
                (/ n (/ (max 1 (- (get-internal-real-time) t1)) internal-time-units-per-second))))
      (free-hasher full))
    (apothecary.randomx:dataset-free ds))
  (let ((m (make-rx-miner :full-mem t)) (k0 (octs "test key 000")))
    (rx-miner-ensure-seed m k0 :make-cache (lambda (s) (declare (ignore s)) (cache-for "test key 000")) :threads 32)
    (let ((ds (rx-miner-dataset m)))
      (rx-miner-ensure-seed m k0 :make-cache (lambda (s) (error "rebuilt ~a" s)) :threads 32)
      (check "full miner keeps its Dataset across templates of a seed"
             (and ds (eq ds (rx-miner-dataset m)))))
    (free-rx-miner m)
    (check "freed full miner released its Dataset" (null (rx-miner-dataset m)))))

(format t "~&~:[~d FAILED~;all passed~]~%" (zerop *fails*) *fails*)
(sb-ext:exit :code (if (zerop *fails*) 0 1))
