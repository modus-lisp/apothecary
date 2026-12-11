;;;; Argon2d memory fill (RFC 9106), as RandomX uses it: one lane, the
;;;; finalizer omitted, the filled memory itself is the output.

(in-package #:apothecary.randomx)

(defconstant +argon-memory+ 262144)          ; 1 KiB blocks = 256 MiB
(defconstant +argon-iterations+ 3)
(defconstant +argon-block-words+ 128)
(defconstant +argon-sync-points+ 4)
(defparameter *argon-salt* (to-octets (format nil "RandomX~c" (code-char 3))))

(defun blake2b-long (out-len in)
  "Argon2's variable-length hash H'."
  (let ((pre (octets (+ 4 (length in)))))
    (store32 pre 0 out-len)
    (replace pre in :start1 4)
    (if (<= out-len 64)
        (blake2b out-len pre)
        (let ((out (octets out-len))
              (v (blake2b 64 pre))
              (pos 0))
          (loop while (> (- out-len pos) 64)
                do (replace out v :start1 pos :end2 32)
                   (incf pos 32)
                   (when (> (- out-len pos) 64)
                     (setf v (blake2b 64 v))))
          (replace out (blake2b (- out-len pos) v) :start1 pos)
          out))))

(defun argon2-initial-hash (password salt)
  (let ((buf (make-array 0 :element-type 'u8 :adjustable t :fill-pointer 0)))
    (flet ((le32 (x) (dotimes (i 4) (vector-push-extend (ldb (byte 8 (* 8 i)) x) buf)))
           (bytes (v) (loop for b across v do (vector-push-extend b buf))))
      (le32 1)                          ; lanes
      (le32 0)                          ; tag length (no output)
      (le32 +argon-memory+)
      (le32 +argon-iterations+)
      (le32 #x13)                       ; version
      (le32 0)                          ; type: Argon2d
      (le32 (length password)) (bytes password)
      (le32 (length salt)) (bytes salt)
      (le32 0)                          ; secret
      (le32 0))                         ; associated data
    (blake2b 64 (coerce buf 'octets))))

(defmacro %blamka (x y)
  `(u64+ ,x ,y (u64* 2 (u64* (ldb (byte 32 0) ,x) (ldb (byte 32 0) ,y)))))

(defmacro %argon-round (&rest v)
  "BLAKE2b round without message, BlaMka G, over 16 variables."
  (flet ((g (a b c d)
           `(setf ,a (%blamka ,a ,b) ,d (rotr64 (logxor ,d ,a) 32)
                  ,c (%blamka ,c ,d) ,b (rotr64 (logxor ,b ,c) 24)
                  ,a (%blamka ,a ,b) ,d (rotr64 (logxor ,d ,a) 16)
                  ,c (%blamka ,c ,d) ,b (rotr64 (logxor ,b ,c) 63))))
    (destructuring-bind (v0 v1 v2 v3 v4 v5 v6 v7 v8 v9 v10 v11 v12 v13 v14 v15) v
      `(progn ,(g v0 v4 v8 v12) ,(g v1 v5 v9 v13) ,(g v2 v6 v10 v14) ,(g v3 v7 v11 v15)
              ,(g v0 v5 v10 v15) ,(g v1 v6 v11 v12) ,(g v2 v7 v8 v13) ,(g v3 v4 v9 v14)))))

(defmacro %permute-in-place (z indices)
  "Load 16 words of Z at INDICES (forms), apply the round, store them back."
  (let ((vars (loop for i below 16 collect (gensym "V")))
        (idx (loop for i below 16 collect (gensym "I"))))
    `(let* (,@(mapcar #'list idx indices)
            ,@(mapcar (lambda (v i) `(,v (aref ,z ,i))) vars idx))
       (declare (type u64 ,@vars) (type fixnum ,@idx))
       (%argon-round ,@vars)
       ,@(mapcar (lambda (v i) `(setf (aref ,z ,i) ,v)) vars idx))))

(defun argon2-fill-block (mem prev ref next with-xor r z)
  "next = G(prev, ref) (xor old next when WITH-XOR); block indices are word offsets."
  (declare (type words mem r z) (type fixnum prev ref next)
           (optimize speed (safety 0)))
  (dotimes (i 128)
    (let ((x (logxor (aref mem (+ ref i)) (aref mem (+ prev i)))))
      (setf (aref r i) x (aref z i) x)))
  (dotimes (i 8)
    (let ((b (* 16 i)))
      (declare (type fixnum b))
      (%permute-in-place z #.(loop for k below 16 collect `(+ b ,k)))))
  (dotimes (i 8)
    (let ((b (* 2 i)))
      (declare (type fixnum b))
      (%permute-in-place z #.(loop for k below 8
                                   append `((+ b ,(* 16 k)) (+ b ,(1+ (* 16 k))))))))
  (if with-xor
      (dotimes (i 128)
        (setf (aref mem (+ next i))
              (logxor (aref mem (+ next i)) (aref z i) (aref r i))))
      (dotimes (i 128)
        (setf (aref mem (+ next i)) (logxor (aref z i) (aref r i))))))

(defun argon2-index-alpha (pass slice index pseudo-rand segment-length lane-length)
  (declare (type fixnum pass slice index segment-length lane-length) (type u32 pseudo-rand)
           (optimize speed (safety 0)))
  ;; single lane, so the reference block is always in our own lane
  (let* ((area (ldb (byte 32 0)
                    (if (zerop pass)
                        (if (zerop slice)
                            (1- index)
                            (+ (* slice segment-length) index -1))
                        (+ (- lane-length segment-length) index -1))))
         (rel (ash (* pseudo-rand pseudo-rand) -32))
         (rel (- area 1 (ash (* area rel) -32)))
         (start (if (or (zerop pass) (= slice (1- +argon-sync-points+)))
                    0
                    (* (1+ slice) segment-length))))
    (declare (type u64 area rel) (type fixnum start))
    (mod (+ start rel) lane-length)))

(defun argon2d-fill (password)
  "Fill and return the 256 MiB RandomX cache (as u64 words) for key PASSWORD."
  (let* ((mem (make-array (* +argon-memory+ 128) :element-type 'u64))
         (segment-length (floor +argon-memory+ +argon-sync-points+))
         (lane-length +argon-memory+)
         (h0 (argon2-initial-hash (to-octets password) *argon-salt*))
         (seed (octets 72))
         (r (words 128)) (z (words 128)))
    (declare (type words mem))
    (replace seed h0)
    (dotimes (b 2)
      (store32 seed 64 b)
      (store32 seed 68 0)
      (let ((blk (octets->words (blake2b-long 1024 seed))))
        (replace mem blk :start1 (* b 128))))
    (dotimes (pass +argon-iterations+)
      (dotimes (slice +argon-sync-points+)
        (let* ((start (if (and (zerop pass) (zerop slice)) 2 0))
               (curr (+ (* slice segment-length) start))
               (prev (if (zerop curr) (1- lane-length) (1- curr))))
          (declare (type fixnum start curr prev))
          (loop for index of-type fixnum from start below segment-length
                do (let* ((pseudo-rand (aref mem (* prev 128)))
                          (ref (argon2-index-alpha pass slice index
                                                   (ldb (byte 32 0) pseudo-rand)
                                                   segment-length lane-length)))
                     (argon2-fill-block mem (* prev 128) (* ref 128) (* curr 128)
                                        (plusp pass) r z)
                     (setf prev curr)
                     (incf curr))))))
    mem))
