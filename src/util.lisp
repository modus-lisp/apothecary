;;;; Word-level helpers. Everything RandomX does is modulo 2^64 on
;;;; little-endian words; these macros keep that arithmetic unboxed in SBCL.

(in-package #:apothecary.randomx)

(deftype u8 () '(unsigned-byte 8))
(deftype u32 () '(unsigned-byte 32))
(deftype u64 () '(unsigned-byte 64))
(deftype s64 () '(signed-byte 64))
(deftype octets (&optional (n '*)) `(simple-array u8 (,n)))
(deftype words (&optional (n '*)) `(simple-array u64 (,n)))

(defconstant +m64+ #xFFFFFFFFFFFFFFFF)

(defmacro u64+ (&rest xs) `(ldb (byte 64 0) (+ ,@xs)))
(defmacro u64- (a b) `(ldb (byte 64 0) (- ,a ,b)))
(defmacro u64* (a b) `(ldb (byte 64 0) (* ,a ,b)))
(defmacro u64neg (a) `(ldb (byte 64 0) (- ,a)))

#+sbcl
(progn
  (defmacro rotr64 (x n)
    `(sb-rotate-byte:rotate-byte (- ,n) (byte 64 0) ,x))
  (defmacro rotl64 (x n)
    `(sb-rotate-byte:rotate-byte ,n (byte 64 0) ,x))

  (defmacro mulh (a b)
    "High 64 bits of the unsigned 128-bit product."
    `(sb-kernel:%multiply-high ,a ,b))

  (defmacro smulh (a b)
    "High 64 bits of the signed 128-bit product, returned as a u64 bit pattern."
    `(ldb (byte 64 0) (sb-kernel:%signed-multiply-high
                       (sb-c::mask-signed-field 64 ,a)
                       (sb-c::mask-signed-field 64 ,b))))

  (defmacro sext32 (x)
    "Sign-extend a 32-bit value to a u64 bit pattern."
    `(ldb (byte 64 0) (sb-c::mask-signed-field 32 ,x)))

  (defmacro defglobal* (name value)
    `(sb-ext:defglobal ,name ,value))

  (declaim (inline load64 store64 load32 store32))
  (defun load64 (v i)
    (declare (type octets v) (type fixnum i) (optimize speed (safety 0)))
    (sb-sys:with-pinned-objects (v)
      (sb-sys:sap-ref-64 (sb-sys:vector-sap v) i)))
  (defun store64 (v i x)
    (declare (type octets v) (type fixnum i) (type u64 x) (optimize speed (safety 0)))
    (sb-sys:with-pinned-objects (v)
      (setf (sb-sys:sap-ref-64 (sb-sys:vector-sap v) i) x)))
  (defun load32 (v i)
    (declare (type octets v) (type fixnum i) (optimize speed (safety 0)))
    (sb-sys:with-pinned-objects (v)
      (sb-sys:sap-ref-32 (sb-sys:vector-sap v) i)))
  (defun store32 (v i x)
    (declare (type octets v) (type fixnum i) (type u32 x) (optimize speed (safety 0)))
    (sb-sys:with-pinned-objects (v)
      (setf (sb-sys:sap-ref-32 (sb-sys:vector-sap v) i) x))))

;;; modus: the u64 intrinsics compile to single FP-register word ops inside its unboxed
;;; (unsigned-byte 64) trees; octet loads and stores are byte assembly (macros, so the
;;; trees see them whole).
#+modus
(progn
  (defmacro rotr64 (x n) `(modus-int::%u64-ror ,x ,n))
  (defmacro rotl64 (x n) `(modus-int::%u64-rol ,x ,n))
  (defmacro mulh (a b) `(modus-int::%u64-mulhi ,a ,b))
  (defmacro smulh (a b) `(modus-int::%u64-smulhi ,a ,b))
  (defmacro sext32 (x)
    `(ldb (byte 64 0) (- (logxor (the (unsigned-byte 32) ,x) #x80000000) #x80000000)))
  (defmacro defglobal* (name value)
    `(defparameter ,name ,value))
  (defmacro load64 (v i)
    (let ((vv (gensym "V")) (ii (gensym "I")))
      `(let ((,vv ,v) (,ii ,i))
         (declare (type octets ,vv) (type fixnum ,ii))
         (logior ,@(loop for k below 8
                         collect (if (zerop k)
                                     `(aref ,vv ,ii)
                                     `(ash (aref ,vv (+ ,ii ,k)) ,(* 8 k))))))))
  (defmacro load32 (v i)
    (let ((vv (gensym "V")) (ii (gensym "I")))
      `(let ((,vv ,v) (,ii ,i))
         (declare (type octets ,vv) (type fixnum ,ii))
         (logior (aref ,vv ,ii) (ash (aref ,vv (+ ,ii 1)) 8)
                 (ash (aref ,vv (+ ,ii 2)) 16) (ash (aref ,vv (+ ,ii 3)) 24)))))
  (defun store64 (v i x)
    (declare (type octets v) (type fixnum i) (type u64 x))
    (dotimes (k 8 x)
      (setf (aref v (+ i k)) (ldb (byte 8 (* 8 k)) x))))
  (defun store32 (v i x)
    (declare (type octets v) (type fixnum i) (type u32 x))
    (dotimes (k 4 x)
      (setf (aref v (+ i k)) (ldb (byte 8 (* 8 k)) x)))))

(defun sext32-value (x)
  "X, a 32-bit value, sign-extended to a u64 bit pattern (at macroexpansion time)."
  (ldb (byte 64 0) (- (logxor (ldb (byte 32 0) x) #x80000000) #x80000000)))

(defun octets (n) (make-array n :element-type 'u8 :initial-element 0))
(defun words (n) (make-array n :element-type 'u64 :initial-element 0))

(defun to-octets (x)
  (etypecase x
    (string (map 'octets #'char-code x))
    (vector (coerce x 'octets))))

(defun hex (v)
  (with-output-to-string (s)
    (loop for b across v do (format s "~(~2,'0x~)" b))))

(defun unhex (s)
  (let ((v (octets (floor (length s) 2))))
    (dotimes (i (length v) v)
      (setf (aref v i) (parse-integer s :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun words->octets (w &optional (start 0) (end (length w)))
  (let ((o (octets (* 8 (- end start)))))
    (loop for i from start below end
          do (store64 o (* 8 (- i start)) (aref w i)))
    o))

(defun octets->words (o)
  (let ((w (words (floor (length o) 8))))
    (dotimes (i (length w) w)
      (setf (aref w i) (load64 o (* 8 i))))))
