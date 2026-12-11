;;;; Software AES rounds with x86 AESENC/AESDEC semantics, and the three
;;;; RandomX AES constructions (AesGenerator1R, AesGenerator4R, AesHash1R).
;;;;
;;;; A 128-bit column is four little-endian u32 words.  The 2 MiB scratchpad
;;;; is a vector of u64, so a column is two u64 words (lo, hi).

(in-package #:apothecary.randomx)

(deftype u32-table () '(simple-array u32 (2048)))

(eval-when (:compile-toplevel :load-toplevel :execute)
(defun %gf-mul (a b)
  (let ((p 0))
    (dotimes (i 8 p)
      (when (logbitp 0 b) (setf p (logxor p a)))
      (setf a (logand #xff (logxor (ash a 1) (if (logbitp 7 a) #x1b 0)))
            b (ash b -1)))))

(defun %aes-sbox ()
  (let ((s (make-array 256)) (inv (make-array 256)))
    (dotimes (x 256)
      ;; multiplicative inverse by brute force, then the affine map
      (let* ((y (if (zerop x) 0 (loop for c from 1 below 256
                                      when (= 1 (%gf-mul x c)) return c)))
             (b y))
        (dotimes (i 4)
          (setf y (logand #xff (logior (ash y 1) (ash y -7))))
          (setf b (logxor b y)))
        (setf b (logxor b #x63))
        (setf (aref s x) b (aref inv b) x)))
    (values s inv)))

(defun %rotl32 (x n) (logand #xffffffff (logior (ash x n) (ash x (- n 32))))))

(declaim (type u32-table +aes-tables+))
(defglobal* +aes-tables+
  ;; [0..1023] encryption tables Te0..Te3, [1024..2047] decryption Td0..Td3
  (multiple-value-bind (s inv) (%aes-sbox)
    (let ((tab (make-array 2048 :element-type 'u32)))
      (dotimes (x 256 tab)
        (let* ((a (aref s x))
               (te (logior (%gf-mul a 2) (ash a 8) (ash a 16) (ash (%gf-mul a 3) 24)))
               (b (aref inv x))
               (td (logior (%gf-mul b 14) (ash (%gf-mul b 9) 8)
                           (ash (%gf-mul b 13) 16) (ash (%gf-mul b 11) 24))))
          (dotimes (k 4)
            (setf (aref tab (+ (* 256 k) x)) (%rotl32 te (* 8 k))
                  (aref tab (+ 1024 (* 256 k) x)) (%rotl32 td (* 8 k)))))))))

(defmacro %tb (base k word shift)
  ;; %TAB: the table, bound to a local by %WITH-TABLES (a global is a
  ;; symbol-value read per lookup on some implementations)
  `(aref %tab (+ ,(+ base (* 256 k)) (ldb (byte 8 ,shift) ,word))))

(defmacro %with-tables (&body body)
  `(let ((%tab +aes-tables+))
     (declare (type u32-table %tab))
     ,@body))

(defmacro aesenc (s0 s1 s2 s3 k0 k1 k2 k3)
  "One AES encryption round; returns four column words."
  `(values (logxor (%tb 0 0 ,s0 0) (%tb 0 1 ,s1 8) (%tb 0 2 ,s2 16) (%tb 0 3 ,s3 24) ,k0)
           (logxor (%tb 0 0 ,s1 0) (%tb 0 1 ,s2 8) (%tb 0 2 ,s3 16) (%tb 0 3 ,s0 24) ,k1)
           (logxor (%tb 0 0 ,s2 0) (%tb 0 1 ,s3 8) (%tb 0 2 ,s0 16) (%tb 0 3 ,s1 24) ,k2)
           (logxor (%tb 0 0 ,s3 0) (%tb 0 1 ,s0 8) (%tb 0 2 ,s1 16) (%tb 0 3 ,s2 24) ,k3)))

(defmacro aesdec (s0 s1 s2 s3 k0 k1 k2 k3)
  "One AES decryption round; returns four column words."
  `(values (logxor (%tb 1024 0 ,s0 0) (%tb 1024 1 ,s3 8) (%tb 1024 2 ,s2 16) (%tb 1024 3 ,s1 24) ,k0)
           (logxor (%tb 1024 0 ,s1 0) (%tb 1024 1 ,s0 8) (%tb 1024 2 ,s3 16) (%tb 1024 3 ,s2 24) ,k1)
           (logxor (%tb 1024 0 ,s2 0) (%tb 1024 1 ,s1 8) (%tb 1024 2 ,s0 16) (%tb 1024 3 ,s3 24) ,k2)
           (logxor (%tb 1024 0 ,s3 0) (%tb 1024 1 ,s2 8) (%tb 1024 2 ,s1 16) (%tb 1024 3 ,s0 24) ,k3)))

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defun %key-words (hex)
    "16 bytes of hex (spec byte order) -> four little-endian u32 column words."
    (loop for i below 4
          collect (loop for j below 4
                        sum (ash (parse-integer hex :start (+ (* 8 i) (* 2 j))
                                                    :end (+ (* 8 i) (* 2 j) 2) :radix 16)
                                 (* 8 j)))))
  (defun %col-vars (prefix)
    (loop for c below 4
          collect (loop for w below 4 collect (intern (format nil "~a~d~d" prefix c w))))))

(defmacro %round (op state key)
  "Apply AES round OP to the four column-word variables in STATE."
  `(multiple-value-setq ,state (,op ,@state ,@key)))

(defmacro %with-state ((vars words offset) &body body)
  "Bind 16 u32 VARS (4 columns × 4 words) from 8 u64 at WORDS[OFFSET]."
  (let ((w (gensym)) (o (gensym)))
    `(let* ((,w ,words) (,o ,offset)
            ,@(loop for c below 4
                    append (destructuring-bind (a b cc d) (nth c vars)
                             `((,a (ldb (byte 32 0) (aref ,w (+ ,o ,(* 2 c)))))
                               (,b (ldb (byte 32 32) (aref ,w (+ ,o ,(* 2 c)))))
                               (,cc (ldb (byte 32 0) (aref ,w (+ ,o ,(1+ (* 2 c))))))
                               (,d (ldb (byte 32 32) (aref ,w (+ ,o ,(1+ (* 2 c))))))))))
       (declare (type u32 ,@(reduce #'append vars)) (ignorable ,w ,o))
       ,@body)))

(defmacro %store-state (vars words offset)
  `(progn
     ,@(loop for c below 4
             append (destructuring-bind (a b cc d) (nth c vars)
                      `((setf (aref ,words (+ ,offset ,(* 2 c))) (logior ,a (ash ,b 32))
                              (aref ,words (+ ,offset ,(1+ (* 2 c)))) (logior ,cc (ash ,d 32))))))))

(eval-when (:compile-toplevel :load-toplevel :execute)
(defparameter *gen1r-keys*
  (mapcar #'%key-words '("53a5ac6d096671622b55b5db1749f4b4" "07af7c6d0d716a8478d325174edca10d"
                         "f162123fc67e949f4f79c0f445e3203e" "3581ef6a7c31bab1884c311654911649")))

(defparameter *gen4r-keys*
  (mapcar #'%key-words '("ddaa2164db3d83d12b6d542f3fd2e599" "50340eb2553f91b6539df706e5cddfa5"
                         "04d93e5caf7b5e519f67a40abf021c17" "63376285085d8fe7853767cd91d2ded8"
                         "736f82b5a6a7d6e36d8b513db4ff9e22" "f36b56c7d9b3109c4e4d02e9d2b772b2"
                         "e7c973f28ba365f70a66a92ba7ef3bf6" "09d67c7ade395891fdd1060c2d76b0c0")))

(defparameter *hash1r-state*
  (mapcar #'%key-words '("0d2cb592de56a89f47db82ccad3a98d7" "6e998d3398b7c7155a129ef55780e7ac"
                         "1700776ad0c762ae6b507950e47ca0e8" "0c240a638d82ad070500a1794849997e")))

(defparameter *hash1r-xkeys*
  (mapcar #'%key-words '("8983faf69f94248bbf56dc9001028906" "d163b2613ce0f451c64310ee9bf918ed"))))

(macrolet
    ((def ()
       (let ((s (%col-vars "S")))
         `(progn
            (defun fill-aes-1r (state out out-words)
              "AesGenerator1R: fill OUT-WORDS u64 of OUT from the 8-word STATE,
which is updated in place."
              (declare (type words state out) (type fixnum out-words)
                       (optimize speed (safety 0)))
              (%with-tables
              (%with-state (,s state 0)
                (loop for o of-type fixnum from 0 below out-words by 8
                      do (%round aesdec ,(nth 0 s) ,(nth 0 *gen1r-keys*))
                         (%round aesenc ,(nth 1 s) ,(nth 1 *gen1r-keys*))
                         (%round aesdec ,(nth 2 s) ,(nth 2 *gen1r-keys*))
                         (%round aesenc ,(nth 3 s) ,(nth 3 *gen1r-keys*))
                         (%store-state ,s out o))
                (%store-state ,s state 0)))
              out)

            (defun fill-aes-4r (state out out-words)
              "AesGenerator4R: fill OUT-WORDS u64 of OUT from the 8-word STATE
(which is not modified)."
              (declare (type words state out) (type fixnum out-words)
                       (optimize speed (safety 0)))
              (%with-tables
              (%with-state (,s state 0)
                (loop for o of-type fixnum from 0 below out-words by 8
                      do ,@(loop for r below 4
                                 append `((%round aesdec ,(nth 0 s) ,(nth r *gen4r-keys*))
                                          (%round aesenc ,(nth 1 s) ,(nth r *gen4r-keys*))
                                          (%round aesdec ,(nth 2 s) ,(nth (+ 4 r) *gen4r-keys*))
                                          (%round aesenc ,(nth 3 s) ,(nth (+ 4 r) *gen4r-keys*))))
                         (%store-state ,s out o))))
              out)

            (defun hash-aes-1r (in in-words out)
              "AesHash1R of the first IN-WORDS u64 of IN; 8 words written to OUT."
              (declare (type words in out) (type fixnum in-words)
                       (optimize speed (safety 0)))
              (%with-tables
              (let (,@(loop for col in s for init in *hash1r-state*
                            append (mapcar #'list col init)))
                (declare (type u32 ,@(reduce #'append s)))
                (loop for o of-type fixnum from 0 below in-words by 8
                      do (%with-state (,(%col-vars "K") in o)
                           ,@(loop for c below 4
                                   collect `(%round ,(if (evenp c) 'aesenc 'aesdec)
                                                    ,(nth c s) ,(nth c (%col-vars "K"))))))
                ,@(loop for xk in *hash1r-xkeys*
                        append (loop for c below 4
                                     collect `(%round ,(if (evenp c) 'aesenc 'aesdec)
                                                      ,(nth c s) ,xk)))
                (%store-state ,s out 0)))
              out)))))
  (def))
