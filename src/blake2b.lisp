;;;; BLAKE2b (RFC 7693), unkeyed, any output length 1..64.

(in-package #:apothecary.randomx)

(declaim (type words +blake2b-iv+))
(sb-ext:defglobal +blake2b-iv+
  (make-array 8 :element-type 'u64
                :initial-contents '(#x6a09e667f3bcc908 #xbb67ae8584caa73b
                                    #x3c6ef372fe94f82b #xa54ff53a5f1d36f1
                                    #x510e527fade682d1 #x9b05688c2b3e6c1f
                                    #x1f83d9abfb41bd6b #x5be0cd19137e2179)))

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defparameter *blake2b-sigma*
    '((0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15)
      (14 10 4 8 9 15 13 6 1 12 0 2 11 7 5 3)
      (11 8 12 0 5 2 15 13 10 14 3 6 7 1 9 4)
      (7 9 3 1 13 12 11 14 2 6 5 10 4 0 15 8)
      (9 0 5 7 2 4 10 15 14 1 11 12 6 8 3 13)
      (2 12 6 10 0 11 8 3 4 13 7 5 15 14 1 9)
      (12 5 1 15 14 13 4 10 0 7 6 3 9 2 8 11)
      (13 11 7 14 12 1 3 9 5 0 15 4 8 6 2 10)
      (6 15 14 9 11 3 0 8 12 2 13 7 1 4 10 5)
      (10 2 8 4 7 6 1 5 15 11 9 14 3 12 13 0)
      (0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15)
      (14 10 4 8 9 15 13 6 1 12 0 2 11 7 5 3))))

(defmacro %blake2b-rounds (v m)
  "Fully unrolled 12 rounds over local variables V0..V15 and message words M0..M15."
  (flet ((g (a b c d x y)
           `((setf ,a (u64+ ,a ,b ,x) ,d (rotr64 (logxor ,d ,a) 32)
                   ,c (u64+ ,c ,d)    ,b (rotr64 (logxor ,b ,c) 24)
                   ,a (u64+ ,a ,b ,y) ,d (rotr64 (logxor ,d ,a) 16)
                   ,c (u64+ ,c ,d)    ,b (rotr64 (logxor ,b ,c) 63)))))
    `(progn
       ,@(loop for s in *blake2b-sigma*
               append (flet ((vv (i) (nth i v)) (mm (i) (nth (nth i s) m)))
                        (append (g (vv 0) (vv 4) (vv 8) (vv 12) (mm 0) (mm 1))
                                (g (vv 1) (vv 5) (vv 9) (vv 13) (mm 2) (mm 3))
                                (g (vv 2) (vv 6) (vv 10) (vv 14) (mm 4) (mm 5))
                                (g (vv 3) (vv 7) (vv 11) (vv 15) (mm 6) (mm 7))
                                (g (vv 0) (vv 5) (vv 10) (vv 15) (mm 8) (mm 9))
                                (g (vv 1) (vv 6) (vv 11) (vv 12) (mm 10) (mm 11))
                                (g (vv 2) (vv 7) (vv 8) (vv 13) (mm 12) (mm 13))
                                (g (vv 3) (vv 4) (vv 9) (vv 14) (mm 14) (mm 15))))))))

(defmacro %define-compress ()
  (let ((v (loop for i below 16 collect (intern (format nil "V~d" i))))
        (m (loop for i below 16 collect (intern (format nil "M~d" i)))))
    `(defun blake2b-compress (h block offset counter last)
       "Compress the 128-byte block at OFFSET of BLOCK into state H."
       (declare (type words h) (type octets block) (type fixnum offset)
                (type u64 counter) (optimize speed (safety 0)))
       (let (,@(loop for mi in m for i from 0
                     collect `(,mi (load64 block (+ offset ,(* 8 i)))))
             ,@(loop for vi in v for i from 0
                     collect `(,vi ,(cond ((< i 8) `(aref h ,i))
                                          ((= i 12) `(logxor (aref +blake2b-iv+ 4) counter))
                                          ((= i 14) `(if last
                                                         (logxor (aref +blake2b-iv+ 6) +m64+)
                                                         (aref +blake2b-iv+ 6)))
                                          (t `(aref +blake2b-iv+ ,(- i 8)))))))
         (declare (type u64 ,@m ,@v))
         (%blake2b-rounds ,v ,m)
         ,@(loop for i below 8
                 collect `(setf (aref h ,i)
                                (logxor (aref h ,i) ,(nth i v) ,(nth (+ i 8) v))))
         h))))

(%define-compress)

(defun blake2b (out-len data &key (start 0) (end (length data)))
  "BLAKE2b digest of DATA[START,END) with OUT-LEN (1..64) bytes of output."
  (declare (type octets data) (type fixnum out-len start end))
  (let ((h (copy-seq +blake2b-iv+))
        (len (- end start))
        (buf (octets 128)))
    (setf (aref h 0) (logxor (aref h 0) #x01010000 out-len))
    ;; all full blocks except the last one
    (let ((pos start) (counter 0))
      (declare (type fixnum pos) (type u64 counter))
      (loop while (> (- end pos) 128)
            do (incf counter 128)
               (blake2b-compress h data pos counter nil)
               (incf pos 128))
      (fill buf 0)
      (replace buf data :start2 pos :end2 end)
      (incf counter (- end pos))
      (blake2b-compress h buf 0 counter t)
      (let ((full (words->octets h)))
        (declare (ignorable len))
        (subseq full 0 out-len)))))

(defun blake2b-into (out out-start out-len data &key (start 0) (end (length data)))
  (replace out (blake2b out-len data :start start :end end) :start1 out-start))

(defun blake2b-words (out-len data start end h buf)
  "Allocation-free BLAKE2b: the digest is left in H (8 words, little-endian
octet order).  BUF is a 128-octet scratch block."
  (declare (type octets data buf) (type words h) (type fixnum out-len start end)
           (optimize speed (safety 0)))
  (replace h +blake2b-iv+)
  (setf (aref h 0) (logxor (aref h 0) #x01010000 out-len))
  (let ((pos start) (counter 0))
    (declare (type fixnum pos) (type u64 counter))
    (loop while (> (- end pos) 128)
          do (incf counter 128)
             (blake2b-compress h data pos counter nil)
             (incf pos 128))
    (fill buf 0)
    (replace buf data :start2 pos :end2 end)
    (incf counter (- end pos))
    (blake2b-compress h buf 0 counter t))
  h)
