;;;; BLAKE3-256 (unkeyed) in pure Common Lisp, for Scruple's domain-separated
;;;; consensus hashing (SPEC.md §2.1): H(domain, data) = BLAKE3(domain || data).
;;;;
;;;; Correctness oracles: Scruple's own genesis constants (`scruple genesis`),
;;;; the empty-input vector, and the Rust blake3 crate on multi-chunk inputs.

(defpackage #:apothecary.blake3
  (:use #:cl)
  (:export #:blake3-256 #:hash-domain #:hex-string))

(in-package #:apothecary.blake3)

(defconstant +block-len+ 64)
(defconstant +chunk-len+ 1024)
(defconstant +flag-chunk-start+ 1)
(defconstant +flag-chunk-end+ 2)
(defconstant +flag-parent+ 4)
(defconstant +flag-root+ 8)

(defparameter *iv*
  (make-array 8 :element-type '(unsigned-byte 32)
                :initial-contents '(#x6A09E667 #xBB67AE85 #x3C6EF372 #xA54FF53A
                                    #x510E527F #x9B05688C #x1F83D9AB #x5BE0CD19)))

(defparameter *msg-perm*
  (make-array 16 :element-type 'fixnum
                 :initial-contents '(2 6 3 10 7 0 4 13 1 11 12 5 9 14 15 8)))

(declaim (inline rotr32))
(defun rotr32 (x n)
  (declare (type (unsigned-byte 32) x) (type (integer 1 31) n))
  (logior (ash x (- n)) (ldb (byte 32 0) (ash x (- 32 n)))))

(defun g (v a b c d mx my)
  (declare (type (simple-array (unsigned-byte 32) (16)) v)
           (type (unsigned-byte 32) mx my))
  (setf (aref v a) (ldb (byte 32 0) (+ (aref v a) (aref v b) mx)))
  (setf (aref v d) (rotr32 (logxor (aref v d) (aref v a)) 16))
  (setf (aref v c) (ldb (byte 32 0) (+ (aref v c) (aref v d))))
  (setf (aref v b) (rotr32 (logxor (aref v b) (aref v c)) 12))
  (setf (aref v a) (ldb (byte 32 0) (+ (aref v a) (aref v b) my)))
  (setf (aref v d) (rotr32 (logxor (aref v d) (aref v a)) 8))
  (setf (aref v c) (ldb (byte 32 0) (+ (aref v c) (aref v d))))
  (setf (aref v b) (rotr32 (logxor (aref v b) (aref v c)) 7)))

(defun compress (cv block counter block-len flags)
  "CV: 8 chaining words; BLOCK: 16 message words.  Returns the 16-word state;
words 0..7 are the new chaining value (XOR of the halves)."
  (declare (type (simple-array (unsigned-byte 32) (8)) cv)
           (type (simple-array (unsigned-byte 32) (16)) block))
  (let ((v (make-array 16 :element-type '(unsigned-byte 32)))
        (m block))
    (replace v cv)
    (dotimes (i 4) (setf (aref v (+ 8 i)) (aref *iv* i)))
    (setf (aref v 12) (ldb (byte 32 0) counter)
          (aref v 13) (ldb (byte 32 0) (ash counter -32))
          (aref v 14) block-len
          (aref v 15) flags)
    (dotimes (round 7)
      (g v 0 4 8 12 (aref m 0) (aref m 1))
      (g v 1 5 9 13 (aref m 2) (aref m 3))
      (g v 2 6 10 14 (aref m 4) (aref m 5))
      (g v 3 7 11 15 (aref m 6) (aref m 7))
      (g v 0 5 10 15 (aref m 8) (aref m 9))
      (g v 1 6 11 12 (aref m 10) (aref m 11))
      (g v 2 7 8 13 (aref m 12) (aref m 13))
      (g v 3 4 9 14 (aref m 14) (aref m 15))
      (when (< round 6)
        (let ((p (make-array 16 :element-type '(unsigned-byte 32))))
          (dotimes (i 16) (setf (aref p i) (aref m (aref *msg-perm* i))))
          (setf m p))))
    (dotimes (i 8)
      (setf (aref v i) (logxor (aref v i) (aref v (+ i 8)))
            (aref v (+ i 8)) (logxor (aref v (+ i 8)) (aref cv i))))
    v))

(defun block-words (data start len)
  "The LEN bytes of DATA at START as 16 little-endian words, zero-padded."
  (let ((w (make-array 16 :element-type '(unsigned-byte 32) :initial-element 0)))
    (dotimes (i len w)
      (let ((wi (floor i 4)))
        (setf (aref w wi)
              (logior (aref w wi)
                      (ash (aref data (+ start i)) (* 8 (mod i 4)))))))))

(defun chunk-state (data start len chunk-index root)
  "Compress one chunk (LEN <= 1024 bytes).  Returns the final 16-word state; the
chaining value of a non-root chunk is its first 8 words."
  (let* ((nblocks (max 1 (ceiling len +block-len+)))
         (cv (copy-seq *iv*))
         (state nil))
    (dotimes (b nblocks state)
      (let* ((bstart (+ start (* b +block-len+)))
             (blen (max 0 (min +block-len+ (- len (* b +block-len+)))))
             (last (= b (1- nblocks)))
             (flags (logior (if (= b 0) +flag-chunk-start+ 0)
                            (if last
                                (logior +flag-chunk-end+ (if root +flag-root+ 0))
                                0))))
        (setf state (compress cv (block-words data bstart blen) chunk-index blen flags))
        (unless last
          (setf cv (subseq state 0 8)))))))

(defun node-state (data start len root)
  "Hash the subtree covering DATA[START, START+LEN).  Non-root subtrees return a
16-word state whose first 8 words are the chaining value."
  (let ((nchunks (ceiling len +chunk-len+)))
    (if (<= nchunks 1)
        (chunk-state data start len (floor start +chunk-len+) root)
        ;; Left subtree is the largest power-of-two number of chunks below nchunks.
        (let* ((left-chunks (ash 1 (1- (integer-length (1- nchunks)))))
               (left-len (* left-chunks +chunk-len+))
               (left (node-state data start left-len nil))
               (right (node-state data (+ start left-len) (- len left-len) nil))
               (block (make-array 16 :element-type '(unsigned-byte 32) :initial-element 0)))
          (replace block left :end2 8)
          (replace block right :start1 8 :end2 8)
          (compress *iv* block 0 +block-len+
                    (logior +flag-parent+ (if root +flag-root+ 0)))))))

(defun blake3-256 (&rest parts)
  "BLAKE3-256 of the concatenation of PARTS (octet vectors)."
  (let* ((total (reduce #'+ parts :key #'length))
         (data (make-array total :element-type '(unsigned-byte 8)))
         (pos 0))
    (dolist (p parts)
      (replace data p :start1 pos)
      (incf pos (length p)))
    (let ((state (node-state data 0 total t))
          (out (make-array 32 :element-type '(unsigned-byte 8))))
      (dotimes (i 32 out)
        (setf (aref out i) (ldb (byte 8 (* 8 (mod i 4))) (aref state (floor i 4))))))))

(defun ascii (s)
  (map '(vector (unsigned-byte 8)) #'char-code s))

(defun hash-domain (domain &rest parts)
  "Scruple domain-separated hash: BLAKE3-256(DOMAIN || PARTS...).  DOMAIN is a
string; each PART is an octet vector."
  (apply #'blake3-256 (ascii domain) parts))

(defun hex-string (bytes)
  (format nil "~(~{~2,'0x~}~)" (coerce bytes 'list)))
