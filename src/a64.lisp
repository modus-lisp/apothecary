;;;; A small AArch64 encoder: the instructions apothecary's arm64 code generators use,
;;;; as 32-bit words appended to a code buffer, with a literal pool for 64-bit
;;;; constants (one PC-relative LDR each, no MOVZ/MOVK chains on the dependency path).
;;;;
;;;; Plain Common Lisp -- no implementation's assembler -- so SBCL and modus share it.
;;;; Registers are integers 0-31 (31 = XZR or SP, by instruction).

(in-package #:apothecary.randomx)

(defstruct (a64-buf (:constructor make-a64-buf (&optional (size 65536) (pool-size 8192))))
  (words (make-array size :element-type '(unsigned-byte 32)) :type (simple-array (unsigned-byte 32) (*)))
  (n 0 :type fixnum)
  ;; the literal pool, allocation-free: constant i is POOL[i]; LDR literal j at word
  ;; FIX-AT[j] loads constant FIX-INDEX[j]
  (pool (make-array pool-size :element-type '(unsigned-byte 64)) :type (simple-array (unsigned-byte 64) (*)))
  (pool-n 0 :type fixnum)
  (fix-at (make-array pool-size :element-type 'fixnum) :type (simple-array fixnum (*)))
  (fix-index (make-array pool-size :element-type 'fixnum) :type (simple-array fixnum (*)))
  (fix-n 0 :type fixnum))

(defun a64-reset (b)
  "Empty B for reuse."
  (setf (a64-buf-n b) 0 (a64-buf-pool-n b) 0 (a64-buf-fix-n b) 0)
  b)

(declaim (inline a64-emit))
(defun a64-emit (b w)
  (declare (type a64-buf b) (type (unsigned-byte 32) w))
  (setf (aref (a64-buf-words b) (a64-buf-n b)) w)
  (incf (a64-buf-n b))
  b)

(defmacro define-a64 (name args &body body)
  `(progn
     (declaim (inline ,name))
     (defun ,name (b ,@args)
     (declare (type a64-buf b) (type fixnum ,@args))
       (a64-emit b (ldb (byte 32 0) (progn ,@body))))))

;;; data processing (64-bit)
(define-a64 a64-add (d n m) (logior #x8B000000 (ash m 16) (ash n 5) d))
(define-a64 a64-add-lsl (d n m sh) (logior #x8B000000 (ash m 16) (ash sh 10) (ash n 5) d))
(define-a64 a64-sub (d n m) (logior #xCB000000 (ash m 16) (ash n 5) d))
(define-a64 a64-eor (d n m) (logior #xCA000000 (ash m 16) (ash n 5) d))
(define-a64 a64-orr (d n m) (logior #xAA000000 (ash m 16) (ash n 5) d))
(define-a64 a64-and (d n m) (logior #x8A000000 (ash m 16) (ash n 5) d))
(define-a64 a64-mul (d n m) (logior #x9B007C00 (ash m 16) (ash n 5) d))
(define-a64 a64-umulh (d n m) (logior #x9BC07C00 (ash m 16) (ash n 5) d))
(define-a64 a64-smulh (d n m) (logior #x9B407C00 (ash m 16) (ash n 5) d))
(define-a64 a64-ror-imm (d n sh) (logior #x93C00000 (ash n 16) (ash sh 10) (ash n 5) d)) ; EXTR d,n,n,#sh
(define-a64 a64-add-imm (d n imm12) (logior #x91000000 (ash imm12 10) (ash n 5) d))
(define-a64 a64-sub-imm (d n imm12) (logior #xD1000000 (ash imm12 10) (ash n 5) d))
(defun a64-mov (b d s) (a64-orr b d 31 s))
(define-a64 a64-and-low-ones (d n ones)   ; AND d, n, #(2^ONES - 1), 1 <= ONES <= 63
  (logior #x92400000 (ash (1- ones) 10) (ash n 5) d))

;;; loads / stores (64-bit, scaled unsigned or signed pair offsets in bytes)
(define-a64 a64-ldr (tt n off) (logior #xF9400000 (ash (ash off -3) 10) (ash n 5) tt))
(define-a64 a64-str (tt n off) (logior #xF9000000 (ash (ash off -3) 10) (ash n 5) tt))
(define-a64 a64-ldp (t1 t2 n off) (logior #xA9400000 (ash (ldb (byte 7 0) (ash off -3)) 15) (ash t2 10) (ash n 5) t1))
(define-a64 a64-stp (t1 t2 n off) (logior #xA9000000 (ash (ldb (byte 7 0) (ash off -3)) 15) (ash t2 10) (ash n 5) t1))

(define-a64 a64-prfm (op n off) (logior #xF9800000 (ash (ash off -3) 10) (ash n 5) op))  ; PRFM <op>, [n, #off]
(defconstant +prfm-pldl1keep+ 0) (defconstant +prfm-pldl1strm+ 1)
(defconstant +prfm-pldl2keep+ 2) (defconstant +prfm-pldl2strm+ 3)

(defun a64-ret (b) (a64-emit b #xD65F03C0))

(defun a64-ldr-const (b tt value)
  "Xt := VALUE (a u64) by an LDR from the literal pool.  A value already pooled
by one of the last few constants is shared."
  (declare (type a64-buf b) (type fixnum tt) (optimize speed))
  (let* ((value (ldb (byte 64 0) value))
         (pool (a64-buf-pool b)) (pn (a64-buf-pool-n b))
         (i (or (loop for k of-type fixnum from (1- pn) downto (max 0 (- pn 8))
                      when (= (aref pool k) value) return k)
                (progn (setf (aref pool pn) value (a64-buf-pool-n b) (1+ pn)) pn)))
         (fn (a64-buf-fix-n b)))
    (declare (type u64 value) (type fixnum pn i fn))
    (setf (aref (a64-buf-fix-at b) fn) (a64-buf-n b)
          (aref (a64-buf-fix-index b) fn) i
          (a64-buf-fix-n b) (1+ fn))
    (a64-emit b (logior #x58000000 tt))))

(defun a64-lay-pool (b)
  "Append the literal pool (8-aligned) and patch the LDR literals.  Returns B."
  (declare (type a64-buf b) (optimize speed))
  (when (oddp (a64-buf-n b)) (a64-emit b #xD503201F))           ; NOP to align
  (let ((pool-at (a64-buf-n b)) (words (a64-buf-words b)) (pool (a64-buf-pool b)))
    (declare (type fixnum pool-at))
    (dotimes (i (a64-buf-pool-n b))
      (let ((at (+ pool-at (* 2 i))) (v (aref pool i)))
        (setf (aref words at) (ldb (byte 32 0) v)
              (aref words (1+ at)) (ldb (byte 32 32) v))))
    (setf (a64-buf-n b) (+ pool-at (* 2 (a64-buf-pool-n b))))
    (dotimes (j (a64-buf-fix-n b))
      (let* ((at (aref (a64-buf-fix-at b) j))
             (delta (- (+ pool-at (* 2 (aref (a64-buf-fix-index b) j))) at)))
        (declare (type fixnum at delta))
        (setf (aref words at) (logior (aref words at) (ash (ldb (byte 19 0) delta) 5)))))
    b))

(defun a64-finish (b)
  "Lay the literal pool and return the code as octets."
  (declare (type a64-buf b))
  (a64-lay-pool b)
  (let ((o (make-array (* 4 (a64-buf-n b)) :element-type '(unsigned-byte 8)))
        (words (a64-buf-words b)))
    (dotimes (i (a64-buf-n b) o)
      (let ((w (aref words i)))
        (dotimes (k 4) (setf (aref o (+ (* 4 i) k)) (ldb (byte 8 (* 8 k)) w)))))))

;;; --- more encoders: the VM program JIT ----------------------------------------

(defun a64-logic-imm (b opc d n ones shift &optional (wide t))
  "AND(0)/ORR(1)/EOR(2)/ANDS(3) d, n, #(contiguous ONES ones at bit SHIFT)."
  (a64-emit b (if wide
                  (logior #x92000000 (ash opc 29) (ash 1 22) (ash (logand (- 64 shift) 63) 16)
                          (ash (1- ones) 10) (ash n 5) d)
                  (logior #x12000000 (ash opc 29) (ash (logand (- 32 shift) 31) 16)
                          (ash (1- ones) 10) (ash n 5) d))))
(defun a64-mask-bits (mask)
  "(values ones shift) of a contiguous MASK."
  (let ((shift (loop for i from 0 until (logbitp i mask) finally (return i))))
    (values (integer-length (ash mask (- shift))) shift)))
(defun a64-and-mask (b d n mask &optional (wide t))
  (multiple-value-bind (ones shift) (a64-mask-bits mask) (a64-logic-imm b 0 d n ones shift wide)))
(defun a64-tst-mask (b n mask)
  (multiple-value-bind (ones shift) (a64-mask-bits mask) (a64-logic-imm b 3 31 n ones shift t)))

(define-a64 a64-add-w (d n m) (logior #x0B000000 (ash m 16) (ash n 5) d))
(define-a64 a64-sub-w (d n m) (logior #x4B000000 (ash m 16) (ash n 5) d))
(define-a64 a64-eor-w (d n m) (logior #x4A000000 (ash m 16) (ash n 5) d))
(define-a64 a64-mov-w (d m) (logior #x2A0003E0 (ash m 16) d))
(define-a64 a64-lsr-imm (d n sh) (logior #xD340FC00 (ash sh 16) (ash n 5) d))
(define-a64 a64-rorv (d n m) (logior #x9AC02C00 (ash m 16) (ash n 5) d))
(define-a64 a64-neg (d m) (logior #xCB0003E0 (ash m 16) d))
(define-a64 a64-subs-imm (d n imm12) (logior #xF1000000 (ash imm12 10) (ash n 5) d))
(define-a64 a64-movz (d imm16 hw) (logior #xD2800000 (ash hw 21) (ash imm16 5) d))
(define-a64 a64-movk (d imm16 hw) (logior #xF2800000 (ash hw 21) (ash imm16 5) d))
(define-a64 a64-movz-w (d imm16 hw) (logior #x52800000 (ash hw 21) (ash imm16 5) d))
(define-a64 a64-movk-w (d imm16 hw) (logior #x72800000 (ash hw 21) (ash imm16 5) d))
(defun a64-mov-w-imm (b d value)
  "Wd := VALUE (32 bits) in one or two instructions."
  (let ((lo (ldb (byte 16 0) value)) (hi (ldb (byte 16 16) value)))
    (a64-movz-w b d lo 0)
    (unless (zerop hi) (a64-movk-w b d hi 1))))
(define-a64 a64-bfi (d n lsb width) (logior #xB3400000 (ash (logand (- 64 lsb) 63) 16) (ash (1- width) 10) (ash n 5) d))
(define-a64 a64-ubfx (d n lsb width) (logior #xD3400000 (ash lsb 16) (ash (+ lsb width -1) 10) (ash n 5) d))
(define-a64 a64-rbit (d n) (logior #xDAC00000 (ash n 5) d))
(define-a64 a64-mrs-fpcr (tt) (logior #xD53B4400 tt))
(define-a64 a64-msr-fpcr (tt) (logior #xD51B4400 tt))
(define-a64 a64-blr (n) (logior #xD63F0000 (ash n 5)))

;; loads / stores
(define-a64 a64-ldr-reg (tt n m) (logior #xF8606800 (ash m 16) (ash n 5) tt))      ; LDR Xt,[Xn,Xm]
(define-a64 a64-str-reg (tt n m) (logior #xF8206800 (ash m 16) (ash n 5) tt))
(define-a64 a64-ldr-w (tt n off) (logior #xB9400000 (ash (ash off -2) 10) (ash n 5) tt))
(define-a64 a64-str-w (tt n off) (logior #xB9000000 (ash (ash off -2) 10) (ash n 5) tt))
(define-a64 a64-ldr-d-reg (tt n m) (logior #xFC606800 (ash m 16) (ash n 5) tt))    ; LDR Dt,[Xn,Xm]
(define-a64 a64-ldr-d (tt n off) (logior #xFD400000 (ash (ash off -3) 10) (ash n 5) tt))
(define-a64 a64-ldr-q (tt n off) (logior #x3DC00000 (ash (ash off -4) 10) (ash n 5) tt))
(define-a64 a64-str-q (tt n off) (logior #x3D800000 (ash (ash off -4) 10) (ash n 5) tt))
(define-a64 a64-stp-q (t1 t2 n off) (logior #xAD000000 (ash (ldb (byte 7 0) (ash off -4)) 15) (ash t2 10) (ash n 5) t1))
(define-a64 a64-ldp-q (t1 t2 n off) (logior #xAD400000 (ash (ldb (byte 7 0) (ash off -4)) 15) (ash t2 10) (ash n 5) t1))
(define-a64 a64-stp-pre (t1 t2 n off) (logior #xA9800000 (ash (ldb (byte 7 0) (ash off -3)) 15) (ash t2 10) (ash n 5) t1))
(define-a64 a64-ldp-post (t1 t2 n off) (logior #xA8C00000 (ash (ldb (byte 7 0) (ash off -3)) 15) (ash t2 10) (ash n 5) t1))
(define-a64 a64-ldp-sw (t1 t2 n off) (logior #x69400000 (ash (ldb (byte 7 0) (ash off -2)) 15) (ash t2 10) (ash n 5) t1))

;; SIMD (2 x double)
(define-a64 a64-sxtl-2d (d n) (logior #x0F20A400 (ash n 5) d))
(define-a64 a64-scvtf-2d (d n) (logior #x4E61D800 (ash n 5) d))
(define-a64 a64-fadd-2d (d n m) (logior #x4E60D400 (ash m 16) (ash n 5) d))
(define-a64 a64-fsub-2d (d n m) (logior #x4EE0D400 (ash m 16) (ash n 5) d))
(define-a64 a64-fmul-2d (d n m) (logior #x6E60DC00 (ash m 16) (ash n 5) d))
(define-a64 a64-fdiv-2d (d n m) (logior #x6E60FC00 (ash m 16) (ash n 5) d))
(define-a64 a64-fsqrt-2d (d n) (logior #x6EE1F800 (ash n 5) d))
(define-a64 a64-vand (d n m) (logior #x4E201C00 (ash m 16) (ash n 5) d))
(define-a64 a64-vorr (d n m) (logior #x4EA01C00 (ash m 16) (ash n 5) d))
(define-a64 a64-veor (d n m) (logior #x6E201C00 (ash m 16) (ash n 5) d))
(define-a64 a64-vext8 (d n m) (logior #x6E004000 (ash m 16) (ash n 5) d))            ; EXT d.16b,n,m,#8
(define-a64 a64-ins-d (d lane n) (logior #x4E081C00 (ash lane 20) (ash n 5) d))     ; INS Vd.D[lane], Xn
(define-a64 a64-movi0 (d) (logior #x6F00E400 d))
(define-a64 a64-aese (d n) (logior #x4E284800 (ash n 5) d))
(define-a64 a64-aesd (d n) (logior #x4E285800 (ash n 5) d))
(define-a64 a64-aesmc (d n) (logior #x4E286800 (ash n 5) d))
(define-a64 a64-aesimc (d n) (logior #x4E287800 (ash n 5) d))

;; branches: B.cond / B to a word index already emitted, or patched later
(defun a64-bcond-to (b cond target)
  (a64-emit b (logior #x54000000 (ash (ldb (byte 19 0) (- target (a64-buf-n b))) 5) cond)))
(defun a64-b-to (b target)
  (a64-emit b (logior #x14000000 (ldb (byte 26 0) (- target (a64-buf-n b))))))
(defconstant +a64-eq+ 0) (defconstant +a64-ne+ 1)
