;;;; The x86-64 JIT's implementation-neutral parts: the context block layout, the
;;;; template keys of instruction shapes, the immediates patched into them, and the AES
;;;; constants.  jit-x86-64.lisp (SBCL: assembles templates with sb-assem) and
;;;; jit-modus.lisp (modus: copies the bytes tools/dump-jit-templates.lisp wrote) share them.

(in-package #:apothecary.randomx)

;;; --- context block layout (foreign memory) --------------------------------

(defconstant +ctx-sp+ 0)            ; scratchpad base
(defconstant +ctx-ds+ 8)            ; dataset base
(defconstant +ctx-ma+ 16)           ; u32
(defconstant +ctx-mx+ 24)           ; u32
(defconstant +ctx-spa0+ 32)         ; u32
(defconstant +ctx-spa1+ 40)         ; u32
(defconstant +ctx-mxcsr+ 48)        ; u32: the VM's MXCSR (rounding mode persists)
(defconstant +ctx-mxcsr-saved+ 52)  ; u32: the caller's MXCSR
(defconstant +ctx-tmp+ 56)          ; u32
(defconstant +ctx-r+ 64)            ; 8 x u64
(defconstant +ctx-fe+ 128)          ; xmm0-7 (16 doubles)
(defconstant +ctx-a+ 256)           ; xmm8-11 (8 doubles)
(defconstant +ctx-mmask+ 320)       ; xmm13
(defconstant +ctx-emask+ 336)       ; xmm14
(defconstant +ctx-fscal+ 352)       ; xmm15
(defconstant +ctx-iterations+ 368)
(defconstant +ctx-ds-offset+ 376)
(defconstant +ctx-aes-state+ 384)   ; 64 bytes of AES generator state
(defconstant +ctx-aes-out+ 448)     ; 64 bytes of AesHash1R output
(defconstant +ctx-keys+ 512)        ; AES constants, see INSTALL-AES-CONSTANTS
(defconstant +ctx-bytes+ 4096)
(defconstant +mxcsr-default+ #x9FC0)

(declaim (inline template-key))
(defun template-key (op d s x m const)
  "A fixnum naming an instruction shape: op 6 bits, d 5, s 5, x 6, m 3, const 1."
  (logior op (ash d 6) (ash s 11) (ash x 16) (ash m 22) (if const (ash 1 25) 0)))

(defun mask-code (mask)
  (case mask (#.+l1-mask+ 1) (#.+l2-mask+ 2) (#.+l3-mask+ 3) (t 0)))

;;; --- per-instruction template keys ---------------------------------------

(declaim (inline instruction-key))
(defun instruction-key (op d s mask x)
  "Fixnum key of an instruction shape.  X is the shift / rotation count where
that is part of the shape.  Unused operand fields are zeroed so they don't
multiply the number of templates."
  (declare (type fixnum op d s mask x))
  (case op
    (#.(op :cbranch) (template-key op d 0 (integer-length (ash mask -8)) 0 nil))
    ((#.(op :iadd-rs)) (template-key op d s x 0 nil))
    ((#.(op :iror-i) #.(op :irol-i)) (template-key op d 0 x 0 nil))
    (#.(op :cfround) (template-key op 0 s x 0 nil))
    ((#.(op :isub-i) #.(op :imul-i) #.(op :ineg-r) #.(op :ixor-i)
      #.(op :fswap-r) #.(op :fscal-r) #.(op :fsqrt-r))
     (template-key op d 0 0 0 nil))
    (#.(op :nop) (template-key op 0 0 0 0 nil))
    (t (template-key op d s 0 (mask-code mask) (= s +zero-reg+)))))

(declaim (inline instruction-immediate))
(defun instruction-immediate (op s imm mask)
  "The value patched into the instruction's template."
  (declare (type fixnum op s mask) (type u64 imm))
  (if (and (= s +zero-reg+)
           (case op ((#.(op :iadd-m) #.(op :isub-m) #.(op :imul-m) #.(op :imulh-m)
                      #.(op :ismulh-m) #.(op :ixor-m)) t)))
      (logand imm mask)
      imm))

(defun %aes-words (cols)
  "Column word lists (as in aes.lisp) -> 16 octets each."
  (let ((o (octets (* 16 (length cols)))))
    (loop for col in cols for c from 0
          do (loop for w in col for k from 0 do (store32 o (+ (* 16 c) (* 4 k)) w)))
    o))

