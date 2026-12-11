;;;; AArch64 native code: RandomX programs.
;;;;
;;;; One leaf-ish function per program, C ABI void prog(ctx): the 2048-iteration loop
;;;; of the spec (4.6.2) around the program body, written straight from the decoded
;;;; program (vm.lisp's DECODE-PROGRAM) with the a64.lisp encoder.  The context block
;;;; is jit-common's (the x86 JIT's) layout, plus the light-mode words below.
;;;;
;;;; Registers
;;;;   x0 ctx            x1 scratchpad     x2 dataset (fast) / cache memory (light)
;;;;   x3 loop counter   x4-x11 r0-r7      x12 mx  x13 ma  x14 spAddr0  x15 spAddr1
;;;;   x16 x17 x19 x20 x23 scratch         x21 FPCR, bit-reversed    x22 dataset offset
;;;;   v16-v19 f0-f3  v20-v23 e0-e3  v24-v27 a0-a3  v28 E and-mask  v29 E or-mask
;;;;   v30 FSCAL mask  v31 scratch
;;;;
;;;; Rounding: FPCR.RMode (bits 23:22) numbers the modes 0 nearest, 1 +inf, 2 -inf,
;;;; 3 zero; RandomX's are 0 nearest, 1 -inf, 2 +inf, 3 zero -- the same two bits
;;;; swapped.  x21 holds FPCR bit-reversed: CFROUND inserts its 2 bits at bit 40 and an
;;;; RBIT puts them, swapped, at 23:22.

(in-package #:apothecary.randomx)

(defconstant +ctx-item-fn+ 1024)        ; light mode: the native dataset-item function
(defconstant +ctx-item-mem+ 1032)       ;             its cache memory
(defconstant +ctx-light+ 1040)          ;             1 = light mode
(defconstant +ctx-item-out+ 1088)       ;             its 64-byte result
(defconstant +ctx-fpcr-saved+ 1152)     ; the caller's FPCR
(defconstant +ctx-rmode+ 1160)          ; the VM's RandomX rounding mode, across programs

(defvar *a64-dataset-prefetch* +prfm-pldl2strm+
  "PRFM op for the next iteration's Dataset line, or NIL.")

(defconstant +a64-r0+ 4)
(declaim (inline %ar %av))
(defun %ar (i) (+ +a64-r0+ i))           ; VM integer register -> x4..x11
(defun %av (fl) (+ 16 (ash fl -1)))      ; vm-fl index (0,2,..22) -> v16..v27

(declaim (inline %a64-mem-address %a64-load-mem %a64-load-mem-f))
(defun %a64-mem-address (b s imm mask)
  (declare (type a64-buf b) (type fixnum s mask) (type u64 imm) (optimize speed (safety 0)))
  "x16 := (r[s] + imm) & mask, or imm & mask for the zero register."
  (if (= s +zero-reg+)
      (a64-mov-w-imm b 16 (logand imm mask))
      (progn (a64-mov-w-imm b 16 (ldb (byte 32 0) imm))
             (a64-add-w b 16 16 (%ar s))
             (a64-and-mask b 16 16 mask nil))))

(defun %a64-load-mem (b s imm mask)
  "x16 := the scratchpad word at the operand's address."
  (%a64-mem-address b s imm mask)
  (a64-ldr-reg b 16 1 16))

(defun %a64-load-mem-f (b s imm mask)
  "v31 := the two int32 at the operand's address, as doubles."
  (%a64-mem-address b s imm mask)
  (a64-ldr-d-reg b 31 1 16)
  (a64-sxtl-2d b 31 31)
  (a64-scvtf-2d b 31 31))

(defun a64-emit-instruction (b op d s imm mask aux starts)
  (declare (type a64-buf b) (type fixnum op d s mask aux) (type u64 imm)
           (type (simple-array fixnum (*)) starts) (optimize speed (safety 0)))
  (let ((rd (%ar d)) (rs (if (< s 8) (%ar s) 31)))
    (macrolet ((imm64 (reg) `(a64-ldr-const b ,reg imm)))
      (case op
        (#.(op :iadd-rs)
         (a64-add-lsl b rd rd rs aux)
         (when (= d +register-needs-displacement+) (imm64 23) (a64-add b rd rd 23)))
        (#.(op :iadd-m) (%a64-load-mem b s imm mask) (a64-add b rd rd 16))
        (#.(op :isub-r) (a64-sub b rd rd rs))
        (#.(op :isub-i) (imm64 23) (a64-sub b rd rd 23))
        (#.(op :isub-m) (%a64-load-mem b s imm mask) (a64-sub b rd rd 16))
        (#.(op :imul-r) (a64-mul b rd rd rs))
        (#.(op :imul-i) (imm64 23) (a64-mul b rd rd 23))
        (#.(op :imul-m) (%a64-load-mem b s imm mask) (a64-mul b rd rd 16))
        (#.(op :imulh-r) (a64-umulh b rd rd rs))
        (#.(op :imulh-m) (%a64-load-mem b s imm mask) (a64-umulh b rd rd 16))
        (#.(op :ismulh-r) (a64-smulh b rd rd rs))
        (#.(op :ismulh-m) (%a64-load-mem b s imm mask) (a64-smulh b rd rd 16))
        (#.(op :ineg-r) (a64-neg b rd rd))
        (#.(op :ixor-r) (a64-eor b rd rd rs))
        (#.(op :ixor-i) (imm64 23) (a64-eor b rd rd 23))
        (#.(op :ixor-m) (%a64-load-mem b s imm mask) (a64-eor b rd rd 16))
        (#.(op :iror-r) (a64-rorv b rd rd rs))
        (#.(op :irol-r) (a64-sub-w b 16 31 rs) (a64-rorv b rd rd 16))
        (#.(op :iror-i) (a64-ror-imm b rd rd (logand imm 63)))
        (#.(op :irol-i) (a64-ror-imm b rd rd (logand (- 64 (logand imm 63)) 63)))
        (#.(op :iswap-r) (a64-mov b 16 rd) (a64-mov b rd rs) (a64-mov b rs 16))
        (#.(op :fswap-r) (a64-vext8 b (%av d) (%av d) (%av d)))
        (#.(op :fadd-r) (a64-fadd-2d b (%av d) (%av d) (%av s)))
        (#.(op :fsub-r) (a64-fsub-2d b (%av d) (%av d) (%av s)))
        (#.(op :fmul-r) (a64-fmul-2d b (%av d) (%av d) (%av s)))
        (#.(op :fadd-m) (%a64-load-mem-f b s imm mask) (a64-fadd-2d b (%av d) (%av d) 31))
        (#.(op :fsub-m) (%a64-load-mem-f b s imm mask) (a64-fsub-2d b (%av d) (%av d) 31))
        (#.(op :fdiv-m) (%a64-load-mem-f b s imm mask)
         (a64-vand b 31 31 28) (a64-vorr b 31 31 29)
         (a64-fdiv-2d b (%av d) (%av d) 31))
        (#.(op :fscal-r) (a64-veor b (%av d) (%av d) 30))
        (#.(op :fsqrt-r) (a64-fsqrt-2d b (%av d) (%av d)))
        (#.(op :cfround)
         (a64-ror-imm b 16 rs (logand imm 63))
         (a64-bfi b 21 16 40 2)
         (a64-rbit b 16 21)
         (a64-msr-fpcr b 16))
        (#.(op :cbranch)
         (imm64 23) (a64-add b rd rd 23)
         (a64-tst-mask b rd mask)
         (a64-bcond-to b +a64-eq+ (aref starts (1+ aux))))
        (#.(op :istore)
         (%a64-mem-address b d imm mask)
         (a64-str-reg b rs 1 16))
        (#.(op :nop))
        (t (error "a64: op ~a" op))))))

(defun a64-program-code (vm b light &optional (starts (make-array (1+ +program-size+) :element-type 'fixnum)))
  "Emit VM's decoded program, with the loop, prologue and epilogue, into the a64-buf B."
  (declare (type a64-buf b) (type (simple-array fixnum (*)) starts) (optimize speed (safety 0)))
  (let ((ops (vm-op vm)) (dsts (vm-dst vm)) (srcs (vm-src vm)) (imms (vm-imm vm))
        (masks (vm-mask vm)) (auxs (vm-aux vm)) (rr (vm-read-regs vm)))
    ;; --- prologue: save x19-x23, x29, x30
    (a64-stp-pre b 29 30 31 -64)
    (a64-stp b 19 20 31 16)
    (a64-stp b 21 22 31 32)
    (a64-str b 23 31 48)
    (a64-ldr b 1 0 +ctx-sp+)
    (a64-ldr b 2 0 (if light +ctx-item-mem+ +ctx-ds+))
    (a64-ldr b 22 0 +ctx-ds-offset+)
    (a64-ldr-w b 3 0 +ctx-iterations+)
    (dotimes (i 8) (a64-mov b (%ar i) 31))
    (a64-ldr-w b 12 0 +ctx-mx+)
    (a64-ldr-w b 13 0 +ctx-ma+)
    (a64-ldr-w b 14 0 +ctx-spa0+)
    (a64-ldr-w b 15 0 +ctx-spa1+)
    (dotimes (i 4) (a64-ldr-q b (+ 24 i) 0 (+ +ctx-a+ (* 16 i))))
    (a64-ldr-q b 28 0 +ctx-mmask+)
    (a64-ldr-q b 29 0 +ctx-emask+)
    (a64-ldr-q b 30 0 +ctx-fscal+)
    ;; FPCR: save the caller's; ours = it with the VM's rounding mode
    (a64-mrs-fpcr b 16)
    (a64-str b 16 0 +ctx-fpcr-saved+)
    (a64-rbit b 21 16)
    (a64-ldr b 17 0 +ctx-rmode+)
    (a64-bfi b 21 17 40 2)
    (a64-rbit b 16 21)
    (a64-msr-fpcr b 16)
    ;; --- loop head
    (let ((top (a64-buf-n b)))
      (a64-eor b 16 (%ar (aref rr 0)) (%ar (aref rr 1)))
      (a64-lsr-imm b 17 16 32)
      (a64-eor-w b 14 14 16) (a64-and-mask b 14 14 +l3-mask64+ nil)
      (a64-eor-w b 15 15 17) (a64-and-mask b 15 15 +l3-mask64+ nil)
      (a64-add b 19 1 14)
      (loop for i from 0 below 8 by 2
            do (a64-ldp b 16 17 19 (* 8 i))
               (a64-eor b (%ar i) (%ar i) 16)
               (a64-eor b (%ar (1+ i)) (%ar (1+ i)) 17))
      (a64-add b 20 1 15)
      (dotimes (i 8)
        (let ((v (+ 16 i)))
          (a64-ldr-d b v 20 (* 8 i))
          (a64-sxtl-2d b v v)
          (a64-scvtf-2d b v v)
          (when (>= i 4) (a64-vand b v v 28) (a64-vorr b v v 29))))
      ;; --- body
      (dotimes (pc +program-size+)
        (setf (aref starts pc) (a64-buf-n b))
        (a64-emit-instruction b (aref ops pc) (aref dsts pc) (aref srcs pc) (aref imms pc)
                              (aref masks pc) (aref auxs pc) starts))
      (setf (aref starts +program-size+) (a64-buf-n b))
      ;; --- loop tail: dataset read, stores
      (a64-eor b 16 (%ar (aref rr 2)) (%ar (aref rr 3)))
      (a64-eor-w b 12 12 16)
      (a64-and-mask b 12 12 +cache-line-align-mask+ nil)
      (a64-mov b 17 13)                  ; old ma: read now
      (a64-mov b 13 12)                  ; ma := new mx
      (a64-mov b 12 17)                  ; mx := old ma
      (if light
          (progn
            (a64-add b 17 22 12) (a64-lsr-imm b 17 17 6)      ; item number
            (a64-stp-pre b 0 1 31 -32)
            (a64-str b 2 31 16)
            (a64-ldr b 16 0 +ctx-item-fn+)
            (a64-mov b 1 17)
            (a64-add-imm b 17 0 +ctx-item-out+)
            (a64-mov b 0 2)
            (a64-mov b 2 17)
            (a64-blr b 16)
            (a64-ldr b 2 31 16)
            (a64-ldp-post b 0 1 31 32)
            (a64-add-imm b 19 0 +ctx-item-out+))
          (progn
            (a64-add b 19 2 22)
            (a64-add b 20 19 13)
            (when *a64-dataset-prefetch* (a64-prfm b *a64-dataset-prefetch* 20 0))
            (a64-add b 19 19 12)))
      (loop for i from 0 below 8 by 2
            do (a64-ldp b 16 17 19 (* 8 i))
               (a64-eor b (%ar i) (%ar i) 16)
               (a64-eor b (%ar (1+ i)) (%ar (1+ i)) 17))
      (a64-add b 19 1 15)
      (loop for i from 0 below 8 by 2 do (a64-stp b (%ar i) (%ar (1+ i)) 19 (* 8 i)))
      (dotimes (i 4) (a64-veor b (+ 16 i) (+ 16 i) (+ 20 i)))
      (a64-add b 20 1 14)
      (a64-stp-q b 16 17 20 0)
      (a64-stp-q b 18 19 20 32)
      (a64-mov b 14 31)
      (a64-mov b 15 31)
      (a64-subs-imm b 3 3 1)
      (a64-bcond-to b +a64-ne+ top))
    ;; --- epilogue
    (loop for i from 0 below 8 by 2 do (a64-stp b (%ar i) (%ar (1+ i)) 0 (+ +ctx-r+ (* 8 i))))
    (loop for i from 0 below 8 by 2 do (a64-stp-q b (+ 16 i) (+ 17 i) 0 (+ +ctx-fe+ (* 16 i))))
    (a64-ubfx b 16 21 40 2)
    (a64-str b 16 0 +ctx-rmode+)
    (a64-ldr b 16 0 +ctx-fpcr-saved+)
    (a64-msr-fpcr b 16)
    (a64-ldr b 23 31 48)
    (a64-ldp b 21 22 31 32)
    (a64-ldp b 19 20 31 16)
    (a64-ldp-post b 29 30 31 64)
    (a64-ret b)
    b))

;;; --- AES (ARMv8 crypto): AesGenerator1R fill and AesHash1R ----------------------
;;; x86 AESENC(s,k) = MixColumns(SubBytes(ShiftRows(s))) ^ k = AESMC(AESE(s,0)) ^ k;
;;; AESDEC likewise with AESD/AESIMC.  void fill(ctx, sp, blocks); void hash(ctx, sp, blocks).

(defun %a64-aesenc (b s k) (a64-aese b s 31) (a64-aesmc b s s) (a64-veor b s s k))
(defun %a64-aesdec (b s k) (a64-aesd b s 31) (a64-aesimc b s s) (a64-veor b s s k))

(defun a64-aes-fill-code ()
  (let ((b (make-a64-buf 1024)))
    (a64-movi0 b 31)
    (dotimes (i 4) (a64-ldr-q b i 0 (+ +ctx-aes-state+ (* 16 i))))
    (dotimes (i 4) (a64-ldr-q b (+ 4 i) 0 (+ +ctx-keys+ (* 16 i))))
    (let ((top (a64-buf-n b)))
      (%a64-aesdec b 0 4) (%a64-aesenc b 1 5) (%a64-aesdec b 2 6) (%a64-aesenc b 3 7)
      (a64-stp-q b 0 1 1 0) (a64-stp-q b 2 3 1 32)
      (a64-add-imm b 1 1 64)
      (a64-subs-imm b 2 2 1)
      (a64-bcond-to b +a64-ne+ top))
    (dotimes (i 4) (a64-str-q b i 0 (+ +ctx-aes-state+ (* 16 i))))
    (a64-ret b)
    b))

(defun a64-aes-hash-code ()
  (let ((b (make-a64-buf 1024)))
    (a64-movi0 b 31)
    (dotimes (i 4) (a64-ldr-q b i 0 (+ +ctx-keys+ 64 (* 16 i))))
    (let ((top (a64-buf-n b)))
      (a64-ldp-q b 4 5 1 0) (a64-ldp-q b 6 7 1 32)
      (%a64-aesenc b 0 4) (%a64-aesdec b 1 5) (%a64-aesenc b 2 6) (%a64-aesdec b 3 7)
      (a64-add-imm b 1 1 64)
      (a64-subs-imm b 2 2 1)
      (a64-bcond-to b +a64-ne+ top))
    (dotimes (k 2)
      (a64-ldr-q b 4 0 (+ +ctx-keys+ 128 (* 16 k)))
      (%a64-aesenc b 0 4) (%a64-aesdec b 1 4) (%a64-aesenc b 2 4) (%a64-aesdec b 3 4))
    (dotimes (i 4) (a64-str-q b i 0 (+ +ctx-aes-out+ (* 16 i))))
    (a64-ret b)
    b))

;;; --- SBCL glue -----------------------------------------------------------------

#+sbcl
(progn

(defun %a64-words-into (sap b)
  "Lay B's code and literal pool at SAP and flush the I-cache.  Allocation-free."
  (declare (type sb-sys:system-area-pointer sap) (type a64-buf b) (optimize speed))
  (a64-lay-pool b)
  (let ((words (a64-buf-words b)) (n (a64-buf-n b)))
    (dotimes (i n) (setf (sb-sys:sap-ref-32 sap (* 4 i)) (aref words i)))
    (sb-alien:alien-funcall
     (sb-alien:extern-alien "os_flush_icache" (function sb-alien:void sb-alien:unsigned-long sb-alien:unsigned-long))
     (sb-sys:sap-int sap) (* 4 n))
    sap))

(defun %a64-mmap (bytes prot)
  (let ((addr (sb-alien:alien-funcall
               (sb-alien:extern-alien "mmap" (function sb-sys:system-area-pointer
                                                       sb-sys:system-area-pointer sb-alien:unsigned-long
                                                       sb-alien:int sb-alien:int sb-alien:int sb-alien:long))
               (sb-sys:int-sap 0) bytes prot #x22 -1 0)))
    (when (= (sb-sys:sap-int addr) (ldb (byte 64 0) -1)) (error "mmap of ~d bytes failed" bytes))
    addr))

(defstruct (jit-vm (:include vm) (:constructor %make-jit-vm))
  (ctx (sb-sys:int-sap 0) :type sb-sys:system-area-pointer)
  (sp-sap (sb-sys:int-sap 0) :type sb-sys:system-area-pointer)
  (code (sb-sys:int-sap 0) :type sb-sys:system-area-pointer)       ; the program
  (aes (sb-sys:int-sap 0) :type sb-sys:system-area-pointer)        ; fill at 0, hash at 2048
  (light nil)
  (buf (make-a64-buf 16384 1024) :type a64-buf)
  (starts (make-array (1+ +program-size+) :element-type 'fixnum) :type (simple-array fixnum (*)))
  (h (words 8) :type words)
  (bbuf (octets 128) :type octets)
  (out (octets 32) :type octets))

(defun make-jit-vm (cache dataset)
  "A VM that runs programs as native AArch64 code: fast mode with DATASET, light
mode (dataset items computed natively from CACHE) when DATASET is NIL."
  (let* ((ctx (%a64-mmap +ctx-bytes+ 3))
         (sp (%a64-mmap 2097152 3))
         (code (%a64-mmap 262144 7))
         (aes (%a64-mmap 8192 7))
         (vm (%make-jit-vm :cache cache :dataset dataset :ctx ctx :sp-sap sp :code code :aes aes
                           :light (null dataset))))
    (setf (sb-sys:sap-ref-sap ctx +ctx-sp+) sp
          (sb-sys:sap-ref-64 ctx +ctx-iterations+) +program-iterations+
          (sb-sys:sap-ref-64 ctx +ctx-rmode+) 0)
    (if dataset
        (setf (sb-sys:sap-ref-sap ctx +ctx-ds+) (dataset-sap dataset))
        (let ((mem (cache-memory cache)))
          ;; the cache memory must not move: copy it out of the heap once
          (let ((m (%a64-mmap (* 8 (length mem)) 3)))
            (sb-sys:with-pinned-objects (mem)
              (dotimes (i (length mem)) (setf (sb-sys:sap-ref-64 m (* 8 i)) (aref mem i))))
            (setf (sb-sys:sap-ref-sap ctx +ctx-item-mem+) m
                  (sb-sys:sap-ref-sap ctx +ctx-item-fn+)
                  (%a64-install (a64-superscalar-item-code (cache-programs cache) :preserve t))
                  (sb-sys:sap-ref-64 ctx +ctx-light+) 1))))
    (dotimes (k 2)
      (setf (sb-sys:sap-ref-64 ctx (+ +ctx-mmask+ (* 8 k))) #x00FFFFFFFFFFFFFF
            (sb-sys:sap-ref-64 ctx (+ +ctx-fscal+ (* 8 k))) #x80F0000000000000))
    (let ((keys (concatenate 'octets (%aes-words *gen1r-keys*) (%aes-words *hash1r-state*)
                             (%aes-words *hash1r-xkeys*))))
      (dotimes (i (length keys)) (setf (sb-sys:sap-ref-8 ctx (+ +ctx-keys+ i)) (aref keys i))))
    (%a64-words-into aes (a64-aes-fill-code))
    (%a64-words-into (sb-sys:sap+ aes 2048) (a64-aes-hash-code))
    vm))

(defun jit-run-program (vm)
  "Compile and run VM's decoded program natively; r / f / e land in (vm-r vm), (vm-fl vm)."
  (let ((ctx (jit-vm-ctx vm)) (fl (vm-fl vm)))
    (setf (sb-sys:sap-ref-32 ctx +ctx-ma+) (vm-ma vm)
          (sb-sys:sap-ref-32 ctx +ctx-mx+) (ldb (byte 32 0) (vm-mx vm))
          (sb-sys:sap-ref-32 ctx +ctx-spa0+) (ldb (byte 32 0) (vm-mx vm))
          (sb-sys:sap-ref-32 ctx +ctx-spa1+) (vm-ma vm)
          (sb-sys:sap-ref-64 ctx +ctx-emask+) (vm-emask0 vm)
          (sb-sys:sap-ref-64 ctx (+ 8 +ctx-emask+)) (vm-emask1 vm)
          (sb-sys:sap-ref-64 ctx +ctx-ds-offset+) (vm-dataset-offset vm))
    (dotimes (i 8)
      (setf (sb-sys:sap-ref-64 ctx (+ +ctx-a+ (* 8 i))) (d->u64 (aref fl (+ 16 i)))))
    (%a64-words-into (jit-vm-code vm) (a64-program-code vm (a64-reset (jit-vm-buf vm)) (jit-vm-light vm)
                                                        (jit-vm-starts vm)))
    (sb-alien:alien-funcall
     (sb-alien:sap-alien (jit-vm-code vm) (function sb-alien:void sb-sys:system-area-pointer)) ctx)
    (let ((r (vm-r vm)))
      (dotimes (i 8) (setf (aref r i) (sb-sys:sap-ref-64 ctx (+ +ctx-r+ (* 8 i))))))
    (dotimes (i 16)
      (setf (aref fl i) (u64->d (sb-sys:sap-ref-64 ctx (+ +ctx-fe+ (* 8 i))))))))

(defmacro %a64-call-aes (fn ctx sp blocks)
  `(sb-alien:alien-funcall
    (sb-alien:sap-alien ,fn (function sb-alien:void sb-sys:system-area-pointer
                                      sb-sys:system-area-pointer sb-alien:unsigned-long))
    ,ctx ,sp ,blocks))

(defun jit-hash-octets (vm data len)
  "RandomX hash of DATA[0,LEN) on a JIT-VM; the 32-octet result is (jit-vm-out vm)."
  (declare (type octets data) (type fixnum len))
  (let ((ctx (jit-vm-ctx vm)) (temp (vm-temp vm)) (h (jit-vm-h vm)) (buf (jit-vm-bbuf vm))
        (aes (jit-vm-aes vm)))
    (blake2b-words 64 data 0 len h buf)
    (replace temp h)
    (dotimes (i 8) (setf (sb-sys:sap-ref-64 ctx (+ +ctx-aes-state+ (* 8 i))) (aref temp i)))
    (%a64-call-aes aes ctx (jit-vm-sp-sap vm) (floor 2097152 64))
    (dotimes (i 8) (setf (aref temp i) (sb-sys:sap-ref-64 ctx (+ +ctx-aes-state+ (* 8 i)))))
    (setf (sb-sys:sap-ref-64 ctx +ctx-rmode+) 0)
    (dotimes (chain +program-count+)
      (fill-aes-4r temp (vm-prog vm) (+ 16 +program-size+))
      (decode-program vm)
      (jit-run-program vm)
      (when (< chain (1- +program-count+))
        (blake2b-words 64 (register-file vm) 0 256 h buf)
        (replace temp h)))
    (%a64-call-aes (sb-sys:sap+ aes 2048) ctx (jit-vm-sp-sap vm) (floor 2097152 64))
    (let ((rf (register-file vm)) (out (jit-vm-out vm)))
      (dotimes (i 64) (setf (aref rf (+ 192 i)) (sb-sys:sap-ref-8 ctx (+ +ctx-aes-out+ i))))
      (blake2b-words 32 rf 0 256 h buf)
      (dotimes (i 4) (store64 out (* 8 i) (aref h i)))
      out)))

(defun jit-hash (vm input)
  "RandomX hash (fresh 32 octets) of INPUT (string or octets) on a JIT-VM."
  (let ((data (to-octets input)))
    (copy-seq (jit-hash-octets vm data (length data)))))

(defun jit-vm-free (vm)
  "Release a JIT-VM's native memory (context, scratchpad, code; not the light-mode
item function or cache copy, which belong to the cache)."
  (flet ((unmap (sap bytes)
           (sb-alien:alien-funcall
            (sb-alien:extern-alien "munmap" (function sb-alien:int sb-sys:system-area-pointer sb-alien:unsigned-long))
            sap bytes)))
    (unmap (jit-vm-ctx vm) +ctx-bytes+)
    (unmap (jit-vm-sp-sap vm) 2097152)
    (unmap (jit-vm-code vm) 262144)
    (unmap (jit-vm-aes vm) 8192))
  (setf (jit-vm-ctx vm) (sb-sys:int-sap 0) (jit-vm-sp-sap vm) (sb-sys:int-sap 0)
        (jit-vm-code vm) (sb-sys:int-sap 0) (jit-vm-aes vm) (sb-sys:int-sap 0))
  nil)

)
