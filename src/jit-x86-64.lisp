;;;; x86-64 native backend.
;;;;
;;;; Each RandomX program is compiled to machine code with SBCL's own
;;;; assembler (sb-assem / sb-x86-64-asm).  Running the assembler for every
;;;; instruction of every program would cost ~85 us per program, so each
;;;; instruction *shape* is assembled once into a byte template: it is
;;;; assembled with two different probe immediates, and the bytes that differ
;;;; locate the immediate field.  Emitting a program is then template copies
;;;; plus immediate patches, and rel32 branch fixups.
;;;;
;;;; Register assignment (same spirit as RandomX's own JIT):
;;;;   r8-r15   VM integer registers r0-r7
;;;;   xmm0-3   f0-f3      xmm4-7  e0-e3      xmm8-11  a0-a3
;;;;   xmm12    temporary  xmm13   E mantissa mask   xmm14 E exponent mask
;;;;   xmm15    FSCAL mask
;;;;   rsi      scratchpad      rdi  dataset      rbp  context block
;;;;   rbx      loop counter    rax, rcx, rdx  temporaries
;;;; Native code touches only foreign memory, so the Lisp GC may run freely
;;;; while it executes.

(in-package #:apothecary.randomx)

(defun %mmap-exec (bytes)
  (let ((addr (sb-alien:alien-funcall
               (sb-alien:extern-alien "mmap" (function sb-sys:system-area-pointer
                                                       sb-sys:system-area-pointer sb-alien:unsigned-long
                                                       sb-alien:int sb-alien:int sb-alien:int sb-alien:long))
               (sb-sys:int-sap 0) bytes 7 #x22 -1 0)))  ; PROT_READ|WRITE|EXEC
    (when (= (sb-sys:sap-int addr) (ldb (byte 64 0) -1))
      (error "mmap(PROT_EXEC) of ~d bytes failed" bytes))
    addr))

;;; --- assembling with SBCL's assembler -------------------------------------

(defmacro asm (&body insts)
  "Assemble INSTS (sb-assem:inst forms without the INST) to an octet vector."
  (let ((seg (gensym)))
    `(let ((,seg (sb-assem:make-segment)))
       (sb-assem:assemble (,seg)
         ,@(loop for i in insts
                 collect (if (eq (first i) :lisp)
                             `(progn ,@(rest i))
                             `(sb-assem:inst ,@i))))
       (sb-assem::finalize-segment ,seg)
       (coerce (sb-assem:segment-contents-as-vector ,seg) 'octets))))

(defun %xmm (n) (sb-x86-64-asm::get-fpr :xmm n))
(defun %r (n)                           ; VM register n -> r8..r15
  (svref (vector sb-vm::r8-tn sb-vm::r9-tn sb-vm::r10-tn sb-vm::r11-tn
                 sb-vm::r12-tn sb-vm::r13-tn sb-vm::r14-tn sb-vm::r15-tn)
         n))
(defmacro ea (&rest args) `(sb-x86-64-asm::ea ,@args))

(defmacro with-regs (&body body)
  `(let ((rax sb-vm::rax-tn) (rbx sb-vm::rbx-tn) (rcx sb-vm::rcx-tn) (rdx sb-vm::rdx-tn)
         (rsi sb-vm::rsi-tn) (rdi sb-vm::rdi-tn) (rbp sb-vm::rbp-tn)
         (r12 sb-vm::r12-tn) (r13 sb-vm::r13-tn) (r14 sb-vm::r14-tn) (r15 sb-vm::r15-tn))
     (declare (ignorable rax rbx rcx rdx rsi rdi rbp r12 r13 r14 r15))
     ,@body))

;;; --- templates --------------------------------------------------------------

(defun %template-words (bytes)
  "BYTES as little-endian u64 words, zero-padded: templates are stored a word at a time."
  (let ((w (make-array (ceiling (length bytes) 8) :element-type '(unsigned-byte 64) :initial-element 0)))
    (dotimes (i (length bytes) w)
      (setf (aref w (floor i 8)) (logior (aref w (floor i 8)) (ash (aref bytes i) (* 8 (mod i 8))))))))

(defstruct (template (:constructor make-template (bytes patch-at patch-size
                                                  &aux (words (%template-words bytes)))))
  (bytes nil :type octets)
  (words nil :type (simple-array (unsigned-byte 64) (*)))
  (patch-at -1 :type fixnum)
  (patch-size 0 :type fixnum))

(defconstant +probe32-a+ #x12345678)
(defconstant +probe32-b+ #x23456789)
(defconstant +probe64-a+ #x1122334455667788)
(defconstant +probe64-b+ #x2233445566778899)

(defun make-template-from (emitter wide)
  "EMITTER is a function of one immediate returning octets.  Assemble it with
two probes and record where the immediate lives."
  (let* ((a (funcall emitter (if wide +probe64-a+ +probe32-a+)))
         (b (funcall emitter (if wide +probe64-b+ +probe32-b+))))
    (assert (= (length a) (length b)))
    (let ((diff (loop for i below (length a) unless (= (aref a i) (aref b i)) collect i)))
      (if (null diff)
          (make-template a -1 0)
          (let ((size (1+ (- (car (last diff)) (first diff)))))
            (assert (= size (if wide 8 4)))
            (make-template a (first diff) size))))))

(sb-ext:defglobal **templates** (make-hash-table :test 'equal :synchronized t))

(defmacro deftemplate-key (key (imm &key wide) &body insts)
  "The template for KEY, assembling INSTS (with IMM bound to the probe) on first use.
KEY is only used for the shared table; callers look up their own cache first."
  `(let ((k ,key))
     (or (gethash k **templates**)
         (setf (gethash k **templates**)
               (make-template-from (lambda (,imm) (declare (ignorable ,imm)) (with-regs (asm ,@insts)))
                                   ,wide)))))

;;; --- per-instruction templates --------------------------------------------

(defun %instruction-template (key op d s mask aux)
  (macrolet ((mem-to (reg &body insts)
               ;; INSTS use (ea 0 rsi REG); address of [r_s + imm] & mask in REG,
               ;; or a constant displacement when s is the zero register.
               `(if (= s +zero-reg+)
                    (deftemplate-key key (imm)
                      ,@(subst '(ea imm rsi) `(ea 0 rsi ,reg) insts :test #'equal))
                    (deftemplate-key key (imm)
                      (lea :dword ,reg (ea (sb-c::mask-signed-field 32 imm) (%r s)))
                      (and :dword ,reg mask)
                      ,@insts))))
    (ecase op
      (#.(op :iadd-rs)
       (if (= d +register-needs-displacement+)
           (deftemplate-key key (imm)
             (lea (%r d) (ea (sb-c::mask-signed-field 32 imm) (%r d) (%r s) (ash 1 aux))))
           (deftemplate-key key (imm)
             (lea (%r d) (ea 0 (%r d) (%r s) (ash 1 aux))))))
      (#.(op :iadd-m) (mem-to rax (add (%r d) (ea 0 rsi rax))))
      (#.(op :isub-r) (deftemplate-key key (imm) (sub (%r d) (%r s))))
      (#.(op :isub-i) (deftemplate-key key (imm) (sub (%r d) (sb-c::mask-signed-field 32 imm))))
      (#.(op :isub-m) (mem-to rax (sub (%r d) (ea 0 rsi rax))))
      (#.(op :imul-r) (deftemplate-key key (imm) (imul (%r d) (%r s))))
      (#.(op :imul-i) (deftemplate-key key (imm :wide t)
                        (mov rax imm) (imul (%r d) rax)))
      (#.(op :imul-m) (mem-to rax (imul (%r d) (ea 0 rsi rax))))
      (#.(op :imulh-r) (deftemplate-key key (imm)
                         (mov rax (%r d)) (mul (%r s)) (mov (%r d) rdx)))
      (#.(op :imulh-m) (mem-to rcx (mov rax (%r d)) (mul :qword (ea 0 rsi rcx)) (mov (%r d) rdx)))
      (#.(op :ismulh-r) (deftemplate-key key (imm)
                          (mov rax (%r d)) (imul (%r s)) (mov (%r d) rdx)))
      (#.(op :ismulh-m) (mem-to rcx (mov rax (%r d)) (imul :qword (ea 0 rsi rcx)) (mov (%r d) rdx)))
      (#.(op :ineg-r) (deftemplate-key key (imm) (neg (%r d))))
      (#.(op :ixor-r) (deftemplate-key key (imm) (xor (%r d) (%r s))))
      (#.(op :ixor-i) (deftemplate-key key (imm) (xor (%r d) (sb-c::mask-signed-field 32 imm))))
      (#.(op :ixor-m) (mem-to rax (xor (%r d) (ea 0 rsi rax))))
      (#.(op :iror-r) (deftemplate-key key (imm) (mov :dword rcx (%r s)) (ror (%r d) :cl)))
      (#.(op :irol-r) (deftemplate-key key (imm) (mov :dword rcx (%r s)) (rol (%r d) :cl)))
      ;; rotation counts are part of the key
      (#.(op :iror-i) (deftemplate-key key (imm) (ror (%r d) aux)))
      (#.(op :irol-i) (deftemplate-key key (imm) (rol (%r d) aux)))
      (#.(op :iswap-r) (deftemplate-key key (imm) (xchg (%r d) (%r s))))
      (#.(op :fswap-r) (deftemplate-key key (imm)
                         (shufpd (%xmm (ash d -1)) (%xmm (ash d -1)) 1)))
      (#.(op :fadd-r) (deftemplate-key key (imm) (addpd (%xmm (ash d -1)) (%xmm (ash s -1)))))
      (#.(op :fsub-r) (deftemplate-key key (imm) (subpd (%xmm (ash d -1)) (%xmm (ash s -1)))))
      (#.(op :fmul-r) (deftemplate-key key (imm) (mulpd (%xmm (ash d -1)) (%xmm (ash s -1)))))
      (#.(op :fadd-m) (mem-to rax (cvtdq2pd (%xmm 12) (ea 0 rsi rax)) (addpd (%xmm (ash d -1)) (%xmm 12))))
      (#.(op :fsub-m) (mem-to rax (cvtdq2pd (%xmm 12) (ea 0 rsi rax)) (subpd (%xmm (ash d -1)) (%xmm 12))))
      (#.(op :fdiv-m) (mem-to rax (cvtdq2pd (%xmm 12) (ea 0 rsi rax))
                              (andpd (%xmm 12) (%xmm 13)) (orpd (%xmm 12) (%xmm 14))
                              (divpd (%xmm (ash d -1)) (%xmm 12))))
      (#.(op :fscal-r) (deftemplate-key key (imm) (xorpd (%xmm (ash d -1)) (%xmm 15))))
      (#.(op :fsqrt-r) (deftemplate-key key (imm) (sqrtpd (%xmm (ash d -1)) (%xmm (ash d -1)))))
      (#.(op :cfround)
       (deftemplate-key key (imm)
         (mov rax (%r s))
         (:lisp (unless (zerop aux) (sb-assem:inst ror rax aux)))
         (and :dword rax 3) (shl :dword rax 13) (or :dword rax +mxcsr-default+)
         (mov :dword (ea +ctx-tmp+ rbp) rax) (ldmxcsr (ea +ctx-tmp+ rbp))))
      (#.(op :istore)
       (deftemplate-key key (imm)
         (lea :dword rax (ea (sb-c::mask-signed-field 32 imm) (%r d)))
         (and :dword rax mask)
         (mov (ea 0 rsi rax) (%r s))))
      (#.(op :cbranch)
       ;; add dst, cimm; test dst, mask; then a rel32 JZ appended by the caller
       (deftemplate-key key (imm)
         (add (%r d) (sb-c::mask-signed-field 32 imm))
         (test (%r d) mask)))
      (#.(op :nop) (deftemplate-key key (imm))))))

;;; --- loop header / tail and fixed prologue/epilogue -----------------------

(defun prologue-template ()
  (deftemplate-key (ash 1 26) (imm)
    (push rbx) (push rbp) (push r12) (push r13) (push r14) (push r15)
    (mov rbp sb-vm::rdi-tn)
    (stmxcsr (ea +ctx-mxcsr-saved+ rbp)) (ldmxcsr (ea +ctx-mxcsr+ rbp))
    (mov rsi (ea +ctx-sp+ rbp)) (mov rdi (ea +ctx-ds+ rbp))
    (:lisp (dotimes (i 8) (sb-assem:inst xor :dword (%r i) (%r i))))
    (:lisp (dotimes (i 4) (sb-assem:inst movupd (%xmm (+ 8 i)) (ea (+ +ctx-a+ (* 16 i)) rbp))))
    (movupd (%xmm 13) (ea +ctx-mmask+ rbp))
    (movupd (%xmm 14) (ea +ctx-emask+ rbp))
    (movupd (%xmm 15) (ea +ctx-fscal+ rbp))
    (mov :dword rbx (ea +ctx-iterations+ rbp))))

(defun loop-head-template (rr0 rr1)
  (deftemplate-key (+ (ash 3 26) (* 8 rr0) rr1) (imm)
    (mov rax (%r rr0)) (xor rax (%r rr1))
    (mov rdx rax) (shr rdx 32)
    (mov :dword rcx (ea +ctx-spa0+ rbp)) (xor :dword rcx rax) (and :dword rcx +l3-mask64+)
    (mov :dword (ea +ctx-spa0+ rbp) rcx)
    (mov :dword rax (ea +ctx-spa1+ rbp)) (xor :dword rax rdx) (and :dword rax +l3-mask64+)
    (mov :dword (ea +ctx-spa1+ rbp) rax)
    (:lisp (dotimes (i 8) (sb-assem:inst xor (%r i) (ea (* 8 i) rsi rcx))))
    (:lisp (dotimes (i 8) (sb-assem:inst cvtdq2pd (%xmm i) (ea (* 8 i) rsi rax))))
    (:lisp (loop for i from 4 below 8
                 do (sb-assem:inst andpd (%xmm i) (%xmm 13))
                    (sb-assem:inst orpd (%xmm i) (%xmm 14))))))

(defun loop-tail-template (rr2 rr3)
  (deftemplate-key (+ (ash 4 26) (* 8 rr2) rr3) (imm)
    (mov rax (%r rr2)) (xor rax (%r rr3))
    (mov :dword rdx (ea +ctx-mx+ rbp)) (xor :dword rdx rax)
    (and :dword rdx +cache-line-align-mask+)
    (mov :dword rax (ea +ctx-ma+ rbp))
    (mov :dword (ea +ctx-ma+ rbp) rdx)
    (mov :dword (ea +ctx-mx+ rbp) rax)
    (add rdx (ea +ctx-ds-offset+ rbp))
    (prefetch :nta (ea 0 rdi rdx))
    (add rax (ea +ctx-ds-offset+ rbp))
    (:lisp (dotimes (i 8) (sb-assem:inst xor (%r i) (ea (* 8 i) rdi rax))))
    (mov :dword rax (ea +ctx-spa1+ rbp))
    (:lisp (dotimes (i 8) (sb-assem:inst mov (ea (* 8 i) rsi rax) (%r i))))
    (:lisp (dotimes (i 4) (sb-assem:inst xorpd (%xmm i) (%xmm (+ 4 i)))))
    (mov :dword rax (ea +ctx-spa0+ rbp))
    (:lisp (dotimes (i 4) (sb-assem:inst movupd (ea (* 16 i) rsi rax) (%xmm i))))
    (mov :dword (ea +ctx-spa0+ rbp) 0)
    (mov :dword (ea +ctx-spa1+ rbp) 0)
    (dec :dword rbx)))

(defun epilogue-template ()
  (deftemplate-key (ash 2 26) (imm)
    (:lisp (dotimes (i 8) (sb-assem:inst mov (ea (+ +ctx-r+ (* 8 i)) rbp) (%r i))))
    (:lisp (dotimes (i 8) (sb-assem:inst movupd (ea (+ +ctx-fe+ (* 16 i)) rbp) (%xmm i))))
    (stmxcsr (ea +ctx-mxcsr+ rbp)) (ldmxcsr (ea +ctx-mxcsr-saved+ rbp))
    (pop r15) (pop r14) (pop r13) (pop r12) (pop rbp) (pop rbx)
    (ret)))

;;; --- program compilation ---------------------------------------------------

(declaim (inline %put-bytes %put-template))
(defun %put-bytes (sap at bytes)
  (declare (type octets bytes) (type fixnum at) (type sb-sys:system-area-pointer sap)
           (optimize speed (safety 0)))
  (let ((n (length bytes)))
    (dotimes (i n) (setf (sb-sys:sap-ref-8 sap (+ at i)) (aref bytes i)))
    (+ at n)))

(defun %put-template (sap at tpl imm)
  "Write TPL at AT, a word at a time (so up to 7 bytes past its end, which the next
template, a jump fixup or the buffer's slack absorbs), patch in IMM, return the end."
  (declare (type template tpl) (type fixnum at) (type u64 imm)
           (type sb-sys:system-area-pointer sap) (optimize speed (safety 0)))
  (let ((words (template-words tpl)))
    (dotimes (i (length words))
      (setf (sb-sys:sap-ref-64 sap (+ at (* 8 i))) (aref words i))))
  (case (template-patch-size tpl)
    (4 (setf (sb-sys:sap-ref-32 sap (+ at (template-patch-at tpl))) (ldb (byte 32 0) imm)))
    (8 (setf (sb-sys:sap-ref-64 sap (+ at (template-patch-at tpl))) (ldb (byte 64 0) imm))))
  (+ at (length (template-bytes tpl))))

(defun %put-rel32-jump (sap at opcode2 target)
  "Two-byte 0F xx rel32 conditional jump to absolute code offset TARGET."
  (setf (sb-sys:sap-ref-8 sap at) #x0F
        (sb-sys:sap-ref-8 sap (+ at 1)) opcode2
        (sb-sys:sap-ref-32 sap (+ at 2)) (ldb (byte 32 0) (- target (+ at 6))))
  (+ at 6))

;;; INSTRUCTION-KEY and INSTRUCTION-IMMEDIATE without branches: per-op masks say
;;; which fields make up an op's shape.  Their CASEs on random opcodes mispredicted
;;; several times an instruction, most of what compiling cost.  FAST-KEY must equal
;;; INSTRUCTION-KEY, whose keys modus's dumped templates use (test/jit-keys.lisp).

;; DEFGLOBAL evaluates its value at compile time too
(eval-when (:compile-toplevel :load-toplevel :execute)
(defun %key-masks ()
  "A (64 x 8) fixnum table, per op: d mask, s mask, m mask, const flag, x from aux,
x from imm, x from cbranch mask length, immediate masked when s is the zero register."
  (let ((v (make-array (* 64 8) :element-type 'fixnum :initial-element 0)))
    (dotimes (o (length *ops*) v)
      (flet ((set-row (d s m c xa xi xl memi)
               (loop for x in (list d s m c xa xi xl memi) for j from 0
                     do (setf (aref v (+ (* 8 o) j)) x))))
        (cond ((= o (op :cbranch)) (set-row 31 0 0 0 0 0 63 0))
              ((= o (op :iadd-rs)) (set-row 31 31 0 0 63 0 0 0))
              ((member o (list (op :iror-i) (op :irol-i))) (set-row 31 0 0 0 0 63 0 0))
              ((= o (op :cfround)) (set-row 0 31 0 0 0 63 0 0))
              ((member o (list (op :isub-i) (op :imul-i) (op :ineg-r) (op :ixor-i)
                               (op :fswap-r) (op :fscal-r) (op :fsqrt-r)))
               (set-row 31 0 0 0 0 0 0 0))
              ((= o (op :nop)) (set-row 0 0 0 0 0 0 0 0))
              (t (set-row 31 31 7 1 0 0 0
                          (if (member o (list (op :iadd-m) (op :isub-m) (op :imul-m) (op :imulh-m)
                                              (op :ismulh-m) (op :ixor-m)))
                              1 0))))))))

(defun %mask-codes ()
  "MASK-CODE by the mask's integer length (only L1/L2/L3 masks reach it)."
  (let ((v (make-array 64 :element-type 'fixnum :initial-element 0)))
    (setf (aref v (integer-length +l1-mask+)) 1 (aref v (integer-length +l2-mask+)) 2
          (aref v (integer-length +l3-mask+)) 3)
    v)))

(declaim (type (simple-array fixnum (512)) **key-masks**)
         (type (simple-array fixnum (64)) **mask-codes**))
(sb-ext:defglobal **key-masks** (%key-masks))
(sb-ext:defglobal **mask-codes** (%mask-codes))

(declaim (inline fast-key fast-immediate))
(defun fast-key (op d s mask aux imm)
  (declare (type fixnum op d s mask aux) (type u64 imm) (optimize speed (safety 0)))
  (let* ((km **key-masks**) (r (* 8 op))
         (x (logior (logand aux (aref km (+ r 4)))
                    (logand (ldb (byte 6 0) imm) (aref km (+ r 5)))
                    (logand (integer-length (ash mask -8)) (aref km (+ r 6))))))
    (declare (type fixnum r x))
    (logior op
            (ash (logand d (aref km r)) 6)
            (ash (logand s (aref km (+ r 1))) 11)
            (ash x 16)
            (ash (logand (aref **mask-codes** (integer-length mask)) (aref km (+ r 2))) 22)
            (ash (logand (ldb (byte 1 3) s) (aref km (+ r 3))) 25))))

(defun fast-immediate (op s imm mask)
  (declare (type fixnum op s mask) (type u64 imm) (optimize speed (safety 0)))
  ;; masked when s is the zero register (8) on an integer memory op
  (let ((sel (logand (ldb (byte 1 3) s) (aref **key-masks** (+ (* 8 op) 7)))))
    (declare (type bit sel))
    (logand imm (ldb (byte 64 0) (logior mask (- sel 1))))))

;;; Instruction templates for compilation live in one flat table shared by every VM:
;;; open addressing on the 26-bit shape key, values packing where the bytes sit in
;;; one word vector.  A per-VM hash table of template objects was a few hundred KB
;;; per thread of scattered heap that each compile walked: with 48 threads it pushed
;;; the RandomX working set out of L2/L3 (compile cost 0.47 ms/hash at 48 threads vs
;;; 0.21 at 8).  Readers take no lock: an entry's words and value are stored before
;;; its key, and x86 keeps stores in order.

(defconstant +tpl-slots+ 32768)
(defconstant +tpl-word-cap+ 131000)
(defconstant +tpl-copy-words+ 5)        ; every instruction template is <= 40 bytes
(declaim (type (simple-array (unsigned-byte 32) (#.+tpl-slots+)) **tpl-keys** **tpl-vals**)
         (type (simple-array (unsigned-byte 64) (#.(+ +tpl-word-cap+ +tpl-copy-words+))) **tpl-words**))
(sb-ext:defglobal **tpl-keys** (make-array +tpl-slots+ :element-type '(unsigned-byte 32)
                                                        :initial-element #xFFFFFFFF))
(sb-ext:defglobal **tpl-vals** (make-array +tpl-slots+ :element-type '(unsigned-byte 32)))
(sb-ext:defglobal **tpl-words** (make-array (+ +tpl-word-cap+ +tpl-copy-words+) :element-type '(unsigned-byte 64)))
(sb-ext:defglobal **tpl-word-n** 0)
(sb-ext:defglobal **tpl-lock** (sb-thread:make-mutex :name "apothecary templates"))

(declaim (inline %tpl-slot))
(defun %tpl-slot (key)
  "KEY's slot: where it is, or the empty slot where it would go."
  (declare (type (unsigned-byte 26) key) (optimize speed (safety 0)))
  (let ((keys **tpl-keys**)
        (i (ldb (byte 15 0) (ash (* key 2654435761) -17))))
    (declare (type fixnum i))
    (loop (let ((k (aref keys i)))
            (when (or (= k key) (= k #xFFFFFFFF)) (return i))
            (setf i (logand (1+ i) (1- +tpl-slots+)))))))

(defun %tpl-add (key op d s mask x)
  "Assemble KEY's template into the flat table (under the lock); return its value."
  (sb-thread:with-mutex (**tpl-lock**)
    (let ((slot (%tpl-slot key)))
      (if (= (aref **tpl-keys** slot) key)
          (aref **tpl-vals** slot)
          (let* ((tpl (%instruction-template key op d s mask x))
                 (words (template-words tpl))
                 (n (length (template-bytes tpl)))
                 (off **tpl-word-n**)
                 (psize (template-patch-size tpl))
                 ;; no immediate: "patch" at the end, where the next write lands anyway
                 (lo (if (zerop psize) n (template-patch-at tpl)))
                 (val (logior (ash (1+ off) 13) (ash n 7) (ash lo 1) (if (= psize 8) 1 0))))
            (assert (and (<= n (* 8 +tpl-copy-words+)) (< lo 64)
                         (<= (+ off (length words)) +tpl-word-cap+)))
            (replace **tpl-words** words :start1 off)
            (setf **tpl-word-n** (+ off (length words))
                  (aref **tpl-vals** slot) val)
            (sb-thread:barrier (:write))
            (setf (aref **tpl-keys** slot) key)
            (when (> (* 2 **tpl-word-n**) +tpl-word-cap+) (warn "template table half full"))
            val)))))

(declaim (inline %put-flat))
(defun %put-flat (sap at val imm)
  "Write the flat-table template VAL at AT, patch IMM, return the end.  Branch-free:
always 5 words (up to 39 bytes past the end) and two 4-byte patch stores, the high
half going to the template's end unless the immediate is 8 bytes.  Bytes past the
end are rewritten by the next template, a jump fixup or the loop tail."
  (declare (type (unsigned-byte 32) val) (type fixnum at) (type u64 imm)
           (type sb-sys:system-area-pointer sap) (optimize speed (safety 0)))
  (let* ((words **tpl-words**) (off (1- (ash val -13))) (n (ldb (byte 6 7) val))
         (lo (ldb (byte 6 1) val)) (wide (ldb (byte 1 0) val))
         (hi (+ n (* wide (- (+ lo 4) n)))))
    (declare (type fixnum off n lo hi) (type bit wide))
    (dotimes (i +tpl-copy-words+)
      (setf (sb-sys:sap-ref-64 sap (+ at (* 8 i))) (aref words (+ off i))))
    (setf (sb-sys:sap-ref-32 sap (+ at lo)) (ldb (byte 32 0) imm)
          (sb-sys:sap-ref-32 sap (+ at hi)) (ldb (byte 32 32) imm))
    (+ at n)))

(defun jit-compile-program (vm code)
  "Write native code for VM's decoded program into the CODE buffer (a SAP).
Allocation-free once the shared template table is warm."
  (declare (optimize speed (safety 0)) (type sb-sys:system-area-pointer code))
  (let* ((ops (vm-op vm)) (dsts (vm-dst vm)) (srcs (vm-src vm)) (imms (vm-imm vm))
         (masks (vm-mask vm)) (auxs (vm-aux vm)) (rr (vm-read-regs vm))
         (starts (jit-vm-starts vm)) (fixups (jit-vm-fixups vm)) (nfix 0)
         (cache (jit-vm-templates vm))
         (at 0))
    (declare (type fixnums ops dsts srcs masks auxs rr starts fixups) (type words imms)
             (type fixnum at nfix) (type hash-table cache))
    ;; the 4 frame templates come from the VM's own small cache: **templates** is
    ;; locked, and 4 lookups per program from 48 threads was a contended lock
    (macrolet ((cached (key form)
                 `(let ((k ,key))
                    (or (gethash k cache) (setf (gethash k cache) ,form)))))
    (setf at (%put-template code at (cached (ash 1 26) (prologue-template)) 0))
    (let ((loop-top at))
      (setf at (%put-template code at (cached (+ (ash 3 26) (* 8 (aref rr 0)) (aref rr 1))
                                              (loop-head-template (aref rr 0) (aref rr 1)))
                              0))
      (dotimes (pc +program-size+)
        (setf (aref starts pc) at)
        (let* ((op (aref ops pc)) (d (aref dsts pc)) (s (aref srcs pc))
               (mask (aref masks pc)) (aux (aref auxs pc)) (imm (aref imms pc))
               (key (fast-key op d s mask aux imm))
               (slot (%tpl-slot key))
               (val (if (= (aref **tpl-keys** slot) key)
                        (aref **tpl-vals** slot)
                        (%tpl-add key op d s mask (ldb (byte 6 16) key)))))
          (declare (type fixnum op d s mask aux key slot) (type (unsigned-byte 32) val))
          (setf at (%put-flat code at val (fast-immediate op s imm mask)))
          (when (= op (op :cbranch))
            (setf (aref fixups nfix) at (aref fixups (1+ nfix)) (1+ aux))
            (incf nfix 2)
            (setf at (+ at 6)))))
      (setf (aref starts +program-size+) at)
      (loop for i of-type fixnum from 0 below nfix by 2
            do (%put-rel32-jump code (aref fixups i) #x84 (aref starts (aref fixups (1+ i)))))
      (setf at (%put-template code at (cached (+ (ash 4 26) (* 8 (aref rr 2)) (aref rr 3))
                                              (loop-tail-template (aref rr 2) (aref rr 3)))
                              0))
      (setf at (%put-rel32-jump code at #x85 loop-top)))
    (%put-template code at (cached (ash 2 26) (epilogue-template)) 0))))

;;; --- AES-NI helpers ----------------------------------------------------------

(defun install-aes-constants (ctx)
  ;; +0 gen1r keys (64), +64 hash1r initial state (64), +128 hash1r xkeys (32),
  ;; +160 gen4r keys (128)
  (let ((bytes (concatenate 'octets (%aes-words *gen1r-keys*) (%aes-words *hash1r-state*)
                            (%aes-words *hash1r-xkeys*) (%aes-words *gen4r-keys*))))
    (%put-bytes ctx +ctx-keys+ bytes)))

(defun %loop-code (head body tail)
  "HEAD, then BODY repeated while the flags say NZ (body must end with DEC), then TAIL."
  (let* ((jump (octets 6))
         (rel (- (+ (length body) 6))))
    (setf (aref jump 0) #x0F (aref jump 1) #x85)
    (store32 jump 2 (ldb (byte 32 0) rel))
    (concatenate 'octets head body jump tail)))

(defun aes-code ()
  "Native AesGenerator1R fill, AesHash1R and AesGenerator4R, each taking (ctx, out,
blocks).  The 4R generator reads its state from the ctx and leaves it there."
  (with-regs
    (values
     (%loop-code
      (asm (:lisp (dotimes (i 4) (sb-assem:inst movdqu (%xmm i) (ea (+ +ctx-aes-state+ (* 16 i)) rdi))))
           (:lisp (dotimes (i 4) (sb-assem:inst movdqu (%xmm (+ 4 i)) (ea (+ +ctx-keys+ (* 16 i)) rdi)))))
      (asm (aesdec (%xmm 0) (%xmm 4)) (aesenc (%xmm 1) (%xmm 5))
           (aesdec (%xmm 2) (%xmm 6)) (aesenc (%xmm 3) (%xmm 7))
           (:lisp (dotimes (i 4) (sb-assem:inst movdqu (ea (* 16 i) rsi) (%xmm i))))
           (add rsi 64) (dec rdx))
      (asm (:lisp (dotimes (i 4) (sb-assem:inst movdqu (ea (+ +ctx-aes-state+ (* 16 i)) rdi) (%xmm i))))
           (ret)))
     (%loop-code
      (asm (:lisp (dotimes (i 4) (sb-assem:inst movdqu (%xmm i) (ea (+ +ctx-keys+ 64 (* 16 i)) rdi)))))
      (asm (aesenc (%xmm 0) (ea 0 rsi)) (aesdec (%xmm 1) (ea 16 rsi))
           (aesenc (%xmm 2) (ea 32 rsi)) (aesdec (%xmm 3) (ea 48 rsi))
           (add rsi 64) (dec rdx))
      (asm (:lisp (dotimes (k 2)
                    (sb-assem:inst movdqu (%xmm 4) (ea (+ +ctx-keys+ 128 (* 16 k)) rdi))
                    (sb-assem:inst aesenc (%xmm 0) (%xmm 4))
                    (sb-assem:inst aesdec (%xmm 1) (%xmm 4))
                    (sb-assem:inst aesenc (%xmm 2) (%xmm 4))
                    (sb-assem:inst aesdec (%xmm 3) (%xmm 4))))
           (:lisp (dotimes (i 4) (sb-assem:inst movdqu (ea (+ +ctx-aes-out+ (* 16 i)) rdi) (%xmm i))))
           (ret)))
     (%loop-code
      (asm (:lisp (dotimes (i 4) (sb-assem:inst movdqu (%xmm i) (ea (+ +ctx-aes-state+ (* 16 i)) rdi))))
           (:lisp (dotimes (i 8) (sb-assem:inst movdqu (%xmm (+ 4 i)) (ea (+ +ctx-keys+ 160 (* 16 i)) rdi)))))
      (asm (:lisp (dotimes (r 4)
                    (sb-assem:inst aesdec (%xmm 0) (%xmm (+ 4 r)))
                    (sb-assem:inst aesenc (%xmm 1) (%xmm (+ 4 r)))
                    (sb-assem:inst aesdec (%xmm 2) (%xmm (+ 8 r)))
                    (sb-assem:inst aesenc (%xmm 3) (%xmm (+ 8 r)))))
           (:lisp (dotimes (i 4) (sb-assem:inst movdqu (ea (* 16 i) rsi) (%xmm i))))
           (add rsi 64) (dec rdx))
      (asm (ret))))))

(sb-ext:defglobal **aes-page** nil)
(sb-ext:defglobal **aes-hash-sap** nil)
(sb-ext:defglobal **aes-gen4r-sap** nil)

(defun aes-page ()
  "Executable page holding the AES routines: (values fill-sap hash-sap gen4r-sap)."
  (unless **aes-page**
    (multiple-value-bind (fill hash gen4r) (aes-code)
      (let ((page (%mmap-exec 4096)))
        (%put-bytes page 0 fill)
        (%put-bytes page 2048 hash)
        (%put-bytes page 3072 gen4r)
        (setf **aes-hash-sap** (sb-sys:sap+ page 2048)
              **aes-gen4r-sap** (sb-sys:sap+ page 3072)
              **aes-page** page))))
  (values **aes-page** **aes-hash-sap** **aes-gen4r-sap**))

;;; --- the JIT VM -------------------------------------------------------------

(defstruct (jit-vm (:include vm) (:constructor %make-jit-vm))
  (ctx (sb-sys:int-sap 0) :type sb-sys:system-area-pointer)
  (sp-sap (sb-sys:int-sap 0) :type sb-sys:system-area-pointer)
  (code (sb-sys:int-sap 0) :type sb-sys:system-area-pointer)
  (templates (make-hash-table) :type hash-table)          ; per-VM frame templates, unsynchronized
  (starts (make-array (1+ +program-size+) :element-type 'fixnum) :type fixnums)
  (fixups (make-array (* 2 +program-size+) :element-type 'fixnum) :type fixnums)
  (h (words 8) :type words)
  (buf (octets 128) :type octets)
  (input (octets 256) :type octets)
  (out (octets 32) :type octets))

(defun make-jit-vm (cache dataset)
  "A VM that runs programs as native code.  Needs the full DATASET."
  (let* ((ctx (%mmap +ctx-bytes+))
         (sp (%mmap 2097152))
         (code (%mmap-exec 65536))
         (vm (%make-jit-vm :cache cache :dataset dataset :ctx ctx :sp-sap sp :code code)))
    (%madvise-huge sp 2097152)
    (setf (sb-sys:sap-ref-64 ctx +ctx-sp+) (sb-sys:sap-int sp)
          (sb-sys:sap-ref-64 ctx +ctx-ds+) (sb-sys:sap-int (dataset-sap dataset))
          (sb-sys:sap-ref-64 ctx +ctx-iterations+) +program-iterations+)
    (dotimes (k 2)
      (setf (sb-sys:sap-ref-64 ctx (+ +ctx-mmask+ (* 8 k))) #x00FFFFFFFFFFFFFF
            (sb-sys:sap-ref-64 ctx (+ +ctx-fscal+ (* 8 k))) #x80F0000000000000))
    (install-aes-constants ctx)
    vm))

(defun jit-run-program (vm)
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
    (jit-compile-program vm (jit-vm-code vm))
    (sb-alien:alien-funcall
     (sb-alien:sap-alien (jit-vm-code vm) (function sb-alien:void sb-sys:system-area-pointer))
     ctx)
    (let ((r (vm-r vm)))
      (dotimes (i 8) (setf (aref r i) (sb-sys:sap-ref-64 ctx (+ +ctx-r+ (* 8 i))))))
    (dotimes (i 16)
      (setf (aref fl i) (u64->d (sb-sys:sap-ref-64 ctx (+ +ctx-fe+ (* 8 i))))))))

(defmacro %call-aes (fn-sap ctx sp blocks)
  `(sb-alien:alien-funcall
    (sb-alien:sap-alien ,fn-sap (function sb-alien:void sb-sys:system-area-pointer
                                          sb-sys:system-area-pointer sb-alien:unsigned-long))
    ,ctx ,sp ,blocks))

(defun jit-hash-octets (vm data len)
  "RandomX hash of DATA[0,LEN) on a JIT-VM; the 32-octet result is (jit-vm-out vm).
Allocation-free."
  (declare (type octets data) (type fixnum len))
  (multiple-value-bind (fill-sap hash-sap gen4r-sap) (aes-page)
    ;; typed, or the %CALL-AES alien-funcalls went through the generic &rest path
    ;; and consed ~28 KB a hash (a stop-the-world GC every few seconds per thread)
    (declare (type sb-sys:system-area-pointer fill-sap hash-sap gen4r-sap))
    (let ((ctx (jit-vm-ctx vm)) (temp (vm-temp vm)) (h (jit-vm-h vm)) (buf (jit-vm-buf vm)))
      (blake2b-words 64 data 0 len h buf)
      (replace temp h)
      (dotimes (i 8) (setf (sb-sys:sap-ref-64 ctx (+ +ctx-aes-state+ (* 8 i))) (aref temp i)))
      (%call-aes fill-sap ctx (jit-vm-sp-sap vm) (floor 2097152 64))
      (dotimes (i 8) (setf (aref temp i) (sb-sys:sap-ref-64 ctx (+ +ctx-aes-state+ (* 8 i)))))
      (setf (sb-sys:sap-ref-32 ctx +ctx-mxcsr+) +mxcsr-default+)
      (dotimes (chain +program-count+)
        ;; AesGenerator4R natively: state from TEMP, the program into (vm-prog vm)
        (dotimes (i 8) (setf (sb-sys:sap-ref-64 ctx (+ +ctx-aes-state+ (* 8 i))) (aref temp i)))
        (let ((prog (vm-prog vm)))
          (sb-sys:with-pinned-objects (prog)
            (%call-aes gen4r-sap ctx (sb-sys:vector-sap prog) (floor (+ 16 +program-size+) 8))))
        (decode-program vm)
        (jit-run-program vm)
        (when (< chain (1- +program-count+))
          (blake2b-words 64 (register-file vm) 0 256 h buf)
          (replace temp h)))
      (%call-aes hash-sap ctx (jit-vm-sp-sap vm) (floor 2097152 64))
      (let ((rf (register-file vm)) (out (jit-vm-out vm)))
        (dotimes (i 64) (setf (aref rf (+ 192 i)) (sb-sys:sap-ref-8 ctx (+ +ctx-aes-out+ i))))
        (blake2b-words 32 rf 0 256 h buf)
        (dotimes (i 4) (store64 out (* 8 i) (aref h i)))
        out))))

(defun jit-hash (vm input)
  "RandomX hash (fresh 32 octets) of INPUT (string or octets) on a JIT-VM."
  (let ((data (to-octets input)))
    (copy-seq (jit-hash-octets vm data (length data)))))

(defun %munmap (sap bytes)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "munmap" (function sb-alien:int sb-sys:system-area-pointer sb-alien:unsigned-long))
   sap bytes))

(defun jit-vm-free (vm)
  "Release a JIT-VM's native memory (context, scratchpad, code)."
  (%munmap (jit-vm-ctx vm) +ctx-bytes+)
  (%munmap (jit-vm-sp-sap vm) 2097152)
  (%munmap (jit-vm-code vm) 65536)
  (setf (jit-vm-ctx vm) (sb-sys:int-sap 0)
        (jit-vm-sp-sap vm) (sb-sys:int-sap 0)
        (jit-vm-code vm) (sb-sys:int-sap 0))
  nil)
