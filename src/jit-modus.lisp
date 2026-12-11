;;;; x86-64 native backend on modus.
;;;;
;;;; The same machine code as jit-x86-64.lisp, without an assembler: the templates
;;;; SBCL's assembler makes there are bytes (src/jit-templates.lisp, written by
;;;; tools/dump-jit-templates.lisp), so emitting a program is template copies,
;;;; immediate patches and rel32 branch fixups -- exactly what the SBCL backend does
;;;; once its templates are warm.  Code lives in a %MMAP-EXEC-PAGE; the context
;;;; block, scratchpad and Dataset are static vectors (fixed addresses the code
;;;; holds as immediates; the collector never moves or scans them).
;;;;
;;;; Entry is %JIT-CALL, which `call`s an address with no arguments and takes RAX
;;;; back as a tagged value.  The generated code is C-ABI (context in RDI) and
;;;; clobbers every GPR but RSP and every XMM, so each entry point is a trampoline
;;;; that saves all of them, loads the arguments as immediates, calls, restores,
;;;; and returns 0 (RAX = 0 is fixnum 0).
;;;;
;;;; modus on x86-64 only: load.lisp loads it (and jit-templates.lisp) there, and
;;;; jit-x86-64.lisp on SBCL.

(in-package #:apothecary.randomx)

;;; Template lookup is on the hot path (256 per program, 8 programs a hash): an
;;; open-addressed fixnum table, not a hash table (~275 ns a GETHASH here).
(defconstant +jit-tpl-slots+ 32768)               ; power of two, > 2.5x the templates

(declaim (inline %tpl-slot))
(defun %tpl-slot (key)
  (declare (type fixnum key))
  (logand (logxor key (ash key -9) (ash key -17)) (1- +jit-tpl-slots+)))

(defvar *jit-tpl-keys* (make-array +jit-tpl-slots+ :element-type 'fixnum :initial-element -1))
(defvar *jit-tpl-vals* (make-array +jit-tpl-slots+ :initial-element nil))

(let ((keys *jit-tpl-keys*) (vals *jit-tpl-vals*))
  (dolist (e *jit-template-data*)
    (let ((i (%tpl-slot (first e))))
      (loop until (= (aref keys i) -1) do (setf i (logand (1+ i) (1- +jit-tpl-slots+))))
      (setf (aref keys i) (first e)
            (aref vals i) (vector (second e) (third e) (coerce (fourth e) 'octets))))))

(defun %tpl-find (key)
  "KEY's template #(patch-at patch-size octets), or NIL."
  (declare (type fixnum key) (optimize speed (safety 0)))
  (let ((keys *jit-tpl-keys*) (i (%tpl-slot key)))
    (declare (type (simple-array fixnum (*)) keys) (type fixnum i))
    (loop
      (let ((k (aref keys i)))
        (cond ((= k key) (return (svref *jit-tpl-vals* i)))
              ((= k -1) (return nil)))
        (setf i (logand (1+ i) (1- +jit-tpl-slots+)))))))

(declaim (inline %vec-addr))
(defun %vec-addr (v)
  "Address of static vector V's first element (header word + length word, then data)."
  (+ (- (modus-int::%val->word v) 9) 16))

(defun %static (n)
  (modus:make-static-vector n :element-type '(unsigned-byte 64)))

(defun %poke-bytes (addr bytes)
  (declare (type fixnum addr) (type octets bytes) (optimize speed (safety 0)))
  (dotimes (i (length bytes))
    (setf (modus-int::mem-ref (+ addr i) :u8) (aref bytes i)))
  (+ addr (length bytes)))

(defun %poke-list (addr bytes)
  (dolist (b bytes addr)
    (setf (modus-int::mem-ref addr :u8) b)
    (incf addr)))

(defun %poke-le (addr x n)
  "The N (4 or 8) low bytes of X at ADDR, little-endian."
  (declare (type fixnum addr n) (optimize speed (safety 0)))
  (flet ((w32 (a v)
           (declare (type fixnum a) (type (unsigned-byte 32) v))
           (setf (modus-int::mem-ref a :u8) (logand v 255)
                 (modus-int::mem-ref (+ a 1) :u8) (logand (ash v -8) 255)
                 (modus-int::mem-ref (+ a 2) :u8) (logand (ash v -16) 255)
                 (modus-int::mem-ref (+ a 3) :u8) (ash v -24))))
    (w32 addr (ldb (byte 32 0) x))
    (when (= n 8) (w32 (+ addr 4) (ldb (byte 32 32) x))))
  (+ addr n))

(defun %put-tpl (addr key imm)
  (declare (type fixnum addr key))
  (let* ((tpl (or (%tpl-find key)
                  (error "no JIT template for shape ~d (regenerate src/jit-templates.lisp)" key)))
         (end (%poke-bytes addr (svref tpl 2)))
         (size (svref tpl 1)))
    (when (> size 0) (%poke-le (+ addr (svref tpl 0)) imm size))
    end))

(defun %put-jcc (at opcode2 target)
  "Two-byte 0F xx rel32 conditional jump to absolute address TARGET."
  (setf (modus-int::mem-ref at :u8) #x0F
        (modus-int::mem-ref (+ at 1) :u8) opcode2)
  (%poke-le (+ at 2) (ldb (byte 32 0) (- target (+ at 6))) 4))

;;; --- the trampoline -------------------------------------------------------------

(defun %xmm-rsp-move (store i)
  "movdqu [rsp+16i], xmmI (STORE) or movdqu xmmI, [rsp+16i]."
  (let ((op (if store #x7F #x6F)) (reg (logand i 7)))
    (if (< i 8)
        (list #xF3 #x0F op (logior #x44 (ash reg 3)) #x24 (* 16 i))
        (let ((d (* 16 i)))
          (list #xF3 #x44 #x0F op (logior #x84 (ash reg 3)) #x24
                (ldb (byte 8 0) d) (ldb (byte 8 8) d) 0 0)))))

(defun %imm64 (x) (loop for i below 8 collect (ldb (byte 8 (* 8 i)) x)))

(defun %emit-trampoline (addr target rdi &optional (rsi 0) (rdx 0))
  "At ADDR: save every GPR (but RAX, RSP) and XMM0-15, call TARGET with RDI RSI RDX,
restore, return fixnum 0."
  (%poke-list addr
              (append
               '(#x53 #x55 #x51 #x52 #x56 #x57                     ; push rbx rbp rcx rdx rsi rdi
                 #x41 #x50 #x41 #x51 #x41 #x52 #x41 #x53           ; push r8-r11
                 #x41 #x54 #x41 #x55 #x41 #x56 #x41 #x57           ; push r12-r15
                 #x48 #x81 #xEC #x00 #x01 #x00 #x00)               ; sub rsp, 256
               (loop for i below 16 append (%xmm-rsp-move t i))
               (list #x48 #xBF) (%imm64 rdi)                      ; mov rdi, imm64
               (list #x48 #xBE) (%imm64 rsi)                      ; mov rsi, imm64
               (list #x48 #xBA) (%imm64 rdx)                      ; mov rdx, imm64
               (list #x48 #xB8) (%imm64 target)                   ; mov rax, imm64
               '(#xFF #xD0)                                        ; call rax
               (loop for i below 16 append (%xmm-rsp-move nil i))
               '(#x48 #x81 #xC4 #x00 #x01 #x00 #x00                ; add rsp, 256
                 #x41 #x5F #x41 #x5E #x41 #x5D #x41 #x5C           ; pop r15-r12
                 #x41 #x5B #x41 #x5A #x41 #x59 #x41 #x58           ; pop r11-r8
                 #x5F #x5E #x5A #x59 #x5D #x5B                     ; pop rdi rsi rdx rcx rbp rbx
                 #x31 #xC0 #xC3))))                                ; xor eax,eax; ret

;;; --- the JIT VM -----------------------------------------------------------------

;;; code page layout
(defconstant +jit-page-bytes+ 65536)
(defconstant +jit-tramp-program+ 0)               ; a trampoline is ~360 bytes
(defconstant +jit-tramp-fill+ 512)
(defconstant +jit-tramp-hash+ 1024)
(defconstant +jit-aes-fill+ 2048)
(defconstant +jit-aes-hash+ 3072)
(defconstant +jit-program+ 4096)

(defstruct (jit-vm (:include vm) (:constructor %make-jit-vm))
  (ctx (words 0) :type words)                     ; static: the context block
  (sp (words 0) :type words)                      ; static: the scratchpad
  (code 0 :type fixnum)                           ; the exec page
  (starts (make-array (1+ +program-size+) :element-type 'fixnum) :type fixnums)
  (fixups (make-array (* 2 +program-size+) :element-type 'fixnum) :type fixnums)
  (h (words 8) :type words)
  (buf (octets 128) :type octets)
  (out (octets 32) :type octets))

(defun make-jit-vm (cache dataset)
  "A VM that runs programs as native code.  Needs the full DATASET."
  (let* ((ctx (%static (floor +ctx-bytes+ 8)))
         (sp (%static +scratchpad-words+))
         (code (modus-int::%mmap-exec-page +jit-page-bytes+))
         (ctxa (%vec-addr ctx)) (spa (%vec-addr sp))
         (vm (%make-jit-vm :cache cache :dataset dataset :ctx ctx :sp sp :code code)))
    (setf (aref ctx (floor +ctx-sp+ 8)) spa
          (aref ctx (floor +ctx-ds+ 8)) (%vec-addr (dataset-words dataset))
          (aref ctx (floor +ctx-iterations+ 8)) +program-iterations+)
    (dotimes (k 2)
      (setf (aref ctx (+ (floor +ctx-mmask+ 8) k)) #x00FFFFFFFFFFFFFF
            (aref ctx (+ (floor +ctx-fscal+ 8) k)) #x80F0000000000000))
    (let ((at (+ ctxa +ctx-keys+)))
      (dolist (k (list *gen1r-keys* *hash1r-state* *hash1r-xkeys*))
        (setf at (%poke-bytes at (%aes-words k)))))
    (%poke-list (+ code +jit-aes-fill+) *jit-aes-fill-code*)
    (%poke-list (+ code +jit-aes-hash+) *jit-aes-hash-code*)
    (%emit-trampoline (+ code +jit-tramp-program+) (+ code +jit-program+) ctxa)
    (%emit-trampoline (+ code +jit-tramp-fill+) (+ code +jit-aes-fill+) ctxa spa (floor 2097152 64))
    (%emit-trampoline (+ code +jit-tramp-hash+) (+ code +jit-aes-hash+) ctxa spa (floor 2097152 64))
    vm))

(defun jit-compile-program (vm)
  "Write native code for VM's decoded program at its code page's program area."
  (declare (optimize speed (safety 0)))
  (let* ((ops (vm-op vm)) (dsts (vm-dst vm)) (srcs (vm-src vm)) (imms (vm-imm vm))
         (masks (vm-mask vm)) (auxs (vm-aux vm)) (rr (vm-read-regs vm))
         (starts (jit-vm-starts vm)) (fixups (jit-vm-fixups vm)) (nfix 0)
         (at (+ (jit-vm-code vm) +jit-program+)))
    (declare (type fixnums ops dsts srcs masks auxs rr starts fixups) (type words imms)
             (type fixnum at nfix))
    (setf at (%put-tpl at (ash 1 26) 0))
    (let ((loop-top at))
      (setf at (%put-tpl at (+ (ash 3 26) (* 8 (aref rr 0)) (aref rr 1)) 0))
      (dotimes (pc +program-size+)
        (setf (aref starts pc) at)
        (let* ((op (aref ops pc)) (d (aref dsts pc)) (s (aref srcs pc))
               (mask (aref masks pc)) (aux (aref auxs pc)) (imm (aref imms pc))
               (x (case op
                    (#.(op :iadd-rs) aux)
                    ((#.(op :iror-i) #.(op :irol-i)) (logand imm 63))
                    (#.(op :cfround) imm)
                    (t 0))))
          (declare (type fixnum op d s mask aux x))
          (setf at (%put-tpl at (instruction-key op d s mask x) (instruction-immediate op s imm mask)))
          (when (= op (op :cbranch))
            (setf (aref fixups nfix) at (aref fixups (1+ nfix)) (1+ aux))
            (incf nfix 2)
            (setf at (+ at 6)))))
      (setf (aref starts +program-size+) at)
      (loop for i of-type fixnum from 0 below nfix by 2
            do (%put-jcc (aref fixups i) #x84 (aref starts (aref fixups (1+ i)))))
      (setf at (%put-tpl at (+ (ash 4 26) (* 8 (aref rr 2)) (aref rr 3)) 0))
      (setf at (%put-jcc at #x85 loop-top)))
    (%put-tpl at (ash 2 26) 0)))

(defun %ctx-register-file (vm)
  "The 256-octet register file (r f e a) straight from the context block, which
holds it in that order as raw words from +CTX-R+: no double boxing."
  (declare (optimize speed (safety 0)))
  (let ((ctx (jit-vm-ctx vm)) (o (vm-regfile vm)))
    (declare (type words ctx) (type octets o))
    (dotimes (i 32 o)
      (store64 o (* 8 i) (aref ctx (+ (floor +ctx-r+ 8) i))))))

(defun jit-run-program (vm &optional (copy-back t))
  "Run VM's decoded program natively.  COPY-BACK: leave r / f / e in (vm-r vm)
and (vm-fl vm) as the interpreter does; the hash reads them from the context."
  (let ((ctx (jit-vm-ctx vm)) (fl (vm-fl vm)))
    (declare (type words ctx) (type f64s fl))
    (setf (aref ctx (floor +ctx-ma+ 8)) (vm-ma vm)
          (aref ctx (floor +ctx-mx+ 8)) (ldb (byte 32 0) (vm-mx vm))
          (aref ctx (floor +ctx-spa0+ 8)) (ldb (byte 32 0) (vm-mx vm))
          (aref ctx (floor +ctx-spa1+ 8)) (vm-ma vm)
          (aref ctx (floor +ctx-emask+ 8)) (vm-emask0 vm)
          (aref ctx (1+ (floor +ctx-emask+ 8))) (vm-emask1 vm)
          (aref ctx (floor +ctx-ds-offset+ 8)) (vm-dataset-offset vm))
    (dotimes (i 8)
      (setf (aref ctx (+ (floor +ctx-a+ 8) i)) (d->u64 (aref fl (+ 16 i)))))
    (jit-compile-program vm)
    (modus-int::%jit-call (+ (jit-vm-code vm) +jit-tramp-program+))
    (when copy-back
     (let ((r (vm-r vm)))
      (declare (type words r))
      (dotimes (i 8) (setf (aref r i) (aref ctx (+ (floor +ctx-r+ 8) i)))))
    (dotimes (i 16)
      (setf (aref fl i) (u64->d (aref ctx (+ (floor +ctx-fe+ 8) i))))))))

(defun jit-hash-octets (vm data len)
  "RandomX hash of DATA[0,LEN) on a JIT-VM; the 32-octet result is (jit-vm-out vm)."
  (declare (type octets data) (type fixnum len))
  (let* ((ctx (jit-vm-ctx vm)) (temp (vm-temp vm)) (h (jit-vm-h vm)) (buf (jit-vm-buf vm))
         (code (jit-vm-code vm)) (state (floor +ctx-aes-state+ 8)))
    (declare (type words ctx temp h))
    (blake2b-words 64 data 0 len h buf)
    (replace temp h)
    (dotimes (i 8) (setf (aref ctx (+ state i)) (aref temp i)))
    (modus-int::%jit-call (+ code +jit-tramp-fill+))
    (dotimes (i 8) (setf (aref temp i) (aref ctx (+ state i))))
    ;; the VM's MXCSR (low half; the prologue saves the caller's in the high half)
    (setf (aref ctx (floor +ctx-mxcsr+ 8)) +mxcsr-default+)
    (dotimes (chain +program-count+)
      (fill-aes-4r temp (vm-prog vm) (+ 16 +program-size+))
      (decode-program vm)
      (jit-run-program vm nil)
      (when (< chain (1- +program-count+))
        (blake2b-words 64 (%ctx-register-file vm) 0 256 h buf)
        (replace temp h)))
    (modus-int::%jit-call (+ code +jit-tramp-hash+))
    (let ((rf (%ctx-register-file vm)) (out (jit-vm-out vm)) (outa (+ (%vec-addr ctx) +ctx-aes-out+)))
      (dotimes (i 64) (setf (aref rf (+ 192 i)) (modus-int::mem-ref (+ outa i) :u8)))
      (blake2b-words 32 rf 0 256 h buf)
      (dotimes (i 4) (store64 out (* 8 i) (aref h i)))
      out)))

(defun jit-hash (vm input)
  "RandomX hash (fresh 32 octets) of INPUT (string or octets) on a JIT-VM."
  (let ((data (to-octets input)))
    (copy-seq (jit-hash-octets vm data (length data)))))
