;;;; AArch64 native code: SuperscalarHash dataset items.
;;;;
;;;; A cache's 8 SuperscalarHash programs become ONE leaf function, C ABI:
;;;;   void item(u64 *cache_memory, u64 item_number, u64 *out)
;;;; computing Dataset item ITEM_NUMBER into OUT[0..8).  Each program op is one
;;;; instruction on its own register, in place; 64-bit constants (reciprocals,
;;;; sign-extended immediates, the item seeds) come from a literal pool.  SBCL's
;;;; compiled Lisp for the same programs computes each op into a scratch register
;;;; and moves it back, and the Cortex-A76 does not eliminate moves: every op paid
;;;; an extra cycle of latency on chains the programs are built to be bound by.
;;;;
;;;; Registers: x0 cache memory, x1 item / address register, x2 out,
;;;; r0-r7 = x4-x11, x12 constant scratch, x13 cache-line address, x14/x15 loads.

(in-package #:apothecary.randomx)

(defconstant +a64-ss-r0+ 4)

(defun a64-superscalar-item-code (programs &key (line-bits (integer-length +cache-line-mask+))
                                                 (prefetch +prfm-pldl2strm+) preserve)
  "Octets of the native dataset-item function for the cache's PROGRAMS.  LINE-BITS
only for measurement (1 = every program reads one of two hot lines).  PRESERVE:
save and restore x4-x15 (the VM program calls it with its own registers live)."
  (let ((b (make-a64-buf 32768))
        (seeds '(0 9298411001130361340 12065312585734608966 9306329213124626780
                 5281919268842080866 10536153434571861004 3398623926847679864
                 9549104520008361294)))
    (flet ((r (i) (+ +a64-ss-r0+ i)))
      (when preserve
        (a64-stp-pre b 4 5 31 -96)
        (loop for k from 6 to 14 by 2 do (a64-stp b k (1+ k) 31 (* 8 (- k 4)))))
      ;; r0 = (item + 1) * 6364136223846793005; ri = r0 ^ seed_i
      (a64-add-imm b 12 1 1)
      (a64-ldr-const b 13 6364136223846793005)
      (a64-mul b (r 0) 12 13)
      (loop for i from 1 below 8 for s in (rest seeds)
            do (a64-ldr-const b 12 s) (a64-eor b (r i) (r 0) 12))
      ;; x1 (the address register value) starts as the item number
      (dolist (p programs)
        ;; x13 = mem + (x1 & line-mask) * 64
        (a64-and-low-ones b 13 1 line-bits)
        (a64-add-lsl b 13 0 13 6)
        ;; the line is read after the program: start the (DRAM) fetch now
        (a64-prfm b prefetch 13 0)
        (loop for (type dst src mod imm) across (sprog-ops p)
              do (let ((d (r dst)) (s (r src)))
                   (cond
                     ((= type +ss-isub-r+) (a64-sub b d d s))
                     ((= type +ss-ixor-r+) (a64-eor b d d s))
                     ((= type +ss-iadd-rs+) (a64-add-lsl b d d s (ldb (byte 2 2) mod)))
                     ((= type +ss-imul-r+) (a64-mul b d d s))
                     ((= type +ss-iror-c+) (a64-ror-imm b d d (logand imm 63)))
                     ((member type (list +ss-iadd-c7+ +ss-iadd-c8+ +ss-iadd-c9+))
                      (a64-ldr-const b 12 (sext32-value imm)) (a64-add b d d 12))
                     ((member type (list +ss-ixor-c7+ +ss-ixor-c8+ +ss-ixor-c9+))
                      (a64-ldr-const b 12 (sext32-value imm)) (a64-eor b d d 12))
                     ((= type +ss-imulh-r+) (a64-umulh b d d s))
                     ((= type +ss-ismulh-r+) (a64-smulh b d d s))
                     ((= type +ss-imul-rcp+)
                      (a64-ldr-const b 12 (reciprocal imm)) (a64-mul b d d 12))
                     (t (error "bad superscalar op ~a" type)))))
        ;; ri ^= line[i]; x1 = r[address register]
        (loop for i from 0 below 8 by 2
              do (a64-ldp b 14 15 13 (* 8 i))
                 (a64-eor b (r i) (r i) 14)
                 (a64-eor b (r (1+ i)) (r (1+ i)) 15))
        (a64-mov b 1 (r (sprog-address-reg p))))
      (loop for i from 0 below 8 by 2 do (a64-stp b (r i) (r (1+ i)) 2 (* 8 i)))
      (when preserve
        (loop for k from 6 to 14 by 2 do (a64-ldp b k (1+ k) 31 (* 8 (- k 4))))
        (a64-ldp-post b 4 5 31 96))
      (a64-ret b))
    (a64-finish b)))

;;; --- SBCL: executable memory and calls ---------------------------------------

#+sbcl
(progn

(defun %a64-mmap-or-die (bytes prot)
  (let ((addr (sb-alien:alien-funcall
               (sb-alien:extern-alien "mmap" (function sb-sys:system-area-pointer
                                                       sb-sys:system-area-pointer sb-alien:unsigned-long
                                                       sb-alien:int sb-alien:int sb-alien:int sb-alien:long))
               (sb-sys:int-sap 0) bytes prot #x22 -1 0)))
    (when (= (sb-sys:sap-int addr) (ldb (byte 64 0) -1))
      (error "mmap of ~d bytes failed" bytes))
    addr))

(defun %a64-munmap (sap bytes)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "munmap" (function sb-alien:int sb-sys:system-area-pointer sb-alien:unsigned-long))
   sap bytes))

(defun %a64-install (octets)
  "Copy OCTETS into fresh executable memory, flush the I-cache; return its SAP and
the mapping's size in bytes."
  (let* ((n (length octets))
         (bytes (* 4096 (ceiling n 4096)))
         (addr (%a64-mmap-or-die bytes 7)))
    (dotimes (i n) (setf (sb-sys:sap-ref-8 addr i) (aref octets i)))
    (sb-alien:alien-funcall
     (sb-alien:extern-alien "os_flush_icache" (function sb-alien:void sb-alien:unsigned-long sb-alien:unsigned-long))
     (sb-sys:sap-int addr) n)
    (values addr bytes)))

;;; A cache's native state: the plain item function (the cache's ITEM-FN) made in
;;; MAKE-CACHE, and, made on first use by a light VM and shared by all of them, an
;;; off-heap copy of the cache memory plus a register-preserving item function the
;;; VM's code calls.  Released by CACHE-FREE or, failing that, a finalizer.

(defstruct (a64-native (:constructor %make-a64-native))
  (plain nil) (plain-bytes 0)
  (mem nil) (mem-bytes 0)
  (item nil) (item-bytes 0)
  (released nil))

(defvar *a64-native-lock* (sb-thread:make-mutex :name "a64 cache native state"))

(defun a64-make-native (programs)
  "Install the plain item code for PROGRAMS; return the native state and an ITEM-FN
(mem item out off) -> out that runs it."
  (multiple-value-bind (code bytes) (%a64-install (a64-superscalar-item-code programs))
    (values (%make-a64-native :plain code :plain-bytes bytes)
            (lambda (mem item out off)
              (declare (type words mem out) (type fixnum item off) (optimize speed (safety 0)))
              (sb-sys:with-pinned-objects (mem out)
                (sb-alien:alien-funcall
                 (sb-alien:sap-alien code (function sb-alien:void sb-sys:system-area-pointer
                                                    sb-alien:unsigned-long sb-sys:system-area-pointer))
                 (sb-sys:vector-sap mem) item (sb-sys:sap+ (sb-sys:vector-sap out) (* 8 off))))
              out))))

(defun a64-native-light (native memory programs)
  "The light-mode cache copy and preserving item function of NATIVE (made from
MEMORY and PROGRAMS on first call, under a lock); returns both SAPs."
  (sb-thread:with-mutex (*a64-native-lock*)
    (when (a64-native-released native)
      (error "the cache has been freed"))
    (unless (a64-native-mem native)
      (let* ((bytes (* 8 (length memory)))
             (m (%a64-mmap-or-die bytes 3)))
        (sb-sys:with-pinned-objects (memory)
          (dotimes (i (length memory)) (setf (sb-sys:sap-ref-64 m (* 8 i)) (aref memory i))))
        (multiple-value-bind (code cbytes)
            (%a64-install (a64-superscalar-item-code programs :preserve t))
          (setf (a64-native-item native) code (a64-native-item-bytes native) cbytes
                (a64-native-mem-bytes native) bytes (a64-native-mem native) m))))
    (values (a64-native-mem native) (a64-native-item native))))

(defun a64-native-release (native)
  "Unmap everything NATIVE holds; idempotent.  VMs using it must be freed first."
  (sb-thread:with-mutex (*a64-native-lock*)
    (unless (a64-native-released native)
      (setf (a64-native-released native) t)
      (loop for (sap bytes) in (list (list (a64-native-plain native) (a64-native-plain-bytes native))
                                     (list (a64-native-mem native) (a64-native-mem-bytes native))
                                     (list (a64-native-item native) (a64-native-item-bytes native)))
            when sap do (%a64-munmap sap bytes))
      (setf (a64-native-plain native) nil (a64-native-mem native) nil (a64-native-item native) nil)))
  nil)

(defun a64-superscalar-item-fn (programs &rest keys)
  "A function (mem item out off) -> out running native code (never freed; for tools)."
  (let ((code (%a64-install (apply #'a64-superscalar-item-code programs keys))))
    (lambda (mem item out off)
      (declare (type words mem out) (type fixnum item off) (optimize speed (safety 0)))
      (sb-sys:with-pinned-objects (mem out)
        (sb-alien:alien-funcall
         (sb-alien:sap-alien code (function sb-alien:void sb-sys:system-area-pointer
                                            sb-alien:unsigned-long sb-sys:system-area-pointer))
         (sb-sys:vector-sap mem) item (sb-sys:sap+ (sb-sys:vector-sap out) (* 8 off))))
      out)))
)
