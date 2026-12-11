;;;; The x86-64 JIT's branch-free FAST-KEY / FAST-IMMEDIATE against INSTRUCTION-KEY /
;;;; INSTRUCTION-IMMEDIATE (jit-common.lisp, whose keys modus's dumped templates use),
;;;; over the instructions of many random programs.  SBCL x86-64 only.
;;;;   sbcl --script test/jit-keys.lisp

(load (merge-pathnames "../load.lisp" *load-truename*))
(in-package :apothecary.randomx)

(let ((vm (make-vm nil nil)) (bad 0) (n 0) (state (words 8)))
  (dotimes (p 4000)
    (dotimes (i 8) (setf (aref state i) (random (ash 1 64))))
    (fill-aes-4r state (vm-prog vm) (+ 16 +program-size+))
    (decode-program vm)
    (dotimes (pc +program-size+)
      (let* ((op (aref (vm-op vm) pc)) (d (aref (vm-dst vm) pc)) (s (aref (vm-src vm) pc))
             (mask (aref (vm-mask vm) pc)) (aux (aref (vm-aux vm) pc)) (imm (aref (vm-imm vm) pc))
             (x (cond ((= op (op :iadd-rs)) aux)
                      ((member op (list (op :iror-i) (op :irol-i))) (logand imm 63))
                      ((= op (op :cfround)) imm)
                      (t 0))))
        (incf n)
        (unless (and (= (fast-key op d s mask aux imm) (instruction-key op d s mask x))
                     (= (fast-immediate op s imm mask) (instruction-immediate op s imm mask)))
          (when (< (incf bad) 10)
            (format t "mismatch: op ~d d ~d s ~d mask ~d aux ~d imm ~d~%" op d s mask aux imm))))))
  (format t "~:[FAIL~;ok~]   ~d instructions, ~d mismatches~%" (zerop bad) n bad)
  (unless (zerop bad) (sb-ext:exit :code 1)))
