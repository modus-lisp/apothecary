;;;; SuperscalarHash: program generator (a port of RandomX's superscalar.cpp
;;;; CPU simulation, which must be reproduced exactly) and executors.

(in-package #:apothecary.randomx)

;;; --- BlakeGenerator -------------------------------------------------------

(defstruct (blake-gen (:constructor %make-blake-gen))
  (data (octets 64) :type octets)
  (index 64 :type fixnum))

(defun make-blake-gen (seed &optional (nonce 0))
  (let ((g (%make-blake-gen)))
    (replace (blake-gen-data g) (to-octets seed) :end1 60)
    (store32 (blake-gen-data g) 60 nonce)
    g))

(defun %blake-gen-check (g n)
  (when (> (+ (blake-gen-index g) n) 64)
    (setf (blake-gen-data g) (blake2b 64 (blake-gen-data g))
          (blake-gen-index g) 0)))

(defun gen-byte (g)
  (%blake-gen-check g 1)
  (prog1 (aref (blake-gen-data g) (blake-gen-index g))
    (incf (blake-gen-index g))))

(defun gen-u32 (g)
  (%blake-gen-check g 4)
  (prog1 (load32 (blake-gen-data g) (blake-gen-index g))
    (incf (blake-gen-index g) 4)))

;;; --- reciprocal -----------------------------------------------------------

(declaim (inline reciprocal))
(defun reciprocal (divisor)
  "2^x / DIVISOR for the largest x with a result below 2^64 (DIVISOR not 0 or 2^n).
Word arithmetic only, as in RandomX's reciprocal.c."
  (declare (type (unsigned-byte 32) divisor) (optimize speed (safety 0)))
  (let ((shift (integer-length divisor)))
    (multiple-value-bind (q r) (floor (ash 1 63) divisor)
      (declare (type u64 q r))
      (ldb (byte 64 0) (+ (ldb (byte 64 0) (ash q shift))
                          (floor (the u64 (ash r shift)) divisor))))))

(defun zero-or-power-of-2-p (x) (zerop (logand x (1- x))))

;;; --- instruction types ----------------------------------------------------

(defconstant +ss-isub-r+ 0)
(defconstant +ss-ixor-r+ 1)
(defconstant +ss-iadd-rs+ 2)
(defconstant +ss-imul-r+ 3)
(defconstant +ss-iror-c+ 4)
(defconstant +ss-iadd-c7+ 5)
(defconstant +ss-ixor-c7+ 6)
(defconstant +ss-iadd-c8+ 7)
(defconstant +ss-ixor-c8+ 8)
(defconstant +ss-iadd-c9+ 9)
(defconstant +ss-ixor-c9+ 10)
(defconstant +ss-imulh-r+ 11)
(defconstant +ss-ismulh-r+ 12)
(defconstant +ss-imul-rcp+ 13)
(defconstant +ss-invalid+ -1)

(defconstant +superscalar-latency+ 170)
(defconstant +superscalar-max-size+ (+ 2 (* 3 +superscalar-latency+)))
(defconstant +cycle-map-size+ (+ 4 +superscalar-latency+))
(defconstant +look-forward-cycles+ 4)
(defconstant +max-throwaway-count+ 256)
(defconstant +register-needs-displacement+ 5)

;;; execution ports (bit set)
(defconstant +p0+ 1)
(defconstant +p1+ 2)
(defconstant +p5+ 4)
(defconstant +p01+ 3)
(defconstant +p05+ 5)
(defconstant +p015+ 7)

(defstruct (mop (:constructor mop (size latency uop1 &optional (uop2 0) dependent)))
  size latency uop1 uop2 dependent)

(defun mop-eliminated-p (m) (zerop (mop-uop1 m)))
(defun mop-simple-p (m) (zerop (mop-uop2 m)))

(defparameter *mop-sub-rr* (mop 3 1 +p015+))
(defparameter *mop-xor-rr* (mop 3 1 +p015+))
(defparameter *mop-imul-r* (mop 3 4 +p1+ +p5+))
(defparameter *mop-mul-r* (mop 3 4 +p1+ +p5+))
(defparameter *mop-mov-rr* (mop 3 0 0))
(defparameter *mop-lea-sib* (mop 4 1 +p01+))
(defparameter *mop-imul-rr* (mop 4 3 +p1+))
(defparameter *mop-ror-ri* (mop 4 1 +p05+))
(defparameter *mop-add-ri* (mop 7 1 +p015+))
(defparameter *mop-xor-ri* (mop 7 1 +p015+))
(defparameter *mop-mov-ri64* (mop 10 1 +p015+))
(defparameter *mop-imul-rr-dep* (mop 4 3 +p1+ 0 t))

(defstruct (info (:constructor info (type ops result-op dst-op src-op)))
  type ops result-op dst-op src-op)

(defun info-latency (i) (reduce #'+ (info-ops i) :key #'mop-latency))
(defun info-size (i) (length (info-ops i)))

(defparameter *info-isub-r* (info +ss-isub-r+ (vector *mop-sub-rr*) 0 0 0))
(defparameter *info-ixor-r* (info +ss-ixor-r+ (vector *mop-xor-rr*) 0 0 0))
(defparameter *info-iadd-rs* (info +ss-iadd-rs+ (vector *mop-lea-sib*) 0 0 0))
(defparameter *info-imul-r* (info +ss-imul-r+ (vector *mop-imul-rr*) 0 0 0))
(defparameter *info-iror-c* (info +ss-iror-c+ (vector *mop-ror-ri*) 0 0 -1))
(defparameter *info-iadd-c7* (info +ss-iadd-c7+ (vector *mop-add-ri*) 0 0 -1))
(defparameter *info-ixor-c7* (info +ss-ixor-c7+ (vector *mop-xor-ri*) 0 0 -1))
(defparameter *info-iadd-c8* (info +ss-iadd-c8+ (vector *mop-add-ri*) 0 0 -1))
(defparameter *info-ixor-c8* (info +ss-ixor-c8+ (vector *mop-xor-ri*) 0 0 -1))
(defparameter *info-iadd-c9* (info +ss-iadd-c9+ (vector *mop-add-ri*) 0 0 -1))
(defparameter *info-ixor-c9* (info +ss-ixor-c9+ (vector *mop-xor-ri*) 0 0 -1))
(defparameter *info-imulh-r*
  (info +ss-imulh-r+ (vector *mop-mov-rr* *mop-mul-r* *mop-mov-rr*) 1 0 1))
(defparameter *info-ismulh-r*
  (info +ss-ismulh-r+ (vector *mop-mov-rr* *mop-imul-r* *mop-mov-rr*) 1 0 1))
(defparameter *info-imul-rcp*
  (info +ss-imul-rcp+ (vector *mop-mov-ri64* *mop-imul-rr-dep*) 1 1 -1))
(defparameter *info-nop* (info +ss-invalid+ (vector) 0 0 0))

(defun multiplication-p (type)
  (member type (list +ss-imul-r+ +ss-imulh-r+ +ss-ismulh-r+ +ss-imul-rcp+)))

;;; decoder buffers: (index . slot sizes)
(defparameter *buf-484* '(0 4 8 4))
(defparameter *buf-7333* '(1 7 3 3 3))
(defparameter *buf-3733* '(2 3 7 3 3))
(defparameter *buf-493* '(3 4 9 3))
(defparameter *buf-4444* '(4 4 4 4 4))
(defparameter *buf-3310* '(5 3 3 10))
(defparameter *buf-default* '(-1))

(defun fetch-next-buffer (type cycle mul-count gen)
  (cond ((or (= type +ss-imulh-r+) (= type +ss-ismulh-r+)) *buf-3310*)
        ((< mul-count (1+ cycle)) *buf-4444*)
        ((= type +ss-imul-rcp+) (if (logbitp 0 (gen-byte gen)) *buf-484* *buf-493*))
        (t (nth (logand (gen-byte gen) 3)
                (list *buf-484* *buf-7333* *buf-3733* *buf-493*)))))

;;; --- registers and the instruction being generated ------------------------

(defstruct reg-info (latency 0) (last-op-group +ss-invalid+) (last-op-par -1))

(defstruct ssi
  (info *info-nop*) (src -1) (dst -1) (mod 0) (imm32 0)
  (op-group +ss-invalid+) (op-group-par -1) (can-reuse nil) (group-par-is-source nil))

(defun ssi-type (i) (info-type (ssi-info i)))

(defun ssi-create (ins info gen)
  (setf (ssi-info ins) info
        (ssi-src ins) -1 (ssi-dst ins) -1
        (ssi-can-reuse ins) nil (ssi-group-par-is-source ins) nil)
  (let ((type (info-type info)))
    (cond
      ((= type +ss-isub-r+)
       (setf (ssi-mod ins) 0 (ssi-imm32 ins) 0 (ssi-op-group ins) +ss-iadd-rs+
             (ssi-group-par-is-source ins) t))
      ((= type +ss-ixor-r+)
       (setf (ssi-mod ins) 0 (ssi-imm32 ins) 0 (ssi-op-group ins) +ss-ixor-r+
             (ssi-group-par-is-source ins) t))
      ((= type +ss-iadd-rs+)
       (setf (ssi-mod ins) (gen-byte gen) (ssi-imm32 ins) 0 (ssi-op-group ins) +ss-iadd-rs+
             (ssi-group-par-is-source ins) t))
      ((= type +ss-imul-r+)
       (setf (ssi-mod ins) 0 (ssi-imm32 ins) 0 (ssi-op-group ins) +ss-imul-r+
             (ssi-group-par-is-source ins) t))
      ((= type +ss-iror-c+)
       (setf (ssi-mod ins) 0)
       (loop do (setf (ssi-imm32 ins) (logand (gen-byte gen) 63))
             while (zerop (ssi-imm32 ins)))
       (setf (ssi-op-group ins) +ss-iror-c+ (ssi-op-group-par ins) -1))
      ((member type (list +ss-iadd-c7+ +ss-iadd-c8+ +ss-iadd-c9+))
       (setf (ssi-mod ins) 0 (ssi-imm32 ins) (gen-u32 gen)
             (ssi-op-group ins) +ss-iadd-c7+ (ssi-op-group-par ins) -1))
      ((member type (list +ss-ixor-c7+ +ss-ixor-c8+ +ss-ixor-c9+))
       (setf (ssi-mod ins) 0 (ssi-imm32 ins) (gen-u32 gen)
             (ssi-op-group ins) +ss-ixor-c7+ (ssi-op-group-par ins) -1))
      ((= type +ss-imulh-r+)
       (setf (ssi-can-reuse ins) t (ssi-mod ins) 0 (ssi-imm32 ins) 0
             (ssi-op-group ins) +ss-imulh-r+ (ssi-op-group-par ins) (gen-u32 gen)))
      ((= type +ss-ismulh-r+)
       (setf (ssi-can-reuse ins) t (ssi-mod ins) 0 (ssi-imm32 ins) 0
             (ssi-op-group ins) +ss-ismulh-r+ (ssi-op-group-par ins) (gen-u32 gen)))
      ((= type +ss-imul-rcp+)
       (setf (ssi-mod ins) 0)
       (loop do (setf (ssi-imm32 ins) (gen-u32 gen))
             while (zero-or-power-of-2-p (ssi-imm32 ins)))
       (setf (ssi-op-group ins) +ss-imul-rcp+ (ssi-op-group-par ins) -1)))))

(defun ssi-create-for-slot (ins gen slot-size fetch-type last-p)
  (ssi-create
   ins
   (ecase slot-size
     (3 (if last-p
            (nth (logand (gen-byte gen) 3)
                 (list *info-isub-r* *info-ixor-r* *info-imulh-r* *info-ismulh-r*))
            (nth (logand (gen-byte gen) 1) (list *info-isub-r* *info-ixor-r*))))
     (4 (if (and (= fetch-type 4) (not last-p))
            *info-imul-r*
            (nth (logand (gen-byte gen) 1) (list *info-iror-c* *info-iadd-rs*))))
     (7 (nth (logand (gen-byte gen) 1) (list *info-ixor-c7* *info-iadd-c7*)))
     (8 (nth (logand (gen-byte gen) 1) (list *info-ixor-c8* *info-iadd-c8*)))
     (9 (nth (logand (gen-byte gen) 1) (list *info-ixor-c9* *info-iadd-c9*)))
     (10 *info-imul-rcp*))
   gen))

(defun select-register (available gen)
  "Index into AVAILABLE (a list) chosen by the generator, or NIL."
  (case (length available)
    (0 nil)
    (1 (first available))
    (t (nth (mod (gen-u32 gen) (length available)) available))))

(defun ssi-select-destination (ins cycle allow-chained-mul regs gen)
  (let ((available
          (loop for i below 8
                for r = (aref regs i)
                when (and (<= (reg-info-latency r) cycle)
                          (or (ssi-can-reuse ins) (/= i (ssi-src ins)))
                          (or allow-chained-mul
                              (/= (ssi-op-group ins) +ss-imul-r+)
                              (/= (reg-info-last-op-group r) +ss-imul-r+))
                          (or (/= (reg-info-last-op-group r) (ssi-op-group ins))
                              (/= (reg-info-last-op-par r) (ssi-op-group-par ins)))
                          (or (/= (ssi-type ins) +ss-iadd-rs+)
                              (/= i +register-needs-displacement+)))
                  collect i)))
    (let ((r (select-register available gen)))
      (when r (setf (ssi-dst ins) r) t))))

(defun ssi-select-source (ins cycle regs gen)
  (let ((available (loop for i below 8
                         when (<= (reg-info-latency (aref regs i)) cycle) collect i)))
    (when (and (= (length available) 2) (= (ssi-type ins) +ss-iadd-rs+)
               (member +register-needs-displacement+ available))
      (setf (ssi-src ins) +register-needs-displacement+
            (ssi-op-group-par ins) +register-needs-displacement+)
      (return-from ssi-select-source t))
    (let ((r (select-register available gen)))
      (when r
        (setf (ssi-src ins) r)
        (when (ssi-group-par-is-source ins)
          (setf (ssi-op-group-par ins) r))
        t))))

;;; --- port scheduling ------------------------------------------------------

(defun schedule-uop (uop busy cycle commit)
  (loop for c from cycle below +cycle-map-size+
        do (flet ((try (bit port)
                    (when (and (logtest uop bit) (zerop (aref busy c port)))
                      (when commit (setf (aref busy c port) uop))
                      (return-from schedule-uop c))))
             (try +p5+ 2)
             (try +p0+ 0)
             (try +p1+ 1)))
  -1)

(defun schedule-mop (mop busy cycle dep-cycle commit)
  (when (mop-dependent mop)
    (setf cycle (max cycle dep-cycle)))
  (cond ((mop-eliminated-p mop) cycle)
        ((mop-simple-p mop) (schedule-uop (mop-uop1 mop) busy cycle commit))
        (t (loop for c from cycle below +cycle-map-size+
                 do (let ((c1 (schedule-uop (mop-uop1 mop) busy c nil))
                          (c2 (schedule-uop (mop-uop2 mop) busy c nil)))
                      (when (and (>= c1 0) (= c1 c2))
                        (when commit
                          (schedule-uop (mop-uop1 mop) busy c1 t)
                          (schedule-uop (mop-uop2 mop) busy c2 t))
                        (return-from schedule-mop c1))))
           -1)))

;;; --- the generator --------------------------------------------------------

(defstruct sprog
  (ops nil)              ; vector of (type dst src mod imm32)
  (address-reg 0))

(defun generate-superscalar (gen)
  (let ((busy (make-array (list +cycle-map-size+ 3) :initial-element 0))
        (regs (coerce (loop repeat 8 collect (make-reg-info)) 'vector))
        (buffer *buf-default*)
        (ins (make-ssi))
        (macro-op-index 0) (cycle 0) (dep-cycle 0) (retire-cycle 0)
        (ports-saturated nil) (program '()) (program-size 0) (mul-count 0)
        (throw-away-count 0))
    (declare (ignorable retire-cycle))
    (loop for decode-cycle from 0
          while (and (< decode-cycle +superscalar-latency+) (not ports-saturated)
                     (< program-size +superscalar-max-size+))
          do (setf buffer (fetch-next-buffer (ssi-type ins) decode-cycle mul-count gen))
             (let* ((slots (rest buffer)) (nslots (length slots)) (buffer-index 0))
               (block decode
                 (loop while (< buffer-index nslots)
                       do (let ((top-cycle cycle))
                            (when (>= macro-op-index (info-size (ssi-info ins)))
                              (when (or ports-saturated (>= program-size +superscalar-max-size+))
                                (return-from decode))
                              (ssi-create-for-slot ins gen (nth buffer-index slots) (first buffer)
                                                   (= nslots (1+ buffer-index)))
                              (setf macro-op-index 0))
                            (let* ((info (ssi-info ins))
                                   (mop (aref (info-ops info) macro-op-index))
                                   (schedule-cycle (schedule-mop mop busy cycle dep-cycle nil)))
                              (when (< schedule-cycle 0)
                                (setf ports-saturated t)
                                (return-from decode))
                              (block one-op
                                (when (= macro-op-index (info-src-op info))
                                  (let ((forward 0))
                                    (loop while (and (< forward +look-forward-cycles+)
                                                     (not (ssi-select-source ins schedule-cycle regs gen)))
                                          do (incf schedule-cycle) (incf cycle) (incf forward))
                                    (when (= forward +look-forward-cycles+)
                                      (when (< throw-away-count +max-throwaway-count+)
                                        (incf throw-away-count)
                                        (setf macro-op-index (info-size info))
                                        (return-from one-op))
                                      (setf ins (make-ssi))
                                      (return-from decode))))
                                (when (= macro-op-index (info-dst-op info))
                                  (let ((forward 0))
                                    (loop while (and (< forward +look-forward-cycles+)
                                                     (not (ssi-select-destination
                                                           ins schedule-cycle (plusp throw-away-count)
                                                           regs gen)))
                                          do (incf schedule-cycle) (incf cycle) (incf forward))
                                    (when (= forward +look-forward-cycles+)
                                      (when (< throw-away-count +max-throwaway-count+)
                                        (incf throw-away-count)
                                        (setf macro-op-index (info-size info))
                                        (return-from one-op))
                                      (setf ins (make-ssi))
                                      (return-from decode))))
                                (setf throw-away-count 0)
                                (setf schedule-cycle (schedule-mop mop busy schedule-cycle schedule-cycle t))
                                (when (< schedule-cycle 0)
                                  (setf ports-saturated t)
                                  (return-from decode))
                                (setf dep-cycle (+ schedule-cycle (mop-latency mop)))
                                (when (= macro-op-index (info-result-op info))
                                  (let ((ri (aref regs (ssi-dst ins))))
                                    (setf retire-cycle dep-cycle
                                          (reg-info-latency ri) dep-cycle
                                          (reg-info-last-op-group ri) (ssi-op-group ins)
                                          (reg-info-last-op-par ri) (ssi-op-group-par ins))))
                                (incf buffer-index)
                                (incf macro-op-index)
                                (when (>= schedule-cycle +superscalar-latency+)
                                  (setf ports-saturated t))
                                (setf cycle top-cycle)
                                (when (>= macro-op-index (info-size info))
                                  (push (list (ssi-type ins) (ssi-dst ins)
                                              (if (>= (ssi-src ins) 0) (ssi-src ins) (ssi-dst ins))
                                              (ssi-mod ins) (ssi-imm32 ins))
                                        program)
                                  (incf program-size)
                                  (when (multiplication-p (ssi-type ins))
                                    (incf mul-count)))))))))
             (incf cycle))
    (setf program (coerce (nreverse program) 'vector))
    ;; address register: the one with the longest dependency chain on an ASIC
    (let ((lat (make-array 8 :initial-element 0)) (best 0) (addr 0))
      (loop for (nil dst src) across program
            do (let ((ld (1+ (aref lat dst)))
                     (ls (if (/= dst src) (1+ (aref lat src)) 0)))
                 (setf (aref lat dst) (max ld ls))))
      (dotimes (i 8)
        (when (> (aref lat i) best)
          (setf best (aref lat i) addr i)))
      (make-sprog :ops program :address-reg addr))))

(defun sprog-bytes (p)
  "The program as RandomX Instruction structs (8 bytes each), for test hashing."
  (let ((o (octets (* 8 (length (sprog-ops p))))))
    (loop for (type dst src mod imm) across (sprog-ops p)
          for i from 0
          do (setf (aref o (* 8 i)) type (aref o (+ 1 (* 8 i))) dst
                   (aref o (+ 2 (* 8 i))) src (aref o (+ 3 (* 8 i))) mod)
             (store32 o (+ 4 (* 8 i)) imm))
    o))

;;; --- execution ------------------------------------------------------------

(defun superscalar-form (p r)
  "A list of forms executing program P on the u64 variables in list R."
  (loop for (type dst src mod imm) across (sprog-ops p)
        collect (let ((d (nth dst r)) (s (nth src r)))
                  (cond
                    ((= type +ss-isub-r+) `(setf ,d (u64- ,d ,s)))
                    ((= type +ss-ixor-r+) `(setf ,d (logxor ,d ,s)))
                    ((= type +ss-iadd-rs+) `(setf ,d (u64+ ,d (ldb (byte 64 0) (ash ,s ,(ldb (byte 2 2) mod))))))
                    ((= type +ss-imul-r+) `(setf ,d (u64* ,d ,s)))
                    ((= type +ss-iror-c+) `(setf ,d (rotr64 ,d ,imm)))
                    ((member type (list +ss-iadd-c7+ +ss-iadd-c8+ +ss-iadd-c9+))
                     `(setf ,d (u64+ ,d ,(ldb (byte 64 0) (sb-c::mask-signed-field 32 imm)))))
                    ((member type (list +ss-ixor-c7+ +ss-ixor-c8+ +ss-ixor-c9+))
                     `(setf ,d (logxor ,d ,(ldb (byte 64 0) (sb-c::mask-signed-field 32 imm)))))
                    ((= type +ss-imulh-r+) `(setf ,d (mulh ,d ,s)))
                    ((= type +ss-ismulh-r+) `(setf ,d (smulh ,d ,s)))
                    ((= type +ss-imul-rcp+) `(setf ,d (u64* ,d ,(reciprocal imm))))
                    (t (error "bad superscalar op ~a" type))))))
