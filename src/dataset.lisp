;;;; Cache (Argon2d memory + 8 SuperscalarHash programs) and Dataset items.
;;;;
;;;; The 8 programs are fixed for a key, so they are turned into Lisp and
;;;; given to the native compiler once per key: dataset items then run as
;;;; straight-line machine code on unboxed registers.

(in-package #:apothecary.randomx)

(defconstant +cache-accesses+ 8)
(defconstant +cache-line-mask+ (1- (floor (* +argon-memory+ 1024) 64)))
(defconstant +dataset-base-size+ 2147483648)
(defconstant +dataset-extra-size+ 33554368)
(defconstant +dataset-items+ (floor (+ +dataset-base-size+ +dataset-extra-size+) 64))

(defstruct (cache (:constructor %make-cache))
  key
  (memory nil :type (or null words))
  programs
  item-fn
  (native nil))   ; SBCL arm64: the a64-native state of jit-a64.lisp

(defun dataset-item-lambda (programs)
  (let ((r (loop for i below 8 collect (intern (format nil "R~d" i))))
        (adds '(0 9298411001130361340 12065312585734608966 9306329213124626780
                5281919268842080866 10536153434571861004 3398623926847679864
                9549104520008361294)))
    `(lambda (mem item out off)
       (declare (type words mem out) (type fixnum item off)
                (optimize speed (safety 0) (debug 0)))
       (let* ((,(first r) (u64* (1+ item) 6364136223846793005))
              ,@(loop for v in (rest r) for a in (rest adds)
                      collect `(,v (logxor ,(first r) ,a)))
              (rv item))
         (declare (type u64 ,@r rv))
         ,@(loop for p in programs
                 collect `(let ((mix (* 8 (logand rv ,+cache-line-mask+))))
                            (declare (type fixnum mix))
                            ,@(superscalar-form p r)
                            ,@(loop for v in r for q from 0
                                    collect `(setf ,v (logxor ,v (aref mem (+ mix ,q)))))
                            (setf rv ,(nth (sprog-address-reg p) r))))
         ,@(loop for v in r for q from 0
                 collect `(setf (aref out (+ off ,q)) ,v))
         out))))

(defun make-cache (key)
  "Build the RandomX cache for KEY (a string or octet vector, at most 60 bytes)."
  (let* ((key (to-octets key))
         (memory (argon2d-fill key))
         (gen (make-blake-gen key))
         (programs (loop repeat +cache-accesses+ collect (generate-superscalar gen))))
    #+(and sbcl arm64)
    (multiple-value-bind (native item-fn) (a64-make-native programs) ; jit-a64.lisp
      (let ((cache (%make-cache :key key :memory memory :programs programs
                                :item-fn item-fn :native native)))
        ;; the closure holds NATIVE, not CACHE, so the cache can still be collected
        (sb-ext:finalize cache (lambda () (a64-native-release native)) :dont-save t)
        cache))
    #-(and sbcl arm64)
    (%make-cache :key key :memory memory :programs programs
                 :item-fn (let ((*error-output* (make-broadcast-stream)))
                            (compile nil (dataset-item-lambda programs))))))

#+(and sbcl arm64)
(defun cache-light-native (cache)
  "CACHE's shared light-mode native copy and preserving item function (SAPs)."
  (unless (cache-native cache) (error "the cache has been freed"))
  (a64-native-light (cache-native cache) (cache-memory cache) (cache-programs cache)))

(defun cache-free (cache)
  "Release CACHE's memory and native code; idempotent.  Free every VM built on
CACHE (JIT-VM-FREE) first: they share its native state."
  #+(and sbcl arm64)
  (let ((native (cache-native cache)))
    (when native
      (a64-native-release native)
      (setf (cache-native cache) nil)))
  (setf (cache-memory cache) nil (cache-item-fn cache) nil)
  nil)

(defun dataset-item (cache item &optional (out (words 8)) (off 0))
  "Compute Dataset item number ITEM into OUT[OFF..OFF+8)."
  (funcall (the function (cache-item-fn cache)) (cache-memory cache) item out off))

;;; --- the full 2 GiB Dataset (SBCL: mmap + raw stores; modus: one packed u64 vector) ---

#+modus
(progn

(defstruct (dataset (:constructor %make-dataset))
  (words (words 0) :type words)
  (huge nil))

(defun %static-words (n)
  "N zeroed u64 words outside the heap (MODUS:MAKE-STATIC-VECTOR: its own anonymous
mmap, never copied or scanned by the collector)."
  (modus:make-static-vector n :element-type '(unsigned-byte 64)))

(defun %advise-huge (v)
  "madvise(MADV_HUGEPAGE) V's mapping; T if the kernel took it.  Called AFTER the fill:
advised first, every page fault ran synchronous compaction (THP defrag=madvise), and
on a fragmented host the 14 fill threads spent 99% of their time in the kernel."
  (let ((base (- (modus-int::%val->word v) 9)))
    (and (zerop (mod base 4096))
         (eql 0 (ignore-errors
                 (modus-int::syscall6 28 base (+ 16 (* 8 (length v))) 14 0 0 0))))))

(defun make-dataset (cache &key (threads 1))
  "Allocate and fill the full Dataset for CACHE using THREADS threads (at most 15 on
hosted modus): one static packed (UNSIGNED-BYTE 64) vector of 8 words per item."
  (let ((w (%static-words (* 8 +dataset-items+))))
   (let ((per (ceiling +dataset-items+ threads)))
    (flet ((fill-range (start end)
             (loop for item from start below end
                   do (dataset-item cache item w (* 8 item)))))
      (if (= threads 1)
          (fill-range 0 +dataset-items+)
          (let ((workers (loop for k below threads
                               for start = (* k per)
                               for end = (min +dataset-items+ (+ start per))
                               when (< start end)
                                 collect (let ((s start) (e end))
                                           (sb-thread:make-thread (lambda () (fill-range s e))
                                                                  :name "apothecary dataset")))))
            (mapc #'sb-thread:join-thread workers))))
    (%make-dataset :words w :huge (%advise-huge w)))))

(defun dataset-free (dataset)
  (modus:free-static-vector (dataset-words dataset))
  (setf (dataset-words dataset) (words 0)))
)


#+sbcl
(progn

(defstruct (dataset (:constructor %make-dataset))
  (sap (sb-sys:int-sap 0) :type sb-sys:system-area-pointer)
  (bytes 0 :type fixnum)
  (huge nil))

(defconstant +madv-hugepage+ 14)

(defun %mmap (bytes)
  (let ((addr (sb-alien:alien-funcall
               (sb-alien:extern-alien "mmap" (function sb-sys:system-area-pointer
                                                       sb-sys:system-area-pointer sb-alien:unsigned-long
                                                       sb-alien:int sb-alien:int sb-alien:int sb-alien:long))
               (sb-sys:int-sap 0) bytes 3 #x22 -1 0)))   ; PROT_READ|WRITE, MAP_PRIVATE|ANONYMOUS
    (when (= (sb-sys:sap-int addr) (ldb (byte 64 0) -1))
      (error "mmap of ~d bytes failed" bytes))
    addr))

(defun %madvise-huge (sap bytes)
  "Ask for transparent huge pages; needs no privileges when THP is in madvise mode."
  (zerop (sb-alien:alien-funcall
          (sb-alien:extern-alien "madvise" (function sb-alien:int sb-sys:system-area-pointer
                                                     sb-alien:unsigned-long sb-alien:int))
          sap bytes +madv-hugepage+)))

(defconstant +madv-collapse+ 25)
(defconstant +huge-page-bytes+ (* 2 1024 1024))

(defun %collapse-huge (sap bytes threads)
  "madvise(MADV_COLLAPSE) the mapping in THREADS parallel 2 MiB-aligned chunks: the
kernel copies it into huge pages now, in these threads, instead of khugepaged doing it
over ~20 minutes (16 MiB per 10 s by default), while every hash pays for 4 KiB pages
(~2.5x slower on EPYC).  Returns the number of chunks the kernel collapsed whole;
failures (kernels before 6.1, no free 2 MiB blocks) leave khugepaged to finish."
  (let* ((pages (ceiling bytes +huge-page-bytes+))
         (per (* +huge-page-bytes+ (ceiling pages (max 1 threads))))
         (ok 0)
         (lock (sb-thread:make-mutex :name "apothecary collapse")))
    (mapc #'sb-thread:join-thread
          (loop for start from 0 below bytes by per
                collect (let ((s start) (n (min per (- bytes start))))
                          (sb-thread:make-thread
                           (lambda ()
                             (when (zerop (sb-alien:alien-funcall
                                           (sb-alien:extern-alien "madvise" (function sb-alien:int sb-sys:system-area-pointer
                                                                                      sb-alien:unsigned-long sb-alien:int))
                                           (sb-sys:sap+ sap s) n +madv-collapse+))
                               (sb-thread:with-mutex (lock) (incf ok))))
                           :name "apothecary collapse"))))
    ok))

(defun make-dataset (cache &key (threads 1))
  "Allocate and fill the full Dataset for CACHE using THREADS threads."
  (let* ((bytes (* 64 +dataset-items+))
         (sap (%mmap bytes))
         (per (ceiling +dataset-items+ threads)))
    (flet ((fill-range (start end)
             ;; typed: an untyped BUF read each word >= 2^62 as a fresh bignum, and 14
             ;; threads consing that made stop-the-world GC the whole build (minutes, not
             ;; seconds)
             (let ((buf (words 8)) (sap sap))
               (declare (type words buf) (type sb-sys:system-area-pointer sap)
                        (type fixnum start end) (optimize speed (safety 0)))
               (loop for item of-type fixnum from start below end
                     do (dataset-item cache item buf 0)
                        (let ((base (* 64 item)))
                          (declare (type fixnum base))
                          (dotimes (q 8)
                            (setf (sb-sys:sap-ref-64 sap (+ base (* 8 q))) (aref buf q))))))))
      (let ((workers (loop for k below threads
                           for start = (* k per)
                           for end = (min +dataset-items+ (+ start per))
                           when (< start end)
                             collect (let ((s start) (e end))
                                       (sb-thread:make-thread (lambda () (fill-range s e))
                                                              :name "apothecary dataset")))))
        (mapc #'sb-thread:join-thread workers)))
    ;; advised AFTER the fill: advised first, every fault compacted synchronously
    ;; (THP defrag=madvise) and the fill threads lived in the kernel.  Then collapse
    ;; it now rather than waiting for khugepaged.
    (let ((huge (%madvise-huge sap bytes)))
      (%collapse-huge sap bytes threads)
      (%make-dataset :sap sap :bytes bytes :huge huge))))

(defun dataset-free (dataset)
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "munmap" (function sb-alien:int sb-sys:system-area-pointer sb-alien:unsigned-long))
   (dataset-sap dataset) (dataset-bytes dataset))
  (setf (dataset-bytes dataset) 0))
)
