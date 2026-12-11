;;;; apothecary.randomx — RandomX proof of work in Common Lisp.

(defpackage #:apothecary.randomx
  (:use #:cl)
  (:export
   ;; primitives
   #:blake2b #:hex #:unhex
   ;; RandomX
   #:make-cache #:cache-key #:cache-free #:dataset-item
   #:make-dataset #:dataset-free
   #:make-vm #:vm-hash #:hash
   #:reciprocal))
