;;;; Official RandomX test vectors (RandomX src/tests/tests.cpp).
;;;; sbcl --dynamic-space-size 8GB --script test/vectors.lisp

(require :asdf)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (push root asdf:*central-registry*)
  (push (merge-pathnames "../natrium/" root) asdf:*central-registry*))   ; sibling checkout
(asdf:load-system "apothecary" :verbose nil)
(in-package :apothecary.randomx)

(defvar *fails* 0)
(defmacro check (name form)
  `(let ((ok ,form))
     (format t "~&~:[FAIL~;ok  ~] ~a~%" ok ,name)
     (unless ok (incf *fails*))))

(check "blake2b-512 abc"
       (string= (hex (blake2b 64 (to-octets "abc")))
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"))

(check "AesGenerator1R"
       (let ((st (octets 64)) (out (words 8)))
         (replace st (unhex "6c19536eb2de31b6c0065f7f116e86f960d8af0c57210a6584c3237b9d064dc7"))
         (fill-aes-1r (octets->words st) out 8)
         (string= (subseq (hex (words->octets out)) 0 64)
                  "fa89397dd6ca422513aeadba3f124b5540324c4ad4b6db434394307a17c833ab")))

(check "reciprocal"
       (every (lambda (x) (= (reciprocal (car x)) (cdr x)))
              '((3 . 12297829382473034410) (13 . 11351842506898185609) (33 . 17887751829051686415)
                (65537 . 18446462603027742720) (15000001 . 10316166306300415204)
                (3845182035 . 10302264209224146340) (#xffffffff . 9223372039002259456))))

(let ((gen (make-blake-gen "test key 000")))
  (loop for ref in '("d3a4a6623738756f77e6104469102f082eff2a3e60be7ad696285ef7dfc72a61"
                     "f5e7e0bbc7e93c609003d6359208688070afb4a77165a552ff7be63b38dfbc86"
                     "85ed8b11734de5b3e9836641413a8f36e99e89694f419c8cd25c3f3f16c40c5a"
                     "5dd956292cf5d5704ad99e362d70098b2777b2a1730520be52f772ca48cd3bc0"
                     "6f14018ca7d519e9b48d91af094c0f2d7e12e93af0228782671a8640092af9e5"
                     "134be097c92e2c45a92f23208cacd89e4ce51f1009a0b900dbe83b38de11d791"
                     "268f9392c20c6e31371a5131f82bd7713d3910075f2f0468baafaa1abd2f3187"
                     "c668a05fd909714ed4a91e8d96d67b17e44329e88bc71e0672b529a3fc16be47"
                     "99739351315840963011e4c5d8e90ad0bfed3facdcb713fe8f7138fbf01c4c94"
                     "14ab53d61880471f66e80183968d97effd5492b406876060e595fcf9682f9295")
        for i from 0
        do (check (format nil "SuperscalarHash program ~d" i)
                  (string= (hex (blake2b 32 (sprog-bytes (generate-superscalar gen)))) ref))))

(defparameter *c0* (make-cache "test key 000"))
(defparameter *c1* (make-cache "test key 001"))

(let ((m (cache-memory *c0*)))
  (check "Argon2d cache words"
         (and (= (aref m 0) #x191e0e1d23c02186) (= (aref m 1568413) #xf1b62fe6210bf8b1)
              (= (aref m 33554431) #x1f47f056d05cd99b))))

(loop for (n v) in '((0 #x680588a85ae222db) (10000000 #x7943a1f6186ffb72)
                     (20000000 #x9035244d718095e1) (30000000 #x145a5091f7853099))
      do (check (format nil "dataset item ~d" n) (= v (aref (dataset-item *c0* n) 0))))

(loop for (cache input expect)
        in `((,*c0* "This is a test" "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f")
             (,*c0* "Lorem ipsum dolor sit amet" "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969")
             (,*c0* "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua"
              "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8")
             (,*c1* "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua"
              "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc")
             (,*c1* ,(unhex "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416")
              "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1"))
      for i from 1
      do (check (format nil "RandomX hash ~d (light)" i)
                (string= (hex (vm-hash (make-vm cache) input)) expect)))

(format t "~&~:[~d FAILED~;all passed~]~%" (zerop *fails*) *fails*)
(sb-ext:exit :code (if (zerop *fails*) 0 1))
