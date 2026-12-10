(defsystem "quarry"
  :description "RandomX proof of work in Common Lisp"
  :license "MIT"
  :depends-on ("sb-rotate-byte")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "package")
                             (:file "util")
                             (:file "blake2b")
                             (:file "aes")
                             (:file "argon2")
                             (:file "superscalar")
                             (:file "dataset")
                             (:file "vm")
                             (:file "jit-x86-64")))))
