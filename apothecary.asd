(defsystem "apothecary"
  :description "Scruple (XSL) in Common Lisp: RandomX proof of work and consensus rules"
  :license "MIT"
  :depends-on ("sb-rotate-byte" "natrium")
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
                             (:file "jit-x86-64")
                             (:file "codec")
                             (:file "pow")))))

(defsystem "apothecary/miner"
  :description "Solo miner for Scruple (XSL) using apothecary's native RandomX"
  :license "MIT"
  :depends-on ("apothecary" "sb-bsd-sockets")
  :components ((:file "miner/miner")))
