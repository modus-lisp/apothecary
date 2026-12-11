(defsystem "apothecary"
  :description "Scruple (XSL) in Common Lisp: RandomX proof of work and consensus rules"
  :license "MIT"
  :depends-on ("sb-rotate-byte" "sb-posix" "sb-bsd-sockets" "sb-concurrency" "natrium" "natrium/sqisign")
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
                             (:file "jit-common")
                             (:file "jit-x86-64" :if-feature :x86-64)
                             (:file "a64" :if-feature :arm64)
                             (:file "jit-a64" :if-feature :arm64)
                             (:file "jit-a64-vm" :if-feature :arm64)
                             (:file "codec")
                             (:file "pow")
                             (:file "engine")
                             (:file "chain")
                             (:file "mempool")
                             (:file "store")
                             (:file "p2p")
                             (:file "rpc")
                             (:file "bip39")
                             (:file "wallet")
                             (:file "multisig")
                             (:file "client")))))

(defsystem "apothecary/miner"
  :description "Solo miner for Scruple (XSL) using apothecary's native RandomX"
  :license "MIT"
  :depends-on ("apothecary" "sb-bsd-sockets")
  :components ((:file "miner/miner")))
