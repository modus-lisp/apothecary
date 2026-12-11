;;;; sbcl --dynamic-space-size 8GB --script miner/run.lisp ADDRESS [THREADS] [DATA-DIR] [RPC-PORT] [WALLET]
;;;; WALLET (optional) enables a fresh payout address after each accepted block;
;;;; needs SCRUPLE_PASSPHRASE in the environment.

(require :asdf)
(push (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))
      asdf:*central-registry*)
(asdf:load-system "apothecary/miner" :verbose nil)
(in-package :apothecary.miner)

(destructuring-bind (&optional address threads data-dir port wallet) (rest sb-ext:*posix-argv*)
  (unless address
    (format *error-output* "usage: run.lisp ADDRESS [THREADS] [DATA-DIR] [RPC-PORT] [WALLET]~%")
    (sb-ext:exit :code 2))
  (when data-dir (setf *data-dir* (pathname (if (char= (char data-dir (1- (length data-dir))) #\/)
                                                data-dir
                                                (concatenate 'string data-dir "/")))))
  (when port (setf *rpc-port* (parse-integer port)))
  (mine :address address :wallet wallet :threads (if threads (parse-integer threads) 64)))
