;;;; sbcl --dynamic-space-size 8GB --script miner/run.lisp ADDRESS [THREADS] [DATA-DIR] [RPC-PORT] [WALLET] [NUMA-NODE]
;;;; WALLET (optional) enables a fresh payout address after each accepted block;
;;;; needs SCRUPLE_PASSPHRASE in the environment.  NUMA-NODE (optional) binds the
;;;; miner to that node, one worker per CPU, on that node's nonce lane: run one
;;;; process per node.  "-" skips an optional argument.

(require :asdf)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (push root asdf:*central-registry*)
  (push (merge-pathnames "../natrium/" root) asdf:*central-registry*))   ; sibling checkout
(asdf:load-system "apothecary/miner" :verbose nil)
(in-package :apothecary.miner)

(destructuring-bind (&optional address threads data-dir port wallet node)
    (substitute nil "-" (rest sb-ext:*posix-argv*) :test #'equal)
  (unless address
    (format *error-output* "usage: run.lisp ADDRESS [THREADS] [DATA-DIR] [RPC-PORT] [WALLET] [NUMA-NODE]~%")
    (sb-ext:exit :code 2))
  (when data-dir (setf *data-dir* (pathname (if (char= (char data-dir (1- (length data-dir))) #\/)
                                                data-dir
                                                (concatenate 'string data-dir "/")))))
  (when port (setf *rpc-port* (parse-integer port)))
  (mine :address address :wallet wallet :threads (if threads (parse-integer threads) 64)
        :numa-node (and node (parse-integer node))))
