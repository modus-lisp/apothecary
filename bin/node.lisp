;;;; apothecary node: the `scruple node` command line on the CL node.
;;;;
;;;;   sbcl --script bin/node.lisp --network devnet --data-dir /tmp/n --peer 127.0.0.1:18444
;;;;
;;;; Run with a heap of at least 4 GB (sbcl --dynamic-space-size 4096 --script ...):
;;;; RandomX caches for validation and RPC mining do not fit SBCL's default 1 GB.
;;;;
;;;; Flags follow `scruple node --help`. One deliberate difference: without --p2p the
;;;; node does not listen (the reference binds 0.0.0.0:<port>); pass
;;;; `--p2p 0.0.0.0:18333` for the reference's default. Unsupported flags fail loudly.

(require :asdf)
(let ((here (directory-namestring (or *load-truename* *default-pathname-defaults*))))
  (push (merge-pathnames "../" here) asdf:*central-registry*)
  (push (merge-pathnames "../../natrium/" here) asdf:*central-registry*))
(let ((*error-output* (make-broadcast-stream))) (asdf:load-system "apothecary"))

(defpackage #:apothecary.cli (:use #:cl))
(in-package #:apothecary.cli)

(defparameter *flags*
  ;; name kind: :value, :multi (repeatable value) or :flag
  '(("network" :value) ("data-dir" :value) ("p2p" :value) ("rpc" :value) ("external-addr" :value)
    ("no-listen" :flag) ("peer" :multi) ("seed" :multi) ("no-dns-seeds" :flag)
    ("max-inbound" :value) ("seed-mode" :flag) ("prune" :value) ("txindex" :flag)
    ("rpc-cookie" :value) ("rpc-token" :value) ("log-level" :value)))

(defun die (fmt &rest args)
  (format *error-output* "error: ~?~%" fmt args)
  (sb-ext:exit :code 2 :abort t))

(defun parse-args (args)
  (let ((opts '()))
    (loop while args
          do (let* ((a (pop args))
                    (eq (position #\= a))
                    (name (and (> (length a) 2) (string= "--" a :end2 2) (subseq a 2 eq)))
                    (spec (and name (assoc name *flags* :test #'string=))))
               (unless spec (die "unexpected argument '~a'" a))
               (ecase (second spec)
                 (:flag (when eq (die "--~a takes no value" name)) (push (cons name t) opts))
                 ((:value :multi)
                  (let ((v (if eq (subseq a (1+ eq)) (or (pop args) (die "--~a needs a value" name)))))
                    (if (eq (second spec) :multi)
                        (push (cons name v) opts)
                        (if (assoc name opts :test #'string=)
                            (die "the argument '--~a' cannot be used multiple times" name)
                            (push (cons name v) opts))))))))
    (nreverse opts)))

(defun opt (opts name) (cdr (assoc name opts :test #'string=)))
(defun opts (opts name) (loop for (k . v) in opts when (string= k name) collect v))

(defun main (args)
  (let* ((o (parse-args args))
         (network (let ((n (or (opt o "network") "mainnet")))
                    (cond ((string= n "mainnet") :mainnet) ((string= n "testnet") :testnet)
                          ((string= n "devnet") :devnet) (t (die "invalid value '~a' for '--network'" n)))))
         (data-dir (let ((d (or (opt o "data-dir") "./data")))
                     (if (char= (char d (1- (length d))) #\/) d (concatenate 'string d "/"))))
         (no-listen (opt o "no-listen")))
    (let ((prune (opt o "prune")))
      (when prune
        (let ((n (ignore-errors (parse-integer prune))))
          (unless (and n (>= n 0)) (die "invalid value '~a' for '--prune <PRUNE>': invalid digit found in string" prune))
          (when (< n 288)
            (die "--prune ~d is too small: must be >= 288 blocks (deeper reorgs would be impossible)" n))
          (when (opt o "txindex")
            (die "--txindex cannot be combined with --prune (pruned nodes discard historical block bodies needed by get_tx)")))))
    (when (opt o "log-level") (setf apothecary.p2p:*log-level* (parse-integer (opt o "log-level"))))
    (setf apothecary.p2p:*log-stream* *standard-output*)
    (ensure-directories-exist data-dir)
    (let* ((node (apothecary.p2p:start-node
                  :network network :data-dir data-dir :peers (opts o "peer")
                  :listen (and (not no-listen) (opt o "p2p"))
                  :external-addr (opt o "external-addr")
                  :max-inbound (let ((m (opt o "max-inbound"))) (and m (parse-integer m)))
                  :seed-mode (and (not no-listen) (opt o "seed-mode"))
                  :seeds (opts o "seed") :no-dns-seeds (opt o "no-dns-seeds")
                  :prune (let ((p (opt o "prune"))) (and p (parse-integer p)))))
           (pruned (apothecary.chain:chain-pruned-below (apothecary.p2p:node-chain node)))
           (rpc-token (handler-case (apothecary.rpc:resolve-static-rpc-token
                                     (opt o "rpc-token") (sb-posix:getenv "SCRUPLE_RPC_TOKEN"))
                        (error (e) (die "~a" e)))))
      (when (and (opt o "txindex") (plusp pruned))
        (die "--txindex cannot be enabled on a pruned database (pruned_below_height=~d)" pruned))
      (apothecary.rpc:start-rpc node :bind (opt o "rpc") :data-dir data-dir
                                     :token rpc-token
                                     :cookie-path (opt o "rpc-cookie") :txindex (opt o "txindex"))
      (handler-case (loop (sleep 3600))
        (sb-sys:interactive-interrupt ()
          (format t "~&[node] shutting down~%")
          (apothecary.p2p:stop-node node)
          (sb-ext:exit :code 0))))))

(main (rest sb-ext:*posix-argv*))
