;;;; apothecary node: `scruple node` on the CL node (bin/scruple.lisp node ...).
;;;;
;;;;   sbcl --dynamic-space-size 4096 --script bin/node.lisp --network devnet --data-dir /tmp/n --peer 127.0.0.1:18444
;;;;
;;;; Without --p2p the node does not listen (the reference binds 0.0.0.0:<port>);
;;;; pass `--p2p 0.0.0.0:18333` for the reference's default.

(require :asdf)
(let ((here (directory-namestring (or *load-truename* *default-pathname-defaults*))))
  (push (merge-pathnames "../" here) asdf:*central-registry*)
  (push (merge-pathnames "../../natrium/" here) asdf:*central-registry*))
(let ((*error-output* (make-broadcast-stream))) (asdf:load-system "apothecary"))

(apothecary.client:main (cons "node" (rest sb-ext:*posix-argv*)))
