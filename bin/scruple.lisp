;;;; apothecary's `scruple` command line (see src/client.lisp).
;;;;
;;;;   sbcl --dynamic-space-size 4096 --script bin/scruple.lisp <command> [flags]
;;;;
;;;; A heap of at least 4 GB: the RandomX caches for validation and mining do not fit
;;;; SBCL's default 1 GB.  Flags follow the reference's `scruple <command> --help`;
;;;; one deliberate difference: `node` listens only with an explicit --p2p.

(require :asdf)
(let ((here (directory-namestring (or *load-truename* *default-pathname-defaults*))))
  (push (merge-pathnames "../" here) asdf:*central-registry*)
  ;; natrium is a sibling checkout; $APOTHECARY_NATRIUM points at another one
  (push (let ((env (sb-ext:posix-getenv "APOTHECARY_NATRIUM")))
          (if (and env (plusp (length env)))
              (pathname (if (char= (char env (1- (length env))) #\/) env (concatenate 'string env "/")))
              (merge-pathnames "../../natrium/" here)))
        asdf:*central-registry*))
(let ((*error-output* (make-broadcast-stream))) (asdf:load-system "apothecary"))

(apothecary.client:main (rest sb-ext:*posix-argv*))
