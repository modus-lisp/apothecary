;;;; Load apothecary's RandomX core without ASDF -- what modus uses (apothecary.asd,
;;;; with the node and its natrium dependency, is SBCL's):
;;;;   (load "apothecary/load.lisp")
;;;; On SBCL it loads the same files, sb-rotate-byte first.  The native RandomX JIT
;;;; is jit-x86-64.lisp on SBCL (it assembles with sb-assem) and jit-modus.lisp +
;;;; jit-templates.lisp on modus x86-64 (the same machine code, as bytes).

#+sbcl (require :sb-rotate-byte)

(let ((dir (merge-pathnames "src/" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (dolist (f (append '("package" "util" "blake2b" "aes" "argon2" "superscalar" "dataset" "vm"
                       "jit-common")
                     #+(and sbcl x86-64) '("jit-x86-64")
                     #+(and modus x86-64) '("jit-templates" "jit-modus")
                     #+(and sbcl arm64) '("a64" "jit-a64" "jit-a64-vm")))
    (load (merge-pathnames (concatenate 'string f ".lisp") dir))))
