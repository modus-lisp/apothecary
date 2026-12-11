;;;; The reference node's HTTP JSON-RPC server (rpc.rs), ported so that a client
;;;; cannot tell the two apart: the same hardened HTTP/1.1 handling (limits,
;;;; timeouts, status lines, 64-connection cap), the same `.cookie` / static-token
;;;; and Basic authentication, the same 17 methods and the same JSON bytes.
;;;;
;;;; JSON bytes: the reference serializes RpcResponse {ok, result?, error?} as a
;;;; struct and every `result` through serde_json::Value, whose maps are BTreeMaps,
;;;; so every object inside `result` has its keys sorted.  f64 values go through
;;;; ryu (`1.0`), Hash32 fields of Utxo/Output serialize as arrays of 32 numbers.
;;;; Requests are decoded by a port of serde_json's slice deserializer for
;;;; `RpcRequest {method: String, #[serde(default)] params: Value}`, so malformed
;;;; bodies produce the same "invalid RPC JSON: ... at line L column C" texts.
;;;;
;;;; API (package apothecary.rpc)
;;;;   (start-rpc node &key bind data-dir token cookie-path txindex) -> rpc-server
;;;;       BIND defaults to "127.0.0.1:<network rpc port>", DATA-DIR to the node's
;;;;       store directory; TOKEN is a validated static token (else a fresh random
;;;;       cookie is generated), mirrored to DATA-DIR/.cookie (0600) either way;
;;;;       COOKIE-PATH is the optional extra --rpc-cookie copy; TXINDEX turns on the
;;;;       chain's txid index (--txindex) for get_tx on confirmed transactions.
;;;;   (stop-rpc server)  (rpc-server-cookie server)  (rpc-server-address server)
;;;;   (rpc-server-port server)
;;;;   (resolve-static-rpc-token cli-arg env-val) -> (values token inline-p) | NIL
;;;;   (handle-rpc-body node body-octets) -> response JSON string (no HTTP), for tests
;;;;
;;;; Chain-side support lives in chain.lisp (address -> UTXO index, seen-address set,
;;;; optional txindex, clock-skew counter: note-clock-skew-warning is for the P2P
;;;; layer to call where p2p.rs calls note_clock_skew_warning).  `mine` runs light
;;;; mode on the chain's own RandomX cache when the seed matches (no second 256 MB
;;;; cache); full_mem builds the 2 GB dataset outside the heap for the call.
;;;;
;;;; Deviations: Rust's dsproofs/mempool lists follow HashMap iteration order (random
;;;; per process); ours follow the CL tables.  A non-char-boundary slice of the
;;;; Authorization header panics the Rust handler thread (connection dropped, the
;;;; connection-count slot never released); we drop the connection the same way but
;;;; release the slot.

(defpackage #:apothecary.rpc
  (:use #:cl #:apothecary.consensus #:apothecary.chain #:apothecary.store #:apothecary.p2p)
  (:export #:start-rpc #:stop-rpc #:rpc-server #:rpc-server-cookie #:rpc-server-address
           #:rpc-server-port #:handle-rpc-body #:*rpc-log-stream*
           #:validate-static-rpc-token #:resolve-static-rpc-token #:write-rpc-cookie-file
           #:read-rpc-cookie-file #:generate-rpc-cookie
           #:parse-rpc-request #:json-error #:json-error-string #:json-encode
           #:format-address #:parse-address-for-network
           #:+max-rpc-body-len+ #:+max-concurrent-rpc-conns+))

(in-package #:apothecary.rpc)

;;; --- constants (rpc.rs, params.rs, p2p.rs) -----------------------------------

(defconstant +max-rpc-body-len+ (+ (* 2 +max-block-size+) 65536))
(defconstant +max-rpc-header-lines+ 64)
(defconstant +max-rpc-header-line-len+ (* 8 1024))
(defconstant +rpc-read-timeout+ 10)
(defconstant +rpc-write-timeout+ 10)
(defconstant +rpc-request-deadline+ 15)
(defconstant +max-concurrent-rpc-conns+ 64)
(defconstant +max-addr-hash-filter+ 1000)
(defconstant +default-address-history-limit+ 100)
(defconstant +max-address-history-limit+ 1000)
(defconstant +address-history-lock-batch+ 128)
(defconstant +min-static-rpc-token-len+ 32)
(defconstant +max-static-rpc-token-len+ 512)
(defconstant +max-headers-range+ 2000)
(defconstant +max-tx-bump-len+ (+ +max-tx-size+ (* +max-rbf-shrink-proofs+ 4096)))
(defconstant +u64-max+ (1- (expt 2 64)))
(defconstant +i64-max+ (1- (expt 2 63)))
(defconstant +i64-min+ (- (expt 2 63)))
(defparameter +rpc-cookie-filename+ ".cookie")
(defparameter +rpc-token-env+ "SCRUPLE_RPC_TOKEN")

(defvar *rpc-log-stream* *error-output* "Where the eprintln! lines of rpc.rs go.")

(defun rpc-log (fmt &rest args)
  (let ((s *rpc-log-stream*))
    (when s (apply #'format s fmt args) (terpri s) (finish-output s))))

;;; --- bytes, hex, UTF-8 --------------------------------------------------------

(deftype octets () '(simple-array (unsigned-byte 8) (*)))
(defun make-octets (n) (make-array n :element-type '(unsigned-byte 8)))

(defun hex (bytes)
  "Lowercase hex (hex::encode)."
  (let* ((n (length bytes)) (s (make-string (* 2 n) :element-type 'base-char)) (d "0123456789abcdef"))
    (dotimes (i n s)
      (let ((b (aref bytes i)))
        (setf (schar s (* 2 i)) (schar d (ash b -4))
              (schar s (1+ (* 2 i))) (schar d (logand b 15)))))))

(defun utf8 (s) (sb-ext:string-to-octets s :external-format :utf-8))
(defun utf8-length (s) (length (utf8 s)))

(defun utf8-decode-strict (bytes &optional (start 0) (end (length bytes)))
  "str::from_utf8: the string, or (values NIL valid-up-to) for invalid UTF-8."
  (let ((out (make-string (- end start))) (n 0) (i start))
    (flet ((cont (k) (and (< k end) (= (logand (aref bytes k) #xC0) #x80))))
      (loop while (< i end)
            do (let ((b (aref bytes i)) cp len)
                 (cond ((< b #x80) (setf cp b len 1))
                       ((<= #xC2 b #xDF)
                        (unless (cont (+ i 1)) (return-from utf8-decode-strict (values nil (- i start))))
                        (setf cp (logior (ash (logand b #x1F) 6) (logand (aref bytes (+ i 1)) #x3F)) len 2))
                       ((<= #xE0 b #xEF)
                        (unless (and (< (+ i 1) end)
                                     (let ((b1 (aref bytes (+ i 1))))
                                       (case b
                                         (#xE0 (<= #xA0 b1 #xBF))
                                         (#xED (<= #x80 b1 #x9F))
                                         (t (<= #x80 b1 #xBF))))
                                     (cont (+ i 2)))
                          (return-from utf8-decode-strict (values nil (- i start))))
                        (setf cp (logior (ash (logand b #x0F) 12) (ash (logand (aref bytes (+ i 1)) #x3F) 6)
                                         (logand (aref bytes (+ i 2)) #x3F))
                              len 3))
                       ((<= #xF0 b #xF4)
                        (unless (and (< (+ i 1) end)
                                     (let ((b1 (aref bytes (+ i 1))))
                                       (case b
                                         (#xF0 (<= #x90 b1 #xBF))
                                         (#xF4 (<= #x80 b1 #x8F))
                                         (t (<= #x80 b1 #xBF))))
                                     (cont (+ i 2)) (cont (+ i 3)))
                          (return-from utf8-decode-strict (values nil (- i start))))
                        (setf cp (logior (ash (logand b #x07) 18) (ash (logand (aref bytes (+ i 1)) #x3F) 12)
                                         (ash (logand (aref bytes (+ i 2)) #x3F) 6) (logand (aref bytes (+ i 3)) #x3F))
                              len 4))
                       (t (return-from utf8-decode-strict (values nil (- i start)))))
                 (setf (char out n) (code-char cp))
                 (incf n)
                 (incf i len))))
    (subseq out 0 n)))

(defun hex-decode (s)
  "hex::decode over the UTF-8 bytes of S: (values octets NIL) or (values NIL message)."
  (let* ((b (utf8 s)) (n (length b)))
    (when (oddp n) (return-from hex-decode (values nil "Odd number of digits")))
    (let ((out (make-octets (floor n 2))))
      (flet ((val (c idx)
               (cond ((<= 48 c 57) (- c 48))
                     ((<= 97 c 102) (- c 87))
                     ((<= 65 c 70) (- c 55))
                     (t (return-from hex-decode
                          (values nil (format nil "Invalid character ~a at position ~d"
                                              (rust-debug-char (code-char c)) idx)))))))
        (dotimes (i (length out) (values out nil))
          (setf (aref out i) (logior (ash (val (aref b (* 2 i)) (* 2 i)) 4)
                                     (val (aref b (1+ (* 2 i))) (1+ (* 2 i))))))))))

;;; --- Rust string helpers (char::is_whitespace, str::trim, Debug escapes) --------

(defun rust-whitespace-p (c)
  (let ((x (char-code c)))
    (or (<= 9 x 13) (= x 32) (= x #x85) (= x #xA0) (= x #x1680) (<= #x2000 x #x200A)
        (= x #x2028) (= x #x2029) (= x #x202F) (= x #x205F) (= x #x3000))))

(defun rust-trim (s)
  (let ((start (position-if-not #'rust-whitespace-p s)))
    (if start
        (subseq s start (1+ (position-if-not #'rust-whitespace-p s :from-end t)))
        "")))

(defun rust-split-whitespace (s)
  (let ((out '()) (i 0) (n (length s)))
    (loop
      (let ((start (position-if-not #'rust-whitespace-p s :start i)))
        (unless start (return (nreverse out)))
        (let ((end (or (position-if #'rust-whitespace-p s :start start) n)))
          (push (subseq s start end) out)
          (setf i end))))))

(defun rust-printable-p (c)
  (let ((x (char-code c)))
    (cond ((<= #x20 x #x7E) t)
          ((< x #xA0) nil)
          (t (not (member (sb-unicode:general-category c) '(:cc :cf :cs :co :cn :zl :zp :zs)))))))

(defun rust-grapheme-extend-p (c)
  (and (> (char-code c) #x2FF)
       (or (member (sb-unicode:general-category c) '(:mn :me))
           (ignore-errors (sb-unicode:proplist-p c :other-grapheme-extend)))))

(defun rust-escape-char (c out &key in-str)
  (case c
    (#\Nul (write-string "\\0" out))
    (#\Tab (write-string "\\t" out))
    (#\Return (write-string "\\r" out))
    (#\Newline (write-string "\\n" out))
    (#\\ (write-string "\\\\" out))
    (#\" (write-string (if in-str "\\\"" "\"") out))
    (#\' (write-string (if in-str "'" "\\'") out))
    (t (if (or (rust-grapheme-extend-p c) (not (rust-printable-p c)))
           (format out "\\u{~(~x~)}" (char-code c))
           (write-char c out)))))

(defun rust-debug-char (c)
  (with-output-to-string (s) (write-char #\' s) (rust-escape-char c s) (write-char #\' s)))

(defun rust-debug-str (str)
  (with-output-to-string (s)
    (write-char #\" s)
    (loop for c across str do (rust-escape-char c s :in-str t))
    (write-char #\" s)))

;;; --- floats: ryu (serde_json's f64 output) ----------------------------------------

(defun shortest-digits (x)
  "(values digit-string k) with |X| = 0.DIGITS x 10^K: the closest decimal with the
fewest digits that reads back as X (what ryu prints), subnormals included."
  (let* ((r (rational (abs x)))
         (k (1+ (floor (log (abs x) 10d0)))))
    (loop while (>= r (expt 10 k)) do (incf k))
    (loop while (< r (expt 10 (1- k))) do (decf k))
    (loop for n from 1 to 17
          do (let* ((d (round (* r (expt 10 (- n k)))))
                    (kk k))
               (when (= d (expt 10 n)) (setf d (expt 10 (1- n)) kk (1+ k)))
               (when (= (sb-int:with-float-traps-masked (:underflow :inexact :overflow)
                          (float (* d (expt 10 (- kk n))) 1d0))
                        (abs x))
                 (return-from shortest-digits
                   (values (string-right-trim "0" (format nil "~d" d)) kk)))))
    (multiple-value-bind (k digits) (sb-impl::flonum-to-digits (abs x))
      (values digits k))))

(defun zeros (n) (make-string (max 0 n) :initial-element #\0))

(defun ryu-format (x)
  "ryu::Buffer::format_finite, as serde_json writes an f64."
  (if (zerop x)
      (if (minusp (float-sign x)) "-0.0" "0.0")
      (multiple-value-bind (d kk) (shortest-digits x)
        (let ((l (length d)) (sign (if (minusp x) "-" "")))
          (cond ((and (>= kk l) (<= kk 16)) (concatenate 'string sign d (zeros (- kk l)) ".0"))
                ((and (< 0 kk) (<= kk 16)) (concatenate 'string sign (subseq d 0 kk) "." (subseq d kk)))
                ((and (< -5 kk) (<= kk 0)) (concatenate 'string sign "0." (zeros (- kk)) d))
                ((= l 1) (format nil "~a~ae~d" sign d (1- kk)))
                (t (format nil "~a~a.~ae~d" sign (subseq d 0 1) (subseq d 1) (1- kk))))))))

;;; --- JSON output (serde_json::to_string) -------------------------------------------
;;; Values: :null :true :false, integers, double-floats, strings, (:arr . items),
;;; (:obj (key . value) ...) -- object keys are written sorted (BTreeMap).

(defun jbool (x) (if x :true :false))
(defun jopt (x) (if (null x) :null x))

(defun json-write-string (s out)
  (write-char #\" out)
  (loop for c across s
        for x = (char-code c)
        do (case c
             (#\" (write-string "\\\"" out))
             (#\\ (write-string "\\\\" out))
             (t (cond ((= x 8) (write-string "\\b" out))
                      ((= x 9) (write-string "\\t" out))
                      ((= x 10) (write-string "\\n" out))
                      ((= x 12) (write-string "\\f" out))
                      ((= x 13) (write-string "\\r" out))
                      ((< x 32) (format out "\\u00~(~2,'0x~)" x))
                      (t (write-char c out))))))
  (write-char #\" out))

(defun json-write (v out)
  (cond ((eq v :null) (write-string "null" out))
        ((eq v :true) (write-string "true" out))
        ((eq v :false) (write-string "false" out))
        ((integerp v) (format out "~d" v))
        ((floatp v) (write-string (ryu-format (coerce v 'double-float)) out))
        ((stringp v) (json-write-string v out))
        ((and (consp v) (eq (car v) :arr))
         (write-char #\[ out)
         (loop for (x . more) on (cdr v) do (json-write x out) (when more (write-char #\, out)))
         (write-char #\] out))
        ((and (consp v) (eq (car v) :obj))
         (write-char #\{ out)
         (loop for ((k . x) . more) on (sort (copy-list (cdr v)) #'string< :key #'car)
               do (json-write-string k out) (write-char #\: out) (json-write x out)
                  (when more (write-char #\, out)))
         (write-char #\} out))
        (t (error "cannot encode ~s as JSON" v))))

(defun json-encode (v) (with-output-to-string (s) (json-write v s)))

(defun obj (&rest kvs)
  "(obj \"k\" v ...) -> (:obj (\"k\" . v) ...)"
  (cons :obj (loop for (k v) on kvs by #'cddr collect (cons k v))))

(defun arr (list) (cons :arr list))

(defun response-json (ok result error)
  "RpcResponse as serde serializes the struct: ok, then result / error when present."
  (with-output-to-string (s)
    (write-string "{\"ok\":" s)
    (write-string (if ok "true" "false") s)
    (when result (write-string ",\"result\":" s) (json-write result s))
    (when error (write-string ",\"error\":" s) (json-write-string error s))
    (write-char #\} s)))

;;; --- JSON input: serde_json::from_slice::<RpcRequest> ------------------------------
;;; A port of serde_json's Deserializer<SliceRead> for the paths RpcRequest takes:
;;; deserialize_struct (map or seq form), deserialize_str for `method`,
;;; deserialize_any for the `params` Value, ignore_value for unknown fields.
;;; Parsed values: :null :true :false, non-negative integers (u64), negative
;;; integers (i64), double-floats (f64), strings, (:arr . list), (:obj . alist) with
;;; the newest duplicate key first.

(define-condition json-error (error)
  ((msg :initarg :msg :reader json-error-msg)
   (line :initarg :line :initform 0 :accessor json-error-line)
   (col :initarg :col :initform 0 :accessor json-error-col))
  (:report (lambda (c s) (write-string (json-error-string c) s))))

(defun json-error-string (e)
  (if (zerop (json-error-line e))
      (json-error-msg e)
      (format nil "~a at line ~d column ~d" (json-error-msg e) (json-error-line e) (json-error-col e))))

(defstruct (jp (:constructor make-jp (data)))
  (data nil :type octets)
  (idx 0 :type fixnum)
  (depth 128 :type fixnum))

(defun jp-position (p i)
  (let* ((d (jp-data p))
         (nl (position 10 d :end i :from-end t))
         (sol (if nl (1+ nl) 0)))
    (values (1+ (count 10 d :end sol)) (- i sol))))

(defun jp-err-at (p i msg)
  (multiple-value-bind (line col) (jp-position p i)
    (make-condition 'json-error :msg msg :line line :col col)))

(defun jerr (p msg) (error (jp-err-at p (jp-idx p) msg)))
(defun jpeek-err (p msg) (error (jp-err-at p (min (length (jp-data p)) (1+ (jp-idx p))) msg)))
(defun jcustom (msg) (error 'json-error :msg msg))

(defun jfix (p e)
  "Error::fix_position with Deserializer::error: give an unpositioned error the current position."
  (when (zerop (json-error-line e))
    (multiple-value-bind (line col) (jp-position p (jp-idx p))
      (setf (json-error-line e) line (json-error-col e) col)))
  e)

(defmacro with-fix ((p) &body body)
  `(handler-case (progn ,@body)
     (json-error (e) (error (jfix ,p e)))))

(declaim (inline jpeek jpeek0 jeat))
(defun jpeek (p) (let ((i (jp-idx p)) (d (jp-data p))) (and (< i (length d)) (aref d i))))
(defun jpeek0 (p) (or (jpeek p) 0))
(defun jeat (p) (incf (jp-idx p)))
(defun jnext (p) (let ((b (jpeek p))) (when b (jeat p)) b))
(defun jnext0 (p) (or (jnext p) 0))
(defun digitp (b) (and b (<= 48 b 57)))

(defun parse-ws (p)
  (loop (let ((b (jpeek p)))
          (if (and b (or (= b 32) (= b 10) (= b 9) (= b 13))) (jeat p) (return b)))))

(defmacro with-recursion ((p) &body body)
  `(progn
     (when (zerop (decf (jp-depth ,p))) (jpeek-err ,p "recursion limit exceeded"))
     (multiple-value-prog1 (progn ,@body) (incf (jp-depth ,p)))))

(defun paired (visit end)
  "match (visitor result, end_seq/end_map()) -- END runs even after VISIT failed."
  (let (ret ret-err end-err)
    (handler-case (setf ret (multiple-value-list (funcall visit))) (json-error (e) (setf ret-err e)))
    (handler-case (funcall end) (json-error (e) (setf end-err e)))
    (cond (ret-err (error ret-err)) (end-err (error end-err)) (t (values-list ret)))))

(defun end-seq (p)
  (let ((b (parse-ws p)))
    (cond ((null b) (jpeek-err p "EOF while parsing a list"))
          ((= b 93) (jeat p))
          ((= b 44) (jeat p)
           (if (eql (parse-ws p) 93) (jpeek-err p "trailing comma") (jpeek-err p "trailing characters")))
          (t (jpeek-err p "expected `,` or `]`")))))

(defun end-map (p)
  (let ((b (parse-ws p)))
    (cond ((null b) (jpeek-err p "EOF while parsing an object"))
          ((= b 125) (jeat p))
          ((= b 44) (jpeek-err p "trailing comma"))
          (t (jpeek-err p "trailing characters")))))

;;; strings (SliceRead::parse_str_bytes with validation)

(defun push-codepoint (cp scratch)
  (cond ((< cp #x80) (vector-push-extend cp scratch))
        ((< cp #x800) (vector-push-extend (logior #xC0 (ash cp -6)) scratch)
         (vector-push-extend (logior #x80 (logand cp #x3F)) scratch))
        ((< cp #x10000) (vector-push-extend (logior #xE0 (ash cp -12)) scratch)
         (vector-push-extend (logior #x80 (logand (ash cp -6) #x3F)) scratch)
         (vector-push-extend (logior #x80 (logand cp #x3F)) scratch))
        (t (vector-push-extend (logior #xF0 (ash cp -18)) scratch)
           (vector-push-extend (logior #x80 (logand (ash cp -12) #x3F)) scratch)
           (vector-push-extend (logior #x80 (logand (ash cp -6) #x3F)) scratch)
           (vector-push-extend (logior #x80 (logand cp #x3F)) scratch))))

(defun hex-digit-val (b)
  (cond ((<= 48 b 57) (- b 48)) ((<= 97 b 102) (- b 87)) ((<= 65 b 70) (- b 55))))

(defun decode-hex-escape (p)
  (let* ((d (jp-data p)) (i (jp-idx p)))
    (if (<= (+ i 4) (length d))
        (progn
          (setf (jp-idx p) (+ i 4))
          (let ((a (hex-digit-val (aref d i))) (b (hex-digit-val (aref d (+ i 1))))
                (c (hex-digit-val (aref d (+ i 2)))) (e (hex-digit-val (aref d (+ i 3)))))
            (if (and a b c e)
                (logior (ash a 12) (ash b 8) (ash c 4) e)
                (jerr p "invalid escape"))))
        (progn (setf (jp-idx p) (length d))
               (jerr p "EOF while parsing a string")))))

(defun next-or-eof (p) (or (jnext p) (jerr p "EOF while parsing a string")))
(defun peek-or-eof (p) (or (jpeek p) (jerr p "EOF while parsing a string")))

(defun parse-unicode-escape (p scratch)
  (let ((n (decode-hex-escape p)))
    (when (<= #xDC00 n #xDFFF) (jerr p "lone leading surrogate in hex escape"))
    (if (or (< n #xD800) (> n #xDBFF))
        (push-codepoint n scratch)
        (let ((n1 n))
          (if (= (peek-or-eof p) 92) (jeat p) (progn (jeat p) (jerr p "unexpected end of hex escape")))
          (if (= (peek-or-eof p) 117) (jeat p) (progn (jeat p) (jerr p "unexpected end of hex escape")))
          (let ((n2 (decode-hex-escape p)))
            (unless (<= #xDC00 n2 #xDFFF) (jerr p "lone leading surrogate in hex escape"))
            (push-codepoint (+ (logior (ash (- n1 #xD800) 10) (- n2 #xDC00)) #x10000) scratch))))))

(defun parse-escape (p scratch)
  (let ((ch (next-or-eof p)))
    (case ch
      (34 (vector-push-extend 34 scratch))
      (92 (vector-push-extend 92 scratch))
      (47 (vector-push-extend 47 scratch))
      (98 (vector-push-extend 8 scratch))
      (102 (vector-push-extend 12 scratch))
      (110 (vector-push-extend 10 scratch))
      (114 (vector-push-extend 13 scratch))
      (116 (vector-push-extend 9 scratch))
      (117 (parse-unicode-escape p scratch))
      (t (jerr p "invalid escape")))))

(defun skip-to-escape (p)
  (let ((d (jp-data p)) (i (jp-idx p)))
    (loop while (and (< i (length d)) (let ((b (aref d i))) (not (or (= b 34) (= b 92) (< b 32)))))
          do (incf i))
    (setf (jp-idx p) i)))

(defun parse-str (p)
  "After the opening quote: the decoded string (as_str validates UTF-8)."
  (let ((d (jp-data p)) (start (jp-idx p)) (scratch nil))
    (loop
      (skip-to-escape p)
      (let ((i (jp-idx p)))
        (when (= i (length d)) (jerr p "EOF while parsing a string"))
        (case (aref d i)
          (34 (let ((bytes (if scratch
                               (progn (loop for k from start below i do (vector-push-extend (aref d k) scratch))
                                      scratch)
                               (subseq d start i))))
                (setf (jp-idx p) (1+ i))
                (multiple-value-bind (str valid-up-to) (utf8-decode-strict bytes)
                  ;; serde_json reports index - len(bytes) + valid_up_to
                  (return (or str (error (jp-err-at p (+ (- (jp-idx p) (length bytes)) valid-up-to)
                                                    "invalid unicode code point")))))))
          (92 (unless scratch (setf scratch (make-array 16 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
           (loop for k from start below i do (vector-push-extend (aref d k) scratch))
           (setf (jp-idx p) (1+ i))
           (parse-escape p scratch)
           (setf start (jp-idx p)))
          (t (setf (jp-idx p) (1+ i))
             (jerr p "control character (\\u0000-\\u001F) found while parsing a string")))))))

(defun ignore-escape (p)
  (let ((ch (next-or-eof p)))
    (cond ((member ch '(34 92 47 98 102 110 114 116)))
          ((= ch 117) (decode-hex-escape p))
          (t (jerr p "invalid escape")))))

(defun ignore-str (p)
  (let ((d (jp-data p)))
    (loop
      (skip-to-escape p)
      (let ((i (jp-idx p)))
        (when (= i (length d)) (jerr p "EOF while parsing a string"))
        (case (aref d i)
          (34 (setf (jp-idx p) (1+ i)) (return))
          (92 (setf (jp-idx p) (1+ i)) (ignore-escape p))
          (t (jerr p "control character (\\u0000-\\u001F) found while parsing a string")))))))

;;; numbers (serde_json default float parsing, no arbitrary precision)

(defun int->double (n)
  "u64 as f64, round to nearest even."
  (if (< n (expt 2 53))
      (coerce n 'double-float)
      (let* ((shift (- (integer-length n) 53))
             (q (ash n (- shift)))
             (r (ldb (byte shift 0) n))
             (half (ash 1 (1- shift))))
        (when (or (> r half) (and (= r half) (oddp q))) (incf q))
        (scale-float (coerce q 'double-float) shift))))

(defparameter *pow10* (let ((v (make-array 309 :element-type 'double-float)))
                        (dotimes (i 309 v) (setf (aref v i) (int->double (expt 10 i))))))

(defmacro with-ieee (&body body)
  `(sb-int:with-float-traps-masked (:overflow :underflow :inexact :invalid :divide-by-zero) ,@body))

(defun f64-from-parts (p positive significand exponent)
  (with-ieee
    (let ((f (int->double significand)))
      (loop
        (let ((a (abs exponent)))
          (if (and (< a 309) (/= exponent most-negative-fixnum))
              (progn
                (if (>= exponent 0)
                    (progn (setf f (* f (aref *pow10* a)))
                           (when (sb-ext:float-infinity-p f) (jerr p "number out of range")))
                    (setf f (/ f (aref *pow10* a))))
                (return))
              (progn
                (when (zerop f) (return))
                (when (>= exponent 0) (jerr p "number out of range"))
                (setf f (/ f 1d308))
                (incf exponent 308)))))
      (if positive f (- f)))))

(defun u64-overflow-p (sig digit)
  (and (>= sig (floor +u64-max+ 10)) (or (> sig (floor +u64-max+ 10)) (> digit (mod +u64-max+ 10)))))

(defun i32-overflow-p (exp digit)
  (and (>= exp 214748364) (or (> exp 214748364) (> digit 7))))

(defun sat-i32 (x) (max (- (expt 2 31)) (min (1- (expt 2 31)) x)))

(defun parse-exponent-overflow (p positive zero-significand positive-exp)
  (when (and (not zero-significand) positive-exp) (jerr p "number out of range"))
  (loop while (digitp (jpeek p)) do (jeat p))
  (if positive 0d0 -0d0))

(defun parse-exponent (p positive significand starting-exp)
  (jeat p)
  (let ((positive-exp (case (jpeek0 p) (43 (jeat p) t) (45 (jeat p) nil) (t t)))
        (next (jnext p)))
    (unless next (jerr p "EOF while parsing a value"))
    (unless (digitp next) (jerr p "invalid number"))
    (let ((exp (- next 48)))
      (loop while (digitp (jpeek p))
            do (let ((digit (- (jpeek p) 48)))
                 (jeat p)
                 (when (i32-overflow-p exp digit)
                   (return-from parse-exponent
                     (parse-exponent-overflow p positive (zerop significand) positive-exp)))
                 (setf exp (+ (* exp 10) digit))))
      (f64-from-parts p positive significand
                      (if positive-exp (sat-i32 (+ starting-exp exp)) (sat-i32 (- starting-exp exp)))))))

(defun parse-decimal-overflow (p positive significand exponent)
  (loop while (digitp (jpeek p)) do (jeat p))
  (if (member (jpeek0 p) '(101 69))
      (parse-exponent p positive significand exponent)
      (f64-from-parts p positive significand exponent)))

(defun parse-decimal (p positive significand exp-before)
  (jeat p)
  (let ((exp-after 0))
    (loop while (digitp (jpeek p))
          do (let ((digit (- (jpeek p) 48)))
               (when (u64-overflow-p significand digit)
                 (return-from parse-decimal
                   (parse-decimal-overflow p positive significand (+ exp-before exp-after))))
               (jeat p)
               (setf significand (+ (* significand 10) digit))
               (decf exp-after)))
    (when (zerop exp-after)
      (if (jpeek p) (jpeek-err p "invalid number") (jpeek-err p "EOF while parsing a value")))
    (let ((exponent (+ exp-before exp-after)))
      (if (member (jpeek0 p) '(101 69))
          (parse-exponent p positive significand exponent)
          (f64-from-parts p positive significand exponent)))))

(defun parse-long-integer (p positive significand)
  (let ((exponent 0))
    (loop
      (let ((b (jpeek0 p)))
        (cond ((digitp b) (jeat p) (incf exponent))
              ((= b 46) (return (parse-decimal p positive significand exponent)))
              ((member b '(101 69)) (return (parse-exponent p positive significand exponent)))
              (t (return (f64-from-parts p positive significand exponent))))))))

(defun parse-number (p positive significand)
  (case (jpeek0 p)
    (46 (parse-decimal p positive significand 0))
    ((101 69) (parse-exponent p positive significand 0))
    (t (cond (positive significand)
             ((zerop significand) -0d0)
             ((<= significand (expt 2 63)) (- significand))
             (t (with-ieee (- (int->double significand))))))))

(defun parse-integer* (p positive)
  (let ((next (jnext p)))
    (cond ((null next) (jerr p "EOF while parsing a value"))
          ((= next 48)
           (if (digitp (jpeek p)) (jpeek-err p "invalid number") (parse-number p positive 0)))
          ((<= 49 next 57)
           (let ((sig (- next 48)))
             (loop
               (let ((c (jpeek p)))
                 (if (digitp c)
                     (let ((digit (- c 48)))
                       (when (u64-overflow-p sig digit)
                         (return (parse-long-integer p positive sig)))
                       (jeat p)
                       (setf sig (+ (* sig 10) digit)))
                     (return (parse-number p positive sig)))))))
          (t (jerr p "invalid number")))))

(defun ignore-exponent (p)
  (jeat p)
  (when (member (jpeek0 p) '(43 45)) (jeat p))
  (unless (digitp (jnext0 p)) (jerr p "invalid number"))
  (loop while (digitp (jpeek p)) do (jeat p)))

(defun ignore-decimal (p)
  (jeat p)
  (let ((any nil))
    (loop while (digitp (jpeek p)) do (jeat p) (setf any t))
    (unless any (jpeek-err p "invalid number"))
    (when (member (jpeek0 p) '(101 69)) (ignore-exponent p))))

(defun ignore-integer (p)
  (let ((b (jnext0 p)))
    (cond ((= b 48) (when (digitp (jpeek p)) (jpeek-err p "invalid number")))
          ((<= 49 b 57) (loop while (digitp (jpeek p)) do (jeat p)))
          (t (jerr p "invalid number"))))
  (case (jpeek0 p)
    (46 (ignore-decimal p))
    ((101 69) (ignore-exponent p))))

(defun parse-ident (p rest)
  (loop for ch across rest
        do (let ((n (jnext p)))
             (cond ((null n) (jerr p "EOF while parsing a value"))
                   ((/= n (char-code ch)) (jerr p "expected ident"))))))

;;; values

(defun seq-next (p state fn)
  "SeqAccess::next_element_seed: (values element T) or (values NIL NIL) at `]`."
  (let ((b (parse-ws p)))
    (cond ((null b) (jpeek-err p "EOF while parsing a list"))
          ((= b 93) (return-from seq-next (values nil nil)))
          ((and (= b 44) (not (car state))) (jeat p) (setf b (parse-ws p)))
          ((car state) (setf (car state) nil))
          (t (jpeek-err p "expected `,` or `]`")))
    (cond ((null b) (jpeek-err p "EOF while parsing a value"))
          ((= b 93) (jpeek-err p "trailing comma"))
          (t (values (funcall fn p) t)))))

(defun map-next-key (p state)
  "MapAccess::next_key_seed: (values key T) or (values NIL NIL) at `}`."
  (let ((b (parse-ws p)))
    (cond ((null b) (jpeek-err p "EOF while parsing an object"))
          ((= b 125) (return-from map-next-key (values nil nil)))
          ((and (= b 44) (not (car state))) (jeat p) (setf b (parse-ws p)))
          ((car state) (setf (car state) nil))
          (t (jpeek-err p "expected `,` or `}`")))
    (cond ((null b) (jpeek-err p "EOF while parsing a value"))
          ((= b 34) (jeat p) (values (parse-str p) t))
          ((= b 125) (jpeek-err p "trailing comma"))
          (t (jpeek-err p "key must be a string")))))

(defun map-next-value (p fn)
  (let ((b (parse-ws p)))
    (cond ((null b) (jpeek-err p "EOF while parsing an object"))
          ((= b 58) (jeat p))
          (t (jpeek-err p "expected `:`"))))
  (funcall fn p))

(defun de-any (p)
  "deserialize_any into serde_json::Value."
  (with-fix (p)
    (let ((b (parse-ws p)))
      (cond ((null b) (jpeek-err p "EOF while parsing a value"))
            ((= b 110) (jeat p) (parse-ident p "ull") :null)
            ((= b 116) (jeat p) (parse-ident p "rue") :true)
            ((= b 102) (jeat p) (parse-ident p "alse") :false)
            ((= b 45) (jeat p) (parse-integer* p nil))
            ((digitp b) (parse-integer* p t))
            ((= b 34) (jeat p) (parse-str p))
            ((= b 91)
             (with-recursion (p)
               (jeat p)
               (paired (lambda () (let ((state (list t)) (items '()))
                                    (loop (multiple-value-bind (v present) (seq-next p state #'de-any)
                                            (unless present (return (cons :arr (nreverse items))))
                                            (push v items)))))
                       (lambda () (end-seq p)))))
            ((= b 123)
             (with-recursion (p)
               (jeat p)
               (paired (lambda () (let ((state (list t)) (alist '()))
                                    (loop (multiple-value-bind (k present) (map-next-key p state)
                                            (unless present (return (cons :obj alist)))
                                            (push (cons k (map-next-value p #'de-any)) alist)))))
                       (lambda () (end-map p)))))
            (t (jpeek-err p "expected value"))))))

(defun ignore-value (p)
  "Deserializer::ignore_value (no recursion limit: an explicit frame stack)."
  (let ((stack '()) (enclosing nil))
    (loop
      (let* ((b (parse-ws p))
             (frame (cond ((null b) (jpeek-err p "EOF while parsing a value"))
                          ((= b 110) (jeat p) (parse-ident p "ull") nil)
                          ((= b 116) (jeat p) (parse-ident p "rue") nil)
                          ((= b 102) (jeat p) (parse-ident p "alse") nil)
                          ((= b 45) (jeat p) (ignore-integer p) nil)
                          ((digitp b) (ignore-integer p) nil)
                          ((= b 34) (jeat p) (ignore-str p) nil)
                          ((or (= b 91) (= b 123))
                           (when enclosing (push enclosing stack) (setf enclosing nil))
                           (jeat p) b)
                          (t (jpeek-err p "expected value"))))
             (accept-comma nil))
        (if frame
            (setf accept-comma nil)
            (progn
              (setf accept-comma t)
              (cond (enclosing (setf frame enclosing enclosing nil))
                    (stack (setf frame (pop stack)))
                    (t (return)))))
        (loop
          (let ((c (parse-ws p)))
            (cond ((and (eql c 44) accept-comma) (jeat p) (return))
                  ((and (eql c 93) (= frame 91)))
                  ((and (eql c 125) (= frame 123)))
                  ((null c) (jpeek-err p (if (= frame 91) "EOF while parsing a list" "EOF while parsing an object")))
                  (accept-comma (jpeek-err p (if (= frame 91) "expected `,` or `]`" "expected `,` or `}`")))
                  (t (return))))
          (jeat p)
          (if stack (setf frame (pop stack)) (return-from ignore-value))
          (setf accept-comma t))
        (when (= frame 123)
          (let ((c (parse-ws p)))
            (cond ((eql c 34) (jeat p))
                  ((null c) (jpeek-err p "EOF while parsing a value"))
                  (t (jpeek-err p "key must be a string"))))
          (ignore-str p)
          (let ((c (parse-ws p)))
            (cond ((eql c 58) (jeat p))
                  ((null c) (jpeek-err p "EOF while parsing an object"))
                  (t (jpeek-err p "expected `:`")))))
        (when enclosing (push enclosing stack))
        (setf enclosing frame)))))

(defun describe-number (n)
  "serde::de::Unexpected Display: integers plainly, floats ryu-style with an explicit `e+`."
  (if (integerp n)
      (format nil "integer `~d`" n)
      (let* ((s (ryu-format n)) (e (position #\e s)))
        (format nil "floating point `~a`"
                (if (and e (char/= (char s (1+ e)) #\-)) (concatenate 'string (subseq s 0 (1+ e)) "+" (subseq s (1+ e))) s)))))

(defun peek-invalid-type (p expected)
  "Deserializer::peek_invalid_type: consume the offending value and describe it."
  (let* ((b (jpeek0 p))
         (what (cond ((= b 110) (jeat p) (parse-ident p "ull") "null")
                     ((= b 116) (jeat p) (parse-ident p "rue") "boolean `true`")
                     ((= b 102) (jeat p) (parse-ident p "alse") "boolean `false`")
                     ((= b 45) (jeat p) (describe-number (parse-integer* p nil)))
                     ((digitp b) (describe-number (parse-integer* p t)))
                     ((= b 34) (jeat p) (format nil "string ~a" (rust-debug-str (parse-str p))))
                     ((= b 91) "sequence")
                     ((= b 123) "map")
                     (t (jpeek-err p "expected value")))))
    (jfix p (make-condition 'json-error :msg (format nil "invalid type: ~a, expected ~a" what expected)))))

(defun de-string (p)
  "deserialize_str for a String field."
  (with-fix (p)
    (let ((b (parse-ws p)))
      (cond ((null b) (jpeek-err p "EOF while parsing a value"))
            ((= b 34) (jeat p) (parse-str p))
            (t (error (peek-invalid-type p "a string")))))))

(defun request-visit-map (p)
  (let ((state (list t)) method params have-method have-params)
    (loop
      (multiple-value-bind (key present) (map-next-key p state)
        (unless present (return))
        (cond ((string= key "method")
               (when have-method (jcustom "duplicate field `method`"))
               (setf method (map-next-value p #'de-string) have-method t))
              ((string= key "params")
               (when have-params (jcustom "duplicate field `params`"))
               (setf params (map-next-value p #'de-any) have-params t))
              (t (map-next-value p #'ignore-value)))))
    (unless have-method (jcustom "missing field `method`"))
    (values method (if have-params params :null))))

(defun request-visit-seq (p)
  (let ((state (list t)))
    (multiple-value-bind (method present) (seq-next p state #'de-string)
      (unless present (jcustom "invalid length 0, expected struct RpcRequest with 2 elements"))
      (multiple-value-bind (params present2) (seq-next p state #'de-any)
        (values method (if present2 params :null))))))

(defun parse-rpc-request (bytes)
  "serde_json::from_slice::<RpcRequest>: (values method params), or signals JSON-ERROR."
  (let ((p (make-jp (coerce bytes 'octets))))
    (multiple-value-prog1
        (with-fix (p)
          (let ((b (parse-ws p)))
            (cond ((null b) (jpeek-err p "EOF while parsing a value"))
                  ((= b 91) (with-recursion (p) (jeat p)
                              (paired (lambda () (request-visit-seq p)) (lambda () (end-seq p)))))
                  ((= b 123) (with-recursion (p) (jeat p)
                               (paired (lambda () (request-visit-map p)) (lambda () (end-map p)))))
                  (t (error (peek-invalid-type p "struct RpcRequest"))))))
      (when (parse-ws p) (jpeek-err p "trailing characters")))))

;;; Value accessors (serde_json::Value::get / as_u64 / as_str / as_bool)

(defun jget (params key)
  "(values value present-p) for an object, else NIL NIL."
  (if (and (consp params) (eq (car params) :obj))
      (let ((cell (assoc key (cdr params) :test #'string=)))
        (if cell (values (cdr cell) t) (values nil nil)))
      (values nil nil)))

(defun as-u64 (v) (and (integerp v) (<= 0 v) v))
(defun as-str (v) (and (stringp v) v))
(defun as-bool (v) (case v (:true (values t t)) (:false (values nil t)) (t (values nil nil))))
(defun jnull-p (v) (eq v :null))

;;; --- addresses (crypto.rs) ---------------------------------------------------------

(defparameter +bech32-charset+ "qpzry9x8gf2tvdw0s3jn54khce6mua7l")

(defun bech32-polymod (values)
  (let ((chk 1) (gen #(#x3b6a57b2 #x26508e6d #x1ea119fa #x3d4233dd #x2a1462b3)))
    (dolist (v values chk)
      (let ((top (ash chk -25)))
        (setf chk (logxor (ash (logand chk #x1ffffff) 5) v))
        (dotimes (i 5) (when (logbitp i top) (setf chk (logxor chk (aref gen i)))))))))

(defun bech32-hrp-expand (hrp)
  (let ((b (map 'list #'char-code hrp)))
    (append (mapcar (lambda (x) (ash x -5)) b) (list 0) (mapcar (lambda (x) (logand x 31)) b))))

(defun convert-bits (data from to pad)
  (let ((acc 0) (bits 0) (maxv (1- (ash 1 to))) (out '()))
    (dolist (v data)
      (when (/= 0 (ash v (- from))) (return-from convert-bits (values nil "invalid base32 value")))
      (setf acc (logior (ash acc from) v) bits (+ bits from))
      (loop while (>= bits to)
            do (decf bits to) (push (logand (ash acc (- bits)) maxv) out)))
    (if pad
        (when (> bits 0) (push (logand (ash acc (- to bits)) maxv) out))
        (when (or (>= bits from) (/= 0 (logand (ash acc (- to bits)) maxv)))
          (return-from convert-bits (values nil "non-zero padding in Bech32m address"))))
    (values (nreverse out) nil)))

(defun network-hrp (name) (ecase name (:mainnet "xsl") (:testnet "txsl") (:devnet "dxsl")))
(defun network-debug (name) (ecase name (:mainnet "Mainnet") (:testnet "Testnet") (:devnet "Devnet")))

(defun format-address (version hash)
  (format nil "xsl~d:~a" version (hex hash)))

(defun supported-addr-version-p (v) (or (= v 1) (= v 2)))

(defun parse-bech32m-address (s)
  "(values network version hash) or (values NIL message)."
  (macrolet ((fail (fmt &rest args) `(return-from parse-bech32m-address (values nil (format nil ,fmt ,@args)))))
    (let ((bytes (utf8 s)))
      (when (and (some (lambda (b) (<= 97 b 122)) bytes) (some (lambda (b) (<= 65 b 90)) bytes))
        (fail "Bech32m address must not mix uppercase and lowercase characters"))
      (when (some (lambda (b) (not (<= 33 b 126))) bytes)
        (fail "Bech32m address contains invalid ASCII characters"))
      (let* ((lower (string-downcase s))
             (sep (or (position #\1 lower :from-end t)
                      (fail "invalid address format (expected Bech32m xsl1.../txsl1.../dxsl1... or xsl1:<64-hex>)")))
             (hrp (subseq lower 0 sep))
             (data (subseq lower (1+ sep)))
             (network (cond ((string= hrp "xsl") :mainnet) ((string= hrp "txsl") :testnet)
                            ((string= hrp "dxsl") :devnet)
                            (t (fail "unknown Scruple address prefix ~a (expected 'xsl', 'txsl', or 'dxsl')"
                                     (rust-debug-str hrp))))))
        (when (< (length data) 7) (fail "Bech32m address payload too short"))
        (let ((values (loop for c across data
                            collect (or (position c +bech32-charset+)
                                        (fail "invalid Bech32m character ~a" (rust-debug-char c))))))
          (unless (= (bech32-polymod (append (bech32-hrp-expand hrp) values)) #x2bc830a3)
            (fail "invalid Bech32m address checksum (possible typo)"))
          (let* ((payload (butlast values 6)) (version (first payload)))
            (unless (supported-addr-version-p version) (fail "unsupported address version ~d" version))
            (multiple-value-bind (decoded err) (convert-bits (rest payload) 5 8 nil)
              (when err (fail "~a" err))
              (unless (= (length decoded) 32) (fail "Bech32m address hash must be exactly 32 bytes"))
              (values network version (coerce decoded 'octets)))))))))

(defun parse-legacy-hex-address (s)
  "(values version hash) or (values NIL message)."
  (macrolet ((fail (fmt &rest args) `(return-from parse-legacy-hex-address (values nil (format nil ,fmt ,@args)))))
    (let* ((colon (or (position #\: s) (fail "address must look like xsl1:<64-hex> or xsl2:<64-hex>")))
           (prefix (subseq s 0 colon))
           (hex-part (subseq s (1+ colon))))
      (unless (and (>= (length prefix) 3) (string= "xsl" prefix :end2 3))
        (fail "address prefix must start with 'xsl'"))
      (let ((ver (subseq prefix 3)))
        (when (or (zerop (length ver)) (notevery (lambda (c) (char<= #\0 c #\9)) ver)
                  (and (> (length ver) 1) (char= (char ver 0) #\0)))
          (fail "invalid address version number"))
        (let ((v (parse-integer ver)))
          (when (> v 255) (fail "invalid address version number"))
          (unless (supported-addr-version-p v) (fail "unsupported address version ~d" v))
          (unless (= (utf8-length hex-part) 64) (fail "address hash must be 64 hex chars (32 bytes)"))
          (multiple-value-bind (raw err) (hex-decode hex-part)
            (when err (fail "invalid hex in address: ~a" err))
            (values v raw)))))))

(defun parse-address-for-network (s expected)
  "crypto.rs parse_address_for_network: (values version hash) or (values NIL message)."
  (let ((trimmed (rust-trim s)))
    (if (find #\: trimmed)
        (multiple-value-bind (v h) (parse-legacy-hex-address trimmed)
          (if v (values v h) (values nil h)))
        (multiple-value-bind (net v h) (parse-bech32m-address trimmed)
          (cond ((null net) (values nil v))
                ((not (eq net expected))
                 (values nil (format nil "address network mismatch: address is for ~a (~a1...), but active network is ~a (~a1...)"
                                     (network-debug net) (network-hrp net) (network-debug expected) (network-hrp expected))))
                (t (values v h)))))))

;;; --- error texts (thiserror Display of ChainError / CodecError) ----------------------

(defun chain-error-text (e)
  (let ((d (chain-error-detail e)))
    (case (chain-error-kind e)
      (:duplicate-block "block already known")
      (:unknown-parent "unknown parent block")
      (:block-too-large (format nil "block exceeds 1 MB hard limit (~a > ~d)" d +max-block-size+))
      (:bad-version (format nil "unsupported block version: ~a" d))
      (:bad-timestamp (format nil "invalid timestamp: ~a" d))
      (:bad-target-bits
       (let ((g (search "got " d)) (x (search " expected " d)))
         (if (and g x)
             (format nil "unexpected target_bits: got 0x~(~8,'0x~), expected 0x~(~8,'0x~)"
                     (parse-integer d :start (+ g 4) :end x :radix 16)
                     (parse-integer d :start (+ x 10) :radix 16))
             (format nil "PoW error: invalid compact target bits"))))
      (:invalid-pow "invalid RandomX proof-of-work")
      (:invalid-block (format nil "invalid block: ~a" d))
      (:bad-merkle-root "merkle root mismatch")
      (:bad-coinbase (format nil "invalid coinbase: ~a" d))
      (:invalid-tx (format nil "invalid transaction: ~a" d))
      ((:fee-too-low :mempool-full) d)
      (t (if d (format nil "~a" d) (format nil "~(~a~)" (chain-error-kind e)))))))

(defun wire-error-text (e)
  (let ((d (ignore-errors (slot-value e 'apothecary.consensus::detail))))
    (case (wire-error-kind e)
      (:eof "unexpected end of input")
      (:non-canonical-varint "non-canonical varint encoding")
      (:varint-overflow "varint overflow")
      (:trailing-bytes (format nil "trailing bytes after decode: ~a" d))
      (:out-of-bounds (format nil "value out of bounds: ~a" d))
      (t (format nil "~a" e)))))

(defun decode-or-text (fn bytes)
  "(values object NIL) or (values NIL codec-error-text)."
  (handler-case (values (funcall fn bytes) nil)
    (wire-error (e) (values nil (wire-error-text e)))
    (error () (values nil "unexpected end of input"))))

;;; --- cookie / token auth (rpc.rs) ------------------------------------------------

(defun validate-rpc-cookie-chars (raw label)
  "(values token NIL) or (values NIL message)."
  (let ((tok (rust-trim raw)))
    (cond ((zerop (length tok)) (values nil (format nil "~a is empty" label)))
          ((notevery (lambda (c) (<= #x21 (char-code c) #x7e)) tok)
           (values nil (format nil "~a must contain only printable non-whitespace ASCII characters" label)))
          (t (values tok nil)))))

(defun validate-static-rpc-token (raw)
  "(values token NIL) or (values NIL message), validate_static_rpc_token."
  (let* ((tok (rust-trim raw)) (n (utf8-length tok)))
    (cond ((< n +min-static-rpc-token-len+)
           (values nil (format nil "static RPC token too short (~d chars; minimum is ~d non-whitespace ASCII characters; tip: generate one with `openssl rand -hex 32`)" n +min-static-rpc-token-len+)))
          ((> n +max-static-rpc-token-len+)
           (values nil (format nil "static RPC token too long (~d chars; maximum is ~d)" n +max-static-rpc-token-len+)))
          (t (validate-rpc-cookie-chars tok "static RPC token")))))

(defun base64-chars-p (s)
  (and (plusp (length s)) (every (lambda (c) (or (and (< (char-code c) 128) (alphanumericp c)) (find c "+/="))) s)))

(defun looks-like-file-path-p (raw)
  (let ((n (length raw)))
    (flet ((starts (p) (and (>= n (length p)) (string= p raw :end2 (length p)))))
      (or (starts "./") (starts "../") (starts "~/") (starts ".\\") (starts "..\\") (string= raw "~")
          (find #\\ raw) (and (plusp n) (char= (char raw (1- n)) #\/))
          (and (find #\/ raw) (or (< (utf8-length raw) +min-static-rpc-token-len+) (not (base64-chars-p raw))))))))

(defun read-rpc-cookie-file (path)
  "(values token NIL) or (values NIL message)."
  (let ((raw (handler-case (with-open-file (s path :element-type '(unsigned-byte 8))
                             (let ((b (make-octets (file-length s)))) (read-sequence b s) b))
               (error (e) (return-from read-rpc-cookie-file
                            (values nil (format nil "failed to read RPC cookie ~a: ~a" path e)))))))
    (let ((s (utf8-decode-strict raw)))
      (if s
          (validate-rpc-cookie-chars s (format nil "RPC cookie file ~a" path))
          (values nil (format nil "failed to read RPC cookie ~a: stream did not contain valid UTF-8" path))))))

(defun resolve-file-or-literal-credential (raw label)
  "(values token path-or-NIL) or signals ERROR with Rust's message."
  (let ((trimmed (rust-trim raw)))
    (when (zerop (length trimmed)) (error "~a cannot be empty" label))
    (let ((p (probe-file trimmed)))
      (if (and p (pathname-name p))
          (multiple-value-bind (tok err) (read-rpc-cookie-file p)
            (when err (error "~a" err))
            (values tok p))
          (progn
            (when (looks-like-file-path-p trimmed)
              (error "RPC token/cookie file ~a (from ~a) does not exist" trimmed label))
            (multiple-value-bind (tok err) (validate-rpc-cookie-chars trimmed label)
              (when err (error "~a" err))
              (values tok nil)))))))

(defun resolve-static-rpc-token (cli-arg env-val)
  "resolve_static_rpc_token: (values token passed-inline-p) or NIL; signals on bad input."
  (flet ((static (cred)
           (multiple-value-bind (tok err) (validate-static-rpc-token cred)
             (when err (error "~a" err))
             tok)))
    (cond (cli-arg
           (multiple-value-bind (cred path) (resolve-file-or-literal-credential cli-arg "--rpc-token")
             (values (static cred) (null path))))
          ((and env-val (plusp (length (rust-trim env-val))))
           (values (static (resolve-file-or-literal-credential env-val (format nil "$~a" +rpc-token-env+))) nil))
          (t nil))))

(defun random-octets (n)
  (with-open-file (s "/dev/urandom" :element-type '(unsigned-byte 8))
    (let ((b (make-octets n))) (read-sequence b s) b)))

(defun write-rpc-cookie-file (path cookie)
  "Atomically write COOKIE + newline to PATH, mode 0600, via a private temp file + rename."
  (let* ((path (pathname path))
         (dir (make-pathname :name nil :type nil :version nil :defaults path)))
    (ensure-directories-exist dir)
    (let* ((tmp (merge-pathnames (format nil ".cookie.tmp.~a" (hex (random-octets 8))) dir))
           (tmpn (sb-ext:native-namestring tmp))
           (fd (sb-posix:open tmpn (logior sb-posix:o-wronly sb-posix:o-creat sb-posix:o-excl) #o600)))
      (handler-case
          (let ((data (utf8 (format nil "~a~%" cookie))))
            (sb-sys:with-pinned-objects (data)
              (let ((off 0))
                (loop while (< off (length data))
                      do (let ((n (sb-posix:write fd (sb-sys:sap+ (sb-sys:vector-sap data) off) (- (length data) off))))
                           (incf off n)))))
            (sb-posix:fsync fd)
            (sb-posix:close fd)
            (setf fd nil)
            (sb-posix:chmod tmpn #o600)
            (sb-posix:rename tmpn (sb-ext:native-namestring path)))
        (error (e)
          (when fd (ignore-errors (sb-posix:close fd)))
          (ignore-errors (sb-posix:unlink tmpn))
          (error e))))
    cookie))

(defun generate-rpc-cookie (data-dir)
  (let ((cookie (hex (random-octets 32))))
    (write-rpc-cookie-file (merge-pathnames +rpc-cookie-filename+ (uiop:ensure-directory-pathname data-dir)) cookie)))

(defun ct-eq (a b)
  (and (= (length a) (length b))
       (zerop (loop with diff = 0 for x across a for y across b
                    do (setf diff (logior diff (logxor x y)))
                    finally (return diff)))))

(defun decode-base64 (input)
  "rpc.rs decode_base64 over the UTF-8 bytes of INPUT: octets or NIL."
  (let* ((clean (remove-if (lambda (b) (member b '(9 10 12 13 32))) (utf8 input)))
         (n (length clean)))
    (unless (zerop (mod n 4)) (return-from decode-base64 nil))
    (flet ((val (b) (cond ((<= 65 b 90) (- b 65)) ((<= 97 b 122) (- b 71)) ((<= 48 b 57) (+ b 4))
                          ((= b 43) 62) ((= b 47) 63)
                          (t (return-from decode-base64 nil)))))
      (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
            (chunks (floor n 4)))
        (dotimes (idx chunks)
          (let* ((o (* 4 idx)) (last (= (1+ idx) chunks))
                 (a (val (aref clean o))) (b (val (aref clean (+ o 1)))))
            (when (= (aref clean (+ o 2)) 61)
              (when (or (not last) (/= (aref clean (+ o 3)) 61) (/= 0 (logand b 15))) (return-from decode-base64 nil))
              (vector-push-extend (logand #xff (logior (ash a 2) (ash b -4))) out)
              (return))
            (let ((c (val (aref clean (+ o 2)))))
              (when (= (aref clean (+ o 3)) 61)
                (when (or (not last) (/= 0 (logand c 3))) (return-from decode-base64 nil))
                (vector-push-extend (logand #xff (logior (ash a 2) (ash b -4))) out)
                (vector-push-extend (logand #xff (logior (ash b 4) (ash c -2))) out)
                (return))
              (let ((d (val (aref clean (+ o 3)))))
                (vector-push-extend (logand #xff (logior (ash a 2) (ash b -4))) out)
                (vector-push-extend (logand #xff (logior (ash b 4) (ash c -2))) out)
                (vector-push-extend (logand #xff (logior (ash c 6) d)) out)))))
        (coerce out 'octets)))))

(define-condition rust-panic (error) ())

(defun verify-auth (expected header-cookie auth-header)
  (let ((exp (utf8 expected)))
    (when (and header-cookie (ct-eq (utf8 (rust-trim header-cookie)) exp))
      (return-from verify-auth t))
    (when auth-header
      (let* ((trimmed (rust-trim auth-header)) (tb (utf8 trimmed)))
        (unless (>= (length tb) 6) (return-from verify-auth nil))
        ;; `trimmed[..6]` panics unless byte 6 is a char boundary
        (when (and (< 6 (length tb)) (= (logand (aref tb 6) #xC0) #x80)) (error 'rust-panic))
        (unless (string-equal (map 'string #'code-char (subseq tb 0 6)) "basic ")
          (return-from verify-auth nil))
        (let* ((rest (utf8-decode-strict tb 6)) (decoded (decode-base64 (rust-trim rest))))
          (when decoded
            (let ((creds (utf8-decode-strict decoded)))
              (when creds
                (let* ((colon (position #\: creds))
                       (cand (if colon (subseq creds (1+ colon)) creds)))
                  (when (ct-eq (utf8 cand) exp) (return-from verify-auth t)))))))))
    nil))

;;; --- HTTP (rpc.rs handle_http, parse_http_headers) ---------------------------------

(define-condition http-parse-error (error)
  ((kind :initarg :kind :reader http-kind)
   (msg :initarg :msg :initform nil :reader http-msg)))

(defun http-fail (kind &optional msg) (error 'http-parse-error :kind kind :msg msg))

(defstruct (conn (:constructor make-conn (sock fd deadline)))
  sock fd deadline
  (buf (make-octets 8192) :type octets)
  (pos 0 :type fixnum) (end 0 :type fixnum))

(defun now-secs () (/ (get-internal-real-time) internal-time-units-per-second))

(defun conn-read-into (c buf start end)
  "One read(2) with the 10 s socket read timeout: bytes read (0 at EOF)."
  (unless (sb-sys:wait-until-fd-usable (conn-fd c) :input +rpc-read-timeout+)
    (http-fail :timeout))
  (sb-sys:with-pinned-objects (buf)
    (loop
      (multiple-value-bind (n errno)
          (sb-unix:unix-read (conn-fd c) (sb-sys:sap+ (sb-sys:vector-sap buf) start) (- end start))
        (cond (n (return n))
              ((= errno sb-unix:eintr))
              ((or (= errno sb-unix:eagain) (= errno sb-unix:ewouldblock)) (http-fail :timeout))
              (t (http-fail :io)))))))

(defun conn-fill (c)
  "BufReader::fill_buf: refill when empty; returns available byte count (0 at EOF)."
  (when (>= (conn-pos c) (conn-end c))
    (setf (conn-pos c) 0
          (conn-end c) (conn-read-into c (conn-buf c) 0 (length (conn-buf c)))))
  (- (conn-end c) (conn-pos c)))

(defun read-line-bounded (c max)
  "read_line_bounded: the line's bytes (incl. a final LF when present)."
  (let ((out (make-array 128 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
    (loop
      (when (> (now-secs) (conn-deadline c)) (http-fail :timeout))
      (let ((avail (conn-fill c)))
        (when (zerop avail) (return))
        (let* ((buf (conn-buf c)) (pos (conn-pos c)) (end (conn-end c))
               (nl (position 10 buf :start pos :end end)))
          (if nl
              (let ((take (1+ (- nl pos))))
                (when (> (+ (length out) take) max) (http-fail :header-too-large))
                (loop for i from pos to nl do (vector-push-extend (aref buf i) out))
                (setf (conn-pos c) (1+ nl))
                (return))
              (let ((len (- end pos)))
                (when (> (+ (length out) len) max) (http-fail :header-too-large))
                (loop for i from pos below end do (vector-push-extend (aref buf i) out))
                (setf (conn-pos c) end))))))
    (or (utf8-decode-strict out) (http-fail :bad-request "non-UTF-8 HTTP header"))))

(defun read-exact-with-deadline (c n)
  (let ((body (make-octets n)) (filled 0))
    (loop while (< filled n)
          do (when (> (now-secs) (conn-deadline c)) (http-fail :timeout))
             (let ((avail (- (conn-end c) (conn-pos c))))
               (if (plusp avail)
                   (let ((k (min avail (- n filled))))
                     (replace body (conn-buf c) :start1 filled :start2 (conn-pos c) :end2 (+ (conn-pos c) k))
                     (incf (conn-pos c) k)
                     (incf filled k))
                   (let ((k (if (>= (- n filled) (length (conn-buf c)))
                                (conn-read-into c body filled n)
                                (conn-fill c))))
                     (when (zerop k) (http-fail :bad-request "unexpected EOF in RPC body"))
                     (when (>= (- n filled) (length (conn-buf c))) (incf filled k))))))
    body))

(defun ends-with-lf-p (s) (and (plusp (length s)) (char= (char s (1- (length s))) #\Newline)))

(defun parse-http-headers (c)
  "(values x-scruple-cookie authorization content-length)."
  (let ((request-line (read-line-bounded c +max-rpc-header-line-len+)))
    (unless (ends-with-lf-p request-line)
      (http-fail :bad-request "malformed or incomplete HTTP request line"))
    (let ((parts (rust-split-whitespace request-line)))
      (when (or (< (length parts) 3) (> (length parts) 3)
                (not (and (>= (length (third parts)) 7) (string= "HTTP/1." (third parts) :end2 7))))
        (http-fail :bad-request "malformed HTTP request line"))
      (unless (string-equal (first parts) "POST") (http-fail :method-not-allowed))))
  (let (content-length cookie auth)
    (loop for i from 0 to +max-rpc-header-lines+
          do (let ((line (read-line-bounded c +max-rpc-header-line-len+)))
               (unless (ends-with-lf-p line) (http-fail :bad-request "unexpected EOF in HTTP headers"))
               (when (or (string= line (coerce '(#\Return #\Newline) 'string)) (string= line (string #\Newline)))
                 (return))
               (when (= i +max-rpc-header-lines+) (http-fail :too-many-headers))
               (let ((colon (or (position #\: line) (http-fail :bad-request "malformed HTTP header"))))
                 (let ((key (rust-trim (subseq line 0 colon))) (val (rust-trim (subseq line (1+ colon)))))
                   (cond ((string-equal key "content-length")
                          (when content-length (http-fail :bad-request "duplicate Content-Length header"))
                          (when (or (zerop (length val)) (notevery (lambda (ch) (char<= #\0 ch #\9)) val))
                            (http-fail :bad-request "invalid Content-Length"))
                          (let ((n (parse-integer val)))
                            (when (> n +max-rpc-body-len+) (http-fail :payload-too-large))
                            (setf content-length n)))
                         ((string-equal key "transfer-encoding")
                          (http-fail :bad-request "Transfer-Encoding not supported; send Content-Length"))
                         ((string-equal key "x-scruple-cookie") (setf cookie val))
                         ((string-equal key "authorization") (setf auth val)))))))
    (values cookie auth (or content-length 0))))

(defun send-all (sock bytes)
  (let ((fd (sb-bsd-sockets:socket-file-descriptor sock)) (off 0) (n (length bytes)))
    (sb-sys:with-pinned-objects (bytes)
      (loop while (< off n)
            do (unless (sb-sys:wait-until-fd-usable fd :output +rpc-write-timeout+) (return))
               (let ((k (sb-alien:alien-funcall
                         (sb-alien:extern-alien "send" (function sb-alien:long sb-alien:int sb-sys:system-area-pointer
                                                                 sb-alien:unsigned-long sb-alien:int))
                         fd (sb-sys:sap+ (sb-sys:vector-sap bytes) off) (- n off) #x4000))) ; MSG_NOSIGNAL
                 (cond ((plusp k) (incf off k))
                       ((= (sb-alien:extern-alien "errno" sb-alien:int) sb-unix:eintr))
                       (t (return))))))))

(defun write-http-json (sock status extra json)
  (let* ((body (utf8 json))
         (head (format nil "HTTP/1.1 ~a~c~cContent-Type: application/json~c~cContent-Length: ~d~c~c~aConnection: close~c~c~c~c"
                       status #\Return #\Newline #\Return #\Newline (length body) #\Return #\Newline
                       (or extra "") #\Return #\Newline #\Return #\Newline)))
    (send-all sock (concatenate 'octets (utf8 head) body))))

(defun crlf (s) (format nil "~a~c~c" s #\Return #\Newline))

(defun write-http-parse-error (sock e)
  (ecase (http-kind e)
    (:timeout (write-http-json sock "408 Request Timeout" nil (response-json nil nil "request timed out")))
    ((:header-too-large :too-many-headers)
     (write-http-json sock "431 Request Header Fields Too Large" nil (response-json nil nil "HTTP headers exceed size limit")))
    (:payload-too-large
     (write-http-json sock "413 Payload Too Large" nil
                      (response-json nil nil (format nil "RPC request body exceeds limit (~d bytes)" +max-rpc-body-len+))))
    (:method-not-allowed
     (write-http-json sock "405 Method Not Allowed" (crlf "Allow: POST") (response-json nil nil "only POST is allowed")))
    (:bad-request (write-http-json sock "400 Bad Request" nil (response-json nil nil (http-msg e))))
    (:io nil)))

;;; --- server --------------------------------------------------------------------

(defclass rpc-server ()
  ((node :initarg :node :reader rpc-server-node)
   (cookie :initarg :cookie :reader rpc-server-cookie)
   (address :initarg :address :reader rpc-server-address)
   (port :initarg :port :reader rpc-server-port)
   (listener :initarg :listener :reader rpc-server-listener)
   (stopping :initform nil :accessor rpc-server-stopping)
   (thread :initform nil :accessor rpc-server-thread)
   (lock :initform (sb-thread:make-mutex :name "rpc conns") :reader rpc-server-lock)
   (active :initform 0 :accessor rpc-server-active)
   (mine-lock :initform (sb-thread:make-mutex :name "rpc mine") :reader rpc-server-mine-lock)))

(defun node-shutting-down-p (node) (apothecary.p2p::node-stopping node))

(defun server-down-p (srv)
  (or (rpc-server-stopping srv) (node-shutting-down-p (rpc-server-node srv))))

(defun handle-rpc-body (node body &optional mine-lock)
  "Decode BODY (octets) as an RpcRequest and dispatch it; the response JSON string."
  (handler-case
      (multiple-value-bind (method params) (parse-rpc-request body)
        (dispatch-rpc node method params (or mine-lock (sb-thread:make-mutex :name "rpc mine"))))
    (json-error (e) (response-json nil nil (format nil "invalid RPC JSON: ~a" (json-error-string e))))))

(defun handle-http (srv sock)
  (let* ((fd (sb-bsd-sockets:socket-file-descriptor sock))
         (c (make-conn sock fd (+ (now-secs) +rpc-request-deadline+))))
    (handler-case
        (multiple-value-bind (cookie auth content-length) (parse-http-headers c)
          (unless (verify-auth (rpc-server-cookie srv) cookie auth)
            (return-from handle-http
              (write-http-json sock "401 Unauthorized" (crlf "WWW-Authenticate: Basic realm=\"scruple-rpc\"")
                               (response-json nil nil "unauthorized: missing or invalid RPC cookie"))))
          (let ((body (if (plusp content-length) (read-exact-with-deadline c content-length) (make-octets 0))))
            (write-http-json sock "200 OK" nil
                             (handle-rpc-body (rpc-server-node srv) body (rpc-server-mine-lock srv)))))
      (http-parse-error (e) (write-http-parse-error sock e)))))

(defun accept-loop (srv)
  (let* ((listener (rpc-server-listener srv))
         (lfd (sb-bsd-sockets:socket-file-descriptor listener)))
    (loop until (server-down-p srv)
          do (let ((sock (and (sb-sys:wait-until-fd-usable lfd :input 0.1)
                              (ignore-errors (sb-bsd-sockets:socket-accept listener)))))
               (when sock
                 (setf (sb-bsd-sockets:non-blocking-mode sock) nil)
                 (if (sb-thread:with-mutex ((rpc-server-lock srv))
                       (when (< (rpc-server-active srv) +max-concurrent-rpc-conns+)
                         (incf (rpc-server-active srv))))
                     (sb-thread:make-thread
                      (lambda ()
                        (unwind-protect
                             (handler-case (handle-http srv sock)
                               (error (e)
                                 (unless (typep e 'rust-panic) (rpc-log "[rpc] handler error: ~a" e))))
                          (ignore-errors (sb-bsd-sockets:socket-close sock))
                          (sb-thread:with-mutex ((rpc-server-lock srv)) (decf (rpc-server-active srv)))))
                      :name "rpc conn")
                     (progn
                       (ignore-errors
                        (write-http-json sock "503 Service Unavailable" nil
                                         (response-json nil nil "too many concurrent RPC connections")))
                       (ignore-errors (sb-bsd-sockets:socket-close sock)))))))
    (ignore-errors (sb-bsd-sockets:socket-close listener))))

(defun default-rpc-bind (node)
  (format nil "127.0.0.1:~d" (network-rpc-port (node-params node))))

(defun bind-listener (bind)
  (let ((targets (apothecary.p2p::resolve-all bind)) (last-err nil))
    (unless targets (error "could not resolve RPC bind address ~a" bind))
    (dolist (tg targets (error "cannot bind RPC to ~a: ~a" bind last-err))
      (destructuring-bind (ip . port) tg
        (let ((sock (apothecary.p2p::make-tcp-socket ip)))
          (handler-case
              (progn
                (setf (sb-bsd-sockets:sockopt-reuse-address sock) t)
                (sb-bsd-sockets:socket-bind sock ip port)
                (sb-bsd-sockets:socket-listen sock 128)
                (setf (sb-bsd-sockets:non-blocking-mode sock) t)
                (multiple-value-bind (bip bport) (sb-bsd-sockets:socket-name sock)
                  (return (values sock (coerce bip 'octets) bport))))
            (error (e) (setf last-err e) (ignore-errors (sb-bsd-sockets:socket-close sock)))))))))

(defun start-rpc (node &key bind data-dir token cookie-path txindex)
  "Start the JSON-RPC server for NODE like `scruple node` does (start_rpc_with_token)."
  (let* ((data-dir (uiop:ensure-directory-pathname
                    (or data-dir (store-directory (node-store node)))))
         (cookie-file (merge-pathnames +rpc-cookie-filename+ data-dir))
         (static (and token (multiple-value-bind (tok err) (validate-static-rpc-token token)
                              (when err (error "~a" err))
                              tok)))
         (cookie (if static
                     (write-rpc-cookie-file cookie-file static)
                     (generate-rpc-cookie data-dir))))
    (when txindex
      (with-chain (node) (setf (chain-txindex-enabled-p (node-chain node)) t)))
    (multiple-value-bind (listener ip port) (bind-listener (or bind (default-rpc-bind node)))
      (let* ((addr (apothecary.p2p::socket-addr-string ip port))
             (srv (make-instance 'rpc-server :node node :cookie cookie :address addr :port port
                                             :listener listener)))
        (unless (apothecary.p2p::ip-loopback-p ip)
          (rpc-log "[rpc] WARNING: RPC server is bound to non-loopback address ~a; keep the RPC token/.cookie secret and firewall this port from untrusted networks!" addr))
        (if static
            (rpc-log "[rpc] listening on http://~a (static token auth; mirrored to ~a)" addr (sb-ext:native-namestring cookie-file))
            (rpc-log "[rpc] listening on http://~a (cookie auth: ~a)" addr (sb-ext:native-namestring cookie-file)))
        (setf (rpc-server-thread srv) (sb-thread:make-thread #'accept-loop :arguments (list srv) :name "rpc accept"))
        (rpc-log "[rpc] auth cookie written to ~a (0600)" (sb-ext:native-namestring cookie-file))
        (when (and cookie-path (not (equal (sb-ext:native-namestring (merge-pathnames cookie-path))
                                           (sb-ext:native-namestring cookie-file))))
          (write-rpc-cookie-file cookie-path cookie)
          (rpc-log "[rpc] auth cookie mirrored to ~a (0600)" cookie-path))
        srv))))

(defun stop-rpc (srv)
  (setf (rpc-server-stopping srv) t)
  (let ((th (rpc-server-thread srv)))
    (when th (ignore-errors (sb-thread:join-thread th :default nil :timeout 5))))
  srv)

;;; --- JSON shapes shared by methods --------------------------------------------------

(defun outpoint-json (op)
  (obj "height" (outpoint-height op) "tx_index" (outpoint-tx-index op) "out_index" (outpoint-out-index op)))

(defun hash32-json (h) (arr (coerce h 'list)))

(defun output-json-serde (o)
  "serde derive of Output (addr_hash as an array of numbers)."
  (obj "addr_version" (output-addr-version o) "addr_hash" (hash32-json (output-addr-hash o))
       "amount" (output-amount o)))

(defun decoded-input-json (op prev)
  (obj "height" (outpoint-height op) "tx_index" (outpoint-tx-index op) "out_index" (outpoint-out-index op)
       "amount" (if prev (output-amount prev) :null)
       "address" (if prev (format-address (output-addr-version prev) (output-addr-hash prev)) :null)
       "addr_version" (if prev (output-addr-version prev) :null)
       "addr_hash" (if prev (hex (output-addr-hash prev)) :null)))

(defun decoded-outputs-json (outputs)
  (arr (loop for o in outputs for i from 0
             collect (obj "index" i "address" (format-address (output-addr-version o) (output-addr-hash o))
                          "addr_version" (output-addr-version o) "addr_hash" (hex (output-addr-hash o))
                          "amount" (output-amount o)))))

(defun sat-sum (&rest xs) (min +u64-max+ (reduce #'+ xs)))

(defun fee-per-byte (fee bytes)
  (with-ieee (/ (int->double fee) (int->double (max 1 bytes)))))

(defun decode-block-tx-json (idx tx prevouts)
  (let* ((bytes (length (to-bytes tx))) (cb (coinbase-p tx)) (inputs '()) (fee nil))
    (if cb
        (setf fee 0)
        (let ((total-in 0) (all t))
          (dolist (op (tx-inputs tx))
            (let ((prev (gethash (outpoint-key op) prevouts)))
              (if prev (setf total-in (sat-sum total-in (output-amount prev))) (setf all nil))
              (push (decoded-input-json op prev) inputs)))
          (setf inputs (nreverse inputs))
          (when all
            (setf fee (max 0 (- total-in (reduce #'sat-sum (mapcar #'output-amount (tx-outputs tx)) :initial-value 0)))))))
    (obj "txid" (hex (txid tx)) "wtxid" (hex (wtxid tx)) "tx_index" idx "is_coinbase" (jbool cb)
         "bytes" bytes "fee" (jopt fee) "fee_per_byte" (if fee (fee-per-byte fee bytes) :null)
         "inputs" (arr inputs) "outputs" (decoded-outputs-json (tx-outputs tx)))))

;;; --- dispatch (rpc.rs dispatch_rpc) ----------------------------------------------

(defun ok-resp (v) (response-json t v nil))
(defun err-resp (fmt &rest args) (response-json nil nil (if args (apply #'format nil fmt args) fmt)))

(defun parse-addr-hash-filter (params)
  "(values hashes error): HASHES is :absent when the key is missing or null."
  (multiple-value-bind (v present) (jget params "addr_hashes")
    (when (or (not present) (jnull-p v)) (return-from parse-addr-hash-filter (values :absent nil)))
    (unless (and (consp v) (eq (car v) :arr))
      (return-from parse-addr-hash-filter (values nil "'addr_hashes' must be an array of 64-char hex strings")))
    (let ((items (cdr v)))
      (when (> (length items) +max-addr-hash-filter+)
        (return-from parse-addr-hash-filter
          (values nil (format nil "'addr_hashes' exceeds maximum length (~d > ~d)" (length items) +max-addr-hash-filter+))))
      (values (loop for item in items
                    collect (let ((s (as-str item)))
                              (unless s (return-from parse-addr-hash-filter (values nil "'addr_hashes' entries must be hex strings")))
                              (multiple-value-bind (raw err) (hex-decode s)
                                (when err (return-from parse-addr-hash-filter
                                            (values nil (format nil "invalid hex in 'addr_hashes': ~a" err))))
                                (unless (= (length raw) 32)
                                  (return-from parse-addr-hash-filter
                                    (values nil "'addr_hashes' entries must be 32 bytes (64 hex chars)")))
                                raw)))
              nil))))

(defun opt-bool (params key default msg)
  "(values value error)"
  (multiple-value-bind (v present) (jget params key)
    (if (or (not present) (jnull-p v))
        (values default nil)
        (multiple-value-bind (b ok) (as-bool v)
          (if ok (values b nil) (values nil msg))))))

(defmacro with-param ((var form) &body body)
  "Bind VAR to the first value of FORM; return the error response when the second is set."
  (let ((err (gensym)))
    `(multiple-value-bind (,var ,err) ,form
       (if ,err (err-resp ,err) (progn ,@body)))))

(defun dispatch-rpc (node method params mine-lock)
  (unless (or (and (consp params) (eq (car params) :obj)) (jnull-p params))
    (return-from dispatch-rpc (err-resp "'params' must be a JSON object")))
  (let ((m method))
    (cond
      ((string= m "info") (rpc-info node))
      ((string= m "seen_addresses") (rpc-seen-addresses node params))
      ((string= m "utxos") (rpc-utxos node params))
      ((string= m "address_history") (rpc-address-history node params))
      ((string= m "mempool") (rpc-mempool node))
      ((string= m "get_tx") (rpc-get-tx node params))
      ((string= m "get_headers") (rpc-get-headers node params))
      ((string= m "get_block") (rpc-get-block node params))
      ((string= m "get_block_template") (rpc-get-block-template node params))
      ((string= m "submit_block") (rpc-submit-block node params))
      ((string= m "submit_tx") (rpc-submit-tx node params))
      ((string= m "bump_tx") (rpc-bump-tx node params))
      ((string= m "dsproofs") (rpc-dsproofs node))
      ((string= m "mine") (rpc-mine node params mine-lock))
      ((string= m "add_peer") (rpc-add-peer node params))
      ((string= m "peers") (rpc-peers node))
      ((string= m "ban_list") (rpc-ban-list node))
      (t (err-resp "unknown RPC method: ~a" m)))))

;;; info

(defun peer-list (node)
  "p2p.rs peer_list: connected display addresses and known addresses, deduplicated, sorted."
  (let ((set (make-hash-table :test 'equal)))
    (dolist (p (node-peer-infos node)) (setf (gethash (getf p :addr) set) t))
    (apothecary.p2p::with-state (node)
      (loop for k being the hash-keys of (node-known-addrs node) do (setf (gethash k set) t)))
    (sort (loop for k being the hash-keys of set collect k)
          (lambda (a b) (let ((x (utf8 a)) (y (utf8 b))) (bytes< x y))))))

(defun rpc-info (node)
  (let* ((peers (peer-list node))
         (connected (length (node-peer-infos node)))
         (bans (length (node-ban-list node)))
         (cs (node-chain node)))
    (with-chain (node)
      (let ((params (chain-params cs)))
        (ok-resp (obj "height" (chain-height cs)
                      "header_height" (chain-header-height cs)
                      "tip_hash" (hex (chain-tip-hash cs))
                      "genesis_hash" (hex (chain-hash-at-height cs 0))
                      "mempool_len" (mempool-len cs)
                      "mempool_bytes" (mempool-bytes cs)
                      "utxo_count" (chain-utxo-count cs)
                      "pruned_below_height" (chain-pruned-below cs)
                      "next_target_bits" (format nil "0x~(~8,'0x~)" (chain-next-target-bits cs))
                      "peers" (arr peers)
                      "connected_peers" connected
                      "ban_count" bans
                      "network" (string-downcase (symbol-name (network-name params)))
                      "coinbase_maturity" (network-coinbase-maturity params)
                      "block_reward" +block-reward+
                      "dust_floor" +dust-floor+
                      "txindex" (jbool (chain-txindex-enabled-p cs))
                      "clock_skew_warnings" (chain-clock-skew-warnings cs)
                      "dsproof_count" (length (mempool-dsproofs cs))))))))

;;; address-indexed lookups

(defun required-filter (params)
  "(values hashes early-response)."
  (multiple-value-bind (v err) (parse-addr-hash-filter params)
    (cond (err (values nil (err-resp err)))
          ((eq v :absent)
           (values nil (err-resp "missing required 'addr_hashes' array (pass an explicit list of 64-char hex address hashes)")))
          ((null v) (values nil (ok-resp (arr '()))))
          (t (values v nil)))))

(defun rpc-seen-addresses (node params)
  (multiple-value-bind (filter early) (required-filter params)
    (or early
        (let ((seen (with-chain (node) (chain-seen-addresses (node-chain node) filter))))
          (ok-resp (arr (mapcar #'hex seen)))))))

(defun rpc-utxos (node params)
  (multiple-value-bind (filter early) (required-filter params)
    (or early
        (let ((cs (node-chain node)))
          (with-chain (node)
            (let ((next-h (1+ (chain-height cs))) (maturity (network-coinbase-maturity (chain-params cs))))
              (ok-resp
               (arr (loop for (k . u) in (chain-utxos-for-addresses cs filter)
                          collect (let ((op (key-outpoint k)))
                                    (obj "outpoint" (outpoint-json op)
                                         "utxo" (obj "txid" (hash32-json (utxo-txid u))
                                                     "output" (output-json-serde (utxo-output u))
                                                     "is_coinbase" (jbool (utxo-coinbase-p u)))
                                         "mature" (jbool (or (not (utxo-coinbase-p u))
                                                             (>= next-h (+ (outpoint-height op) maturity)))))))))))))))

;;; address_history (rpc.rs build_address_history)

(defun history-output (i o) (obj "out_index" i "addr_hash" (hex (output-addr-hash o)) "amount" (output-amount o)))

(defun history-entry (wanted tx prevout-fn coinbase height timestamp confirmations raw-p)
  "The AddressHistoryEntry for TX or NIL. PREVOUT-FN maps (input-index outpoint) -> output or NIL."
  (let ((wallet-inputs '()) (wallet-outputs '()) (external '())
        (input-total 0) (output-total 0) (all t) (win 0) (wout 0))
    (loop for op in (tx-inputs tx) for i from 0
          do (let ((prev (funcall prevout-fn i op)))
               (if prev
                   (progn (setf input-total (sat-sum input-total (output-amount prev)))
                          (when (gethash (output-addr-hash prev) wanted)
                            (incf win (output-amount prev))
                            (push (obj "outpoint" (outpoint-json op) "addr_hash" (hex (output-addr-hash prev))
                                       "amount" (output-amount prev))
                                  wallet-inputs)))
                   (setf all nil))))
    (loop for o in (tx-outputs tx) for i from 0
          do (setf output-total (sat-sum output-total (output-amount o)))
             (if (gethash (output-addr-hash o) wanted)
                 (progn (incf wout (output-amount o)) (push (history-output i o) wallet-outputs))
                 (push (history-output i o) external)))
    (let ((direction (cond (coinbase (and wallet-outputs "mined"))
                           (wallet-inputs (if external "sent" "self"))
                           (wallet-outputs "received"))))
      (when direction
        (obj "txid" (hex (txid tx))
             "direction" direction
             "amount" (if (member direction '("mined" "received") :test #'string=)
                          (min wout +i64-max+)
                          (max +i64-min+ (min +i64-max+ (- wout win))))
             "fee" (if (or coinbase (not all)) 0 (max 0 (- input-total output-total)))
             "block_height" (jopt height)
             "timestamp" (jopt timestamp)
             "confirmations" confirmations
             "coinbase" (jbool coinbase)
             "wallet_outputs" (arr (nreverse wallet-outputs))
             "wallet_inputs" (arr (nreverse wallet-inputs))
             "external_outputs" (arr (nreverse external))
             "raw_hex" (if raw-p (hex (to-bytes tx)) ""))))))

(defun build-address-history (node addr-hashes include-mempool limit offset)
  (when (or (null addr-hashes) (zerop limit)) (return-from build-address-history '()))
  (let ((wanted (make-hash-table :test 'equalp)) (target (+ offset limit)) (cs (node-chain node))
        (mem '()))
    (dolist (a addr-hashes) (setf (gethash a wanted) t))
    (when include-mempool
      (with-chain (node)
        (dolist (e (mempool-entries cs))
          (let* ((spent (coerce (mempool-entry-spent-utxos e) 'vector))
                 (entry (history-entry wanted (mempool-entry-tx e)
                                       (lambda (i op) (declare (ignore op))
                                         (and (< i (length spent)) (utxo-output (aref spent i))))
                                       nil nil nil 0 t)))
            (when entry (push entry mem)))))
      (setf mem (sort mem #'string< :key (lambda (x) (cdr (assoc "txid" (cdr x) :test #'string=))))))
    (when (>= (length mem) target)
      (return-from build-address-history (subseq mem offset (min (length mem) (+ offset limit)))))
    (let ((confirmed '()) (nconf 0))
      (dotimes (attempt 3)
        (setf confirmed '() nconf 0)
        (let ((changed nil))
          (multiple-value-bind (tip tip-hash min-h)
              (with-chain (node) (values (chain-height cs) (chain-tip-hash cs) (chain-pruned-below cs)))
            (let ((cur-high tip))
              (loop
                (when (node-shutting-down-p node) (return-from build-address-history :shutdown))
                (let* ((cur-low (max min-h (- cur-high (1- +address-history-lock-batch+))))
                       (batch (with-chain (node)
                                (if (not (equalp (chain-tip-hash cs) tip-hash))
                                    :changed
                                    (loop for h from cur-high downto cur-low
                                          for blk = (chain-block-at-height cs h)
                                          when blk
                                            collect (list h blk (if (rest (block-transactions blk))
                                                                    (chain-resolve-block-prevouts cs blk)
                                                                    (make-hash-table))))))))
                  (when (eq batch :changed) (setf changed t) (return))
                  (loop for (h blk prevouts) in batch
                        do (dolist (tx (reverse (block-transactions blk)))
                             (let ((entry (history-entry wanted tx
                                                         (lambda (i op) (declare (ignore i))
                                                           (values (gethash (outpoint-key op) prevouts)))
                                                         (coinbase-p tx) h (header-timestamp (block-header-of blk))
                                                         (1+ (- tip h)) (>= (+ (length mem) nconf) offset))))
                               (when entry
                                 (push entry confirmed) (incf nconf)
                                 (when (>= (+ (length mem) nconf) target) (return)))))
                           (when (>= (+ (length mem) nconf) target) (return)))
                  (when (or (>= (+ (length mem) nconf) target) (<= cur-low min-h)) (return))
                  (setf cur-high (1- cur-low)))))
            (unless changed (return)))))
      (let ((all (append mem (nreverse confirmed))))
        (subseq all (min offset (length all)) (min (length all) (+ offset limit)))))))

(defun rpc-address-history (node params)
  (multiple-value-bind (filter err) (parse-addr-hash-filter params)
    (when err (return-from rpc-address-history (err-resp err)))
    (when (eq filter :absent) (setf filter '()))
    (with-param (include-mempool (opt-bool params "include_mempool" t "'include_mempool' must be a boolean"))
      (let ((limit (multiple-value-bind (v present) (jget params "limit")
                     (if (or (not present) (jnull-p v))
                         +default-address-history-limit+
                         (let ((n (as-u64 v)))
                           (cond ((null n) (return-from rpc-address-history (err-resp "'limit' must be a positive integer")))
                                 ((zerop n) (return-from rpc-address-history (err-resp "'limit' must be at least 1")))
                                 (t (min n +max-address-history-limit+)))))))
            (offset (multiple-value-bind (v present) (jget params "offset")
                      (if (or (not present) (jnull-p v))
                          0
                          (or (as-u64 v) (return-from rpc-address-history
                                           (err-resp "'offset' must be a non-negative integer")))))))
        (let ((r (build-address-history node filter include-mempool limit offset)))
          (if (eq r :shutdown) (err-resp "node is shutting down") (ok-resp (arr r))))))))

;;; mempool, get_tx

(defun rpc-mempool (node)
  (let ((cs (node-chain node)))
    (with-chain (node)
      (let ((entries (mempool-entries cs)))
        (ok-resp (obj "count" (length entries)
                      "bytes" (mempool-bytes cs)
                      "txs" (arr (mapcar (lambda (e)
                                           (obj "txid" (hex (mempool-entry-txid e))
                                                "fee" (mempool-entry-fee e)
                                                "bytes" (mempool-entry-size e)
                                                "fee_per_byte" (fee-per-byte (mempool-entry-fee e) (mempool-entry-size e))
                                                "inputs" (length (tx-inputs (mempool-entry-tx e)))
                                                "outputs" (length (tx-outputs (mempool-entry-tx e)))))
                                         entries))))))))

(defun hash32-param (params key missing-msg type-msg)
  "(values string error) for a required hex string parameter."
  (multiple-value-bind (v present) (jget params key)
    (cond ((not present) (values nil missing-msg))
          ((not (stringp v)) (values nil type-msg))
          (t (values v nil)))))

(defun get-tx-json (cs txid)
  (let ((e (mempool-get cs txid)))
    (if e
        (let* ((tx (mempool-entry-tx e)) (spent (coerce (mempool-entry-spent-utxos e) 'vector))
               (bytes (mempool-entry-size e)) (fee (mempool-entry-fee e)))
          (obj "txid" (hex (txid tx)) "wtxid" (hex (wtxid tx)) "status" "mempool" "confirmations" 0
               "block_height" :null "block_hash" :null "tx_index" :null "timestamp" :null
               "is_coinbase" (jbool (coinbase-p tx)) "bytes" bytes "fee" fee
               "fee_per_byte" (fee-per-byte fee bytes)
               "double_spend_detected" (jbool (has-dsproof-for-tx-p cs txid))
               "inputs" (arr (loop for op in (tx-inputs tx) for i from 0
                                   collect (decoded-input-json op (and (< i (length spent)) (utxo-output (aref spent i))))))
               "outputs" (decoded-outputs-json (tx-outputs tx))
               "raw_hex" (hex (to-bytes tx))))
        (let ((loc (chain-tx-location cs txid)))
          (when loc
            (destructuring-bind (height . idx) loc
              (let* ((bhash (chain-hash-at-height cs height))
                     (blk (and bhash (chain-get-block cs bhash)))
                     (tx (and blk (nth idx (block-transactions blk)))))
                (when (and tx (equalp (txid tx) txid))
                  (let* ((bytes (length (to-bytes tx))) (inputs '()) (fee nil))
                    (if (coinbase-p tx)
                        (setf fee 0)
                        (let ((prevouts (chain-resolve-block-prevouts cs blk)) (total-in 0) (all t))
                          (dolist (op (tx-inputs tx))
                            (let ((prev (gethash (outpoint-key op) prevouts)))
                              (if prev (setf total-in (sat-sum total-in (output-amount prev))) (setf all nil))
                              (push (decoded-input-json op prev) inputs)))
                          (setf inputs (nreverse inputs))
                          (when all (setf fee (max 0 (- total-in (reduce #'sat-sum (mapcar #'output-amount (tx-outputs tx))
                                                                         :initial-value 0)))))))
                    (obj "txid" (hex (txid tx)) "wtxid" (hex (wtxid tx)) "status" "confirmed"
                         "confirmations" (1+ (- (chain-height cs) height))
                         "block_height" height "block_hash" (hex bhash) "tx_index" idx
                         "timestamp" (header-timestamp (block-header-of blk))
                         "is_coinbase" (jbool (coinbase-p tx)) "bytes" bytes "fee" (jopt fee)
                         "fee_per_byte" (if fee (fee-per-byte fee bytes) :null)
                         "double_spend_detected" :false
                         "inputs" (arr inputs) "outputs" (decoded-outputs-json (tx-outputs tx))
                         "raw_hex" (hex (to-bytes tx))))))))))))

(defun rpc-get-tx (node params)
  (with-param (txid-hex (hash32-param params "txid" "missing 'txid'" "'txid' must be a 64-char hex string"))
    (multiple-value-bind (raw err) (hex-decode txid-hex)
      (cond (err (err-resp "bad txid hex: ~a" err))
            ((/= (length raw) 32) (err-resp "txid must be 32 bytes (64 hex chars)"))
            (t (let ((cs (node-chain node)))
                 (with-chain (node)
                   (let ((j (get-tx-json cs raw)))
                     (cond (j (ok-resp j))
                           ((not (chain-txindex-enabled-p cs))
                            (err-resp "transaction not found in mempool; start the node with --txindex to look up confirmed transactions"))
                           (t (err-resp "transaction not found: ~a" txid-hex)))))))))))

;;; headers and blocks

(defun opt-u64 (params key msg)
  "(values value-or-NIL error)"
  (multiple-value-bind (v present) (jget params key)
    (if (or (not present) (jnull-p v))
        (values nil nil)
        (let ((n (as-u64 v))) (if n (values n nil) (values nil msg))))))

(defun header-work-hex (bits)
  (let ((w (or (ignore-errors (work-from-bits bits)) 1)) (o (make-octets 32)))
    (dotimes (i 32 (hex o)) (setf (aref o (- 31 i)) (ldb (byte 8 (* 8 i)) w)))))

(defun rpc-get-headers (node params)
  (with-param (from-height (opt-u64 params "from_height" "'from_height' must be a non-negative integer"))
    (let ((count (multiple-value-bind (v present) (jget params "count")
                   (if (or (not present) (jnull-p v))
                       100
                       (let ((n (as-u64 v)))
                         (cond ((null n) (return-from rpc-get-headers (err-resp "'count' must be a positive integer")))
                               ((zerop n) (return-from rpc-get-headers (err-resp "'count' must be at least 1")))
                               (t (min n +max-headers-range+))))))))
      (let ((cs (node-chain node)))
        (with-chain (node)
          (let* ((tip (chain-height cs))
                 (start (or from-height (max 0 (- tip (1- count)))))
                 (headers '()))
            (when (<= start tip)
              (loop for h from start to (min tip (min +u64-max+ (+ start count -1)))
                    for hash = (chain-hash-at-height cs h)
                    while hash
                    do (let* ((blk (chain-get-block cs hash))
                              (hd (entry-header (chain-entry cs hash)))
                              (bytes (and blk (length (to-bytes blk)))))
                         (push (obj "height" h "hash" (hex hash) "prev_hash" (hex (header-prev-hash hd))
                                    "merkle_root" (hex (header-merkle-root hd)) "timestamp" (header-timestamp hd)
                                    "target_bits" (format nil "0x~(~8,'0x~)" (header-target-bits hd))
                                    "nonce" (header-nonce hd) "work" (header-work-hex (header-target-bits hd))
                                    "tx_count" (if blk (length (block-transactions blk)) :null)
                                    "bytes" (jopt bytes))
                               headers))))
            (ok-resp (obj "tip_height" tip "headers" (arr (nreverse headers))))))))))

(defun rpc-get-block (node params)
  (with-param (height (opt-u64 params "height" "'height' must be a non-negative integer"))
    (multiple-value-bind (hash-v hash-present) (jget params "hash")
      (let ((hash-param (cond ((or (not hash-present) (jnull-p hash-v)) nil)
                              ((stringp hash-v) hash-v)
                              (t (return-from rpc-get-block (err-resp "'hash' must be a 64-char hex string"))))))
        (with-param (verbose (opt-bool params "verbose" nil "'verbose' must be a boolean"))
          (let ((cs (node-chain node)))
            (with-chain (node)
              (multiple-value-bind (blk resolved-height)
                  (cond (height
                         (let ((b (chain-block-at-height cs height)))
                           (unless b
                             (when (and (< height (chain-pruned-below cs)) (chain-hash-at-height cs height))
                               (return-from rpc-get-block
                                 (err-resp "block at height ~d has been pruned (pruned_below_height=~d)"
                                           height (chain-pruned-below cs))))
                             (return-from rpc-get-block (err-resp "block not found at height ~d" height)))
                           (values b height)))
                        (hash-param
                         (multiple-value-bind (raw err) (hex-decode hash-param)
                           (cond (err (return-from rpc-get-block (err-resp "bad block hash hex: ~a" err)))
                                 ((/= (length raw) 32)
                                  (return-from rpc-get-block (err-resp "block hash must be 32 bytes (64 hex chars)"))))
                           (let ((b (chain-get-block cs raw)))
                             (unless b (return-from rpc-get-block (err-resp "block not found for hash ~a" hash-param)))
                             (values b (tx-coinbase-height (first (block-transactions b)))))))
                        (t (return-from rpc-get-block (err-resp "provide either 'height' or 'hash'"))))
                (let* ((raw (to-bytes blk)) (hd (block-header-of blk))
                       (o (obj "height" (jopt resolved-height) "hash" (hex (block-hash hd))
                               "prev_hash" (hex (header-prev-hash hd)) "merkle_root" (hex (header-merkle-root hd))
                               "timestamp" (header-timestamp hd)
                               "target_bits" (format nil "0x~(~8,'0x~)" (header-target-bits hd))
                               "nonce" (header-nonce hd) "tx_count" (length (block-transactions blk))
                               "bytes" (length raw)
                               "txids" (arr (mapcar (lambda (tx) (hex (txid tx))) (block-transactions blk)))
                               "raw_hex" (hex raw))))
                  (when verbose
                    (let ((prevouts (chain-resolve-block-prevouts cs blk)))
                      (setf o (append o (list (cons "txs" (arr (loop for tx in (block-transactions blk) for i from 0
                                                                     collect (decode-block-tx-json i tx prevouts)))))))))
                  (ok-resp o))))))))))

;;; templates and block submission

(defun address-param (node params)
  "(values version hash error)"
  (let ((s (as-str (jget params "address"))))
    (if (null s)
        (values nil nil "missing address")
        (multiple-value-bind (v h) (parse-address-for-network s (network-name (node-params node)))
          (if v (values v h nil) (values nil nil h))))))

(defun random-u64 () (let ((b (random-octets 8))) (loop for i below 8 sum (ash (aref b i) (* 8 i)))))

(defun with-nonce (blk nonce)
  (let ((h (block-header-of blk)))
    (make-instance 'scruple-block
                   :header (make-instance 'block-header :version (header-version h) :prev-hash (header-prev-hash h)
                                                        :merkle-root (header-merkle-root h)
                                                        :timestamp (header-timestamp h)
                                                        :target-bits (header-target-bits h) :nonce nonce)
                   :transactions (block-transactions blk))))

(defun rpc-get-block-template (node params)
  (multiple-value-bind (ver hash err) (address-param node params)
    (when err (return-from rpc-get-block-template (err-resp err)))
    (handler-case
        (multiple-value-bind (blk seed height)
            (with-chain (node) (try-build-block-template (node-chain node) hash :reward-version ver))
          (let* ((blk (with-nonce blk (random-u64))) (hd (block-header-of blk)) (raw (to-bytes blk)))
            (ok-resp (obj "height" height "prev_hash" (hex (header-prev-hash hd))
                          "merkle_root" (hex (header-merkle-root hd)) "timestamp" (header-timestamp hd)
                          "target_bits" (format nil "0x~(~8,'0x~)" (header-target-bits hd))
                          "target_bits_u32" (header-target-bits hd) "seed_hash" (hex seed)
                          "tx_count" (length (block-transactions blk)) "header_hex" (hex (to-bytes hd))
                          "block_hex" (hex raw)))))
      (chain-error (e) (err-resp (chain-error-text e))))))

(defun submit-local-block (node blk)
  "p2p.rs submit_local_block: persist, relay when it became the tip, then Dandelion
bookkeeping. (values height became-tip-p) or signals CHAIN-ERROR."
  (multiple-value-bind (height tip-p confirmed requeued)
      (with-chain (node) (store-add-block (node-store node) blk))
    (when tip-p (relay-block node blk height nil))
    (apothecary.p2p::finish-block-dandelion node confirmed requeued)
    (values height tip-p)))

(defun rpc-submit-block (node params)
  (let ((block-hex (as-str (jget params "block_hex"))))
    (cond ((null block-hex) (err-resp "missing block_hex"))
          ((> (utf8-length block-hex) (* 2 +max-block-size+))
           (err-resp "block_hex exceeds 1 MB hard limit (~d > ~d)" (utf8-length block-hex) (* 2 +max-block-size+)))
          (t (multiple-value-bind (raw err) (hex-decode block-hex)
               (cond (err (err-resp "bad block hex: ~a" err))
                     ((> (length raw) +max-block-size+)
                      (err-resp "block exceeds 1 MB hard limit (~d > ~d)" (length raw) +max-block-size+))
                     (t (multiple-value-bind (blk derr) (decode-or-text #'block-from-bytes raw)
                          (if derr
                              (err-resp "decode block failed: ~a" derr)
                              (handler-case
                                  (multiple-value-bind (height tip-p) (submit-local-block node blk)
                                    (ok-resp (obj "height" height "hash" (hex (block-hash (block-header-of blk)))
                                                  "became_tip" (jbool tip-p))))
                                (chain-error (e) (err-resp (chain-error-text e)))))))))))))

;;; transactions

(defun rpc-submit-tx (node params)
  (let ((tx-hex (as-str (jget params "tx_hex"))))
    (unless tx-hex (return-from rpc-submit-tx (err-resp "missing tx_hex")))
    (with-param (fast-fluff (opt-bool params "fast_fluff" nil "'fast_fluff' must be a boolean"))
      (when (> (utf8-length tx-hex) (* 2 +max-tx-size+))
        (return-from rpc-submit-tx (err-resp "tx_hex exceeds MAX_TX_SIZE (~d bytes)" +max-tx-size+)))
      (multiple-value-bind (raw err) (hex-decode tx-hex)
        (cond (err (err-resp "bad tx hex: ~a" err))
              ((> (length raw) +max-tx-size+) (err-resp "tx exceeds MAX_TX_SIZE (~d > ~d)" (length raw) +max-tx-size+))
              (t (multiple-value-bind (tx derr) (decode-or-text #'transaction-from-bytes raw)
                   (if derr
                       (err-resp "decode tx failed: ~a" derr)
                       (multiple-value-bind (status fee dsproofs) (admit-tx node tx)
                         (dolist (d dsproofs) (broadcast-dsproof node d))
                         (if (typep status 'chain-error)
                             (err-resp (chain-error-text status))
                             (progn
                               (relay-tx node tx (not fast-fluff))
                               (ok-resp (obj "txid" (hex (txid tx)) "fee" fee "bytes" (length raw)
                                             "fast_fluff" (jbool fast-fluff))))))))))))))

(defun rpc-bump-tx (node params)
  (let ((bump-hex (as-str (jget params "bump_hex"))))
    (cond ((null bump-hex) (err-resp "missing bump_hex"))
          ((> (utf8-length bump-hex) (* 2 +max-tx-bump-len+))
           (err-resp "bump_hex exceeds MAX_TX_BUMP_LEN (~d bytes)" +max-tx-bump-len+))
          (t (multiple-value-bind (raw err) (hex-decode bump-hex)
               (cond (err (err-resp "bad bump hex: ~a" err))
                     ((> (length raw) +max-tx-bump-len+)
                      (err-resp "bump exceeds MAX_TX_BUMP_LEN (~d > ~d)" (length raw) +max-tx-bump-len+))
                     (t (multiple-value-bind (bump derr) (decode-or-text #'tx-bump-from-bytes raw)
                          (if derr
                              (err-resp "decode TxBump failed: ~a" derr)
                              (let ((tx-bytes (length (to-bytes (tx-bump-tx bump)))))
                                (multiple-value-bind (status fee replaced dsproofs) (admit-bump node bump)
                                  (dolist (d dsproofs) (broadcast-dsproof node d))
                                  (if (typep status 'chain-error)
                                      (err-resp (chain-error-text status))
                                      (progn
                                        (relay-tx-bump node bump replaced)
                                        (ok-resp (obj "txid" (hex (txid (tx-bump-tx bump))) "fee" fee
                                                      "bytes" tx-bytes
                                                      "replaced_txids" (arr (mapcar #'hex replaced)))))))))))))))))

(defun rpc-dsproofs (node)
  (let ((proofs (with-chain (node) (mempool-dsproofs (node-chain node)))))
    (ok-resp (arr (mapcar (lambda (p)
                            (let ((op (dsproof-outpoint p)))
                              (obj "outpoint" (format nil "~d:~d:~d" (outpoint-height op) (outpoint-tx-index op)
                                                      (outpoint-out-index op))
                                   "original_txid" (hex (dsproof-original-txid p))
                                   "conflicting_txid" (hex (txid (dsproof-conflicting-tx p))))))
                          proofs)))))

;;; peers

(defun rpc-add-peer (node params)
  (multiple-value-bind (v present) (jget params "peer")
    (unless present (setf v (jget params "address")))
    (let ((peer (as-str v)))
      (if (null peer)
          (err-resp "missing 'peer' address")
          (let ((err (add-peer node peer)))
            (if err
                (err-resp err)
                (ok-resp (obj "peer" (rust-trim peer) "added" :true))))))))

(defun rpc-peers (node)
  (ok-resp (arr (mapcar (lambda (p)
                          (obj "id" (getf p :id) "addr" (getf p :addr)
                               "advertised_addr" (jopt (getf p :advertised-addr))
                               "direction" (getf p :direction) "best_height" (getf p :best-height)
                               "misbehavior_score" (getf p :misbehavior-score)
                               "connected_secs" (getf p :connected-secs) "last_seen_secs" (getf p :last-seen-secs)
                               "rtt_ms" (jopt (getf p :rtt-ms))))
                        (node-peer-infos node)))))

(defun rpc-ban-list (node)
  (ok-resp (arr (mapcar (lambda (b)
                          (obj "ip" (getf b :ip) "score" (getf b :score) "reason" (getf b :reason)
                               "banned_at" (getf b :banned-at) "expires_at" (getf b :expires-at)
                               "remaining_secs" (getf b :remaining-secs)))
                        (node-ban-list node)))))

;;; --- mine (RandomXMiner::mine_header in Light or FullMemory mode) -------------------

(defun header-octets (hd) (coerce (to-bytes hd) 'octets))

(defvar *mine-cache* nil "(seed . RandomX cache) of the last RPC mine whose seed the chain did not hold.")
(defvar *mine-cache-lock* (sb-thread:make-mutex :name "rpc mine cache"))

(defun mining-cache (node seed)
  "A RandomX cache for SEED: the chain's own validation cache when it is for SEED
(read-only once built, so it is shared), else one kept across mine calls."
  (let ((rx (with-chain (node) (apothecary.chain::chain-rx-cache (node-chain node)))))
    (if (and rx (equalp (car rx) seed))
        (apothecary.randomx::vm-cache (cdr rx))
        (sb-thread:with-mutex (*mine-cache-lock*)
          (if (and *mine-cache* (equalp (car *mine-cache*) seed))
              (cdr *mine-cache*)
              (progn (setf *mine-cache* nil)
                     (let ((c (apothecary.randomx:make-cache seed)))
                       (setf *mine-cache* (cons seed c))
                       c)))))))

(defun mine-header (node seed header threads full-mem cancel)
  "Search nonces from HEADER's nonce: worker I tries nonce+I, nonce+I+THREADS, ...
(values solved-nonce-or-NIL hashes)."
  (let* ((target (bits->target (header-target-bits header)))
         (cache (mining-cache node seed))
         (dataset (and full-mem (apothecary.randomx:make-dataset cache :threads threads)))
         (found nil) (lock (sb-thread:make-mutex :name "rpc mine found"))
         (counts (make-array threads :initial-element 0))
         (start (header-nonce header))
         (template (header-octets header)))
    (unwind-protect
         (flet ((worker (k)
                  (let ((input (copy-seq template))
                        (nonce (ldb (byte 64 0) (+ start k)))
                        (vm (if full-mem
                                (apothecary.randomx::make-jit-vm cache dataset)
                                (apothecary.randomx:make-vm cache))))
                    (unwind-protect
                         (loop until (or found (car cancel))
                               do (dotimes (i 8) (setf (aref input (+ +nonce-offset+ i)) (ldb (byte 8 (* 8 i)) nonce)))
                                  (let ((h (if full-mem
                                               (apothecary.randomx::jit-hash-octets vm input +header-len+)
                                               (apothecary.randomx:vm-hash vm input))))
                                    (incf (aref counts k))
                                    (when (<= (loop for i below 32 sum (ash (aref h i) (* 8 (- 31 i)))) target)
                                      (sb-thread:with-mutex (lock) (unless found (setf found nonce)))
                                      (return)))
                                  (setf nonce (ldb (byte 64 0) (+ nonce threads))))
                      (when full-mem (apothecary.randomx::jit-vm-free vm))))))
           (if (= threads 1)
               (worker 0)
               (mapc #'sb-thread:join-thread
                     (loop for k below threads
                           collect (let ((k k)) (sb-thread:make-thread (lambda () (worker k)) :name "rpc miner"))))))
      (when dataset (apothecary.randomx:dataset-free dataset)))
    (values found (reduce #'+ counts))))

(defun rpc-mine (node params mine-lock)
  (multiple-value-bind (ver hash err) (address-param node params)
    (when err (return-from rpc-mine (err-resp err)))
    (let ((count (multiple-value-bind (v present) (jget params "blocks")
                   (if (or (not present) (jnull-p v)) 1
                       (let ((n (as-u64 v)))
                         (if (and n (<= 1 n 100)) n
                             (return-from rpc-mine (err-resp "'blocks' must be an integer between 1 and 100")))))))
          (threads (multiple-value-bind (v present) (jget params "threads")
                     (if (or (not present) (jnull-p v)) 1
                         (let ((n (as-u64 v)))
                           (if (and n (<= 1 n 64)) n
                               (return-from rpc-mine (err-resp "'threads' must be an integer between 1 and 64"))))))))
      (with-param (full-mem (opt-bool params "full_mem" nil "'full_mem' must be a boolean"))
        (unless (sb-thread:grab-mutex mine-lock :waitp nil)
          (return-from rpc-mine (err-resp "another RPC mine operation is already in progress")))
        (unwind-protect
             (let ((mined '()) (cancel (list nil)))
               (dotimes (i count)
                 (when (node-shutting-down-p node) (return-from rpc-mine (err-resp "node is shutting down")))
                 (multiple-value-bind (blk seed)
                     (handler-case (with-chain (node) (try-build-block-template (node-chain node) hash :reward-version ver))
                       (chain-error (e) (return-from rpc-mine (err-resp (chain-error-text e)))))
                   (let* ((done (list nil))
                          (watcher (sb-thread:make-thread
                                    (lambda () (loop until (car done)
                                                     do (when (node-shutting-down-p node) (setf (car cancel) t) (return))
                                                        (sleep 0.1)))
                                    :name "rpc mine watcher")))
                     (multiple-value-bind (nonce hashes)
                         (unwind-protect (mine-header node seed (block-header-of blk) threads full-mem cancel)
                           (setf (car done) t)
                           (sb-thread:join-thread watcher :default nil))
                       (unless nonce (return-from rpc-mine (err-resp "mining cancelled")))
                       (let ((solved (with-nonce blk nonce)))
                         (handler-case
                             (multiple-value-bind (height) (submit-local-block node solved)
                               (push (obj "height" height "hash" (hex (block-hash (block-header-of solved)))
                                          "txs" (length (block-transactions solved))
                                          "bytes" (length (to-bytes solved)) "hashes" hashes
                                          "threads" threads "full_mem" (jbool full-mem))
                                     mined))
                           (chain-error (e) (return-from rpc-mine (err-resp (chain-error-text e))))))))))
               (ok-resp (obj "mined" (arr (nreverse mined)))))
          (sb-thread:release-mutex mine-lock))))))
