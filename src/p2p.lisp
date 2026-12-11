;;;; Scruple P2P (docs/p2p-protocol.md, mirroring the reference p2p.rs): framing,
;;;; the 13 message kinds, sessions, headers-first sync with global in-flight
;;;; dedup, out-of-order block buffering, block relay, keepalive, address gossip
;;;; replies and per-IP ban scoring.
;;;;
;;;; Peer management follows the reference too: listener with inbound slots and
;;;; eviction, address book with dial backoff, /16 (/32) outbound diversity, DNS
;;;; seeds with graduation, feeler probes, hairpin self-detection and peers.json.
;;;; Transaction frames are size/decode checked and otherwise ignored until the
;;;; mempool lands.
;;;;
;;;; Threads: one reader and one writer per session, one chain worker that runs
;;;; every chain-touching message in arrival order, a maintenance thread and an
;;;; accept thread. Readers answer PING themselves so long validation never
;;;; misses a keepalive.

(defpackage #:apothecary.p2p
  (:use #:cl #:apothecary.consensus #:apothecary.chain #:apothecary.store)
  (:export #:start-node #:stop-node #:node-chain #:node-store #:node-sessions #:node-peer-summary
           #:add-peer #:node-peer-infos #:node-ban-list #:node-dandelion-stem-pool-len
           #:node-params #:with-chain #:with-state #:node-stopping #:finish-block-dandelion
           #:resolve-all #:make-tcp-socket #:ip-loopback-p #:*log-stream* #:*log-level* #:save-peers #:node-known-addrs
           #:node-bans #:ban-score #:ban-reason #:ban-banned-at #:ban-expires-unix
           #:relay-tx #:relay-tx-bump #:broadcast-dsproof #:admit-tx #:admit-bump #:relay-block
           ;; addresses (for tests)
           #:parse-socket-addr #:socket-addr-string #:ip-string #:gossip-valid-p
           #:inferred-feeler-addr #:persisted-valid-p #:globally-routable-p #:subnet-key
           #:json-parse #:load-peers-file #:save-peers-file
           ;; codec (for tests)
           #:encode-hello #:decode-hello #:encode-get-headers #:decode-get-headers
           #:encode-headers #:decode-headers #:encode-peers #:decode-peers
           #:read-frame #:write-frame #:+msg-hello+ #:+msg-get-headers+ #:+msg-headers+
           #:+msg-get-block+ #:+msg-block+ #:+msg-tx-stem+ #:+msg-tx-fluff+ #:+msg-ping+
           #:+msg-pong+ #:+msg-get-peers+ #:+msg-peers+ #:+msg-tx-bump+ #:+msg-dsproof+))

(in-package #:apothecary.p2p)

;;; --- constants (p2p.rs) -------------------------------------------------------

(defconstant +msg-hello+ 1)
(defconstant +msg-get-headers+ 2)
(defconstant +msg-headers+ 3)
(defconstant +msg-get-block+ 4)
(defconstant +msg-block+ 5)
(defconstant +msg-tx-stem+ 6)
(defconstant +msg-tx-fluff+ 7)
(defconstant +msg-ping+ 8)
(defconstant +msg-pong+ 9)
(defconstant +msg-get-peers+ 10)
(defconstant +msg-peers+ 11)
(defconstant +msg-tx-bump+ 12)
(defconstant +msg-dsproof+ 13)

(defconstant +max-frame-len+ 1000128)
(defconstant +max-tx-size+ 100000)
(defconstant +max-tx-bump-len+ 116384)
(defconstant +max-dsproof-len+ 100128)
(defconstant +max-headers-per-msg+ 512)
(defconstant +max-locator-hashes+ 64)
(defconstant +max-peers-per-msg+ 64)
(defconstant +max-advertised-addr-len+ 128)
(defconstant +max-peers-recv-per-session+ 128)
(defconstant +max-known-addrs+ 1024)
(defconstant +max-outbound+ 8)
(defconstant +max-inflight-per-peer+ 16)
(defconstant +missing-scan-limit+ 256)
(defconstant +max-pending-blocks+ 256)
(defconstant +max-pending-bytes+ (* 64 1024 1024))
(defconstant +broadcast-block-max-behind+ 16)
(defconstant +ban-threshold+ 100)
(defconstant +ban-duration+ 3600)
(defconstant +connect-timeout+ 5)
(defconstant +feeler-timeout+ 3)
(defconstant +read-timeout+ 30)
(defconstant +write-timeout+ 15)
(defconstant +frame-timeout+ 60)
(defconstant +max-inbound+ 128)
(defconstant +seed-mode-max-inbound+ 256)
(defconstant +max-inbound-hard-limit+ 1024)
(defconstant +max-inbound-per-ip+ 4)
(defconstant +max-connecting-addrs+ 16)
(defconstant +max-probing-addrs+ 32)
(defconstant +max-feeler-queue+ 256)
(defconstant +max-persisted-peers+ 256)
(defconstant +max-ip-scores+ 16384)
(defconstant +max-banned-ips+ 16384)
(defconstant +dns-seed-startup-delay+ 12)
(defconstant +dns-seed-retry-interval+ 30)
(defconstant +min-non-seed-peers-for-delay+ 4)
(defconstant +min-non-seed-outbound+ 4)
(defconstant +seed-bootstrap-min-age+ 20)
(defconstant +seed-mode-peer-ttl+ 45)
(defconstant +seed-mode-sync-grace+ 15)
(defconstant +normal-inbound-evict-min-age+ 300)
(defconstant +peers-save-interval+ 60)
(defconstant +mempool-maint-interval+ 300)
(defconstant +ping-interval+ 30)
(defconstant +ping-timeout+ 30)
(defconstant +inflight-timeout+ 15)
(defconstant +sync-interval+ 15)
(defconstant +peers-poll-interval+ 30)
(defconstant +maintenance-interval+ 5)
(defconstant +rate-window+ 10)
(defconstant +send-queue-cap+ 64)
(defconstant +backpressure-frames+ 32)
(defconstant +max-queued-bytes+ (* 8 1024 1024))

;;; scores
(defconstant +score-pre-hello+ 25)
(defconstant +score-unknown-kind+ 50)
(defconstant +score-malformed+ 50)
(defconstant +score-invalid+ 100)

;;; --- logging ----------------------------------------------------------------

(defvar *log-stream* *error-output*)
(defvar *log-level* 1 "0 errors, 1 info, 2 debug")
(defvar *log-lock* (sb-thread:make-mutex :name "p2p log"))

(defun log-at (level fmt &rest args)
  (when (<= level *log-level*)
    (sb-thread:with-mutex (*log-lock*)
      (multiple-value-bind (s m h) (decode-universal-time (get-universal-time))
        (format *log-stream* "~2,'0d:~2,'0d:~2,'0d p2p ~?~%" h m s fmt args))
      (finish-output *log-stream*))))

(defun now () (/ (get-internal-real-time) internal-time-units-per-second))

(defvar *dial-random* (make-random-state t) "thread_rng stand-in: nonces, shuffles, dial tie-breaks.")

;;; --- payload codecs (p2p.rs encode_*/decode_*) ------------------------------

(defun octets (n) (make-array n :element-type '(unsigned-byte 8)))

(defun u16le (v) (let ((o (octets 2))) (setf (aref o 0) (ldb (byte 8 0) v) (aref o 1) (ldb (byte 8 8) v)) o))
(defun get-u16le (b i) (logior (aref b i) (ash (aref b (1+ i)) 8)))
(defun u64le (v) (let ((o (octets 8))) (dotimes (i 8 o) (setf (aref o i) (ldb (byte 8 (* 8 i)) v)))))
(defun get-u64le (b i) (loop for k below 8 sum (ash (aref b (+ i k)) (* 8 k))))

(defun concat (&rest parts)
  (let ((out (octets (reduce #'+ parts :key #'length))) (i 0))
    (dolist (p parts out) (replace out p :start1 i) (incf i (length p)))))

(defun utf8 (s) (sb-ext:string-to-octets s :external-format :utf-8))

(defun encode-hello (height tip addr)
  (let ((ab (utf8 addr)))
    (when (> (length ab) +max-advertised-addr-len+) (setf ab (subseq ab 0 +max-advertised-addr-len+)))
    (concat (u64le height) tip (u16le (length ab)) ab)))

(defun decode-hello (p)
  "(values height tip addr) or NIL."
  (when (>= (length p) 42)
    (let ((n (get-u16le p 40)))
      (when (and (<= n +max-advertised-addr-len+) (= (length p) (+ 42 n)))
        (let ((addr (handler-case (sb-ext:octets-to-string p :start 42 :external-format :utf-8)
                      (error () nil))))
          (when addr (values (get-u64le p 0) (subseq p 8 40) addr)))))))

(defun encode-get-headers (locator)
  (let ((loc (subseq locator 0 (min (length locator) +max-locator-hashes+))))
    (apply #'concat (u16le (length loc)) loc)))

(defun decode-get-headers (p)
  (when (>= (length p) 2)
    (let ((n (get-u16le p 0)))
      (when (and (<= n +max-locator-hashes+) (= (length p) (+ 2 (* 32 n))))
        (loop for i below n collect (subseq p (+ 2 (* 32 i)) (+ 34 (* 32 i))))))))

(defun encode-headers (headers)
  (apply #'concat (u16le (length headers)) (mapcar #'to-bytes headers)))

(defun decode-headers (p)
  "List of headers, or :malformed."
  (or (when (>= (length p) 2)
        (let ((n (get-u16le p 0)))
          (when (and (<= n +max-headers-per-msg+) (= (length p) (+ 2 (* +header-len+ n))))
            (handler-case
                (loop for i below n
                      collect (header-from-bytes (subseq p (+ 2 (* +header-len+ i)) (+ 2 (* +header-len+ (1+ i))))))
              (wire-error () nil)))))
      (if (and (>= (length p) 2) (zerop (get-u16le p 0)) (= (length p) 2)) nil :malformed)))

(defun encode-peers (addrs)
  (let ((bs (loop for a in addrs
                  for b = (utf8 a)
                  when (<= 1 (length b) +max-advertised-addr-len+) collect b into out
                  finally (return (subseq out 0 (min (length out) +max-peers-per-msg+))))))
    (apply #'concat (u16le (length bs)) (loop for b in bs collect (u16le (length b)) collect b))))

(defun decode-peers (p)
  "List of address strings, or :malformed."
  (progn
    (unless (>= (length p) 2) (return-from decode-peers :malformed))
    (let ((n (get-u16le p 0)) (i 2) (out '()))
      (when (> n +max-peers-per-msg+) (return-from decode-peers :malformed))
      (dotimes (k n)
        (unless (<= (+ i 2) (length p)) (return-from decode-peers :malformed))
        (let ((len (get-u16le p i)))
          (incf i 2)
          (unless (and (<= 1 len +max-advertised-addr-len+) (<= (+ i len) (length p))) (return-from decode-peers :malformed))
          (let ((s (handler-case (sb-ext:octets-to-string p :start i :end (+ i len) :external-format :utf-8)
                     (error () (return-from decode-peers :malformed)))))
            (push s out))
          (incf i len)))
      (if (= i (length p)) (nreverse out) :malformed))))

;;; --- framing ----------------------------------------------------------------

(define-condition frame-error (error) ((kind :initarg :kind :reader frame-error-kind)))

(defun read-fully (stream buf)
  (let ((n (read-sequence buf stream)))
    (unless (= n (length buf)) (error 'end-of-file :stream stream))
    buf))

(defun read-frame (stream magic)
  "(values kind payload). Signals FRAME-ERROR :bad-magic / :oversized, or END-OF-FILE."
  (let ((hdr (read-fully stream (octets 9))))
    (unless (equalp (subseq hdr 0 4) magic) (error 'frame-error :kind :bad-magic))
    (let ((len (loop for i below 4 sum (ash (aref hdr (+ 5 i)) (* 8 i)))))
      (when (> len +max-frame-len+) (error 'frame-error :kind :oversized))
      (values (aref hdr 4) (if (zerop len) (octets 0) (read-fully stream (octets len)))))))

(defun write-frame (stream magic kind payload)
  (let ((hdr (octets 9)) (len (length payload)))
    (replace hdr magic)
    (setf (aref hdr 4) kind)
    (dotimes (i 4) (setf (aref hdr (+ 5 i)) (ldb (byte 8 (* 8 i)) len)))
    (write-sequence hdr stream)
    (when (plusp len) (write-sequence payload stream))
    (finish-output stream)))

;;; --- IP addresses with std::net semantics ----------------------------------------
;;; IPs are octet vectors of length 4 or 16. Parsing, Display and the classification
;;; predicates follow Rust's std::net, since peer selection and gossip filtering in
;;; the reference depend on exactly those rules.

(defun ascii-digit-p (c) (char<= #\0 c #\9))

(defun hex-val (c)
  (cond ((char<= #\0 c #\9) (- (char-code c) 48))
        ((char<= #\a c #\f) (- (char-code c) 87))
        ((char<= #\A c #\F) (- (char-code c) 55))))

(defun parse-dec (s start end &optional max-digits zero-prefix-ok)
  (let ((n (- end start)))
    (when (and (plusp n) (or (null max-digits) (<= n max-digits))
               (loop for i from start below end always (ascii-digit-p (char s i)))
               (or zero-prefix-ok (= n 1) (char/= (char s start) #\0)))
      (parse-integer s :start start :end end))))

(defun parse-ipv4 (s &optional (start 0) (end (length s)))
  (let ((v (octets 4)) (pos start))
    (dotimes (k 4 v)
      (let ((dot (if (< k 3) (position #\. s :start pos :end end) end)))
        (unless dot (return nil))
        (let ((n (parse-dec s pos dot 3 nil)))
          (unless (and n (<= n 255)) (return nil))
          (setf (aref v k) n pos (1+ dot)))))))

(defun parse-ipv6-groups (s start end limit)
  "Colon-separated 16-bit groups of S[START,END), the last possibly a dotted IPv4.
List of group values, or :ERROR."
  (if (= start end)
      '()
      (let ((out '()) (pos start))
        (loop
          (let* ((colon (position #\: s :start pos :end end))
                 (seg-end (or colon end)))
            (if (and (null colon) (position #\. s :start pos :end end))
                (let ((v4 (parse-ipv4 s pos end)))
                  (unless v4 (return :error))
                  (push (logior (ash (aref v4 0) 8) (aref v4 1)) out)
                  (push (logior (ash (aref v4 2) 8) (aref v4 3)) out)
                  (return (if (<= (length out) limit) (nreverse out) :error)))
                (let ((n (- seg-end pos)) (val 0))
                  (unless (<= 1 n 4) (return :error))
                  (loop for i from pos below seg-end
                        for h = (hex-val (char s i))
                        do (unless h (return-from parse-ipv6-groups :error))
                           (setf val (+ (* val 16) h)))
                  (push val out)))
            (when (> (length out) limit) (return :error))
            (if colon (setf pos (1+ colon)) (return (nreverse out))))))))

(defun parse-ipv6 (s &optional (start 0) (end (length s)))
  (flet ((pack (groups)
           (let ((v (octets 16)))
             (loop for g in groups for i from 0
                   do (setf (aref v (* 2 i)) (ash g -8) (aref v (1+ (* 2 i))) (logand g 255)))
             v)))
    (let ((dc (search "::" s :start2 start :end2 end)))
      (if (null dc)
          (let ((g (parse-ipv6-groups s start end 8)))
            (when (and (listp g) (= (length g) 8)) (pack g)))
          (unless (search "::" s :start2 (1+ dc) :end2 end)
            (let ((head (unless (position #\. s :start start :end dc) ; no IPv4 before "::"
                          (parse-ipv6-groups s start dc 7))))
              (when (and (listp head) (or head (= start dc)))
                (let ((tail (parse-ipv6-groups s (+ dc 2) end (- 7 (length head)))))
                  (when (listp tail)
                    (pack (append head (make-list (- 8 (length head) (length tail)) :initial-element 0)
                                  tail)))))))))))

(defun parse-socket-addr (s)
  "Rust SocketAddr::from_str: \"a.b.c.d:port\" or \"[v6]:port\". (values ip port) or NIL."
  (let ((n (length s)))
    (if (and (plusp n) (char= (char s 0) #\[))
        (let ((close (position #\] s)))
          (when (and close (< (1+ close) n) (char= (char s (1+ close)) #\:))
            (let* ((pct (position #\% s :end close))
                   (ip (parse-ipv6 s 1 (or pct close)))
                   (port (parse-dec s (+ close 2) n nil t)))
              (when (and ip port (<= port 65535)
                         (or (null pct) (let ((z (parse-dec s (1+ pct) close nil t))) (and z (< z (expt 2 32))))))
                (values ip port)))))
        (let ((colon (position #\: s)))
          (when colon
            (let ((ip (parse-ipv4 s 0 colon)) (port (parse-dec s (1+ colon) n nil t)))
              (when (and ip port (<= port 65535)) (values ip port))))))))

(defun ipv4-mapped (ip)
  (when (and (= (length ip) 16) (every #'zerop (subseq ip 0 10)) (= (aref ip 10) 255) (= (aref ip 11) 255))
    (subseq ip 12 16)))

(defun canonical-ip (ip) (or (ipv4-mapped ip) ip))

(defun ip-string (ip)
  "Rust IpAddr Display."
  (if (= (length ip) 4)
      (format nil "~{~d~^.~}" (coerce ip 'list))
      (let ((m (ipv4-mapped ip)))
        (if m
            (format nil "::ffff:~a" (ip-string m))
            (let ((g (loop for i below 8 collect (logior (ash (aref ip (* 2 i)) 8) (aref ip (1+ (* 2 i))))))
                  (best nil) (best-len 1) (i 0))
              (loop while (< i 8)
                    do (if (zerop (nth i g))
                           (let ((j i))
                             (loop while (and (< j 8) (zerop (nth j g))) do (incf j))
                             (when (> (- j i) best-len) (setf best i best-len (- j i)))
                             (setf i j))
                           (incf i)))
              (flet ((hexs (l) (format nil "~(~{~x~^:~}~)" l)))
                (if best
                    (format nil "~a::~a" (hexs (subseq g 0 best)) (hexs (subseq g (+ best best-len))))
                    (hexs g))))))))

(defun socket-addr-string (ip port)
  (if (= (length ip) 4) (format nil "~a:~d" (ip-string ip) port) (format nil "[~a]:~d" (ip-string ip) port)))

(defun ip-key (ip) (ip-string (canonical-ip ip)))

(defun ip-unspecified-p (ip) (every #'zerop ip))
(defun ip-multicast-p (ip) (if (= (length ip) 4) (<= 224 (aref ip 0) 239) (= (aref ip 0) #xff)))
(defun ip-loopback-p (ip)
  (let ((ip (canonical-ip ip)))
    (if (= (length ip) 4) (= (aref ip 0) 127)
        (and (every #'zerop (subseq ip 0 15)) (= (aref ip 15) 1)))))

(defun globally-routable-p (ip)
  "p2p.rs is_globally_routable_ip."
  (let ((v4 (if (= (length ip) 4) ip (ipv4-mapped ip))))
    (if v4
        (let ((a (aref v4 0)) (b (aref v4 1)))
          (not (or (= a 127) (= a 10) (and (= a 172) (<= 16 b 31)) (and (= a 192) (= b 168))
                   (and (= a 169) (= b 254)) (ip-unspecified-p v4) (<= 224 a 239)
                   (every (lambda (x) (= x 255)) v4) (= a 0)
                   (and (= a 100) (= (logand b #xc0) 64)) (and (= a 198) (<= 18 b 19)) (>= a 240))))
        (let ((seg (loop for i below 8 collect (logior (ash (aref ip (* 2 i)) 8) (aref ip (1+ (* 2 i)))))))
          (not (or (ip-loopback-p ip) (ip-unspecified-p ip) (ip-multicast-p ip)
                   (= (logand (first seg) #xfe00) #xfc00)
                   (= (logand (first seg) #xffc0) #xfe80) (= (logand (first seg) #xffc0) #xfec0)
                   (and (= (first seg) #x100) (every #'zerop (subseq seg 1 4)))
                   (and (= (first seg) #x2001) (= (second seg) 2) (zerop (third seg)))
                   (and (every #'zerop (subseq seg 0 4)) (= (nth 4 seg) #xffff) (zerop (nth 5 seg)))
                   (and (= (first seg) #x64) (= (second seg) #xff9b) (= (third seg) 1))))))))

(defun subnet-key (ip)
  "/16 for IPv4 (and IPv4-mapped), /32 for native IPv6; NIL for loopback."
  (let ((v4 (if (= (length ip) 4) ip (ipv4-mapped ip))))
    (cond (v4 (unless (= (aref v4 0) 127) (list :v4 (aref v4 0) (aref v4 1))))
          ((ip-loopback-p ip) nil)
          (t (list :v6 (aref ip 0) (aref ip 1) (aref ip 2) (aref ip 3))))))

(defun utf8-length (s) (length (utf8 s)))

(defun addr-shape-ok-p (addr)
  "The string screen shared by the gossip, feeler and persistence validators."
  (and (plusp (length addr)) (<= (utf8-length addr) +max-advertised-addr-len+)
       (notany (lambda (c) (or (sb-unicode:whitespace-p c) (< (char-code c) 32) (= (char-code c) 127))) addr)
       (not (search "://" addr)) (not (find #\/ addr))))

(defun parse-u16-str (s start end)
  "Rust u16::from_str: decimal digits with an optional leading '+'."
  (when (and (< start end) (char= (char s start) #\+)) (incf start))
  (let ((n (parse-dec s start end nil t))) (and n (<= n 65535) n)))

(defun hostname-chars-p (s start end)
  (loop for i from start below end
        always (let ((c (char s i))) (or (char<= #\a c #\z) (char<= #\A c #\Z) (ascii-digit-p c) (char= c #\.) (char= c #\-)))))

(defun gossip-valid-p (addr remote-ip)
  "p2p.rs is_valid_gossip_addr."
  (and (addr-shape-ok-p addr)
       (multiple-value-bind (ip port) (parse-socket-addr addr)
         (and ip (>= port 1024) (not (ip-unspecified-p ip)) (not (ip-multicast-p ip))
              (or (ip-loopback-p remote-ip) (globally-routable-p ip))))))

(defun inferred-feeler-addr (addr remote-ip)
  "p2p.rs inferred_feeler_addr: (values ip port) of remote_ip:advertised_port, or NIL."
  (let ((rip (canonical-ip remote-ip)))
    (when (addr-shape-ok-p addr)
      (multiple-value-bind (ip port) (parse-socket-addr addr)
        (if ip
            (cond ((or (< port 1024) (ip-multicast-p ip)) nil)
                  ((ip-unspecified-p ip)
                   (when (or (globally-routable-p rip) (ip-loopback-p rip)) (values rip port)))
                  ((and (not (ip-loopback-p ip)) (globally-routable-p rip)) (values rip port)))
            (when (globally-routable-p rip)
              (let ((colon (position #\: addr :from-end t)))
                (when (and colon (plusp colon) (not (find #\: addr :end colon)) (hostname-chars-p addr 0 colon))
                  (let ((p (parse-u16-str addr (1+ colon) (length addr))))
                    (when (and p (>= p 1024)) (values rip p)))))))))))

(defun persisted-valid-p (addr)
  "p2p.rs is_valid_persisted_peer_addr."
  (and (addr-shape-ok-p addr)
       (multiple-value-bind (ip port) (parse-socket-addr addr)
         (if ip
             (and (/= port 0) (not (ip-unspecified-p ip)) (not (ip-multicast-p ip)))
             (let ((colon (position #\: addr :from-end t)))
               (and colon (plusp colon) (not (find #\: addr :end colon))
                    (let ((p (parse-u16-str addr (1+ colon) (length addr))))
                      (and p (/= p 0)))
                    (hostname-chars-p addr 0 colon)))))))

;;; --- minimal JSON (peers.json) ------------------------------------------------

(defun json-parse (s)
  "Objects -> (:obj (key . val)...), arrays -> (:arr ...), strings, integers,
:float, T/:false/:null. Signals ERROR on malformed input or duplicate keys."
  (let ((i 0) (n (length s)))
    (labels ((fail () (error "malformed JSON at ~d" i))
             (peek () (if (< i n) (char s i) (fail)))
             (ws () (loop while (and (< i n) (member (char s i) '(#\Space #\Tab #\Newline #\Return))) do (incf i)))
             (lit (w) (when (and (<= (+ i (length w)) n) (string= w s :start2 i :end2 (+ i (length w))))
                        (incf i (length w)) t))
             (val ()
               (ws)
               (let ((c (peek)))
                 (cond ((char= c #\{) (incf i) (obj))
                       ((char= c #\[) (incf i) (arr))
                       ((char= c #\") (incf i) (str))
                       ((or (char= c #\-) (ascii-digit-p c)) (num))
                       ((lit "true") t) ((lit "false") :false) ((lit "null") :null)
                       (t (fail)))))
             (obj ()
               (ws)
               (if (char= (peek) #\}) (progn (incf i) (list :obj))
                   (let ((out '()))
                     (loop (ws) (unless (char= (peek) #\") (fail)) (incf i)
                           (let ((k (str)))
                             (when (assoc k out :test #'string=) (fail))
                             (ws) (unless (char= (peek) #\:) (fail)) (incf i)
                             (push (cons k (val)) out))
                           (ws)
                           (case (peek)
                             (#\, (incf i))
                             (#\} (incf i) (return (cons :obj (nreverse out))))
                             (t (fail)))))))
             (arr ()
               (ws)
               (if (char= (peek) #\]) (progn (incf i) (list :arr))
                   (let ((out '()))
                     (loop (push (val) out) (ws)
                           (case (peek)
                             (#\, (incf i))
                             (#\] (incf i) (return (cons :arr (nreverse out))))
                             (t (fail)))))))
             (hex4 () (let ((v 0)) (dotimes (k 4 v) (let ((h (hex-val (peek)))) (unless h (fail)) (setf v (+ (* v 16) h)) (incf i)))))
             (str ()
               (with-output-to-string (o)
                 (loop (let ((c (peek)))
                         (incf i)
                         (cond ((char= c #\") (return))
                               ((< (char-code c) 32) (fail))
                               ((char= c #\\)
                                (let ((e (peek)))
                                  (incf i)
                                  (case e
                                    (#\" (write-char #\" o)) (#\\ (write-char #\\ o)) (#\/ (write-char #\/ o))
                                    (#\b (write-char (code-char 8) o)) (#\f (write-char (code-char 12) o))
                                    (#\n (write-char (code-char 10) o)) (#\r (write-char (code-char 13) o))
                                    (#\t (write-char (code-char 9) o))
                                    (#\u (let ((u (hex4)))
                                           (cond ((<= #xd800 u #xdbff)
                                                  (unless (lit "\\u") (fail))
                                                  (let ((lo (hex4)))
                                                    (unless (<= #xdc00 lo #xdfff) (fail))
                                                    (write-char (code-char (+ #x10000 (ash (- u #xd800) 10) (- lo #xdc00))) o)))
                                                 ((<= #xdc00 u #xdfff) (fail))
                                                 (t (write-char (code-char u) o)))))
                                    (t (fail)))))
                               (t (write-char c o)))))))
             (num ()
               (let ((st i) (float nil))
                 (lit "-")
                 (cond ((lit "0"))
                       ((and (< i n) (char<= #\1 (char s i) #\9)) (loop while (and (< i n) (ascii-digit-p (char s i))) do (incf i)))
                       (t (fail)))
                 (when (lit ".")
                   (setf float t)
                   (unless (and (< i n) (ascii-digit-p (char s i))) (fail))
                   (loop while (and (< i n) (ascii-digit-p (char s i))) do (incf i)))
                 (when (or (lit "e") (lit "E"))
                   (setf float t)
                   (or (lit "+") (lit "-"))
                   (unless (and (< i n) (ascii-digit-p (char s i))) (fail))
                   (loop while (and (< i n) (ascii-digit-p (char s i))) do (incf i)))
                 (if float :float (parse-integer s :start st :end i)))))
      (prog1 (val) (ws) (unless (= i n) (fail))))))

(defun json-string-list-p (v)
  (and (consp v) (eq (car v) :arr) (every #'stringp (cdr v))))

(defun load-peers-file (path)
  "p2p.rs load_peers_file: {\"version\":u32,\"peers\":[..]} or a plain array; up to 256
unique entries that pass persisted-valid-p."
  (let* ((text (with-open-file (in path :external-format :utf-8) ; signals on invalid UTF-8
                 (let ((s (make-string (file-length in))))
                   (subseq s 0 (read-sequence s in)))))
         (j (json-parse text))
         (list (cond ((and (consp j) (eq (car j) :obj)
                           (let ((v (cdr (assoc "version" (cdr j) :test #'string=)))
                                 (p (cdr (assoc "peers" (cdr j) :test #'string=))))
                             (and (integerp v) (<= 0 v #xffffffff) (json-string-list-p p))))
                      (cddr (assoc "peers" (cdr j) :test #'string=)))
                     ((json-string-list-p j) (cdr j))
                     (t (error "data did not match any variant of untagged enum PersistedPeersFile")))))
    (let ((out '()) (seen (make-hash-table :test 'equal)))
      (dolist (raw list (nreverse out))
        (let ((a (string-trim '(#\Space #\Tab #\Newline #\Return) raw)))
          (when (and (persisted-valid-p a) (not (gethash a seen)))
            (setf (gethash a seen) t)
            (push a out)
            (when (>= (length out) +max-persisted-peers+) (return (nreverse out)))))))))

(defun json-escape (s)
  (with-output-to-string (o)
    (loop for c across s
          do (case c
               (#\" (write-string "\\\"" o)) (#\\ (write-string "\\\\" o))
               (t (if (< (char-code c) 32) (format o "\\u~4,'0x" (char-code c)) (write-char c o)))))))

(defun save-peers-file (path peers)
  "serde_json::to_vec_pretty + newline, via a 0600 temp file, fsync and rename."
  (let* ((peers (subseq peers 0 (min (length peers) +max-persisted-peers+)))
         (json (with-output-to-string (o)
                 (format o "{~%  \"version\": 1,~%  \"peers\": ")
                 (if (null peers)
                     (write-string "[]" o)
                     (progn (format o "[~%")
                            (loop for (p . more) on peers
                                  do (format o "    \"~a\"~:[~;,~]~%" (json-escape p) more))
                            (write-string "  ]" o)))
                 (format o "~%}~%")))
         (dir (directory-namestring path))
         (suffix (format nil "~(~{~2,'0x~}~)" (coerce (natrium:random-bytes 8) 'list)))
         (tmp (concatenate 'string dir "." (file-namestring path) ".tmp." suffix)))
    (ensure-directories-exist path)
    (let ((fd (sb-posix:open tmp (logior sb-posix:o-wronly sb-posix:o-creat sb-posix:o-excl) #o600)))
      (handler-case
          (let ((bytes (utf8 json)))
            (sb-sys:with-pinned-objects (bytes)
              (let ((off 0))
                (loop while (< off (length bytes))
                      do (incf off (sb-posix:write fd (sb-sys:sap+ (sb-sys:vector-sap bytes) off)
                                                   (- (length bytes) off))))))
            (sb-posix:fsync fd)
            (sb-posix:close fd))
        (error (e) (ignore-errors (sb-posix:close fd)) (ignore-errors (delete-file tmp)) (error e))))
    (handler-case (sb-posix:rename tmp (namestring path))
      (error (e) (ignore-errors (delete-file tmp)) (error e)))
    (length peers)))

;;; --- Dandelion++ state (p2p.rs 907-1001) -----------------------------------------

(defconstant +dandelion-epoch+ 600)
(defconstant +dandelion-embargo+ 20)
(defparameter *stem-probability* 0.85d0)
(defconstant +max-stem-pool+ 1024)
(defconstant +max-fluffed+ 8192)

(defclass dandelion ()
  ((epoch-started :initform (now) :accessor dl-epoch-started)
   (relay-peer :initform nil :accessor dl-relay-peer)                         ; session id
   (per-sender :initform (make-hash-table) :reader dl-per-sender)             ; sender id -> session id
   (stem-pool :initform (make-hash-table :test 'equalp) :reader dl-stem-pool) ; txid -> (tx . deadline)
   (fluffed :initform (make-hash-table :test 'equalp) :reader dl-fluffed)
   (fluffed-order :initform '() :accessor dl-fluffed-order)                   ; newest first
   (fluffed-count :initform 0 :accessor dl-fluffed-count)))

(defun dl-mark-fluffed (d txid)
  (remhash txid (dl-stem-pool d))
  (unless (gethash txid (dl-fluffed d))
    (setf (gethash txid (dl-fluffed d)) t)
    (push txid (dl-fluffed-order d))
    (incf (dl-fluffed-count d))
    (when (> (dl-fluffed-count d) +max-fluffed+)
      (let ((oldest (car (last (dl-fluffed-order d)))))
        (setf (dl-fluffed-order d) (butlast (dl-fluffed-order d)))
        (decf (dl-fluffed-count d))
        (remhash oldest (dl-fluffed d))))))

(defun dl-unmark-fluffed (d txid)
  (when (remhash txid (dl-fluffed d))
    (setf (dl-fluffed-order d) (remove txid (dl-fluffed-order d) :test #'equalp))
    (decf (dl-fluffed-count d))))

;;; --- node and session state -------------------------------------------------

(defclass known-addr ()
  ((seed-p :initarg :seed-p :initform nil :accessor ka-seed-p)          ; explicit --peer / add_peer
   (dns-seed-p :initarg :dns-seed-p :initform nil :accessor ka-dns-seed-p)
   (failures :initform 0 :accessor ka-failures)
   (next-retry :initform (now) :accessor ka-next-retry)
   (last-added :initform (now) :accessor ka-last-added)))

(defclass ban ()
  ((score :initarg :score :reader ban-score)
   (reason :initarg :reason :reader ban-reason)
   (banned-at :initarg :banned-at :reader ban-banned-at)      ; unix seconds
   (expires-unix :initarg :expires-unix :reader ban-expires-unix)
   (expires-at :initarg :expires-at :reader ban-expires-at))) ; (now) scale

(defclass node ()
  ((params :initarg :params :reader node-params)
   (store :initarg :store :reader node-store)
   (chain-lock :initform (sb-thread:make-mutex :name "chain") :reader node-chain-lock)
   (lock :initform (sb-thread:make-mutex :name "p2p state") :reader node-lock)
   (sessions :initform '() :accessor node-sessions)
   (next-id :initform 0 :accessor node-next-id)
   (work :initform (sb-concurrency:make-mailbox :name "chain work") :reader node-work)
   ;; listening and identity
   (listen-addr :initarg :listen-addr :initform nil :reader node-listen-addr)
   (effective-listen-addr :initform nil :accessor node-effective-listen-addr)
   (external-addr :initarg :external-addr :initform nil :accessor node-external-addr)
   (external-sock-addrs :initform '() :accessor node-external-sock-addrs) ; ((ip . port) ...)
   (bound-addr :initform nil :accessor node-bound-addr)                   ; (ip . port)
   (listener :initform nil :accessor node-listener)
   (max-inbound :initarg :max-inbound :reader node-max-inbound)
   (no-announce :initarg :no-announce :reader node-no-announce)
   (seed-mode :initarg :seed-mode :initform nil :reader node-seed-mode)
   ;; address book
   (known-addrs :initform (make-hash-table :test 'equal) :reader node-known-addrs)
   (seed-addrs :initform '() :accessor node-seed-addrs)
   (explicit-peers :initform (make-hash-table :test 'equal) :reader node-explicit-peers)
   (explicit-peer-ips :initform (make-hash-table :test 'equal) :reader node-explicit-peer-ips)
   (dns-seeds :initarg :dns-seeds :initform '() :accessor node-dns-seeds)
   (dns-seed-addrs :initform (make-hash-table :test 'equal) :reader node-dns-seed-addrs)
   (dns-seed-ips :initform (make-hash-table :test 'equal) :reader node-dns-seed-ips)
   (dns-resolving :initform nil :accessor node-dns-resolving)
   (peers-file :initarg :peers-file :initform nil :reader node-peers-file)
   (connecting :initform (make-hash-table :test 'equal) :reader node-connecting)
   (probing :initform (make-hash-table :test 'equal) :reader node-probing)
   (feeler-queue :initform '() :accessor node-feeler-queue)
   (feeler-queued :initform (make-hash-table :test 'equal) :reader node-feeler-queued)
   ;; policing
   (scores :initform (make-hash-table :test 'equal) :reader node-scores)  ; ip-key -> (score . touched)
   (bans :initform (make-hash-table :test 'equal) :reader node-bans)      ; ip-key -> ban
   ;; sync
   (pending-blocks :initform (make-hash-table :test 'equalp) :reader node-pending) ; hash -> (block height ip bytes)
   (pending-bytes :initform 0 :accessor node-pending-bytes)
   (dandelion :initform (make-instance 'dandelion) :reader node-dandelion)
   (stopping :initform nil :accessor node-stopping)
   (threads :initform '() :accessor node-threads)))

(defmacro with-chain ((node) &body body)
  `(sb-thread:with-recursive-lock ((node-chain-lock ,node)) ,@body))

(defmacro with-state ((node) &body body)
  `(sb-thread:with-recursive-lock ((node-lock ,node)) ,@body))

(defun node-chain (node) (store-chain (node-store node)))
(defun magic (node) (network-p2p-magic (node-params node)))

(defclass session ()
  ((id :initarg :id :reader session-id)
   (node :initarg :node :reader session-node)
   (socket :initarg :socket :reader session-socket)
   (in :initarg :in :reader session-in)
   (out-stream :initarg :out-stream :reader session-out-stream)
   (direction :initarg :direction :reader session-direction)
   (remote-ip :initarg :remote-ip :reader session-remote-ip)      ; octets, as the socket reports it
   (remote-port :initarg :remote-port :reader session-remote-port)
   (ip :initarg :ip :reader session-ip)                            ; canonical ip key string
   (dial-addr :initarg :dial-addr :initform nil :reader session-dial-addr)
   (dns-seed-p :initarg :dns-seed-p :initform nil :reader session-dns-seed-p)
   (out :initform (sb-concurrency:make-mailbox :name "send") :reader session-out)
   (queued :initform 0 :accessor session-queued)
   (queued-bytes :initform 0 :accessor session-queued-bytes)
   (queue-lock :initform (sb-thread:make-mutex :name "send queue") :reader session-queue-lock)
   (hello-p :initform nil :accessor session-hello-p)
   (best-height :initform 0 :accessor session-best-height)
   (best-hash :initform nil :accessor session-best-hash)
   (advertised :initform nil :accessor session-advertised)
   (inflight :initform (make-hash-table :test 'equalp) :reader session-inflight) ; hash -> time
   (pending-ping :initform nil :accessor session-pending-ping)                   ; (nonce . time)
   (rtt :initform nil :accessor session-rtt)
   (connected-at :initform (now) :reader session-connected-at)
   (last-seen :initform (now) :accessor session-last-seen)
   (peers-received :initform 0 :accessor session-peers-received)
   (served-peers :initform nil :accessor session-served-peers)
   (last-sync-served :initform nil :accessor session-last-sync-served)
   (windows :initform (make-hash-table) :reader session-windows)                ; kind -> (start . count)
   (closed :initform nil :accessor session-closed)))

(defun outbound-p (s) (eq (session-direction s) :outbound))
(defun inbound-p (s) (eq (session-direction s) :inbound))
(defun session-remote-addr (s) (socket-addr-string (session-remote-ip s) (session-remote-port s)))

(defun live-sessions (node)
  (with-state (node) (remove-if #'session-closed (node-sessions node))))

(defun outbound-count (node) (count-if #'outbound-p (live-sessions node)))
(defun inbound-count (node) (count-if #'inbound-p (live-sessions node)))
(defun non-seed-outbound-count (node)
  (count-if (lambda (s) (and (outbound-p s) (not (session-dns-seed-p s)))) (live-sessions node)))

;;; --- sending ----------------------------------------------------------------

(defun control-kind-p (kind) (member kind (list +msg-hello+ +msg-ping+ +msg-pong+)))

(defun has-capacity-p (s len)
  (sb-thread:with-mutex ((session-queue-lock s))
    (and (< (session-queued s) +backpressure-frames+)
         (<= (+ (session-queued-bytes s) len) +max-queued-bytes+))))

(defun send (s kind payload)
  "Queue a frame. Non-control frames respect the backpressure budgets; returns T if queued."
  (unless (session-closed s)
    (sb-thread:with-mutex ((session-queue-lock s))
      (when (or (>= (session-queued s) +send-queue-cap+)
                (and (not (control-kind-p kind))
                     (or (>= (session-queued s) +backpressure-frames+)
                         (> (+ (session-queued-bytes s) (length payload)) +max-queued-bytes+))))
        (return-from send nil))
      (incf (session-queued s))
      (incf (session-queued-bytes s) (length payload)))
    (sb-concurrency:send-message (session-out s) (cons kind payload))
    t))

(defun writer-loop (s)
  (let ((magic (magic (session-node s))))
    (handler-case
        (loop
          (let ((msg (sb-concurrency:receive-message (session-out s))))
            (when (eq msg :close) (return))
            (sb-thread:with-mutex ((session-queue-lock s))
              (decf (session-queued s))
              (decf (session-queued-bytes s) (length (cdr msg))))
            (when (node-stopping (session-node s)) (return))
            (write-frame (session-out-stream s) magic (car msg) (cdr msg))
            (log-at 2 "-> ~a ~a ~d B" (session-label s) (kind-name (car msg)) (length (cdr msg)))))
      (error (e) (log-at 2 "writer ~a: ~a" (session-label s) e)))
    (shutdown-socket (session-socket s))))

(defun session-label (s)
  (format nil "#~d ~a~a" (session-id s) (if (outbound-p s) "" "in ")
          (or (session-dial-addr s) (session-remote-addr s))))

(defun kind-name (k)
  (case k (1 "HELLO") (2 "GET_HEADERS") (3 "HEADERS") (4 "GET_BLOCK") (5 "BLOCK") (6 "TX_STEM")
        (7 "TX_FLUFF") (8 "PING") (9 "PONG") (10 "GET_PEERS") (11 "PEERS") (12 "TX_BUMP")
        (13 "DSPROOF") (t (format nil "KIND~d" k))))

(defun shutdown-socket (sock)
  "shutdown(Both) then close: the peer sees a FIN, never a reset or a goodbye frame."
  (ignore-errors (sb-bsd-sockets:socket-shutdown sock :direction :io))
  (ignore-errors (sb-bsd-sockets:socket-close sock)))

(defun close-session (s &key (note t))
  "Remove S, shut its socket, apply outbound retry policy and hand its missing bodies on."
  (let ((node (session-node s)) (was nil))
    (with-state (node)
      (unless (session-closed s)
        (setf (session-closed s) t was t)
        (setf (node-sessions node) (remove s (node-sessions node)))
        (when (and note (not (node-stopping node))) (note-outbound-disconnect node s))))
    (when was
      (ignore-errors (sb-bsd-sockets:socket-shutdown (session-socket s) :direction :io))
      (sb-concurrency:send-message (session-out s) :close)
      (log-at 1 "disconnected ~a" (session-label s))
      (unless (node-stopping node)
        (sb-concurrency:send-message (node-work node) (list :reassign))))))

;;; --- scoring and bans (p2p.rs 1058-1082, 2239-2313) ---------------------------

(defun prune-expired-bans (node)
  (with-state (node)
    (let ((tn (now)))
      (loop for ip being the hash-keys of (node-bans node) using (hash-value b)
            when (>= tn (ban-expires-at b))
              do (remhash ip (node-bans node)) (remhash ip (node-scores node))))))

(defun banned-key-p (node key)
  "Lazily expiring ban check on a canonical ip key."
  (with-state (node)
    (let ((b (gethash key (node-bans node))))
      (cond ((null b) nil)
            ((< (now) (ban-expires-at b)) t)
            (t (remhash key (node-bans node)) (remhash key (node-scores node)) nil)))))

(defun banned-ip-p (node ip) (banned-key-p node (ip-key ip)))

(defun record-misbehavior (node key delta reason)
  "Add DELTA to the IP's score; at 100 ban it for an hour and close its sessions. T if banned."
  (let ((victims '()) (banned nil) (score 0))
    (with-state (node)
      (banned-key-p node key)
      (let ((scores (node-scores node)) (bans (node-bans node)))
        (when (or (>= (hash-table-count bans) (floor (* +max-banned-ips+ 3) 4))
                  (>= (hash-table-count scores) +max-ip-scores+))
          (prune-expired-bans node))
        (when (and (not (gethash key scores)) (>= (hash-table-count scores) +max-ip-scores+))
          (let ((victim nil) (oldest nil))
            (flet ((scan (pred)
                     (maphash (lambda (k v) (when (and (funcall pred k) (or (null oldest) (< (cdr v) oldest)))
                                              (setf victim k oldest (cdr v))))
                              scores)))
              (scan (lambda (k) (not (gethash k bans))))
              (unless victim (scan (constantly t))))
            (when victim (remhash victim scores))))
        (let ((e (or (gethash key scores) (setf (gethash key scores) (cons 0 (now))))))
          (setf (car e) (min #xffffffff (+ (car e) delta)) (cdr e) (now) score (car e)))
        (when (>= score +ban-threshold+)
          (when (and (not (gethash key bans)) (>= (hash-table-count bans) +max-banned-ips+))
            (let ((victim nil))
              (maphash (lambda (k b) (when (or (null victim) (< (ban-expires-at b) (ban-expires-at (gethash victim bans))))
                                       (setf victim k)))
                       bans)
              (when victim (remhash victim bans))))
          (let ((unix (- (get-universal-time) #.(encode-universal-time 0 0 0 1 1 1970 0))))
            (setf (gethash key bans)
                  (make-instance 'ban :score score :reason reason :banned-at unix
                                      :expires-unix (+ unix +ban-duration+) :expires-at (+ (now) +ban-duration+))))
          (setf banned t
                victims (remove-if-not (lambda (s) (equal (session-ip s) key)) (node-sessions node))))))
    (log-at 1 "misbehaviour ~a +~d (~d): ~a" key delta score reason)
    (when banned
      (log-at 0 "banned IP ~a for ~ds (score=~d, reason=~a)" key +ban-duration+ score reason)
      (dolist (s victims) (close-session s :note nil)))
    banned))

(defun misbehave (s score reason) (record-misbehavior (session-node s) (session-ip s) score reason))

(defun rate-ok-p (s kind limit)
  (let* ((w (gethash kind (session-windows s)))
         (tnow (now)))
    (when (or (null w) (>= (- tnow (car w)) +rate-window+))
      (setf w (cons tnow 0) (gethash kind (session-windows s)) w))
    (when (< (cdr w) limit) (incf (cdr w)) t)))

;;; --- address book (p2p.rs 1100-1630) ----------------------------------------

(defun self-target-p (node addr &optional ip port)
  (unless ip (multiple-value-setq (ip port) (parse-socket-addr addr)))
  (or (equal addr (node-effective-listen-addr node))
      (and (node-external-addr node) (string-equal (node-external-addr node) addr))
      (and ip (find-if (lambda (e) (and (equalp (car e) ip) (eql (cdr e) port))) (node-external-sock-addrs node)))
      (let ((b (node-bound-addr node)))
        (and b ip (eql (cdr b) port)
             (or (equalp (car b) ip) (and (ip-unspecified-p (car b)) (ip-loopback-p ip)))))))

(defun already-connected-p (node addr &optional ip port)
  (unless ip (multiple-value-setq (ip port) (parse-socket-addr addr)))
  (some (lambda (s) (or (equal (session-dial-addr s) addr) (equal (session-advertised s) addr)
                        (and ip (equalp (session-remote-ip s) ip) (eql (session-remote-port s) port))))
        (live-sessions node)))

(defun explicit-peer-p (node addr ip)
  (or (and addr (gethash addr (node-explicit-peers node)))
      (and ip (gethash (ip-key ip) (node-explicit-peer-ips node)))))

(defun dns-seed-addr-p (node addr ip)
  (and (not (explicit-peer-p node addr ip))
       (or (and addr (gethash addr (node-dns-seed-addrs node)))
           (and ip (gethash (ip-key ip) (node-dns-seed-ips node))))))

(defun can-add-outbound-p (node addr ip)
  (and (< (outbound-count node) +max-outbound+)
       (or (explicit-peer-p node addr ip)
           (let ((sub (subnet-key ip)))
             (or (null sub)
                 (notany (lambda (s) (and (outbound-p s) (equal (subnet-key (session-remote-ip s)) sub)))
                         (live-sessions node)))))))

(defun add-known-addr (node addr seed-p &optional dns-seed-p)
  "T when ADDR is newly inserted (add_known_addr_with_flags)."
  (with-state (node)
    (when (or (zerop (length addr)) (> (utf8-length addr) +max-advertised-addr-len+) (self-target-p node addr))
      (return-from add-known-addr nil))
    (let* ((book (node-known-addrs node)) (e (gethash addr book)))
      (when e
        (cond (seed-p (setf (ka-seed-p e) t (ka-dns-seed-p e) nil))
              ((and dns-seed-p (not (ka-seed-p e))) (setf (ka-dns-seed-p e) t)))
        (return-from add-known-addr nil))
      (when (>= (hash-table-count book) +max-known-addrs+)
        (let ((victim nil) (ve nil))
          (maphash (lambda (k v)
                     (unless (ka-seed-p v)
                       (when (or (null ve) (> (ka-failures v) (ka-failures ve))
                                 (and (= (ka-failures v) (ka-failures ve)) (< (ka-last-added v) (ka-last-added ve))))
                         (setf victim k ve v))))
                   book)
          (if victim (remhash victim book) (return-from add-known-addr nil))))
      (setf (gethash addr book) (make-instance 'known-addr :seed-p seed-p :dns-seed-p (and dns-seed-p (not seed-p))))
      t)))

(defun apply-dial-backoff (e)
  (incf (ka-failures e))
  (setf (ka-next-retry e) (+ (now) (* 15 (ash 1 (min (ka-failures e) 5))))))

(defun record-dial-failure (node addr)
  (with-state (node)
    (let ((e (gethash addr (node-known-addrs node))))
      (when e
        (apply-dial-backoff e)
        (when (and (not (ka-seed-p e)) (>= (ka-failures e) 3))
          (remhash addr (node-known-addrs node)))))))

(defun record-dial-success (node addr)
  (with-state (node)
    (let ((e (gethash addr (node-known-addrs node))))
      (when e (setf (ka-failures e) 0 (ka-next-retry e) (now))))))

(defun note-outbound-disconnect (node s)
  (when (and (outbound-p s) (session-dial-addr s))
    (let ((e (gethash (session-dial-addr s) (node-known-addrs node))))
      (when e
        (cond ((not (session-hello-p s)) (apply-dial-backoff e))
              ((session-dns-seed-p s)
               (setf (ka-next-retry e) (max (ka-next-retry e) (+ (now) +seed-mode-peer-ttl+)))))))))

(defun select-dial-candidates (node)
  "p2p.rs select_dial_candidates: tiers explicit < community < DNS seed, then failures, then random."
  (with-state (node)
    (let ((deficit (- +max-outbound+ (outbound-count node))))
      (when (<= deficit 0) (return-from select-dial-candidates '()))
      (let ((allow-dns (< (non-seed-outbound-count node) +min-non-seed-outbound+))
            (occupied (make-hash-table :test 'equal))
            (tn (now)) (cands '()) (selected '()))
        (dolist (s (live-sessions node))
          (when (outbound-p s)
            (let ((k (subnet-key (session-remote-ip s)))) (when k (setf (gethash k occupied) t)))))
        (loop for a being the hash-keys of (node-connecting node)
              do (multiple-value-bind (ip) (parse-socket-addr a)
                   (when (and ip (not (explicit-peer-p node a ip)))
                     (let ((k (subnet-key ip))) (when k (setf (gethash k occupied) t))))))
        (maphash
         (lambda (a e)
           (multiple-value-bind (ip port) (parse-socket-addr a)
             (unless (or (and (ka-dns-seed-p e) (not (ka-seed-p e)) (not allow-dns))
                         (< tn (ka-next-retry e))
                         (gethash a (node-connecting node))
                         (self-target-p node a ip port)
                         (already-connected-p node a ip port)
                         (and ip (banned-ip-p node ip))
                         (and ip (not (explicit-peer-p node a ip))
                              (let ((k (subnet-key ip))) (and k (gethash k occupied)))))
               (push (list (cond ((ka-seed-p e) 0) ((not (ka-dns-seed-p e)) 1) (t 2))
                           (ka-failures e) (random (expt 2 64) *dial-random*) a)
                     cands))))
         (node-known-addrs node))
        (setf cands (sort cands (lambda (x y) (or (< (first x) (first y))
                                                  (and (= (first x) (first y))
                                                       (or (< (second x) (second y))
                                                           (and (= (second x) (second y)) (< (third x) (third y)))))))))
        (dolist (c cands (nreverse selected))
          (when (>= (length selected) deficit) (return (nreverse selected)))
          (let* ((a (fourth c)) (ip (parse-socket-addr a)))
            (if (and ip (not (explicit-peer-p node a ip)) (subnet-key ip))
                (unless (gethash (subnet-key ip) occupied)
                  (setf (gethash (subnet-key ip) occupied) t)
                  (push a selected))
                (push a selected))))))))


(defun fresh-non-seed-candidate-p (node)
  (with-state (node)
    (let ((subs (make-hash-table :test 'equal)) (tn (now)))
      (dolist (s (live-sessions node))
        (when (and (outbound-p s) (not (session-dns-seed-p s)))
          (let ((k (subnet-key (session-remote-ip s)))) (when k (setf (gethash k subs) t)))))
      (loop for a being the hash-keys of (node-known-addrs node) using (hash-value e)
            thereis (multiple-value-bind (ip port) (parse-socket-addr a)
                      (not (or (ka-dns-seed-p e) (plusp (ka-failures e)) (< tn (ka-next-retry e))
                               (gethash a (node-connecting node))
                               (self-target-p node a ip port) (already-connected-p node a ip port)
                               (and ip (banned-ip-p node ip))
                               (and ip (not (explicit-peer-p node a ip))
                                    (let ((k (subnet-key ip))) (and k (gethash k subs)))))))))))

(defun inbound-per-ip-ok-p (node ip)
  (or (ip-loopback-p ip)
      (< (count-if (lambda (s) (and (inbound-p s) (equal (session-ip s) (ip-key ip)))) (live-sessions node))
         +max-inbound-per-ip+)))

(defun inbound-eviction-victim (node)
  "p2p.rs select_inbound_eviction_victim."
  (let ((max (node-max-inbound node)) (tn (now)))
    (when (and (plusp max) (>= (inbound-count node) max) (or (node-seed-mode node) (>= max 16)))
      (let ((ipc (make-hash-table :test 'equal)) (best nil) (best-key nil))
        (dolist (s (live-sessions node)) (when (inbound-p s) (incf (gethash (session-ip s) ipc 0))))
        (dolist (s (live-sessions node))
          (when (inbound-p s)
            (let* ((recent (and (session-last-sync-served s) (< (- tn (session-last-sync-served s)) +seed-mode-sync-grace+)))
                   (idle (and (not recent) (zerop (hash-table-count (session-inflight s)))))
                   (age (- tn (session-connected-at s))))
              (when (or (node-seed-mode node) (and idle (>= age +normal-inbound-evict-min-age+)))
                (let ((key (list (if idle 1 0) (if (session-served-peers s) 1 0)
                                 (if (> (gethash (session-ip s) ipc 1) 1) 1 0) age)))
                  (when (or (null best) (not (key< key best-key)))   ; max_by keeps the last maximum
                    (setf best s best-key key)))))))
        best))))

(defun key< (a b)
  (loop for x in a for y in b
        do (cond ((< x y) (return t)) ((> x y) (return nil)))
        finally (return nil)))

(defun can-accept-inbound-p (node ip)
  (and (plusp (node-max-inbound node)) (inbound-per-ip-ok-p node ip)
       (or (< (inbound-count node) (node-max-inbound node)) (inbound-eviction-victim node))))

(defun advertised-listen-addr (node)
  (if (or (node-no-announce node) (zerop (node-max-inbound node)))
      ""
      (or (node-external-addr node) (node-effective-listen-addr node) "")))

(defun healthy-peers-snapshot (node)
  "p2p.rs healthy_peers_snapshot (peers.json contents)."
  (with-state (node)
    (prune-expired-bans node)
    (let ((out '()) (seen (make-hash-table :test 'equal)) (active '()) (healthy '()))
      (flet ((banned (ip) (and ip (gethash (ip-key ip) (node-bans node))))
             (take (a ip port)
               (when (and (< (length out) +max-persisted-peers+) (persisted-valid-p a)
                          (not (self-target-p node a ip port)) (not (gethash a seen)))
                 (setf (gethash a seen) t) (push a out))))
        (dolist (s (live-sessions node))
          (unless (or (session-dns-seed-p s) (gethash (session-ip s) (node-bans node)))
            (let ((a (or (session-advertised s) (session-dial-addr s)))) (when a (push a active)))))
        (dolist (a (sort active #'string<))
          (multiple-value-bind (ip port) (parse-socket-addr a)
            (unless (or (if ip (dns-seed-addr-p node a ip) (gethash a (node-dns-seed-addrs node))) (banned ip))
              (take a ip port))))
        (maphash (lambda (a e) (when (and (zerop (ka-failures e)) (not (ka-dns-seed-p e))) (push a healthy)))
                 (node-known-addrs node))
        (dolist (a (sort healthy #'string<))
          (multiple-value-bind (ip port) (parse-socket-addr a)
            (unless (banned ip) (take a ip port))))
        (nreverse out)))))

(defun save-peers (node)
  (when (node-peers-file node)
    (handler-case (save-peers-file (node-peers-file node) (healthy-peers-snapshot node))
      (error (e) (log-at 0 "peers.json save failed: ~a" e) 0))))

;;; --- connecting --------------------------------------------------------------

(defun split-host-port (addr)
  (let ((colon (position #\: addr :from-end t)))
    (when (and colon (plusp colon))
      (values (string-trim "[]" (subseq addr 0 colon)) (parse-dec addr (1+ colon) (length addr) nil t)))))

(defun resolve-all (addr)
  "ToSocketAddrs: list of (ip . port) for a numeric or host:port string."
  (multiple-value-bind (ip port) (parse-socket-addr addr)
    (if ip
        (list (cons ip port))
        (multiple-value-bind (host port) (split-host-port addr)
          (when (and host port (<= port 65535))
            (multiple-value-bind (v4 v6) (sb-bsd-sockets:get-host-by-name host)
              (mapcar (lambda (ip) (cons (coerce ip '(simple-array (unsigned-byte 8) (*))) port))
                      (append (and v4 (sb-bsd-sockets:host-ent-addresses v4))
                              (and v6 (sb-bsd-sockets:host-ent-addresses v6))))))))))

(defun make-tcp-socket (ip)
  (make-instance (if (= (length ip) 16) 'sb-bsd-sockets:inet6-socket 'sb-bsd-sockets:inet-socket)
                 :type :stream :protocol :tcp))

(defun connect-with-timeout (socket address port timeout)
  (let* ((done nil) (err nil)
         (th (sb-thread:make-thread
              (lambda () (handler-case (progn (sb-bsd-sockets:socket-connect socket address port) (setf done t))
                           (error (e) (setf err e))))
              :name "connect")))
    (loop repeat (* timeout 20) until (or done err) do (sleep 0.05))
    (cond (done (sb-thread:join-thread th) t)
          (t (ignore-errors (sb-bsd-sockets:socket-close socket :abort t))
             (ignore-errors (sb-thread:join-thread th :default nil))
             (error (or err "connect timeout"))))))

(defun self-local-p (node sock ip port)
  "Bound to an unspecified IP on PORT and our side of SOCK is IP: we dialed ourselves."
  (let ((b (node-bound-addr node)))
    (and b (eql (cdr b) port) (ip-unspecified-p (car b))
         (equalp (ignore-errors (sb-bsd-sockets:socket-name sock)) ip))))

(defun session-streams (sock)
  (let ((fd (sb-bsd-sockets:socket-file-descriptor sock)))
    (values (sb-sys:make-fd-stream fd :input t :element-type '(unsigned-byte 8) :buffering :full
                                      :timeout +read-timeout+ :auto-close nil :name "p2p in")
            (sb-sys:make-fd-stream fd :output t :element-type '(unsigned-byte 8) :buffering :full
                                      :timeout +write-timeout+ :auto-close nil :name "p2p out"))))

(defun register-session (node sock ip port direction dial-addr initial-frames)
  "p2p.rs register_session: admission under the state lock, queue INITIAL-FRAMES, start threads."
  (setf (sb-bsd-sockets:sockopt-tcp-nodelay sock) t)
  (let ((s nil) (evict nil))
    (with-state (node)
      (when (banned-ip-p node ip) (shutdown-socket sock) (return-from register-session nil))
      (ecase direction
        (:outbound (unless (can-add-outbound-p node dial-addr ip)
                     (shutdown-socket sock) (return-from register-session nil)))
        (:inbound (unless (and (plusp (node-max-inbound node)) (inbound-per-ip-ok-p node ip))
                    (shutdown-socket sock) (return-from register-session nil))
                  (when (>= (inbound-count node) (node-max-inbound node))
                    (setf evict (inbound-eviction-victim node))
                    (unless evict (shutdown-socket sock) (return-from register-session nil)))))
      (multiple-value-bind (in out) (session-streams sock)
        (setf s (make-instance 'session :id (incf (node-next-id node)) :node node :socket sock :in in :out-stream out
                                        :direction direction :remote-ip ip :remote-port port :ip (ip-key ip)
                                        :dial-addr dial-addr
                                        :dns-seed-p (and (eq direction :outbound) (dns-seed-addr-p node dial-addr ip)))))
      (loop for (kind . payload) in initial-frames
            do (when (and (= kind +msg-ping+) (= (length payload) 8))
                 (setf (session-pending-ping s) (cons (get-u64le payload 0) (now))))
               (send s kind payload))
      (push s (node-sessions node)))
    (when evict (close-session evict :note nil))
    (log-at 1 "connected ~a" (session-label s))
    (push (sb-thread:make-thread #'writer-loop :arguments (list s) :name "p2p writer") (node-threads node))
    (push (sb-thread:make-thread #'reader-loop :arguments (list s) :name "p2p reader") (node-threads node))
    s))

(defun connect-outbound (node addr)
  "p2p.rs connect_outbound: :connected, :failed or :skipped."
  (let ((target (first (ignore-errors (resolve-all addr)))))
    (unless target (return-from connect-outbound :failed))
    (destructuring-bind (ip . port) target
      (with-state (node)
        (when (or (self-target-p node addr ip port) (banned-ip-p node ip)) (return-from connect-outbound :skipped))
        (when (already-connected-p node addr ip port) (return-from connect-outbound :connected))
        (when (gethash addr (node-explicit-peers node)) (setf (gethash (ip-key ip) (node-explicit-peer-ips node)) t))
        (unless (can-add-outbound-p node addr ip) (return-from connect-outbound :skipped)))
      (let ((sock (make-tcp-socket ip)))
        (unless (ignore-errors (connect-with-timeout sock ip port +connect-timeout+))
          (ignore-errors (sb-bsd-sockets:socket-close sock))
          (return-from connect-outbound :failed))
        (when (self-local-p node sock ip port)
          (shutdown-socket sock)
          (return-from connect-outbound :skipped))
        (let ((nonce (random (expt 2 64) *dial-random*)))
          (register-session node sock ip port :outbound addr
                            (list (cons +msg-hello+ (build-hello node))
                                  (cons +msg-ping+ (u64le nonce))
                                  (cons +msg-get-peers+ (octets 0))
                                  (cons +msg-get-headers+
                                        (encode-get-headers (with-chain (node) (header-locator (node-chain node))))))))
        :connected))))

(defun spawn-outbound-connect (node addr)
  (with-state (node)
    (when (or (>= (hash-table-count (node-connecting node)) +max-connecting-addrs+)
              (gethash addr (node-connecting node))
              (already-connected-p node addr))
      (return-from spawn-outbound-connect nil))
    (setf (gethash addr (node-connecting node)) t))
  (sb-thread:make-thread
   (lambda ()
     (let ((outcome (handler-case (connect-outbound node addr)
                      (error (e) (log-at 2 "dial ~a: ~a" addr e) :failed))))
       (with-state (node)
         (remhash addr (node-connecting node))
         (when (eq outcome :failed)
           (log-at 1 "dial ~a failed" addr)
           (record-dial-failure node addr)))))
   :name "dial"))

(defun build-hello (node)
  (with-chain (node)
    (let ((cs (node-chain node)))
      (encode-hello (chain-height cs) (chain-tip-hash cs) (advertised-listen-addr node)))))

;;; --- inbound -------------------------------------------------------------------

(defun open-listener (node addr)
  (let ((target (first (resolve-all addr))))
    (unless target (error "cannot resolve listen address ~a" addr))
    (destructuring-bind (ip . port) target
      (let ((sock (make-tcp-socket ip)))
        (setf (sb-bsd-sockets:sockopt-reuse-address sock) t)
        (sb-bsd-sockets:socket-bind sock ip port)
        (sb-bsd-sockets:socket-listen sock 128)
        (multiple-value-bind (bip bport) (sb-bsd-sockets:socket-name sock)
          (let ((bip (coerce bip '(simple-array (unsigned-byte 8) (*)))))
            (setf (node-listener node) sock
                  (node-bound-addr node) (cons bip bport))
            (when (and (>= (length addr) 2) (string= ":0" addr :start2 (- (length addr) 2)))
              (setf (node-effective-listen-addr node) (socket-addr-string bip bport)))
            (log-at 1 "listening on ~a (magic=~s, advertise=~a)" (socket-addr-string bip bport)
                    (map 'string #'code-char (magic node)) (advertised-listen-addr node))))))))

(defun accept-loop (node)
  (let ((listener (node-listener node)))
    (loop until (node-stopping node)
          do (let ((sock (handler-case (sb-bsd-sockets:socket-accept listener)
                           (error () (unless (node-stopping node) (sleep 0.05)) nil))))
               (when sock
                 (handler-case
                     (multiple-value-bind (ip port) (sb-bsd-sockets:socket-peername sock)
                       (let ((ip (coerce ip '(simple-array (unsigned-byte 8) (*)))))
                         (cond ((banned-ip-p node ip) (shutdown-socket sock))
                               ((not (with-state (node) (can-accept-inbound-p node ip))) (shutdown-socket sock))
                               (t (register-session node sock ip port :inbound nil
                                                    (list (cons +msg-hello+ (build-hello node))))))))
                   (error (e) (log-at 1 "accept: ~a" e) (shutdown-socket sock))))))))

;;; --- feeler probes (p2p.rs 2833-2910, 3257-3286) ------------------------------

(defun probe-reachable-p (node ip port)
  (let ((sock (make-tcp-socket ip)))
    (handler-case
        (progn
          (connect-with-timeout sock ip port +feeler-timeout+)
          (if (self-local-p node sock ip port)
              (progn (shutdown-socket sock) nil)
              (let ((in (sb-sys:make-fd-stream (sb-bsd-sockets:socket-file-descriptor sock) :input t
                                               :element-type '(unsigned-byte 8) :buffering :full
                                               :timeout +feeler-timeout+ :auto-close nil)))
                (prog1 (handler-case
                           (multiple-value-bind (kind payload) (read-frame in (magic node))
                             (and (= kind +msg-hello+) (decode-hello payload) t))
                         (error () nil))
                  (shutdown-socket sock)))))
      (error () (ignore-errors (sb-bsd-sockets:socket-close sock)) nil))))

(defun spawn-feeler-probe (node s ip port)
  (when (node-stopping node) (return-from spawn-feeler-probe))
  (let ((cand (socket-addr-string ip port)))
    (with-state (node)
      (when (or (self-target-p node cand ip port) (banned-ip-p node ip) (gethash cand (node-probing node))
                (session-closed s) (session-advertised s))
        (return-from spawn-feeler-probe))
      (when (>= (hash-table-count (node-probing node)) +max-probing-addrs+)
        (when (and (not (gethash cand (node-feeler-queued node)))
                   (< (length (node-feeler-queue node)) +max-feeler-queue+))
          (setf (gethash cand (node-feeler-queued node)) t)
          (setf (node-feeler-queue node) (append (node-feeler-queue node) (list (list s ip port)))))
        (return-from spawn-feeler-probe))
      (setf (gethash cand (node-probing node)) t))
    (sb-thread:make-thread
     (lambda ()
       (let ((ok (probe-reachable-p node ip port)) (next nil))
         (with-state (node)
           (remhash cand (node-probing node))
           (when (and ok (not (node-stopping node)) (not (banned-ip-p node ip)))
             (unless (or (session-closed s) (session-advertised s)) (setf (session-advertised s) cand))
             (unless (add-known-addr node cand nil) (record-dial-success node cand)))
           (loop while (node-feeler-queue node)
                 do (destructuring-bind (qs qip qport) (pop (node-feeler-queue node))
                      (let ((qc (socket-addr-string qip qport)))
                        (remhash qc (node-feeler-queued node))
                        (unless (or (node-stopping node) (self-target-p node qc qip qport) (banned-ip-p node qip)
                                    (gethash qc (node-probing node)))
                          (when (and (not (session-closed qs)) (null (session-advertised qs)))
                            (setf next (list qs qip qport))
                            (return)))))))
         (log-at 2 "feeler ~a: ~:[unreachable~;reachable~]" cand ok)
         (when next (apply #'spawn-feeler-probe node next))))
     :name "feeler")))

;;; --- DNS seeds (p2p.rs 1867-2005) ---------------------------------------------

(defun resolve-external-addr (node)
  (let ((ext (node-external-addr node)))
    (when (and ext (not (parse-socket-addr ext)))
      (handler-case
          (let ((rs (resolve-all ext)))
            (with-state (node)
              (dolist (r rs)
                (unless (find-if (lambda (e) (and (equalp (car e) (car r)) (eql (cdr e) (cdr r))))
                                 (node-external-sock-addrs node))
                  (push r (node-external-sock-addrs node))))))
        (error (e) (log-at 1 "external_addr resolution note: ~a" e))))))

(defun enqueue-resolved-dns-addrs (node addrs)
  (with-state (node)
    (let ((added 0))
      (loop for (ip . port) in addrs
            for a = (socket-addr-string ip port)
            do (unless (or (zerop port) (ip-unspecified-p ip) (ip-multicast-p ip)
                           (self-target-p node a ip port) (banned-ip-p node ip))
                 (let ((explicit (explicit-peer-p node a ip)))
                   (unless explicit
                     (setf (gethash a (node-dns-seed-addrs node)) t
                           (gethash (ip-key ip) (node-dns-seed-ips node)) t))
                   (when (add-known-addr node a nil (not explicit)) (incf added)))))
      added)))

(defun resolve-and-enqueue-dns-seeds (node)
  (resolve-external-addr node)
  (let ((total 0))
    (dolist (seed (node-dns-seeds node))
      (when (node-stopping node) (return))
      (handler-case
          (let ((rs (remove-duplicates
                     (remove-if (lambda (r) (or (zerop (cdr r)) (ip-unspecified-p (car r)) (ip-multicast-p (car r))))
                                (resolve-all (string-trim " " seed)))
                     :test #'equalp :from-end t)))
            (unless rs (error "no addresses"))
            (incf total (enqueue-resolved-dns-addrs node rs)))
        (error (e) (log-at 1 "DNS seed lookup failed for ~a: ~a" seed e))))
    (when (and (plusp total) (not (node-stopping node)))
      (dolist (a (select-dial-candidates node)) (spawn-outbound-connect node a)))
    total))

(defun spawn-dns-seed-resolution (node)
  (unless (or (node-stopping node)
              (and (null (node-dns-seeds node))
                   (not (and (node-external-addr node) (not (parse-socket-addr (node-external-addr node)))))))
    (with-state (node)
      (when (node-dns-resolving node) (return-from spawn-dns-seed-resolution))
      (setf (node-dns-resolving node) t))
    (sb-thread:make-thread (lambda () (unwind-protect (resolve-and-enqueue-dns-seeds node)
                                        (setf (node-dns-resolving node) nil)))
                           :name "dns seeds")))

;;; --- reading -------------------------------------------------------------------

(defun read-frame-session (stream magic)
  "(values kind payload), or NIL when the peer stayed silent for a whole read timeout
(the reference keeps such sessions; only PING timeouts end idle peers). A stall inside
a frame, or a frame taking longer than 60 s, is an error."
  (let ((b0 (handler-case (read-byte stream) (sb-sys:io-timeout () (return-from read-frame-session nil))))
        (start (now)))
    (let ((hdr (octets 9)))
      (setf (aref hdr 0) b0)
      (read-fully-from stream hdr 1)
      (unless (equalp (subseq hdr 0 4) magic) (error 'frame-error :kind :bad-magic))
      (let ((len (loop for i below 4 sum (ash (aref hdr (+ 5 i)) (* 8 i)))))
        (when (> len +max-frame-len+) (error 'frame-error :kind :oversized))
        (let ((payload (octets len)) (pos 0))
          (loop while (< pos len)
                do (let ((n (read-sequence payload stream :start pos :end (min len (+ pos 65536)))))
                     (when (= n pos) (error 'end-of-file :stream stream))
                     (setf pos n)
                     (when (> (- (now) start) +frame-timeout+) (error "frame deadline exceeded"))))
          (values (aref hdr 4) payload))))))

(defun read-fully-from (stream buf start)
  (let ((n (read-sequence buf stream :start start)))
    (unless (= n (length buf)) (error 'end-of-file :stream stream))
    buf))

(defun reader-loop (s)
  (let ((node (session-node s)))
    (handler-case
        (loop
          (when (or (node-stopping node) (session-closed s)) (return))
          (multiple-value-bind (kind payload) (read-frame-session (session-in s) (magic node))
            (when kind
              (setf (session-last-seen s) (now))
              (log-at 2 "<- ~a ~a ~d B" (session-label s) (kind-name kind) (length payload))
              (cond
                ((= kind +msg-ping+) (handle-ping s payload))
                ((= kind +msg-pong+) (handle-pong s payload))
                ((= kind +msg-hello+)
                 ;; Decide HELLO here, in arrival order: the reference handles every frame on
                 ;; the reader thread, so the frame right after HELLO must already see it.
                 (multiple-value-bind (height tip addr) (decode-hello payload)
                   (cond ((null height) (misbehave s +score-malformed+ "malformed HELLO"))
                         ((session-hello-p s))
                         (t (setf (session-hello-p s) t)
                            (sb-concurrency:send-message (node-work node) (list :hello s height tip addr))))))
                ((not (session-hello-p s))
                 (misbehave s +score-pre-hello+ (format nil "P2P message kind ~d received before HELLO" kind)))
                (t (sb-concurrency:send-message (node-work node) (list :frame s kind payload))))
              (when (banned-key-p node (session-ip s)) (return)))))
      (frame-error (e)
        (misbehave s +score-invalid+ (if (eq (frame-error-kind e) :bad-magic) "bad P2P magic" "oversized P2P frame")))
      (error (e) (log-at 2 "reader ~a: ~a" (session-label s) e)))
    (close-session s)))

(defun handle-ping (s p)
  (if (/= (length p) 8)
      (misbehave s +score-malformed+ "malformed PING")
      (let* ((node (session-node s)) (nonce (get-u64le p 0))
             (self (and (inbound-p s)
                        (find-if (lambda (o) (and (not (eq o s)) (outbound-p o) (session-pending-ping o)
                                                  (= (car (session-pending-ping o)) nonce)))
                                 (live-sessions node)))))
        (if self
            ;; Hairpin: our own outbound PING arrived on our listener.
            (progn
              (with-state (node)
                (let ((ra (cons (session-remote-ip self) (session-remote-port self))))
                  (unless (find-if (lambda (e) (and (equalp (car e) (car ra)) (eql (cdr e) (cdr ra))))
                                   (node-external-sock-addrs node))
                    (push ra (node-external-sock-addrs node))))
                (remhash (session-remote-addr self) (node-known-addrs node))
                (when (session-dial-addr self) (remhash (session-dial-addr self) (node-known-addrs node))))
              (log-at 1 "hairpin self-connection via ~a" (session-label self))
              (close-session s :note nil)
              (close-session self :note nil))
            (send s +msg-pong+ p)))))

(defun handle-pong (s p)
  (if (/= (length p) 8)
      (misbehave s +score-malformed+ "malformed PONG")
      (let ((pp (session-pending-ping s)))
        (when (and pp (= (car pp) (get-u64le p 0)))
          (setf (session-rtt s) (floor (* 1000 (- (now) (cdr pp))))
                (session-pending-ping s) nil)))))

;;; --- the chain worker: everything that touches the chain, in arrival order ---

(defun worker-loop (node)
  (loop
    (let ((job (sb-concurrency:receive-message (node-work node))))
      (when (eq job :stop) (return))
      (handler-case
          (ecase (first job)
            (:frame (destructuring-bind (s kind payload) (rest job)
                      (unless (session-closed s) (dispatch s kind payload))))
            (:hello (destructuring-bind (s height tip addr) (rest job)
                      (unless (session-closed s) (handle-hello s height tip addr))))
            (:sync-tick (sync-tick node))
            (:reassign (reassign-after-disconnect node))
            (:call (funcall (second job))))
        (error (e) (log-at 0 "worker error on ~a: ~a" (first job) e))))))

(defun dispatch (s kind payload)
  (case kind
    (#.+msg-get-headers+ (handle-get-headers s payload))
    (#.+msg-headers+ (handle-headers s payload))
    (#.+msg-get-block+ (handle-get-block s payload))
    (#.+msg-block+ (handle-block s payload))
    (#.+msg-get-peers+ (handle-get-peers s payload))
    (#.+msg-peers+ (handle-peers s payload))
    ((#.+msg-tx-stem+ #.+msg-tx-fluff+) (handle-tx s payload kind))
    (#.+msg-tx-bump+ (handle-tx-bump s payload))
    (#.+msg-dsproof+ (handle-dsproof s payload))
    (t (misbehave s +score-unknown-kind+ (format nil "unknown P2P message kind ~d" kind)))))

(defun raise-best-height (s h) (when (> h (session-best-height s)) (setf (session-best-height s) h)))

(defun handle-hello (s height tip addr)
  "The reader already marked S as HELLO'd; record the peer and its address (p2p.rs 3739-3791)."
  (let* ((node (session-node s)) (rip (session-remote-ip s))
         (valid (and (plusp (length addr)) (gossip-valid-p addr rip)))
         (feeler nil))
    (with-state (node)
      (setf (session-best-height s) height (session-best-hash s) tip)
      (let ((remote (session-remote-addr s)))
        (cond (valid (setf (session-advertised s) addr) (add-known-addr node addr nil))
              ((outbound-p s)
               (when (gossip-valid-p remote rip) (setf (session-advertised s) remote) (add-known-addr node remote nil)))
              (t (multiple-value-bind (fip fport) (inferred-feeler-addr addr rip)
                   (when fip (setf feeler (list fip fport))))))
        (when (outbound-p s)
          (record-dial-success node (session-dial-addr s))
          (unless (equal (session-dial-addr s) remote) (record-dial-success node remote)))))
    (log-at 1 "hello ~a height ~d addr ~s" (session-label s) height addr)
    (when feeler (spawn-feeler-probe node s (first feeler) (second feeler)))
    (when (> height (with-chain (node) (chain-height (node-chain node))))
      (send s +msg-get-headers+ (encode-get-headers (with-chain (node) (header-locator (node-chain node))))))))

(defun handle-get-headers (s p)
  (let ((loc (decode-get-headers p)) (node (session-node s)))
    (cond ((and (null loc) (/= (length p) 2)) (misbehave s +score-malformed+ "malformed GET_HEADERS"))
          ((not (and (rate-ok-p s +msg-get-headers+ 32) (has-capacity-p s 0))))
          (t (let ((hdrs (with-chain (node)
                           (let ((cs (node-chain node)))
                             (when loc
                               (let ((e (chain-entry cs (first loc))))
                                 (when (and e (> (entry-height e) (session-best-height s)))
                                   (setf (session-best-height s) (entry-height e) (session-best-hash s) (first loc)))))
                             (get-headers-after cs loc +max-headers-per-msg+)))))
               (when hdrs (setf (session-last-sync-served s) (now)))
               (send s +msg-headers+ (encode-headers hdrs)))))))

(defun handle-get-block (s p)
  (let ((node (session-node s)))
    (cond ((/= (length p) 32) (misbehave s +score-malformed+ "malformed GET_BLOCK"))
          ((not (and (rate-ok-p s +msg-get-block+ 512) (has-capacity-p s 0))))
          (t (let ((b (with-chain (node) (chain-get-block (node-chain node) p))))
               (when b
                 (setf (session-last-sync-served s) (now))
                 (send s +msg-block+ (to-bytes b))))))))

(defun handle-get-peers (s p)
  (cond ((/= (length p) 0) (misbehave s +score-malformed+ "malformed GET_PEERS"))
        ((not (and (rate-ok-p s +msg-get-peers+ 8) (has-capacity-p s 0))))
        (t (setf (session-served-peers s) t)
           (send s +msg-peers+ (encode-peers (gossip-candidates (session-node s) s))))))

(defun shuffle (list)
  (let ((v (coerce list 'vector)))
    (loop for i from (1- (length v)) downto 1
          do (rotatef (aref v i) (aref v (random (1+ i) *dial-random*))))
    (coerce v 'list)))

(defun gossip-candidates (node requester)
  "p2p.rs MSG_GET_PEERS: five shuffled tiers, filtered for the requester, first 64."
  (with-state (node)
    (let ((rip (session-remote-ip requester)) (radv (session-advertised requester))
          (seen (make-hash-table :test 'equal))
          (active '()) (active-dns '()) (healthy '()) (fallback '()) (dns-known '()))
      (flet ((ok (a ip port) (and (gossip-valid-p a rip) (not (self-target-p node a ip port)))))
        (dolist (x (live-sessions node))
          (unless (eq x requester)
            (let ((a (or (session-advertised x) (and (outbound-p x) (session-dial-addr x)))))
              (when (and a (not (equal a radv)))
                (multiple-value-bind (ip port) (parse-socket-addr a)
                  (when (and (ok a ip port) (not (banned-key-p node (session-ip x)))
                             (not (and ip (banned-ip-p node ip))) (not (gethash a seen)))
                    (setf (gethash a seen) t)
                    (if (or (session-dns-seed-p x) (and ip (dns-seed-addr-p node a ip)))
                        (push a active-dns) (push a active))))))))
        (maphash (lambda (a e)
                   (unless (equal a radv)
                     (multiple-value-bind (ip port) (parse-socket-addr a)
                       (when (and (ok a ip port) (not (and ip (banned-ip-p node ip))) (not (gethash a seen)))
                         (setf (gethash a seen) t)
                         (cond ((ka-dns-seed-p e) (push a dns-known))
                               ((zerop (ka-failures e)) (push a healthy))
                               (t (push a fallback)))))))
                 (node-known-addrs node)))
      (let ((all (append (shuffle active) (shuffle healthy) (shuffle fallback) (shuffle active-dns) (shuffle dns-known))))
        (subseq all 0 (min (length all) +max-peers-per-msg+))))))

(defun handle-peers (s p)
  (let ((addrs (decode-peers p)) (node (session-node s)))
    (if (eq addrs :malformed)
        (misbehave s +score-malformed+ "malformed PEERS")
        (with-state (node)
          (let ((avail (- +max-peers-recv-per-session+ (session-peers-received s))) (added 0))
            (dolist (a addrs)
              (when (<= avail 0) (return))
              (when (and (gossip-valid-p a (session-remote-ip s)) (add-known-addr node a nil))
                (incf added) (decf avail)))
            (incf (session-peers-received s) added))))))

;;; --- transaction frames (p2p.rs 4290-4576) -------------------------------------

(defparameter *malicious-tx-substrings*
  '("SQIsign verification failed" "SQIsign multisig verification failed" "multisig"
    "unexpected coinbase" "invalid input count" "invalid output count" "invalid auth"
    "strictly sorted" "canonically sorted" "unsupported output address version"
    "unsupported spent UTXO address version" "below consensus minimum" "sum overflow"
    "auth entries do not match" "auth public keys do not match" "exceeds max"
    "too many RBF shrink proofs"))

(defun malicious-tx-error-p (msg)
  "p2p.rs is_malicious_tx_error: only these InvalidTx messages cost the sender 100."
  (and (not (eql 0 (search "non-standard tx:" msg)))
       (some (lambda (sub) (search sub msg)) *malicious-tx-substrings*)))

(defun penalise-invalid (s err what)
  (when (and (eq (chain-error-kind err) :invalid-tx) (malicious-tx-error-p (or (chain-error-detail err) "")))
    (misbehave s +score-invalid+ (format nil "invalid ~a: ~a" what (chain-error-detail err)))))

(defun broadcast-dsproof (node proof &optional exclude)
  (flood node +msg-dsproof+ (dsproof-to-bytes proof) exclude))

(defun admit-tx (node tx)
  "Preflight under the chain lock, SQIsign verification outside it, commit under it.
(values status fee dsproofs) with STATUS :already-known, :added or a CHAIN-ERROR."
  (let ((cs (node-chain node)) (dsproofs '()) (status nil) (fee nil))
    (handler-case
        (multiple-value-bind (tag a b) (with-chain (node) (mempool-preflight-tx cs tx))
          (if (eq tag :already-known)
              (setf status :already-known fee b)
              (let ((pre (verify-preverified-tx tx a b)))
                (with-chain (node)
                  (let ((existed (mempool-contains-p cs (txid tx))))
                    (unwind-protect (setf fee (nth-value 1 (mempool-add cs tx :preverified pre))
                                          status (if existed :already-known :added))
                      (setf dsproofs (take-pending-dsproofs cs))))))))
      (chain-error (e) (setf status e)))
    (values status fee dsproofs)))

(defun handle-tx (s p kind)
  (let ((node (session-node s)) (tx nil))
    (cond ((> (length p) +max-tx-size+) (return-from handle-tx (misbehave s +score-malformed+ "transaction exceeds MAX_TX_SIZE")))
          ((null (setf tx (ignore-errors (transaction-from-bytes p))))
           (return-from handle-tx (misbehave s +score-malformed+ "malformed transaction bytes")))
          ((not (rate-ok-p s :tx 256)) (return-from handle-tx)))
    (multiple-value-bind (status fee dsproofs) (admit-tx node tx)
      (dolist (d dsproofs)
        (log-at 1 "0-conf DOUBLE-SPEND DETECTED (original=~a..); broadcasting DSProof"
                (subseq (hex-string (dsproof-original-txid d)) 0 12))
        (broadcast-dsproof node d s))
      (let ((fluff (= kind +msg-tx-fluff+)) (id (txid tx)))
        (case status
          (:already-known
           (when fluff
             (let ((was-stem (with-state (node)
                               (let ((d (node-dandelion node)))
                                 (prog1 (gethash id (dl-stem-pool d)) (dl-mark-fluffed d id))))))
               (when was-stem (flood node +msg-tx-fluff+ p s)))))
          (:added
           (log-at 1 "accepted tx ~a.. (fee=~d, dandelion=~:[stem~;fluff~])" (subseq (hex-string id) 0 12) fee fluff)
           (relay-tx node tx (not fluff) s))
          (t (penalise-invalid s status "tx")))))))

(defun relay-tx-bump (node bump replaced &optional exclude)
  "relay_tx_bump: flooded to all but EXCLUDE; never stemmed."
  (let ((d (node-dandelion node)) (id (txid (tx-bump-tx bump))))
    (with-state (node)
      (dolist (r replaced) (remhash r (dl-stem-pool d)))
      (unless (gethash id (dl-fluffed d))
        (dl-mark-fluffed d id)
        (flood node +msg-tx-bump+ (tx-bump-to-bytes bump) exclude)))))

(defun admit-bump (node bump)
  "(values status fee replaced dsproofs), STATUS :already-known, :added or a CHAIN-ERROR."
  (let ((cs (node-chain node)) (dsproofs '()) status fee replaced)
    (handler-case
        (multiple-value-bind (tag a b c) (with-chain (node) (mempool-preflight-bump cs bump))
          (if (eq tag :already-known)
              (setf status :already-known fee b)
              (let ((pre (verify-preverified-bump bump a b c)))
                (with-chain (node)
                  (let ((existed (mempool-contains-p cs (txid (tx-bump-tx bump)))))
                    (unwind-protect
                         (multiple-value-bind (id f r) (mempool-add-bump cs bump :preverified pre)
                           (declare (ignore id))
                           (setf fee f replaced r status (if existed :already-known :added)))
                      (setf dsproofs (take-pending-dsproofs cs))))))))
      (chain-error (e) (setf status e)))
    (values status fee replaced dsproofs)))

(defun handle-tx-bump (s p)
  (let ((node (session-node s)) (bump nil))
    (cond ((> (length p) +max-tx-bump-len+) (return-from handle-tx-bump (misbehave s +score-malformed+ "TxBump exceeds MAX_TX_BUMP_LEN")))
          ((null (setf bump (ignore-errors (tx-bump-from-bytes p))))
           (return-from handle-tx-bump (misbehave s +score-malformed+ "malformed TxBump bytes")))
          ((not (rate-ok-p s :tx 256)) (return-from handle-tx-bump)))
    (multiple-value-bind (status fee replaced dsproofs) (admit-bump node bump)
      (dolist (d dsproofs) (broadcast-dsproof node d s))
      (case status
        (:already-known)
        (:added (log-at 1 "accepted RBF fee bump ~a.. (fee=~d, replaced=~d tx(s))"
                        (subseq (hex-string (txid (tx-bump-tx bump))) 0 12) fee (length replaced))
         (relay-tx-bump node bump replaced s))
        (t (penalise-invalid s status "TxBump"))))))

(defun admit-dsproof (node proof)
  "T if newly recorded, NIL if not applicable, or a CHAIN-ERROR."
  (let ((cs (node-chain node)))
    (handler-case
        (let ((spent (with-chain (node) (mempool-preflight-dsproof cs proof))))
          (when spent
            (let ((pre (verify-preverified-tx (dsproof-conflicting-tx proof) spent nil)))
              (with-chain (node) (mempool-add-dsproof cs proof :preverified pre)))))
      (chain-error (e) e))))

(defun handle-dsproof (s p)
  (let ((node (session-node s)) (proof nil))
    (cond ((> (length p) +max-dsproof-len+) (return-from handle-dsproof (misbehave s +score-malformed+ "DSProof exceeds MAX_DSPROOF_LEN")))
          ((null (setf proof (ignore-errors (dsproof-from-bytes p))))
           (return-from handle-dsproof (misbehave s +score-malformed+ "malformed DSProof bytes")))
          ((not (rate-ok-p s :tx 256)) (return-from handle-dsproof)))
    (let ((r (admit-dsproof node proof)))
      (cond ((eq r t) (log-at 1 "verified & relaying 0-conf DSProof (original=~a..)"
                              (subseq (hex-string (dsproof-original-txid proof)) 0 12))
             (broadcast-dsproof node proof s))
            ((typep r 'chain-error) (penalise-invalid s r "DSProof"))))))

(defun maintain-mempool (node)
  "Every 300 s: expire past the TTL, then fluff up to 64 entries at least 60 s old that
are not in the stem pool to every session (p2p.rs maintain_mempool_and_rebroadcast)."
  (let* ((cs (node-chain node))
         (txs (with-chain (node)
                (prune-expired-mempool cs)
                (let ((now (funcall *now-function*)))
                  (loop for e in (mempool-entries cs)
                        when (>= (- now (mempool-entry-received-at e)) 60) collect (mempool-entry-tx e) into out
                        when (>= (length out) 64) return out
                        finally (return out))))))
    (with-state (node)
      (when (and txs (live-sessions node))
        (dolist (tx txs)
          (unless (gethash (txid tx) (dl-stem-pool (node-dandelion node)))
            (flood node +msg-tx-fluff+ (to-bytes tx))))))))

;;; --- transaction relay (p2p.rs 2396-2680) ---------------------------------------

(defun session-by-id (node id) (and id (find id (live-sessions node) :key #'session-id)))

(defun pick-random-peer (node exclude-id)
  "Uniform among outbound sessions, else among all; HELLO is not required."
  (let* ((live (live-sessions node))
         (out (remove-if-not (lambda (s) (and (outbound-p s) (not (eql (session-id s) exclude-id)))) live))
         (pool (or out (remove exclude-id live :key #'session-id))))
    (when pool (session-id (nth (random (length pool) *dial-random*) pool)))))

(defun dl-rotate-epoch (node)
  (let ((d (node-dandelion node)))
    (setf (dl-epoch-started d) (now) (dl-relay-peer d) (pick-random-peer node nil))
    (clrhash (dl-per-sender d))))

(defun select-stem-peer (node exclude-id)
  (let* ((d (node-dandelion node)))
    (cond ((>= (- (now) (dl-epoch-started d)) +dandelion-epoch+) (dl-rotate-epoch node))
          ((not (session-by-id node (dl-relay-peer d))) (setf (dl-relay-peer d) (pick-random-peer node nil))))
    (if exclude-id
        (let ((r (dl-relay-peer d)) (m (gethash exclude-id (dl-per-sender d))))
          (cond ((and r (/= r exclude-id) (session-by-id node r)) r)
                ((and m (/= m exclude-id) (session-by-id node m)) m)
                (t (let ((c (pick-random-peer node exclude-id)))
                     (when c (setf (gethash exclude-id (dl-per-sender d)) c))
                     c))))
        (let ((r (dl-relay-peer d))) (and (session-by-id node r) r)))))

(defun flood (node kind payload &optional exclude)
  "Send to every session except EXCLUDE that has capacity (HELLO not required)."
  (dolist (s (live-sessions node))
    (when (and (not (eq s exclude)) (has-capacity-p s (length payload)))
      (send s kind payload))))

(defun relay-tx (node tx stem &optional exclude)
  "relay_tx_internal. EXCLUDE is the sending session, NIL when the tx originated here.
Returns :stem, :stem-wait, :fluff or NIL (already fluffed)."
  (let* ((txid (txid tx)) (payload (to-bytes tx)) (d (node-dandelion node))
         (ex (and exclude (session-id exclude))))
    (with-state (node)
      (when (gethash txid (dl-fluffed d)) (return-from relay-tx nil))
      (when (cond ((not stem) nil) ((null ex) t) (t (< (random 1d0 *dial-random*) *stem-probability*)))
        (let* ((pool (dl-stem-pool d))
               (can-queue (or (< (hash-table-count pool) +max-stem-pool+) (gethash txid pool)))
               (target (and can-queue (select-stem-peer node ex))))
          (cond (target
                 (unless (gethash txid pool) (setf (gethash txid pool) (cons tx (+ (now) +dandelion-embargo+))))
                 (let ((s (session-by-id node target)))
                   (when (and s (has-capacity-p s (length payload))) (send s +msg-tx-stem+ payload)))
                 (return-from relay-tx :stem))
                ((and (null ex) can-queue)
                 (unless (gethash txid pool) (setf (gethash txid pool) (cons tx (+ (now) +dandelion-embargo+))))
                 (return-from relay-tx :stem-wait)))))
      (dl-mark-fluffed d txid)
      (flood node +msg-tx-fluff+ payload exclude)
      :fluff)))

(defun dandelion-tick (node)
  "Every 200 ms: rotate the epoch when due; with any peer connected, fluff every stem
entry whose embargo passed to all sessions (including its sender and stem peer)."
  (let ((d (node-dandelion node)) (tn (now)) (n 0))
    (with-state (node)
      (when (>= (- tn (dl-epoch-started d)) +dandelion-epoch+) (dl-rotate-epoch node))
      (let ((live (live-sessions node)))
        (when live
          (dolist (txid (loop for k being the hash-keys of (dl-stem-pool d) using (hash-value e)
                              when (>= tn (cdr e)) collect k))
            (let ((e (gethash txid (dl-stem-pool d))))
              (dl-mark-fluffed d txid)
              (log-at 1 "dandelion embargo expired for tx ~a.., fluff-broadcasting to ~d peers"
                      (subseq (hex-string txid) 0 12) (length live))
              (flood node +msg-tx-fluff+ (to-bytes (car e)))
              (incf n))))))
    n))

(defun finish-block-dandelion (node confirmed-txids requeued-txs)
  "After a block: drop confirmed txs from the stem pool, re-fluff reorg-requeued ones."
  (let ((d (node-dandelion node)))
    (with-state (node)
      (dolist (id confirmed-txids) (remhash id (dl-stem-pool d)))
      (dolist (tx requeued-txs) (dl-unmark-fluffed d (txid tx)))))
  (dolist (tx requeued-txs) (relay-tx node tx nil)))

;;; --- headers ----------------------------------------------------------------

(defun too-far-in-future-p (e)
  (and (eq (chain-error-kind e) :bad-timestamp) (search "too far in future" (or (chain-error-detail e) ""))))

(defun header-error-score (e)
  (case (chain-error-kind e)
    (:unknown-parent nil)
    (:invalid-pow (cons +score-invalid+ "invalid RandomX PoW in header"))
    (:bad-timestamp (if (search "too far in future" (or (chain-error-detail e) "")) nil
                        (cons +score-invalid+ "invalid consensus header")))
    ((:bad-version :bad-target-bits :invalid-block) (cons +score-invalid+ "invalid consensus header"))
    (t nil)))

(defun handle-headers (s p)
  (let ((hdrs (decode-headers p)) (node (session-node s)))
    (cond
      ((eq hdrs :malformed) (misbehave s +score-invalid+ "malformed HEADERS"))
      ((not (rate-ok-p s +msg-headers+ 32)))
      ((null hdrs)
       (when (> (session-best-height s) (with-chain (node) (chain-height (node-chain node))))
         (assign-missing node (list s))))
      (t
       (let ((known-or-new 0) (new 0) (top 0) (failed nil))
         (with-chain (node)
           (let ((cs (node-chain node)))
             (dolist (h hdrs)
               (let* ((hash (block-hash h)) (e (chain-entry cs hash)))
                 (if e
                     (progn (incf known-or-new) (setf top (max top (entry-height e))))
                     (handler-case (let ((height (add-header cs h)))
                                     (incf known-or-new) (incf new) (setf top (max top height)))
                       (chain-error (err) (setf failed err) (return))))))))
         (raise-best-height s top)
         (when (plusp new) (log-at 1 "headers from ~a: ~d new, header height ~d" (session-label s) new
                                   (with-chain (node) (chain-header-height (node-chain node)))))
         (cond (failed
                (when (too-far-in-future-p failed) (with-chain (node) (note-clock-skew-warning (node-chain node))))
                (let ((sc (header-error-score failed)))
                  (if sc (misbehave s (car sc) (cdr sc)) (log-at 1 "header rejected from ~a: ~a" (session-label s) failed))))
               ((plusp known-or-new)
                (assign-missing node (list s))
                (when (and (plusp new) (= (length hdrs) +max-headers-per-msg+))
                  (send s +msg-get-headers+ (encode-get-headers (with-chain (node) (header-locator (node-chain node)))))))))))))

;;; --- body assignment (assign_missing_blocks_locked) ---------------------------

(defun assign-missing (node sessions)
  (let* ((tnow (now))
         (missing (with-chain (node) (missing-blocks-with-heights (node-chain node) +missing-scan-limit+)))
         (global (make-hash-table :test 'equalp)))
    (dolist (x (live-sessions node))
      (let ((inf (session-inflight x)))
        (loop for k being the hash-keys of inf using (hash-value t0)
              do (if (>= (- tnow t0) +inflight-timeout+) (remhash k inf) (setf (gethash k global) t)))))
    (dolist (s sessions)
      (when (and (session-hello-p s) (not (session-closed s)) (has-capacity-p s 0))
        (loop for (height . hash) in missing
              while (< (hash-table-count (session-inflight s)) +max-inflight-per-peer+)
              unless (or (> height (session-best-height s))
                         (gethash hash (node-pending node))
                         (gethash hash global))
                do (when (send s +msg-get-block+ hash)
                     (setf (gethash hash (session-inflight s)) tnow
                           (gethash hash global) t)))))))

(defun by-best-height (node)
  (sort (remove-if-not (lambda (s) (and (session-hello-p s) (plusp (session-best-height s))))
                       (live-sessions node))
        (lambda (a b) (or (> (session-best-height a) (session-best-height b))
                          (and (= (session-best-height a) (session-best-height b))
                               (< (or (session-rtt a) most-positive-fixnum)
                                  (or (session-rtt b) most-positive-fixnum)))))))

(defun reassign-after-disconnect (node)
  (let ((best (first (by-best-height node))))
    (when best (assign-missing node (list best)))))

(defun sync-tick (node)
  (let* ((cs (node-chain node))
         (loc (with-chain (node) (header-locator cs)))
         (hh (with-chain (node) (chain-header-height cs))))
    (dolist (s (live-sessions node))
      (when (and (session-hello-p s) (or (outbound-p s) (>= (session-best-height s) hh)))
        (send s +msg-get-headers+ (encode-get-headers loc))))
    (assign-missing node (by-best-height node))))

;;; --- blocks -----------------------------------------------------------------

(defun block-error-score (e)
  (case (chain-error-kind e)
    (:invalid-pow (cons +score-invalid+ "invalid RandomX PoW in block"))
    (:bad-timestamp (if (search "too far in future" (or (chain-error-detail e) "")) nil
                        (cons +score-invalid+ "invalid consensus block")))
    ((:block-too-large :bad-version :bad-target-bits :bad-merkle-root :bad-coinbase :invalid-tx :invalid-block)
     (cons +score-invalid+ "invalid consensus block"))
    (t nil)))

(defun body-shape-ok-p (cs blk)
  "Out-of-order body sanity against its known header (p2p.rs 4207-4235)."
  (let* ((h (block-header-of blk)) (e (chain-entry cs (block-hash h))) (txs (block-transactions blk)))
    (and e (equalp (to-bytes (entry-header e)) (to-bytes h)) txs
         (<= (length (to-bytes blk)) +max-block-size+)
         (equalp (header-merkle-root h) (compute-merkle-root txs))
         (= (length txs) (length (remove-duplicates (mapcar #'txid txs) :test #'equalp))))))

(defun handle-block (s p)
  (let ((node (session-node s)))
    (when (> (length p) +max-block-size+)
      (return-from handle-block (misbehave s +score-invalid+ "block payload exceeds MAX_BLOCK_SIZE")))
    (let ((blk (ignore-errors (block-from-bytes p))))
      (unless blk (return-from handle-block (misbehave s +score-malformed+ "malformed block bytes")))
      (let ((hash (block-hash (block-header-of blk))))
        (remhash hash (session-inflight s))
        (process-block node s blk hash (session-ip s))))))

(defun process-block (node s blk hash source-ip)
  "add-block BLK from session S (may be NIL when draining); relay and drain on success."
  (let ((cs (node-chain node)))
    (handler-case
        (multiple-value-bind (height tip-p confirmed requeued) (with-chain (node) (store-add-block (node-store node) blk))
          (finish-block-dandelion node confirmed requeued)
          (when s (raise-best-height s height))
          (log-at 1 "block ~d ~a~:[ (side branch)~;~]" height (subseq (hex-string hash) 0 16) tip-p)
          (when (and tip-p (>= height (with-chain (node) (chain-header-height cs))))
            (relay-block node blk height s))
          (drain-pending node hash)
          (when s (assign-missing node (list s))))
      (chain-error (e)
        (case (chain-error-kind e)
          (:duplicate-block
           (when s
             (let ((en (with-chain (node) (chain-entry cs hash))))
               (when en (raise-best-height s (entry-height en))))
             (assign-missing node (list s))))
          (:unknown-parent
           (when s
             (if (with-chain (node) (chain-has-header-p cs hash))
                 (if (with-chain (node) (body-shape-ok-p cs blk))
                     (let ((h (entry-height (with-chain (node) (chain-entry cs hash)))))
                       (raise-best-height s h)
                       (buffer-pending node blk hash h source-ip s))
                     (misbehave s +score-invalid+ "invalid out-of-order block body for known header"))
                 (send s +msg-get-headers+ (encode-get-headers (with-chain (node) (header-locator cs)))))))
          (t (let ((sc (block-error-score e)))
               (when (too-far-in-future-p e) (with-chain (node) (note-clock-skew-warning cs)))
               (log-at 1 "block ~a rejected: ~a" (subseq (hex-string hash) 0 16) e)
               (when sc
                 (if s (misbehave s (car sc) (cdr sc)) (score-ip node source-ip (car sc) (cdr sc)))))))))))

(defun score-ip (node ip score reason) (record-misbehavior node ip score reason))

(defun buffer-pending (node blk hash height ip &optional sender)
  "p2p.rs buffer_pending_block: evict highest-height entries while over a cap, unless the
newcomer is the highest, in which case it is dropped."
  (let ((pend (node-pending node)) (size (length (to-bytes blk))))
    (unless (gethash hash pend)
      (loop while (or (>= (hash-table-count pend) +max-pending-blocks+)
                      (> (+ (node-pending-bytes node) size) +max-pending-bytes+))
            do (let ((hi nil))
                 (maphash (lambda (k v) (when (or (null hi) (> (second v) (second (cdr hi)))) (setf hi (cons k v)))) pend)
                 (if (and hi (> (second (cdr hi)) height))
                     (progn (decf (node-pending-bytes node) (fourth (cdr hi))) (remhash (car hi) pend))
                     (return-from buffer-pending nil))))
      (setf (gethash hash pend) (list blk height ip size sender))
      (incf (node-pending-bytes node) size))))

(defun drain-pending (node parent-hash)
  "Breadth-first: connect buffered children of PARENT-HASH (p2p.rs accept_block_and_drain).
Failures are scored against the IP that sent the buffered body."
  (let ((queue (list parent-hash)) (cs (node-chain node)))
    (loop while queue
          do (let ((ph (pop queue)) (children '()))
               (maphash (lambda (k v) (when (equalp (header-prev-hash (block-header-of (first v))) ph)
                                        (push (cons k v) children)))
                        (node-pending node))
               (dolist (c children)
                 (destructuring-bind (hash blk height ip size &optional sender) c
                   (declare (ignore height))
                   (remhash hash (node-pending node))
                   (decf (node-pending-bytes node) size)
                   (handler-case
                       (multiple-value-bind (h tip confirmed requeued)
                           (with-chain (node) (store-add-block (node-store node) blk))
                         (when (and sender (not (session-closed sender))) (raise-best-height sender h))
                         (log-at 1 "block ~d ~a~:[ (side branch)~;~] (buffered)" h (subseq (hex-string hash) 0 16) tip)
                         (when (and tip (>= h (with-chain (node) (chain-header-height cs))))
                           (relay-block node blk h sender))
                         (finish-block-dandelion node confirmed requeued)
                         (setf queue (append queue (list hash))))
                     (chain-error (e)
                       (log-at 1 "buffered block ~a from ~a rejected: ~a" (subseq (hex-string hash) 0 16) ip e)
                       (let ((sc (block-error-score e)))
                         (when sc (record-misbehavior node ip (car sc) (cdr sc))))))))))))

(defun relay-block (node blk height source)
  "Push BLOCK to every HELLO'd session except SOURCE within 16 blocks (broadcast_block filter)."
  (let ((bytes (to-bytes blk)))
    (dolist (x (live-sessions node))
      (when (and (not (eq x source)) (session-hello-p x)
                 (<= height (+ (session-best-height x) +broadcast-block-max-behind+))
                 (has-capacity-p x (length bytes)))
        (send x +msg-block+ bytes)))))

;;; --- maintenance (p2p.rs start_p2p maintenance thread, maintain_peers) ---------

(defun maintain-peers (node poll-peers)
  (let* ((tn (now))
         (cs (node-chain node))
         (caught-up (with-chain (node) (>= (chain-height cs) (chain-header-height cs))))
         (drop '()) (to-dial '()))
    (with-state (node)
      (prune-expired-bans node)
      ;; keepalive
      (dolist (s (live-sessions node))
        (let ((pp (session-pending-ping s)))
          (if pp
              (when (>= (- tn (cdr pp)) +ping-timeout+) (push s drop))
              (when (>= (- tn (session-last-seen s)) +ping-interval+)
                (let ((nonce (random (expt 2 64) *dial-random*)))
                  (setf (session-pending-ping s) (cons nonce tn))
                  (unless (send s +msg-ping+ (u64le nonce)) (push s drop)))))))
      (dolist (s drop) (log-at 1 "ping timeout ~a" (session-label s)) (close-session s))
      ;; DNS-seed graduation, once caught up
      (when (and caught-up
                 (or (>= (non-seed-outbound-count node) +min-non-seed-outbound+)
                     (and (>= (outbound-count node) +max-outbound+) (fresh-non-seed-candidate-p node))))
        (let ((victim nil))
          (dolist (s (live-sessions node))
            (when (and (outbound-p s) (session-dns-seed-p s) (zerop (hash-table-count (session-inflight s)))
                       (>= (- tn (session-connected-at s)) +seed-bootstrap-min-age+)
                       (or (null victim) (< (session-connected-at s) (session-connected-at victim))))
              (setf victim s)))
          (when victim (log-at 1 "releasing DNS seed ~a" (session-label victim)) (close-session victim))))
      ;; seed-mode rotation
      (when (and (node-seed-mode node) (plusp (node-max-inbound node)))
        (let ((soft (max 1 (floor (node-max-inbound node) 2))) (in (inbound-count node)))
          (when (and (> in soft) (>= (gossipable-community-count node) 4))
            (let ((idle (sort (remove-if-not
                               (lambda (s) (and (inbound-p s) (session-served-peers s)
                                                (zerop (hash-table-count (session-inflight s)))
                                                (>= (- tn (session-connected-at s)) +seed-mode-peer-ttl+)
                                                (or (null (session-last-sync-served s))
                                                    (>= (- tn (session-last-sync-served s)) +seed-mode-sync-grace+))))
                               (live-sessions node))
                              #'< :key #'session-connected-at)))
              (loop for s in idle repeat (min 4 (- in soft)) do (close-session s :note nil))))))
      (setf to-dial (select-dial-candidates node))
      (when (and poll-peers
                 (or (< (outbound-count node) +max-outbound+)
                     (< (hash-table-count (node-known-addrs node)) (* 2 +max-outbound+))
                     (some (lambda (s) (and (outbound-p s) (session-dns-seed-p s))) (live-sessions node))))
        (dolist (s (live-sessions node))
          (when (session-hello-p s) (send s +msg-get-peers+ (octets 0))))))
    (dolist (a to-dial) (spawn-outbound-connect node a))))

(defun gossipable-community-count (node)
  (let ((n 0))
    (maphash (lambda (a e)
               (unless (or (ka-dns-seed-p e) (plusp (ka-failures e)))
                 (multiple-value-bind (ip port) (parse-socket-addr a)
                   (unless (or (and ip (banned-ip-p node ip)) (self-target-p node a ip port)) (incf n)))))
             (node-known-addrs node))
    n))


(defun maintenance-loop (node defer-dns)
  (let* ((t0 (now))
         (last-maint t0) (last-poll t0) (last-sync t0) (last-dns t0) (last-save t0) (last-mempool t0)
         (dns-deadline (and defer-dns (+ t0 +dns-seed-startup-delay+))))
    (loop
      (sleep 0.2)
      (when (node-stopping node) (return))
      (handler-case
          (let ((tn (now)))
            (dandelion-tick node)
            (when (and dns-deadline (>= tn dns-deadline))
              (setf dns-deadline nil)
              (when (< (non-seed-outbound-count node) +min-non-seed-outbound+) (spawn-dns-seed-resolution node)))
            (when (>= (- tn last-maint) +maintenance-interval+)
              (setf last-maint tn)
              (let ((poll (>= (- tn last-poll) +peers-poll-interval+)))
                (when poll (setf last-poll tn))
                (maintain-peers node poll)))
            (when (>= (- tn last-sync) +sync-interval+)
              (setf last-sync tn)
              (sb-concurrency:send-message (node-work node) (list :sync-tick)))
            (when (>= (- tn last-dns) +dns-seed-retry-interval+)
              (setf last-dns tn)
              (when (or (null (live-sessions node))
                        (and (< (outbound-count node) 2) (not (fresh-non-seed-candidate-p node))))
                (spawn-dns-seed-resolution node)))
            (when (>= (- tn last-save) +peers-save-interval+)
              (setf last-save tn)
              (save-peers node))
            (when (>= (- tn last-mempool) +mempool-maint-interval+)
              (setf last-mempool tn)
              (sb-concurrency:send-message (node-work node) (list :call (lambda () (maintain-mempool node))))))
        (error (e) (log-at 0 "maintenance error: ~a" e))))))

;;; --- lifecycle ----------------------------------------------------------------

(defun warm-randomx (node)
  "Build the RandomX VM for the next block's seed off the chain lock (~14 s), so the
first relayed block is not held up by it."
  (handler-case
      (let* ((cs (node-chain node))
             (seed (with-chain (node) (randomx-seed-for cs (1+ (chain-height cs)) (chain-tip-hash cs)))))
        (unless (with-chain (node) (equalp (car (apothecary.chain::chain-rx-cache cs)) seed))
          (let ((vm (apothecary.randomx:make-vm (apothecary.randomx:make-cache seed))))
            (with-chain (node)
              (unless (equalp (car (apothecary.chain::chain-rx-cache cs)) seed)
                (setf (apothecary.chain::chain-rx-cache cs) (cons seed vm))))
            (log-at 1 "RandomX cache ready"))))
    (error (e) (log-at 0 "RandomX warmup failed: ~a" e))))

(defun network-defaults (name)
  "(values p2p-port dns-seeds) per params.rs."
  (ecase name
    (:mainnet (values 18333 '("seed1.scruple.money:18333" "seed2.scruple.money:18333"
                              "seed3.scruple.money:18333" "vm-2294.lnvps.cloud:18333")))
    (:testnet (values 28333 '("seed1.testnet.scruple.money:28333" "seed2.testnet.scruple.money:28333"
                              "seed3.testnet.scruple.money:28333")))
    (:devnet (values 18333 '()))))

(defun start-node (&key (network :mainnet) data-dir peers listen external-addr max-inbound
                     seed-mode seeds no-dns-seeds prune)
  "Open the store under DATA-DIR and start P2P like `scruple node`.
PEERS are explicit --peer addresses. LISTEN is the bind address (e.g. \"0.0.0.0:18333\");
NIL means no listener, like --no-listen (HELLO then advertises the empty address).
SEEDS are extra DNS seeds, followed by the built-in ones unless NO-DNS-SEEDS.
PRUNE is --prune N (keep the last N block bodies)."
  (let* ((params (find-network network))
         (store (open-store data-dir params :prune prune))
         (max-in (if listen (min +max-inbound-hard-limit+ (or max-inbound (if seed-mode +seed-mode-max-inbound+ +max-inbound+))) 0))
         (ext (let ((e (and external-addr (string-trim " " external-addr))))
                (and e (plusp (length e)) (<= (utf8-length e) +max-advertised-addr-len+) e)))
         (dns (remove-duplicates (remove "" (mapcar (lambda (s) (string-trim " " s))
                                                    (append seeds (unless no-dns-seeds (nth-value 1 (network-defaults network)))))
                                         :test #'string=)
                                 :test #'string= :from-end t))
         (node (make-instance 'node :params params :store store :listen-addr listen :external-addr ext
                                    :max-inbound max-in :no-announce (zerop max-in) :seed-mode seed-mode
                                    :dns-seeds dns :peers-file (merge-pathnames "peers.json" (pathname data-dir)))))
    (setf (node-effective-listen-addr node) listen)
    (when ext (multiple-value-bind (ip port) (parse-socket-addr ext)
                (when ip (push (cons ip port) (node-external-sock-addrs node)))))
    (with-state (node)
      (dolist (p peers)
        (let ((a (string-trim " " p)))
          (when (and (plusp (length a)) (<= (utf8-length a) +max-advertised-addr-len+) (not (self-target-p node a)))
            (setf (gethash a (node-explicit-peers node)) t)
            (let ((ip (parse-socket-addr a))) (when ip (setf (gethash (ip-key ip) (node-explicit-peer-ips node)) t)))
            (add-known-addr node a t)
            (pushnew a (node-seed-addrs node) :test #'string=))))
      (setf (node-seed-addrs node) (reverse (node-seed-addrs node)))
      (when (probe-file (node-peers-file node))
        (handler-case
            (let ((added (count-if (lambda (a) (add-known-addr node a nil)) (load-peers-file (node-peers-file node)))))
              (when (plusp added) (log-at 1 "loaded ~d saved peer(s) from ~a" added (node-peers-file node))))
          (error (e) (log-at 0 "ignoring unreadable peers file: ~a" e)))))
    (log-at 1 "store ~a: height ~d (~d stored blocks)" data-dir (chain-height (store-chain store))
            (store-block-count store))
    (push (sb-thread:make-thread #'worker-loop :arguments (list node) :name "p2p chain worker") (node-threads node))
    (push (sb-thread:make-thread #'warm-randomx :arguments (list node) :name "randomx warmup") (node-threads node))
    (when listen (open-listener node listen))
    (let* ((targets (copy-list (node-seed-addrs node)))
           (extra (with-state (node)
                    (loop for a being the hash-keys of (node-known-addrs node) using (hash-value e)
                          unless (or (ka-dns-seed-p e) (member a targets :test #'string=)) collect a)))
           (defer (>= (+ (length targets) (length extra)) +min-non-seed-peers-for-delay+)))
      (dolist (a (shuffle extra))
        (when (>= (length targets) +max-outbound+) (return))
        (setf targets (append targets (list a))))
      (dolist (a targets) (spawn-outbound-connect node a))
      (if defer
          (when (and ext (not (parse-socket-addr ext)))
            (sb-thread:make-thread (lambda () (resolve-external-addr node)) :name "external addr"))
          (spawn-dns-seed-resolution node))
      (push (sb-thread:make-thread #'maintenance-loop :arguments (list node defer) :name "p2p maintenance")
            (node-threads node)))
    (when listen
      (push (sb-thread:make-thread #'accept-loop :arguments (list node) :name "p2p accept") (node-threads node)))
    node))

(defun add-peer (node addr)
  "RPC add_peer (p2p.rs 2213-2236): NIL on success, else Rust's error string."
  (let* ((a (string-trim " " addr))
         (target (and (plusp (length a)) (<= (utf8-length a) +max-advertised-addr-len+)
                      (ignore-errors (first (resolve-all a))))))
    (cond ((or (zerop (length a)) (> (utf8-length a) +max-advertised-addr-len+)) "invalid peer address")
          ((null target) (format nil "failed to resolve peer ~a" a))
          (t (destructuring-bind (ip . port) target
               (with-state (node)
                 (cond ((self-target-p node a ip port) (return-from add-peer "cannot connect to self"))
                       ((banned-ip-p node ip)
                        (return-from add-peer (format nil "peer IP ~a is currently banned" (ip-string ip))))
                       ((and (>= (outbound-count node) +max-outbound+) (not (already-connected-p node a ip port)))
                        (return-from add-peer "outbound peer slot limit reached")))
                 (setf (gethash a (node-explicit-peers node)) t
                       (gethash (ip-key ip) (node-explicit-peer-ips node)) t)
                 (add-known-addr node a t)))
             (spawn-outbound-connect node a)
             nil))))

(defun node-peer-infos (node)
  "p2p.rs peer_infos: plists in PeerInfo field order, sorted by id."
  (with-state (node)
    (let ((tn (now)))
      (sort (mapcar (lambda (s)
                      (list :id (session-id s)
                            :addr (or (session-advertised s) (session-dial-addr s) (session-remote-addr s))
                            :advertised-addr (session-advertised s)
                            :direction (if (outbound-p s) "outbound" "inbound")
                            :best-height (session-best-height s)
                            :misbehavior-score (car (gethash (session-ip s) (node-scores node) '(0)))
                            :connected-secs (floor (- tn (session-connected-at s)))
                            :last-seen-secs (floor (- tn (session-last-seen s)))
                            :rtt-ms (session-rtt s)))
                    (live-sessions node))
            #'< :key #'second))))

(defun node-ban-list (node)
  "p2p.rs ban_list: plists sorted by IP string."
  (with-state (node)
    (prune-expired-bans node)
    (let ((tn (now)) (out '()))
      (maphash (lambda (ip b)
                 (push (list :ip ip :score (ban-score b) :reason (ban-reason b) :banned-at (ban-banned-at b)
                             :expires-at (ban-expires-unix b) :remaining-secs (max 0 (floor (- (ban-expires-at b) tn))))
                       out))
               (node-bans node))
      (sort out #'string< :key #'second))))

(defun node-dandelion-stem-pool-len (node) (with-state (node) (hash-table-count (dl-stem-pool (node-dandelion node)))))

(defun stop-node (node)
  (unless (node-stopping node) (save-peers node))
  (setf (node-stopping node) t)
  (when (node-listener node) (shutdown-socket (node-listener node)))
  (dolist (s (live-sessions node)) (close-session s :note nil))
  (sb-concurrency:send-message (node-work node) :stop)
  (sleep 0.5)
  (with-chain (node) (close-store (node-store node)))
  node)

(defun node-peer-summary (node)
  (mapcar (lambda (s) (list (session-label s) :height (session-best-height s) :rtt (session-rtt s)
                            :inflight (hash-table-count (session-inflight s))
                            :advertised (session-advertised s)))
          (live-sessions node)))
