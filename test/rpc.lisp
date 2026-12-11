;;;; JSON-RPC checks against the reference node's own answers.
;;;;   - test/fixtures/rpc/json.txt: request bodies and the Rust node's response
;;;;     (serde_json errors with line/column, invalid types, recursion limit ...).
;;;;   - test/fixtures/rpc/http.txt: raw HTTP requests and the Rust node's raw
;;;;     responses (status lines, 401/405/408/413/431, header limits, Basic auth),
;;;;     replayed against an in-process server.
;;;;   - address / hex / base64 / cookie helpers, ryu float output.
;;;;   - every chain method on a synthetic devnet chain (PoW off, signatures off):
;;;;     utxos, seen_addresses, address_history, get_tx (mempool and --txindex),
;;;;     get_block verbose, get_headers, and the RPC indexes across a reorg.
;;;; Fixtures were recorded from a live Rust devnet node (rpc.rs, serde_json 1.0.157).
;;;;   sbcl --script test/rpc.lisp

(require :asdf)
(let ((root (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*))))
  (push root asdf:*central-registry*)
  (push (merge-pathnames "../natrium/" root) asdf:*central-registry*))
(let ((*error-output* (make-broadcast-stream))) (asdf:load-system "apothecary"))

(defpackage #:apothecary.rpc-test
  (:use #:cl #:apothecary.consensus #:apothecary.chain #:apothecary.store #:apothecary.rpc))
(in-package #:apothecary.rpc-test)

(defvar *pass* 0)
(defvar *fails* 0)
(defun check (what ok)
  (if ok (incf *pass*) (progn (incf *fails*) (format t "FAIL ~a~%" what)))
  ok)

(defparameter *root* (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*)))
(defun fixture (name) (merge-pathnames (format nil "test/fixtures/rpc/~a" name) *root*))

(defun unhex* (s)
  (let ((v (make-array (floor (length s) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length v) v) (setf (aref v i) (parse-integer s :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun split-tabs (line)
  (loop with start = 0 for pos = (position #\Tab line :start start)
        collect (subseq line start pos) while pos do (setf start (1+ pos))))

(defun fixture-rows (name)
  (with-open-file (in (fixture name) :external-format :utf-8)
    (loop for line = (read-line in nil) while line
          unless (or (zerop (length line)) (char= (char line 0) #\#)) collect (split-tabs line))))

(defun has (haystack needle) (and (search needle haystack) t))
(defun occurrences (haystack needle)
  (loop with start = 0 for pos = (search needle haystack :start2 start)
        while pos count t do (setf start (1+ pos))))

;;; --- 1. request decoding: serde_json::from_slice::<RpcRequest> -------------------

(let ((n 0))
  (dolist (row (fixture-rows "json.txt"))
    (destructuring-bind (body expected) row
      (incf n)
      (let ((got (handler-case (apothecary.rpc:handle-rpc-body nil (unhex* body))
                   (error (e) (format nil "LISP ERROR ~a" e)))))
        (check (format nil "json ~a: ~a" body got) (string= got expected)))))
  (check "json fixture count" (= n 180)))

;;; --- 2. output: ryu floats, escapes, sorted keys --------------------------------

(dolist (c '((1d0 "1.0") (0.5d0 "0.5") (1d16 "1e16") (1d15 "1000000000000000.0") (1.5d-7 "1.5e-7")
             (0.0001d0 "0.0001") (0.00001d0 "0.00001") (0.000001d0 "1e-6") (123.456d0 "123.456") (0d0 "0.0")
             (1.2345678901234567d20 "1.2345678901234567e20") (4.9406564584124654d-324 "5e-324")
             (0.1d0 "0.1") (2.5d0 "2.5") (1d300 "1e300")))
  (check (format nil "ryu ~a" (first c)) (string= (apothecary.rpc::ryu-format (first c)) (second c))))
(check "json escapes"
       (string= (json-encode (format nil "a\"b\\c~c~c~c~c/é" (code-char 10) (code-char 1) (code-char 31) (code-char 127)))
                (format nil "\"a\\\"b\\\\c\\n\\u0001\\u001f~c/é\"" (code-char 127))))
(check "sorted keys" (string= (json-encode (apothecary.rpc::obj "b" 1 "a" :null "c" (apothecary.rpc::arr '(:true :false))))
                              "{\"a\":null,\"b\":1,\"c\":[true,false]}"))

;;; --- 3. addresses, hex, base64, cookies ---------------------------------------------

(let ((h "470e63cc7e6f5656439815e9c32fff57c5e09c22230d3debb7bd360fcfe8fd58"))
  (multiple-value-bind (v hash) (parse-address-for-network "dxsl1pgu8x8nr7dat9vsuczh5uxtll2lz7p8pzyvxnm6ahh5mqlnlgl4vq6ye00w" :devnet)
    (check "bech32m devnet" (and (eql v 1) (string= (apothecary.rpc::hex hash) h))))
  (multiple-value-bind (v hash) (parse-address-for-network "  DXSL1PGU8X8NR7DAT9VSUCZH5UXTLL2LZ7P8PZYVXNM6AHH5MQLNLGL4VQ6YE00W " :devnet)
    (check "bech32m uppercase" (and (eql v 1) (string= (apothecary.rpc::hex hash) h))))
  (check "bech32m network mismatch"
         (string= (nth-value 1 (parse-address-for-network "dxsl1pgu8x8nr7dat9vsuczh5uxtll2lz7p8pzyvxnm6ahh5mqlnlgl4vq6ye00w" :mainnet))
                  "address network mismatch: address is for Devnet (dxsl1...), but active network is Mainnet (xsl1...)"))
  (check "bech32m checksum"
         (string= (nth-value 1 (parse-address-for-network "dxsl1pgu8x8nr7dat9vsuczh5uxtll2lz7p8pzyvxnm6ahh5mqlnlgl4vq6ye00q" :devnet))
                  "invalid Bech32m address checksum (possible typo)"))
  (multiple-value-bind (v hash) (parse-address-for-network (format nil "xsl2:~a" h) :mainnet)
    (check "legacy v2" (and (eql v 2) (string= (apothecary.rpc::hex hash) h))))
  (check "legacy version" (string= (nth-value 1 (parse-address-for-network (format nil "xsl3:~a" h) :devnet))
                                   "unsupported address version 3"))
  (check "format address" (string= (format-address 1 (unhex* h)) (format nil "xsl1:~a" h))))
(dolist (c '(("xsl1:zz" "address hash must be 64 hex chars (32 bytes)")
             ("zz1qqqqqqqq" "unknown Scruple address prefix \"zz\" (expected 'xsl', 'txsl', or 'dxsl')")
             ("Xsl1qqqqqqqq" "Bech32m address must not mix uppercase and lowercase characters")
             ("xsl1bqqqqqqq" "invalid Bech32m character 'b'")
             ("a b" "Bech32m address contains invalid ASCII characters")
             ("txsl" "invalid address format (expected Bech32m xsl1.../txsl1.../dxsl1... or xsl1:<64-hex>)")))
  (check (format nil "address error ~a" (first c))
         (string= (nth-value 1 (parse-address-for-network (first c) :devnet)) (second c))))
(dolist (c `(("abc" "Odd number of digits") ("zz" "Invalid character 'z' at position 0")
             ("0g" "Invalid character 'g' at position 1") (,(format nil "a~c" (code-char 10)) "Invalid character '\\n' at position 1")
             ("éé" "Invalid character 'Ã' at position 0") (,(format nil "~c~c~c" (code-char #xa0) #\a #\b) "Invalid character 'Â' at position 0")))
  (check (format nil "hex error ~s" (first c)) (equal (nth-value 1 (apothecary.rpc::hex-decode (first c))) (second c))))
(check "base64" (equalp (apothecary.rpc::decode-base64 "dXNlcjpwYXNz") (map 'vector #'char-code "user:pass")))
(check "base64 bad padding" (null (apothecary.rpc::decode-base64 "dXNlcjpwYXN=")))
(check "base64 ws" (equalp (apothecary.rpc::decode-base64 (format nil "dXNl~ccjpw YXNz" #\Tab)) (map 'vector #'char-code "user:pass")))
(let ((tok "0123456789abcdef0123456789abcdef"))
  (check "auth header cookie" (apothecary.rpc::verify-auth tok (format nil "  ~a " tok) nil))
  (check "auth basic user:pass" (apothecary.rpc::verify-auth tok nil "Basic X19jb29raWVfXzowMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg=="))
  (check "auth basic wrong" (not (apothecary.rpc::verify-auth tok "nope" "Basic dTp3cm9uZw==")))
  (check "auth panic boundary" (handler-case (progn (apothecary.rpc::verify-auth tok nil "Basicé") nil)
                                 (apothecary.rpc::rust-panic () t))))
(check "static token short" (string= (nth-value 1 (validate-static-rpc-token "abc"))
                                     "static RPC token too short (3 chars; minimum is 32 non-whitespace ASCII characters; tip: generate one with `openssl rand -hex 32`)"))
(check "static token ok" (string= (validate-static-rpc-token "  0123456789abcdef0123456789abcdef ") "0123456789abcdef0123456789abcdef"))
(check "static token control" (has (nth-value 1 (validate-static-rpc-token (format nil "0123456789abcdef~c0123456789abcdef" (code-char 7))))
                                   "printable non-whitespace ASCII"))
(check "token path heuristic" (handler-case (progn (resolve-static-rpc-token "./missing.token" nil) nil)
                                (error (e) (has (format nil "~a" e) "does not exist"))))
(let* ((dir (format nil "/tmp/apoth-rpc-unit-~d/" (random 1000000 (make-random-state t))))
       (path (merge-pathnames ".cookie" dir)))
  (ensure-directories-exist dir)
  (let ((c (generate-rpc-cookie dir)))
    (check "cookie 64 hex" (and (= (length c) 64) (every (lambda (ch) (digit-char-p ch 16)) c)))
    (check "cookie file" (string= (with-open-file (s path) (read-line s)) c))
    (check "cookie mode 0600" (= (logand (sb-posix:stat-mode (sb-posix:stat (namestring path))) #o777) #o600))
    (check "cookie read back" (string= (read-rpc-cookie-file path) c))
    (check "cookie rotates" (string/= (generate-rpc-cookie dir) c)))
  (check "no temp files left" (= 1 (length (directory (merge-pathnames "*.*" dir)))))
  (uiop:delete-directory-tree (pathname dir) :validate t))

;;; --- 4. a node without P2P threads, on a synthetic devnet chain ---------------------

(defparameter *p* *devnet*)
(defvar *clock* (+ (network-genesis-timestamp *p*) 100000))
(setf *check-pow* nil *verify-signatures* nil *now-function* (lambda () *clock*))
(defparameter *token* "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
(defparameter *dir* (format nil "/tmp/apoth-rpc-unit-~d/" (random 1000000 (make-random-state t))))

(defun make-test-node ()
  (ensure-directories-exist *dir*)
  (make-instance 'apothecary.p2p::node :params *p* :store (open-store *dir* *p*) :max-inbound 0 :no-announce t))

(defparameter *node* (make-test-node))
(defun cs () (apothecary.p2p:node-chain *node*))
(defun call (method &optional params)
  (apothecary.rpc:handle-rpc-body *node* (sb-ext:string-to-octets
                                          (if params (format nil "{\"method\":\"~a\",\"params\":~a}" method params)
                                              (format nil "{\"method\":\"~a\"}" method))
                                          :external-format :utf-8)))

(defun key (n)
  "(values addr-hash pubkey) for a fake v1 key N."
  (let ((pk (make-array 83 :element-type '(unsigned-byte 8) :initial-element n)))
    (values (address-hash-v1 pk) pk)))
(defun hx (b) (apothecary.rpc::hex b))
(defun out (addr amount) (make-instance 'output :addr-version 1 :addr-hash addr :amount amount))

(defun mine-to (addr)
  (incf *clock* 300)
  (let ((b (build-block-template (cs) addr)))
    (store-add-block (apothecary.p2p:node-store *node*) b)
    b))

(defun spend (inputs outputs)
  "A tx spending INPUTS ((outpoint . utxo)...) with stub signatures from the owners' keys."
  (let* ((pairs (sort (copy-list inputs) #'< :key (lambda (p) (outpoint-key (car p)))))
         (owners (remove-duplicates (mapcar (lambda (p) (output-addr-hash (utxo-output (cdr p)))) pairs) :test #'equalp))
         (auth (mapcar (lambda (a)
                         (let ((n (loop for i from 1 to 50 when (equalp (key i) a) return i)))
                           (make-instance 'single-sig :pubkey (nth-value 1 (key n))
                                                      :sig (make-array 176 :element-type '(unsigned-byte 8) :initial-element 0))))
                       (sort owners #'bytes<))))
    (make-instance 'transaction :inputs (mapcar #'car pairs)
                                :outputs (sort (copy-list outputs) #'apothecary.chain::output<) :auth auth)))

(defun utxo-at (height tx-index out-index)
  (let ((op (make-instance 'outpoint :height height :tx-index tx-index :out-index out-index)))
    (cons op (chain-get-utxo (cs) op))))

(defun addr-index-consistent-p ()
  "The address index equals one rebuilt from the UTXO table."
  (let ((rebuilt (make-hash-table :test 'equalp)) (idx (apothecary.chain::chain-addr-utxos (cs))))
    (maphash (lambda (k u) (push k (gethash (output-addr-hash (utxo-output u)) rebuilt))) (chain-utxos (cs)))
    (and (= (hash-table-count rebuilt) (hash-table-count idx))
         (loop for a being the hash-keys of rebuilt using (hash-value ks)
               always (let ((set (gethash a idx)))
                        (and set (= (length ks) (hash-table-count set)) (every (lambda (k) (gethash k set)) ks)))))))

(multiple-value-bind (k1) (key 1)
  (let ((k2 (key 2)) (k3 (key 3)) (k9 (key 9)))
    (dotimes (i 4) (mine-to k1))                                ; heights 1-4 pay K1
    (check "info height" (has (call "info" "{}") "\"height\":4,"))
    (check "info txindex off" (has (call "info") "\"txindex\":false"))
    (check "utxos k1" (= 4 (occurrences (call "utxos" (format nil "{\"addr_hashes\":[\"~a\"]}" (hx k1))) "\"mature\"")))
    (check "utxos maturity" (has (call "utxos" (format nil "{\"addr_hashes\":[\"~a\"]}" (hx k1)))
                                 "\"mature\":true,\"outpoint\":{\"height\":1,\"out_index\":0,\"tx_index\":0}"))
    (check "utxos immature tip" (has (call "utxos" (format nil "{\"addr_hashes\":[\"~a\"]}" (hx k1)))
                                     "{\"mature\":false,\"outpoint\":{\"height\":4"))
    (check "utxos hash32 arrays" (has (call "utxos" (format nil "{\"addr_hashes\":[\"~a\"]}" (hx k1)))
                                      (format nil "\"addr_hash\":[~{~d~^,~}]" (coerce k1 'list))))
    ;; spend height-1 coinbase: 30000000 to K2, change to K1, fee 1000
    (let* ((tx (spend (list (utxo-at 1 0 0)) (list (out k2 30000000) (out k1 (- +block-reward+ 30000000 1000)))))
           (id (hx (txid tx))))
      (multiple-value-bind (txid fee) (mempool-add (cs) tx)
        (check "mempool add" (and txid (= fee 1000))))
      (check "mempool rpc" (has (call "mempool") (format nil "\"fee\":1000,\"fee_per_byte\":~a" (apothecary.rpc::ryu-format (/ 1000d0 (length (to-bytes tx)))))))
      (let ((g (call "get_tx" (format nil "{\"txid\":\"~a\"}" id))))
        (check "get_tx mempool" (and (has g "\"status\":\"mempool\"") (has g "\"block_hash\":null")
                                     (has g "\"double_spend_detected\":false") (has g (format nil "\"raw_hex\":\"~a\"" (hx (to-bytes tx)))))))
      (let ((h (call "address_history" (format nil "{\"addr_hashes\":[\"~a\"]}" (hx k2)))))
        (check "history mempool received" (and (has h "\"direction\":\"received\"") (has h "\"confirmations\":0")
                                               (has h "\"amount\":30000000") (has h "\"block_height\":null"))))
      (check "seen via mempool" (has (call "seen_addresses" (format nil "{\"addr_hashes\":[\"~a\",\"~a\",\"~a\"]}" (hx k2) (hx k3) (hx k2)))
                                     (format nil "\"result\":[\"~a\"]" (hx k2))))
      (let ((b (mine-to k9)))                                    ; height 5 confirms the tx
        (check "tx confirmed" (= 2 (length (block-transactions b)))))
      (check "mempool empty" (has (call "mempool") "\"count\":0"))
      (check "get_tx needs txindex" (has (call "get_tx" (format nil "{\"txid\":\"~a\"}" id)) "start the node with --txindex"))
      (setf (chain-txindex-enabled-p (cs)) t)
      (let ((g (call "get_tx" (format nil "{\"txid\":\"~a\"}" id))))
        (check "get_tx confirmed" (and (has g "\"status\":\"confirmed\"") (has g "\"block_height\":5")
                                       (has g "\"confirmations\":1") (has g "\"fee\":1000") (has g "\"tx_index\":1")
                                       (has g (format nil "\"address\":\"xsl1:~a\"" (hx k1))))))
      (check "get_tx coinbase" (has (call "get_tx" (format nil "{\"txid\":\"~a\"}" (hx (txid (first (block-transactions (chain-block-at-height (cs) 2)))))))
                                    "\"fee\":0,\"fee_per_byte\":0.0"))
      (let ((h (call "address_history" (format nil "{\"addr_hashes\":[\"~a\"]}" (hx k1)))))
        (check "history sent" (and (has h "\"direction\":\"sent\"") (has h "\"amount\":-30001000") (has h "\"fee\":1000")))
        (check "history mined" (has h "\"direction\":\"mined\""))
        (check "history order newest first" (< (search "\"block_height\":5" h) (search "\"block_height\":4" h))))
      (let ((h (call "address_history" (format nil "{\"addr_hashes\":[\"~a\",\"~a\"]}" (hx k1) (hx k2)))))
        (check "history self" (has h "\"direction\":\"self\"")))
      (check "history paging" (let ((h (call "address_history" (format nil "{\"addr_hashes\":[\"~a\"],\"limit\":1,\"offset\":1}" (hx k1)))))
                                (and (has h "\"block_height\":4") (not (has h "\"block_height\":5")))))
      (let ((v (call "get_block" "{\"height\":5,\"verbose\":true}")))
        (check "verbose block fee" (has v "\"fee\":1000"))
        (check "verbose block inputs" (has v (format nil "\"addr_hash\":\"~a\",\"addr_version\":1,\"address\":\"xsl1:~a\",\"amount\":100000000,\"height\":1,\"out_index\":0,\"tx_index\":0" (hx k1) (hx k1)))))
      (check "get_block by hash" (has (call "get_block" (format nil "{\"hash\":\"~a\"}" (hx (chain-hash-at-height (cs) 3)))) "\"height\":3,"))
      (check "get_headers" (has (call "get_headers" "{\"from_height\":4,\"count\":5}") "\"tip_height\":5}"))
      (check "seen after confirm" (has (call "seen_addresses" (format nil "{\"addr_hashes\":[\"~a\",\"~a\"]}" (hx k3) (hx k2)))
                                       (format nil "\"result\":[\"~a\"]" (hx k2))))
      (check "addr index after connect" (addr-index-consistent-p))
      ;; reorg: a longer branch from height 4 without the tx
      (let* ((fork (chain-hash-at-height (cs) 4)) (parent fork) (*clock* (+ *clock* 0)))
        (dotimes (i 2)
          (incf *clock* 300)
          (let* ((pe (chain-entry (cs) parent)) (h (1+ (entry-height pe)))
                 (txs (list (make-instance 'transaction :coinbase-height h :outputs (list (out k3 +block-reward+)))))
                 (b (make-instance 'scruple-block
                                   :header (make-instance 'block-header :version 1 :prev-hash parent
                                                                        :merkle-root (compute-merkle-root txs)
                                                                        :timestamp (+ (header-timestamp (entry-header pe)) 301)
                                                                        :target-bits (next-target-bits *p* (apothecary.chain::recent-headers-ending-at (cs) parent 61))
                                                                        :nonce 7)
                                   :transactions txs)))
            (store-add-block (apothecary.p2p:node-store *node*) b)
            (setf parent (block-hash (block-header-of b))))))
      (check "reorged" (and (= (chain-height (cs)) 6) (has (call "info") "\"height\":6,")))
      (check "addr index after reorg" (addr-index-consistent-p))
      (check "utxos k2 gone" (has (call "utxos" (format nil "{\"addr_hashes\":[\"~a\"]}" (hx k2))) "\"result\":[]"))
      (check "k9 coinbase gone, still seen" (has (call "seen_addresses" (format nil "{\"addr_hashes\":[\"~a\"]}" (hx k9)))
                                                 (format nil "[\"~a\"]" (hx k9))))
      (check "tx back in mempool" (has (call "get_tx" (format nil "{\"txid\":\"~a\"}" id)) "\"status\":\"mempool\""))
      (check "txindex follows reorg" (null (chain-tx-location (cs) (txid tx))))
      (check "txindex new branch" (equal (chain-tx-location (cs) (txid (first (block-transactions (chain-block-at-height (cs) 6)))))
                                         '(6 . 0))))))

;;; --- 5. raw HTTP against an in-process server ---------------------------------------

(defun http-exchange (port request shutdown)
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (sb-bsd-sockets:socket-connect s #(127 0 0 1) port)
    (unwind-protect
         (let ((st (sb-bsd-sockets:socket-make-stream s :input t :output t :element-type '(unsigned-byte 8)
                                                         :buffering :full)))
           (handler-case (progn (write-sequence request st) (finish-output st)) (error () nil))
           (when shutdown (sb-bsd-sockets:socket-shutdown s :direction :output))
           (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
             (handler-case (loop for b = (read-byte st nil) while b do (vector-push-extend b out))
               (error () nil))
             (coerce out '(simple-array (unsigned-byte 8) (*)))))
      (ignore-errors (sb-bsd-sockets:socket-close s :abort t)))))

(let* ((*rpc-log-stream* nil)
       (srv (start-rpc *node* :bind "127.0.0.1:0" :token *token*)))
  (unwind-protect
       (let ((rows (fixture-rows "http.txt")))
         (check "http fixture count" (= (length rows) 48))
         (dolist (row rows)
           (destructuring-bind (name shut req resp) row
             (let ((got (http-exchange (rpc-server-port srv) (unhex* req) (string= shut "1"))))
               (check (format nil "http ~a: ~a" name (sb-ext:octets-to-string got :external-format :latin-1))
                      (equalp got (unhex* resp)))))))
    (stop-rpc srv)))

(apothecary.store:close-store (apothecary.p2p:node-store *node*))
(uiop:delete-directory-tree (pathname *dir*) :validate t)
(format t "~d passed, ~d failed~%" *pass* *fails*)
(sb-ext:exit :code (if (zerop *fails*) 0 1))
