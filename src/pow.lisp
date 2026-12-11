;;;; Scruple network parameters, genesis, compact targets, work, per-block LWMA
;;;; difficulty, median-time-past and RandomX seed heights (SPEC.md §5-§7),
;;;; mirroring the reference node's params.rs / pow.rs / chain.rs integer math,
;;;; including its U256 saturation points.

(in-package #:apothecary.consensus)

(export '(network-params network-name network-target-block-time network-coinbase-maturity
          network-initial-target-bits network-max-target-bits network-genesis-timestamp
          network-genesis-seed network-p2p-magic network-p2p-port network-rpc-port
          *mainnet* *testnet* *devnet* find-network
          +block-reward+ +lwma-window+ +randomx-epoch-length+ +randomx-epoch-lag+
          +max-future-block-time+ +block-version+ +max-block-size+
          genesis-preimage genesis-commitment genesis-randomx-seed genesis-block
          bits->target target->bits work-from-bits hash-meets-target-p
          next-target-bits median-time-past randomx-seed-height))

(defconstant +block-reward+ 100000000)
(defconstant +lwma-window+ 60)
(defconstant +randomx-epoch-length+ 2048)
(defconstant +randomx-epoch-lag+ 64)
(defconstant +max-future-block-time+ 1200)
(defconstant +block-version+ 1)
(defconstant +max-block-size+ 1000000)
(defconstant +u64-max+ (1- (expt 2 64)))
(defconstant +u256-max+ (1- (expt 2 256)))

(defclass network-params ()
  ((name :initarg :name :reader network-name)
   (target-block-time :initarg :target-block-time :reader network-target-block-time)
   (coinbase-maturity :initarg :coinbase-maturity :reader network-coinbase-maturity)
   (initial-target-bits :initarg :initial-target-bits :reader network-initial-target-bits)
   (max-target-bits :initarg :max-target-bits :reader network-max-target-bits)
   (genesis-timestamp :initarg :genesis-timestamp :reader network-genesis-timestamp)
   (genesis-seed :initarg :genesis-seed :reader network-genesis-seed)
   (p2p-magic :initarg :p2p-magic :reader network-p2p-magic)
   (p2p-port :initarg :p2p-port :reader network-p2p-port)
   (rpc-port :initarg :rpc-port :reader network-rpc-port)))

(defun ascii-octets (s) (map 'octets #'char-code s))

(defparameter *mainnet*
  (make-instance 'network-params :name :mainnet :target-block-time 300 :coinbase-maturity 24
                 :initial-target-bits #x1e0fffff :max-target-bits #x1f7fffff
                 :genesis-timestamp 1796421600 :genesis-seed "scruple-mainnet-genesis-v1"
                 :p2p-magic (ascii-octets "XSL1") :p2p-port 18333 :rpc-port 18332))

(defparameter *testnet*
  (make-instance 'network-params :name :testnet :target-block-time 300 :coinbase-maturity 6
                 :initial-target-bits #x1f0fffff :max-target-bits #x207fffff
                 :genesis-timestamp 1796256000 :genesis-seed "scruple-testnet-genesis-v1"
                 :p2p-magic (ascii-octets "XSLT") :p2p-port 28333 :rpc-port 28332))

(defparameter *devnet*
  (make-instance 'network-params :name :devnet :target-block-time 300 :coinbase-maturity 2
                 :initial-target-bits #x200fffff :max-target-bits #x207fffff
                 :genesis-timestamp 1796256000 :genesis-seed "scruple-devnet-genesis-v1"
                 :p2p-magic (ascii-octets "XSLD") :p2p-port 18333 :rpc-port 18332))

(defun find-network (name)
  (ecase name (:mainnet *mainnet*) (:testnet *testnet*) (:devnet *devnet*)))

;;; --- genesis (SPEC §7) ------------------------------------------------------

(defun genesis-preimage (params)
  (let ((enc (make-encoder)))
    (write-bytes enc (ascii-octets (network-genesis-seed params)))
    (write-u64-le enc (network-genesis-timestamp params))
    (encoder-bytes enc)))

(defun genesis-commitment (params)
  (hash-domain "scruple-genesis-v1" (genesis-preimage params)))

(defun genesis-randomx-seed (params)
  (hash-domain "scruple-rx-genesis" (genesis-preimage params)))

(defun genesis-block (params)
  (let* ((commitment (genesis-commitment params))
         (coinbase (make-instance 'transaction
                                  :coinbase-height 0
                                  :outputs (list (make-instance 'output
                                                                :addr-version +addr-version-v1+
                                                                :addr-hash commitment
                                                                :amount +block-reward+))))
         (txs (list coinbase)))
    (make-instance 'scruple-block
                   :header (make-instance 'block-header
                                          :version +block-version+
                                          :prev-hash commitment
                                          :merkle-root (compute-merkle-root txs)
                                          :timestamp (network-genesis-timestamp params)
                                          :target-bits (network-initial-target-bits params)
                                          :nonce 0)
                   :transactions txs)))

;;; --- compact targets and work (SPEC §5.1, pow.rs) ----------------------------

(defun bits->target (bits)
  "256-bit target for compact BITS, or NIL if BITS is invalid."
  (let ((exp (ash bits -24))
        (mant (logand bits #xffffff)))
    (unless (or (zerop exp) (> exp 32) (zerop mant) (logtest mant #x800000))
      ;; The 3 mantissa bytes go big-endian at byte index 32-exp of a 32-byte buffer.
      (let ((target 0)
            (start (max 0 (- 32 exp))))
        (loop for i below 3
              for idx = (+ start i)
              when (< idx 32)
                do (setf target (logior target (ash (ldb (byte 8 (* 8 (- 2 i))) mant)
                                                   (* 8 (- 31 idx))))))
        (unless (zerop target) target)))))

(defun target->bits (target)
  "Canonical compact encoding of TARGET (pow.rs target_to_bits)."
  (if (zerop target)
      #x01010000
      (let* ((first-nonzero (- 32 (ceiling (integer-length target) 8)))
             (exp (- 32 first-nonzero))
             (mant 0))
        (dotimes (i 3)
          (setf mant (ash mant 8))
          (let ((idx (+ first-nonzero i)))
            (when (< idx 32)
              (setf mant (logior mant (ldb (byte 8 (* 8 (- 31 idx))) target))))))
        (when (logtest mant #x800000)
          (setf mant (ash mant -8))
          (incf exp))
        (if (> exp 32)
            #x207fffff
            (logior (ash exp 24) (logand mant #x7fffff))))))

(defun work-from-bits (bits)
  "floor(2^256 / (target + 1)), or NIL for invalid BITS."
  (let ((target (bits->target bits)))
    (when target
      (if (= target +u256-max+)
          1
          (1+ (floor (- +u256-max+ target) (1+ target)))))))

(defun hash-meets-target-p (hash bits)
  "HASH (32 bytes, read big-endian) <= target(BITS)."
  (let ((target (bits->target bits)))
    (and target
         (<= (loop with v = 0 for b across hash do (setf v (logior (ash v 8) b)) finally (return v))
             target))))

;;; --- per-block LWMA (SPEC §6, pow.rs next_target_bits) -----------------------

(defun sat (x max) (min x max))

(defun next-target-bits (params recent-headers)
  "Required target bits for the block after the last of RECENT-HEADERS (a list
ordered oldest -> newest, ending at the parent; up to 61 are used)."
  (when (< (length recent-headers) 2)
    (return-from next-target-bits (network-initial-target-bits params)))
  (let* ((max-target (bits->target (network-max-target-bits params)))
         (tt (max 1 (network-target-block-time params)))
         (max-dt (max 1 (sat (* tt 6) +u64-max+)))
         (slice (last recent-headers (1+ +lwma-window+)))
         (n (1- (length slice)))
         (weighted 0)
         (sum-work 0)
         (previous-ts (header-timestamp (first slice))))
    (loop for k from 1
          for hdr in (rest slice)
          do (let* ((this-ts (max (header-timestamp hdr) (sat (1+ previous-ts) +u64-max+)))
                    (dt (min max-dt (max 1 (- this-ts previous-ts)))))
               (setf previous-ts this-ts
                     weighted (sat (+ weighted (sat (* k dt) +u64-max+)) +u64-max+)
                     sum-work (sat (+ sum-work (or (work-from-bits (header-target-bits hdr)) 1))
                                   +u256-max+))))
    (let* ((expected (floor (sat (* (sat (* tt n) +u64-max+) (1+ n)) +u64-max+) 2))
           (avg-work (floor sum-work n))
           ;; U256::mul_div_u64 saturates to U256::MAX if the quotient overflows.
           (next-work (sat (floor (* avg-work (max expected 1)) (max weighted 1)) +u256-max+))
           (raw-target (if (zerop next-work)
                           max-target
                           (max 1 (floor +u256-max+ next-work))))
           (tip-target (min (or (bits->target (header-target-bits (car (last slice)))) max-target)
                            max-target))
           (min-step (min (max (floor tip-target 2) 1) max-target))
           (max-step (max (min (sat (* tip-target 2) +u256-max+) max-target) min-step))
           (clamped (min (max raw-target min-step) max-step max-target)))
      (target->bits clamped))))

(defun median-time-past (recent-headers)
  "Element len/2 of the sorted timestamps of the last (up to 11) RECENT-HEADERS."
  (let ((times (sort (mapcar #'header-timestamp (last recent-headers 11)) #'<)))
    (nth (floor (length times) 2) times)))

(defun randomx-seed-height (height)
  "Height whose block hash keys RandomX at HEIGHT, or NIL for the genesis epoch seed."
  (if (< height (+ +randomx-epoch-length+ +randomx-epoch-lag+))
      nil
      (* (floor (- height +randomx-epoch-lag+) +randomx-epoch-length+) +randomx-epoch-length+)))
