# Scruple P2P protocol and peer behaviour (reference: Rust node v0.0.6)

This document specifies the wire protocol and peer-facing behaviour of the Rust Scruple
node, written so that a second implementation can be indistinguishable from it on the
wire. The source is authoritative; every claim has a reference.

- `p2p:N` = `scruple/src/p2p.rs` line N (the main subject).
- `chain:N`, `types:N`, `codec:N`, `params:N`, `main:N`, `rpc:N`, `crypto:N` = the
  corresponding file under `scruple/src/`. `gui/...` = the GUI crate in the same workspace.
- Source tree read: `/home/claude/scruple-mining/scruple` (Cargo version `0.0.6`).

Conventions: `u16le`/`u32le`/`u64le` are fixed-width little-endian integers. `varint` is
canonical unsigned LEB128 (section 2.1). `H32` is a 32-byte hash. All lengths are in bytes.

---

## 0. Summary for implementers

The parts that matter most:

1. **No version negotiation.** HELLO has no protocol version, user agent, services,
   nonce, timestamp or network id. It carries only `best_height`, `tip_hash` and a
   listen-address string (p2p:3582-3591). The 4-byte frame magic is the only network
   check.
2. **Both sides send HELLO immediately, without waiting.** The listener queues HELLO as
   soon as it accepts the TCP connection (p2p:3091-3099). The dialer queues
   `HELLO, PING(nonce), GET_PEERS, GET_HEADERS(locator)` straight away
   (p2p:3339-3358), without waiting for the remote HELLO.
3. **Self-connection detection uses the dialer's first PING nonce**, not a HELLO
   nonce (p2p:3805-3833).
4. **Any non-HELLO/PING/PONG frame before HELLO costs +25 and is dropped.** An unknown
   message kind costs +50. A bad magic or an oversized length costs +100, which is an
   immediate 1-hour IP ban (p2p:3719-3736, 4578-4584, 3524-3539). The protocol cannot be
   extended without old nodes banning new ones after two unknown frames.
5. **Ban scores never decay.** They are cleared only when a ban expires, or when the score
   table is full (p2p:2239-2313, 1058-1070).
6. **There is no inv/announce message.** New tips are pushed as full `BLOCK` frames
   (p2p:2454-2479). A block with an unknown header makes the receiver send `GET_HEADERS`
   to the sender (p2p:4253-4255).
7. **Requests that are not served get silence.** That covers an unknown block hash, a
   pruned body or a rate-limited request. There are no reject or notfound messages. The
   requester's only recovery is its 15 s in-flight timeout.
8. **Steady-state cadence is fixed and has no jitter.** `GET_HEADERS` goes to every
   outbound peer every 15 s (p2p:3034, 2762-2772). `GET_PEERS` goes every 30 s when
   under-connected (p2p:3026-3030, 3230-3240). `PING` is sent after 30 s of silence
   (p2p:3138). Mempool re-flood happens every 300 s (p2p:3063).

---

## 1. Framing

### 1.1 Frame layout (p2p:240-261, 299-339)

```
offset size field
0      4    magic        per-network, see table
4      1    kind         message id (section 2)
5      4    len          u32le, payload length
9      len  payload
```

| Network | magic (ASCII) | magic (hex)   | default P2P port | ref |
|---------|---------------|---------------|------------------|-----|
| mainnet | `XSL1`        | `58 53 4C 31` | 18333            | params:76, 140-141 |
| testnet | `XSLT`        | `58 53 4C 54` | 28333            | params:79, 154-155 |
| devnet  | `XSLD`        | `58 53 4C 44` | 18333            | params:82, 168-169 |

- `MAX_FRAME_LEN = MAX_BLOCK_SIZE + 128 = 1_000_128` (p2p:50, params:16). The check is
  `len > MAX_FRAME_LEN`, so 1_000_128 itself is allowed (p2p:331).
- Writer: the 9-byte header goes out in one `write_all`, then the payload in a second
  `write_all` (skipped if empty), then `flush` (p2p:255-259). `TCP_NODELAY` is set on
  every session socket (p2p:3375), so the header and the payload usually leave in
  separate TCP segments.
- Writer refuses `payload.len() > MAX_FRAME_LEN` locally (p2p:248-250).
- The kind byte is not checked at the framing layer. Unknown kinds are read in full
  (up to `MAX_FRAME_LEN`) and then scored in dispatch (section 1.3).

### 1.2 Session reader (p2p:299-370, 3490-3545)

- The socket has `SO_RCVTIMEO = PEER_READ_TIMEOUT = 30 s` (p2p:3380) and
  `SO_SNDTIMEO = PEER_WRITE_TIMEOUT = 15 s` (p2p:3381).
- Idle: the reader reads 1 byte. If the 30 s read timeout fires before any byte of a new
  frame, the result is "no frame". The session stays up and the reader loops
  (p2p:305-320, 3510-3523). Idleness is handled by PING (section 3.6).
- Once the first byte arrives, the remaining 8 header bytes and the payload must finish
  within `PEER_FRAME_TIMEOUT = 60 s` (p2p:322-337). Each `read()` is still bounded by the
  30 s `SO_RCVTIMEO`, so a 30 s stall mid-frame also ends the session (p2p:363-365).
  Either way the session is disconnected **without** a ban score.
- EOF ends the session (p2p:306-311).
- Frames from one peer are handled synchronously on that peer's reader thread
  (p2p:3505). While a large HEADERS or BLOCK frame is being validated, later frames from
  the same peer, including PING, are not read. Outgoing frames are written by a separate
  writer thread (p2p:3468-3484).

### 1.3 Framing errors

| Condition | Detected at | Score | Disconnect | ref |
|---|---|---|---|---|
| magic != network magic | after the 9-byte header | +100 (`SCORE_OVERSIZED_OR_MALFORMED_FRAME`), reason `"bad P2P magic"`, so banned | yes | p2p:325-328, 3524-3531 |
| `len > 1_000_128` | after the header, before allocating | +100, `"oversized P2P frame (N bytes)"`, so banned | yes | p2p:330-333, 3532-3539 |
| I/O error, EOF, mid-frame timeout | any | 0 | yes | p2p:3540-3542 |
| unknown kind (not 1..13) | dispatch | +50 (`SCORE_MALFORMED_PAYLOAD`), `"unknown P2P message kind K"` | no, unless the score reaches 100 | p2p:4578-4584 |
| unknown kind before HELLO | dispatch | +25 (the pre-HELLO rule fires first) | no | p2p:3719-3736 |

A node on another network (different magic) that connects is banned for 1 h on its
first frame. The test `cross_network_magic_rejection` (p2p:5492) checks this.

---

## 2. Codec primitives (types.rs / codec.rs)

### 2.1 varint (codec:60-73, 132-163)

Unsigned LEB128, 7 bits per byte, least significant group first, `0x80` continuation.
The decoder is strict:
- If a byte read after the first is `0x00`, the result is `NonCanonicalVarint`. This
  rejects non-minimal encodings such as `80 00` (codec:140-142).
- At shift 63, payload bits must be <= 1 (`VarintOverflow`), and at most 10 bytes are
  read (codec:143-153).
- `read_varint_usize(max)` rejects values above `max` (codec:157-163).

### 2.2 Consensus objects

| Type | Encoding | ref |
|---|---|---|
| `BlockHeader` (85 B fixed) | `version u8` (1), `prev_hash H32`, `merkle_root H32`, `timestamp u64le`, `target_bits u32le`, `nonce u64le` | types:619-663 |
| `block_hash` | `BLAKE3("scruple-header-v1" ‖ header85)`; the domain string is prepended, not keyed (crypto:43-48) | types:667-669 |
| `OutPoint` | `height varint`, `tx_index varint(<=u32::MAX)`, `out_index varint(<=u32::MAX)` | types:21-37 |
| `Output` | `addr_version u8`, `addr_hash H32`, `amount varint` | types:65-80 |
| `TxAuth` tag 1 (260 B) | `01`, `pubkey[83]`, `sig[176]` | types:218-251 |
| `TxAuth` tag 2 | `02`, `threshold u8` (>=1), `n u8` (1..15, >= threshold), `pubkeys[83]×n` strictly ascending, `m u8` (== threshold), `(signer_idx u8 < n, sig[176])×m` with `signer_idx` strictly ascending. Remaining-length checks happen before allocation. Any other tag is rejected. | types:225-321 |
| `Transaction` | `flag u8`. If 1 (coinbase): `coinbase_height varint`. If 0: `in_count varint(<=1024)`, `OutPoint×in_count`. Then `out_count varint(<=1024)`, `Output×out_count`. If flag is 0: `auth_count varint(<=1024)`, `TxAuth×auth_count`. Any other flag is rejected. | types:371-453 |
| `Block` | `BlockHeader`, `tx_count varint(<=10_000)`, `Transaction×tx_count` | types:692-717 |
| `RbfShrinkProof` | `old_txid H32`, `TxAuth` | types:511-520 |
| `TxBump` | `Transaction`, `count varint(<=4)`, `RbfShrinkProof×count` | types:545-561 |
| `DoubleSpendProof` | `OutPoint`, `original_txid H32`, `Transaction` (conflicting_tx) | types:588-603 |

`Transaction::from_bytes`, `Block::from_bytes`, `TxBump::from_bytes` and
`DoubleSpendProof::from_bytes` all require EOF after decoding, so trailing bytes are
rejected (types:455-460, 719-724, 570-575, 611-616). The headers inside a HEADERS
message are decoded from exact 85-byte slices (p2p:3655).

`txid = BLAKE3("scruple-txid-v1" ‖ body)`, where the body has no auth.
`wtxid = BLAKE3("scruple-wtxid-v1" ‖ full)` (types:463-473).

---

## 3. Message catalogue

Payload size limits are the frame limit (1_000_128) unless stated otherwise. "Score" is
added to the sender's IP (section 6.5). "Silently" means no reply and no score.

| id | name | payload | direction | pre-HELLO allowed |
|----|------|---------|-----------|-------------------|
| 1 | HELLO | §3.1 | both, once each | yes |
| 2 | GET_HEADERS | §3.2 | both | no |
| 3 | HEADERS | §3.3 | both (reply) | no |
| 4 | GET_BLOCK | `H32` (exactly 32 B) | both | no |
| 5 | BLOCK | `Block` | both (reply or unsolicited push) | no |
| 6 | TX_STEM | `Transaction` | both | no |
| 7 | TX_FLUFF | `Transaction` | both | no |
| 8 | PING | `u64le nonce` (exactly 8 B) | both | yes |
| 9 | PONG | `u64le nonce` (exactly 8 B), echo of the PING | both | yes |
| 10 | GET_PEERS | empty (exactly 0 B) | both | no |
| 11 | PEERS | §3.5 | both (reply, but unsolicited is accepted) | no |
| 12 | TX_BUMP | `TxBump` (<= 116_384 B) | both | no |
| 13 | DSPROOF | `DoubleSpendProof` (<= 100_128 B) | both | no |

IDs are defined at p2p:30-42. `MAX_TX_BUMP_LEN = MAX_TX_SIZE + 4×4096 = 116_384`
(p2p:45). `MAX_DSPROOF_LEN = MAX_TX_SIZE + 128 = 100_128` (p2p:47).
`MAX_TX_SIZE = 100_000` (params:19).

**Pre-HELLO gate (p2p:3719-3736).** For any kind other than 1, 8 or 9: if the session has
not yet received a valid HELLO, the frame scores +25 (`SCORE_PRE_HELLO_MSG`, reason
`"P2P message kind K received before HELLO"`) and is dropped. The session is not
disconnected. Four such frames add up to 100, which is a ban.

### 3.1 HELLO (id 1) (encode p2p:3582-3591, decode p2p:3593-3605, handler p2p:3739-3791)

```
offset size field
0      8    best_height   u64le  = chain.height()   (ACTIVE full-block tip, not header height)
8      32   tip_hash      H32    = chain.tip_hash() (active tip)
40     2    addr_len      u16le  <= 128
42     n    addr          UTF-8, the advertised listen address, n = addr_len
```

Total length = 42 + addr_len. The decoder requires `len >= 42`, `addr_len <= 128`,
`len == 42 + addr_len` and valid UTF-8 (p2p:3594-3603). The encoder truncates the
address to 128 **bytes**. That can split a multi-byte UTF-8 character and so produce a
HELLO that peers reject (p2p:3584). This only happens with a non-ASCII bind string
longer than 128 bytes.

**Value of `addr`** (`advertised_listen_addr`, p2p:1220-1227):
- `""` (addr_len = 0) if `--no-listen` or `max_inbound == 0` (main:1896-1897,
  p2p:1729).
- Otherwise `--external-addr` verbatim if given (trimmed, <= 128 B, p2p:1730-1733).
- Otherwise the configured bind string verbatim, `effective_listen_addr`. The default is
  `"0.0.0.0:<port>"` (main:699-707), so a default mainnet node sends
  `"0.0.0.0:18333"`. The bind string is only replaced by the OS-assigned address when it
  ends in `":0"` (p2p:2930-2932). A LAN bind such as `192.168.1.5:18333` is therefore
  sent to every peer.

Example: the default mainnet HELLO at height 0 is
`58534C31 01 37000000 | 0000000000000000 | <32 B genesis hash> | 0D00 | "0.0.0.0:18333"`.

**Receiver behaviour:**
1. Decode failure: +50, reason `"malformed HELLO"`. The session stays pre-HELLO
   (p2p:3740-3743).
2. If HELLO was already received, the frame is ignored (p2p:3751-3753). A malformed
   second HELLO is still scored, because decoding happens first.
3. Set `hello_received`, `best_height = height` and `best_hash = tip`. `tip_hash` is
   stored but never compared with anything. There is no genesis or chain check
   (p2p:3754-3756).
4. Address handling (p2p:3744, 3763-3776):
   - If `addr` passes `is_valid_gossip_addr(addr, remote_ip)` (section 6.3), it becomes
     the session's `advertised_addr` and is added to `known_addrs`. **It is not checked
     against the TCP source IP and no feeler verifies it.**
   - Otherwise, on an **outbound** session, the dialed `remote_addr` (`ip:port`) is used
     instead if it is gossip-valid.
   - Otherwise, on an **inbound** session, `inferred_feeler_addr` (p2p:535-578) may
     produce `remote_ip:port`, which is then verified by a feeler dial (section 4.6).
5. On an outbound session: `record_dial_success` for the dial string and for
   `remote_addr` (p2p:3777-3782).
6. If `peer best_height > our active height`, send GET_HEADERS(locator) to this peer
   (p2p:3787-3790). On an outbound session this is a **second** GET_HEADERS, because one
   was already queued at connect (section 4.1).

### 3.2 GET_HEADERS (id 2) (encode p2p:3607-3615, decode p2p:3617-3632, handler p2p:3995-4034)

```
0   2      count   u16le, <= 64 (MAX_LOCATOR_HASHES)
2   32×n   locator hashes, highest first
```

The decoder requires `count <= 64` and `len == 2 + 32×count`. The encoder truncates to
the first 64 hashes.

**Locator construction** (`chain.header_locator`, chain:1171-1190). It walks the **best
header chain**, not the active block chain, starting at `h = header_height`, `step = 1`,
`count = 0`:

```
loop { push(best_header_hash_at(h)) if present; if h == 0 break;
       count += 1; if count >= 10 { step *= 2 }; h = h.saturating_sub(step) }
```

The resulting heights are H, H-1, …, H-9, H-11, H-15, H-23, H-39, H-71, …, then 0
(genesis is always the last entry). In practice it holds about 10 + log2(H) + 1 hashes.

**Receiver:**
1. Decode failure: +50, reason `"malformed GET_HEADERS"`.
2. Rate limit: 32 per 10 s window, plus send-queue capacity (section 6.6). If refused,
   the request is dropped silently (p2p:4001-4010).
3. `get_headers_after(locator, 512)` (chain:1194-1235). Take the **first** locator hash
   (in the order given) that is on our best header chain, and start at its height + 1.
   If none matches, start at height 1. Return up to 512 consecutive headers along the
   best header chain. These may include headers whose bodies we do not have yet.
4. If `locator[0]` is any known header, including one on a side branch, raise the peer's
   `best_height` to that header's height (p2p:4013-4028).
5. **Always reply with HEADERS**, even when it is empty (`00 00`). If the reply is
   non-empty, set `last_sync_served = now` (p2p:4029-4032).

### 3.3 HEADERS (id 3) (encode p2p:3634-3642, decode p2p:3644-3660, handler p2p:4036-4124)

```
0   2      count  u16le, <= 512 (MAX_HEADERS_PER_MSG)
2   85×n   BlockHeader×count, ascending height
```

The decoder requires `count <= 512` and `len == 2 + 85×count`.

**Receiver:**
1. Decode failure: **+100** (`SCORE_INVALID_HEADER`), reason `"malformed HEADERS"`, so a
   ban (p2p:4037-4040). Never send more than 512 headers.
2. Rate limit: 32 HEADERS frames per 10 s. This limit does not depend on queue capacity.
   Excess frames are dropped silently (p2p:4042-4051).
3. Empty list: if the peer's `best_height > our active height`, request missing bodies
   from this peer (section 5.4). Otherwise do nothing (p2p:4052-4067).
4. Non-empty: batch validation (`add_headers_batch_validated`, p2p:2085-2151, chain:1347-1480).
   Context checks, then RandomX PoW in chunks of 64, then one atomic commit of the
   verified prefix. Known headers are counted and skipped.
5. Raise the peer's `best_height` to the highest known or inserted header height in the
   batch (p2p:4073-4081).
6. Error handling (p2p:4083-4114). After any error the handler returns without
   requesting blocks, even if a prefix of the batch was committed:

| ChainError | Score |
|---|---|
| `UnknownParent` | none (there is no orphan-header pool) |
| `InvalidPow` | +100 `"invalid RandomX PoW in header"` |
| `BadTimestamp` containing `"too far in future"` (> now + 1200 s, params:53) | none; increments the local clock-skew counter |
| `BadVersion`, `BadTargetBits`, other `BadTimestamp` (<= MTP-11), `InvalidBlock` (invalidated ancestor) | +100 `"invalid consensus header"` |
| others (storage, RandomX engine) | none, logged only |

7. Success with `known_or_new > 0`: request missing bodies from this peer (section 5.4).
   If `new_count > 0` and `batch_len == 512`, also send the next GET_HEADERS to this
   peer (p2p:4116-4123).

### 3.4 GET_BLOCK (id 4) / BLOCK (id 5)

**GET_BLOCK payload** is the raw 32-byte block hash. There is no count field, and each
message asks for exactly one block (p2p:2737).

GET_BLOCK receiver (p2p:4126-4155):
1. `len != 32`: +50 `"malformed GET_BLOCK"`.
2. Rate limit: 512 per 10 s, plus queue capacity. Refusals are silent.
3. If `chain.get_block(hash)` returns a block, set `last_sync_served = now` and reply
   with BLOCK containing the full block bytes. **Otherwise reply nothing**. This covers
   an unknown hash, a header-only entry and a pruned body.

**BLOCK payload** is `Block` bytes. BLOCK receiver (p2p:4157-4288):
1. `len > 1_000_000`: +100 `"block payload exceeds MAX_BLOCK_SIZE"`. Decode failure: +50
   `"malformed block bytes"`.
2. **There is no rate limit and no check that the block was requested.**
3. Remove the hash from this session's in-flight set.
4. `add_block` (chain:3244ff):

| Result | Action |
|---|---|
| Ok | `accept_block_and_drain` (section 5.6), then request more missing bodies from this peer |
| `DuplicateBlock` (body already validated) | raise the peer's `best_height` to the block's height; request missing bodies from this peer |
| `UnknownParent` (parent header unknown, or parent body not validated, chain:3274-3281) | If **the header is already known**, check the body shape: exact header match, at least one tx, serialized size <= 1 MB, merkle root matches, unique txids. Bad shape: +100 `"invalid out-of-order block body for known header"`. Good shape: raise the peer's `best_height` and buffer the block in `pending_blocks`. If the header is **unknown**, send GET_HEADERS to this peer and discard the block (p2p:4207-4256). |
| `InvalidPow` | +100 `"invalid RandomX PoW in block"` |
| `BadTimestamp` containing "too far in future" | none; clock-skew counter |
| `BlockTooLarge`, `BadVersion`, `BadTargetBits`, `BadMerkleRoot`, `BadCoinbase`, `InvalidTx`, `InvalidBlock`, other `BadTimestamp` | +100 `"invalid consensus block"` |
| other | logged only |

Note that a merkle-root mismatch on a block bans the sender (+100), even though the
header itself is not marked invalid (chain:3292-3298).

### 3.5 GET_PEERS (id 10) / PEERS (id 11)

**GET_PEERS** has an empty payload. Any other length: +50 `"malformed GET_PEERS"`
(p2p:3857-3860).

**PEERS payload** (p2p:3662-3706):
```
0   2   count   u16le, <= 64 (MAX_PEERS_PER_MSG)
then count × { len u16le (1..=128), bytes[len] UTF-8 }
```
The decoder requires `count <= 64`, each `len` in `1..=128`, valid UTF-8 and the whole
payload consumed exactly. The encoder drops empty strings and strings over 128 B, and
takes at most 64.

GET_PEERS receiver (p2p:3856-3959):
1. Rate limit: 8 per 10 s, plus queue capacity. Refusals are silent. An allowed request
   sets `served_peers = true` on the session, which feeds seed-mode eviction.
2. Candidate tiers, each shuffled with `thread_rng`, concatenated in this order, then
   truncated to 64:
   1. `active`: other connected sessions' `advertised_addr`, or for outbound sessions the
      `dial_addr`, excluding DNS-seed peers.
   2. `healthy_known`: `known_addrs` entries with `failures == 0` that are not DNS seeds.
   3. `fallback_known`: `known_addrs` entries with `failures > 0` that are not DNS seeds.
   4. `active_dns_seeds`: connected DNS-seed peers.
   5. `dns_seed_known`: `known_addrs` entries that are DNS seeds.
3. Every candidate must pass `is_valid_gossip_addr(addr, requester_ip)`. It must not be
   the requester's own advertised address, a self target, or a banned IP (the
   connection IP or the advertised IP). Duplicates are removed by string. The
   requester's own session is skipped.
4. **Always reply with PEERS**, even when it is empty (`00 00`).

PEERS receiver (p2p:3961-3993):
1. Decode failure: +50 `"malformed PEERS"`.
2. Unsolicited PEERS are accepted. The per-session budget is
   `MAX_PEERS_RECV_PER_SESSION = 128` **newly inserted** addresses. Addresses that are
   already known do not consume budget (p2p:89, 3976-3992).
3. Each address that passes `is_valid_gossip_addr(addr, sender_ip)` is added to
   `known_addrs` as an ordinary (non-seed) entry.

### 3.6 PING (id 8) / PONG (id 9) (p2p:3793-3854)

- Payload: exactly 8 bytes, a `u64le` nonce. Any other length: +50 `"malformed PING"`
  or `"malformed PONG"`.
- PING receiver, inbound sessions only: if any **outbound** session on this node has
  `pending_ping.nonce == nonce`, we have dialled ourselves (hairpin NAT). Both sessions
  are closed with no PONG, the outbound remote address is added to
  `external_sock_addrs`, and the remote address and dial string are removed from
  `known_addrs` (p2p:3805-3832).
- Otherwise reply PONG with the identical 8 bytes (p2p:3834-3836).
- PONG receiver: if the nonce matches `pending_ping`, record the RTT in ms and clear
  `pending_ping`. Mismatched PONGs are ignored.
- PING and PONG bypass the per-peer byte and frame budgets (p2p:777-781). They can
  still be dropped if the 64-slot channel is full.

### 3.7 TX_STEM (id 6) / TX_FLUFF (id 7) (p2p:4290-4406)

Order of checks:
1. `len > 100_000`: +50 `"transaction exceeds MAX_TX_SIZE"`.
2. Decode failure: +50 `"malformed transaction bytes"`.
3. Rate limit: 256 per 10 s, in a window shared by kinds 6, 7, 12 and 13. Excess frames
   are dropped silently. Steps 1 and 2 are scored before the rate limit applies.
4. Mempool preflight (cheap, under the chain lock), then SQIsign verification (without
   the lock), then commit (under the lock). Any `DoubleSpendProof` generated during
   commit is broadcast as DSPROOF to all peers except the sender (p2p:4351-4360).
5. Result:
   - Already in the mempool, received as **FLUFF**: mark as fluffed. If the tx was in
     our stem pool, which cancels its embargo, **we immediately send TX_FLUFF to every
     peer except the sender** (p2p:4363-4384).
   - Already in the mempool, received as STEM: nothing.
   - Newly accepted: `relay_tx_internal(tx, stem = (kind == 6), exclude = sender)`
     (section 7).
   - `InvalidTx(msg)` where `is_malicious_tx_error(msg)` (p2p:4675-4696): +100. Matching
     substrings include `SQIsign verification failed`, any message containing
     `multisig`, `unexpected coinbase`, `invalid input count`, `invalid output count`,
     `invalid auth`, `strictly sorted`, `canonically sorted`,
     `unsupported output address version`, `unsupported spent UTXO address version`,
     `below consensus minimum`, `sum overflow`, `auth entries do not match`,
     `auth public keys do not match`, `exceeds max` and `too many RBF shrink proofs`.
     Messages that start with `"non-standard tx:"` are never penalised.
   - Any other error (missing UTXO, low fee, mempool full, `"double-spend conflict in
     mempool"`): no score.

### 3.8 TX_BUMP (id 12) (p2p:4408-4500)

1. `len > 116_384`: +50. Decode failure: +50.
2. Shared tx rate window (step 3 of section 3.7).
3. Preflight, verify, commit; DSPROOFs from the commit are broadcast as in section 3.7.
4. Newly accepted: `relay_tx_bump` sends TX_BUMP to **all** peers except the sender.
   Stem routing is never used for bumps. The replaced txids are removed from the stem
   pool and the new txid is marked fluffed (p2p:2607-2631). If the bump is already
   known, nothing is sent.
5. `InvalidTx` with a malicious message: +100.

### 3.9 DSPROOF (id 13) (p2p:4502-4576)

1. `len > 100_128`: +50. Decode failure: +50. Shared tx rate window.
2. `preflight_dsproof` (chain:2642-2685). It returns "not applicable" without error when
   the outpoint already has a proof, the UTXO is gone, there is no mempool spender, the
   mempool spender is not `original_txid`, or the conflicting tx was superseded by RBF.
   Otherwise the conflicting tx's signatures are verified.
3. Newly recorded: broadcast DSPROOF to all peers except the sender. Not applicable:
   nothing. `InvalidTx` with a malicious message: +100. For example
   `"dsproof tx exceeds max size"` matches `exceeds max`.

---

## 4. Connection lifecycle

### 4.1 Outbound dial (`connect_outbound`, p2p:3295-3365)

1. Resolve with `ToSocketAddrs` and take the first address (p2p:3288-3293). Hostnames are
   allowed only for operator-supplied addresses, because gossip is numeric-only.
2. Policy checks under the state lock. If the target is a self target or a banned IP,
   skip it. If it is already connected, report "Connected". If `can_add_outbound` fails
   (8 slots, /16 or /32 subnet clash unless the peer is explicit), skip it
   (p2p:3299-3316).
3. `TcpStream::connect_timeout(CONNECT_TIMEOUT = 5 s)` (p2p:3318).
4. Local self check: if we listen on an unspecified IP, the port matches, and the
   socket's `local_addr().ip()` equals the target IP, close the connection (p2p:3321-3338).
5. Register the session and **queue four frames in this order** (p2p:3339-3358):

```
HELLO(height, tip, advertised_addr)
PING(nonce = thread_rng().gen::<u64>())   (also stored as pending_ping, p2p:3426-3433)
GET_PEERS()
GET_HEADERS(header_locator())
```

The writer thread sends these as soon as the session is registered. It does not wait
for the remote HELLO.

### 4.2 Inbound accept (p2p:3071-3113)

The listener socket is non-blocking. The accept loop sleeps 25 ms on `WouldBlock` and
50 ms on other errors. For each accepted connection:

1. Banned IP: `shutdown(Both)` and close. **No bytes are sent** (p2p:3079-3082).
2. `can_accept_inbound` fails (p2p:1133-1142): close silently. It fails when
   `max_inbound == 0`, when the IP already has 4 inbound sessions (loopback exempt), or
   when inbound slots are full and no eviction victim exists (section 6.2).
3. Register the session with **one queued frame: HELLO**. It goes out immediately on
   accept, before anything has been read from the peer.

### 4.3 Expected opening exchange between two reference nodes

```
Dialer D                                    Listener L
  --- TCP connect --------------------------->
  <--------------------------------- HELLO(L)       (sent on accept)
  HELLO(D) ---------------------------------->
  PING(n) ----------------------------------->
  GET_PEERS --------------------------------->
  GET_HEADERS(locD) ------------------------->
                      L processes in order:
                        HELLO  -> [GET_HEADERS(locL) if D.height > L.height]
                        PING   -> PONG(n)   (or hairpin teardown)
                        GET_PEERS   -> PEERS(<=64)
                        GET_HEADERS -> HEADERS(<=512, possibly empty)
  D on HELLO(L): [GET_HEADERS(locD) again if L.height > D.height]
  D on HEADERS : validate -> GET_BLOCK×k (k <= 16) -> [GET_HEADERS if 512 new]
```

The dialer's four frames and the listener's HELLO cross on the wire. The order in which
L's replies interleave with L's own `GET_HEADERS` depends on processing time. L does not
send GET_PEERS at connect; it sends one only on the 30 s maintenance poll (section 6.4).

### 4.4 Version and identity checks

- There is no protocol version, user agent, services or nonce in HELLO (section 3.1).
- Network: magic only. A wrong magic is banned.
- Genesis or chain: not checked. A peer on a different chain is simply never matched by
  the locator, so `get_headers_after` starts at height 1. The headers it receives fail
  `UnknownParent`, which carries no score.

### 4.5 Self-connection detection (all mechanisms)

| Mechanism | ref |
|---|---|
| `is_self_target(addr)`: the string equals `effective_listen_addr`; it equals `external_addr` ignoring case; the socket address is in `external_sock_addrs` (the parsed or DNS-resolved external address plus learned hairpin addresses); it equals the bound socket address; or the port matches and the IP is the same or (we are bound to an unspecified IP and the target is loopback) | p2p:1408-1431 |
| Post-connect `local_addr` check (unspecified bind, same port, local IP == target IP) | p2p:3321-3338, 3261-3278 |
| Hairpin PING nonce: an inbound PING carrying the nonce of one of our outbound sessions' pending PINGs | p2p:3805-3833 |

### 4.6 Feeler (reachability) probe (p2p:2833-2910, 3257-3286, 535-578)

This is triggered only on **inbound** sessions whose HELLO address is not gossip-valid
(for example `0.0.0.0:18333`, a private bind, or `host:port`). The candidate is always
`remote_ip:advertised_port`:
- A port below 1024, a multicast IP, or a loopback listen address from a non-loopback
  peer produces no candidate.
- An unspecified IP (`0.0.0.0`/`::`) gives a candidate if `remote_ip` is globally
  routable or loopback.
- Any other numeric IP gives a candidate only if `remote_ip` is globally routable. The
  advertised IP is discarded and only its port is used.
- A hostname (`[A-Za-z0-9.-]+:port`) gives a candidate only if `remote_ip` is globally
  routable.

At most 32 probes run concurrently. Overflow goes into a FIFO queue of up to 256 entries,
and each finished probe starts the next relevant queued one. The probe:
1. `connect_timeout(3 s)`, then the local self check.
2. **Sends nothing.** It reads one frame with a 3 s read timeout and the expected magic.
3. Success means the frame is HELLO and `decode_hello` accepts it. Bad magic, a different
   kind or a timeout means failure, with no score.
4. `shutdown(Both)`.

On success the inbound session gets `advertised_addr = candidate`, and the candidate is
added to `known_addrs` (or its dial failures are reset). The probed node sees an inbound
connection that receives its HELLO and then closes with nothing sent.

### 4.7 Timeouts and keepalive (maintenance tick every 5 s, p2p:3131-3156)

For each session:
- If `pending_ping` is set and has been outstanding for >= 30 s (`PING_TIMEOUT`),
  disconnect.
- Otherwise, if `now - last_seen >= 30 s` (`PING_INTERVAL`), send PING with a fresh
  random `u64` nonce. `last_seen` is updated on every received frame (p2p:3500). If the
  PING cannot be queued, disconnect.

So the effective ping cadence is 30-35 s of peer silence, and the timeout is 30-35 s
after sending. The dialer's initial PING is subject to the same timeout: if the remote
never PONGs, the dialer disconnects 30-35 s after connecting. Inbound sessions get no
initial PING. A busy peer, for example one that receives `GET_HEADERS` every 15 s, is
never pinged because frames keep arriving.

### 4.8 Disconnect conditions (complete)

| Condition | Side effects | ref |
|---|---|---|
| EOF, I/O error, 30 s mid-frame stall, 60 s frame deadline | none | p2p:3540 |
| Bad magic or oversized length | +100, ban | p2p:3524-3539 |
| Any IP reaching score 100 | every session from that IP is closed | p2p:2298-2309 |
| PING timeout, or PING could not be queued | outbound backoff (section 6.1) | p2p:3133-3156 |
| Write error or 15 s write timeout | writer shuts the socket; the reader sees the error | p2p:3479-3482 |
| Hairpin self-connection | both sessions closed | p2p:3825-3830 |
| DNS-seed graduation (outbound) | 45 s re-dial cooldown | p2p:3162-3186 |
| Seed-mode rotation (inbound) | none | p2p:3192-3218 |
| Inbound eviction to admit a newcomer | none | p2p:3412-3421 |
| Node shutdown (`peers.json` saved first) | none | p2p:2010-2020 |

Malformed payloads, pre-HELLO frames and unknown kinds do **not** disconnect until the
accumulated score reaches 100. Disconnects are always a plain `shutdown(Both)`. No
goodbye or reject frame is ever sent.

On every session end, missing block bodies are handed to the remaining peer with the
highest `best_height`, ties broken by lowest RTT (p2p:3548-3572).

---

## 5. Block synchronisation

There is no separate IBD mode. The behaviours that depend on sync state are:
- block relay is suppressed while `active height < header height` (section 5.6);
- DNS-seed graduation runs only when `height >= header_height` (p2p:3120-3123, 3162).

### 5.1 Peer height tracking (`best_height`)

The peer's height is raised, and never lowered, from: HELLO height (set, p2p:3755);
`locator[0]` of the peer's GET_HEADERS if we know that header (p2p:4023-4028); the
highest header in its HEADERS (p2p:4073-4081); a delivered block's height on accept,
duplicate or buffering (p2p:4196-4204, 4237-4242, 4602-4609, 4632-4637).

### 5.2 Header polling

- At connect: the dialer sends GET_HEADERS. Each side also sends GET_HEADERS when the
  other side's HELLO height is greater than its own active height.
- Sync tick every 15 s (p2p:3034-3037, 2749-2786). The locator is computed once and sent
  to every session that has completed HELLO and is either **outbound** or has
  `best_height >= our header_height`. This also happens in steady state.
- Continuation: after a full 512-header batch that contained at least one new header
  (p2p:4120-4122).
- After an empty HEADERS from a peer that is ahead: no new GET_HEADERS. Bodies are
  requested instead.
- After a BLOCK with an unknown header: GET_HEADERS to that peer.

### 5.3 Missing-body list

`chain.missing_blocks_with_heights(256)` (chain:1241-1286) walks the best header chain
from the fork point with the active chain upward and returns up to 256
`(height, hash)` pairs, ascending by height, whose body is not yet validated. The limit
is `MAX_INFLIGHT_BLOCKS_PER_PEER × 16 = 256` (p2p:2688, 2755).

### 5.4 Body assignment (`assign_missing_blocks_locked`, p2p:2701-2743)

1. Expire in-flight entries older than `INFLIGHT_BLOCK_TIMEOUT = 15 s` across **all**
   sessions. This is lazy: it only happens when an assignment runs. Build
   `global_inflight` as the union of all sessions' in-flight hashes.
2. For each session in the given order, skip sessions that have not completed HELLO or
   lack send capacity. Walk the missing list in ascending height and skip hashes that
   are:
   - above the peer's `best_height`,
   - already in `pending_blocks`, or
   - in `global_inflight`.
   Send `GET_BLOCK(hash)` for each remaining hash until the peer has 16 in flight.
3. Callers and their peer order:
   - Sync tick: all sessions with HELLO done and `best_height > 0`, sorted by
     `best_height` descending, then RTT ascending (no RTT counts as `u64::MAX`)
     (p2p:2775-2785).
   - Single-peer requests, each to the one peer involved: after HEADERS (non-empty, or
     empty with the peer ahead), after an accepted or duplicate BLOCK, and after a
     disconnect (to the best remaining peer).

A timed-out hash can be reassigned to any eligible peer, including the same one. Slow
peers are not penalised.

### 5.5 Out-of-order bodies (`pending_blocks`, p2p:1633-1677)

These are blocks whose header is known but whose parent body is missing, and whose body
shape is valid (section 3.4). The buffer holds at most 256 entries and 64 MiB. When it
is full, the highest-height entry is evicted if it is higher than the incoming block;
otherwise the incoming block is dropped. When a parent is accepted, its buffered
children are drained breadth-first (p2p:4620-4672). PoW or consensus errors found while
draining score the IP that originally sent the buffered block.

### 5.6 Tip announcement (block relay)

There is no inv or headers announcement. Accepted blocks are pushed as full BLOCK frames:

- **Peer-received block** (`accept_block_and_drain`, p2p:4614-4616, 4639-4641): sent
  only if the block became the tip and `height >= our header_height`. It goes to every
  session except the source, and only to sessions with HELLO done and
  `height <= peer.best_height + 16` (`BROADCAST_BLOCK_MAX_BEHIND`, p2p:2466-2473) that
  have send capacity for the payload. Any reorg-requeued txs are fluffed after the block
  (section 7.4).
- **CLI node local block** (RPC `submit_block` / `mine`, rpc:1737, rpc:1951;
  `submit_local_block` p2p:2064-2071): same filter, no exclusion. The block is broadcast
  **before** requeued txs are relayed.
- **GUI miner** (`gui/src/miner.rs:314-318`): `add_block_validated` and then
  `broadcast_block` with **no filter**. Every session gets the block, including those
  that have not completed HELLO and those far behind. Requeued txs go out **before** the
  block (p2p:2055-2059, 2450-2452). This is a GUI-vs-CLI difference on the wire.

---

## 6. Peer management

### 6.1 Address book (`known_addrs`, p2p:1517-1611)

Each entry is `{is_seed (explicit --peer or add_peer), is_dns_seed, failures, next_retry, last_added}`.

- Capacity is `MAX_KNOWN_ADDRS = 1024`. When full, a non-explicit entry is evicted: the
  one with the most failures, ties broken by oldest `last_added`. If every entry is
  explicit, the new address is dropped (p2p:1543-1561).
- Insertion rejects empty strings, strings over 128 B, and self targets. An existing
  entry is never reset by gossip.
- Dial backoff (`apply_dial_backoff`): `failures += 1` and
  `next_retry = now + 15 s × 2^min(failures, 5)`, giving 30, 60, 120, 240, 480, 480, …
  seconds (p2p:1575-1579).
  - A TCP or DNS failure applies backoff, and non-explicit entries are **removed at 3
    failures** (p2p:1581-1592).
  - An outbound session that closed before HELLO gets backoff only, with no removal
    (p2p:1606-1611, 1621-1622).
  - A DNS-seed session that closed after HELLO gets `next_retry >= now + 45 s`
    (p2p:1623-1630).
  - A valid HELLO on an outbound session resets failures and sets `next_retry = now`
    (p2p:1594-1599, 3777-3782). A bare TCP connect does **not** reset them (p2p:2816-2821).

### 6.2 Slots

| Limit | Value | ref |
|---|---|---|
| Outbound | 8 (`MAX_OUTBOUND`) | p2p:53 |
| Inbound default | 128; 256 with `--seed-mode`; clamped to <= 1024; 0 with `--no-listen` | p2p:55-59, 1720-1728, main:1896 |
| Inbound per IP | 4 (loopback exempt) | p2p:60, 1118-1131 |
| Concurrent outbound dials | 16 (`MAX_CONNECTING_ADDRS`) | p2p:61, 2801 |
| Outbound subnet diversity | at most one outbound peer per IPv4 /16 (IPv4-mapped IPv6 included) and per native IPv6 /32. Loopback exempt; explicit peers (`--peer`, RPC `add_peer`) exempt. **Inbound has no subnet rule.** | p2p:401-425, 1240-1256 |

**Inbound eviction when full** (`select_inbound_eviction_victim`, p2p:1152-1200):
- Normal mode: only if `max_inbound >= 16`. Candidates must be idle (no GET_HEADERS or
  GET_BLOCK served in the last 15 s, nothing in flight) and connected for at least
  300 s. Otherwise the newcomer is refused.
- Seed mode: every inbound session is a candidate.
- The victim is the maximum by `(not_syncing, served_peers, duplicate_ip, age)`
  compared lexicographically.

**Seed-mode rotation** (each 5 s tick, p2p:3192-3218): if `inbound > max_inbound/2` and
at least 4 gossipable community addresses are known, close up to
`min(inbound - max_inbound/2, 4)` inbound sessions, oldest first. Only sessions that
were served PEERS, have nothing in flight, have been connected at least 45 s, and have
not been served sync data in the last 15 s qualify.

### 6.3 Gossip address validation (`is_valid_gossip_addr`, p2p:502-522)

An address is rejected if any of these hold:
- it is empty or longer than 128 B;
- it contains whitespace, `://`, `/` or ASCII control characters;
- it is not a numeric `SocketAddr` (`1.2.3.4:p` or `[v6]:p`), so hostnames are rejected;
- its port is below 1024;
- its IP is unspecified or multicast;
- the sender is **not loopback** and the IP is not globally routable.

The routable check (p2p:430-493) rejects:
- IPv4: loopback, RFC 1918, link-local, 0/8, CGNAT 100.64/10, 198.18/15, 240/4 and the
  broadcast address.
- IPv6: loopback, unspecified, multicast, ULA fc00::/7, fe80::/10, fec0::/10, 100::/64,
  2001:2::/48, ::ffff:0:0/96 (SIIT form), 64:ff9b:1::/48.
- IPv4-mapped addresses are judged as IPv4.

### 6.4 Address gossip cadence

- On every outbound connect: one GET_PEERS (section 4.1).
- Every 30 s (`PEERS_POLL_INTERVAL`, checked on the 5 s tick, p2p:3026-3030): GET_PEERS
  to **every** session that has completed HELLO, inbound and outbound alike, if any of
  these hold (p2p:3226-3240):
  - `outbound < 8`,
  - `known_addrs < 16`,
  - some outbound session is to a DNS seed.
- The node never pushes unsolicited PEERS. It does not relay its own address after the
  handshake. There are no address timestamps.

### 6.5 Ban scoring (p2p:115-125, 2239-2313)

- Scores are kept per canonical IP (IPv4-mapped is unwrapped). They are **not** kept per
  subnet or per session.
- Scores add up with no time decay. `BAN_THRESHOLD = 100`. A score of 100 or more bans
  the IP for `DEFAULT_BAN_DURATION = 3600 s` and closes all of its sessions.
- After a ban expires, the score is erased (p2p:1066-1069, 1079-1082). Tables are capped
  at 16_384 scores (the least recently touched non-banned entry is evicted) and 16_384
  bans (the soonest-expiring ban is evicted).
- Loopback and explicit peers are **not** exempt.
- A banned IP: inbound connections are closed immediately; outbound dials are skipped.
- `set_ban_duration` exists, but only tests call it, so production always uses 1 h.

Complete table of misbehaviours:

| Event | Score | ref |
|---|---|---|
| Bad frame magic | 100 | p2p:3524 |
| Frame length > 1_000_128 | 100 | p2p:3532 |
| Non-control frame before HELLO | 25 | p2p:3728 |
| Unknown kind (after HELLO) | 50 | p2p:4578 |
| Malformed HELLO / PING / PONG / GET_PEERS / PEERS / GET_HEADERS / GET_BLOCK | 50 | p2p:3741, 3795, 3841, 3858, 3963, 3997, 4128 |
| Malformed HEADERS | **100** | p2p:4038 |
| Header: invalid PoW | 100 | p2p:4088 |
| Header: bad version, bad target bits, MTP timestamp, invalidated ancestor | 100 | p2p:4099-4108 |
| Header: unknown parent; timestamp too far in future | 0 | p2p:4085-4098 |
| BLOCK > 1_000_000 B | 100 | p2p:4158 |
| Malformed BLOCK bytes | 50 | p2p:4169 |
| Block: invalid PoW | 100 | p2p:4257 |
| Block: consensus error (size, version, bits, merkle, coinbase, tx, invalid, MTP) | 100 | p2p:4268-4283 |
| Out-of-order body that does not match its known header | 100 | p2p:4228-4234 |
| TX/TX_BUMP/DSPROOF over size limit, or malformed | 50 | p2p:4291, 4300, 4409, 4418, 4503, 4512 |
| TX/TX_BUMP/DSPROOF with a "malicious" InvalidTx (section 3.7) | 100 | p2p:4396, 4490, 4566 |
| `SCORE_ORPHAN_HEADER_SPAM = 20` | defined, **never used** | p2p:125 |

### 6.6 Send queue and per-peer rate limits

- Each session has a bounded channel of 64 frames (p2p:90, 3383).
- Non-control frames are refused once 32 frames are queued
  (`PEER_SEND_BACKPRESSURE_FRAMES`) or once queued bytes would exceed 8 MiB
  (`MAX_PEER_QUEUED_BYTES`). HELLO, PING and PONG bypass these budgets (p2p:773-821).
- Broadcasts check `has_send_capacity_for(len)` first and skip peers without capacity
  (p2p:828-835). Any dropped frame is lost silently.
- Rate windows are fixed, not sliding: a window resets to `(now, 0)` on the first
  request at least 10 s after its start (p2p:837-847).

| Inbound request | Limit per 10 s | Also needs queue capacity | ref |
|---|---|---|---|
| GET_BLOCK | 512 | yes | p2p:94, 849-854 |
| GET_HEADERS | 32 | yes | p2p:95, 856-861 |
| GET_PEERS | 8 | yes | p2p:96, 863-868 |
| HEADERS (processing) | 32 | no | p2p:97, 870-872 |
| TX_STEM + TX_FLUFF + TX_BUMP + DSPROOF (shared) | 256 | no | p2p:98, 874-876 |
| BLOCK, PING, PONG, PEERS, HELLO | unlimited | — | — |

### 6.7 Outbound selection (`select_dial_candidates`, p2p:1285-1370; every 5 s, p2p:3220-3245)

The number of dials is `deficit = 8 - outbound`. An address is excluded if any of these
hold:
- `next_retry` is in the future;
- a dial to it is already in progress;
- it is a self target;
- it is already connected;
- its IP is banned;
- it is not explicit and its subnet is already occupied by an outbound session or an
  in-progress dial;
- it is a DNS seed (and not explicit) while there are already 4 or more non-seed
  outbound sessions.

Remaining addresses are sorted by tier (0 = explicit, 1 = community, 2 = DNS seed), then
by fewest failures, then by a random `u64` from `thread_rng`. Picking also enforces
subnet uniqueness within the batch.

### 6.8 Startup, DNS seeds and seed graduation

- Explicit `--peer` addresses are added with `is_seed`. Then `peers.json` is loaded with
  up to 256 valid entries (p2p:1779-1820).
- First dials (p2p:2943-2968): every explicit peer, then shuffled persisted peers until 8
  targets are reached.
- DNS: the seeds are the `--seed` values followed by the built-in list unless
  `--no-dns-seeds` is given (main:839-861).
  - Mainnet built-ins: `seed1|seed2|seed3.scruple.money:18333` and
    `vm-2294.lnvps.cloud:18333` (params:85-90).
  - Testnet built-ins: `seed{1,2,3}.testnet.scruple.money:28333` (params:93-97).
  - Devnet has none.
  - Resolution uses the OS resolver (`ToSocketAddrs`). Every A and AAAA record (port
    non-zero, not unspecified, not multicast) becomes a DNS-seed candidate
    (p2p:613-630, 1867-1888).
- Resolution timing:
  - If there are 4 or more explicit plus persisted addresses, DNS is deferred 12 s and
    only resolved if non-seed outbound is still below 4 (p2p:2969-2979, 3009-3020).
    Otherwise it is resolved immediately in a background thread.
  - Retry every 30 s while there are 0 sessions, or while outbound is below 2 and no
    fresh non-seed candidate exists (p2p:3041-3052).
- Graduation (each 5 s tick, only when caught up): close one outbound DNS-seed session
  if either
  - there are 4 or more non-seed outbound sessions, or
  - outbound is full (8) and a fresh non-seed candidate exists.
  The victim must have nothing in flight and have been connected for at least 20 s; the
  oldest is chosen (p2p:3158-3186).

### 6.9 peers.json (p2p:632-717, 1435-1507)

- Location: `<data-dir>/peers.json`.
- Saved every 60 s and on shutdown.
- Written atomically: a temp file `.peers.json.tmp.<16 hex from OsRng>` is created with
  mode 0600, fsynced, then renamed over the target.
- Format: `serde_json::to_vec_pretty` output followed by `\n`:

```json
{
  "version": 1,
  "peers": [
    "203.0.113.7:18333"
  ]
}
```

- A plain JSON array of strings is also accepted on load.
- Contents, up to 256 entries in this order:
  1. connected non-DNS-seed sessions' `advertised_addr` or `dial_addr`, sorted;
  2. known addresses with zero failures that are not DNS seeds, sorted.
  Banned, self, DNS-seed and invalid entries are excluded. Load validation
  (p2p:583-609) is looser than gossip validation: it allows private and loopback
  addresses and `hostname:port`.

---

## 7. Transaction relay (Dandelion++ variant)

### 7.1 Parameters (p2p:127-130, 193-208)

`epoch = 600 s`, `embargo = 20 s`, `stem_probability = 0.85`. `set_dandelion_config`
is called only by tests, so these values are fixed in production.

### 7.2 State (p2p:912-1001)

- One `stem_relay_peer` per epoch.
- A `per_sender_stem_peers` map, used only when the relay peer is the sender.
- `stem_pool` of up to 1024 entries, each `{tx, embargo_deadline}`.
- `fluffed_txids`: a FIFO set capped at 8192 entries (p2p:935-945).

`pick_random_peer` chooses uniformly (`thread_rng().gen_range`) among outbound sessions,
or among all sessions if there is no outbound one. **It does not require HELLO.**

### 7.3 `relay_tx_internal(tx, stem, exclude_sender)` (p2p:2486-2552)

1. If the txid is in `fluffed_txids`, do nothing.
2. Decide whether to stem:
   - `stem == false`: fluff.
   - Locally originated (`exclude_sender` is None) with `stem == true`: always stem.
   - Forwarded stem: stem with probability 0.85 (`gen_bool`).
3. To stem, pick the target (`select_stem_peer`, p2p:961-1000):
   - First rotate the epoch if 600 s have elapsed. A new random relay peer is chosen and
     the per-sender map is cleared. If the relay peer has disconnected, it is re-picked.
   - Forwarded: the epoch relay peer if it is not the sender; otherwise the per-sender
     mapping; otherwise a new random non-sender peer, which is remembered.
   - Local: the epoch relay peer.
   - If the stem pool is full (1024 entries) and does not already hold this tx, there is
     no target.
4. With a target: insert into `stem_pool` with deadline now + 20 s (if not already
   present) and send TX_STEM to that one peer if it has capacity. If it lacks capacity,
   the frame is silently not sent and the embargo still runs. Done.
5. No target and local origination: keep the tx in the stem pool to wait for its
   embargo. Done.
6. Otherwise fluff: mark it fluffed and send TX_FLUFF to every session except the sender
   that has capacity. HELLO is not required.

Received transactions are **added to our mempool before they are forwarded**, including
stem transactions (p2p:4324-4350, 4391).

### 7.4 Timers and other relay paths

- **Dandelion tick, every 200 ms** (p2p:2396-2443, 2999-3005): rotate the epoch if it is
  due. If there are no sessions, stop here (expired stem txs are kept until a peer
  exists). Otherwise every stem-pool entry whose deadline has passed is fluffed to **all**
  sessions, including the peer it came from and the stem peer.
- **Fluff seen for our stem tx**: immediate TX_FLUFF to all peers except that sender
  (section 3.7).
- **Requeued after reorg**: transactions returned to the mempool by a reorg are removed
  from `fluffed_txids` and re-relayed as fluff (`relay_tx(tx, false)`, p2p:2038-2050).
- **Mempool maintenance, every 300 s** (p2p:2646-2680): expire entries past the 72 h TTL,
  then take up to 64 mempool entries that are at least 60 s old. The choice is
  arbitrary, because the mempool is a `HashMap` (chain:371). Entries currently in the
  stem pool are skipped. The rest are sent as TX_FLUFF to **every** session with
  capacity. `fluffed_txids` is not consulted and no peer is excluded.
- **Local sources:**
  - RPC `submit_tx`: stem unless `fast_fluff: true` (rpc:1788).
  - RPC `bump_tx`: TX_BUMP to all (rpc:1836).
  - RPC-detected DSPROOF: to all (rpc:1783, 1832).
  - The GUI always uses `relay_tx(tx, true)`, which is stem (gui/src/main.rs:1325,
    gui/src/multisig_view.rs:3737).
- **TX_BUMP** is always flooded and **DSPROOF** is always flooded. Neither has embargo
  or stem routing (sections 3.8, 3.9).
- There are no per-peer known-inventory filters. Duplicate suppression is only the
  global `fluffed_txids` set plus mempool `AlreadyKnown`. A peer may receive the same tx
  from us through the stem phase, the embargo fluff and the 300 s rebroadcast.

---

## 8. Timers and constants

| Name | Value | ref |
|---|---|---|
| Frame header | 9 B | p2p:251 |
| `MAX_FRAME_LEN` | 1_000_128 | p2p:50 |
| `MAX_BLOCK_SIZE` | 1_000_000 | params:16 |
| `MAX_TX_SIZE` | 100_000 | params:19 |
| `MAX_TX_BUMP_LEN` | 116_384 | p2p:45 |
| `MAX_DSPROOF_LEN` | 100_128 | p2p:47 |
| Block `tx_count` cap | 10_000 | types:708 |
| Tx in/out/auth count cap | 1_024 each | params:35, types:416-439 |
| `MAX_RBF_SHRINK_PROOFS` | 4 | types:490 |
| `MAX_HEADERS_PER_MSG` | 512 | p2p:75 |
| `MAX_LOCATOR_HASHES` | 64 | p2p:76 |
| `MAX_PEERS_PER_MSG` | 64 | p2p:77 |
| `MAX_ADVERTISED_ADDR_LEN` | 128 | p2p:99 |
| `MAX_PEERS_RECV_PER_SESSION` | 128 | p2p:89 |
| `MAX_KNOWN_ADDRS` | 1_024 | p2p:78 |
| `MAX_PERSISTED_PEERS` | 256 | p2p:80 |
| `MAX_OUTBOUND` | 8 | p2p:53 |
| `MAX_INBOUND` / seed mode / hard cap | 128 / 256 / 1_024 | p2p:55-59 |
| `MAX_INBOUND_PER_IP` | 4 | p2p:60 |
| `MAX_CONNECTING_ADDRS` | 16 | p2p:61 |
| `MAX_PROBING_ADDRS` | 32 | p2p:62 |
| `MAX_FEELER_QUEUE` | 256 | p2p:63 |
| `MAX_INFLIGHT_BLOCKS_PER_PEER` | 16 | p2p:81 |
| Missing-body scan limit | 256 | p2p:2688, 2755 |
| `MAX_PENDING_BLOCKS` / bytes | 256 / 64 MiB | p2p:82-83 |
| `HEADER_POW_CHUNK_SIZE` | 64 | p2p:84 |
| `BROADCAST_BLOCK_MAX_BEHIND` | 16 | p2p:85 |
| `MAX_STEM_POOL` | 1_024 | p2p:86 |
| Fluffed-txid memory | 8_192 | p2p:939 |
| `MAX_IP_SCORES` / `MAX_BANNED_IPS` | 16_384 / 16_384 | p2p:87-88 |
| `PEER_SEND_QUEUE_CAP` | 64 frames | p2p:90 |
| `PEER_SEND_BACKPRESSURE_FRAMES` | 32 frames | p2p:91 |
| `MAX_PEER_QUEUED_BYTES` | 8 MiB | p2p:92 |
| `RATE_LIMIT_WINDOW` | 10 s | p2p:93 |
| Rate limits GET_BLOCK / GET_HEADERS / GET_PEERS / HEADERS / TX | 512 / 32 / 8 / 32 / 256 | p2p:94-98 |
| `CONNECT_TIMEOUT` | 5 s | p2p:103 |
| `FEELER_TIMEOUT` (connect and read) | 3 s | p2p:104 |
| `PEER_READ_TIMEOUT` (SO_RCVTIMEO) | 30 s | p2p:105 |
| `PEER_FRAME_TIMEOUT` | 60 s | p2p:106 |
| `PEER_WRITE_TIMEOUT` (SO_SNDTIMEO) | 15 s | p2p:107 |
| `PING_INTERVAL` (idle before PING) | 30 s | p2p:108 |
| `PING_TIMEOUT` | 30 s | p2p:109 |
| `INFLIGHT_BLOCK_TIMEOUT` | 15 s | p2p:110 |
| Maintenance loop sleep | 200 ms | p2p:2999 |
| Dandelion tick | 200 ms | p2p:3005 |
| Peer maintenance (keepalive, dials, eviction) | 5 s | p2p:3024 |
| `PEERS_POLL_INTERVAL` (GET_PEERS) | 30 s | p2p:111 |
| Sync tick (GET_HEADERS poll and body assignment) | 15 s | p2p:3034 |
| `DNS_SEED_RETRY_INTERVAL` | 30 s | p2p:113 |
| `DNS_SEED_STARTUP_DELAY` | 12 s | p2p:66 |
| `MIN_NON_SEED_PEERS_FOR_DELAY` / `MIN_NON_SEED_OUTBOUND_BEFORE_RELEASE` | 4 / 4 | p2p:67-68 |
| `SEED_BOOTSTRAP_MIN_AGE` | 20 s | p2p:69 |
| `SEED_MODE_PEER_TTL` (also DNS-seed re-dial cooldown) | 45 s | p2p:70, 1625 |
| `SEED_MODE_SYNC_GRACE` | 15 s | p2p:71 |
| `NORMAL_INBOUND_EVICT_MIN_AGE` | 300 s | p2p:72 |
| Normal-mode eviction requires `max_inbound >=` | 16 | p2p:1156 |
| `PEERS_SAVE_INTERVAL` | 60 s | p2p:112 |
| `MEMPOOL_MAINT_INTERVAL` | 300 s | p2p:100 |
| Rebroadcast minimum age / count | 60 s / 64 | p2p:2656-2657 |
| Mempool TTL | 72 h | params:56 |
| Dial backoff | 15 s × 2^min(f,5), so 30 s … 480 s; removed at 3 failures (non-explicit) | p2p:1575-1592 |
| Accept-loop idle sleep / error sleep | 25 ms / 50 ms | p2p:3102, 3108 |
| `BAN_THRESHOLD` / `DEFAULT_BAN_DURATION` | 100 / 3600 s | p2p:116-117 |
| Dandelion epoch / embargo / stem probability | 600 s / 20 s / 0.85 | p2p:128-130 |
| `MAX_FUTURE_BLOCK_TIME` | 1200 s | params:53 |

All maintenance timers are anchored at thread start: the first sync tick is about 15 s
after start, the first GET_PEERS poll about 30 s after start. None of them has jitter.

---

## 9. Fingerprint surface

Everything below differs from Bitcoin-style nodes, or is a specific choice that a second
implementation has to copy to be indistinguishable.

### 9.1 Handshake shape
1. The listener sends HELLO **first and immediately on accept**, before reading. The
   dialer sends `HELLO, PING, GET_PEERS, GET_HEADERS` back to back without waiting.
   There is no ack or verack.
2. HELLO is exactly `8 + 32 + 2 + len(addr)` bytes. There are no version, agent,
   service, time or nonce fields.
3. The HELLO `addr` is the **raw bind string**. The default is `"0.0.0.0:18333"`
   (mainnet or devnet) or `"0.0.0.0:28333"` (testnet). It is `""` under `--no-listen`
   and the `--external-addr` value when that is set. It can be IPv6 such as
   `"[::]:18333"`, a private LAN IP, or a hostname bind such as `"localhost:18333"`;
   whatever string `--p2p` was given is sent verbatim.
4. HELLO height and tip are the **active full-block tip**, not the best header. During
   IBD the advertised height lags the node's header height.
5. The dialer's first PING carries a 64-bit random nonce. That PING times out after
   30-35 s if no PONG arrives.
6. A second GET_HEADERS with the same locator follows from the dialer whenever the
   listener's HELLO height is greater than the dialer's height. A peer that is ahead
   therefore sees two GET_HEADERS in quick succession and answers both.
7. The listener sends GET_HEADERS right after reading the dialer's HELLO, but only when
   the dialer is ahead. The listener never sends GET_PEERS at connect.

### 9.2 Reply behaviour
1. GET_HEADERS always gets HEADERS, even `00 00` when empty, unless it is rate-limited
   or the queue is backed up, in which case it gets silence.
2. GET_PEERS always gets PEERS, possibly empty. The order is tiered and shuffled per
   request.
3. GET_BLOCK for an unknown, header-only or pruned block gets **silence**.
4. There are no reject or notfound messages and nothing is sent at disconnect.
   Disconnects are a bare `shutdown(Both)`.
5. Unknown kinds score +50 but the connection stays open. Pre-HELLO data frames score
   +25 but the connection stays open. Bad magic is an immediate close plus a 1 h ban.
6. A malformed HEADERS frame costs 100 while every other malformed request costs 50.
7. A PEERS reply to a loopback requester may include private and loopback addresses
   (the gossip filter is relaxed for loopback remotes, p2p:518).
8. GET_HEADERS answers come from the best **header** chain, so a node that is still
   syncing serves headers whose bodies it cannot serve.

### 9.3 Timing
1. GET_HEADERS goes to every outbound peer (and up-to-date inbound peers) every 15 s,
   with no jitter.
2. GET_PEERS goes to every peer every 30 s while `outbound < 8`, the address book holds
   fewer than 16 entries, or a DNS-seed session is open.
3. PING is sent after exactly 30 s of silence, measured at 5 s granularity. A PING
   timeout disconnects after 30 s, also at 5 s granularity.
4. Stem embargo is 20 s at 200 ms granularity. The epoch is 600 s. Mempool re-flood
   happens every 300 s with at most 64 txs.
5. DNS seeds are queried at start, or 12 s later if 4 or more saved peers exist. They are
   re-queried every 30 s while isolated.
6. Redial backoff runs 30/60/120/240/480 s.
7. Head-of-line blocking: PONG and other replies to a peer are delayed while that peer's
   HEADERS or BLOCK frame is being RandomX- or SQIsign-verified on the same reader
   thread.
8. TCP: `TCP_NODELAY` is set and each frame is two `write` calls (header, then payload),
   so a 9-byte segment usually precedes each payload.

### 9.4 Sizes and selection
1. Header batches are 512. In-flight blocks are 16 per peer, one hash per GET_BLOCK, in
   ascending height order. Peers are ordered by height descending, then RTT ascending.
2. Locator spacing is dense for 10 entries and then doubles, always ending with genesis
   (section 3.2).
3. Blocks are pushed only to peers within 16 blocks of the new height that have
   completed HELLO (CLI). The GUI miner pushes to everyone.
4. Dandelion uses one relay peer per epoch, preferring outbound peers and not requiring
   HELLO. It does not use the paper's two relays and per-inbound mapping; a per-sender
   mapping is used only when the relay peer is the sender. Forwarded stems continue with
   p = 0.85. Locally originated txs always stem. The embargo fluff goes to all peers,
   including the original sender.

### 9.5 Randomness sources
| Use | Source | ref |
|---|---|---|
| PING nonces (initial and keepalive) | `rand::thread_rng()` u64 | p2p:3139, 3341 |
| Dial tie-break | `thread_rng` u64 per candidate | p2p:1344 |
| Startup peer shuffle | `thread_rng` | p2p:2955 |
| PEERS tier shuffles | `thread_rng` | p2p:3939-3944 |
| Stem relay pick / forward coin | `thread_rng().gen_range` / `gen_bool(0.85)` | p2p:1024, 2510 |
| peers.json temp suffix | `OsRng` | p2p:680-681 |
| Peer iteration order for broadcasts; rebroadcast tx choice | Rust `HashMap` order (per-process random SipHash keys) | p2p:2462, 2547, chain:371 |

---

## 10. Disagreements with SPEC.md §8

| SPEC.md claim | Code |
|---|---|
| Mainnet DNS seeds are `seed{1,2,3}.scruple.money:18333` | There is a fourth seed, `vm-2294.lnvps.cloud:18333` (params:89). |
| DNS is re-resolved "periodically when isolated (0 connected peers)" | Also when outbound < 2 and no fresh non-seed candidate exists, and resolution is deferred 12 s when 4 or more saved peers exist (p2p:3041-3052, 2969-2979). |
| "peers verify reachability via a short MSG_HELLO feeler dial … before gossiping" | The feeler runs **only** when an inbound peer's HELLO address is not gossip-valid. A gossip-valid HELLO address is accepted and gossiped unverified, even if it does not match the source IP (p2p:3763-3765). |
| DSProof is broadcast "to all peers" | It goes to all peers except the sender of the conflicting tx (p2p:4359, 4562). |
| `--no-listen` gives "max_inbound = 0, empty HELLO address" | Correct, but a listener is still bound on `127.0.0.1:0` and every inbound connection to it is closed (main:701-702, p2p:1134). |
| The Dandelion description omits the forwarding probability | Forwarded stems continue with p = 0.85; local origination always stems (p2p:2505-2511). |
| Ban "threshold 100 → 1-hour IP ban" | Correct. SPEC does not say that scores never decay, or that malformed HEADERS alone (100) bans. |

The framing, magics, slots, subnet diversity, `peers.json` cap and mode, and the TX_BUMP
and DSPROOF ids agree with the code.

---

## 11. Open questions and suspicious paths

1. **`SCORE_ORPHAN_HEADER_SPAM` (20) is never used** (p2p:125). Unknown-parent headers
   are free, and no orphan-header pool exists.
2. **No HELLO gating for stem selection or GUI broadcast.** `pick_random_peer` and
   `broadcast_block` (GUI path) can send TX_STEM or BLOCK to a peer that has not yet sent
   HELLO. The receiver scores those +25 as "before HELLO" only if *it* has not received
   *our* HELLO, which is normally already queued first. So the effect is benign in
   practice, but it could matter if a peer delays processing.
3. **Mid-frame timeout.** The 60 s `PEER_FRAME_TIMEOUT` is effectively capped at 30 s
   per stalled `read()` by `SO_RCVTIMEO` (p2p:363-365). Only a slow trickle can reach
   the 60 s deadline.
4. **HELLO truncation** to 128 bytes can split UTF-8 and make our own HELLO undecodable
   (p2p:3584). This is reachable only with a long non-ASCII bind string; `external_addr`
   is pre-filtered to 128 bytes.
5. **Inflight expiry is lazy** (p2p:2711-2718). A hash stays "in flight" past 15 s until
   the next assignment pass runs, which happens on the sync tick, a BLOCK or HEADERS
   from that peer, or a disconnect.
6. **Header-batch partial commit.** When a batch has an error after a valid prefix, the
   prefix is committed but the handler returns before requesting bodies (p2p:4083-4114).
   Bodies wait for the next 15 s tick.
7. **Unsolicited BLOCK is not rate-limited and needs no request.** Every pushed block
   costs one RandomX hash when its header is new (chain:3283-3289). This is a DoS
   surface, not a wire difference.
8. **Unverified advertised addresses.** A peer can advertise any globally routable
   `ip:port>=1024` in HELLO and have it inserted and gossiped (p2p:3763-3765). The
   feeler path exists only for invalid addresses.
9. **Pruned and syncing nodes are indistinguishable** on the wire. There are no service
   bits. Requesters discover a missing body only through the 15 s silence.
10. **`broadcast_block` (no filter), `sync_from_peer` and `add_header_validated`** are
    public. Only the GUI or tests call the first two (`gui/src/miner.rs:318`,
    `gui/src/views.rs:3543`). `add_header_validated` has no caller in the tree.
11. **State-dependent behaviour I could not pin down from p2p.rs alone:**
    - the exact mempool admission error strings that decide the "malicious" scoring
      (chain.rs mempool policy has many `InvalidTx` messages; only substring matching is
      specified here);
    - whether `chain.get_block` returns `None` for every pruned height (storage.rs
      pruning; assumed from SPEC §8);
    - the `MempoolTxPreflight::AlreadyKnown` semantics for a same-txid / different-auth
      ("alternate wtxid") transaction (chain:2266-2286). A re-verified alternate auth is
      treated as "already in mempool" for relay purposes.
12. **Duplicate sessions.** When two nodes dial each other at the same moment, they can
    end up with two sessions (one inbound, one outbound). Nothing deduplicates them
    except `is_already_connected` on the dial side, which matches by dial string,
    advertised address or exact remote socket address.
