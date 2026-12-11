# apothecary

A [Scruple](https://scruple.money) (XSL / ℈) full node, miner and wallet in
Common Lisp. No FFI, no C libraries: RandomX, SQIsign, BLAKE3 and Argon2 are all
Lisp (the cryptography lives in [natrium](https://github.com/modus-lisp/natrium)).

A scruple is an apothecary's weight; hence the name.

## CAVEAT EMPTOR

**This is experimental software for an experimental coin. Use it at your own risk.**

- It is an independent reimplementation of the reference node (Rust, 0.0.6), not
  the reference. Where the two disagree, the reference defines consensus.
- The SQIsign signing code is a straight integer port: correct (byte-identical to
  sqisign-rs on its test vectors), but **not constant-time**. Don't sign on a machine
  you share with people you don't trust.
- Nothing here has been audited. Keep amounts you can afford to lose, and keep your
  recovery phrase: wallets are byte-compatible with the reference wallet, so the
  reference binary can always open and spend them.
- No warranty of any kind; see [LICENSE](LICENSE).

## What works

Checked differentially against the reference binary and the live network:

- **Consensus**: blocks, transactions, SQIsign round-3 signatures, LWMA difficulty,
  RandomX proof of work with seed rotation, reorgs. A full replay of mainnet passes,
  and a fresh node syncs mainnet from the public DNS seeds and tracks the reference
  node's tip, UTXO set and difficulty exactly (including the first live seed rotation).
- **Node**: persistent chain state with snapshots and `--prune`, the mempool with
  replace-by-fee and double-spend proofs, the full P2P layer (address book, outbound
  diversity, inbound eviction, bans, Dandelion++), and the JSON-RPC API.
- **Mining**: native RandomX JIT on SBCL x86-64 and arm64 (and modus x86-64), light
  and 2 GB full-memory modes; RPC `mine` and a continuous solo miner.
- **Wallet**: HD wallets from BIP-39 phrases, encrypted at rest (Argon2id +
  ChaCha20-Poly1305), `balance`, `send`, `bump-fee`, rescans, and M-of-N SQIsign
  multisig vaults (`multisig address/propose/sign/finalize`, vault backups and
  recovery). Wallet, vault and partial-transaction files are interchangeable with the
  reference's, so you can cosign with someone running the reference wallet.
- **CLI**: the reference's `scruple` commands and flags.

Not yet: mining pools (`mine --pool`) and the `xslms1` QR pairing codes.

## One deliberate difference

The node **does not listen** unless you ask it to. The reference binds
`0.0.0.0:<port>` by default; apothecary opens no inbound port without `--p2p`:

    scruple node --p2p 0.0.0.0:18333     # listen like the reference does

## Running

Needs [SBCL](https://www.sbcl.org) (developed on 2.6.8) and a natrium checkout next
to this one:

    git clone https://github.com/modus-lisp/natrium
    git clone https://github.com/modus-lisp/apothecary
    cd apothecary
    sbcl --dynamic-space-size 4096 --script bin/scruple.lisp --help

The heap must be at least 4 GB (the RandomX caches don't fit SBCL's default).
Some examples:

    S="sbcl --dynamic-space-size 4096 --script bin/scruple.lisp"
    $S node --data-dir ~/.apothecary            # sync mainnet, outbound only
    $S info --data-dir ~/.apothecary
    $S wallet new --wallet ~/wallet.json --encrypt
    $S balance --wallet ~/wallet.json --data-dir ~/.apothecary
    $S mine --to <address> --continuous --threads 8 --full-mem --data-dir ~/.apothecary

Every command takes `--help`.

## Layout

| | |
|---|---|
| `src/` RandomX | `blake2b`, `aes`, `argon2`, `superscalar`, `dataset`, `vm`, `jit-*` |
| `src/` consensus | `codec`, `pow`, `chain`, `engine` (the node's RandomX) |
| `src/` node | `mempool`, `store`, `p2p`, `rpc` |
| `src/` client | `wallet`, `multisig`, `client` (the `scruple` command line) |
| `test/` | one script per layer: `sbcl --dynamic-space-size 4096 --script test/<name>.lisp` |
| `docs/` | `p2p-protocol.md`: the reference's P2P behaviour, written down |

## License

MIT. See [LICENSE](LICENSE).
