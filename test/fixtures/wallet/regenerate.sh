#!/bin/bash
# Regenerate test/fixtures/wallet from the reference binary and the wallet oracle.
# Throwaway test entropy only.  usage: test/fixtures/wallet/regenerate.sh
set -e
here=$(cd "$(dirname "$0")" && pwd)
S=${SCRUPLE:-$HOME/scruple-mining/bin/scruple}
ORACLE=${ORACLE:-$here/../../wallet-oracle/target/release/sqoracle}
tmp=$(mktemp -d)
# a.json: plaintext, entropy 00..1f; e.json: encrypted (passphrase hunter2), entropy 11..11.
# (They are regenerated only when missing: e.json's salt and nonce are random.)
[ -f "$here/a.json" ] || $S wallet new --wallet "$here/a.json" --no-mix-os-rng \
  --entropy-hex 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f > /dev/null
[ -f "$here/e.json" ] || SCRUPLE_PASSPHRASE=hunter2 $S wallet new --wallet "$here/e.json" --no-mix-os-rng \
  --entropy-hex 1111111111111111111111111111111111111111111111111111111111111111 > /dev/null
# ms-a/b/c.json: the three multisig cosigners (entropy a1*32, b2*32, c3*32)
for n in a:a1 b:b2 c:c3; do
  [ -f "$here/ms-${n%%:*}.json" ] || $S wallet new --wallet "$here/ms-${n%%:*}.json" --no-mix-os-rng \
    --entropy-hex $(printf "${n##*:}%.0s" $(seq 32)) > /dev/null
done
rm -f "$here"/*.lock
seed=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['wallet']['master_seed_hex'])" "$here/a.json")
[ -x "$ORACLE" ] && "$ORACLE" hd "$seed" 48 > "$here/hd-a.txt"
# transaction-building cases through the reference crate's Wallet
[ -x "$ORACLE" ] && "$ORACLE" tx "$here/a.json" "$here/hd-a.txt" "$here/tx-cases.txt" > "$here/tx-expected.txt"
# multisig vectors through the reference crate's vault / backup / recovery / PartialTx code
# (mixed-signed.json's signatures are random; the tests only require that they verify)
mkdir -p "$here/ms"
[ -x "$ORACLE" ] && "$ORACLE" vault "$here/ms-a.json" "$here/ms-b.json" "$here/ms-c.json" "$here/ms" > "$here/ms/facts.txt"
# expected `wallet list` output for every file in bad/: exit code, stdout, stderr
for f in "$here"/bad/*.json; do
  n=$(basename "$f" .json)
  cp "$f" "$tmp/w.json"; chmod 600 "$tmp/w.json"
  set +e
  SCRUPLE_PASSPHRASE=hunter2 $S wallet list --wallet "$tmp/w.json" < /dev/null > "$tmp/out" 2> "$tmp/err"
  code=$?
  set -e
  { echo "exit $code"; cat "$tmp/out"; echo "--- stderr"; cat "$tmp/err"; } | sed "s#$tmp/w.json#@W@#g" > "$here/expected/$n.out"
done
rm -rf "$tmp"
