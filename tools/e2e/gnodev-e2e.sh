#!/usr/bin/env bash
# End-to-end run of pqid + pqvault on a local gnodev chain, driven by
# tools/pqsign and gnokey. Everything lives in .scratch/e2e (git-ignored);
# the user's default gnokey home is never touched.
#
#   tools/e2e/gnodev-e2e.sh 2>&1 | tee .scratch/e2e.log
#
# Steps: keygen -> bind -> deposit -> withdraw without a valid signature
# (rejected) -> withdraw with a signature (coins arrive) -> rotate -> withdraw
# with the old key (rejected) -> withdraw with the new key. Step 10 deploys
# a copy of p/slhdsa with addpkg to measure deploy gas (gnodev loads the
# workspace packages at genesis, which reports no gas).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
S=$ROOT/.scratch/e2e
KH=$S/gnokey      # keybase gnodev premines (owner, relayer)
RH=$S/recipient   # recipient keybase, NOT given to gnodev, so it starts at 0
RPC=127.0.0.1:36657
PW=e2e-throwaway
PQID=gno.land/r/slhgno/pqid
VAULT=gno.land/r/slhgno/pqvault
export PATH=$HOME/.gno/bin:$PATH GNOROOT=${GNOROOT:-$HOME/.gno/src}

rm -rf "$S" && mkdir -p "$S"
cd "$ROOT"
(cd tools/pqsign && go build -o "$S/pqsign" .)

addkey() { printf '%s\n%s\n' "$PW" "$PW" | gnokey add "$2" -home "$1" -insecure-password-stdin >/dev/null 2>&1; }
addr() { gnokey list -home "$1" | sed -n "s/^.*$2 (local) - addr: \(g1[a-z0-9]*\) .*/\1/p"; }
addkey "$KH" owner
addkey "$KH" relayer
addkey "$RH" recipient
OWNER=$(addr "$KH" owner)
RELAYER=$(addr "$KH" relayer)
RCPT=$(addr "$RH" recipient)
echo "owner=$OWNER relayer=$RELAYER recipient=$RCPT"

gnodev local -home "$KH" -no-web -no-watch -node-rpc-listener "$RPC" \
	./p/slhdsa ./r/pqid ./r/pqvault >"$S/gnodev.log" 2>&1 &
GNODEV=$!
trap 'kill $GNODEV 2>/dev/null || true; wait $GNODEV 2>/dev/null || true' EXIT
for _ in $(seq 1 120); do grep -q "node is ready" "$S/gnodev.log" && break; sleep 1; done
grep -q "node is ready" "$S/gnodev.log" || { cat "$S/gnodev.log"; exit 1; }

PQSIGN=("$S/pqsign")
NET=(-remote "$RPC" -chainid dev -home "$KH" -insecure-password-stdin -broadcast)
step() { printf '\n===== %s\n' "$*"; }
# run CMD...: print the command (signatures elided) and its output; never abort.
run() {
	printf '$ %s\n' "$(printf '%q ' "$@" | sed -E 's/[A-Za-z0-9+\/]{200,}=*/<base64 elided>/g')"
	set +e
	"$@" 2>&1 | grep -v -E '^(goroutine|\t|runtime/|github.com|panic\(|main\.|created by|  /)' | head -40
	local rc=${PIPESTATUS[0]}
	set -e
	echo "[exit $rc]"
}
balance() { gnokey query "bank/balances/$1" -remote "$RPC" | sed -n 's/^data: //p'; }

step "1. keygen (two SLH-DSA-SHA2-128s keys)"
run "${PQSIGN[@]}" keygen -out "$S/k1.key"
run "${PQSIGN[@]}" keygen -out "$S/k2.key"

step "2. bind k1 to the owner address (owner signs the tx; k1 signs the proof of possession)"
echo "$PW" | run "${PQSIGN[@]}" bind -key "$S/k1.key" -addr "$OWNER" -from owner "${NET[@]}"
run gnokey query vm/qeval -remote "$RPC" -data "$PQID.Status(\"$OWNER\")"

step "3. deposit 5000000ugnot"
echo "$PW" | run gnokey maketx call -pkgpath "$VAULT" -func Deposit -send 5000000ugnot \
	-gas-fee 1000000ugnot -gas-wanted 20000000 "${NET[@]}" owner
run gnokey query vm/qeval -remote "$RPC" -data "$VAULT.BalanceOf(\"$OWNER\")"

step "4. owner tries to withdraw with the account key only"
# 4a is broadcast without simulation, so it is included in a block and fails
# in DeliverTx; the other attempts are refused by gnokey's simulation.
ZERO=$(head -c 7856 /dev/zero | base64 | tr -d '\n')
echo "$PW" | run gnokey maketx call -pkgpath "$VAULT" -func Withdraw \
	-args "$OWNER" -args "$OWNER" -args 1000000 -args "$ZERO" \
	-gas-fee 1000000ugnot -gas-wanted 300000000 -simulate skip "${NET[@]}" owner
echo "$PW" | run gnokey maketx call -pkgpath "$VAULT" -func Withdraw \
	-args "$OWNER" -args "$OWNER" -args 1000000 -args "" \
	-gas-fee 1000000ugnot -gas-wanted 300000000 "${NET[@]}" owner
echo "$PW" | run gnokey maketx call -pkgpath "$VAULT" -func Withdraw \
	-args "$OWNER" -args "$OWNER" -args 1000000 -args "AAAA=" \
	-gas-fee 1000000ugnot -gas-wanted 300000000 "${NET[@]}" owner
run gnokey query vm/qeval -remote "$RPC" -data "$VAULT.BalanceOf(\"$OWNER\")"
run gnokey query vm/qeval -remote "$RPC" -data "$PQID.NonceOf(\"$OWNER\")"

step "5. withdraw 1000000ugnot to a fresh recipient, signed by k1, submitted by the relayer"
echo "recipient balance before: $(balance "$RCPT")"
echo "$PW" | run "${PQSIGN[@]}" withdraw -key "$S/k1.key" -owner "$OWNER" -to "$RCPT" -amount 1000000 \
	-from relayer "${NET[@]}"
echo "recipient balance after: $(balance "$RCPT")"
run gnokey query vm/qeval -remote "$RPC" -data "$VAULT.BalanceOf(\"$OWNER\")"

step "6. rotate k1 -> k2 (signed by k1, submitted by the relayer)"
echo "$PW" | run "${PQSIGN[@]}" rotate -key "$S/k1.key" -new "$S/k2.key" -addr "$OWNER" -from relayer "${NET[@]}"

step "7. withdraw signed by the old key k1 is rejected"
echo "$PW" | run "${PQSIGN[@]}" withdraw -key "$S/k1.key" -owner "$OWNER" -to "$RCPT" -amount 500000 \
	-from relayer -simulate skip "${NET[@]}"
echo "recipient balance: $(balance "$RCPT")"
run gnokey query vm/qeval -remote "$RPC" -data "$PQID.NonceOf(\"$OWNER\")"

step "8. withdraw signed by the new key k2 succeeds"
echo "$PW" | run "${PQSIGN[@]}" withdraw -key "$S/k2.key" -owner "$OWNER" -to "$RCPT" -amount 500000 \
	-from relayer "${NET[@]}"
echo "recipient balance: $(balance "$RCPT")"

step "9. Render pages"
run gnokey query vm/qrender -remote "$RPC" -data "$PQID:$OWNER"
run gnokey query vm/qrender -remote "$RPC" -data "$VAULT:"

step "10. addpkg a copy of p/slhdsa (with its tests) as gno.land/p/e2edeploy/slhdsa"
# Only the pure package: after an addpkg of a new path, gnodev's lazy loader
# reloads the node and replays the transaction, which then fails with
# "package already exists", and the next transaction fails with
# "unauthorized" (account sequence reset). So this is the last step, and the
# realms' deploy cost is not measured here.
D=$S/deploy
mkdir -p "$D"
cp -R p/slhdsa "$D/slhdsa"
perl -pi -e 's{^module = .*}{module = "gno.land/p/e2edeploy/slhdsa"}' "$D"/slhdsa/gnomod.toml
du -sk "$D/slhdsa"
echo "$PW" | run gnokey maketx addpkg -pkgpath gno.land/p/e2edeploy/slhdsa -pkgdir "$D/slhdsa" \
	-gas-fee 10000000ugnot -gas-wanted 3000000000 -max-deposit 100000000000ugnot "${NET[@]}" owner
run gnokey query vm/qeval -remote "$RPC" -data 'gno.land/p/e2edeploy/slhdsa.SignatureSize'
# Remove the copy so `gno test ./...` from the repository root does not pick it up.
rm -rf "$D"
