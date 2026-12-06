#!/usr/bin/env bash
# Gas of pqid.Register, pqboard.Post and pqnotary.Attest as the realms fill
# up: fixed probe calls simulated at 0, 1, 10, 20, 30, 40, 100, 300 and 1000
# filler identities, then at as many filler posts (tools/gasgrowth). Results
# in .scratch/gas-growth/gasgrowth.json; see docs/e2e-gnodev.md.
#
#   tools/gas-growth.sh [N]          (N filler identities and posts, default 1000)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
S=$ROOT/.scratch/gas-growth
KH=$S/gnokey
RPC=127.0.0.1:56657
N=${1:-1000}
PW=gas-growth-throwaway
export PATH=$HOME/.gno/bin:$PATH GNOROOT=${GNOROOT:-$HOME/.gno/src}

rm -rf "$S" && mkdir -p "$S" && chmod 700 "$S"
cd "$ROOT"
if stale=$(find "$ROOT/.scratch" -name gnomod.toml -print -quit) && [ -n "$stale" ]; then
	echo "stale module copy under .scratch ($stale); remove it" >&2
	exit 1
fi
(cd tools/gasgrowth && go build -o "$S/gasgrowth" .)
gnokey generate 2>/dev/null >"$S/mnemonic"
printf '%s\n%s\n%s\n' "$(cat "$S/mnemonic")" "$PW" "$PW" | gnokey add runner -recover -home "$KH" -insecure-password-stdin >/dev/null 2>&1
gnodev local -home "$KH" -no-web -no-watch -node-rpc-listener "$RPC" \
	./p/slhdsa ./r/pqid ./r/pqboard ./r/pqnotary >"$S/gnodev.log" 2>&1 &
GNODEV=$!
trap 'kill $GNODEV 2>/dev/null || true; wait $GNODEV 2>/dev/null || true' EXIT
for _ in $(seq 1 120); do grep -q "node is ready" "$S/gnodev.log" && break; sleep 1; done
grep -q "node is ready" "$S/gnodev.log" || { tail -30 "$S/gnodev.log"; exit 1; }
"$S/gasgrowth" -remote "http://$RPC" -mnemonic-file "$S/mnemonic" -n "$N" -out "$S/gasgrowth.json" 2>&1 | tee "$S/gasgrowth.log"
