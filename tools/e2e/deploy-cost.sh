#!/usr/bin/env bash
# Deploy every package with `gnokey maketx addpkg` to a running local node and
# print the gas used and storage delta of each. gnodev cannot be used for
# this: it loads workspace packages at genesis (no gas reported) and reloads
# after an addpkg of a new path. Use a plain gnoland node instead:
#
#   (cd ~/.gno/src && go build -o $ROOT/.scratch/bin/gnoland ./gno.land/cmd/gnoland)
#   mkdir -p .scratch/node && cd .scratch/node && \
#     ../bin/gnoland start -lazy -skip-failing-genesis-txs -data-dir $PWD/data -genesis $PWD/genesis.json
#   tools/e2e/deploy-cost.sh [-notests] 2>&1 | tee .scratch/deploy.log
#
# It signs with the lazy genesis's premined "test1" key, imported into a
# scratch keybase. -notests deploys copies without *_test.gno files.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
export PATH=$HOME/.gno/bin:$PATH
RPC=${RPC:-127.0.0.1:26657}
H=$ROOT/.scratch/node/keys
MNEMONIC="source bonus chronic canvas draft south burst lottery vacant surface solve popular case indicate oppose farm nothing bullet exhibit title speed wink action roast"
# Wait for a few blocks: an addpkg sent while the lazy genesis is still
# settling was refused as "unauthorized" once.
for _ in $(seq 1 180); do
	h=$( (curl -sf "http://$RPC/status" || true) | sed -n 's/.*"latest_block_height": *"\([0-9]*\)".*/\1/p')
	[ -n "$h" ] && [ "$h" -ge 3 ] && break
	sleep 1
done
gnokey list -home "$H" 2>/dev/null | grep -q test1 ||
	printf '%s\npw\npw\n' "$MNEMONIC" | gnokey add test1 -recover -home "$H" -insecure-password-stdin >/dev/null

# Copies go outside the repository: gnodev (the e2e script) resolves module
# paths across the whole workspace and would pick them up.
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
for pkg in p/slhdsa r/pqid r/pqvault r/pqnotary r/pqboard p/pqadmin r/pqconfig r/pqcouncil; do
	mkdir -p "$D/$pkg" && cp "$pkg"/*.gno "$pkg"/gnomod.toml "$D/$pkg/"
	[[ ${1:-} == -notests ]] && rm -f "$D/$pkg"/*_test.gno
	path=$(sed -n 's/^module = "\(.*\)"/\1/p' "$pkg/gnomod.toml")
	printf '\n===== %s (%s KB on disk, %s files)\n' "$path" "$(du -sk "$D/$pkg" | cut -f1)" "$(ls "$D/$pkg" | wc -l | tr -d ' ')"
	echo pw | gnokey maketx addpkg -pkgpath "$path" -pkgdir "$D/$pkg" -gas-fee 100000000ugnot \
		-gas-wanted 3000000000 -max-deposit 100000000000ugnot -broadcast -chainid dev -remote "$RPC" \
		-home "$H" -insecure-password-stdin test1 2>&1 | grep -E 'OK!|GAS USED|STORAGE DELTA|STORAGE FEE|^Data:' || true
done
