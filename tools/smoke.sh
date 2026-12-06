#!/usr/bin/env bash
# Post-deploy smoke test: one registration and one board post through a running
# relayer, read back from the realm, and the post's signature checked with
# `pqsign verify` against the key the registry holds. Sends nothing from any
# account of yours: the relayer pays. Uses a fresh throwaway SLH-DSA key in a
# temporary directory.
#
#   tools/smoke.sh deployments/<chain-id>.json <relayer-url>
#   tools/smoke.sh deployments/onyx-1.json https://relay.example.org
#
# Needs gnokey, jq, curl and Go (to build pqsign).
set -euo pipefail

DEP=${1:?usage: tools/smoke.sh deployments/<chain-id>.json <relayer-url>}
API=${2:?usage: tools/smoke.sh deployments/<chain-id>.json <relayer-url>}
API=${API%/}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export PATH=$HOME/.gno/bin:$PATH
CHAIN=$(jq -r .chainId "$DEP") RPC=$(jq -r .rpc "$DEP")
PQID=$(jq -r .realms.pqid "$DEP") BOARD=$(jq -r .realms.pqboard "$DEP")
T=$(mktemp -d "${TMPDIR:-/tmp}/sequoia-smoke.XXXXXX")
trap 'rm -rf "$T"' EXIT
(cd "$ROOT/tools/pqsign" && go build -o "$T/pqsign" .)
PS=$T/pqsign
fail() { echo "SMOKE FAIL: $*" >&2; exit 1; }

qeval() { { gnokey query vm/qeval -remote "$RPC" -data "$1" 2>/dev/null || true; } | sed -n 's/^data: (\(.*\))$/\1/p'; }
digest() { qeval "$1" | sed -n 's/^"\(.*\)" string$/\1/p'; }
height() { curl -sf "$RPC/status" | jq -r .result.sync_info.latest_block_height; }
relay() { # body file -> response file; prints the HTTP status
	curl -s -o "$T/resp.json" -w '%{http_code}' -H 'Content-Type: application/json' --data-binary @"$1" "$API/v1/relay"
}

echo "relayer: $(curl -sf "$API/v1/health" | jq -c '{relayer, chainId, chainReachable, height, balanceUgnot}')"
cfg=$(curl -sf "$API/v1/config") || fail "no /v1/config at $API"
[ "$(jq -r .chainId <<<"$cfg")" = "$CHAIN" ] || fail "the relayer serves chain $(jq -r .chainId <<<"$cfg"), not $CHAIN"
[ "$(jq -r .realms.pqid <<<"$cfg")" = "$PQID" ] || fail "the relayer's pqid is $(jq -r .realms.pqid <<<"$cfg"), not $PQID"

"$PS" keygen -out "$T/k.key" >/dev/null
read -r PARAM PK SID < <("$PS" pubkey -key "$T/k.key")
KH=$(printf '%s' "$PK" | base64 -d | shasum -a 256 | awk '{print $1}')
echo "throwaway identity $SID"

# Register: proof of work first, then the bytes to sign, then the relayer.
POW=$("$PS" pow -url "$API" -action register -subject "$PK" 2>"$T/pow.err") || fail "proof of work: $(cat "$T/pow.err")"
echo "proof of work: $(cat "$T/pow.err")"
DL=$(($(height) + 40))
MSG=$(digest "$PQID.DigestRegister(\"$PARAM\", \"$PK\", $DL)")
[ -n "$MSG" ] || fail "no DigestRegister from $PQID"
SIG=$("$PS" sign -key "$T/k.key" -msg "$MSG" -remote "$RPC" -chainid "$CHAIN" -pqid "$PQID" -expect-new-key "$KH" 2>/dev/null)
jq -n --arg r "$PQID" --arg p "$PARAM" --arg k "$PK" --arg d "$DL" --arg s "$SIG" --argjson pow "$POW" \
	'{realm: $r, func: "Register", args: [$p, $k, $d, $s], pow: $pow}' >"$T/reg.json"
code=$(relay "$T/reg.json")
[ "$code" = 200 ] || fail "register: HTTP $code $(cat "$T/resp.json")"
echo "register: $(jq -c '{txHash, height, gasUsed, ugnotSpent}' "$T/resp.json")"
[ "$(digest "$PQID.Status(\"$SID\")")" = active ] || fail "pqid.Status is not active"

# Post.
TEXT="smoke test $(date -u +%Y-%m-%dT%H:%M:%SZ)"
DL=$(($(height) + 40))
MSG=$(digest "$BOARD.DigestPost(\"$SID\", \"$TEXT\", $DL)")
SIG=$("$PS" sign -key "$T/k.key" -msg "$MSG" -remote "$RPC" -chainid "$CHAIN" -pqid "$PQID" 2>/dev/null)
jq -n --arg r "$BOARD" --arg id "$SID" --arg t "$TEXT" --arg d "$DL" --arg s "$SIG" \
	'{realm: $r, func: "Post", args: [$id, $t, $d, $s]}' >"$T/post.json"
code=$(relay "$T/post.json")
[ "$code" = 200 ] || fail "post: HTTP $code $(cat "$T/resp.json")"
H=$(jq -r .height "$T/resp.json")
echo "post: $(jq -c '{txHash, height, gasUsed, ugnotSpent}' "$T/resp.json")"
{ gnokey query vm/qrender -data "$BOARD:" -remote "$RPC" 2>/dev/null || true; } | grep -q "| $H | \[${SID:0:13}" ||
	fail "the post is not on the board's page at height $H"
echo "board page lists the post at height $H"

# The signature, checked offline against the key the registry holds now.
REGPK=$({ gnokey query vm/qeval -remote "$RPC" -data "$PQID.KeyOf(\"$SID\")" 2>/dev/null || true; } | sed -n 's/^("\([A-Za-z0-9+\/=]*\)" string)$/\1/p' | sed -n '$p')
[ "$REGPK" = "$PK" ] || fail "pqid.KeyOf returned another key"
"$PS" verify -pk "$REGPK" -msg "$MSG" -sig "$SIG" || fail "pqsign verify"
echo "SMOKE OK"
