#!/usr/bin/env bash
# End-to-end run of relayer/ on a local gnodev chain. Every signed call goes
# through the relayer's HTTP API. pqsign makes the SLH-DSA keys and
# signatures and solves the proofs of work. gnokey reads the chain (digests,
# balances, sequence). A second premined account, "funder", is the key of
# the demo funder (relayer/cmd/funder), which makes the vault Deposit (it
# carries coins), and sends NewCouncil with gnokey (unsigned, not served by
# the relayer). The relayer's account never sends anything except through
# the relayer.
#
#   tools/e2e/relayer-e2e.sh 2>&1 | tee .scratch/relayer-e2e.log
#
# Everything lives in .scratch/relayer-e2e (git-ignored). The relayer key is
# a throwaway generated here into a scratch gnokey home that gnodev premines;
# the user's default gno home is never touched. The mnemonic is passed to the
# relayer in its environment and never printed.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
S=$ROOT/.scratch/relayer-e2e
KH=$S/gnokey
RPC=127.0.0.1:46657
API=http://127.0.0.1:48090         # relayer, simulation on
API_NOSIM=http://127.0.0.1:48091   # second relayer on the same key, simulation off
FUNDER_API=http://127.0.0.1:48092  # demo funder
PW=relayer-e2e-throwaway
NS=slhgno
PQID=gno.land/r/$NS/pqid BOARD=gno.land/r/$NS/pqboard NOTARY=gno.land/r/$NS/pqnotary
VAULT=gno.land/r/$NS/pqvault COUNCIL=gno.land/r/$NS/pqcouncil
export PATH=$HOME/.gno/bin:$PATH GNOROOT=${GNOROOT:-$HOME/.gno/src}

rm -rf "$S" && mkdir -p "$S"
cd "$ROOT"
(cd tools/pqsign && go build -o "$S/pqsign" .)
(cd relayer && go build -o "$S/relayer" . && go build -o "$S/funder" ./cmd/funder)

MNEMONIC=$(gnokey generate 2>/dev/null)
printf '%s\n%s\n%s\n' "$MNEMONIC" "$PW" "$PW" | gnokey add relayer -recover -home "$KH" -insecure-password-stdin >/dev/null 2>&1
RELAYER=$(gnokey list -home "$KH" | sed -n 's/^.*relayer (local) - addr: \(g1[a-z0-9]*\) .*/\1/p')
echo "relayer account (throwaway, premined by gnodev): $RELAYER"
printf '%s\n%s\n' "$PW" "$PW" | gnokey add funder -home "$KH" -insecure-password-stdin >/dev/null 2>&1
FUNDER=$(gnokey list -home "$KH" | sed -n 's/^.*funder (local) - addr: \(g1[a-z0-9]*\) .*/\1/p')
RH=$S/recipient
printf '%s\n%s\n' "$PW" "$PW" | gnokey add recipient -home "$RH" -insecure-password-stdin >/dev/null 2>&1
RCPT=$(gnokey list -home "$RH" | sed -n 's/^.*recipient (local) - addr: \(g1[a-z0-9]*\) .*/\1/p')
echo "funder (premined): $FUNDER; withdrawal recipient (not premined): $RCPT"

PIDS=()
cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	for p in "${PIDS[@]}"; do wait "$p" 2>/dev/null || true; done
}
trap cleanup EXIT

if stale=$(find "$ROOT/.scratch" -name gnomod.toml -print -quit) && [ -n "$stale" ]; then
	echo "stale module copy under .scratch ($stale); remove it" >&2
	exit 1
fi
# Only the packages this flow needs.
gnodev local -home "$KH" -no-web -no-watch -node-rpc-listener "$RPC" \
	./p/slhdsa ./r/pqid ./r/pqvault ./r/pqnotary ./r/pqboard ./r/pqcouncil >"$S/gnodev.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 120); do grep -q "node is ready" "$S/gnodev.log" && break; sleep 1; done
grep -q "node is ready" "$S/gnodev.log" || { cat "$S/gnodev.log"; exit 1; }

start_relayer() { # listen-port simulate logfile
	env -i PATH="$PATH" HOME="$S" \
		RELAYER_MNEMONIC="$MNEMONIC" RELAYER_LISTEN="127.0.0.1:$1" RELAYER_RPC_URL="http://$RPC" \
		RELAYER_CHAIN_ID=dev RELAYER_NAMESPACE=$NS RELAYER_SIMULATE="$2" \
		RELAYER_ALLOWED_ORIGINS=http://localhost:5173 RELAYER_STATE_FILE="$S/budget-$1.json" \
		RELAYER_IP_PER_MIN=1 RELAYER_IP_BURST=20 RELAYER_GLOBAL_PER_MIN=60 RELAYER_GLOBAL_BURST=30 \
		"$S/relayer" >"$3" 2>&1 &
	PIDS+=($!)
	for _ in $(seq 1 30); do curl -sf "http://127.0.0.1:$1/v1/health" >/dev/null && return; sleep 1; done
	cat "$3"
	exit 1
}
start_relayer 48090 true "$S/relayer.log"
start_relayer 48091 false "$S/relayer-nosim.log"
start_funder() {
	env -i PATH="$PATH" HOME="$S" \
		FUNDER_KEYBASE_DIR="$KH" FUNDER_KEY_NAME=funder FUNDER_KEY_PASSWORD="$PW" FUNDER_LISTEN=127.0.0.1:48092 \
		FUNDER_RPC_URL="http://$RPC" FUNDER_CHAIN_ID=dev FUNDER_PQID="$PQID" FUNDER_VAULT="$VAULT" \
		FUNDER_AMOUNT=2000000 FUNDER_MAX_TOTAL=5 FUNDER_MAX_PER_DAY=5 FUNDER_STATE_FILE="$S/funder-state.json" \
		FUNDER_ALLOWED_ORIGINS=http://localhost:5173 FUNDER_IP_BURST=10 FUNDER_IP_PER_MIN=10 \
		"$S/funder" >>"$S/funder.log" 2>&1 &
	FUNDER_PID=$!
	PIDS+=($FUNDER_PID)
	for _ in $(seq 1 30); do curl -sf "$FUNDER_API/v1/health" >/dev/null && return; sleep 1; done
	cat "$S/funder.log"
	exit 1
}
start_funder

step() { printf '\n===== %s\n' "$*"; }
# post URL FILE: POST a JSON body, print status and response (long base64 elided).
post() {
	local code
	code=$(curl -s -o "$S/resp.json" -w '%{http_code}' -H 'Content-Type: application/json' \
		-H 'Origin: http://localhost:5173' --data-binary @"$2" "$1/v1/relay")
	echo "HTTP $code $(sed -E 's/[A-Za-z0-9+\/]{200,}=*/<base64 elided>/g' "$S/resp.json")"
}
body() { # realm func args... -> $S/body.json
	local realm=$1 fn=$2
	shift 2
	jq -n --arg realm "$realm" --arg fn "$fn" '{realm: $realm, func: $fn, args: $ARGS.positional}' --args "$@" >"$S/body.json"
	echo "request: $realm.$fn, $(wc -c <"$S/body.json" | tr -d ' ') bytes"
}
# with_pow URL ACTION SUBJECT: ask URL for a challenge, solve it (pqsign pow), add it to $S/body.json as "pow".
with_pow() {
	local t0 sol
	t0=$(date +%s)
	sol=$("$S/pqsign" pow -url "$1" -action "$2" -subject "$3" 2>"$S/pow.err") || { cat "$S/pow.err"; return 1; }
	echo "proof of work: $(cat "$S/pow.err") (wall $(($(date +%s) - t0)) s)"
	jq --argjson pow "$sol" '. + {pow: $pow}' "$S/body.json" >"$S/body.pow.json" && mv "$S/body.pow.json" "$S/body.json"
}
fund() { # SID: the demo funder's challenge, proof of work and deposit
	jq -n --arg id "$1" '{id: $id}' >"$S/body.json"
	with_pow "$FUNDER_API" fund "$1"
	local code
	code=$(curl -s -o "$S/resp.json" -w '%{http_code}' -H 'Content-Type: application/json' \
		-H 'Origin: http://localhost:5173' --data-binary @"$S/body.json" "$FUNDER_API/v1/fund")
	echo "funder: HTTP $code $(cat "$S/resp.json")"
}
qeval() { gnokey query vm/qeval -remote "$RPC" -data "$1" | sed -n 's/^data: (\(.*\))$/\1/p'; }
digest() { qeval "$1" | sed -n 's/^"\(.*\)" string$/\1/p'; }
sign() { # key msg [expected new-key SHA-256, for a registration]
	"$S/pqsign" sign -key "$1" -msg "$2" -remote "$RPC" ${3:+-expect-new-key "$3"} 2>/dev/null
}
keyhash() { "$S/pqsign" pubkey -key "$1" | awk '{print $2}' | base64 -d | shasum -a 256 | awk '{print $1}'; }
height() { curl -s "http://$RPC/status" | jq -r .result.sync_info.latest_block_height; }
balance() { gnokey query "bank/balances/${1:-$RELAYER}" -remote "$RPC" | sed -n 's/^data: //p'; }
funder_call() { # func args... (gnokey, from the funder account, never the relayer's)
	local fn=$1
	shift
	local a=()
	for x in "$@"; do a+=(-args "$x"); done
	echo "$PW" | gnokey maketx call -pkgpath "${FCALL_PKG}" -func "$fn" "${a[@]}" ${FCALL_SEND:+-send "$FCALL_SEND"} \
		-gas-fee 1000000ugnot -gas-wanted 30000000 -broadcast -chainid dev -remote "$RPC" -home "$KH" \
		-insecure-password-stdin funder 2>&1 | grep -E 'OK!|GAS USED|Error|panic:' | head -3
}
sequence() { gnokey query "auth/accounts/$RELAYER" -remote "$RPC" | sed -n 's/.*"sequence": *"\([0-9]*\)".*/\1/p'; }
account() { echo "relayer balance $(balance), sequence $(sequence)"; }

step "0. health and config (public, no secrets)"
curl -s "$API/v1/health" | tee "$S/health0.json" | jq -c .
curl -s "$API/v1/config" | tee "$S/config.json" | jq -c '{chainId, rpcUrl, relayer, realms, simulate, gasFee, maxDeposit, maxBodyBytes, limits,
	allowlist: [.allowlist[] | "\(.realm).\(.func) gas<=\(.gasWanted) args=\([.args[].type] | join(","))"]}'
echo "CORS preflight, allowed origin:    $(curl -s -o /dev/null -w '%{http_code}' -X OPTIONS -H 'Origin: http://localhost:5173' "$API/v1/relay")"
echo "CORS preflight, other origin:      $(curl -s -o /dev/null -w '%{http_code}' -X OPTIONS -H 'Origin: https://evil.example' "$API/v1/relay")"

step "1. a visitor's key (no account, no wallet): pqsign keygen"
"$S/pqsign" keygen -out "$S/v.key" | sed 's/^public key: .*/public key:    <32 bytes>/'
read -r PARAM PK SID < <("$S/pqsign" pubkey -key "$S/v.key")
account

step "2. register the standalone identity through the relayer: without a proof of work it is refused; with one bound to the key it goes through; the same proof again is refused"
DL=$(($(height) + 100))
MSG=$(digest "$PQID.DigestRegister(\"$PARAM\", \"$PK\", $DL)")
body "$PQID" Register "$PARAM" "$PK" "$DL" "$(sign "$S/v.key" "$MSG" "$(keyhash "$S/v.key")")"
post "$API" "$S/body.json"
"$S/pqsign" keygen -out "$S/x.key" >/dev/null
echo "    a proof of work solved for another key:"
cp "$S/body.json" "$S/body.nopow.json"
with_pow "$API" register "$("$S/pqsign" pubkey -key "$S/x.key" | awk '{print $2}')"
post "$API" "$S/body.json"
echo "    a proof of work for this key:"
cp "$S/body.nopow.json" "$S/body.json"
with_pow "$API" register "$PK"
post "$API" "$S/body.json"
echo "    the same request again (proof reused):"
post "$API" "$S/body.json"
echo "pqid.KindOf: $(qeval "$PQID.KindOf(\"$SID\")")"
account

step "3. post to the board through the relayer"
DL=$(($(height) + 100))
TEXT="hello from a browser key with no account"
MSG=$(digest "$BOARD.DigestPost(\"$SID\", \"$TEXT\", $DL)")
body pqboard Post "$SID" "$TEXT" "$DL" "$(sign "$S/v.key" "$MSG")"
post "$API" "$S/body.json"
account

step "4. attest a document hash in the notary through the relayer"
HASH=$(printf 'Sequoia relayer e2e document\n' | shasum -a 256 | awk '{print $1}')
DL=$(($(height) + 100))
MSG=$(digest "$NOTARY.DigestAttest(\"$SID\", \"$HASH\", \"via relayer\", $DL)")
body pqnotary Attest "$SID" "$HASH" "via relayer" "$DL" "$(sign "$S/v.key" "$MSG")"
post "$API" "$S/body.json"
gnokey query vm/qrender -remote "$RPC" -data "$NOTARY:hash/$HASH" | sed -n 's/^data: //p' | head -8
account

step "4b. vault: the demo funder deposits 2000000ugnot for the visitor (proof of work, once per identity); the visitor withdraws 750000ugnot to a fresh address through the relayer"
curl -s "$FUNDER_API/v1/health" | jq -c .
echo "    without a proof of work: HTTP $(curl -s -o "$S/resp.json" -w '%{http_code}' -H 'Content-Type: application/json' --data "{\"id\":\"$SID\"}" "$FUNDER_API/v1/fund") $(cat "$S/resp.json")"
fund "$SID"
echo "    the same identity again:"
fund "$SID"
echo "    after restarting the funder (the funded set is in its state file):"
kill "$FUNDER_PID"; wait "$FUNDER_PID" 2>/dev/null || true
start_funder
fund "$SID"
echo "vault balance of the visitor: $(qeval "$VAULT.BalanceOf(\"$SID\")"); recipient: $(balance "$RCPT")"
DL=$(($(height) + 100))
MSG=$(digest "$VAULT.DigestWithdraw(\"$SID\", \"$RCPT\", 750000, $DL)")
body pqvault Withdraw "$SID" "$RCPT" 750000 "$DL" "$(sign "$S/v.key" "$MSG")"
post "$API" "$S/body.json"
echo "vault balance of the visitor: $(qeval "$VAULT.BalanceOf(\"$SID\")"); recipient: $(balance "$RCPT")"
account

step "4c. council: a second visitor registers through the relayer; the funder lists both (2 of 2); the first proposes and the second approves, both through the relayer"
"$S/pqsign" keygen -out "$S/w.key" >/dev/null
read -r PARAM2 PK2 SID2 < <("$S/pqsign" pubkey -key "$S/w.key")
DL=$(($(height) + 100))
MSG=$(digest "$PQID.DigestRegister(\"$PARAM2\", \"$PK2\", $DL)")
body pqid Register "$PARAM2" "$PK2" "$DL" "$(sign "$S/w.key" "$MSG" "$(keyhash "$S/w.key")")"
with_pow "$API" register "$PK2"
post "$API" "$S/body.json"
FCALL_PKG=$COUNCIL FCALL_SEND= funder_call NewCouncil "$SID,$SID2" 2
RES="Fund the relayer for another month"
DL=$(($(height) + 100))
MSG=$(digest "$COUNCIL.DigestPropose(0, \"$SID\", \"$RES\", $DL)")
body pqcouncil Propose 0 "$SID" "$RES" "$DL" "$(sign "$S/v.key" "$MSG")"
post "$API" "$S/body.json"
DL=$(($(height) + 100))
MSG=$(digest "$COUNCIL.DigestApprove(0, 0, \"$SID2\", $DL)")
body pqcouncil Approve 0 0 "$SID2" "$DL" "$(sign "$S/w.key" "$MSG")"
post "$API" "$S/body.json"
gnokey query vm/qrender -remote "$RPC" -data "$COUNCIL:0" | sed -n 's/^data: //p' | head -3
account

step "5. refused: a function not on the allowlist (pqvault.Deposit), and an unknown field (\"send\")"
body pqvault Deposit "$SID"
post "$API" "$S/body.json"
printf '{"realm":"pqboard","func":"Post","args":[],"send":"1000000ugnot"}' >"$S/body.json"
post "$API" "$S/body.json"

step "6. refused: oversized body (70,000 bytes)"
head -c 70000 /dev/zero | tr '\0' 'a' | jq -Rs '{realm: "pqboard", func: "Post", args: [.]}' >"$S/big.json"
echo "request: $(wc -c <"$S/big.json" | tr -d ' ') bytes"
post "$API" "$S/big.json"

step "7. bad signature (a valid signature over another note), relayer with simulation ON"
DL=$(($(height) + 100))
MSG=$(digest "$NOTARY.DigestAttest(\"$SID\", \"$HASH\", \"what I signed\", $DL)")
BADSIG=$(sign "$S/v.key" "$MSG")
body pqnotary Attest "$SID" "$HASH" "what the relayer is asked to attest" "$DL" "$BADSIG"
account
post "$API" "$S/body.json"
account

step "8. the same bad signature, relayer with simulation OFF: it fails in a block and the relayer pays"
post "$API_NOSIM" "$S/body.json"
account

step "8b. two board posts in a row: the first goes through; the realm refuses the second (cooldown) in simulation, nothing broadcast"
DL=$(($(height) + 100))
MSG=$(digest "$BOARD.DigestPost(\"$SID\", \"again\", $DL)")
body pqboard Post "$SID" again "$DL" "$(sign "$S/v.key" "$MSG")"
post "$API" "$S/body.json"
DL=$(($(height) + 100))
MSG=$(digest "$BOARD.DigestPost(\"$SID\", \"and again\", $DL)")
body pqboard Post "$SID" "and again" "$DL" "$(sign "$S/v.key" "$MSG")"
account
post "$API" "$S/body.json"
account

step "9. per-IP rate limit (burst 14, then 1/min): cheap requests until 429"
for i in $(seq 1 6); do
	code=$(curl -s -D "$S/h.txt" -o "$S/resp.json" -w '%{http_code}' -H 'Content-Type: application/json' \
		--data-binary '{"realm":"pqvault","func":"Deposit","args":[]}' "$API/v1/relay")
	echo "request $i: HTTP $code $(tr -d '\n' <"$S/resp.json") $(grep -i '^retry-after' "$S/h.txt" | tr -d '\r')"
	[ "$code" = 429 ] && break
done

sleep 6 # /v1/health caches chain reads for 5 s
step "10. health after the run"
curl -s "$API/v1/health" | tee "$S/health1.json" | jq -c .

step "10b. the budget survives a restart: stop the relayer (simulation on) and start it again on the same state file"
cat "$S/budget-48090.json"; echo
kill "${PIDS[1]}"; wait "${PIDS[1]}" 2>/dev/null || true
start_relayer 48090 true "$S/relayer-restarted.log"
curl -s "$API/v1/health" | jq -c .budget

step "11. relayer logs (simulation on): one JSON line per request, no signatures"
cat "$S/relayer.log"
echo "longest log line: $(awk '{ if (length($0) > m) m = length($0) } END { print m }' "$S/relayer.log") bytes"
if grep -q -F "$BADSIG" "$S/relayer.log" "$S/relayer-nosim.log"; then echo "FAIL: a signature appears in the logs"; exit 1; fi
WORDS3=$(echo "$MNEMONIC" | awk '{print $1" "$2" "$3}')
if grep -q -F -e "$MNEMONIC" -e "$WORDS3" -e "$PW" "$S"/relayer.log "$S"/relayer-nosim.log "$S"/funder.log "$S"/health0.json "$S"/health1.json "$S"/config.json; then
	echo "FAIL: mnemonic leaked"
	exit 1
fi
echo "no signature in the relayer logs; no mnemonic (nor its first three words) or key password in the logs, /v1/health or /v1/config"
