#!/usr/bin/env bash
# Exercise, on a deployed network, the flows that tools/e2e/gnodev-e2e.sh runs
# locally: key rotation and revocation, the demo council, and the pqconfig
# admin handover. One gnokey key pays for every transaction; no SLH-DSA key
# is ever printed.
#
#   { cat ~/.sequoia/pass; echo; } | \
#     tools/e2e/onyx-flows.sh deployments/onyx-1.json deployer ~/.sequoia/gnokey [flows]
#
# flows: any of "rotate council admin" (default: all three), in that order.
# The gnokey password is read from the first line of stdin and only ever
# piped to gnokey. Demo keys: $DEMO_KEYS (default .scratch/deploy/<chain>/),
# demo-a.key and demo-b.key. Output: $OUT (default .scratch/onyx-flows/<UTC
# time>/): run.log (full output), calls.tsv (one line per broadcast or
# refused call), throwaway keys of flow "rotate".
#
# Fees: every call asks $GAS_WANTED gas (default 150M) for $GAS_FEE (default
# 200000ugnot). The run stops before a call that could take the payer's
# spend past $MAX_SPEND ugnot (default 10 GNOT).
#
# Refusals are checked by their panic text. "sim" refusals are refused by the
# node's simulation (gnokey -simulate test, nothing broadcast, no fee);
# "block" refusals are broadcast with -simulate skip and fail in a block,
# paying their fee.
#
# Each flow reads chain state first, so a re-run does not repeat a finished
# handover leg: flow "admin" starts with whichever leg the current admin
# allows (A -> B -> A, or only B -> A if B is the admin).
set -uo pipefail

DEP=${1:?usage: onyx-flows.sh <deployment json> <gnokey key> <gnokey home> [flows]}
KEY=${2:?gnokey key name}
KHOME=${3:?gnokey home}
FLOWS=${4:-rotate council admin}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
export PATH=$HOME/.gno/bin:$PATH GNOROOT=${GNOROOT:-$HOME/.gno/src}

CHAIN=$(jq -r .chainId "$DEP") RPC=$(jq -r .rpc "$DEP")
PQID=$(jq -r .realms.pqid "$DEP") BOARD=$(jq -r .realms.pqboard "$DEP") NOTARY=$(jq -r .realms.pqnotary "$DEP")
COUNCIL=$(jq -r .realms.pqcouncil "$DEP") CONFIG=$(jq -r .realms.pqconfig "$DEP")
A=$(jq -r .demo.identityA "$DEP") B=$(jq -r .demo.identityB "$DEP") CN=$(jq -r .demo.council "$DEP")
DEMO_KEYS=${DEMO_KEYS:-$ROOT/.scratch/deploy/$CHAIN}
GAS_WANTED=${GAS_WANTED:-150000000} GAS_FEE=${GAS_FEE:-200000ugnot} MAX_SPEND=${MAX_SPEND:-10000000}
OUT=${OUT:-$ROOT/.scratch/onyx-flows/$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$OUT" && chmod 700 "$OUT"
LOG=$OUT/run.log CALLS=$OUT/calls.tsv
exec > >(tee -a "$LOG") 2>&1

IFS= read -r PW || { echo "no password on stdin" >&2; exit 2; }
[ -n "$PW" ] || { echo "empty password on stdin" >&2; exit 2; }

PS=$OUT/pqsign
(cd "$ROOT/tools/pqsign" && go build -o "$PS" .) || exit 1
NET=(-from "$KEY" -home "$KHOME" -chainid "$CHAIN" -remote "$RPC" -pqid "$PQID"
	-gas-wanted "$GAS_WANTED" -gas-fee "$GAS_FEE" -insecure-password-stdin)
GK=(-gas-fee "$GAS_FEE" -gas-wanted "$GAS_WANTED" -broadcast -chainid "$CHAIN" -remote "$RPC" -home "$KHOME" -insecure-password-stdin)
PAYER=$(gnokey list -home "$KHOME" | sed -n "s/^.*\. $KEY (local) - addr: \(g1[a-z0-9]*\) .*/\1/p")
[ -n "$PAYER" ] || { echo "no key $KEY in $KHOME" >&2; exit 2; }
[ -f "$DEMO_KEYS/demo-a.key" ] && [ -f "$DEMO_KEYS/demo-b.key" ] || { echo "demo keys not in $DEMO_KEYS" >&2; exit 2; }
KA=$DEMO_KEYS/demo-a.key KB=$DEMO_KEYS/demo-b.key
[ "$("$PS" pubkey -key "$KA" | awk '{print $3}')" = "$A" ] || { echo "demo-a.key is not identity A" >&2; exit 2; }
[ "$("$PS" pubkey -key "$KB" | awk '{print $3}')" = "$B" ] || { echo "demo-b.key is not identity B" >&2; exit 2; }

NPASS=0 NFAIL=0
printf 'step\tresult\tkind\ttxHash\theight\tgasWanted\tgasUsed\tstorageDelta\tstorageFee\tdetail\n' >"$CALLS"
pass() { NPASS=$((NPASS + 1)); echo "PASS $*"; }
fail() { NFAIL=$((NFAIL + 1)); echo "FAIL $*"; }
step() { printf '\n===== %s\n' "$*"; }
q() { gnokey query "$1" -remote "$RPC" -data "$2" 2>&1; }
# qs: every string result, one per line ("" for an empty one, which Gno
# prints as `( string)` or `("" string)`).
qs() { q vm/qeval "$1" | sed -E 's/^data: //' | sed -n -E 's/^\( string\)$//p;s/^\("(.*)" string\)$/\1/p'; }
qn() { q vm/qeval "$1" | sed -n -E 's/^data: \(([0-9]+) [a-z0-9]+\)$/\1/p'; }
qb() { q vm/qeval "$1" | sed -n -E 's/^data: \((true|false) bool\)$/\1/p'; }
height() { curl -sf "$RPC/status" | jq -r .result.sync_info.latest_block_height; }
balance() { gnokey query "bank/balances/$PAYER" -remote "$RPC" | sed -n 's/^data: "\([0-9]*\)ugnot"$/\1/p'; }
field() { sed -n "s/^$1: *//p" <<<"$2" | sed -n 1p; }
# The first realm panic in gnokey's output, or its first error line.
why() { grep -o -m1 -E '(pqid|pqboard|pqnotary|pqcouncil|pqconfig|pqadmin): [^"\\]*' <<<"$1" || grep -m1 -i -E 'error|refus' <<<"$1"; }
elide() { sed -E 's/[A-Za-z0-9+\/]{200,}=*/<base64 elided>/g' | grep -v -E '^(goroutine|	|runtime/|github.com|panic\(|main\.|created by|  /)'; }
lim() { awk -v n=$1 'NR<=n'; }

BAL0=$(balance)
[ -n "$BAL0" ] || { echo "cannot read the balance of $PAYER" >&2; exit 1; }
echo "chain $CHAIN at $RPC, height $(height); payer $KEY $PAYER, balance $BAL0 ugnot; output in $OUT"
echo "flows: $FLOWS; gas wanted $GAS_WANTED, fee $GAS_FEE per call; spend cap $MAX_SPEND ugnot"

# budget: stop unless the spend so far, one fee and 20 KB of deposit stay under the cap.
budget() {
	local b spent
	b=$(balance) spent=$((BAL0 - b))
	if [ $((spent + ${GAS_FEE%ugnot} + 2000000)) -gt "$MAX_SPEND" ]; then
		echo "STOP: spent $spent ugnot; the next call could pass the cap of $MAX_SPEND"
		summary
		exit 3
	fi
}
record() { # step result kind output detail
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(field 'TX HASH' "$4")" "$(field HEIGHT "$4")" \
		"$(field 'GAS WANTED' "$4")" "$(field 'GAS USED' "$4")" "$(field 'STORAGE DELTA' "$4")" "$(field 'STORAGE FEE' "$4")" "$5" >>"$CALLS"
}
# send STEP CMD...: broadcast, expect success. Sets $OUTPUT. Returns 1 on failure.
send() {
	local s=$1; shift
	budget
	OUTPUT=$(printf '%s\n' "$PW" | "$@" 2>&1)
	printf '%s\n' "$OUTPUT" | elide | lim 60
	if grep -q '^OK!' <<<"$OUTPUT"; then
		record "$s" ok tx "$OUTPUT" ""
		echo "  tx $(field 'TX HASH' "$OUTPUT") height $(field HEIGHT "$OUTPUT") gas used $(field 'GAS USED' "$OUTPUT") storage $(field 'STORAGE DELTA' "$OUTPUT")"
		return 0
	fi
	if grep -q 'request timeout' <<<"$OUTPUT"; then
		# The node timed out waiting for the block; the transaction may
		# still be included. Read the realm's state before sending again.
		record "$s" timeout tx "$OUTPUT" "RPC request timeout; outcome unknown, check chain state"
		echo "  RPC request timeout: the transaction may still land; check chain state before re-running"
	else
		record "$s" error tx "$OUTPUT" "$(why "$OUTPUT")"
	fi
	return 1
}
# refuse STEP MODE PATTERN CMD...: expect the call refused with PATTERN in
# the output. MODE is sim (the command simulates first) or block (sent with
# -simulate skip by the caller). PASS only on the expected text.
refuse() {
	local s=$1 mode=$2 pat=$3; shift 3
	[ "$mode" = block ] && budget
	OUTPUT=$(printf '%s\n' "$PW" | "$@" 2>&1)
	local w; w=$(why "$OUTPUT")
	printf '%s\n' "$OUTPUT" | elide | lim 25
	if grep -q '^OK!' <<<"$OUTPUT"; then
		record "$s" accepted "$mode" "$OUTPUT" "expected refusal: $pat"
		fail "$s: accepted, expected a refusal matching '$pat'"
	elif grep -q -- "$pat" <<<"$OUTPUT"; then
		record "$s" refused "$mode" "$OUTPUT" "$w"
		pass "$s: refused ($mode): $w"
	else
		record "$s" other-error "$mode" "$OUTPUT" "$w"
		fail "$s: refused, but not with '$pat': $w"
	fi
}
# hold: run a pqsign action without -broadcast; prints the gnokey command.
hold() { "$PS" "$@" "${NET[@]}" 2>"$OUT/hold.err"; }
check() { # step description actual expected
	if [ "$3" = "$4" ]; then pass "$1: $2 = $3"; else fail "$1: $2 = '$3', expected '$4'"; fi
}
summary() {
	local b; b=$(balance)
	echo
	echo "balance before $BAL0 ugnot, after $b ugnot, spent $((BAL0 - b)) ugnot"
	echo "PASS $NPASS, FAIL $NFAIL; calls in $CALLS"
}
ZERO=$(head -c 7856 /dev/zero | base64 | tr -d '\n') # a 128s-sized signature of zero bytes
DATE=$(date -u +%Y-%m-%d)

# ---------------------------------------------------------------- flow 1
flow_rotate() {
	step "1. rotation and revocation of a throwaway identity"
	"$PS" keygen -out "$OUT/k1.key" >/dev/null && "$PS" keygen -out "$OUT/k2.key" >/dev/null || { fail "1.0 keygen"; return; }
	local P1 P2 ID H MSG OLD SIG POSTCMD ATTCMD N
	read -r _ P1 ID < <("$PS" pubkey -key "$OUT/k1.key")
	read -r _ P2 _ < <("$PS" pubkey -key "$OUT/k2.key")
	if [ "$ID" = "$A" ] || [ "$ID" = "$B" ]; then fail "1.0 throwaway ID equals a demo identity"; return; fi
	echo "throwaway identity $ID (keys k1, k2 in $OUT)"

	step "1.1 register k1 (payer submits)"
	send 1.1-register "$PS" register -key "$OUT/k1.key" -yes -broadcast "${NET[@]}" || { fail "1.1 register: $(why "$OUTPUT")"; return; }
	check 1.1 "Status" "$(qs "$PQID.Status(\"$ID\")")" active
	check 1.1 "KindOf" "$(qs "$PQID.KindOf(\"$ID\")")" standalone
	check 1.1 "EpochOf" "$(qn "$PQID.EpochOf(\"$ID\")")" 0

	step "1.2 k1 signs a board post now (epoch 0, board nonce 0); the command is held back"
	POSTCMD=$(hold call -key "$OUT/k1.key" -id "$ID" -realm "$BOARD" -func Post -ttl 1500 \
		-digest 'DigestPost("{id}", "signed by k1 before the rotation", {deadline})' -payload 'post|signed by k1 before the rotation' \
		-args '{id}' -args 'signed by k1 before the rotation' -args '{deadline}' -simulate skip) || { fail "1.2 hold: $(cat "$OUT/hold.err" | tail -1)"; return; }
	echo "(signed, held)"

	step "1.3 rotate k1 -> k2 (k1 signs, k2 proves possession)"
	send 1.3-rotate "$PS" rotate -key "$OUT/k1.key" -new "$OUT/k2.key" -id "$ID" -yes -broadcast "${NET[@]}" || { fail "1.3 rotate: $(why "$OUTPUT")"; return; }
	check 1.3 "EpochOf" "$(qn "$PQID.EpochOf(\"$ID\")")" 1
	check 1.3 "NonceOf" "$(qn "$PQID.NonceOf(\"$ID\")")" 1
	check 1.3 "KeyOf (public key)" "$(qs "$PQID.KeyOf(\"$ID\")" | sed -n 2p)" "$P2"
	check 1.3 "KeyAt(epoch 0)" "$(qs "$PQID.KeyAt(\"$ID\", 0)" | sed -n 2p)" "$P1"
	check 1.3 "KeyAt(epoch 1)" "$(qs "$PQID.KeyAt(\"$ID\", 1)" | sed -n 2p)" "$P2"
	check 1.3 "KeyAt(epoch 2) (future)" "$(qs "$PQID.KeyAt(\"$ID\", 2)" | sed -n 2p)" ""
	q vm/qrender "$PQID:$ID" | lim 30

	step "1.4 the old key k1 is refused"
	echo "  pqsign will not sign with k1 (the registry names k2):"
	OUTPUT=$("$PS" call -key "$OUT/k1.key" -id "$ID" -realm "$BOARD" -func Post \
		-digest 'DigestPost("{id}", "k1 after rotation", {deadline})' -payload 'post|k1 after rotation' \
		-args '{id}' -args 'k1 after rotation' -args '{deadline}' "${NET[@]}" 2>&1 </dev/null)
	if grep -q 'refusing to sign' <<<"$OUTPUT"; then pass "1.4a pqsign refuses k1: $(grep -m1 -o 'refusing to sign.*' <<<"$OUTPUT")"
	else fail "1.4a pqsign did not refuse k1"; fi
	printf '%s\t%s\t%s\t\t\t\t\t\t\t%s\n' 1.4a-pqsign-old-key refused client "$(grep -m1 -o 'refusing to sign.*' <<<"$OUTPUT")" >>"$CALLS"
	echo "  the post k1 signed at epoch 0 (step 1.2), sent in a block:"
	refuse 1.4b-held-old-key-post block "invalid signature for $BOARD" eval "$POSTCMD"

	step "1.5 the new key k2 posts"
	POSTCMD=$(hold call -key "$OUT/k2.key" -id "$ID" -realm "$BOARD" -func Post -ttl 300 \
		-digest "DigestPost(\"{id}\", \"posted with k2 after rotation, $DATE\", {deadline})" -payload "post|posted with k2 after rotation, $DATE" \
		-args '{id}' -args "posted with k2 after rotation, $DATE" -args '{deadline}') || { fail "1.5 hold: $(tail -1 "$OUT/hold.err")"; return; }
	SIG=$(printf '%s' "$POSTCMD" | tr ' ' '\n' | awk 'length > 2000' | head -1)
	if send 1.5-post-k2 eval "$POSTCMD"; then
		pass "1.5 post signed by k2 accepted"
		N=$(($(qn "$BOARD.PostCount()") - 1))
		MSG=$(qs "$BOARD.PostMessage($N)")
		echo "  post $N; re-verify its signature offline against KeyAt(id, 1) and against KeyAt(id, 0):"
		# pqsign verify prints VALID or INVALID (and exits 1 on INVALID).
		local V1 V0
		V1=$("$PS" verify -pk "$(qs "$PQID.KeyAt(\"$ID\", 1)" | sed -n 2p)" -msg "$MSG" -sig "$SIG" 2>/dev/null)
		V0=$("$PS" verify -pk "$(qs "$PQID.KeyAt(\"$ID\", 0)" | sed -n 2p)" -msg "$MSG" -sig "$SIG" 2>/dev/null)
		check 1.5 "verify PostMessage($N) under KeyAt(epoch 1)" "$V1" VALID
		check 1.5 "verify PostMessage($N) under KeyAt(epoch 0)" "$V0" INVALID
	else
		fail "1.5 post k2: $(why "$OUTPUT")"
	fi

	step "1.6 k2 signs a notary attestation now; held back until after the revocation"
	local HASH; HASH=$(printf 'Sequoia onyx flows %s\n' "$ID" | shasum -a 256 | awk '{print $1}')
	ATTCMD=$(hold call -key "$OUT/k2.key" -id "$ID" -realm "$NOTARY" -func Attest -ttl 1500 \
		-digest "DigestAttest(\"{id}\", \"$HASH\", \"held\", {deadline})" -payload "attest|$HASH|held" \
		-args '{id}' -args "$HASH" -args held -args '{deadline}' -simulate skip) || { fail "1.6 hold: $(tail -1 "$OUT/hold.err")"; return; }
	echo "(signed, held)"

	step "1.7 revoke with k2"
	send 1.7-revoke "$PS" revoke -key "$OUT/k2.key" -id "$ID" -yes -broadcast "${NET[@]}" || { fail "1.7 revoke: $(why "$OUTPUT")"; return; }
	check 1.7 "Status" "$(qs "$PQID.Status(\"$ID\")")" revoked
	check 1.7 "KeyAt(epoch 0) after revoke" "$(qs "$PQID.KeyAt(\"$ID\", 0)" | sed -n 2p)" "$P1"
	check 1.7 "KeyAt(epoch 1) after revoke" "$(qs "$PQID.KeyAt(\"$ID\", 1)" | sed -n 2p)" "$P2"

	step "1.8 the revoked identity is refused"
	echo "  the attestation k2 signed before the revocation (step 1.6), sent in a block:"
	refuse 1.8a-held-attest-after-revoke block "identity $ID was revoked" eval "$ATTCMD"
	echo "  pqsign cannot fetch a register message for k1 (DigestRegister refuses):"
	OUTPUT=$("$PS" register -key "$OUT/k1.key" -yes "${NET[@]}" 2>&1 </dev/null)
	if grep -q 'already exists or was revoked' <<<"$OUTPUT"; then pass "1.8b DigestRegister refuses: $(why "$OUTPUT")"; else fail "1.8b DigestRegister: $(why "$OUTPUT")"; fi
	printf '%s\t%s\t%s\t\t\t\t\t\t\t%s\n' 1.8b-digest-register refused query "$(why "$OUTPUT")" >>"$CALLS"
	echo "  Register(k1) with a zero signature: the revoked record is checked before the signature:"
	refuse 1.8c-reregister sim "was revoked and cannot be created again" \
		gnokey maketx call -pkgpath "$PQID" -func Register -args SLH-DSA-SHA2-128s -args "$P1" -args $(($(height) + 100)) -args "$ZERO" \
		"${GK[@]}" "$KEY"
	echo "  Rotate after revocation (zero signatures):"
	refuse 1.8d-rotate-revoked sim "identity $ID was revoked" \
		gnokey maketx call -pkgpath "$PQID" -func Rotate -args "$ID" -args SLH-DSA-SHA2-128s -args "$P1" -args $(($(height) + 100)) \
		-args "$ZERO" -args "$ZERO" "${GK[@]}" "$KEY"
	q vm/qrender "$PQID:$ID" | lim 30
}

# ---------------------------------------------------------------- flow 2
flow_council() {
	step "2. council $CN (2 of 2: A and B)"
	q vm/qrender "$COUNCIL:council/$CN" | grep -m1 'Status:'
	echo "  IsConfirmed before: A $(qb "$COUNCIL.IsConfirmed($CN, \"$A\")"), B $(qb "$COUNCIL.IsConfirmed($CN, \"$B\")")"
	echo "  (there is no separate confirm call: a member is confirmed by its first valid signature for the council)"
	local TEXT="Sequoia council check on $CHAIN, $DATE" PROPCMD APPCMD P

	step "2.1 A proposes \"$TEXT\" (counts as A's approval)"
	PROPCMD=$(hold call -key "$KA" -id "$A" -realm "$COUNCIL" -func Propose -ttl 300 \
		-digest "DigestPropose($CN, \"{id}\", \"$TEXT\", {deadline})" -payload "propose|$CN|$TEXT" \
		-args "$CN" -args '{id}' -args "$TEXT" -args '{deadline}') || { fail "2.1 hold: $(tail -1 "$OUT/hold.err")"; return; }
	send 2.1-propose eval "$PROPCMD" || { fail "2.1 propose: $(why "$OUTPUT")"; return; }
	# The proposal number: from the PQPropose event, else the returned value.
	P=$(grep -o -E '"type":"PQPropose"[^]]*"key":"proposal","value":"[0-9]+"' <<<"$OUTPUT" | grep -o -E '[0-9]+"$' | tr -d '"' | head -1)
	[ -n "$P" ] || P=$(sed -n -E 's/^(data: )?\(([0-9]+) int\)$/\2/p' <<<"$OUTPUT" | head -1)
	[ -n "$P" ] || { fail "2.1 no proposal number in the output"; return; }
	pass "2.1 proposal $P created"
	check 2.1 "IsConfirmed(A)" "$(qb "$COUNCIL.IsConfirmed($CN, \"$A\")")" true
	q vm/qrender "$COUNCIL:$P" | lim 20

	step "2.2 B approves proposal $P"
	APPCMD=$(hold call -key "$KB" -id "$B" -realm "$COUNCIL" -func Approve -ttl 300 \
		-digest "DigestApprove($CN, $P, \"{id}\", {deadline})" -payload "approve|$CN|$P|$TEXT" \
		-args "$CN" -args "$P" -args '{id}' -args '{deadline}') || { fail "2.2 hold: $(tail -1 "$OUT/hold.err")"; return; }
	send 2.2-approve eval "$APPCMD" || { fail "2.2 approve: $(why "$OUTPUT")"; return; }
	check 2.2 "IsConfirmed(B)" "$(qb "$COUNCIL.IsConfirmed($CN, \"$B\")")" true
	local PAGE; PAGE=$(q vm/qrender "$COUNCIL:$P")
	printf '%s\n' "$PAGE" | lim 20
	if grep -q 'passed at height' <<<"$PAGE"; then pass "2.2 proposal $P: $(grep -o -m1 '[0-9]* of [0-9]*, passed at height [0-9]*' <<<"$PAGE")"; else fail "2.2 proposal $P not shown as passed"; fi
	q vm/qrender "$COUNCIL:council/$CN" | grep -m1 'Status:'

	step "2.3 refusals after the proposal passed"
	echo "  B's approval transaction replayed as is:"
	refuse 2.3a-replay-approve sim "proposal already passed" eval "$APPCMD"
	echo "  A's propose transaction replayed as is (A's council nonce has moved on):"
	refuse 2.3b-replay-propose sim "invalid signature for $COUNCIL" eval "$PROPCMD"
	echo "  a further approval by A, freshly signed:"
	refuse 2.3c-approve-again sim "proposal already passed" "$PS" call -key "$KA" -id "$A" -realm "$COUNCIL" -func Approve \
		-digest "DigestApprove($CN, $P, \"{id}\", {deadline})" -payload "approve|$CN|$P|$TEXT" \
		-args "$CN" -args "$P" -args '{id}' -args '{deadline}' -broadcast "${NET[@]}"
}

# ---------------------------------------------------------------- flow 3
cfg_admin() { qs "$CONFIG.Admin()" | sed -n 1p; }
cfg_pending() { qs "$CONFIG.Admin()" | sed -n 2p; }
cfg_offer_status() { qs "$CONFIG.PendingOffer()" | sed -n 4p; } # "" if the pending offer can be accepted
# offer FROMKEY FROMID TOID STEP
offer() {
	send "$4" "$PS" call -key "$1" -id "$2" -realm "$CONFIG" -func OfferAdmin \
		-digest "DigestOfferAdmin(\"$3\", {deadline})" -payload "admin-offer|config|$3" \
		-args "$3" -args '{deadline}' -broadcast "${NET[@]}"
}
# accept_cmd TOKEY TOID FROMID: prints the held AcceptAdmin command for the pending offer.
accept_cmd() {
	local seq
	seq=$(q vm/qeval "$CONFIG.PendingOffer()" | sed -n 's/^(\([0-9]*\) uint64)$/\1/p' | head -1)
	hold call -key "$1" -id "$2" -realm "$CONFIG" -func AcceptAdmin -ttl 300 \
		-digest 'DigestAcceptAdmin({deadline})' -payload "admin-accept|config|$3|$seq" -args '{deadline}'
}
# setmsg_by_non_admin STEP KEY ID TEXT: a valid pqid signature for pqconfig by
# an identity that is not the admin, sent to SetMessage.
setmsg_by_non_admin() {
	local H MSG SIG
	H=$(height)
	MSG=$(qs "$PQID.DigestAuthorize(\"$CONFIG\", \"$3\", $((H + 100)), \"admin|config|set-message|$4\")")
	SIG=$("$PS" sign -key "$2" -msg "$MSG" -remote "$RPC" -chainid "$CHAIN" -pqid "$PQID" 2>/dev/null) || { fail "$1 sign"; return; }
	refuse "$1" sim "invalid signature for $CONFIG" \
		gnokey maketx call -pkgpath "$CONFIG" -func SetMessage -args "$4" -args $((H + 100)) -args "$SIG" "${GK[@]}" "$KEY"
}
flow_admin() {
	step "3. pqconfig admin handover"
	local ADM PEND ACC
	ADM=$(cfg_admin) PEND=$(cfg_pending)
	echo "  admin $ADM, pending '${PEND}', message '$(qs "$CONFIG.Message()")'"
	if [ "$ADM" = "$A" ]; then
		step "3.1 A offers the role to B"
		if [ "$PEND" = "$B" ] && [ -z "$(cfg_offer_status)" ]; then
			echo "  an open offer from A to B is pending already (an earlier run): not offering again"
		else
			offer "$KA" "$A" "$B" 3.1-offer-a-to-b || { fail "3.1 offer: $(why "$OUTPUT")"; return; }
		fi
		check 3.1 "pending" "$(cfg_pending)" "$B"
		q vm/qeval "$CONFIG.PendingOffer()" | lim 8

		step "3.2 B, not yet admin, signs a SetMessage for pqconfig with its own key"
		setmsg_by_non_admin 3.2-non-admin-set "$KB" "$B" "not the admin yet"

		step "3.3 B accepts"
		ACC=$(accept_cmd "$KB" "$B" "$A") || { fail "3.3 hold: $(tail -1 "$OUT/hold.err")"; return; }
		send 3.3-accept-b eval "$ACC" || { fail "3.3 accept: $(why "$OUTPUT")"; return; }
		check 3.3 "admin" "$(cfg_admin)" "$B"
		check 3.3 "pending" "$(cfg_pending)" ""

		step "3.4 refusals after the handover"
		echo "  B's acceptance replayed (the offer is used up):"
		refuse 3.4a-stale-accept sim "no pending offer" eval "$ACC"
		echo "  A, the old admin, signs a SetMessage with its own key:"
		setmsg_by_non_admin 3.4b-old-admin-set "$KA" "$A" "old admin"
	elif [ "$ADM" = "$B" ]; then
		echo "  B is the admin already (an earlier run stopped half way): only the return leg"
	else
		fail "3.0 admin is $ADM, neither A nor B"; return
	fi

	step "3.5 B, the admin, sets the message"
	local MSGTXT="Set by B during the admin handover check on $CHAIN, $DATE"
	send 3.5-set-b "$PS" call -key "$KB" -id "$B" -realm "$CONFIG" -func SetMessage \
		-digest "DigestSetMessage(\"$MSGTXT\", {deadline})" -payload "admin|config|set-message|$MSGTXT" \
		-args "$MSGTXT" -args '{deadline}' -broadcast "${NET[@]}" || fail "3.5 set: $(why "$OUTPUT")"
	check 3.5 "Message" "$(qs "$CONFIG.Message()")" "$MSGTXT"

	step "3.6 B offers the role back to A"
	if [ "$(cfg_pending)" = "$A" ] && [ -z "$(cfg_offer_status)" ]; then
		echo "  an open offer from B to A is pending already (an earlier run): not offering again"
	else
		offer "$KB" "$B" "$A" 3.6-offer-b-to-a || { fail "3.6 offer: $(why "$OUTPUT")"; return; }
	fi
	check 3.6 "pending" "$(cfg_pending)" "$A"

	step "3.7 A accepts"
	ACC=$(accept_cmd "$KA" "$A" "$B") || { fail "3.7 hold: $(tail -1 "$OUT/hold.err")"; return; }
	send 3.7-accept-a eval "$ACC" || { fail "3.7 accept: $(why "$OUTPUT")"; return; }
	check 3.7 "admin" "$(cfg_admin)" "$A"
	check 3.7 "pending" "$(cfg_pending)" ""
	q vm/qrender "$CONFIG:" | lim 12
}

for f in $FLOWS; do
	case $f in
	rotate) flow_rotate ;;
	council) flow_council ;;
	admin) flow_admin ;;
	*) echo "unknown flow $f" >&2 ;;
	esac
done
summary
[ "$NFAIL" = 0 ]
