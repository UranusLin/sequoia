#!/usr/bin/env bash
# End-to-end run of every realm on a local gnodev chain, driven by
# tools/pqsign and gnokey. Everything lives in .scratch/e2e (git-ignored);
# the user's default gnokey home is never touched.
#
#   tools/e2e/gnodev-e2e.sh 2>&1 | tee .scratch/e2e.log
#
# Accounts: "owner" (has an account and an address-bound identity, and
# deploys the packages), "relayer" (submits and pays for everything else),
# "recipient" (starts with nothing). "sam" and "tia" are standalone
# identities: key files only, no account, and they never send a transaction.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
S=$ROOT/.scratch/e2e
KH=$S/gnokey      # keybase gnodev premines (owner, relayer)
RH=$S/recipient   # recipient keybase, NOT given to gnodev, so it starts at 0
RPC=127.0.0.1:36657
PW=e2e-throwaway
# Full paths, so tools/rename-ns.sh rewrites them.
PQID=gno.land/r/slhgno/pqid VAULT=gno.land/r/slhgno/pqvault NOTARY=gno.land/r/slhgno/pqnotary
BOARD=gno.land/r/slhgno/pqboard CONFIG=gno.land/r/slhgno/pqconfig COUNCIL=gno.land/r/slhgno/pqcouncil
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

# gnodev resolves module paths across the whole workspace, so a stale copy of
# a package under .scratch could be loaded instead of the one in r/ or p/.
if stale=$(find "$ROOT/.scratch" -name gnomod.toml -print -quit) && [ -n "$stale" ]; then
	echo "stale module copy under .scratch ($stale); remove it" >&2
	exit 1
fi

# The owner deploys every package (-deploy-key), so r/pqconfig's init()
# records the owner as the only account that may call Init (step 14).
gnodev local -home "$KH" -deploy-key owner -no-web -no-watch -node-rpc-listener "$RPC" \
	./p/slhdsa ./r/pqid ./r/pqvault ./r/pqnotary ./r/pqboard ./p/pqadmin ./r/pqconfig ./r/pqcouncil \
	>"$S/gnodev.log" 2>&1 &
GNODEV=$!
trap 'kill $GNODEV 2>/dev/null || true; wait $GNODEV 2>/dev/null || true' EXIT
for _ in $(seq 1 120); do grep -q "node is ready" "$S/gnodev.log" && break; sleep 1; done
grep -q "node is ready" "$S/gnodev.log" || { cat "$S/gnodev.log"; exit 1; }
gnokey query vm/qeval -remote "$RPC" -data "$CONFIG.Deployer()" | grep -q "$OWNER" ||
	{ echo "pqconfig was not deployed by the owner" >&2; exit 1; }

PQSIGN=("$S/pqsign")
NET=(-remote "$RPC" -chainid dev -home "$KH" -insecure-password-stdin -broadcast)
step() { printf '\n===== %s\n' "$*"; }
# run CMD...: print the command (signatures elided) and its output; never abort.
run() {
	printf '$ %s\n' "$(printf '%q ' "$@" | sed -E 's/[A-Za-z0-9+\/]{200,}=*/<base64 elided>/g')"
	set +e
	"$@" 2>&1 | grep -v -E '^(goroutine|\t|runtime/|github.com|panic\(|main\.|created by|  /)' |
		sed -E 's/[A-Za-z0-9+\/]{200,}=*/<base64 elided>/g' | head -40
	local rc=${PIPESTATUS[0]}
	set -e
	echo "[exit $rc]"
}
qeval() { run gnokey query vm/qeval -remote "$RPC" -data "$1"; }
height() { curl -s "http://$RPC/status" | sed -n 's/.*"latest_block_height": *"\([0-9]*\)".*/\1/p'; }
balance() { gnokey query "bank/balances/$1" -remote "$RPC" | sed -n 's/^data: //p'; }
sid() { "$S/pqsign" pubkey -key "$1" | awk '{print $3}'; }

step "1. keys: owner's k1; sam's s1, s2, s3; tia's t1, t2 (all SLH-DSA-SHA2-128s)"
for k in k1 s1 s2 s3 t1 t2; do run "${PQSIGN[@]}" keygen -out "$S/$k.key"; done
SAM=$(sid "$S/s1.key")
TIA=$(sid "$S/t1.key")
echo "sam=$SAM tia=$TIA"

step "2. bind k1 to the owner address (owner signs the tx; k1 signs the proof of possession)"
echo "$PW" | run "${PQSIGN[@]}" bind -key "$S/k1.key" -addr "$OWNER" -from owner -yes "${NET[@]}"
qeval "$PQID.Status(\"$OWNER\")"

step "2b. pqsign prints the key being bound in full; the generic sign command refuses a register message unless -expect-new-key names its key's SHA-256"
H=$(height)
S1PK=$("$S/pqsign" pubkey -key "$S/s1.key" | awk '{print $2}')
REGMSG=$(gnokey query vm/qeval -remote "$RPC" -data "$PQID.DigestRegister(\"SLH-DSA-SHA2-128s\", \"$S1PK\", $((H + 100)))" |
	sed -n 's/^data: ("\(.*\)" string)/\1/p')
run "${PQSIGN[@]}" sign -key "$S/s1.key" -msg "$REGMSG" -remote "$RPC"

step "3. register sam and tia as standalone identities; the relayer submits and pays"
echo "$PW" | run "${PQSIGN[@]}" register -key "$S/s1.key" -from relayer -yes "${NET[@]}"
echo "$PW" | run "${PQSIGN[@]}" register -key "$S/t1.key" -from relayer -yes "${NET[@]}"
qeval "$PQID.KindOf(\"$SAM\")"

step "4. deposits: the owner to itself, the relayer to sam (anyone may fund any identity)"
echo "$PW" | run gnokey maketx call -pkgpath "$VAULT" -func Deposit -args "$OWNER" -send 5000000ugnot \
	-gas-fee 1000000ugnot -gas-wanted 20000000 "${NET[@]}" owner
echo "$PW" | run gnokey maketx call -pkgpath "$VAULT" -func Deposit -args "$SAM" -send 3000000ugnot \
	-gas-fee 1000000ugnot -gas-wanted 20000000 "${NET[@]}" relayer
qeval "$VAULT.BalanceOf(\"$SAM\")"

step "5. the owner's account key alone cannot withdraw (sent without simulation, fails in a block)"
ZERO=$(head -c 7856 /dev/zero | base64 | tr -d '\n')
echo "$PW" | run gnokey maketx call -pkgpath "$VAULT" -func Withdraw \
	-args "$OWNER" -args "$OWNER" -args 1000000 -args $(($(height) + 100)) -args "$ZERO" \
	-gas-fee 1000000ugnot -gas-wanted 300000000 -simulate skip "${NET[@]}" owner
qeval "$VAULT.BalanceOf(\"$OWNER\")"

step "6. sam withdraws 1000000ugnot to the recipient; signed by s1, submitted by the relayer"
echo "recipient balance before: $(balance "$RCPT")"
echo "$PW" | run "${PQSIGN[@]}" withdraw -key "$S/s1.key" -id "$SAM" -to "$RCPT" -amount 1000000 -from relayer "${NET[@]}"
echo "recipient balance after: $(balance "$RCPT")"

step "7. the owner pre-signs a board post now (board nonce 0) and holds it back"
POST_CMD=$("${PQSIGN[@]}" call -key "$S/k1.key" -id "$OWNER" -realm "$BOARD" -func Post \
	-digest 'DigestPost("{id}", "signed before my vault withdrawal", {deadline})' \
	-payload 'post|signed before my vault withdrawal' \
	-args '{id}' -args 'signed before my vault withdrawal' -args '{deadline}' \
	-from relayer -remote "$RPC" -chainid dev -home "$KH" -insecure-password-stdin 2>/dev/null)
echo "(signed; command held back)"

step "8. rotate sam s1 -> s2: s1 signs, s2 proves possession, relayer submits"
echo "$PW" | run "${PQSIGN[@]}" rotate -key "$S/s1.key" -new "$S/s2.key" -id "$SAM" -from relayer -yes "${NET[@]}"
qeval "$PQID.NonceOf(\"$SAM\")"

step "9. pqsign refuses to sign a withdrawal with the old key s1 (the message names s2's key); s2 works"
echo "$PW" | run "${PQSIGN[@]}" withdraw -key "$S/s1.key" -id "$SAM" -to "$RCPT" -amount 500000 \
	-from relayer -simulate skip "${NET[@]}"
echo "$PW" | run "${PQSIGN[@]}" withdraw -key "$S/s2.key" -id "$SAM" -to "$RCPT" -amount 500000 -from relayer "${NET[@]}"
echo "recipient balance: $(balance "$RCPT")"

step "10. notary: sam (key s2) attests a document hash; relayer submits"
HASH=$(printf 'Sequoia e2e document\n' | shasum -a 256 | awk '{print $1}')
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/s2.key" -id "$SAM" -realm "$NOTARY" -func Attest \
	-digest "DigestAttest(\"{id}\", \"$HASH\", \"e2e run\", {deadline})" -payload "attest|$HASH|e2e run" \
	-args '{id}' -args "$HASH" -args 'e2e run' -args '{deadline}' -from relayer "${NET[@]}"

step "11. board: sam posts (key s2); relayer submits; a second post right away hits the cooldown"
SAM_POST_CMD=$("${PQSIGN[@]}" call -key "$S/s2.key" -id "$SAM" -realm "$BOARD" -func Post \
	-digest 'DigestPost("{id}", "hello from a key with no account", {deadline})' \
	-payload 'post|hello from a key with no account' \
	-args '{id}' -args 'hello from a key with no account' -args '{deadline}' \
	-from relayer -remote "$RPC" -chainid dev -home "$KH" -insecure-password-stdin 2>/dev/null)
SAM_POST_SIG=$(printf '%s' "$SAM_POST_CMD" | grep -oE '[A-Za-z0-9+/]{2000,}={0,2}' | head -1)
echo "$PW" | run eval "$SAM_POST_CMD"
SAM_POST_N=$(($(gnokey query vm/qeval -remote "$RPC" -data "$BOARD.PostCount()" | sed -n 's/^data: (\([0-9]*\) int)/\1/p') - 1))
echo "sam's post is post $SAM_POST_N; its signature is kept for step 16b"
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/s2.key" -id "$SAM" -realm "$BOARD" -func Post \
	-digest 'DigestPost("{id}", "again", {deadline})' -payload 'post|again' \
	-args '{id}' -args 'again' -args '{deadline}' -from relayer "${NET[@]}"

step "12. per-realm nonces: the owner withdraws from the vault, then the post held back in step 7 still goes through"
echo "$PW" | run "${PQSIGN[@]}" withdraw -key "$S/k1.key" -id "$OWNER" -to "$RCPT" -amount 250000 -from relayer "${NET[@]}"
qeval "$PQID.RealmNonceOf(\"$OWNER\", \"$VAULT\")"
qeval "$PQID.RealmNonceOf(\"$OWNER\", \"$BOARD\")"
echo "$PW" | run eval "$POST_CMD"
qeval "$PQID.RealmNonceOf(\"$OWNER\", \"$BOARD\")"

step "12b. deadline window: pqsign refuses a deadline more than 28800 blocks ahead; the realm refuses one in a block"
# 100 blocks past the window, so the block that commits the last transaction
# cannot bring the deadline back inside it.
H=$(height)
qeval "$PQID.DeadlineWindow()"
echo "$PW" | run "${PQSIGN[@]}" withdraw -key "$S/k1.key" -id "$OWNER" -to "$RCPT" -amount 1 \
	-deadline $((H + 28900)) -from relayer "${NET[@]}"
echo "$PW" | run gnokey maketx call -pkgpath "$VAULT" -func Withdraw \
	-args "$OWNER" -args "$RCPT" -args 1 -args $((H + 28900)) -args "$ZERO" \
	-gas-fee 1000000ugnot -gas-wanted 300000000 -simulate skip "${NET[@]}" relayer

step "12c. stale signature after rotating back: tia signs a board post with t1 and holds it, rotates t1 -> t2 -> t1"
qeval "$PQID.EpochOf(\"$TIA\")"
HELD_CMD=$("${PQSIGN[@]}" call -key "$S/t1.key" -id "$TIA" -realm "$BOARD" -func Post \
	-digest 'DigestPost("{id}", "signed at epoch 0", {deadline})' -payload 'post|signed at epoch 0' \
	-args '{id}' -args 'signed at epoch 0' -args '{deadline}' \
	-from relayer -remote "$RPC" -chainid dev -home "$KH" -insecure-password-stdin -simulate skip 2>/dev/null)
echo "(signed with t1 at epoch 0, board nonce 0; command held back)"
echo "$PW" | run "${PQSIGN[@]}" rotate -key "$S/t1.key" -new "$S/t2.key" -id "$TIA" -from relayer -yes "${NET[@]}"
echo "$PW" | run "${PQSIGN[@]}" rotate -key "$S/t2.key" -new "$S/t1.key" -id "$TIA" -from relayer -yes "${NET[@]}"
qeval "$PQID.EpochOf(\"$TIA\")"
qeval "$PQID.RealmNonceOf(\"$TIA\", \"$BOARD\")"
echo "    t1 is tia's key again and the board nonce is still 0; the held post is refused in a block:"
echo "$PW" | run eval "$HELD_CMD"
echo "    the same text signed now (epoch 2) goes through:"
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/t1.key" -id "$TIA" -realm "$BOARD" -func Post \
	-digest 'DigestPost("{id}", "signed at epoch 0", {deadline})' -payload 'post|signed at epoch 0' \
	-args '{id}' -args 'signed at epoch 0' -args '{deadline}' -from relayer "${NET[@]}"

step "13a. tia signs a notary attestation with a deadline 2 blocks ahead, held back until step 15"
H=$(height)
LATE_CMD=$("${PQSIGN[@]}" call -key "$S/t1.key" -id "$TIA" -realm "$NOTARY" -func Attest \
	-digest "DigestAttest(\"{id}\", \"$HASH\", \"late\", {deadline})" -payload "attest|$HASH|late" \
	-args '{id}' -args "$HASH" -args late -args '{deadline}' -deadline $((H + 2)) \
	-from relayer -remote "$RPC" -chainid dev -home "$KH" -insecure-password-stdin -simulate skip 2>/dev/null)
echo "height $H, deadline $((H + 2)); signed, command held back"

step "13. council: the relayer lists owner, sam, tia (2 of 3); the owner proposes (its approval), tia approves"
echo "$PW" | run gnokey maketx call -pkgpath "$COUNCIL" -func NewCouncil -args "$OWNER,$SAM,$TIA" -args 2 \
	-gas-fee 1000000ugnot -gas-wanted 50000000 "${NET[@]}" relayer
run gnokey query vm/qrender -remote "$RPC" -data "$COUNCIL:council/0"
echo "    a non-member cannot propose (relayer's own account, no identity in the council)"
echo "$PW" | run gnokey maketx call -pkgpath "$COUNCIL" -func Propose -args 0 -args "$RELAYER" -args "x" -args $(($(height) + 100)) \
	-args "$ZERO" -gas-fee 1000000ugnot -gas-wanted 50000000 -simulate skip "${NET[@]}" relayer
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/k1.key" -id "$OWNER" -realm "$COUNCIL" -func Propose \
	-digest 'DigestPropose(0, "{id}", "Adopt the e2e resolution", {deadline})' -payload 'propose|0|Adopt the e2e resolution' \
	-args 0 -args '{id}' -args 'Adopt the e2e resolution' -args '{deadline}' -from relayer "${NET[@]}"
approve() { # key id
	echo "$PW" | run "${PQSIGN[@]}" call -key "$1" -id "$2" -realm "$COUNCIL" -func Approve \
		-digest 'DigestApprove(0, 0, "{id}", {deadline})' -payload 'approve|0|0|Adopt the e2e resolution' \
		-args 0 -args 0 -args '{id}' -args '{deadline}' -from relayer "${NET[@]}"
}
run gnokey query vm/qrender -remote "$RPC" -data "$COUNCIL:0"
approve "$S/t1.key" "$TIA"
run gnokey query vm/qrender -remote "$RPC" -data "$COUNCIL:0"
echo "    an approval after the threshold is refused; sam never signed, so the council stays unconfirmed"
approve "$S/s2.key" "$SAM"
run gnokey query vm/qrender -remote "$RPC" -data "$COUNCIL:council/0"

step "14. admin pattern: only the deployer (owner) may call Init; the owner (key k1) sets the message, offers admin to tia, cancels, offers to sam, who accepts with s2"
run gnokey query vm/qrender -remote "$RPC" -data "$CONFIG:"
echo "    Init by the relayer (not the deployer), sent without simulation, fails in a block"
echo "$PW" | run gnokey maketx call -pkgpath "$CONFIG" -func Init -args "$RELAYER" \
	-gas-fee 1000000ugnot -gas-wanted 20000000 -simulate skip "${NET[@]}" relayer
echo "$PW" | run gnokey maketx call -pkgpath "$CONFIG" -func Init -args "$OWNER" \
	-gas-fee 1000000ugnot -gas-wanted 20000000 "${NET[@]}" owner
qeval "$CONFIG.Admin()"
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/k1.key" -id "$OWNER" -realm "$CONFIG" -func SetMessage \
	-digest 'DigestSetMessage("hello pq", {deadline})' -payload 'admin|config|set-message|hello pq' \
	-args 'hello pq' -args '{deadline}' -from relayer "${NET[@]}"
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/k1.key" -id "$OWNER" -realm "$CONFIG" -func OfferAdmin \
	-digest "DigestOfferAdmin(\"$TIA\", {deadline})" -payload "admin-offer|config|$TIA" \
	-args "$TIA" -args '{deadline}' -from relayer "${NET[@]}"
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/k1.key" -id "$OWNER" -realm "$CONFIG" -func CancelOffer \
	-digest 'DigestCancelOffer({deadline})' -payload "admin-cancel|config|$TIA|1" \
	-args '{deadline}' -from relayer "${NET[@]}"
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/k1.key" -id "$OWNER" -realm "$CONFIG" -func OfferAdmin \
	-digest "DigestOfferAdmin(\"$SAM\", {deadline})" -payload "admin-offer|config|$SAM" \
	-args "$SAM" -args '{deadline}' -from relayer "${NET[@]}"
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/s2.key" -id "$SAM" -realm "$CONFIG" -func AcceptAdmin \
	-digest 'DigestAcceptAdmin({deadline})' -payload "admin-accept|config|$OWNER|2" \
	-args '{deadline}' -from relayer "${NET[@]}"
qeval "$CONFIG.Admin()"
echo "    the old admin's key is refused now: it signs a valid pqid message for pqconfig as the owner"
echo "    (pqsign call would refuse, since DigestSetMessage now names sam), sent without simulation"
H=$(height)
MSG=$(gnokey query vm/qeval -remote "$RPC" \
	-data "$PQID.DigestAuthorize(\"$CONFIG\", \"$OWNER\", $((H + 100)), \"admin|config|set-message|old admin\")" |
	sed -n 's/^data: ("\(.*\)" string)/\1/p')
OLD=$("$S/pqsign" sign -key "$S/k1.key" -msg "$MSG" -remote "$RPC" 2>/dev/null)
echo "$PW" | run gnokey maketx call -pkgpath "$CONFIG" -func SetMessage -args 'old admin' -args $((H + 100)) -args "$OLD" \
	-gas-fee 1000000ugnot -gas-wanted 300000000 -simulate skip "${NET[@]}" relayer
qeval "$CONFIG.Message()"

step "14b. an offer is bound to the key that made it: sam (admin now, key s2) offers the role to tia; tia signs her acceptance and holds it; sam rotates s2 -> s3; the acceptance is refused in a block"
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/s2.key" -id "$SAM" -realm "$CONFIG" -func OfferAdmin \
	-digest "DigestOfferAdmin(\"$TIA\", {deadline})" -payload "admin-offer|config|$TIA" \
	-args "$TIA" -args '{deadline}' -from relayer "${NET[@]}"
qeval "$CONFIG.PendingOffer()"
ACCEPT_CMD=$("${PQSIGN[@]}" call -key "$S/t1.key" -id "$TIA" -realm "$CONFIG" -func AcceptAdmin \
	-digest 'DigestAcceptAdmin({deadline})' -payload "admin-accept|config|$SAM|3" \
	-args '{deadline}' -from relayer -remote "$RPC" -chainid dev -home "$KH" -insecure-password-stdin -simulate skip 2>/dev/null)
echo "(tia's acceptance of offer 3 signed; command held back)"
echo "$PW" | run "${PQSIGN[@]}" rotate -key "$S/s2.key" -new "$S/s3.key" -id "$SAM" -from relayer -yes "${NET[@]}"
qeval "$CONFIG.PendingOffer()"
echo "    pqsign cannot even fetch an acceptance now (DigestAcceptAdmin refuses):"
echo "$PW" | run "${PQSIGN[@]}" call -key "$S/t1.key" -id "$TIA" -realm "$CONFIG" -func AcceptAdmin \
	-digest 'DigestAcceptAdmin({deadline})' -payload "admin-accept|config|$SAM|3" -args '{deadline}' -from relayer "${NET[@]}"
echo "    the held acceptance, validly signed by tia, sent without simulation:"
echo "$PW" | run eval "$ACCEPT_CMD"
qeval "$CONFIG.Admin()"

step "15. tia's attestation from step 13a, now past its deadline, is refused in a block"
echo "height now $(height)"
qeval "$PQID.RealmNonceOf(\"$TIA\", \"$NOTARY\")"
echo "$PW" | run eval "$LATE_CMD"

step "15b. Authorize from an ephemeral realm (gnokey maketx run) is refused before any signature check"
cat >"$S/run.gno" <<RUN
package main

import "$PQID"

func main(cur realm) {
	pqid.Authorize(cross(cur), "$SAM", 1000000, "x", make([]byte, 7856))
}
RUN
echo "$PW" | run gnokey maketx run -gas-fee 1000000ugnot -gas-wanted 100000000 -simulate skip "${NET[@]}" relayer "$S/run.gno"

step "16b. re-verify sam's post (step 11, key s2, epoch 1) after sam rotated to s3: pqboard rebuilds the signed bytes from stored fields, pqid.KeyAt gives the epoch-1 key"
qeval "$PQID.EpochOf(\"$SAM\")"
qeval "$PQID.KeyAt(\"$SAM\", 1)"
POSTMSG=$(gnokey query vm/qeval -remote "$RPC" -data "$BOARD.PostMessage($SAM_POST_N)" | sed -n 's/^data: ("\(.*\)" string)/\1/p')
S2PK=$(gnokey query vm/qeval -remote "$RPC" -data "$PQID.KeyAt(\"$SAM\", 1)" | sed -n 's/^("\([A-Za-z0-9+/=]*\)" string)$/\1/p' | head -1)
run "${PQSIGN[@]}" verify -pk "$S2PK" -msg "$POSTMSG" -sig "$SAM_POST_SIG"
echo "    and not with sam's current key s3:"
S3PK=$("$S/pqsign" pubkey -key "$S/s3.key" | awk '{print $2}')
run "${PQSIGN[@]}" verify -pk "$S3PK" -msg "$POSTMSG" -sig "$SAM_POST_SIG"

step "16. Render pages"
run gnokey query vm/qrender -remote "$RPC" -data "$PQID:$SAM"
run gnokey query vm/qrender -remote "$RPC" -data "$PQID:$TIA"
run gnokey query vm/qrender -remote "$RPC" -data "$VAULT:"
run gnokey query vm/qrender -remote "$RPC" -data "$NOTARY:hash/$HASH"
run gnokey query vm/qrender -remote "$RPC" -data "$BOARD:"
run gnokey query vm/qrender -remote "$RPC" -data "$CONFIG:"

step "17. sam never sent a transaction: the relayer and owner signed every one"
echo "sam has no account key at all; its ID $SAM is not an address."
