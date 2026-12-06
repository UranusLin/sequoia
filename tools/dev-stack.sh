#!/usr/bin/env bash
# Local demo stack for the showcase website (web/):
#
#   tools/dev-stack.sh          start (stops a previous run of this script first)
#   tools/dev-stack.sh stop     stop everything this script started, remove the web/.env.local it wrote
#   tools/dev-stack.sh status   show what is running
#
# Starts gnodev with every Sequoia package (deployed by a throwaway "owner"
# key, so r/pqconfig records it as the deployer), then sets up demo state:
#   - two standalone demo identities (keys made by tools/pqsign, kept here)
#   - r/pqconfig initialised with demo identity A as admin, message set
#   - a 2-of-2 demo council of A and B: proposal 0 passed, proposal 1 open
#   - a vault deposit for A (5,000,000 ugnot), one welcome post, one attestation
# and starts the relayer (throwaway funded key) and the demo funder
# (relayer/cmd/funder, its own key: one fixed vault deposit per visitor
# identity, with proof of work). Both have no CORS origin by default; this
# script lists the site's local dev and preview origins explicitly. Writes
# web/.env.local (git-ignored) and prints the VITE_* values.
#
# Everything lives in .scratch/dev-stack (git-ignored); the user's default
# gno home is never touched. Keys and passwords are throwaway and never
# printed. The chain is in memory: every start is a fresh chain.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
S=$ROOT/.scratch/dev-stack
KH=$S/gnokey
PW=dev-stack-throwaway
RPC_HOST=${DEV_STACK_RPC:-127.0.0.1:26657}
RELAYER_ADDR=${DEV_STACK_RELAYER:-127.0.0.1:8090}
FUNDER_ADDR=${DEV_STACK_FUNDER:-127.0.0.1:8091}
# The site's local origins (pnpm dev, pnpm e2e:live / screenshots). Exact
# matches, so both host spellings are listed. A deployment lists its own.
ORIGINS=http://localhost:5288,http://127.0.0.1:5288,http://localhost:5289,http://127.0.0.1:5289
# Proof-of-work difficulty for Register (relayer) and Fund (funder): the
# services' default unless set.
POW_BITS=${DEV_STACK_POW_BITS:-}
NS=slhgno
PQID=gno.land/r/$NS/pqid BOARD=gno.land/r/$NS/pqboard NOTARY=gno.land/r/$NS/pqnotary
VAULT=gno.land/r/$NS/pqvault COUNCIL=gno.land/r/$NS/pqcouncil CONFIG=gno.land/r/$NS/pqconfig
export PATH=$HOME/.gno/bin:$PATH GNOROOT=${GNOROOT:-$HOME/.gno/src}

stop() {
	local any=0
	for n in funder relayer gnodev; do
		local f=$S/$n.pid
		[ -f "$f" ] || continue
		local p
		p=$(cat "$f")
		if kill -0 "$p" 2>/dev/null; then
			kill "$p" 2>/dev/null || true
			for _ in $(seq 1 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
			kill -9 "$p" 2>/dev/null || true
			echo "stopped $n (pid $p)"
			any=1
		fi
		rm -f "$f"
	done
	[ $any = 1 ] || echo "nothing running"
}

status() {
	for n in gnodev relayer funder; do
		local f=$S/$n.pid
		if [ -f "$f" ] && kill -0 "$(cat "$f")" 2>/dev/null; then echo "$n: running (pid $(cat "$f"))"; else echo "$n: stopped"; fi
	done
}

# web/.env.local points the site at this stack; remove it on stop, but only if this script wrote it.
drop_env() {
	local f=$ROOT/web/.env.local
	if [ -f "$f" ] && head -1 "$f" | grep -q '^# Written by tools/dev-stack.sh'; then
		rm -f "$f" && echo "removed web/.env.local (the site is back to the offline preview)"
	fi
}

case "${1:-start}" in
stop) stop; drop_env; exit 0 ;;
status) status; exit 0 ;;
start) ;;
*) echo "usage: $0 [start|stop|status]" >&2; exit 2 ;;
esac

stop >/dev/null
for a in "$RPC_HOST" "$RELAYER_ADDR" "$FUNDER_ADDR"; do
	if nc -z "${a%:*}" "${a#*:}" 2>/dev/null; then
		echo "port ${a#*:} is in use by another process; stop it or set DEV_STACK_RPC/RELAYER/FUNDER" >&2
		exit 1
	fi
done
# gnodev resolves module paths across the whole workspace, so a stale copy of
# a package under .scratch could be loaded instead of the one in r/ or p/.
if stale=$(find "$ROOT/.scratch" -name gnomod.toml -print -quit 2>/dev/null) && [ -n "$stale" ]; then
	echo "stale module copy under .scratch ($stale); remove it" >&2
	exit 1
fi

rm -rf "$S" && mkdir -p "$S" && chmod 700 "$S"
cd "$ROOT"
echo "building pqsign, the relayer and the funder"
(cd tools/pqsign && go build -o "$S/pqsign" .)
(cd relayer && go build -o "$S/relayer" . && go build -o "$S/funder" ./cmd/funder)

addkey() { printf '%s\n%s\n' "$PW" "$PW" | gnokey add "$1" -home "$KH" -insecure-password-stdin >/dev/null 2>&1; }
addr() { gnokey list -home "$KH" | sed -n "s/^.*$1 (local) - addr: \(g1[a-z0-9]*\) .*/\1/p"; }
addkey owner
addkey funder
MNEMONIC=$(gnokey generate 2>/dev/null)
printf '%s\n%s\n%s\n' "$MNEMONIC" "$PW" "$PW" | gnokey add relayer -recover -home "$KH" -insecure-password-stdin >/dev/null 2>&1
OWNER=$(addr owner) FUNDER=$(addr funder) RELAYER=$(addr relayer)

# -empty-blocks: one block every 2 s, so heights move without transactions
# (the board cooldown expires by waiting, deadlines are real).
echo "starting gnodev on $RPC_HOST"
nohup gnodev local -home "$KH" -deploy-key owner -no-web -no-watch -empty-blocks -empty-blocks-interval 2 \
	-node-rpc-listener "$RPC_HOST" \
	./p/slhdsa ./r/pqid ./r/pqvault ./r/pqnotary ./r/pqboard ./p/pqadmin ./r/pqconfig ./r/pqcouncil \
	>"$S/gnodev.log" 2>&1 &
echo $! >"$S/gnodev.pid"
for _ in $(seq 1 120); do grep -q "node is ready" "$S/gnodev.log" && break; sleep 1; done
grep -q "node is ready" "$S/gnodev.log" || { tail -30 "$S/gnodev.log"; stop; exit 1; }

NET=(-remote "$RPC_HOST" -chainid dev -home "$KH" -insecure-password-stdin -broadcast)
qeval() { gnokey query vm/qeval -remote "$RPC_HOST" -data "$1" | sed -n 's/^data: //p'; }
ok() { # run a command with the password on stdin; fail loudly unless gnokey says OK
	local out
	out=$(echo "$PW" | "$@" 2>&1) || { echo "$out" | grep -v '^[[:space:]]' | tail -5 >&2; stop; exit 1; }
	echo "$out" | grep -q 'OK!' || { echo "$out" | tail -5 >&2; stop; exit 1; }
}
qeval "$CONFIG.Deployer()" | grep -q "$OWNER" || { echo "pqconfig was not deployed by the owner" >&2; stop; exit 1; }

echo "demo state: identities, admin, council, vault, board, notary"
"$S/pqsign" keygen -out "$S/demo-a.key" >/dev/null
"$S/pqsign" keygen -out "$S/demo-b.key" >/dev/null
DEMO_A=$("$S/pqsign" pubkey -key "$S/demo-a.key" | awk '{print $3}')
DEMO_B=$("$S/pqsign" pubkey -key "$S/demo-b.key" | awk '{print $3}')
ok "$S/pqsign" register -key "$S/demo-a.key" -from funder -yes "${NET[@]}"
ok "$S/pqsign" register -key "$S/demo-b.key" -from funder -yes "${NET[@]}"

ok gnokey maketx call -pkgpath "$CONFIG" -func Init -args "$DEMO_A" \
	-gas-fee 1000000ugnot -gas-wanted 30000000 "${NET[@]}" owner
MSG="Set by the demo admin's post-quantum key"
ok "$S/pqsign" call -key "$S/demo-a.key" -id "$DEMO_A" -realm "$CONFIG" -func SetMessage \
	-digest "DigestSetMessage(\"$MSG\", {deadline})" -payload "admin|config|set-message|$MSG" \
	-args "$MSG" -args '{deadline}' -from funder "${NET[@]}"

ok gnokey maketx call -pkgpath "$COUNCIL" -func NewCouncil -args "$DEMO_A,$DEMO_B" -args 2 \
	-gas-fee 1000000ugnot -gas-wanted 50000000 "${NET[@]}" funder
P0="Adopt post-quantum approval for the demo treasury"
P1="Keep the relayer funded for another month"
ok "$S/pqsign" call -key "$S/demo-a.key" -id "$DEMO_A" -realm "$COUNCIL" -func Propose \
	-digest "DigestPropose(0, \"{id}\", \"$P0\", {deadline})" -payload "propose|0|$P0" \
	-args 0 -args '{id}' -args "$P0" -args '{deadline}' -from funder "${NET[@]}"
ok "$S/pqsign" call -key "$S/demo-b.key" -id "$DEMO_B" -realm "$COUNCIL" -func Approve \
	-digest 'DigestApprove(0, 0, "{id}", {deadline})' -payload "approve|0|0|$P0" \
	-args 0 -args 0 -args '{id}' -args '{deadline}' -from funder "${NET[@]}"
ok "$S/pqsign" call -key "$S/demo-a.key" -id "$DEMO_A" -realm "$COUNCIL" -func Propose \
	-digest "DigestPropose(0, \"{id}\", \"$P1\", {deadline})" -payload "propose|0|$P1" \
	-args 0 -args '{id}' -args "$P1" -args '{deadline}' -from funder "${NET[@]}"

ok gnokey maketx call -pkgpath "$VAULT" -func Deposit -args "$DEMO_A" -send 5000000ugnot \
	-gas-fee 1000000ugnot -gas-wanted 30000000 "${NET[@]}" funder

POST="Welcome to the Sequoia demo board. This post was signed with SLH-DSA."
ok "$S/pqsign" call -key "$S/demo-a.key" -id "$DEMO_A" -realm "$BOARD" -func Post \
	-digest "DigestPost(\"{id}\", \"$POST\", {deadline})" -payload "post|$POST" \
	-args '{id}' -args "$POST" -args '{deadline}' -from funder "${NET[@]}"
DOC=$(printf 'Sequoia demo document\n' | shasum -a 256 | awk '{print $1}')
ok "$S/pqsign" call -key "$S/demo-a.key" -id "$DEMO_A" -realm "$NOTARY" -func Attest \
	-digest "DigestAttest(\"{id}\", \"$DOC\", \"demo attestation\", {deadline})" \
	-payload "attest|$DOC|demo attestation" \
	-args '{id}' -args "$DOC" -args 'demo attestation' -args '{deadline}' -from funder "${NET[@]}"

echo "starting the relayer on $RELAYER_ADDR"
# Dev limits: per-IP burst 20, then 30 a minute, so a local e2e run is not
# refused by its own rate limit. The defaults (3, then 6 a minute) suit a
# public deployment better.
env -i PATH="$PATH" HOME="$S" \
	RELAYER_MNEMONIC="$MNEMONIC" RELAYER_LISTEN="$RELAYER_ADDR" RELAYER_RPC_URL="http://$RPC_HOST" \
	RELAYER_CHAIN_ID=dev RELAYER_NAMESPACE=$NS RELAYER_ALLOWED_ORIGINS="$ORIGINS" \
	RELAYER_STATE_FILE="$S/relayer-budget.json" ${POW_BITS:+RELAYER_POW_BITS=$POW_BITS} \
	RELAYER_IP_PER_MIN=30 RELAYER_IP_BURST=20 RELAYER_GLOBAL_PER_MIN=60 RELAYER_GLOBAL_BURST=30 \
	nohup "$S/relayer" >"$S/relayer.log" 2>&1 &
echo $! >"$S/relayer.pid"
unset MNEMONIC
for _ in $(seq 1 30); do curl -sf "http://$RELAYER_ADDR/v1/health" >/dev/null && break; sleep 1; done
curl -sf "http://$RELAYER_ADDR/v1/health" >/dev/null || { tail -20 "$S/relayer.log"; stop; exit 1; }

echo "starting the demo funder on $FUNDER_ADDR"
# Dev limits: 50 identities in total and per day, 30 requests a minute per IP.
env -i PATH="$PATH" HOME="$S" \
	FUNDER_LISTEN="$FUNDER_ADDR" FUNDER_RPC_URL="http://$RPC_HOST" FUNDER_CHAIN_ID=dev \
	FUNDER_KEYBASE_DIR="$KH" FUNDER_KEY_NAME=funder FUNDER_KEY_PASSWORD="$PW" \
	FUNDER_VAULT="$VAULT" FUNDER_PQID="$PQID" FUNDER_AMOUNT=1000000 FUNDER_MAX_TOTAL=50 FUNDER_MAX_PER_DAY=50 \
	FUNDER_STATE_FILE="$S/funder-state.json" FUNDER_ALLOWED_ORIGINS="$ORIGINS" ${POW_BITS:+FUNDER_POW_BITS=$POW_BITS} \
	FUNDER_IP_PER_MIN=30 FUNDER_IP_BURST=20 FUNDER_GLOBAL_PER_MIN=60 FUNDER_GLOBAL_BURST=30 \
	nohup "$S/funder" >"$S/funder.log" 2>&1 &
echo $! >"$S/funder.pid"
for _ in $(seq 1 30); do curl -sf "http://$FUNDER_ADDR/v1/health" >/dev/null && break; sleep 0.5; done
curl -sf "http://$FUNDER_ADDR/v1/health" >/dev/null || { tail -20 "$S/funder.log"; stop; exit 1; }

cat >"$ROOT/web/.env.local" <<EOF
# Written by tools/dev-stack.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ). Remove this file for the offline preview.
VITE_GNO_RPC_URL=http://$RPC_HOST
VITE_GNO_CHAIN_ID=dev
VITE_RELAYER_URL=http://$RELAYER_ADDR
VITE_DEMO_FUNDER_URL=http://$FUNDER_ADDR
VITE_DEMO_IDENTITY=$DEMO_A
VITE_DEMO_COUNCIL=0
VITE_REALM_PQID=$PQID
VITE_REALM_PQBOARD=$BOARD
VITE_REALM_PQVAULT=$VAULT
VITE_REALM_PQNOTARY=$NOTARY
VITE_REALM_PQCOUNCIL=$COUNCIL
VITE_REALM_PQCONFIG=$CONFIG
EOF

echo
echo "dev stack is up (logs in .scratch/dev-stack):"
echo "  gnodev   http://$RPC_HOST   chain dev, a block every 2 s"
echo "  relayer  http://$RELAYER_ADDR  account $RELAYER (throwaway)"
echo "  funder   http://$FUNDER_ADDR  account $FUNDER (throwaway), 1000000 ugnot once per identity, proof of work"
echo "  CORS     $ORIGINS (relayer and funder; both allow none by default)"
echo "  deployer $OWNER"
echo "  demo identity A $DEMO_A (pqconfig admin, vault 5000000 ugnot)"
echo "  demo identity B $DEMO_B"
echo
echo "web/.env.local:"
grep '^VITE_' "$ROOT/web/.env.local" | sed 's/^/  /'
echo
echo "next: cd web && pnpm dev   (http://localhost:5288)     stop: tools/dev-stack.sh stop"
