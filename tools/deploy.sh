#!/usr/bin/env bash
# Deploy Sequoia to a Gno.land network from an existing gnokey key.
#
#   tools/deploy.sh <chain-id> <rpc-url> <key-name> [--home DIR] [--dry-run]
#                   [--ugnot-per-1000-gas N] [--storage-price N] [--approver-status URL]
#                   [--wait SECONDS] [--state-dir DIR] [--out FILE]
#
#   tools/deploy.sh onyx-1 https://rpc.onyx.testnets.gno.land:443 sequoia-deployer --dry-run
#
# What it does, in order:
#  1. Reads the key's address from `gnokey list` (--home, default ~/.config/gno... as gnokey's own default).
#  2. Exports the committed tree (git archive HEAD) into a scratch directory outside the repository
#     and runs tools/rename-ns.sh there with the deployer's address as the namespace, so every path
#     becomes gno.land/p/<address>/... and gno.land/r/<address>/... (an address namespace needs no
#     registration: docs/resources/gno-packages.md, "Namespaces"; r/sys/names' verifier accepts a
#     namespace equal to the signing address).
#  3. Copies each package without its tests (*_test.gno, *_filetest.gno: the bulk SLH-DSA vectors are
#     test files and conformance/ is never deployed), prints its size and refuses one over the 1 MB
#     transaction limit; checks that every package it imports from outside is live on the target.
#  4. For each package in dependency order (p/slhdsa, p/pqadmin, r/pqid, r/pqvault, r/pqnotary,
#     r/pqboard, r/pqconfig, r/pqcouncil): reads its state (vm/qpkgmeta_json), skips it if it is
#     live, sends `gnokey maketx addpkg` if it is absent, then waits until it is live. A chain with
#     code_submission_policy=inert (the public testnet) parks new packages until an off-chain
#     approver (contribs/gpao) enables them: the script prints the chain's reason while it waits,
#     and if the package disappears (an approver rejected it) or stays parked past --wait it stops
#     and prints where the approver's reason is (--approver-status URL: gpao's /status/<path>).
#     Run it again to resume: it skips everything already live.
#  5. Demo state: two demo identities (SLH-DSA keys made by pqsign, kept in --state-dir, never in
#     the repository), registered by the deployer's account; r/pqconfig.Init(identity A) (once: the
#     realm refuses a second Init); a 2-of-2 demo council of A and B (recorded, not created twice).
#  6. Writes deployments/<chain-id>.json (or --out): package paths, tx hashes, heights, gas used,
#     storage, fees, the demo identities and the council number.
#
# The key's password is read once, from DEPLOY_KEY_PASSWORD or from stdin (not echoed), and given to
# gnokey on its stdin; it is never printed, logged, passed as an argument or written to a file.
#
# --dry-run sends nothing and needs no password: it prints every command it would run, the gas,
# fee and storage deposit estimated for each package (from tools/deploy-estimates.tsv, measured
# on a local gnoland node), and the total GNOT the deployer needs. It still reads the target's state
# when the node answers, so it shows what a real run would skip.
set -euo pipefail

usage() { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -ge 3 ] || usage
CHAIN=$1 RPC=$2 KEY=$3
shift 3
HOME_DIR="" DRY=0 PRICE=1 STORAGE_PRICE=100 APPROVER="" WAIT=1800 STATE="" OUT=""
while [ $# -gt 0 ]; do
	case $1 in
	--home) HOME_DIR=$2; shift 2 ;;
	--dry-run) DRY=1; shift ;;
	--ugnot-per-1000-gas) PRICE=$2; shift 2 ;;
	--storage-price) STORAGE_PRICE=$2; shift 2 ;;
	--approver-status) APPROVER=${2%/}; shift 2 ;;
	--wait) WAIT=$2; shift 2 ;;
	--state-dir) STATE=$2; shift 2 ;;
	--out) OUT=$2; shift 2 ;;
	*) echo "unknown option $1" >&2; usage ;;
	esac
done
[[ $CHAIN =~ ^[A-Za-z0-9._-]+$ ]] || { echo "invalid chain id: $CHAIN" >&2; exit 2; }
[[ $PRICE =~ ^[0-9]+$ && $STORAGE_PRICE =~ ^[0-9]+$ && $WAIT =~ ^[0-9]+$ ]] || { echo "prices and --wait are whole numbers" >&2; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
export PATH=$HOME/.gno/bin:$PATH
STATE=${STATE:-$ROOT/.scratch/deploy/$CHAIN}
OUT=${OUT:-$ROOT/deployments/$CHAIN.json}
EST=$ROOT/tools/deploy-estimates.tsv
HOMEARGS=()
[ -n "$HOME_DIR" ] && HOMEARGS=(-home "$HOME_DIR")
PKGS="p/slhdsa p/pqadmin r/pqid r/pqvault r/pqnotary r/pqboard r/pqconfig r/pqcouncil"
MAX_TX_BYTES=1000000

say() { printf '%s\n' "$*" >&2; }
die() { say "deploy: $*"; exit 1; }
# show prints a command as a shell line; the password never appears in one (it goes to stdin).
show() { printf '  $'; printf ' %q' "$@"; printf '\n'; }

command -v gnokey >/dev/null || die "gnokey not found (PATH=$PATH)"
ADDR=$(gnokey list ${HOMEARGS[@]+"${HOMEARGS[@]}"} 2>/dev/null | sed -n "s/^[0-9]*\. $KEY ([a-z]*) - addr: \(g1[a-z0-9]*\) .*/\1/p")
[ -n "$ADDR" ] || die "no key named $KEY in gnokey list ${HOME_DIR:+-home $HOME_DIR}"
NS=$ADDR
say "deployer $KEY = $ADDR; namespace gno.land/{p,r}/$NS/...; chain $CHAIN at $RPC"

# ---- the node
q() { { gnokey query "$1" -data "$2" -remote "$RPC" 2>/dev/null || true; } | sed -n 's/^data: //p'; }
NODE_UP=1
gnokey query auth/accounts/"$ADDR" -remote "$RPC" >/dev/null 2>&1 || NODE_UP=0
[ $NODE_UP = 1 ] || { [ $DRY = 1 ] && say "(the node does not answer: dry run assumes nothing is deployed)" || die "the node at $RPC does not answer"; }
# status <pkgpath> prints live, inert or absent (and the chain's reason on a second line, for inert).
status() {
	[ $NODE_UP = 1 ] || { echo absent; return; }
	local m
	m=$(q vm/qpkgmeta_json "$1")
	if [ -z "$m" ]; then # a node without qpkgmeta_json: no inert policy there; vm/qfile tells live from absent
		if gnokey query vm/qfile -data "$1" -remote "$RPC" >/dev/null 2>&1; then echo live; else echo absent; fi
		return
	fi
	printf '%s\n' "$m" | sed -n 's/.*"status":"\([a-z]*\)".*/\1/p'
	printf '%s\n' "$m" | sed -n 's/.*"reason":"\([^"]*\)".*/\1/p'
}
balance() { { gnokey query bank/balances/"$ADDR" -remote "$RPC" 2>/dev/null || true; } | sed -n 's/^data: "\([0-9]*\)ugnot"$/\1/p'; }

# ---- password: once, never echoed
PW=""
if [ $DRY = 0 ]; then
	if [ -n "${DEPLOY_KEY_PASSWORD:-}" ]; then
		PW=$DEPLOY_KEY_PASSWORD
		unset DEPLOY_KEY_PASSWORD
	elif [ -t 0 ]; then
		IFS= read -rs -p "password for $KEY: " PW </dev/tty
		printf '\n' >&2
	else
		IFS= read -r PW || true
	fi
	[ -n "$PW" ] || die "no password (set DEPLOY_KEY_PASSWORD or give it on stdin)"
fi
# tx runs a gnokey (or pqsign) command with the password on its stdin; the last argument is the key name.
tx() {
	local n=$# i=0 args=()
	for a in "$@"; do
		i=$((i + 1))
		[ $i -eq $n ] && args+=(-insecure-password-stdin)
		args+=("$a")
	done
	printf '%s\n' "$PW" | "${args[@]}" 2>&1
}

# ---- scratch copy, renamed to the address namespace
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sequoia-deploy.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
if ! git -C "$ROOT" diff --quiet HEAD -- p r tools/rename-ns.sh; then
	say "note: p/, r/ or tools/rename-ns.sh have uncommitted changes; deploying the committed tree (HEAD)"
fi
mkdir -p "$WORK/src"
git -C "$ROOT" archive HEAD | tar -x -C "$WORK/src"
(
	cd "$WORK/src"
	git init -q && git add -A && git -c user.name=deploy -c user.email=deploy@localhost commit -qm tree
	RENAME_NS_NO_FIXTURES=1 tools/rename-ns.sh "$NS" >/dev/null
) || die "namespace rename failed"
(cd "$WORK/src/tools/pqsign" && go build -o "$WORK/pqsign" .) || die "building pqsign failed"

path_of() { sed -n 's/^module = "\(.*\)"/\1/p' "$WORK/src/$1/gnomod.toml"; }
for pkg in $PKGS; do
	d=$WORK/pkg/$pkg
	mkdir -p "$d"
	cp "$WORK/src/$pkg"/*.gno "$WORK/src/$pkg/gnomod.toml" "$d/"
	rm -f "$d"/*_test.gno "$d"/*_filetest.gno
	p=$(path_of "$pkg")
	[[ $p == gno.land/[pr]/$NS/* ]] || die "$pkg: path $p is not in the deployer's namespace"
done
PQID=$(path_of r/pqid) CONFIG=$(path_of r/pqconfig) COUNCIL=$(path_of r/pqcouncil)

# ---- estimates: gas used and storage bytes measured on a local gnoland (tools/deploy-estimates.tsv)
est() { awk -v k="$1" -v c="$2" '$1 == k { print $c }' "$EST"; }
ceil_div() { echo $((($1 + $2 - 1) / $2)); }
fee_for() { echo "$(ceil_div $(($1 * PRICE * 11)) 10000)ugnot"; } # gas x price, +10 % for a rising gas price
TOTAL_FEE=0 TOTAL_DEP=0 TOTAL_MAXDEP=0
say ""
say "packages (sources without tests; transaction limit $MAX_TX_BYTES bytes):"
printf '  %-48s %9s %13s %13s %11s %13s\n' package bytes "gas wanted" "fee ugnot" "deposit B" "max deposit" >&2
for pkg in $PKGS; do
	d=$WORK/pkg/$pkg p=$(path_of "$pkg")
	bytes=$(cat "$d"/* | wc -c | tr -d ' ')
	[ "$bytes" -lt $((MAX_TX_BYTES - 50000)) ] || die "$p is $bytes bytes, too close to the $MAX_TX_BYTES-byte transaction limit"
	gas=$(est "$pkg" 2) sto=$(est "$pkg" 3)
	[ -n "$gas" ] || die "no estimate for $pkg in $EST"
	# Under the inert policy the add itself is charged 1,250 gas per source byte (parking); take the larger.
	park=$((bytes * 1250 + bytes * 10 + 2000000))
	[ "$park" -gt "$gas" ] && gas=$park
	gw=$(((gas * 13 / 10 + 999999) / 1000000 * 1000000))
	fee=$(fee_for "$gw")
	maxdep=$((sto * STORAGE_PRICE * 3 / 2))
	[ $maxdep -lt 1000000 ] && maxdep=1000000
	printf '  %-48s %9s %13s %13s %11s %13s\n' "$p" "$bytes" "$gw" "${fee%ugnot}" "$sto" "$maxdep" >&2
	TOTAL_FEE=$((TOTAL_FEE + ${fee%ugnot})) TOTAL_DEP=$((TOTAL_DEP + sto * STORAGE_PRICE)) TOTAL_MAXDEP=$((TOTAL_MAXDEP + maxdep))
	echo "$pkg $p $bytes $gw $fee $maxdep" >>"$WORK/plan"
done
# Demo state: two registrations, Init, NewCouncil (gas from the same measurements).
for c in register register init council; do
	g=$(est "call:$c" 2) s=$(est "call:$c" 3)
	f=$(fee_for $((g * 13 / 10)))
	TOTAL_FEE=$((TOTAL_FEE + ${f%ugnot})) TOTAL_DEP=$((TOTAL_DEP + s * STORAGE_PRICE)) TOTAL_MAXDEP=$((TOTAL_MAXDEP + s * STORAGE_PRICE * 3 / 2))
done
NEED=$(((TOTAL_FEE + TOTAL_MAXDEP) * 12 / 10))
say ""
say "estimate at $PRICE ugnot per 1000 gas and $STORAGE_PRICE ugnot per storage byte (packages + 2 registrations + Init + NewCouncil):"
say "  fees $TOTAL_FEE ugnot + storage deposits $TOTAL_DEP ugnot = $((TOTAL_FEE + TOTAL_DEP)) ugnot expected cost"
say "  the account must hold fees + the max-deposit caps, +20 %: $NEED ugnot ($(awk -v n=$NEED 'BEGIN{printf "%.2f", n/1e6}') GNOT)"
if [ $NODE_UP = 1 ]; then
	have=$(balance)
	say "  $ADDR holds ${have:-0} ugnot"
	[ $DRY = 1 ] || [ "${have:-0}" -ge $((TOTAL_FEE + TOTAL_MAXDEP)) ] || die "not enough funds: need about $NEED ugnot"
fi

# ---- dependencies outside the namespace must be live on the target
say ""
deps=$(cat "$WORK"/pkg/*/*/*.gno | grep -o '"gno\.land/[a-z]/[^"]*"' | tr -d '"' | sort -u | grep -v "^gno.land/[pr]/$NS/" || true)
for dep in $deps; do
	st=$(status "$dep" | sed -n 1p)
	if [ "$st" = live ]; then say "dependency $dep: live"; elif [ $DRY = 1 ]; then say "dependency $dep: $st (a real run would stop here)"; else die "dependency $dep is $st on $CHAIN"; fi
done

# ---- records (one line per step), kept in the state dir across runs
mkdir -p "$STATE" && chmod 700 "$STATE"
REC=$STATE/records.tsv
touch "$REC"
# record kind name path txhash height gasWanted gasUsed fee storageDelta storageFee
record() { grep -v "^$1	$2	" "$REC" >"$REC.tmp" || true; printf '%s\t' "$@" | sed 's/\t$//' >>"$REC.tmp"; printf '\n' >>"$REC.tmp"; mv "$REC.tmp" "$REC"; }
field() { sed -n "s/^$1: *//p" <<<"$2" | sed -n 1p; }
# check_tx prints gnokey's output on failure and stops.
check_tx() { grep -q '^OK!' <<<"$1" || { printf '%s\n' "$1" | grep -v '^[[:space:]]' | tail -8 >&2; die "$2 failed"; }; }

wait_live() { # path
	local t0=$SECONDS st reason shown=""
	while :; do
		st=$(status "$1") reason=$(sed -n 2p <<<"$st") st=$(sed -n 1p <<<"$st")
		case $st in
		live) say "  $1 is live"; return 0 ;;
		inert)
			[ "$shown" = "$reason" ] || say "  $1 is parked (inert): ${reason:-waiting for an approver}; waiting up to ${WAIT}s"
			shown=$reason ;;
		absent)
			say "  $1 is gone after being submitted: a package approver rejected it."
			[ -n "$APPROVER" ] && say "  reason: $APPROVER/status/$1" || say "  the approver's reason: ask its status page, e.g. <gpao --status-listen>/status/$1 (pass --approver-status URL)"
			exit 3 ;;
		esac
		if [ $((SECONDS - t0)) -ge "$WAIT" ]; then
			say "  $1 is still parked after ${WAIT}s. Run this script again later to resume."
			[ -n "$APPROVER" ] && say "  approver status: $APPROVER/status/$1"
			exit 3
		fi
		sleep 5
	done
}

say ""
while read -r pkg p bytes gw fee maxdep; do
	st=$(status "$p" | sed -n 1p)
	if [ "$st" = live ]; then
		say "$p: live already, skipped"
		continue
	fi
	cmd=(gnokey maketx addpkg -pkgpath "$p" -pkgdir "$WORK/pkg/$pkg" -gas-fee "$fee" -gas-wanted "$gw"
		-max-deposit "${maxdep}ugnot" -broadcast -chainid "$CHAIN" -remote "$RPC" ${HOMEARGS[@]+"${HOMEARGS[@]}"} "$KEY")
	if [ "$st" = inert ]; then
		say "$p: already parked, not sent again"
	elif [ $DRY = 1 ]; then
		say "$p: would add"
		show "${cmd[@]}"
		continue
	else
		say "$p: adding ($bytes bytes)"
		out=$(tx "${cmd[@]}") || true
		check_tx "$out" "addpkg $p"
		record pkg "$pkg" "$p" "$(field 'TX HASH' "$out")" "$(field HEIGHT "$out")" "$gw" "$(field 'GAS USED' "$out")" "$fee" \
			"$(field 'STORAGE DELTA' "$out" | tr -dc 0-9)" "$(field 'STORAGE FEE' "$out")"
		say "  tx $(field 'TX HASH' "$out") height $(field HEIGHT "$out") gas $(field 'GAS USED' "$out") storage $(field 'STORAGE DELTA' "$out")"
	fi
	wait_live "$p"
done <"$WORK/plan"

# ---- demo state
say ""
say "demo state"
PS=$WORK/pqsign
for k in a b; do
	[ -f "$STATE/demo-$k.key" ] || { [ $DRY = 1 ] && continue; "$PS" keygen -out "$STATE/demo-$k.key" >/dev/null; chmod 600 "$STATE/demo-$k.key"; }
done
idof() { [ -f "$STATE/demo-$1.key" ] && "$PS" pubkey -key "$STATE/demo-$1.key" | awk '{print $3}' || echo "<demo identity $1>"; }
A=$(idof a) B=$(idof b)
qs() { q vm/qeval "$1" | sed -n 's/^("\(.*\)" string)$/\1/p'; }
RG=$(est call:register 2) IG=$(est call:init 2) CG=$(est call:council 2)
RG=$((RG * 13 / 10)) IG=$((IG * 13 / 10)) CG=$((CG * 13 / 10))
for k in a b; do
	id=$(idof $k)
	if [ $NODE_UP = 1 ] && [ "$(qs "$PQID.Status(\"$id\")")" = active ]; then say "demo identity $k $id: active, skipped"; continue; fi
	cmd=("$PS" register -key "$STATE/demo-$k.key" -yes -from "$KEY" -remote "$RPC" -chainid "$CHAIN" -pqid "$PQID"
		-gas-fee "$(fee_for $RG)" -gas-wanted $RG -broadcast ${HOMEARGS[@]+"${HOMEARGS[@]}"} -insecure-password-stdin)
	if [ $DRY = 1 ]; then say "demo identity $k: would register"; show "${cmd[@]}"; continue; fi
	out=$(printf '%s\n' "$PW" | "${cmd[@]}" 2>&1) || true
	check_tx "$out" "register demo identity $k"
	record call "register-$k" "$id" "$(field 'TX HASH' "$out")" "$(field HEIGHT "$out")" "$RG" "$(field 'GAS USED' "$out")" "$(fee_for $RG)" \
		"$(field 'STORAGE DELTA' "$out" | tr -dc 0-9)" "$(field 'STORAGE FEE' "$out")"
	say "demo identity $k $id: registered, gas $(field 'GAS USED' "$out")"
done

admin=""
[ $NODE_UP = 1 ] && admin=$(q vm/qeval "$CONFIG.Admin()" | sed -n '1s/^("\(.*\)" string)$/\1/p')
cmd=(gnokey maketx call -pkgpath "$CONFIG" -func Init -args "$A" -gas-fee "$(fee_for $IG)" -gas-wanted $IG
	-broadcast -chainid "$CHAIN" -remote "$RPC" ${HOMEARGS[@]+"${HOMEARGS[@]}"} "$KEY")
if [ -n "$admin" ]; then
	say "pqconfig: initialised already (admin $admin), skipped"
elif [ $DRY = 1 ]; then
	say "pqconfig: would Init with demo identity A"; show "${cmd[@]}"
else
	out=$(tx "${cmd[@]}") || true
	check_tx "$out" "pqconfig.Init"
	record call init "$CONFIG" "$(field 'TX HASH' "$out")" "$(field HEIGHT "$out")" "$IG" "$(field 'GAS USED' "$out")" "$(fee_for $IG)" \
		"$(field 'STORAGE DELTA' "$out" | tr -dc 0-9)" "$(field 'STORAGE FEE' "$out")"
	say "pqconfig: Init($A), gas $(field 'GAS USED' "$out")"
fi

council=$(awk -F'\t' '$1 == "call" && $2 == "council" { print $3 }' "$REC")
cmd=(gnokey maketx call -pkgpath "$COUNCIL" -func NewCouncil -args "$A,$B" -args 2 -gas-fee "$(fee_for $CG)"
	-gas-wanted $CG -broadcast -chainid "$CHAIN" -remote "$RPC" ${HOMEARGS[@]+"${HOMEARGS[@]}"} "$KEY")
# The council's page lists its members in full (a render is several lines: read it whole).
council_has() { { gnokey query vm/qrender -data "$COUNCIL:council/$1" -remote "$RPC" 2>/dev/null || true; } | grep -q "\[$A\]"; }
if [ -n "$council" ] && [ $NODE_UP = 1 ] && council_has "$council"; then
	say "demo council $council: exists, skipped"
elif [ $DRY = 1 ]; then
	say "demo council: would create (2 of 2)"; show "${cmd[@]}"
else
	out=$(tx "${cmd[@]}") || true
	check_tx "$out" "pqcouncil.NewCouncil"
	n=$(sed -n 's/^(\([0-9]*\) int)$/\1/p' <<<"$out" | sed -n 1p)
	[ -n "$n" ] || die "NewCouncil returned no council number"
	record call council "$n" "$(field 'TX HASH' "$out")" "$(field HEIGHT "$out")" "$CG" "$(field 'GAS USED' "$out")" "$(fee_for $CG)" \
		"$(field 'STORAGE DELTA' "$out" | tr -dc 0-9)" "$(field 'STORAGE FEE' "$out")"
	say "demo council $n: 2 of 2, gas $(field 'GAS USED' "$out")"
	council=$n
fi

[ $DRY = 1 ] && { say ""; say "dry run: nothing was sent"; exit 0; }

# ---- deployments/<chain-id>.json
mkdir -p "$(dirname "$OUT")"
{
	printf '{\n  "chainId": "%s",\n  "rpc": "%s",\n  "deployer": "%s",\n  "namespace": "%s",\n  "updated": "%s",\n' \
		"$CHAIN" "$RPC" "$ADDR" "$NS" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	printf '  "gasPrice": "%s ugnot per 1000 gas",\n  "packages": [\n' "$PRICE"
	first=1
	while read -r pkg p _; do
		line=$(awk -F'\t' -v k="$pkg" '$1 == "pkg" && $2 == k' "$REC")
		IFS=$'\t' read -r _ _ _ h ht gw gu fe sd sf <<<"${line:-x	x	x}"
		[ $first = 1 ] || printf ',\n'
		first=0
		if [ -n "$line" ]; then
			printf '    {"dir": "%s", "path": "%s", "txHash": "%s", "height": %s, "gasWanted": %s, "gasUsed": %s, "fee": "%s", "storageDeltaBytes": %s, "storageFee": "%s"}' \
				"$pkg" "$p" "$h" "${ht:-null}" "${gw:-null}" "${gu:-null}" "$fe" "${sd:-null}" "$sf"
		else
			printf '    {"dir": "%s", "path": "%s", "note": "live before this script recorded it"}' "$pkg" "$p"
		fi
	done <"$WORK/plan"
	printf '\n  ],\n  "calls": [\n'
	awk -F'\t' 'BEGIN { n = 0 } $1 == "call" {
		printf "%s    {\"call\": \"%s\", \"subject\": \"%s\", \"txHash\": \"%s\", \"height\": %s, \"gasWanted\": %s, \"gasUsed\": %s, \"fee\": \"%s\", \"storageDeltaBytes\": %s, \"storageFee\": \"%s\"}",
			(n++ ? ",\n" : ""), $2, $3, $4, ($5 == "" ? "null" : $5), ($6 == "" ? "null" : $6), ($7 == "" ? "null" : $7), $8, ($9 == "" ? "null" : $9), $10 }' "$REC"
	printf '\n  ],\n  "realms": {"pqid": "%s", "pqboard": "%s", "pqvault": "%s", "pqnotary": "%s", "pqcouncil": "%s", "pqconfig": "%s"},\n' \
		"$PQID" "$(path_of r/pqboard)" "$(path_of r/pqvault)" "$(path_of r/pqnotary)" "$COUNCIL" "$CONFIG"
	printf '  "demo": {"identityA": "%s", "identityB": "%s", "council": %s, "pqconfigAdmin": "%s"}\n}\n' "$A" "$B" "${council:-null}" "$A"
} >"$OUT.tmp"
mv "$OUT.tmp" "$OUT"
say ""
say "wrote $OUT"
say "deployer balance now $(balance) ugnot"
