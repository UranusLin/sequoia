#!/usr/bin/env bash
# Break each security check once and confirm that a test fails, then restore
# the file. Every mutant must be "killed"; the script exits non-zero if one
# survives, does not apply, or breaks the build instead of a test.
#
#   tools/mutants.sh            (needs a clean checkout of the mutated files)
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
export PATH=$HOME/.gno/bin:$PATH GNOROOT=${GNOROOT:-$HOME/.gno/src}
OUT=$(mktemp)
bad=0

# mutant FILE PERL-EXPR PACKAGE LABEL
mutant() {
	if ! git diff --quiet -- "$1"; then echo "dirty: $1" >&2; exit 2; fi
	perl -0pi -e "$2" "$1"
	if git diff --quiet -- "$1"; then
		echo "NOT APPLIED  $4"; bad=1; return
	fi
	if gno test "$3" >"$OUT" 2>&1; then
		echo "SURVIVED     $4"; bad=1
	elif grep -q "[1-9][0-9]* build errors" "$OUT" || grep -q "gnoTypeCheckError" "$OUT"; then
		echo "BUILD ERROR  $4"; bad=1
	else
		echo "killed       $4"
	fi
	git checkout -q -- "$1"
}

P=r/pqid/pqid.gno M=r/pqid/message.gno
mutant $M 's/deadline < h \{/false \&\& deadline < h {/' ./r/pqid "pqid: expired deadline accepted"
mutant $M 's/b = appendU64\(b, uint64\(deadline\)\)\n//' ./r/pqid "pqid: deadline not signed"
mutant $M 's/len\(id\) != len\(standalonePrefix\)\+40/len(id) < len(standalonePrefix)+39/' ./r/pqid "pqid: short standalone ID accepted"
mutant $P 's/nonce := realmNonce\(rec, callerPath\)/nonce := realmNonce(rec, "")/; s/rec.realms.Set\(callerPath, nonce\+1\)/rec.realms.Set("", nonce+1)/' ./r/pqid "pqid: one nonce shared by all realms"
mutant $P 's/rec.realms.Set\(callerPath, nonce\+1\)/_ = nonce/' ./r/pqid "pqid: Authorize nonce not consumed (replay)"
mutant $P 's/encodeMessage\(ActionAuthorize, callerPath,/encodeMessage(ActionAuthorize, "",/' ./r/pqid "pqid: caller realm not signed"
mutant $P 's/if !caller.IsCode\(\) \|\| caller.IsEphemeral\(\) \{/if false {/' ./r/pqid "pqid: Authorize callable by users"
mutant $P 's/if !verify\(newParamSet, newPk, encodeMessage\(ActionRotateNew/if false \&\& !verify(newParamSet, newPk, encodeMessage(ActionRotateNew/' ./r/pqid "pqid: rotate without new-key proof"
mutant $P 's/encodeMessage\(ActionRotateNew, "", id,/encodeMessage(ActionRotateNew, "", "",/' ./r/pqid "pqid: new-key proof not bound to the identity"
mutant $P 's/encodeMessage\(ActionRotateNew,/encodeMessage(ActionRotate,/' ./r/pqid "pqid: new-key proof uses the same action"
mutant $P 's/if !verify\(paramSet, pk, msg, sig\) \{\n\t\tpanic\("pqid: invalid proof-of-possession/if false \&\& !verify(paramSet, pk, msg, sig) {\n\t\tpanic("pqid: invalid proof-of-possession/' ./r/pqid "pqid: bind/register without proof of possession"
mutant $P 's/msg := encodeMessage\(action, "", id, 0, deadline/msg := encodeMessage(ActionBind, "", id, 0, deadline/' ./r/pqid "pqid: register accepts a bind signature"
mutant $P 's/if v.revoked \{/if false \&\& v.revoked {/; s/panic\("pqid: " \+ id \+ " already has a key; use Rotate"\)/if !v.revoked { panic("pqid: " + id + " already has a key; use Rotate") }/' ./r/pqid "pqid: revoked ID can be created again"
mutant $P 's/if !caller.IsUserCall\(\) \{\n\t\tpanic\("pqid: Bind/if false {\n\t\tpanic("pqid: Bind/' ./r/pqid "pqid: Bind from a realm"

V=r/pqvault/pqvault.gno
mutant $V 's/if to == selfAddr \{/if false \&\& to == selfAddr {/' ./r/pqvault "pqvault: withdraw to the vault itself"
mutant $V 's/if !pqid.IsActive\(id\) \{/if false \&\& !pqid.IsActive(id) {/' ./r/pqvault "pqvault: deposit to an inactive identity"
mutant $V 's/if amount > bal \{/if false \&\& amount > bal {/' ./r/pqvault "pqvault: withdraw more than the balance"

mutant r/pqnotary/pqnotary.gno 's/return "attest\|" \+ docHash \+ "\|" \+ note/return "attest|" + docHash + "|" + note[:0]/' ./r/pqnotary "pqnotary: note not signed"
mutant r/pqboard/pqboard.gno 's/if next := NextPostAt\(id\); h < next \{/if next := NextPostAt(id); false \&\& h < next {/' ./r/pqboard "pqboard: no cooldown"
mutant r/pqboard/render.gno 's/sanitize.TableCell\(p.text\)/sanitize.TableCell("")+p.text/' ./r/pqboard "pqboard: text rendered raw"

C=r/pqcouncil/pqcouncil.gno
mutant $C 's/if !ok \|\| pr.council != c \{/if !ok {/' ./r/pqcouncil "pqcouncil: proposal of another council accepted"
mutant $C 's/"approve\|" \+ strconv.Itoa\(c\) \+ "\|" \+ strconv.Itoa\(p\)/"approve|" + strconv.Itoa(c) + "|" + "0"/' ./r/pqcouncil "pqcouncil: proposal number not signed"
mutant $C 's/if pr.approvals.Has\(id\) \{/if false \&\& pr.approvals.Has(id) {/' ./r/pqcouncil "pqcouncil: duplicate approval reaches pqid"
mutant $C 's/if !contains\(cl.members, id\) \{/if false {/' ./r/pqcouncil "pqcouncil: non-member approval"
mutant $C 's/if contains\(ids\[:i\], id\) \{/if false \&\& contains(ids[:i], id) {/' ./r/pqcouncil "pqcouncil: duplicate council member"

A=p/pqadmin/pqadmin.gno
mutant $A 's/auth\(a.pending, deadline, AcceptPayload/auth(a.id, deadline, AcceptPayload/' ./r/pqconfig "pqadmin: accept signed by the old admin"
mutant $A 's/\tauth\(a.id, deadline, OfferPayload\(newID\), sig\)\n//' ./r/pqconfig "pqadmin: offer without a signature"
mutant $A 's/AcceptPayload\(a.id\), sig\)/AcceptPayload(""), sig)/' ./r/pqconfig "pqadmin: accept does not name the old admin"

rm -f "$OUT"
git status --short -- r p
exit $bad
