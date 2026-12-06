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
mutant $M 's/len\(id\) != len\(standalonePrefix\)\+standaloneHexLen/len(id) < len(standalonePrefix)+40/' ./r/pqid "pqid: truncated (40-hex) standalone ID accepted"
mutant $M 's/return standalonePrefix \+ hex.EncodeToString\(h\[:\]\)/return standalonePrefix + hex.EncodeToString(h[:20])/' ./r/pqid "pqid: standalone ID truncated to 160 bits"
mutant $M 's/if deadline-h > MaxDeadlineWindow \{/if false \&\& deadline-h > MaxDeadlineWindow {/' ./r/pqid "pqid: deadline beyond the window accepted"
mutant $M 's/if deadline-h > MaxDeadlineWindow \{/if deadline-h >= MaxDeadlineWindow {/' ./r/pqid "pqid: deadline at the window bound refused"
mutant $P 's/nonce := realmNonce\(rec, callerPath\)/nonce := realmNonce(rec, "")/; s/rec.realms.Set\(callerPath, nonce\+1\)/rec.realms.Set("", nonce+1)/' ./r/pqid "pqid: one nonce shared by all realms"
mutant $P 's/rec.realms.Set\(callerPath, nonce\+1\)/_ = nonce/' ./r/pqid "pqid: Authorize nonce not consumed (replay)"
mutant $P 's/encodeMessage\(ActionAuthorize, callerPath,/encodeMessage(ActionAuthorize, "",/' ./r/pqid "pqid: caller realm not signed"
mutant $P 's/if !caller.IsCode\(\) \|\| caller.IsEphemeral\(\) \{/if false {/' ./r/pqid "pqid: Authorize callable by users"
mutant $P 's/if !verify\(newParamSet, newPk, encodeMessage\(ActionRotateNew/if false \&\& !verify(newParamSet, newPk, encodeMessage(ActionRotateNew/' ./r/pqid "pqid: rotate without new-key proof"
mutant $P 's/encodeMessage\(ActionRotateNew, "", id,/encodeMessage(ActionRotateNew, "", "",/' ./r/pqid "pqid: new-key proof not bound to the identity"
mutant $P 's/encodeMessage\(ActionRotateNew,/encodeMessage(ActionRotate,/' ./r/pqid "pqid: new-key proof uses the same action"
mutant $P 's/if !verify\(paramSet, pk, msg, sig\) \{\n\t\tpanic\("pqid: invalid proof-of-possession/if false \&\& !verify(paramSet, pk, msg, sig) {\n\t\tpanic("pqid: invalid proof-of-possession/' ./r/pqid "pqid: bind/register without proof of possession"
mutant $P 's/msg := encodeMessage\(action, "", id, 0,/msg := encodeMessage(ActionBind, "", id, 0,/' ./r/pqid "pqid: register accepts a bind signature"
mutant $P 's/encodeMessage\(ActionAuthorize, callerPath, id, rec.epoch,/encodeMessage(ActionAuthorize, callerPath, id, rec.epoch%2,/' ./r/pqid "pqid: rotating back to a key revives its held signatures"
mutant $P 's/\trec.epoch\+\+\n//' ./r/pqid "pqid: rotation does not advance the epoch"
mutant $P 's/encodeMessage\(ActionRotateNew, "", id, rec.epoch, curKey,/encodeMessage(ActionRotateNew, "", id, rec.epoch, keyHash(newPk),/' ./r/pqid "pqid: new-key proof does not name the outgoing key"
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
mutant $C 's/\t_, key := pqid.Authorize\(cross\(cur\), id, deadline, payload, sig\)/\t_, key := payload, "unsigned"/' ./r/pqcouncil "pqcouncil: proposal without the member's signature"
mutant $C 's/if !contains\(cl.members, id\) \{\n\t\tpanic\("pqcouncil: " \+ quote\(id\) \+ " is not a member of council " \+ strconv.Itoa\(c\)\)\n\t\}\n\t_, key := pqid.Authorize\(cross\(cur\), id, deadline, payload/if false {\n\t}\n\t_, key := pqid.Authorize(cross(cur), id, deadline, payload/' ./r/pqcouncil "pqcouncil: non-member proposal"
mutant $C 's/return "propose\|" \+ strconv.Itoa\(c\) \+ "\|" \+ text/return "propose|0|" + text/' ./r/pqcouncil "pqcouncil: council number not in the proposal signature"
mutant $C 's/\tpr.approvals.Set\(id, key\)\n\tif !cl.confirmed/\tif pr.n >= 0 \&\& id != pr.proposer { pr.approvals.Set(id, key) }\n\tif !cl.confirmed/' ./r/pqcouncil "pqcouncil: proposing does not count as approval"
mutant r/pqcouncil/render.gno 's/if cl.confirmed.Size\(\) == len\(cl.members\) \{/if true {/' ./r/pqcouncil "pqcouncil: council shown confirmed before its members sign"
mutant r/pqcouncil/render.gno 's/if h, ok := cl.confirmed.Get\(m\).\(int64\); ok \{/if h, ok := int64(0), true; ok {/' ./r/pqcouncil "pqcouncil: listed member shown as confirmed"
mutant $C 's/if len\(members\) > maxMembersArg \{/if false \&\& len(members) > maxMembersArg {/' ./r/pqcouncil "pqcouncil: unbounded members argument"
mutant r/pqcouncil/render.gno 's/sanitize.TableCell\(pr.text\)/pr.text/' ./r/pqcouncil "pqcouncil: proposal text rendered raw"

A=p/pqadmin/pqadmin.gno Q=r/pqconfig/pqconfig.gno
mutant $A 's/auth\(a.pending, deadline, a.AcceptPayload/auth(a.id, deadline, a.AcceptPayload/' ./r/pqconfig "pqadmin: accept signed by the old admin"
mutant $A 's/\tauth\(a.id, deadline, a.OfferPayload\(newID\), sig\)\n//' ./r/pqconfig "pqadmin: offer without a signature"
mutant $A 's/a.AcceptPayload\(a.id\), sig\)/a.AcceptPayload(""), sig)/' ./r/pqconfig "pqadmin: accept does not name the old admin"
mutant $A 's/\+ a.role \+/+ "config" +/g' ./r/pqconfig "pqadmin: role not signed (signatures move between roles)"
mutant $A 's/if !isActive\(newID\) \{/if false {/' ./r/pqconfig "pqadmin: offer to an inactive identity"
mutant $A 's/if !isActive\(id\) \{/if false {/' ./r/pqconfig "pqadmin: first admin not an active identity"
mutant $A 's/\tauth\(a.id, deadline, a.CancelPayload\(a.pending\), sig\)\n//' ./r/pqconfig "pqadmin: cancel without the admin's signature"
mutant $A 's/if !\(c >= .a. \&\& c <= .z. \|\| c >= .0. \&\& c <= .9. \|\| c == .-.\) \{/if c == 0 {/' ./p/pqadmin "pqadmin: role may contain | (role and action fields could shift)"
mutant $Q 's/ \|\| caller.Address\(\) != deployer \{/ {/' ./r/pqconfig "pqconfig: Init by an account other than the deployer"
mutant $Q 's/if admin != nil \{\n\t\tpanic\("pqconfig: already initialised"\)/if false {\n\t\tpanic("pqconfig: already initialised")/' ./r/pqconfig "pqconfig: Init twice"
mutant $Q 's/cell\(message\)/message/' ./r/pqconfig "pqconfig: message rendered raw"
mutant $Q 's/strings.IndexFunc\(msg, isControl\) >= 0/false/' ./r/pqconfig "pqconfig: control characters in the message"

rm -f "$OUT"
git status --short -- r p
exit $bad
