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

# gomutant FILE PERL-EXPR MODULE-DIR LABEL: the same, with `go test` in a Go module.
gomutant() {
	if ! git diff --quiet -- "$1"; then echo "dirty: $1" >&2; exit 2; fi
	perl -0pi -e "$2" "$1"
	if git diff --quiet -- "$1"; then
		echo "NOT APPLIED  $4"; bad=1; return
	fi
	if (cd "$3" && go test -count=1 -run "^$" ./... >"$OUT" 2>&1); then
		if (cd "$3" && go test -count=1 ./... >"$OUT" 2>&1); then
			echo "SURVIVED     $4"; bad=1
		else
			echo "killed       $4"
		fi
	else
		echo "BUILD ERROR  $4"; bad=1
	fi
	git checkout -q -- "$1"
}

# tsmutant FILE PERL-EXPR TEST-FILE LABEL: the same, with vitest in web/ on one test file.
tsmutant() {
	if ! git diff --quiet -- "$1"; then echo "dirty: $1" >&2; exit 2; fi
	perl -0pi -e "$2" "$1"
	if git diff --quiet -- "$1"; then
		echo "NOT APPLIED  $4"; bad=1; return
	fi
	if (cd web && npx vitest run "$3" >"$OUT" 2>&1); then
		echo "SURVIVED     $4"; bad=1
	elif grep -q -E "Transform failed|SyntaxError|Failed to load|failed to resolve import" "$OUT"; then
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
mutant $P 's/nonce = realmNonce\(rec, callerPath\)/nonce = realmNonce(rec, "")/; s/rec.realms.Set\(callerPath, nonce\+1\)/rec.realms.Set("", nonce+1)/' ./r/pqid "pqid: one nonce shared by all realms"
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

mutant $P 's/rec.keys.Set\(epochKey\(rec.epoch\), \&pastKey\{paramSet: rec.paramSet, pk: rec.pk,/rec.keys.Set(epochKey(rec.epoch), \&pastKey{paramSet: newParamSet, pk: newPk,/' ./r/pqid "pqid: key history records the new key, not the replaced one"
mutant $P 's/return nonce, rec.epoch, keyID/return nonce, 0, keyID/' ./r/pqid "pqid: Authorize reports the wrong epoch"
mutant $M 's/return id\[:13\] \+ "..." \+ id\[len\(id\)-6:\]/return id[:10] + "..." + id[len(id)-4:]/' ./r/pqid "pqid: short (7+4 hex) ID abbreviation"
mutant r/pqid/render.gno 's/\tlastEvent = lastEvent.next\n//' ./r/pqid "pqid: activity log keeps one event"
V=r/pqvault/pqvault.gno
mutant $V 's/if to == selfAddr \{/if false \&\& to == selfAddr {/' ./r/pqvault "pqvault: withdraw to the vault itself"
mutant $V 's/if !pqid.IsActive\(id\) \{/if false \&\& !pqid.IsActive(id) {/' ./r/pqvault "pqvault: deposit to an inactive identity"
mutant $V 's/if amount > bal \{/if false \&\& amount > bal {/' ./r/pqvault "pqvault: withdraw more than the balance"

mutant r/pqvault/render.gno 's/"\| \[" \+ it.Key \+ "\]\(" \+ webPath\(it.Key\)/"| [" + pqid.ShortID(it.Key) + "](" + webPath(it.Key)/' ./r/pqvault "pqvault: abbreviated ID next to a balance"
mutant r/pqvault/render.gno 's/" \| \[" \+ e.id \+ "\]\(" \+ webPath\(e.id\)/" | [" + pqid.ShortID(e.id) + "](" + webPath(e.id)/' ./r/pqvault "pqvault: abbreviated ID in the withdrawal history"
mutant r/pqnotary/pqnotary.gno 's/return "attest\|" \+ docHash \+ "\|" \+ note/return "attest|" + docHash + "|" + note[:0]/' ./r/pqnotary "pqnotary: note not signed"
mutant r/pqnotary/pqnotary.gno 's/nonce: nonce, epoch: epoch, deadline: deadline\}/nonce: nonce * 0, epoch: epoch, deadline: deadline}/' ./r/pqnotary "pqnotary: signed nonce not stored (cannot re-verify)"
mutant r/pqboard/pqboard.gno 's/nonce: nonce, epoch: epoch, deadline: deadline\}/nonce: nonce * 0, epoch: epoch, deadline: deadline}/' ./r/pqboard "pqboard: signed nonce not stored (cannot re-verify)"
mutant r/pqboard/pqboard.gno 's/if next := NextPostAt\(id\); h < next \{/if next := NextPostAt(id); false \&\& h < next {/' ./r/pqboard "pqboard: no cooldown"
mutant r/pqboard/render.gno 's/sanitize.TableCell\(p.text\)/sanitize.TableCell("")+p.text/' ./r/pqboard "pqboard: text rendered raw"

C=r/pqcouncil/pqcouncil.gno
mutant $C 's/if !ok \|\| pr.council != c \{/if !ok {/' ./r/pqcouncil "pqcouncil: proposal of another council accepted"
mutant $C 's/"approve\|" \+ strconv.Itoa\(c\) \+ "\|" \+ strconv.Itoa\(p\)/"approve|" + strconv.Itoa(c) + "|" + "0"/' ./r/pqcouncil "pqcouncil: proposal number not signed"
mutant $C 's/if pr.approvals.Has\(id\) \{/if false \&\& pr.approvals.Has(id) {/' ./r/pqcouncil "pqcouncil: duplicate approval reaches pqid"
mutant $C 's/if !contains\(cl.members, id\) \{/if false {/' ./r/pqcouncil "pqcouncil: non-member approval"
mutant $C 's/if contains\(ids\[:i\], id\) \{/if false \&\& contains(ids[:i], id) {/' ./r/pqcouncil "pqcouncil: duplicate council member"
mutant $C 's/\t_, _, key := pqid.Authorize\(cross\(cur\), id, deadline, payload, sig\)/\t_, _, key := payload, 0, "unsigned"/' ./r/pqcouncil "pqcouncil: proposal without the member's signature"
mutant $C 's/if !contains\(cl.members, id\) \{\n\t\tpanic\("pqcouncil: " \+ quote\(id\) \+ " is not a member of council " \+ strconv.Itoa\(c\)\)\n\t\}\n\t_, _, key := pqid.Authorize\(cross\(cur\), id, deadline, payload/if false {\n\t}\n\t_, _, key := pqid.Authorize(cross(cur), id, deadline, payload/' ./r/pqcouncil "pqcouncil: non-member proposal"
mutant $C 's/return "propose\|" \+ strconv.Itoa\(c\) \+ "\|" \+ text/return "propose|0|" + text/' ./r/pqcouncil "pqcouncil: council number not in the proposal signature"
mutant $C 's/\tpr.approvals.Set\(id, key\)\n\tif !cl.confirmed/\tif pr.n >= 0 \&\& id != pr.proposer { pr.approvals.Set(id, key) }\n\tif !cl.confirmed/' ./r/pqcouncil "pqcouncil: proposing does not count as approval"
mutant r/pqcouncil/render.gno 's/if cl.confirmed.Size\(\) == len\(cl.members\) \{/if true {/' ./r/pqcouncil "pqcouncil: council shown confirmed before its members sign"
mutant r/pqcouncil/render.gno 's/if h, ok := cl.confirmed.Get\(m\).\(int64\); ok \{/if h, ok := int64(0), true; ok {/' ./r/pqcouncil "pqcouncil: listed member shown as confirmed"
mutant r/pqcouncil/render.gno 's/return "\[" \+ id \+ "\]\(" \+ gnoweb/return "[" + pqid.ShortID(id) + "](" + gnoweb/' ./r/pqcouncil "pqcouncil: abbreviated member ID"
mutant $C 's/if len\(members\) > maxMembersArg \{/if false \&\& len(members) > maxMembersArg {/' ./r/pqcouncil "pqcouncil: unbounded members argument"
mutant r/pqcouncil/render.gno 's/sanitize.TableCell\(pr.text\)/pr.text/' ./r/pqcouncil "pqcouncil: proposal text rendered raw"

A=p/pqadmin/pqadmin.gno Q=r/pqconfig/pqconfig.gno
mutant $A 's/auth\(o.to, deadline, a.AcceptPayload/auth(a.id, deadline, a.AcceptPayload/' ./r/pqconfig "pqadmin: accept signed by the old admin"
mutant $A 's/\t_, epoch, keyID := auth\(a.id, deadline, a.OfferPayload\(newID\), sig\)\n/\tvar epoch uint64\n\tvar keyID string\n/' ./r/pqconfig "pqadmin: offer without a signature"
mutant $A 's/a.AcceptPayload\(a.id, o.seq\), sig\)/a.AcceptPayload("", o.seq), sig)/' ./r/pqconfig "pqadmin: accept does not name the old admin"
mutant $A 's/\+ a.role \+/+ "config" +/g' ./r/pqconfig "pqadmin: role not signed (signatures move between roles)"
mutant $A 's/if active, _, _ := keyState\(newID\); !active \{/if active, _, _ := keyState(newID); false \&\& !active {/' ./r/pqconfig "pqadmin: offer to an inactive identity"
mutant $A 's/if active, _, _ := keyState\(id\); !active \{/if active, _, _ := keyState(id); false \&\& !active {/' ./r/pqconfig "pqadmin: first admin not an active identity"
mutant $A 's/\tauth\(a.id, deadline, a.CancelPayload\(o.to, o.seq\), sig\)\n//' ./r/pqconfig "pqadmin: cancel without the admin's signature"
mutant $A 's/if !\(c >= .a. \&\& c <= .z. \|\| c >= .0. \&\& c <= .9. \|\| c == .-.\) \{/if c == 0 {/' ./p/pqadmin "pqadmin: role may contain | (role and action fields could shift)"
mutant $A 's/if epoch != o.epoch \|\| keyID != o.keyID \{/if false \&\& (epoch != o.epoch || keyID != o.keyID) {/' ./r/pqconfig "pqadmin: offer survives the offering admin's key rotation"
mutant $A 's/if !active \{\n\t\treturn "the offering admin "/if false \&\& !active {\n\t\treturn "the offering admin "/' ./r/pqconfig "pqadmin: offer survives the offering admin's revocation"
mutant $A 's/if runtime.ChainHeight\(\) > o.expires \{/if false {/' ./r/pqconfig "pqadmin: offer never expires"
mutant $A 's/fromID \+ "\|" \+ strconv.FormatUint\(seq, 10\)/fromID + "|1"/' ./r/pqconfig "pqadmin: accept does not name the offer (pre-signed accept completes a later offer)"
mutant $A 's/(a.CancelPayload\(o.to, o.seq\), sig\)\n\ta.pending = nil)/$1\n\ta.offers = 0/' ./r/pqconfig "pqadmin: offer numbers reused after a cancel"
mutant $Q 's/"\| admin \(full ID\) \| " \+ cell\(admin.ID\(\)\)/"| admin (full ID) | " + cell(pqid.ShortID(admin.ID()))/' ./r/pqconfig "pqconfig: abbreviated admin ID"
mutant $Q 's/ \|\| caller.Address\(\) != deployer \{/ {/' ./r/pqconfig "pqconfig: Init by an account other than the deployer"
mutant $Q 's/if admin != nil \{\n\t\tpanic\("pqconfig: already initialised"\)/if false {\n\t\tpanic("pqconfig: already initialised")/' ./r/pqconfig "pqconfig: Init twice"
mutant $Q 's/cell\(message\)/message/' ./r/pqconfig "pqconfig: message rendered raw"
mutant $Q 's/strings.IndexFunc\(msg, isControl\) >= 0/false/' ./r/pqconfig "pqconfig: control characters in the message"

S=tools/pqsign/main.go
gomutant $S 's/case m.action == "authorize":\n\t\treturn nil/case registryActions[m.action] || m.action == "authorize":\n\t\treturn nil/' tools/pqsign "pqsign: sign accepts a registry action without an expected key"
gomutant $S 's/case !registryActions\[m.action\]:\n\t\treturn fmt.Errorf\("refusing to sign: unknown action/case false:\n\t\treturn fmt.Errorf("refusing to sign: unknown action/' tools/pqsign "pqsign: an unknown action is not refused (deny-list)"
gomutant $S 's/if bits < 1 \|\| bits > maxPowBits \{/if bits < 1 {/' tools/pqsign "pqsign: pow hashes a 255-bit challenge forever"
gomutant $S 's/if len\(expectNew\) != 64 \{/if false {/; s/!strings.EqualFold\(expectNew, got\)/!strings.HasPrefix(got, strings.ToLower(expectNew))/' tools/pqsign "pqsign: a short key-ID prefix is enough to sign a rotation"
gomutant $S 's/verb, param, b64.EncodeToString\(pk\), h, h\[:8\]\)/verb, param, "", h[:0], h[:8])/' tools/pqsign "pqsign: the key being bound is not shown"
gomutant $S 's/if m.nonce != nonce \{/if false \&\& m.nonce != nonce {/' tools/pqsign "pqsign: nonce taken from the node unchecked"
gomutant $S 's/if m.epoch != epoch \{/if false \&\& m.epoch != epoch {/' tools/pqsign "pqsign: epoch taken from the node unchecked"
gomutant $S 's/if m.epoch != 0 \|\| m.nonce != 0 \{/if false {/' tools/pqsign "pqsign: register or bind at a non-zero nonce"
gomutant $S 's/if m.action == "authorize" \{\n\t\twhat = "RealmNonceOf/if false {\n\t\twhat = "RealmNonceOf/' tools/pqsign "pqsign: authorize nonce checked against the registry counter"
gomutant $S 's/if err != nil \|\| !bytes.Equal\(keyHash\(pk\), m.keyID\) \{/if err != nil || false \&\& !bytes.Equal(keyHash(pk), m.keyID) {/' tools/pqsign "pqsign: key not checked against KeyOf"
gomutant $S 's/if line == "\( "\+typ\+"\)" \{/if false {/' tools/pqsign "pqsign: ( string) qeval result not parsed"

gomutant $S 's/(m.check\(n, w, deadline\); err != nil \{\n\t\treturn err\n\t\}\n\t)return crossCheck\(reg, n.pqid, m\)/${1}return nil/' tools/pqsign "pqsign: call, withdraw and the registry commands skip the cross-check"
gomutant $S 's/(if err := checkWindow\(m.deadline, h\); err != nil \{\n\t\treturn err\n\t\}\n\t)return crossCheck\(reg, n.pqid, m\)/${1}return nil/' tools/pqsign "pqsign: sign skips the cross-check"
gomutant $S 's/if !registryActions\[action\] \|\| yes \{/if true {/' tools/pqsign "pqsign: registry actions signed without confirmation"
G=relayer/internal/guard/pow.go R=relayer/server.go F=relayer/cmd/funder/main.go
gomutant $G 's/if !hmac.Equal\(token\[macStart:\], p.mac\(token\[:macStart\]\)\) \{/if false {/' relayer "pow: forged or foreign challenge accepted"
gomutant $G 's/if !hmac.Equal\(token\[11:43\], h\[:\]\) \{/if false \&\& !hmac.Equal(token[11:43], h[:]) {/' relayer "pow: challenge not bound to the public key"
gomutant $G 's/if u, seen := p.used\[id\]; seen \{\n\t\tif !u.free \{/if u, seen := p.used[id]; seen {\n\t\tif false {/; s/seen \&\& !u.free \{/false \&\& seen \&\& !u.free {/' relayer "pow: challenge reusable"
gomutant $G 's/if p.now\(\).Unix\(\) > tokenExpiry\(token\) \{/if false {/' relayer "pow: expired challenge accepted"
gomutant $G 's/ok \&\& !u.free \&\& !u.refunded \{/ok \&\& !u.free {/' relayer "pow: a solution refunded more than once"
gomutant $G 's/if int\(token\[2\]\) < p.difficulty \{/if false {/' relayer "pow: easier challenge accepted"
gomutant $R 's/tok, err := s.checkPoW\(c, req.PoW\)\n\tif err != nil \{/tok, err := s.checkPoW(c, req.PoW)\n\tif false \&\& err != nil {/' relayer "relayer: Register without proof of work"
gomutant $R 's/if err := s.pow.Check\(guard.ActionRegister,/if err := s.pow.Verify(guard.ActionRegister,/; s/if tok != nil \{\n\t\tif err := s.pow.Consume\(tok\)/if false {\n\t\tif err := s.pow.Consume(tok)/' relayer "relayer: the proof of work is spent before the budget is reserved"
gomutant $R 's/\t\t\ts.pow.Release\(tok\) \/\/ nothing was broadcast/\t\t\t_ = tok \/\/ nothing was broadcast/' relayer "relayer: a call never broadcast keeps its solution spent"
gomutant $R 's/if ok, wait := s.limiter.AllowKey\(key\); !ok \{\n\t\tlg.Info\("relay refused", "reason", "rate limit"\)/if ok, wait := s.limiter.Allow(key); !ok {\n\t\tlg.Info("relay refused", "reason", "rate limit")/' relayer "relayer: the global bucket spent before the cheap checks"
gomutant relayer/internal/guard/limits.go 's/for l.lru.Len\(\) >= l.maxKeys \{/for false \&\& l.lru.Len() >= l.maxKeys {/' relayer "limiter: the client table grows without bound"
gomutant relayer/internal/guard/http.go 's/p, _ := a.Prefix\(64\)/p, _ := a.Prefix(128)/' relayer "limiter: IPv6 clients keyed per address, not per /64"
gomutant relayer/internal/guard/http.go 's/if err != nil \|\| len\(trusted\) == 0 \|\| !trusted.contains\(peer\) \{/if err != nil || len(trusted) == 0 {/' relayer "client IP: X-Forwarded-For believed from any peer"
gomutant relayer/internal/gnochain/gnochain.go 's/fmt.Errorf\("simulation: %v \(%w\)", err, ErrNotBroadcast\)/fmt.Errorf("simulation: %v", err)/' relayer "gnochain: a failed simulation RPC reads as an unknown outcome"
gomutant $R 's/s.budget.Reserve\(c.Class, /s.budget.Reserve("", /' relayer "relayer: registrations not held to their own budget"
gomutant relayer/internal/guard/limits.go 's/if f.Day == b.day \{/if false \&\& f.Day == b.day {/' relayer "relayer: budget reset by a restart"
gomutant relayer/config.go 's/e.list\("RELAYER_ALLOWED_ORIGINS", ""\)/e.list("RELAYER_ALLOWED_ORIGINS", "http:\/\/localhost:5173")/' relayer "relayer: a browser origin allowed by default"
gomutant $F 's/if err := l.saveLocked\(\); err != nil \{\n\t\tdelete/if err := error(nil); err != nil {\n\t\tdelete/' relayer "funder: deposit sent before the state file records it"
gomutant $F 's/if _, ok := l.st.Funded\[id\]; ok \{/if _, ok := l.st.Funded[id]; false \&\& ok {/; s/if f, ok := s.ledger.Get\(req.ID\); ok \{/if f, ok := s.ledger.Get(req.ID); false \&\& ok {/' relayer "funder: an identity funded twice"
gomutant $F 's/if l.st.Today >= maxPerDay \{/if false {/' relayer "funder: no daily cap"
gomutant $F 's/if f.Status == "pending" \{/if false \&\& f.Status == "pending" {/' relayer "funder: a deposit pending at a crash can be paid again"
gomutant $F 's/if f.day\(\) == l.st.Day \&\& l.st.Today > 0 \{/if l.st.Today > 0 {/' relayer "funder: a release after midnight lowers the new day's count"
gomutant $F 's/case o.Err != nil \&\& errors.Is\(o.Err, gnochain.ErrNotBroadcast\):/case false:/' relayer "funder: a deposit never broadcast stays reserved for good"
gomutant $F 's/if err := s.pow.Check\(guard.ActionFund,/if err := s.pow.Verify(guard.ActionFund,/; s/if err := s.pow.Consume\(tok\); err != nil \{\n\t\t_ = s.ledger.Release/if err := error(nil); err != nil {\n\t\t_ = s.ledger.Release/' relayer "funder: the proof of work is spent before the caps are checked"
gomutant $F 's/err != nil \|\| st != "active" \{/err != nil || false \&\& st != "active" {/' relayer "funder: inactive identity funded"

W=web/src/flows/signedCall.ts
tsmutant $W 's/  if \(!bad.length\) bad.push\(...\(await crossCheck\(client, realms, message\)\)\);\n//' src/flows/signedCall.test.ts "web: no registry cross-check before signing"
tsmutant $W 's/if \(m.nonce !== nonce\)\n(\s*)bad.push/if (m.nonce !== nonce \&\& false)\n$1bad.push/' src/flows/signedCall.test.ts "web: nonce taken from the node unchecked"
tsmutant $W 's/if \(m.epoch !== epoch\) bad.push/if (m.epoch !== epoch \&\& false) bad.push/' src/flows/signedCall.test.ts "web: epoch taken from the node unchecked"
tsmutant $W 's/if \(st !== .none.\) bad.push/if (st !== "none" \&\& false) bad.push/' src/flows/signedCall.test.ts "web: register signed for an existing identity"
tsmutant web/src/flows/reverify.ts 's/if \(keyId\(pk\) !== row.key\) bad.push/if (keyId(pk) !== row.key \&\& false) bad.push/' src/flows/reverify.test.ts "web: re-verify accepts a key the post does not name"
tsmutant web/src/lib/pow.ts 's/bits < 1 \|\| bits > MAX_POW_BITS\)/bits < 1)/' src/lib/pow.test.ts "web: a 255-bit challenge is hashed"
tsmutant $W 's/if \(!pow \&\& spec.powSubject \&\& client.powChallenge\) \{/if (false) {/; s/  onStep\(.sign., message\);\n  const sig = await signer.sign\(messageBytes\);/  onStep("sign", message);\n  const sig = await signer.sign(messageBytes);\n  if (!pow \&\& spec.powSubject \&\& client.powChallenge) pow = await solveChallenge(client, spec.powSubject, () => {}, powSolver);/' src/flows/signedCall.test.ts "web: proof of work after signing (eats the deadline)"
tsmutant web/build/csp.ts 's/if \(o \&\& !out.includes\(o\)\) out.push\(o\);/out.push("*");/' build/csp.test.ts "web: CSP connect-src allows any origin"
tsmutant web/src/lib/ids.ts 's/id.slice\(0, 13\)\}...\$\{id.slice\(-6\)\}/id.slice(0, 10)}...\${id.slice(-4)}/' src/lib/message.test.ts "web: short (7+4 hex) ID abbreviation"

rm -f "$OUT"
git status --short -- r p
exit $bad
