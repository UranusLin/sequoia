package pqid

import (
	"chain/runtime"
	"strconv"
	"strings"
)

// event is one entry of the recent-activity log shown by Render.
type event struct {
	height int64
	action string
	addr   address
	caller string
	nonce  uint64
	key    string
}

const maxEvents = 30

var events []event // oldest first, at most maxEvents

func logEvent(action string, addr address, caller string, nonce uint64, key string) {
	e := event{height: runtime.ChainHeight(), action: action, addr: addr, caller: caller, nonce: nonce, key: key}
	if len(events) >= maxEvents {
		events = append(events[1:], e)
		return
	}
	events = append(events, e)
}

// Render serves "" (overview) and "<address>" (one address).
func Render(path string) string {
	if path != "" {
		return renderAddress(address(path))
	}
	var b strings.Builder
	b.WriteString("# pqid: post-quantum keys for Gno.land addresses\n\n")
	b.WriteString("An address binds an SLH-DSA (FIPS 205) public key once, with its account key. ")
	b.WriteString("After that only the post-quantum key can rotate or revoke it, or authorise an action ")
	b.WriteString("in a realm that calls `Authorize`. Not audited.\n\n")

	b.WriteString("## Totals\n\n")
	b.WriteString("| | |\n|---|---|\n")
	b.WriteString("| addresses ever bound | " + strconv.Itoa(nBound) + " |\n")
	b.WriteString("| active keys | " + strconv.Itoa(nActive) + " |\n")
	b.WriteString("| rotations | " + strconv.Itoa(nRotations) + " |\n")
	b.WriteString("| revocations | " + strconv.Itoa(nRevocations) + " |\n")
	b.WriteString("| authorizations | " + strconv.FormatUint(nAuthorizations, 10) + " |\n\n")

	b.WriteString("## Recent activity\n\n")
	writeEvents(&b, "")

	b.WriteString("## Signed message format\n\n")
	b.WriteString("Signature: SLH-DSA pure `slh_sign` with context string `" + Context + "`, parameter set ")
	b.WriteString("`" + ParamSHA2128s + "` (7,856-byte signatures) or `" + ParamSHA2128f + "` (17,088 bytes). ")
	b.WriteString("Message (`lp(x)` = 4-byte big-endian length, then x):\n\n")
	b.WriteString("    lp(chain ID) || lp(\"" + selfPath + "\") || lp(action) || lp(caller realm)\n")
	b.WriteString("    || lp(address) || u64be(nonce) || lp(payload)\n\n")
	b.WriteString("| action | caller realm | nonce | payload | signed by |\n|---|---|---|---|---|\n")
	b.WriteString("| `bind` | empty | 0 | lp(parameter set) \\|\\| public key | the new key |\n")
	b.WriteString("| `rotate` | empty | current | lp(new parameter set) \\|\\| new public key | the current key |\n")
	b.WriteString("| `revoke` | empty | current | empty | the current key |\n")
	b.WriteString("| `authorize` | path of the realm calling `Authorize` | current | chosen by that realm | the current key |\n\n")
	b.WriteString("Chain ID here: `" + runtime.ChainID() + "`. Do not build the message by hand: query ")
	b.WriteString("`DigestBind`, `DigestRotate`, `DigestRevoke` or `DigestAuthorize` with `vm/qeval`; ")
	b.WriteString("they return it in base64 with the current nonce.\n\n")

	b.WriteString("## API\n\n")
	b.WriteString("- `Bind(paramSet, pk, sig)`: direct user call only; binds the signer's address.\n")
	b.WriteString("- `Rotate(addr, newParamSet, newPk, sig)`, `Revoke(addr, sig)`: anyone may submit; only the current post-quantum key can sign.\n")
	b.WriteString("- `Authorize(addr, payload, sig) (nonce, keyID)`: for realms; panics on failure.\n")
	b.WriteString("- `Status`, `IsActive`, `KeyOf`, `NonceOf`: read-only.\n\n")
	b.WriteString("`pk` and `sig` are `[]byte` arguments, passed base64-encoded in `gnokey maketx call -args`.\n\n")

	b.WriteString("## Measured gas\n\n")
	b.WriteString(gasNotes)
	return b.String()
}

// gasNotes records measurements from local gnodev runs (Gno v1.8.1); see
// docs/e2e-gnodev.md in the source repository. They are not live values.
const gasNotes = `GAS USED reported by gnokey on a local gnodev chain (Gno v1.8.1), SLH-DSA-SHA2-128s keys.
The cost moves by a few million between keys and signatures, because WOTS+ chain lengths depend on the signed values.

| transaction | gas used |
|---|---|
| pqid.Bind (one verification) | about 46-51 M |
| pqid.Rotate (one verification) | about 48-52 M |
| pqvault.Withdraw (one pqid.Authorize) | about 52-57 M |
| pqvault.Deposit (no verification) | about 6 M |

An SLH-DSA-SHA2-128f verification costs about 110 M gas (gno test).
`

func renderAddress(addr address) string {
	if !addr.IsValid() {
		return "# pqid\n\nNot an address. Use `:<g1... address>`.\n" // the path is not echoed
	}
	var b strings.Builder
	b.WriteString("# pqid: " + string(addr) + "\n\n")
	rec, ok := records.Get(string(addr)).(*record)
	if !ok {
		b.WriteString("No post-quantum key has been bound to this address.\n")
		return b.String()
	}
	b.WriteString("| | |\n|---|---|\n")
	b.WriteString("| status | " + Status(addr) + " |\n")
	b.WriteString("| parameter set | " + rec.paramSet + " |\n")
	b.WriteString("| key ID | `" + KeyID(rec.pk) + "` |\n")
	b.WriteString("| public key (base64) | `" + encodeB64(rec.pk) + "` |\n")
	b.WriteString("| next nonce | " + strconv.FormatUint(rec.nonce, 10) + " |\n")
	b.WriteString("| bound at height | " + strconv.FormatInt(rec.boundAt, 10) + " |\n")
	b.WriteString("| last change at height | " + strconv.FormatInt(rec.updatedAt, 10) + " |\n")
	b.WriteString("| authorizations | " + strconv.FormatUint(rec.uses, 10) + " |\n")
	b.WriteString("| rotations | " + strconv.Itoa(rec.rotations) + " |\n\n")
	b.WriteString("## Recent activity\n\n")
	writeEvents(&b, addr)
	return b.String()
}

func writeEvents(b *strings.Builder, only address) {
	n := 0
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if only != "" && e.addr != only {
			continue
		}
		if n == 0 {
			b.WriteString("| height | action | address | realm | nonce | key ID |\n|---|---|---|---|---|---|\n")
		}
		n++
		realmCol := "-"
		if e.caller != "" {
			realmCol = "`" + e.caller + "`"
		}
		b.WriteString("| " + strconv.FormatInt(e.height, 10) + " | " + e.action + " | [" + string(e.addr) + "](" +
			webPath(string(e.addr)) + ") | " + realmCol + " | " + strconv.FormatUint(e.nonce, 10) + " | `" + e.key + "` |\n")
	}
	if n == 0 {
		b.WriteString("None yet.\n")
	}
	b.WriteString("\n")
}

// webPath returns the gnoweb link to this realm's page for one address,
// e.g. /r/slhgno/pqid:g1....
func webPath(addr string) string {
	return strings.TrimPrefix(selfPath, runtime.ChainDomain()) + ":" + addr
}
