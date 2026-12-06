package pqvault

import (
	"chain/runtime"
	"strconv"
	"strings"

	"gno.land/r/slhgno/pqid"
)

// Render serves "" (overview) and "<address>" (one owner).
func Render(path string) string {
	if path != "" {
		return renderOwner(address(path))
	}
	var b strings.Builder
	b.WriteString("# pqvault: ugnot released only by a post-quantum signature\n\n")
	b.WriteString("Each owner's ugnot can leave only with a signature by the owner's current SLH-DSA key in ")
	b.WriteString("[pqid](" + strings.TrimPrefix(pqid.RealmPath(), runtime.ChainDomain()) + "), checked by `pqid.Authorize`. The account key alone cannot withdraw. Not audited.\n\n")

	b.WriteString("## Totals\n\n| | |\n|---|---|\n")
	b.WriteString("| held | " + amt(totalHeld) + " |\n")
	b.WriteString("| deposited (all time) | " + amt(totalDeposited) + " in " + strconv.Itoa(nDeposits) + " deposits |\n")
	b.WriteString("| withdrawn (all time) | " + amt(totalWithdrawn) + " in " + strconv.Itoa(nWithdrawals) + " withdrawals |\n")
	b.WriteString("| owners with a balance | " + strconv.Itoa(balances.Size()) + " |\n\n")

	b.WriteString("## Balances\n\n")
	if balances.Size() == 0 {
		b.WriteString("None.\n\n")
	} else {
		b.WriteString("| owner | balance | pqid status |\n|---|---|---|\n")
		balances.Iterate("", "", func(k string, v any) bool {
			b.WriteString("| [" + k + "](" + webPath(k) + ") | " + amt(v.(int64)) + " | " + pqid.Status(address(k)) + " |\n")
			return false
		})
		b.WriteString("\n")
	}

	b.WriteString("## Recent activity\n\n")
	writeHistory(&b, "")

	b.WriteString("## How to withdraw\n\n")
	b.WriteString("1. Query `DigestWithdraw(owner, to, amount)` with `vm/qeval`. It returns, in base64, the pqid message ")
	b.WriteString("for payload `withdraw|<to>|<amount>ugnot`, this realm as caller, and the owner's current nonce.\n")
	b.WriteString("2. Sign it with the owner's SLH-DSA key, context string `pqid/v1` (`tools/pqsign withdraw` does 1-3).\n")
	b.WriteString("3. Call `Withdraw(owner, to, amount, sig)` from any account, with `sig` base64-encoded.\n")
	return b.String()
}

func renderOwner(owner address) string {
	if !owner.IsValid() {
		return "# pqvault\n\nNot an address. Use `:<g1... address>`.\n" // the path is not echoed
	}
	var b strings.Builder
	b.WriteString("# pqvault: " + string(owner) + "\n\n")
	b.WriteString("| | |\n|---|---|\n")
	b.WriteString("| balance | " + amt(balanceOf(owner)) + " |\n")
	b.WriteString("| pqid status | " + pqid.Status(owner) + " |\n")
	b.WriteString("| pqid nonce | " + strconv.FormatUint(pqid.NonceOf(owner), 10) + " |\n\n")
	b.WriteString("## Recent activity\n\n")
	writeHistory(&b, owner)
	return b.String()
}

func writeHistory(b *strings.Builder, only address) {
	n := 0
	for i := len(history) - 1; i >= 0; i-- {
		e := history[i]
		if only != "" && e.owner != only {
			continue
		}
		if n == 0 {
			b.WriteString("| height | kind | owner | to | amount | authorised by key | nonce |\n|---|---|---|---|---|---|---|\n")
		}
		n++
		key, nonce := "-", "-"
		if e.kind == "withdraw" {
			key = "`" + e.key + "`"
			nonce = strconv.FormatUint(e.nonce, 10)
		}
		b.WriteString("| " + strconv.FormatInt(e.height, 10) + " | " + e.kind + " | " + string(e.owner) + " | " +
			string(e.to) + " | " + amt(e.amount) + " | " + key + " | " + nonce + " |\n")
	}
	if n == 0 {
		b.WriteString("None yet.\n")
	}
	b.WriteString("\n")
}

func amt(v int64) string { return strconv.FormatInt(v, 10) + denom }

// webPath returns the gnoweb link to this realm's page for one owner.
func webPath(addr string) string {
	return strings.TrimPrefix(selfPath, runtime.ChainDomain()) + ":" + addr
}
