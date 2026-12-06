// Package pqvault holds ugnot per owner address and releases it only with a
// post-quantum signature checked by gno.land/r/slhgno/pqid.
//
// Deposits are credited to the depositing address. A withdrawal names the
// owner, the recipient and the amount; anyone may submit it, but it goes
// through only if pqid.Authorize accepts a signature by the owner's current
// SLH-DSA key over exactly that recipient and amount. The owner's account
// key alone cannot move the funds.
package pqvault

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
	"strconv"

	"gno.land/p/nt/avl/v0"
	"gno.land/r/slhgno/pqid"
)

const denom = "ugnot"

const maxInt64 = int64(^uint64(0) >> 1)

var (
	selfPath string
	balances *avl.Tree // owner address -> int64 (ugnot)

	totalHeld, totalDeposited, totalWithdrawn int64
	nDeposits, nWithdrawals                   int
)

func init(cur realm) {
	selfPath = cur.PkgPath()
	balances = avl.NewTree()
}

// Deposit credits the ugnot sent with this call to the caller's balance. It
// must be a direct user call (maketx call -send), and the caller must already
// have an active key in pqid, otherwise the coins could never be withdrawn.
func Deposit(cur realm) {
	caller := cur.Previous()
	if !caller.IsUserCall() {
		panic("pqvault: Deposit must be a direct user call (maketx call -send)")
	}
	owner := caller.Address()
	if !pqid.IsActive(owner) {
		panic("pqvault: " + string(owner) + " has no active post-quantum key in pqid; Bind one first")
	}
	sent := unsafe.OriginSend()
	if len(sent) != 1 || sent[0].Denom != denom || sent[0].Amount <= 0 {
		panic("pqvault: send a positive amount of " + denom + " and nothing else")
	}
	amount := sent[0].Amount
	bal := balanceOf(owner)
	if bal > maxInt64-amount || totalHeld > maxInt64-amount || totalDeposited > maxInt64-amount {
		panic("pqvault: balance overflow")
	}
	balances.Set(string(owner), bal+amount)
	totalHeld += amount
	totalDeposited += amount
	nDeposits++
	logEntry("deposit", owner, owner, amount, "", 0)
	chain.Emit("PQDeposit", "owner", string(owner), "amount", strconv.FormatInt(amount, 10)+denom)
}

// Withdraw sends amount ugnot from owner's balance to the address to. sig is
// a signature by owner's current post-quantum key over the message returned
// by DigestWithdraw(owner, to, amount). Anyone may submit it.
func Withdraw(cur realm, owner address, to address, amount int64, sig []byte) {
	payload := withdrawPayload(owner, to, amount)
	bal := balanceOf(owner)
	if amount > bal {
		panic("pqvault: amount exceeds the balance of " + string(owner) + " (" + strconv.FormatInt(bal, 10) + denom + ")")
	}

	// Panics, and so aborts the whole transaction, unless the owner's
	// post-quantum key signed this payload for this realm at the current
	// nonce. On success the nonce is consumed.
	nonce, key := pqid.Authorize(cross(cur), owner, payload, sig)

	// Update state before moving coins.
	if bal == amount {
		balances.Remove(string(owner))
	} else {
		balances.Set(string(owner), bal-amount)
	}
	totalHeld -= amount
	totalWithdrawn += amount
	nWithdrawals++
	logEntry("withdraw", owner, to, amount, key, nonce)
	chain.Emit("PQWithdraw", "owner", string(owner), "to", string(to),
		"amount", strconv.FormatInt(amount, 10)+denom, "key", key, "nonce", strconv.FormatUint(nonce, 10))

	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), to, chain.Coins{chain.NewCoin(denom, amount)})
}

// DigestWithdraw returns, base64-encoded, the message the owner's
// post-quantum key must sign (context "pqid/v1") for
// Withdraw(owner, to, amount). It uses the owner's current pqid nonce.
func DigestWithdraw(owner address, to address, amount int64) string {
	return pqid.DigestAuthorize(selfPath, owner, withdrawPayload(owner, to, amount))
}

// BalanceOf returns the ugnot held for owner.
func BalanceOf(owner address) int64 { return balanceOf(owner) }

// withdrawPayload validates the arguments and returns the payload that is
// signed: "withdraw|<to>|<amount>ugnot". to is a canonical bech32 address and
// amount a decimal integer, neither of which can contain "|", and pqid
// length-prefixes the whole payload, so the encoding is unambiguous.
func withdrawPayload(owner, to address, amount int64) string {
	checkAddress("owner", owner)
	checkAddress("recipient", to)
	if amount <= 0 {
		panic("pqvault: amount must be positive")
	}
	return "withdraw|" + string(to) + "|" + strconv.FormatInt(amount, 10) + denom
}

func checkAddress(what string, addr address) {
	if !addr.IsValid() {
		panic("pqvault: invalid " + what + " address")
	}
	s := string(addr)
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			panic("pqvault: " + what + " address must be lower case")
		}
	}
}

func balanceOf(owner address) int64 {
	v, ok := balances.Get(string(owner)).(int64)
	if !ok {
		return 0
	}
	return v
}

// entry is one line of the history shown by Render.
type entry struct {
	height int64
	kind   string
	owner  address
	to     address
	amount int64
	key    string // pqid key ID that authorised a withdrawal
	nonce  uint64
}

const maxHistory = 30

var history []entry // oldest first

func logEntry(kind string, owner, to address, amount int64, key string, nonce uint64) {
	e := entry{height: runtime.ChainHeight(), kind: kind, owner: owner, to: to, amount: amount, key: key, nonce: nonce}
	if len(history) >= maxHistory {
		history = append(history[1:], e)
		return
	}
	history = append(history, e)
}
