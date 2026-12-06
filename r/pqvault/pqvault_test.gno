package pqvault

import (
	"chain"
	"chain/banker"
	"encoding/base64"
	"strings"
	"testing"

	"gno.land/p/nt/uassert/v0"
	"gno.land/r/slhgno/pqid"
)

// Fixture types filled by fixtures_test.gno (tools/fixturegen).
type fxKey struct {
	param string
	pk    string
}

type fxSig struct {
	key string
	msg string
	sig string
}

// testutils.TestAddress(name); tools/fixturegen uses the same addresses.
const (
	erin      = address("g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d")
	frank     = address("g1veexzmntta047h6lta047h6lta047h6lthxxu5")
	recipient = address("g1wfjkx6tsd9jkuazlta047h6lta047h6lu0zqma")
	mallory   = address("g1d4skcmr0wfu47h6lta047h6lta047h6lz9cwc9")
	vaultPath = "gno.land/r/slhgno/pqvault"
)

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("fixture is not base64: %v", err)
	}
	return b
}

func sigOf(t *testing.T, name string) []byte {
	t.Helper()
	f, ok := fxSigs[name]
	if !ok {
		t.Fatalf("no fixture %q", name)
	}
	return unb64(t, f.sig)
}

func ugnot(addr address) int64 {
	return banker.NewReadonlyBanker().GetCoins(addr).AmountOf("ugnot")
}

func TestVault(cur realm, t *testing.T) {
	k1, k2 := unb64(t, fxKeys["k1"].pk), unb64(t, fxKeys["k2"].pk)
	param := fxKeys["k1"].param
	vaultAddr := chain.PackageAddress(vaultPath)
	uassert.Equal(t, vaultPath, selfPath)
	coins := chain.Coins{chain.NewCoin("ugnot", 1000)}

	// Deposit needs an active pqid key, a direct user call and ugnot only.
	testing.SetRealm(testing.NewUserRealm(erin))
	testing.SetOriginSend(coins)
	uassert.AbortsContains(t, cur, "no active post-quantum key", func() { Deposit(cross(cur)) })

	pqid.Bind(cross(cur), param, k1, sigOf(t, "erin_bind"))
	uassert.True(t, pqid.IsActive(erin))

	testing.SetRealm(testing.NewCodeRealm("gno.land/r/slhgno/appx"))
	uassert.AbortsContains(t, cur, "direct user call", func() { Deposit(cross(cur)) })
	testing.SetRealm(testing.NewUserRealm(erin))
	testing.SetOriginSend(chain.Coins{chain.NewCoin("uatom", 1000)})
	uassert.AbortsContains(t, cur, "positive amount of ugnot", func() { Deposit(cross(cur)) })
	testing.SetOriginSend(chain.Coins{chain.NewCoin("ugnot", 5), chain.NewCoin("uatom", 5)})
	uassert.AbortsContains(t, cur, "positive amount of ugnot", func() { Deposit(cross(cur)) })
	testing.SetOriginSend(nil)
	uassert.AbortsContains(t, cur, "positive amount of ugnot", func() { Deposit(cross(cur)) })

	// gno test does not move the -send coins, so issue them to the vault.
	testing.IssueCoins(vaultAddr, coins)
	testing.SetOriginSend(coins)
	Deposit(cross(cur))
	uassert.Equal(t, int64(1000), BalanceOf(erin))

	// A second owner, so the vault holds more than erin's balance.
	frankCoins := chain.Coins{chain.NewCoin("ugnot", 2000)}
	testing.SetRealm(testing.NewUserRealm(frank))
	pqid.Bind(cross(cur), param, unb64(t, fxKeys["k3"].pk), sigOf(t, "frank_bind"))
	testing.IssueCoins(vaultAddr, frankCoins)
	testing.SetOriginSend(frankCoins)
	Deposit(cross(cur))
	uassert.Equal(t, int64(2000), BalanceOf(frank))
	uassert.Equal(t, int64(3000), ugnot(vaultAddr))
	testing.SetOriginSend(nil)

	// The digest helper returns what the generator signed for this realm.
	if got, want := DigestWithdraw(erin, recipient, 300), fxSigs["erin_withdraw_0"].msg; got != want {
		t.Fatalf("DigestWithdraw differs from the fixture message")
	}
	w0 := sigOf(t, "erin_withdraw_0")

	// The account key alone cannot withdraw: erin herself, without a valid
	// post-quantum signature, is refused.
	testing.SetRealm(testing.NewUserRealm(erin))
	uassert.AbortsContains(t, cur, "signature length", func() { Withdraw(cross(cur), erin, erin, 300, nil) })
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Withdraw(cross(cur), erin, erin, 300, make([]byte, 7856))
	})
	// The signature covers recipient and amount.
	uassert.AbortsContains(t, cur, "invalid signature", func() { Withdraw(cross(cur), erin, erin, 300, w0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Withdraw(cross(cur), erin, recipient, 299, w0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Withdraw(cross(cur), erin, mallory, 300, w0) })
	// Argument checks run before any signature work.
	uassert.AbortsContains(t, cur, "amount must be positive", func() { Withdraw(cross(cur), erin, recipient, 0, w0) })
	uassert.AbortsContains(t, cur, "amount must be positive", func() { Withdraw(cross(cur), erin, recipient, -300, w0) })
	uassert.AbortsContains(t, cur, "exceeds the balance", func() { Withdraw(cross(cur), erin, recipient, 1001, w0) })
	// Balances are per owner: erin cannot reach frank's coins.
	uassert.AbortsContains(t, cur, "exceeds the balance", func() { Withdraw(cross(cur), erin, recipient, 2500, w0) })
	uassert.AbortsContains(t, cur, "exceeds the balance", func() { Withdraw(cross(cur), mallory, recipient, 1, w0) })
	uassert.AbortsContains(t, cur, "invalid recipient", func() { Withdraw(cross(cur), erin, address("g1xyz"), 300, w0) })
	uassert.AbortsContains(t, cur, "invalid recipient", func() { Withdraw(cross(cur), erin, address(""), 300, w0) })
	uassert.AbortsContains(t, cur, "lower case", func() {
		Withdraw(cross(cur), erin, address(strings.ToUpper(string(recipient))), 300, w0)
	})
	uassert.AbortsContains(t, cur, "invalid owner", func() { Withdraw(cross(cur), address("bad"), recipient, 300, w0) })
	uassert.Equal(t, int64(1000), BalanceOf(erin))
	uassert.Equal(t, int64(0), ugnot(recipient))
	uassert.Equal(t, uint64(0), pqid.NonceOf(erin))

	// Anyone may submit a correctly signed withdrawal; coins move.
	testing.SetRealm(testing.NewUserRealm(mallory))
	Withdraw(cross(cur), erin, recipient, 300, w0)
	uassert.Equal(t, int64(300), ugnot(recipient))
	uassert.Equal(t, int64(2700), ugnot(vaultAddr))
	uassert.Equal(t, int64(700), BalanceOf(erin))
	uassert.Equal(t, uint64(1), pqid.NonceOf(erin))

	// Replay of the same withdrawal.
	uassert.AbortsContains(t, cur, "invalid signature", func() { Withdraw(cross(cur), erin, recipient, 300, w0) })
	// The withdrawal signature is bound to this realm: pqid refuses it when
	// another realm presents it (it would also fail on the nonce now).
	testing.SetRealm(testing.NewCodeRealm("gno.land/r/slhgno/appx"))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		pqid.Authorize(cross(cur), erin, "withdraw|"+string(recipient)+"|300ugnot", w0)
	})

	// Rotate erin's key with the current key; the old key stops working.
	testing.SetRealm(testing.NewUserRealm(erin))
	pqid.Rotate(cross(cur), erin, param, k2, sigOf(t, "erin_rotate_1"))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Withdraw(cross(cur), erin, recipient, 100, sigOf(t, "erin_withdraw_2_k1"))
	})
	Withdraw(cross(cur), erin, recipient, 100, sigOf(t, "erin_withdraw_2_k2"))
	uassert.Equal(t, int64(400), ugnot(recipient))
	uassert.Equal(t, int64(600), BalanceOf(erin))
	uassert.Equal(t, int64(2600), totalHeld)
	uassert.Equal(t, int64(2600), ugnot(vaultAddr))
	uassert.Equal(t, int64(2000), BalanceOf(frank))
	uassert.Equal(t, uint64(0), pqid.NonceOf(frank))

	home := Render("")
	for _, s := range []string{"## Balances", "## Recent activity", "| 600ugnot |", "2000ugnot", pqid.KeyID(k2), pqid.KeyID(k1)} {
		uassert.True(t, strings.Contains(home, s), "home page lacks "+s)
	}
	uassert.True(t, strings.Contains(Render(string(erin)), "| pqid nonce | 3 |"))
	uassert.True(t, strings.Contains(home, "[pqid](/r/slhgno/pqid)"))
	uassert.False(t, strings.Contains(Render("[x](https://example.com)"), "example.com"), "Render echoed its path")
	uassert.True(t, strings.Contains(home, "](/r/slhgno/pqvault:"+string(erin)+")"))
}
