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
	id    string // standalone ID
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

	dl = int64(1000) // deadline of the fixtures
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
	testing.SetHeight(100)
	k1, k2 := unb64(t, fxKeys["k1"].pk), unb64(t, fxKeys["k2"].pk)
	param := fxKeys["k1"].param
	vaultAddr := chain.PackageAddress(vaultPath)
	uassert.Equal(t, vaultPath, selfPath)
	uassert.Equal(t, vaultAddr, selfAddr)
	coins := chain.Coins{chain.NewCoin("ugnot", 1000)}
	e := string(erin)

	// Deposit needs an active pqid identity, a direct user call and ugnot only.
	testing.SetRealm(testing.NewUserRealm(erin))
	testing.SetOriginSend(coins)
	uassert.AbortsContains(t, cur, "not an active pqid identity", func() { Deposit(cross(cur), e) })
	uassert.AbortsContains(t, cur, "not an active pqid identity", func() { Deposit(cross(cur), "garbage") })

	pqid.Bind(cross(cur), param, k1, dl, sigOf(t, "erin_bind"))
	uassert.True(t, pqid.IsActive(e))

	testing.SetRealm(testing.NewCodeRealm("gno.land/r/slhgno/appx"))
	uassert.AbortsContains(t, cur, "direct user call", func() { Deposit(cross(cur), e) })
	testing.SetRealm(testing.NewUserRealm(erin))
	testing.SetOriginSend(chain.Coins{chain.NewCoin("uatom", 1000)})
	uassert.AbortsContains(t, cur, "positive amount of ugnot", func() { Deposit(cross(cur), e) })
	testing.SetOriginSend(chain.Coins{chain.NewCoin("ugnot", 5), chain.NewCoin("uatom", 5)})
	uassert.AbortsContains(t, cur, "positive amount of ugnot", func() { Deposit(cross(cur), e) })
	testing.SetOriginSend(nil)
	uassert.AbortsContains(t, cur, "positive amount of ugnot", func() { Deposit(cross(cur), e) })

	// gno test does not move the -send coins, so issue them to the vault.
	testing.IssueCoins(vaultAddr, coins)
	testing.SetOriginSend(coins)
	Deposit(cross(cur), e)
	uassert.Equal(t, int64(1000), BalanceOf(e))

	// A second owner, so the vault holds more than erin's balance.
	frankCoins := chain.Coins{chain.NewCoin("ugnot", 2000)}
	testing.SetRealm(testing.NewUserRealm(frank))
	pqid.Bind(cross(cur), param, unb64(t, fxKeys["k3"].pk), dl, sigOf(t, "frank_bind"))
	testing.IssueCoins(vaultAddr, frankCoins)
	testing.SetOriginSend(frankCoins)
	Deposit(cross(cur), string(frank))
	uassert.Equal(t, int64(2000), BalanceOf(string(frank)))
	uassert.Equal(t, int64(3000), ugnot(vaultAddr))
	testing.SetOriginSend(nil)

	// The digest helper returns what the generator signed for this realm.
	if got, want := DigestWithdraw(e, recipient, 300, dl), fxSigs["erin_w0"].msg; got != want {
		t.Fatalf("DigestWithdraw differs from the fixture message")
	}
	w0 := sigOf(t, "erin_w0")

	// The account key alone cannot withdraw: erin herself, without a valid
	// post-quantum signature, is refused.
	testing.SetRealm(testing.NewUserRealm(erin))
	uassert.AbortsContains(t, cur, "signature length", func() { Withdraw(cross(cur), e, erin, 300, dl, nil) })
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Withdraw(cross(cur), e, erin, 300, dl, make([]byte, 7856))
	})
	// The signature covers recipient, amount and deadline.
	uassert.AbortsContains(t, cur, "invalid signature", func() { Withdraw(cross(cur), e, erin, 300, dl, w0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Withdraw(cross(cur), e, recipient, 299, dl, w0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Withdraw(cross(cur), e, mallory, 300, dl, w0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Withdraw(cross(cur), e, recipient, 300, dl+1, w0) })
	// Argument checks run before any signature work.
	uassert.AbortsContains(t, cur, "amount must be positive", func() { Withdraw(cross(cur), e, recipient, 0, dl, w0) })
	uassert.AbortsContains(t, cur, "amount must be positive", func() { Withdraw(cross(cur), e, recipient, -300, dl, w0) })
	uassert.AbortsContains(t, cur, "exceeds the balance", func() { Withdraw(cross(cur), e, recipient, 1001, dl, w0) })
	// Balances are per identity: erin cannot reach frank's coins.
	uassert.AbortsContains(t, cur, "exceeds the balance", func() { Withdraw(cross(cur), e, recipient, 2500, dl, w0) })
	uassert.AbortsContains(t, cur, "exceeds the balance", func() { Withdraw(cross(cur), string(mallory), recipient, 1, dl, w0) })
	uassert.AbortsContains(t, cur, "invalid recipient", func() { Withdraw(cross(cur), e, address("g1xyz"), 300, dl, w0) })
	uassert.AbortsContains(t, cur, "invalid recipient", func() { Withdraw(cross(cur), e, address(""), 300, dl, w0) })
	uassert.AbortsContains(t, cur, "lower case", func() {
		Withdraw(cross(cur), e, address(strings.ToUpper(string(recipient))), 300, dl, w0)
	})
	// Withdrawing to the vault itself would leave the coins here while the
	// books say they left; refused, and the digest helper refuses it too.
	uassert.AbortsContains(t, cur, "vault's own address", func() { Withdraw(cross(cur), e, vaultAddr, 300, dl, w0) })
	uassert.PanicsContains(t, cur, "vault's own address", func() { DigestWithdraw(e, vaultAddr, 300, dl) })
	testing.SetHeight(dl + 1)
	uassert.AbortsContains(t, cur, "signature expired", func() { Withdraw(cross(cur), e, recipient, 300, dl, w0) })
	testing.SetHeight(100)
	uassert.Equal(t, int64(1000), BalanceOf(e))
	uassert.Equal(t, int64(0), ugnot(recipient))
	uassert.Equal(t, uint64(0), pqid.RealmNonceOf(e, vaultPath))

	// Anyone may submit a correctly signed withdrawal; coins move.
	testing.SetRealm(testing.NewUserRealm(mallory))
	Withdraw(cross(cur), e, recipient, 300, dl, w0)
	uassert.Equal(t, int64(300), ugnot(recipient))
	uassert.Equal(t, int64(2700), ugnot(vaultAddr))
	uassert.Equal(t, int64(700), BalanceOf(e))
	uassert.Equal(t, uint64(1), pqid.RealmNonceOf(e, vaultPath))

	// Replay of the same withdrawal.
	uassert.AbortsContains(t, cur, "invalid signature", func() { Withdraw(cross(cur), e, recipient, 300, dl, w0) })
	// The withdrawal signature is bound to this realm: pqid refuses it when
	// another realm presents it.
	testing.SetRealm(testing.NewCodeRealm("gno.land/r/slhgno/appx"))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		pqid.Authorize(cross(cur), e, dl, "withdraw|"+string(recipient)+"|300ugnot", w0)
	})

	// Rotate erin's key (both signatures); the old key stops working.
	testing.SetRealm(testing.NewUserRealm(erin))
	pqid.Rotate(cross(cur), e, param, k2, dl, sigOf(t, "erin_rotate"), sigOf(t, "erin_rotate_new"))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Withdraw(cross(cur), e, recipient, 100, dl, sigOf(t, "erin_w1_k1"))
	})
	Withdraw(cross(cur), e, recipient, 100, dl, sigOf(t, "erin_w1_k2"))
	uassert.Equal(t, int64(400), ugnot(recipient))
	uassert.Equal(t, int64(600), BalanceOf(e))
	uassert.Equal(t, int64(2600), totalHeld)
	uassert.Equal(t, int64(2600), ugnot(vaultAddr))
	uassert.Equal(t, int64(2000), BalanceOf(string(frank)))
	uassert.Equal(t, uint64(0), pqid.RealmNonceOf(string(frank), vaultPath))

	// A standalone identity, registered and funded by others, withdraws
	// with its own signature submitted by a third party.
	k4 := unb64(t, fxKeys["k4"].pk)
	sa := fxKeys["k4"].id
	testing.SetRealm(testing.NewUserRealm(mallory))
	uassert.Equal(t, sa, pqid.Register(cross(cur), param, k4, dl, sigOf(t, "k4_register")))
	testing.IssueCoins(vaultAddr, chain.Coins{chain.NewCoin("ugnot", 80)})
	testing.SetOriginSend(chain.Coins{chain.NewCoin("ugnot", 80)})
	Deposit(cross(cur), sa) // mallory funds it
	testing.SetOriginSend(nil)
	uassert.Equal(t, int64(80), BalanceOf(sa))
	testing.SetRealm(testing.NewUserRealm(frank))
	Withdraw(cross(cur), sa, recipient, 50, dl, sigOf(t, "k4_w0"))
	uassert.Equal(t, int64(30), BalanceOf(sa))
	uassert.Equal(t, int64(450), ugnot(recipient))

	home := Render("")
	for _, s := range []string{"## Balances", "## Recent activity", "| 600ugnot |", "2000ugnot", "| 30ugnot |",
		pqid.KeyID(k2), pqid.KeyID(k1), "leaves its balance", "not credited"} {
		uassert.True(t, strings.Contains(home, s),
			"home page lacks "+s)
	}
	uassert.True(t, strings.Contains(Render(e), "| next withdrawal nonce | 2 |"))
	uassert.True(t, strings.Contains(home, "[pqid](/r/slhgno/pqid)"))
	uassert.False(t, strings.Contains(Render("[x](https://example.com)"), "example.com"), "Render echoed its path")
	uassert.True(t, strings.Contains(home, "](/r/slhgno/pqvault:"+e+")"))
}

// TestRenderPages checks that the balance list is paginated.
func TestRenderPages(t *testing.T) {
	for i := 0; i < 25; i++ {
		balances.Set("pq1"+strings.Repeat("0", 38)+string("0123456789"[i/10])+string("0123456789"[i%10]), int64(1))
	}
	n := balances.Size() // 25, plus what TestVault left
	rows := func(page string) int { return strings.Count(page, "\n| [") }
	home := Render("")
	uassert.Equal(t, pageSize, rows(home))
	uassert.True(t, strings.Contains(home, "?page=2"))
	uassert.Equal(t, n-pageSize, rows(Render("?page=2")))
	uassert.Equal(t, pageSize, rows(Render("?size=1000")))
}
