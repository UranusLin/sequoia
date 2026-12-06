package pqcouncil

import (
	"strings"
	"testing"

	"gno.land/p/nt/uassert/v0"
	"gno.land/r/slhgno/pqid"
)

const (
	erin    = address("g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d")
	frank   = address("g1veexzmntta047h6lta047h6lta047h6lthxxu5")
	mallory = address("g1d4skcmr0wfu47h6lta047h6lta047h6lz9cwc9")
	dl      = int64(1000)
	text0   = "Adopt SLH-DSA | for the treasury *now*"
)

func TestCouncil(cur realm, t *testing.T) {
	testing.SetHeight(100)
	param, k1 := keyOf(t, "k1")
	_, k3 := keyOf(t, "k3")
	_, k4 := keyOf(t, "k4")
	e, f, sa := string(erin), string(frank), fxKeys["k4"].id
	testing.SetRealm(testing.NewUserRealm(erin))
	pqid.Bind(cross(cur), param, k1, dl, sigOf(t, "erin_bind"))
	testing.SetRealm(testing.NewUserRealm(frank))
	pqid.Bind(cross(cur), param, k3, dl, sigOf(t, "frank_bind"))
	testing.SetRealm(testing.NewUserRealm(mallory))
	pqid.Register(cross(cur), param, k4, dl, sigOf(t, "k4_register"))

	// Councils: members must be distinct active identities.
	uassert.AbortsContains(t, cur, "not an active pqid identity", func() { NewCouncil(cross(cur), e+","+string(mallory), 1) })
	uassert.AbortsContains(t, cur, "duplicate member", func() { NewCouncil(cross(cur), e+","+e, 1) })
	uassert.AbortsContains(t, cur, "threshold", func() { NewCouncil(cross(cur), e+","+f, 3) })
	uassert.AbortsContains(t, cur, "threshold", func() { NewCouncil(cross(cur), e+","+f, 0) })
	uassert.Equal(t, 0, NewCouncil(cross(cur), e+","+f+","+sa, 2))
	uassert.Equal(t, 1, NewCouncil(cross(cur), e+","+sa, 1))

	uassert.AbortsContains(t, cur, "no council", func() { Propose(cross(cur), 2, "x") })
	uassert.AbortsContains(t, cur, "without control characters", func() { Propose(cross(cur), 0, "a\nb") })
	uassert.AbortsContains(t, cur, "1 to 280 bytes", func() { Propose(cross(cur), 0, "") })
	uassert.Equal(t, 0, Propose(cross(cur), 0, text0))
	uassert.Equal(t, 1, Propose(cross(cur), 0, "Second resolution"))
	uassert.Equal(t, 2, Propose(cross(cur), 1, text0))

	expectDigest(t, DigestApprove(0, 0, e, dl), "erin_c0p0")
	a := sigOf(t, "erin_c0p0")
	// An approval cannot move to another proposal of the same council, or
	// to a proposal of another council with the same text.
	uassert.AbortsContains(t, cur, "invalid signature", func() { Approve(cross(cur), 0, 1, e, dl, a) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Approve(cross(cur), 1, 2, e, dl, a) })
	uassert.AbortsContains(t, cur, "no proposal 2 in council 0", func() { Approve(cross(cur), 0, 2, e, dl, a) })
	uassert.AbortsContains(t, cur, "not a member", func() { Approve(cross(cur), 0, 0, string(mallory), dl, a) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Approve(cross(cur), 0, 0, f, dl, a) }) // erin's for frank
	testing.SetHeight(dl + 1)
	uassert.AbortsContains(t, cur, "signature expired", func() { Approve(cross(cur), 0, 0, e, dl, a) })
	testing.SetHeight(100)

	// Anyone submits; one approval per call and per member.
	Approve(cross(cur), 0, 0, e, dl, a)
	uassert.AbortsContains(t, cur, "already approved", func() { Approve(cross(cur), 0, 0, e, dl, a) })
	uassert.True(t, strings.Contains(Render("0"), "1 of 2, open"))
	testing.SetHeight(105)
	Approve(cross(cur), 0, 0, sa, dl, sigOf(t, "k4_c0p0"))
	uassert.True(t, strings.Contains(Render("0"), "2 of 2, passed at height 105"))
	uassert.AbortsContains(t, cur, "already passed", func() { Approve(cross(cur), 0, 0, f, dl, sigOf(t, "frank_c0p0")) })

	// erin's later approvals, at her next nonces for this realm.
	Approve(cross(cur), 0, 1, e, dl, sigOf(t, "erin_c0p1"))
	uassert.True(t, strings.Contains(Render("1"), "1 of 2, open"))
	Approve(cross(cur), 1, 2, e, dl, sigOf(t, "erin_c1p2"))
	uassert.True(t, strings.Contains(Render("2"), "1 of 1, passed"))

	page := Render("0")
	for _, s := range []string{"| " + e + " | `" + pqid.KeyID(k1) + "` |", "| " + sa + " | `" + pqid.KeyID(k4) + "` |",
		"| " + f + " |  |", `Adopt SLH\-DSA | for the treasury \*now\*`} {
		uassert.True(t, strings.Contains(page, s), "proposal page lacks "+s)
	}
	home := Render("")
	uassert.True(t, strings.Index(home, "[2]") < strings.Index(home, "[0]"), "newest first")
	uassert.True(t, strings.Contains(home, `Adopt SLH\-DSA \| for the treasury \*now\*`))
	uassert.True(t, strings.Contains(Render("9"), "No such proposal"))
	uassert.True(t, strings.Contains(Render("x"), "No such proposal"))
}
