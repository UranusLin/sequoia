package pqcouncil

import (
	"strconv"
	"strings"
	"testing"

	"gno.land/p/nt/avl/v0"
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

	// Councils: anyone creates them; members must be distinct active
	// identities, at most MaxMembers, in a bounded argument.
	uassert.AbortsContains(t, cur, "not an active pqid identity", func() { NewCouncil(cross(cur), e+","+string(mallory), 1) })
	uassert.AbortsContains(t, cur, "duplicate member", func() { NewCouncil(cross(cur), e+","+e, 1) })
	uassert.AbortsContains(t, cur, "threshold", func() { NewCouncil(cross(cur), e+","+f, 3) })
	uassert.AbortsContains(t, cur, "threshold", func() { NewCouncil(cross(cur), e+","+f, 0) })
	uassert.AbortsContains(t, cur, "at most 20 comma-separated", func() {
		NewCouncil(cross(cur), strings.Repeat(sa+",", MaxMembers)+sa, 1) // too long before any lookup
	})
	uassert.AbortsContains(t, cur, "at most 20 members", func() { NewCouncil(cross(cur), strings.Repeat(",", MaxMembers), 1) })
	uassert.Equal(t, 0, NewCouncil(cross(cur), e+","+f+","+sa, 2))
	uassert.Equal(t, 1, NewCouncil(cross(cur), e+","+sa, 2))
	uassert.Equal(t, 2, NewCouncil(cross(cur), e+","+f, 1))

	// Created by mallory, the councils name identities that never agreed:
	// nobody is confirmed yet.
	uassert.False(t, IsConfirmed(0, e))
	c0 := Render("council/0")
	for _, s := range []string{"unconfirmed (0 of 3 members confirmed)", "Listing is not consent",
		"| [" + pqid.ShortID(sa) + "](/r/slhgno/pqid:" + sa + ") | active | no: listed, has not signed for this council |"} {
		uassert.True(t, strings.Contains(c0, s), "council page lacks "+s)
	}

	// Propose: only a member, only with its signature over this council and
	// this exact text; checked text and membership before any signature work.
	expectDigest(t, DigestPropose(0, e, text0, dl), "erin_propose_c0")
	p := sigOf(t, "erin_propose_c0")
	uassert.AbortsContains(t, cur, "no council", func() { Propose(cross(cur), 3, e, "x", dl, p) })
	uassert.AbortsContains(t, cur, "without control characters", func() { Propose(cross(cur), 0, e, "a\nb", dl, p) })
	uassert.AbortsContains(t, cur, "1 to 280 bytes", func() { Propose(cross(cur), 0, e, "", dl, p) })
	uassert.AbortsContains(t, cur, "1 to 280 bytes", func() { Propose(cross(cur), 0, e, strings.Repeat("x", 281), dl, p) })
	uassert.AbortsContains(t, cur, "not a member", func() { Propose(cross(cur), 0, string(mallory), text0, dl, p) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Propose(cross(cur), 0, e, text0, dl, make([]byte, 7856)) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Propose(cross(cur), 0, e, text0+".", dl, p) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Propose(cross(cur), 1, e, text0, dl, p) })  // signed for council 0
	uassert.AbortsContains(t, cur, "invalid signature", func() { Propose(cross(cur), 0, sa, text0, dl, p) }) // erin's for k4
	uassert.Equal(t, 0, proposals.Size())

	// Anyone submits. Proposing counts as erin's approval and confirms her.
	uassert.Equal(t, 0, Propose(cross(cur), 0, e, text0, dl, p))
	uassert.True(t, strings.Contains(Render("0"), "1 of 2, open"))
	uassert.True(t, IsConfirmed(0, e))
	uassert.False(t, IsConfirmed(1, e)) // confirmation is per council
	uassert.True(t, strings.Contains(Render("council/0"), "unconfirmed (1 of 3 members confirmed)"))
	uassert.AbortsContains(t, cur, "already approved", func() { Approve(cross(cur), 0, 0, e, dl, p) })

	expectDigest(t, DigestApprove(0, 0, sa, dl), "k4_c0p0")
	a := sigOf(t, "k4_c0p0")
	// An approval cannot move to another member or proposal.
	uassert.AbortsContains(t, cur, "no proposal 1 in council 0", func() { Approve(cross(cur), 0, 1, sa, dl, a) })
	uassert.AbortsContains(t, cur, "no proposal 0 in council 1", func() { Approve(cross(cur), 1, 0, sa, dl, a) })
	uassert.AbortsContains(t, cur, "not a member", func() { Approve(cross(cur), 0, 0, string(mallory), dl, a) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Approve(cross(cur), 0, 0, f, dl, a) }) // k4's for frank
	testing.SetHeight(dl + 1)
	uassert.AbortsContains(t, cur, "signature expired", func() { Approve(cross(cur), 0, 0, sa, dl, a) })
	testing.SetHeight(105)
	Approve(cross(cur), 0, 0, sa, dl, a)
	uassert.True(t, strings.Contains(Render("0"), "2 of 2, passed at height 105"))
	uassert.AbortsContains(t, cur, "already passed", func() { Approve(cross(cur), 0, 0, f, dl, sigOf(t, "frank_c0p0")) })

	// k4 proposes in council 0 (its next nonce here), so its own approval is
	// counted and a second one is refused before any signature work.
	expectDigest(t, DigestPropose(0, sa, "Second resolution", dl), "k4_propose_c0")
	uassert.Equal(t, 1, Propose(cross(cur), 0, sa, "Second resolution", dl, sigOf(t, "k4_propose_c0")))
	uassert.True(t, strings.Contains(Render("1"), "1 of 2, open"))
	uassert.AbortsContains(t, cur, "already approved", func() { Approve(cross(cur), 0, 1, sa, dl, a) })
	expectDigest(t, DigestApprove(0, 1, e, dl), "erin_c0p1")
	// erin's proposal signature for council 0 does not approve proposal 1.
	uassert.AbortsContains(t, cur, "invalid signature", func() { Approve(cross(cur), 0, 1, e, dl, p) })
	Approve(cross(cur), 0, 1, e, dl, sigOf(t, "erin_c0p1"))
	uassert.True(t, strings.Contains(Render("1"), "2 of 2, passed"))
	uassert.True(t, strings.Contains(Render("council/0"), "unconfirmed (2 of 3 members confirmed)"))

	// Council 1 (2 of 2): the same text as proposal 0, signed for council 1.
	uassert.Equal(t, 2, Propose(cross(cur), 1, e, text0, dl, sigOf(t, "erin_propose_c1")))
	uassert.True(t, strings.Contains(Render("2"), "unconfirmed (1 of 2 members confirmed)"))
	Approve(cross(cur), 1, 2, sa, dl, sigOf(t, "k4_c1p2"))
	uassert.True(t, strings.Contains(Render("2"), "2 of 2, passed"))
	uassert.True(t, strings.Contains(Render("council/1"), "Status: **confirmed**"))

	// frank's own valid signature does not let him propose to council 1,
	// where he is not a member.
	expectDigest(t, DigestPropose(1, f, "Solo resolution", dl), "frank_propose_c1")
	uassert.AbortsContains(t, cur, "not a member", func() {
		Propose(cross(cur), 1, f, "Solo resolution", dl, sigOf(t, "frank_propose_c1"))
	})
	// Council 2 has threshold 1: frank's proposal passes when it is made.
	testing.SetHeight(110)
	uassert.Equal(t, 3, Propose(cross(cur), 2, f, "Solo resolution", dl, sigOf(t, "frank_propose_c2")))
	uassert.True(t, strings.Contains(Render("3"), "1 of 1, passed at height 110"))
	uassert.AbortsContains(t, cur, "already passed", func() { Approve(cross(cur), 2, 3, f, dl, a) })
	uassert.AbortsContains(t, cur, "already passed", func() { Approve(cross(cur), 2, 3, e, dl, a) })
	uassert.True(t, strings.Contains(Render("council/2"), "unconfirmed (1 of 2 members confirmed)"))
	uassert.True(t, IsConfirmed(2, f))
	uassert.False(t, IsConfirmed(0, f)) // frank signed for council 2 only

	page := Render("0")
	for _, s := range []string{
		"| [" + pqid.ShortID(e) + "](/r/slhgno/pqid:" + e + ") | `" + pqid.KeyID(k1) + "` |",
		"| [" + pqid.ShortID(sa) + "](/r/slhgno/pqid:" + sa + ") | `" + pqid.KeyID(k4) + "` |",
		"| [" + pqid.ShortID(f) + "](/r/slhgno/pqid:" + f + ") |  |",
		"Proposed by [" + pqid.ShortID(e) + "]",
		`Adopt SLH\-DSA | for the treasury \*now\*`} {
		uassert.True(t, strings.Contains(page, s), "proposal page lacks "+s)
	}
	home := Render("")
	uassert.True(t, strings.Index(home, "[3]") < strings.Index(home, "[0]"), "newest first")
	uassert.True(t, strings.Contains(home, `Adopt SLH\-DSA \| for the treasury \*now\*`))
	uassert.True(t, strings.Contains(home, "Listing is not consent"))
	councilsPage := Render("councils")
	uassert.True(t, strings.Contains(councilsPage, "| [1](/r/slhgno/pqcouncil:council/1) | 2 | 2 | confirmed | 1 |"))
	uassert.True(t, strings.Contains(councilsPage, "| [0](/r/slhgno/pqcouncil:council/0) | 3 | 2 | unconfirmed (2 of 3 members confirmed) | 2 |"))
	for _, bad := range []string{"9", "x", "council/9", "council/x", "council/-1", "-1"} {
		uassert.False(t, strings.Contains(Render(bad), "Proposed by"), "rendered "+bad)
	}
	_ = k3
}

// TestPagination checks that proposals and councils are listed 20 per page.
func TestPagination(t *testing.T) {
	testing.SetHeight(200)
	n0 := councils.Size()
	for i := 0; i < 25; i++ {
		n := councils.Size()
		cl := &council{n: n, members: []string{"g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d"}, threshold: 1}
		cl.confirmed, cl.proposals = avl.NewTree(), avl.NewTree()
		councils.Set(seqKey(n), cl)
		pn := proposals.Size()
		pr := &proposal{n: pn, council: n, proposer: "g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d", text: "p" + strconv.Itoa(pn),
			approvals: avl.NewTree()}
		proposals.Set(seqKey(pn), pr)
		cl.proposals.Set(seqKey(pn), pr)
	}
	uassert.Equal(t, pageSize, strings.Count(Render(""), "\n| ["))
	uassert.Equal(t, pageSize, strings.Count(Render("councils"), "](/r/slhgno/pqcouncil:council/"))
	uassert.Equal(t, n0+25-pageSize, strings.Count(Render("councils?page=2"), "](/r/slhgno/pqcouncil:council/"))
	uassert.Equal(t, pageSize, strings.Count(Render("councils?size=1000"), "](/r/slhgno/pqcouncil:council/"))
}
