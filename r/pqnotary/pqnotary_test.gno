package pqnotary

import (
	"strings"
	"testing"

	"gno.land/p/nt/uassert/v0"
	"gno.land/r/slhgno/pqid"
)

const (
	erin    = address("g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d")
	mallory = address("g1d4skcmr0wfu47h6lta047h6lta047h6lz9cwc9")
	dl      = int64(1000)
	note0   = "draft | v1 *final* <b>x</b> [l](https://e.x)"
)

var (
	h1 = strings.Repeat("ab", 32)
	h2 = strings.Repeat("cd", 32)
)

func TestAttest(cur realm, t *testing.T) {
	testing.SetHeight(100)
	param, k1 := keyOf(t, "k1")
	_, k4 := keyOf(t, "k4")
	e, sa := string(erin), fxKeys["k4"].id
	testing.SetRealm(testing.NewUserRealm(erin))
	pqid.Bind(cross(cur), param, k1, dl, sigOf(t, "erin_bind"))
	testing.SetRealm(testing.NewUserRealm(mallory))
	pqid.Register(cross(cur), param, k4, dl, sigOf(t, "k4_register"))

	expectDigest(t, DigestAttest(e, h1, note0, dl), "erin_a0")
	a0 := sigOf(t, "erin_a0")

	// Field checks run before any signature work.
	uassert.AbortsContains(t, cur, "64 lower-case hex", func() { Attest(cross(cur), e, strings.ToUpper(h1), note0, dl, a0) })
	uassert.AbortsContains(t, cur, "64 lower-case hex", func() { Attest(cross(cur), e, h1[:62], note0, dl, a0) })
	uassert.AbortsContains(t, cur, "at most 140 bytes", func() { Attest(cross(cur), e, h1, strings.Repeat("x", 141), dl, a0) })
	uassert.AbortsContains(t, cur, "valid UTF-8", func() { Attest(cross(cur), e, h1, "\xff", dl, a0) })
	uassert.AbortsContains(t, cur, "control characters", func() { Attest(cross(cur), e, h1, "a\nb", dl, a0) })

	// The signature covers the hash, the note, the identity and the deadline.
	uassert.AbortsContains(t, cur, "invalid signature", func() { Attest(cross(cur), e, h2, note0, dl, a0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Attest(cross(cur), e, h1, note0+".", dl, a0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Attest(cross(cur), sa, h1, note0, dl, a0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Attest(cross(cur), e, h1, note0, dl-1, a0) })

	// Anyone (here mallory) submits erin's attestation.
	Attest(cross(cur), e, h1, note0, dl, a0)
	uassert.AbortsContains(t, cur, "invalid signature", func() { Attest(cross(cur), e, h1, note0, dl, a0) }) // replay
	Attest(cross(cur), sa, h1, "seen", dl, sigOf(t, "k4_a0"))
	testing.SetHeight(101)
	Attest(cross(cur), e, h2, "", dl, sigOf(t, "erin_a1"))

	// Each attestation keeps the nonce, epoch and deadline pqid verified,
	// so the signed bytes can be rebuilt from the chain.
	expectDigest(t, AttestationMessage(0), "erin_a0")
	expectDigest(t, AttestationMessage(1), "k4_a0")
	expectDigest(t, AttestationMessage(2), "erin_a1")
	uassert.PanicsContains(t, cur, "no attestation 3", func() { AttestationMessage(3) })

	doc := Render("hash/" + h1)
	uassert.Equal(t, 2, strings.Count(doc, "\n| 100 |"))
	for _, s := range []string{"[" + pqid.ShortID(sa) + "](/r/slhgno/pqnotary:id/" + sa + ")", pqid.KeyID(k1), pqid.KeyID(k4), `draft \| v1 \*final\* \<b\>x\</b\> \[l\]\(https://e\.x\)`} {
		uassert.True(t, strings.Contains(doc, s), "document page lacks "+s)
	}
	// The note's markdown and HTML are neutralised.
	for _, s := range []string{"<b>", "*final*", "](https://e.x)"} {
		uassert.False(t, strings.Contains(doc, s), "note rendered raw: "+s)
	}
	byErin := Render("id/" + e)
	uassert.True(t, strings.Contains(byErin, "pqid status: active"))
	uassert.Equal(t, 2, strings.Count(byErin, "](/r/slhgno/pqnotary:hash/"))
	uassert.True(t, strings.Index(byErin, h2[:16]) < strings.Index(byErin, h1[:16]), "newest first")
	uassert.Equal(t, 3, strings.Count(Render(""), "](/r/slhgno/pqnotary:hash/"))
	uassert.True(t, strings.Contains(Render("hash/"+strings.Repeat("0", 64)), "No attestations"))
	uassert.False(t, strings.Contains(Render("id/<b>"), "<b>"), "Render echoed its path")
	uassert.False(t, strings.Contains(Render("hash/[x](https://evil)"), "evil"), "Render echoed its path")

	// A rotation later does not change what the record says signed it.
	uassert.True(t, strings.Contains(Render("id/"+sa), pqid.KeyID(k4)))
}

// TestPages fills one document with 25 synthetic attestations.
func TestPages(t *testing.T) {
	h := strings.Repeat("ef", 32)
	for i := 0; i < 25; i++ {
		a := &attestation{id: "pq1" + strings.Repeat("0", 40), key: "k", height: 7, hash: h, note: "n"}
		seq := seqKey(all.Size())
		all.Set(seq, a)
		index(byHash, h, seq, a)
	}
	uassert.Equal(t, pageSize, strings.Count(Render("hash/"+h), "\n| 7 |"))
	uassert.Equal(t, 5, strings.Count(Render("hash/"+h+"?page=2"), "\n| 7 |"))
	uassert.Equal(t, pageSize, strings.Count(Render("hash/"+h+"?size=99"), "\n| 7 |"))
}
