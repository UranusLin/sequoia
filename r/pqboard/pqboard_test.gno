package pqboard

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
	text0   = "# hi <script>x</script> **pq** | col"
)

func TestPost(cur realm, t *testing.T) {
	testing.SetHeight(100)
	param, k1 := keyOf(t, "k1")
	_, k4 := keyOf(t, "k4")
	e, sa := string(erin), fxKeys["k4"].id
	testing.SetRealm(testing.NewUserRealm(erin))
	pqid.Bind(cross(cur), param, k1, dl, sigOf(t, "erin_bind"))
	testing.SetRealm(testing.NewUserRealm(mallory))
	pqid.Register(cross(cur), param, k4, dl, sigOf(t, "k4_register"))

	expectDigest(t, DigestPost(e, text0, dl), "erin_p0")
	p0 := sigOf(t, "erin_p0")
	uassert.AbortsContains(t, cur, "1 to 280 bytes", func() { Post(cross(cur), e, "", dl, p0) })
	uassert.AbortsContains(t, cur, "1 to 280 bytes", func() { Post(cross(cur), e, strings.Repeat("x", 281), dl, p0) })
	uassert.AbortsContains(t, cur, "1 to 280 bytes", func() { Post(cross(cur), e, "\xc3", dl, p0) })
	uassert.AbortsContains(t, cur, "line breaks", func() { Post(cross(cur), e, "a\nb", dl, p0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Post(cross(cur), e, text0+" ", dl, p0) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { Post(cross(cur), sa, text0, dl, p0) })

	// mallory relays erin's post; erin never sends a transaction.
	Post(cross(cur), e, text0, dl, p0)
	uassert.Equal(t, int64(100+Cooldown), NextPostAt(e))
	uassert.AbortsContains(t, cur, "invalid signature", func() { Post(cross(cur), sa, text0, dl, p0) })

	// Cooldown: erin's next post, validly signed, is refused for Cooldown
	// blocks, before any signature work; the refusal consumes nothing.
	p1 := sigOf(t, "erin_p1")
	testing.SetHeight(100 + Cooldown - 1)
	uassert.AbortsContains(t, cur, "cooldown", func() { Post(cross(cur), e, "second", dl, p1) })
	uassert.AbortsContains(t, cur, "cooldown", func() { Post(cross(cur), e, "second", dl, p0) }) // even a replay
	uassert.Equal(t, uint64(1), pqid.RealmNonceOf(e, selfPath))
	// Another identity is not held back by erin's cooldown.
	Post(cross(cur), sa, "from a standalone identity", dl, sigOf(t, "k4_p0"))
	testing.SetHeight(100 + Cooldown)
	uassert.AbortsContains(t, cur, "invalid signature", func() { Post(cross(cur), e, text0, dl, p0) }) // replay
	Post(cross(cur), e, "second", dl, p1)

	// Each post keeps the nonce, epoch and deadline pqid verified, so the
	// signed bytes can be rebuilt from the chain: here they equal the
	// fixtures' messages, which the fixtures' signatures verify.
	uassert.Equal(t, 3, PostCount())
	expectDigest(t, PostMessage(0), "erin_p0")
	expectDigest(t, PostMessage(1), "k4_p0")
	expectDigest(t, PostMessage(2), "erin_p1")
	uassert.PanicsContains(t, cur, "no post 3", func() { PostMessage(3) })

	page := Render("")
	uassert.Equal(t, 3, strings.Count(page, "\n| 1"))
	uassert.True(t, strings.Contains(page, "| second | 2 |"), "post number column")
	uassert.True(t, strings.Index(page, "second") < strings.Index(page, "standalone"), "newest first")
	uassert.True(t, strings.Contains(page, `\# hi \<script\>x\</script\> \*\*pq\*\* \| col`), "text not escaped")
	for _, raw := range []string{"<script>", "**pq**", "\n# hi", "** | col"} {
		uassert.False(t, strings.Contains(page, raw), "text rendered raw: "+raw)
	}
	uassert.True(t, strings.Contains(page, pqid.KeyID(k4)))
	uassert.True(t, strings.Contains(page, "| ["+pqid.ShortID(sa)+"](/r/slhgno/pqid:"+sa+") |"), "abbreviated author")
}

// TestPages fills the board with synthetic posts.
func TestPages(t *testing.T) {
	n0 := posts.Size()
	for i := 0; i < 45; i++ {
		posts.Set(seqKey(posts.Size()), &post{id: "pq1x", key: "k", height: 7, text: "t"})
	}
	uassert.Equal(t, pageSize, strings.Count(Render(""), "\n| 7 |"))
	uassert.Equal(t, pageSize, strings.Count(Render("?size=500"), "\n| 7 |"))
	last := Render("?page=3")
	uassert.Equal(t, 45+n0-2*pageSize, strings.Count(last, "\n| 7 |")+strings.Count(last, "\n| 1"))
}
