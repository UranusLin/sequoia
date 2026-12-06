package pqconfig

import (
	"strings"
	"testing"

	"gno.land/p/nt/uassert/v0"
	"gno.land/r/slhgno/pqid"
)

const (
	erin    = address("g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d")
	mallory = address("g1d4skcmr0wfu47h6lta047h6lta047h6lz9cwc9")
	appX    = "gno.land/r/slhgno/appx"
	dl      = int64(1000)
)

// TestAdminThroughP shows that pqid.Authorize, called through the closure
// that p/pqadmin receives, sees this realm as its caller: a signature made
// for this realm is accepted, and the same request signed for the /p/
// package path or for another realm is refused. It then hands the admin
// role from erin's address-bound identity to k4's standalone identity.
func TestAdminThroughP(cur realm, t *testing.T) {
	testing.SetHeight(100)
	param, k1 := keyOf(t, "k1")
	_, k4 := keyOf(t, "k4")
	e, sa := string(erin), fxKeys["k4"].id
	uassert.Equal(t, FirstAdmin, e)
	testing.SetRealm(testing.NewUserRealm(erin))
	pqid.Bind(cross(cur), param, k1, dl, sigOf(t, "erin_bind"))
	testing.SetRealm(testing.NewUserRealm(mallory))
	pqid.Register(cross(cur), param, k4, dl, sigOf(t, "k4_register"))

	expectDigest(t, DigestSetMessage("hello pq", dl), "erin_set0")
	// erin's account alone cannot act; nor can signatures for other callers.
	testing.SetRealm(testing.NewUserRealm(erin))
	uassert.AbortsContains(t, cur, "invalid signature for "+selfPath, func() {
		SetMessage(cross(cur), "hello pq", dl, make([]byte, 7856))
	})
	for _, name := range []string{"erin_set0_for_p", "erin_set0_for_appx"} {
		uassert.AbortsContains(t, cur, "invalid signature for "+selfPath, func() {
			SetMessage(cross(cur), "hello pq", dl, sigOf(t, name))
		})
	}
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		SetMessage(cross(cur), "hello PQ", dl, sigOf(t, "erin_set0"))
	})
	uassert.AbortsContains(t, cur, "one line", func() { SetMessage(cross(cur), "a\nb", dl, sigOf(t, "erin_set0")) })

	// Submitted through another realm (a relayer contract), the caller pqid
	// sees is still this realm, because the closure was built here.
	testing.SetRealm(testing.NewCodeRealm(appX))
	SetMessage(cross(cur), "hello pq", dl, sigOf(t, "erin_set0"))
	uassert.Equal(t, "hello pq", Message())
	uassert.Equal(t, uint64(1), pqid.RealmNonceOf(e, selfPath))
	uassert.Equal(t, uint64(0), pqid.RealmNonceOf(e, appX))

	// Handover: only the admin can offer; only the offered identity can
	// accept, and its acceptance names the admin it takes over from.
	testing.SetRealm(testing.NewUserRealm(mallory))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		OfferAdmin(cross(cur), string(mallory), dl, sigOf(t, "k4_offer0")) // k4 is not admin yet
	})
	uassert.AbortsContains(t, cur, "no pending offer", func() { AcceptAdmin(cross(cur), dl, sigOf(t, "k4_accept0")) })
	uassert.AbortsContains(t, cur, "another identity", func() { OfferAdmin(cross(cur), e, dl, sigOf(t, "erin_offer1")) })
	expectDigest(t, DigestOfferAdmin(sa, dl), "erin_offer1")
	OfferAdmin(cross(cur), sa, dl, sigOf(t, "erin_offer1"))
	id, pending := Admin()
	uassert.Equal(t, e, id)
	uassert.Equal(t, sa, pending)
	expectDigest(t, DigestAcceptAdmin(dl), "k4_accept0")
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		AcceptAdmin(cross(cur), dl, sigOf(t, "k4_accept0_from_frank"))
	})
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		AcceptAdmin(cross(cur), dl, sigOf(t, "erin_set2")) // the old admin cannot accept for k4
	})
	AcceptAdmin(cross(cur), dl, sigOf(t, "k4_accept0"))
	id, pending = Admin()
	uassert.Equal(t, sa, id)
	uassert.Equal(t, "", pending)

	// The old admin is out; the new one is in.
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		SetMessage(cross(cur), "old admin", dl, sigOf(t, "erin_set2"))
	})
	SetMessage(cross(cur), "new admin", dl, sigOf(t, "k4_set1"))
	uassert.Equal(t, "new admin", Message())
	uassert.True(t, strings.Contains(Render(""), "| admin | `"+sa+"` |"))
}
