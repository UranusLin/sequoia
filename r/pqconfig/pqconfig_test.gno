package pqconfig

import (
	"strings"
	"testing"

	"gno.land/p/nt/uassert/v0"
	"gno.land/p/slhgno/pqadmin"
	"gno.land/r/slhgno/pqid"
)

const (
	erin    = address("g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d")
	mallory = address("g1d4skcmr0wfu47h6lta047h6lta047h6lz9cwc9")
	appX    = "gno.land/r/slhgno/appx"
	dl      = int64(1000)
	newMsg  = "new *admin* <b>x</b> | [l](https://e.x)"
)

// ops is a second admin role in this realm, used only by the tests, held by
// the same identity as the "config" role. Its methods run here exactly as
// the realm's own, so pqid sees this realm as the caller for both.
var ops *pqadmin.Admin

func initOps(cur realm, id string) { ops = pqadmin.New("operator", id, pqid.KeyStateOf) }

func offerOps(cur realm, newID string, deadline int64, sig []byte) {
	ops.Offer(auth(cur), pqid.KeyStateOf, newID, deadline, sig)
}

func acceptOps(cur realm, deadline int64, sig []byte) {
	ops.Accept(auth(cur), pqid.KeyStateOf, deadline, sig)
}

// TestInit: before Init there is no admin; only the deploying account may
// call Init, directly, once, with an active identity.
func TestInit(cur realm, t *testing.T) {
	testing.SetHeight(100)
	param, k1 := keyOf(t, "k1")
	e := string(erin)

	// Under gno test init() sees no deployer, so nobody may call Init.
	uassert.Equal(t, address(""), Deployer())
	testing.SetRealm(testing.NewUserRealm(erin))
	uassert.AbortsContains(t, cur, "only the deploying account", func() { Init(cross(cur), e) })

	id, pending := Admin()
	uassert.Equal(t, "", id+pending)
	uassert.True(t, strings.Contains(Render(""), "Not initialised"))
	uassert.AbortsContains(t, cur, "not initialised", func() { SetMessage(cross(cur), "x", dl, nil) })
	uassert.AbortsContains(t, cur, "not initialised", func() { OfferAdmin(cross(cur), e, dl, nil) })
	uassert.AbortsContains(t, cur, "not initialised", func() { CancelOffer(cross(cur), dl, nil) })
	uassert.AbortsContains(t, cur, "not initialised", func() { AcceptAdmin(cross(cur), dl, nil) })
	uassert.PanicsContains(t, cur, "not initialised", func() { DigestSetMessage("x", dl) })

	// As on a chain, where init() records the deploying account.
	deployer = erin
	uassert.AbortsContains(t, cur, "is not an active pqid identity", func() { Init(cross(cur), e) }) // not bound yet
	uassert.AbortsContains(t, cur, "is not an active pqid identity", func() { Init(cross(cur), "<b>x</b>") })
	pqid.Bind(cross(cur), param, k1, dl, sigOf(t, "erin_bind"))
	// erin's identity is active now, so these fail only on the caller.
	testing.SetRealm(testing.NewUserRealm(mallory))
	uassert.AbortsContains(t, cur, "only the deploying account", func() { Init(cross(cur), e) })
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "only the deploying account", func() { Init(cross(cur), e) })
	testing.SetRealm(testing.NewUserRealm(erin))
	Init(cross(cur), e)
	uassert.AbortsContains(t, cur, "already initialised", func() { Init(cross(cur), string(mallory)) })
	id, _ = Admin()
	uassert.Equal(t, e, id)
}

// TestAdminThroughP shows that pqid.Authorize, called through the closure
// that p/pqadmin receives, sees this realm as its caller: a signature made
// for this realm is accepted, and the same request signed for the /p/
// package path or for another realm is refused. It checks that a signature
// for one role cannot be used for another role held by the same identity,
// cancels an offer, and hands the admin role from erin's address-bound
// identity to k4's standalone identity. Runs after TestInit.
func TestAdminThroughP(cur realm, t *testing.T) {
	testing.SetHeight(100)
	param, _ := keyOf(t, "k1")
	_, k4 := keyOf(t, "k4")
	e, sa := string(erin), fxKeys["k4"].id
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
	for _, bad := range []string{"a\nb", "a\x00b", "\xff", strings.Repeat("x", MaxMessage+1)} {
		uassert.AbortsContains(t, cur, "one line of UTF-8", func() { SetMessage(cross(cur), bad, dl, sigOf(t, "erin_set0")) })
	}

	// Submitted through another realm (a relayer contract), the caller pqid
	// sees is still this realm, because the closure was built here.
	testing.SetRealm(testing.NewCodeRealm(appX))
	SetMessage(cross(cur), "hello pq", dl, sigOf(t, "erin_set0"))
	uassert.Equal(t, "hello pq", Message())
	uassert.Equal(t, uint64(1), pqid.RealmNonceOf(e, selfPath))
	uassert.Equal(t, uint64(0), pqid.RealmNonceOf(e, appX))

	// Roles: erin also holds "operator" here. At the same nonce, the offer
	// signed for one role is refused by the other, in both directions.
	testing.SetRealm(testing.NewUserRealm(mallory))
	initOps(cross(cur), e)
	uassert.AbortsContains(t, cur, "invalid signature", func() { OfferAdmin(cross(cur), sa, dl, sigOf(t, "erin_offer1_ops")) })
	uassert.AbortsContains(t, cur, "invalid signature", func() { offerOps(cross(cur), sa, dl, sigOf(t, "erin_offer1")) })
	offerOps(cross(cur), sa, dl, sigOf(t, "erin_offer1_ops"))
	uassert.Equal(t, sa, ops.Pending())
	_, pending := Admin()
	uassert.Equal(t, "", pending) // the config role has no offer

	// Handover: only the admin can offer, only to an active identity; only
	// the offered identity can accept, naming the admin it takes over from.
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		OfferAdmin(cross(cur), sa, dl, sigOf(t, "k4_offer0")) // k4 is not admin yet
	})
	uassert.AbortsContains(t, cur, "is not an active pqid identity", func() { OfferAdmin(cross(cur), string(mallory), dl, sigOf(t, "erin_offer2")) })
	uassert.AbortsContains(t, cur, "is not an active pqid identity", func() { OfferAdmin(cross(cur), "pq1x", dl, sigOf(t, "erin_offer2")) })
	uassert.AbortsContains(t, cur, "no pending offer", func() { AcceptAdmin(cross(cur), dl, sigOf(t, "k4_accept0")) })
	uassert.AbortsContains(t, cur, "no pending offer", func() { CancelOffer(cross(cur), dl, sigOf(t, "erin_cancel3")) })
	uassert.AbortsContains(t, cur, "another identity", func() { OfferAdmin(cross(cur), e, dl, sigOf(t, "erin_offer2")) })
	expectDigest(t, DigestOfferAdmin(sa, dl), "erin_offer2")
	OfferAdmin(cross(cur), sa, dl, sigOf(t, "erin_offer2"))
	id, pending := Admin()
	uassert.Equal(t, e, id)
	uassert.Equal(t, sa, pending)

	// Cancel: only the admin's signature; then nothing can be accepted.
	expectDigest(t, DigestCancelOffer(dl), "erin_cancel3")
	uassert.AbortsContains(t, cur, "invalid signature", func() { CancelOffer(cross(cur), dl, sigOf(t, "k4_cancel0")) })
	CancelOffer(cross(cur), dl, sigOf(t, "erin_cancel3"))
	_, pending = Admin()
	uassert.Equal(t, "", pending)
	uassert.AbortsContains(t, cur, "no pending offer", func() { AcceptAdmin(cross(cur), dl, sigOf(t, "k4_accept0")) })
	uassert.PanicsContains(t, cur, "no pending offer", func() { DigestCancelOffer(dl) })

	OfferAdmin(cross(cur), sa, dl, sigOf(t, "erin_offer4"))
	expectDigest(t, DigestAcceptAdmin(dl), "k4_accept0")
	// k4's acceptance signed for offer 1 (cancelled) does not complete offer
	// 2, although k4's nonce here has not moved.
	uassert.Equal(t, uint64(0), pqid.RealmNonceOf(sa, selfPath))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		AcceptAdmin(cross(cur), dl, sigOf(t, "k4_accept0_offer1"))
	})
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		AcceptAdmin(cross(cur), dl, sigOf(t, "k4_accept0_ops")) // k4's acceptance of the operator role
	})
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		AcceptAdmin(cross(cur), dl, sigOf(t, "k4_accept0_from_frank"))
	})
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		AcceptAdmin(cross(cur), dl, sigOf(t, "erin_set5")) // the old admin cannot accept for k4
	})
	uassert.AbortsContains(t, cur, "invalid signature", func() { acceptOps(cross(cur), dl, sigOf(t, "k4_accept0")) })
	AcceptAdmin(cross(cur), dl, sigOf(t, "k4_accept0"))
	id, pending = Admin()
	uassert.Equal(t, sa, id)
	uassert.Equal(t, "", pending)
	uassert.Equal(t, e, ops.ID()) // the other role did not move

	// The old admin is out; the new one is in.
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		SetMessage(cross(cur), "old admin", dl, sigOf(t, "erin_set5"))
	})
	SetMessage(cross(cur), newMsg, dl, sigOf(t, "k4_set1"))
	uassert.Equal(t, newMsg, Message())

	// Render escapes everything, including what the admin set.
	page := Render("")
	uassert.True(t, strings.Contains(page, "| admin (full ID) | "+sa+" |"), "admin row")
	uassert.True(t, strings.Contains(page, "| pending admin (full ID) | none |"), "pending row")
	uassert.True(t, strings.Contains(page, `| message | new \*admin\* \<b\>x\</b\> \| \[l\]\(https://e\.x\) |`), "message row")
	for _, raw := range []string{"<b>", "*admin*", "](https://e.x)", "| [l]"} {
		uassert.False(t, strings.Contains(page, raw), "rendered raw: "+raw)
	}
}

// TestOfferBoundToKey: an offer is bound to the key that signed it. After
// the offering admin rotates or revokes, the offered identity's acceptance,
// otherwise valid, is refused; so is one after the offer expired. This is
// the stolen-key case: whoever signed an offer with the admin's key cannot
// have it accepted after the owner rotated that key away. Runs after
// TestAdminThroughP (k4 is the admin).
func TestOfferBoundToKey(cur realm, t *testing.T) {
	testing.SetHeight(100)
	param, k5 := keyOf(t, "k5")
	e, sa := string(erin), fxKeys["k4"].id
	testing.SetRealm(testing.NewUserRealm(mallory))

	// Offer 3, signed by k4 at epoch 0. Then k4 rotates to k5.
	OfferAdmin(cross(cur), e, dl, sigOf(t, "k4_offer2_erin"))
	to, seq, by, epoch, _, expires, status := PendingOffer()
	uassert.Equal(t, e, to)
	uassert.Equal(t, uint64(3), seq)
	uassert.Equal(t, sa, by)
	uassert.Equal(t, uint64(0), epoch)
	uassert.Equal(t, int64(100+pqadmin.OfferWindow), expires)
	uassert.Equal(t, "", status)
	expectDigest(t, DigestAcceptAdmin(dl), "erin_accept5_offer3")
	pqid.Rotate(cross(cur), sa, param, k5, dl, sigOf(t, "k4_rotate"), sigOf(t, "k4_rotate_new"))
	uassert.AbortsContains(t, cur, "has rotated its key since the offer; the offer is void", func() {
		AcceptAdmin(cross(cur), dl, sigOf(t, "erin_accept5_offer3"))
	})
	uassert.PanicsContains(t, cur, "the offer is void", func() { DigestAcceptAdmin(dl) })
	uassert.True(t, strings.Contains(Render(""), "cannot be accepted: the offering admin"), "void offer shown")
	uassert.Equal(t, sa, mustAdmin().ID())

	// Offer 4, signed with k5; refused once it has expired.
	OfferAdmin(cross(cur), e, dl, sigOf(t, "k4_offer3_erin"))
	_, seq, _, epoch, _, _, _ = PendingOffer()
	uassert.Equal(t, uint64(4), seq)
	uassert.Equal(t, uint64(1), epoch)
	testing.SetHeight(100 + pqadmin.OfferWindow + 1)
	uassert.AbortsContains(t, cur, "the offer expired at height 28900", func() {
		AcceptAdmin(cross(cur), 100+pqadmin.OfferWindow+50, sigOf(t, "erin_accept5_offer4"))
	})
	testing.SetHeight(100)

	// Offer 5; then k4 revokes its identity: refused.
	OfferAdmin(cross(cur), e, dl, sigOf(t, "k4_offer4_erin"))
	expectDigest(t, DigestAcceptAdmin(dl), "erin_accept5_offer5")
	pqid.Revoke(cross(cur), sa, dl, sigOf(t, "k4_revoke"))
	uassert.AbortsContains(t, cur, "is no longer active; the offer is void", func() {
		AcceptAdmin(cross(cur), dl, sigOf(t, "erin_accept5_offer5"))
	})
	uassert.Equal(t, sa, mustAdmin().ID())
	uassert.Equal(t, uint64(5), pqid.RealmNonceOf(e, selfPath)) // erin's nonce never moved
}
