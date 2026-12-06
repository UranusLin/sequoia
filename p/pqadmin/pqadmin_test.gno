package pqadmin

import (
	"testing"

	"gno.land/p/nt/uassert/v0"
)

// recorder is a fake AuthorizeFunc: it records who was asked to sign what,
// and refuses (panics) when refuse is set, as pqid.Authorize would.
type recorder struct {
	ids, payloads []string
	refuse        bool
}

func (r *recorder) auth(id string, deadline int64, payload string, sig []byte) (uint64, string) {
	if r.refuse {
		panic("refused")
	}
	r.ids = append(r.ids, id)
	r.payloads = append(r.payloads, payload)
	return 0, "key"
}

// active is a fake IsActiveFunc: everyone but "gone" and "" is active.
func active(id string) bool { return id != "gone" && id != "" }

func TestAdmin(cur realm, t *testing.T) {
	r := &recorder{}
	a := New("config", "alice", active)
	uassert.Equal(t, "config", a.Role())
	uassert.PanicsWithMessage(t, cur, `pqadmin: first admin "" is not an active pqid identity`, func() { New("config", "", active) })
	uassert.PanicsWithMessage(t, cur, `pqadmin: first admin "gone" is not an active pqid identity`, func() { New("config", "gone", active) })
	for _, bad := range []string{"", "a|b", "Config", "a b", "x\n", "abcdefghijklmnopqrstuvwxyz0123456"} {
		uassert.PanicsWithMessage(t, cur, "pqadmin: role must be 1 to 32 characters of a-z, 0-9 and -",
			func() { New(bad, "alice", active) }, "role "+bad)
	}
	New("abcdefghijklmnopqrstuvwxyz012345", "alice", active) // 32 characters

	uassert.Equal(t, "key", a.Authorize(r.auth, "set|x", 9, nil))
	uassert.PanicsWithMessage(t, cur, "pqadmin: no pending offer", func() { a.Accept(r.auth, 9, nil) })
	uassert.PanicsWithMessage(t, cur, "pqadmin: no pending offer", func() { a.CancelOffer(r.auth, 9, nil) })
	uassert.PanicsWithMessage(t, cur, "pqadmin: offer the role to another identity", func() { a.Offer(r.auth, active, "alice", 9, nil) })
	uassert.PanicsWithMessage(t, cur, `pqadmin: "gone" is not an active pqid identity`, func() { a.Offer(r.auth, active, "gone", 9, nil) })

	// A refused signature changes nothing.
	r.refuse = true
	uassert.PanicsWithMessage(t, cur, "refused", func() { a.Offer(r.auth, active, "bob", 9, nil) })
	uassert.Equal(t, "", a.Pending())
	r.refuse = false

	a.Offer(r.auth, active, "bob", 9, nil)
	r.refuse = true
	uassert.PanicsWithMessage(t, cur, "refused", func() { a.CancelOffer(r.auth, 9, nil) })
	uassert.Equal(t, "bob", a.Pending())
	r.refuse = false
	a.CancelOffer(r.auth, 9, nil)
	uassert.Equal(t, "", a.Pending())

	a.Offer(r.auth, active, "bob", 9, nil)
	a.Offer(r.auth, active, "carol", 9, nil) // replaces the offer to bob
	uassert.Equal(t, "carol", a.Pending())
	r.refuse = true
	uassert.PanicsWithMessage(t, cur, "refused", func() { a.Accept(r.auth, 9, nil) })
	uassert.Equal(t, "alice", a.ID())
	r.refuse = false
	a.Accept(r.auth, 9, nil)
	uassert.Equal(t, "carol", a.ID())
	uassert.Equal(t, "", a.Pending())

	// Who was asked to sign what. Every payload names the role.
	wantIDs := []string{"alice", "alice", "alice", "alice", "alice", "carol"}
	wantPayloads := []string{"admin|config|set|x", "admin-offer|config|bob", "admin-cancel|config|bob",
		"admin-offer|config|bob", "admin-offer|config|carol", "admin-accept|config|alice"}
	uassert.Equal(t, len(wantIDs), len(r.ids))
	for i := range wantIDs {
		uassert.Equal(t, wantIDs[i], r.ids[i])
		uassert.Equal(t, wantPayloads[i], r.payloads[i])
	}

	// Two roles held by one identity sign different payloads.
	ops := New("operator", "carol", active)
	uassert.NotEqual(t, a.OfferPayload("dave"), ops.OfferPayload("dave"))
	uassert.NotEqual(t, a.ActionPayload("x"), ops.ActionPayload("x"))
}
