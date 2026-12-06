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

func TestAdmin(cur realm, t *testing.T) {
	r := &recorder{}
	a := New("alice")
	uassert.PanicsWithMessage(t, cur, "pqadmin: empty admin ID", func() { New("") })

	uassert.Equal(t, "key", a.Authorize(r.auth, "set|x", 9, nil))
	uassert.PanicsWithMessage(t, cur, "pqadmin: no pending offer", func() { a.Accept(r.auth, 9, nil) })
	uassert.PanicsWithMessage(t, cur, "pqadmin: offer the role to another identity", func() { a.Offer(r.auth, "alice", 9, nil) })

	// A refused signature changes nothing.
	r.refuse = true
	uassert.PanicsWithMessage(t, cur, "refused", func() { a.Offer(r.auth, "bob", 9, nil) })
	uassert.Equal(t, "", a.Pending())
	r.refuse = false

	a.Offer(r.auth, "bob", 9, nil)
	a.Offer(r.auth, "carol", 9, nil) // replaces the offer to bob
	uassert.Equal(t, "carol", a.Pending())
	r.refuse = true
	uassert.PanicsWithMessage(t, cur, "refused", func() { a.Accept(r.auth, 9, nil) })
	uassert.Equal(t, "alice", a.ID())
	r.refuse = false
	a.Accept(r.auth, 9, nil)
	uassert.Equal(t, "carol", a.ID())
	uassert.Equal(t, "", a.Pending())

	// Who was asked to sign what.
	wantIDs := []string{"alice", "alice", "alice", "carol"}
	wantPayloads := []string{"admin|set|x", "admin-offer|bob", "admin-offer|carol", "admin-accept|alice"}
	uassert.Equal(t, len(wantIDs), len(r.ids))
	for i := range wantIDs {
		uassert.Equal(t, wantIDs[i], r.ids[i])
		uassert.Equal(t, wantPayloads[i], r.payloads[i])
	}
}
