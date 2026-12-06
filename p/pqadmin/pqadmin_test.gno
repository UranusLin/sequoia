package pqadmin

import (
	"testing"

	"gno.land/p/nt/uassert/v0"
)

// recorder is a fake AuthorizeFunc: it records who was asked to sign what,
// and refuses (panics) when refuse is set, as pqid.Authorize would. It
// reports the epoch and key of the signer from the fake registry.
type recorder struct {
	ids, payloads []string
	refuse        bool
	reg           *registry
}

func (r *recorder) auth(id string, deadline int64, payload string, sig []byte) (uint64, uint64, string) {
	if r.refuse {
		panic("refused")
	}
	r.ids = append(r.ids, id)
	r.payloads = append(r.payloads, payload)
	_, epoch, key := r.reg.state(id)
	return 0, epoch, key
}

// registry is a fake KeyStateFunc: everyone but "gone" and "" is active at
// epoch 0 with key "key-<id>", unless rotated or revoked here.
type registry struct {
	epochs  map[string]uint64
	revoked map[string]bool
}

func newRegistry() *registry {
	return &registry{epochs: map[string]uint64{}, revoked: map[string]bool{}}
}

func (g *registry) state(id string) (bool, uint64, string) {
	if id == "" || id == "gone" {
		return false, 0, ""
	}
	e := g.epochs[id]
	return !g.revoked[id], e, "key-" + id + "-" + string(rune('0'+e))
}

func (g *registry) rotate(id string) { g.epochs[id]++ }

func TestAdmin(cur realm, t *testing.T) {
	testing.SetHeight(100)
	reg := newRegistry()
	active := reg.state
	r := &recorder{reg: reg}
	a := New("config", "alice", active)
	uassert.Equal(t, "config", a.Role())
	uassert.PanicsWithMessage(t, cur, `pqadmin: first admin "" is not an active pqid identity`, func() { New("config", "", active) })
	uassert.PanicsWithMessage(t, cur, `pqadmin: first admin "gone" is not an active pqid identity`, func() { New("config", "gone", active) })
	for _, bad := range []string{"", "a|b", "Config", "a b", "x\n", "abcdefghijklmnopqrstuvwxyz0123456"} {
		uassert.PanicsWithMessage(t, cur, "pqadmin: role must be 1 to 32 characters of a-z, 0-9 and -",
			func() { New(bad, "alice", active) }, "role "+bad)
	}
	New("abcdefghijklmnopqrstuvwxyz012345", "alice", active) // 32 characters

	uassert.Equal(t, "key-alice-0", a.Authorize(r.auth, "set|x", 9, nil))
	uassert.PanicsWithMessage(t, cur, "pqadmin: no pending offer", func() { a.Accept(r.auth, active, 9, nil) })
	uassert.PanicsWithMessage(t, cur, "pqadmin: no pending offer", func() { a.CancelOffer(r.auth, 9, nil) })
	uassert.PanicsWithMessage(t, cur, "pqadmin: offer the role to another identity", func() { a.Offer(r.auth, active, "alice", 9, nil) })
	uassert.PanicsWithMessage(t, cur, `pqadmin: "gone" is not an active pqid identity`, func() { a.Offer(r.auth, active, "gone", 9, nil) })

	// A refused signature changes nothing.
	r.refuse = true
	uassert.PanicsWithMessage(t, cur, "refused", func() { a.Offer(r.auth, active, "bob", 9, nil) })
	uassert.Equal(t, "", a.Pending())
	r.refuse = false

	a.Offer(r.auth, active, "bob", 9, nil) // offer 1
	to, seq, by, epoch, key, expires := a.PendingOffer()
	uassert.Equal(t, "bob", to)
	uassert.Equal(t, uint64(1), seq)
	uassert.Equal(t, "alice", by)
	uassert.Equal(t, uint64(0), epoch)
	uassert.Equal(t, "key-alice-0", key)
	uassert.Equal(t, int64(100+OfferWindow), expires)
	r.refuse = true
	uassert.PanicsWithMessage(t, cur, "refused", func() { a.CancelOffer(r.auth, 9, nil) })
	uassert.Equal(t, "bob", a.Pending())
	r.refuse = false
	a.CancelOffer(r.auth, 9, nil)
	uassert.Equal(t, "", a.Pending())

	a.Offer(r.auth, active, "bob", 9, nil)   // offer 2
	a.Offer(r.auth, active, "carol", 9, nil) // offer 3 replaces the offer to bob
	uassert.Equal(t, "carol", a.Pending())
	r.refuse = true
	uassert.PanicsWithMessage(t, cur, "refused", func() { a.Accept(r.auth, active, 9, nil) })
	uassert.Equal(t, "alice", a.ID())
	r.refuse = false

	// The offering admin rotates its key: the offer is void, whoever signed it.
	reg.rotate("alice")
	uassert.PanicsWithMessage(t, cur, `pqadmin: the offering admin "alice" has rotated its key since the offer; the offer is void`,
		func() { a.Accept(r.auth, active, 9, nil) })
	uassert.Equal(t, "alice", a.ID())
	// A new offer, signed with the new key, can be accepted.
	a.Offer(r.auth, active, "carol", 9, nil) // offer 4
	_, seq, _, epoch, _, _ = a.PendingOffer()
	uassert.Equal(t, uint64(4), seq)
	uassert.Equal(t, uint64(1), epoch)
	uassert.Equal(t, "", a.OfferStatus(active))

	// Expiry: open at height expires, refused one block later.
	testing.SetHeight(100 + OfferWindow + 1)
	uassert.PanicsWithMessage(t, cur, "pqadmin: the offer expired at height 28900", func() { a.Accept(r.auth, active, 9, nil) })
	testing.SetHeight(100 + OfferWindow)
	uassert.Equal(t, "", a.OfferStatus(active))
	testing.SetHeight(100)

	// The offering admin is revoked: the offer is void.
	reg.revoked["alice"] = true
	uassert.PanicsWithMessage(t, cur, `pqadmin: the offering admin "alice" is no longer active; the offer is void`,
		func() { a.Accept(r.auth, active, 9, nil) })
	reg.revoked["alice"] = false

	a.Accept(r.auth, active, 9, nil)
	uassert.Equal(t, "carol", a.ID())
	uassert.Equal(t, "", a.Pending())

	// Who was asked to sign what. Every payload names the role; cancel and
	// accept name the offer's sequence number.
	wantIDs := []string{"alice", "alice", "alice", "alice", "alice", "alice", "carol"}
	wantPayloads := []string{"admin|config|set|x", "admin-offer|config|bob", "admin-cancel|config|bob|1",
		"admin-offer|config|bob", "admin-offer|config|carol", "admin-offer|config|carol", "admin-accept|config|alice|4"}
	uassert.Equal(t, len(wantIDs), len(r.ids))
	for i := range wantIDs {
		uassert.Equal(t, wantIDs[i], r.ids[i])
		uassert.Equal(t, wantPayloads[i], r.payloads[i])
	}

	// An acceptance for offer n is not an acceptance for offer n+1.
	uassert.NotEqual(t, a.AcceptPayload("alice", 3), a.AcceptPayload("alice", 4))
	uassert.NotEqual(t, a.CancelPayload("bob", 1), a.CancelPayload("bob", 2))

	// Two roles held by one identity sign different payloads.
	ops := New("operator", "carol", active)
	uassert.NotEqual(t, a.OfferPayload("dave"), ops.OfferPayload("dave"))
	uassert.NotEqual(t, a.ActionPayload("x"), ops.ActionPayload("x"))
}
