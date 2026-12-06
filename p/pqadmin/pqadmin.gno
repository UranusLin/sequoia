// Package pqadmin puts a realm's admin operations behind a pqid identity
// instead of an account key, with a two-step handover: the current admin
// offers the role to another identity, which must accept with its own
// signature.
//
// A /p/ package cannot import gno.land/r/.../pqid, and only the realm itself
// can call pqid.Authorize as that realm. So the realm passes the call in, as
// a closure built inside its own crossing function:
//
//	func auth(cur realm) pqadmin.AuthorizeFunc {
//		return func(id string, deadline int64, payload string, sig []byte) (uint64, string) {
//			return pqid.Authorize(cross(cur), id, deadline, payload, sig)
//		}
//	}
//
// The closure is declared in the realm, so it runs as the realm, and pqid
// sees the realm as its caller. It must not be stored: it captures cur.
//
// This package decides which identity must sign and what the payload is;
// the realm decides what an action means. Payloads, signed through pqid
// (which adds chain, realm, identity, nonce and deadline):
//
//	"admin|" + action          by the admin, for Authorize
//	"admin-offer|" + newID     by the admin, for Offer
//	"admin-accept|" + fromID   by the offered identity, for Accept
//
// The payloads name no role. A realm that keeps two Admin values with the
// same identity must make their actions distinct itself; an offer or accept
// signed for one would also be valid for the other at the same nonce.
package pqadmin

// AuthorizeFunc is pqid.Authorize bound to the calling realm.
type AuthorizeFunc func(id string, deadline int64, payload string, sig []byte) (nonce uint64, keyID string)

// Admin holds the current admin identity and a pending offer.
type Admin struct {
	id      string
	pending string
}

// New returns an Admin whose first admin is the pqid identity id.
func New(id string) *Admin {
	if id == "" {
		panic("pqadmin: empty admin ID")
	}
	return &Admin{id: id}
}

// ID returns the current admin identity.
func (a *Admin) ID() string { return a.id }

// Pending returns the identity the role was offered to, or "".
func (a *Admin) Pending() string { return a.pending }

// Authorize panics unless the current admin signed action. It returns the
// key ID that signed.
func (a *Admin) Authorize(auth AuthorizeFunc, action string, deadline int64, sig []byte) string {
	_, key := auth(a.id, deadline, ActionPayload(action), sig)
	return key
}

// Offer makes newID the pending admin, replacing any earlier offer. It needs
// the current admin's signature. The role moves only when newID accepts.
func (a *Admin) Offer(auth AuthorizeFunc, newID string, deadline int64, sig []byte) {
	if newID == "" || newID == a.id {
		panic("pqadmin: offer the role to another identity")
	}
	auth(a.id, deadline, OfferPayload(newID), sig)
	a.pending = newID
}

// Accept makes the pending identity the admin. It needs that identity's
// signature, naming the admin it takes over from.
func (a *Admin) Accept(auth AuthorizeFunc, deadline int64, sig []byte) {
	if a.pending == "" {
		panic("pqadmin: no pending offer")
	}
	auth(a.pending, deadline, AcceptPayload(a.id), sig)
	a.id, a.pending = a.pending, ""
}

// Payload builders, for the realm's digest helpers.

func ActionPayload(action string) string { return "admin|" + action }
func OfferPayload(newID string) string   { return "admin-offer|" + newID }
func AcceptPayload(fromID string) string { return "admin-accept|" + fromID }
