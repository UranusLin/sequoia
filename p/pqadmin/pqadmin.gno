// Package pqadmin puts a realm's admin operations behind a pqid identity
// instead of an account key, with a two-step handover: the current admin
// offers the role to another identity, which must accept with its own
// signature. The admin can withdraw an offer that has not been accepted.
//
// A /p/ package cannot import gno.land/r/.../pqid, and only the realm itself
// can call pqid.Authorize as that realm. So the realm passes the calls in:
// the authorise call as a closure built inside its own crossing function,
// and pqid.IsActive as a plain function:
//
//	func auth(cur realm) pqadmin.AuthorizeFunc {
//		return func(id string, deadline int64, payload string, sig []byte) (uint64, string) {
//			return pqid.Authorize(cross(cur), id, deadline, payload, sig)
//		}
//	}
//
//	admin.Offer(auth(cur), pqid.IsActive, newID, deadline, sig)
//
// The closure is declared in the realm, so it runs as the realm, and pqid
// sees the realm as its caller. Neither function is ever stored: the closure
// captures cur, and the package keeps no reference to the registry.
//
// Every Admin has a role name, fixed when it is constructed, and every
// payload names it, so a realm that keeps two Admin values held by the same
// identity cannot have a signature for one used on the other. Payloads,
// signed through pqid (which adds chain, realm, identity, epoch, key, nonce
// and deadline):
//
//	"admin|" + role + "|" + action          by the admin, for Authorize
//	"admin-offer|" + role + "|" + newID     by the admin, for Offer
//	"admin-cancel|" + role + "|" + pending  by the admin, for CancelOffer
//	"admin-accept|" + role + "|" + fromID   by the offered identity, for Accept
//
// A role is 1 to 32 characters of a-z, 0-9 and "-", so it can never contain
// the "|" that ends it.
package pqadmin

import "strconv"

// AuthorizeFunc is pqid.Authorize bound to the calling realm.
type AuthorizeFunc func(id string, deadline int64, payload string, sig []byte) (nonce uint64, keyID string)

// IsActiveFunc is pqid.IsActive: whether id is an identity with a usable key.
type IsActiveFunc func(id string) bool

// MaxRole is the longest role name.
const MaxRole = 32

// Admin holds the role name, the current admin identity and a pending offer.
type Admin struct {
	role    string
	id      string
	pending string
}

// New returns an Admin for role whose first admin is the pqid identity id,
// which must be active.
func New(role, id string, isActive IsActiveFunc) *Admin {
	checkRole(role)
	if !isActive(id) {
		panic("pqadmin: first admin " + quote(id) + " is not an active pqid identity")
	}
	return &Admin{role: role, id: id}
}

// Role returns the role name signed in every payload.
func (a *Admin) Role() string { return a.role }

// ID returns the current admin identity.
func (a *Admin) ID() string { return a.id }

// Pending returns the identity the role was offered to, or "".
func (a *Admin) Pending() string { return a.pending }

// Authorize panics unless the current admin signed action. It returns the
// key ID that signed.
func (a *Admin) Authorize(auth AuthorizeFunc, action string, deadline int64, sig []byte) string {
	_, key := auth(a.id, deadline, a.ActionPayload(action), sig)
	return key
}

// Offer makes newID, which must be an active identity, the pending admin,
// replacing any earlier offer. It needs the current admin's signature. The
// role moves only when newID accepts.
func (a *Admin) Offer(auth AuthorizeFunc, isActive IsActiveFunc, newID string, deadline int64, sig []byte) {
	if newID == "" || newID == a.id {
		panic("pqadmin: offer the role to another identity")
	}
	if !isActive(newID) {
		panic("pqadmin: " + quote(newID) + " is not an active pqid identity")
	}
	auth(a.id, deadline, a.OfferPayload(newID), sig)
	a.pending = newID
}

// CancelOffer withdraws the pending offer. It needs the current admin's
// signature naming the pending identity, so it cannot cancel a later offer.
func (a *Admin) CancelOffer(auth AuthorizeFunc, deadline int64, sig []byte) {
	if a.pending == "" {
		panic("pqadmin: no pending offer")
	}
	auth(a.id, deadline, a.CancelPayload(a.pending), sig)
	a.pending = ""
}

// Accept makes the pending identity the admin. It needs that identity's
// signature, naming the admin it takes over from.
func (a *Admin) Accept(auth AuthorizeFunc, deadline int64, sig []byte) {
	if a.pending == "" {
		panic("pqadmin: no pending offer")
	}
	auth(a.pending, deadline, a.AcceptPayload(a.id), sig)
	a.id, a.pending = a.pending, ""
}

// Payload builders, for the realm's digest helpers. Each names the role.

func (a *Admin) ActionPayload(action string) string { return "admin|" + a.role + "|" + action }
func (a *Admin) OfferPayload(newID string) string   { return "admin-offer|" + a.role + "|" + newID }
func (a *Admin) CancelPayload(pending string) string {
	return "admin-cancel|" + a.role + "|" + pending
}
func (a *Admin) AcceptPayload(fromID string) string { return "admin-accept|" + a.role + "|" + fromID }

func checkRole(role string) {
	if role == "" || len(role) > MaxRole {
		panic("pqadmin: role must be 1 to 32 characters of a-z, 0-9 and -")
	}
	for i := 0; i < len(role); i++ {
		c := role[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			panic("pqadmin: role must be 1 to 32 characters of a-z, 0-9 and -")
		}
	}
}

func quote(s string) string {
	if len(s) > 70 {
		s = s[:70] + "..."
	}
	return strconv.Quote(s)
}
