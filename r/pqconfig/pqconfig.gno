// Package pqconfig is an example of p/slhgno/pqadmin: one configuration
// value whose admin is a pqid identity, not an account key.
//
// The first admin is fixed in the source (FirstAdmin), so nobody can claim
// the role between deployment and first use. Set it to your own pqid ID, a
// g1 address or a standalone pq1 ID, before deploying. For an address,
// nobody can act until that address binds a key in pqid; after that, only
// the bound post-quantum key can. Signed requests may be submitted by anyone.
package pqconfig

import (
	"chain"
	"strings"

	"gno.land/p/nt/markdown/sanitize/v0"
	"gno.land/p/slhgno/pqadmin"
	"gno.land/r/slhgno/pqid"
)

// FirstAdmin is the pqid identity that is admin at deployment. This value
// is the test address "erin" (testutils.TestAddress); replace it.
const FirstAdmin = "g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d"

const MaxMessage = 140

var (
	selfPath string
	admin    *pqadmin.Admin
	message  string
)

func init(cur realm) {
	selfPath = cur.PkgPath()
	admin = pqadmin.New(FirstAdmin)
}

// auth binds pqid.Authorize to this realm for one call; see pqadmin.
func auth(cur realm) pqadmin.AuthorizeFunc {
	return func(id string, deadline int64, payload string, sig []byte) (uint64, string) {
		return pqid.Authorize(cross(cur), id, deadline, payload, sig)
	}
}

// SetMessage sets the configuration value; signed by the admin.
func SetMessage(cur realm, msg string, deadline int64, sig []byte) {
	action := setAction(msg)
	key := admin.Authorize(auth(cur), action, deadline, sig)
	message = msg
	chain.Emit("PQConfigSet", "admin", admin.ID(), "key", key)
}

// OfferAdmin offers the admin role to newID; signed by the current admin.
func OfferAdmin(cur realm, newID string, deadline int64, sig []byte) {
	admin.Offer(auth(cur), newID, deadline, sig)
}

// AcceptAdmin completes a handover; signed by the pending identity.
func AcceptAdmin(cur realm, deadline int64, sig []byte) {
	admin.Accept(auth(cur), deadline, sig)
	chain.Emit("PQAdminChanged", "admin", admin.ID())
}

// Digest helpers: the pqid message (base64) to sign for each call.

func DigestSetMessage(msg string, deadline int64) string {
	return pqid.DigestAuthorize(selfPath, admin.ID(), deadline, pqadmin.ActionPayload(setAction(msg)))
}

func DigestOfferAdmin(newID string, deadline int64) string {
	return pqid.DigestAuthorize(selfPath, admin.ID(), deadline, pqadmin.OfferPayload(newID))
}

func DigestAcceptAdmin(deadline int64) string {
	if admin.Pending() == "" {
		panic("pqconfig: no pending offer")
	}
	return pqid.DigestAuthorize(selfPath, admin.Pending(), deadline, pqadmin.AcceptPayload(admin.ID()))
}

func Admin() (id, pending string) { return admin.ID(), admin.Pending() }
func Message() string             { return message }

func setAction(msg string) string {
	if len(msg) > MaxMessage || strings.ContainsAny(msg, "\n\r") {
		panic("pqconfig: message must be one line of at most 140 bytes")
	}
	return "set-message|" + msg
}

func Render(path string) string {
	return "# pqconfig\n\nAn example of the `pqadmin` package: the admin is a pqid identity.\n\n" +
		"| | |\n|---|---|\n| admin | `" + admin.ID() + "` |\n| pending admin | `" + admin.Pending() + "` |\n" +
		"| message | " + sanitize.TableCell(message) + " |\n"
}
