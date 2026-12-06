// Package pqcouncil is M-of-N approval by pqid identities. A council is a
// fixed list of identity IDs and a threshold. Anyone may create a council or
// propose a short text resolution to one; each member approves with its own
// post-quantum signature, one per call, submitted by anyone. When the
// threshold is reached the resolution is marked passed. Nothing is paid out.
//
// An approval signs the council number, the proposal number and the exact
// proposal text, so it cannot be moved to another proposal or council.
package pqcouncil

import (
	"chain"
	"chain/runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"gno.land/p/nt/avl/v0"
	"gno.land/r/slhgno/pqid"
)

const (
	MaxMembers = 20
	MaxText    = 280 // bytes of proposal text
)

type council struct {
	members   []string
	threshold int
}

type proposal struct {
	n         int
	council   int
	text      string
	createdAt int64
	approvals *avl.Tree // member ID -> key ID that signed
	passedAt  int64     // 0 until the threshold is reached
}

var (
	selfPath  string
	councils  *avl.Tree // seqKey(n) -> *council, fixed once created
	proposals *avl.Tree // seqKey(n) -> *proposal
)

func init(cur realm) {
	selfPath = cur.PkgPath()
	councils, proposals = avl.NewTree(), avl.NewTree()
}

// NewCouncil creates a council of the comma-separated pqid IDs in members,
// each an existing active identity, and returns its number.
func NewCouncil(cur realm, members string, threshold int) int {
	ids := strings.Split(members, ",")
	if len(ids) > MaxMembers {
		panic("pqcouncil: at most " + strconv.Itoa(MaxMembers) + " members")
	}
	for i, id := range ids {
		if !pqid.IsActive(id) {
			panic("pqcouncil: " + strconv.Quote(id) + " is not an active pqid identity")
		}
		if contains(ids[:i], id) {
			panic("pqcouncil: duplicate member " + id)
		}
	}
	if threshold < 1 || threshold > len(ids) {
		panic("pqcouncil: threshold must be between 1 and the number of members")
	}
	n := councils.Size()
	councils.Set(seqKey(n), &council{members: ids, threshold: threshold})
	return n
}

// Propose adds a resolution to council c and returns its number.
func Propose(cur realm, c int, text string) int {
	if !councils.Has(seqKey(c)) {
		panic("pqcouncil: no council " + strconv.Itoa(c))
	}
	if text == "" || len(text) > MaxText || !utf8.ValidString(text) || strings.IndexFunc(text, isControl) >= 0 {
		panic("pqcouncil: text must be 1 to " + strconv.Itoa(MaxText) + " bytes of UTF-8 without control characters")
	}
	n := proposals.Size()
	proposals.Set(seqKey(n), &proposal{n: n, council: c, text: text, createdAt: runtime.ChainHeight(), approvals: avl.NewTree()})
	return n
}

// Approve records member id's approval of proposal p of council c. sig is by
// the member's current key over DigestApprove(c, p, id, deadline).
func Approve(cur realm, c int, p int, id string, deadline int64, sig []byte) {
	pr := mustProposal(c, p)
	cl := councilOf(pr)
	if !contains(cl.members, id) {
		panic("pqcouncil: " + strconv.Quote(id) + " is not a member of council " + strconv.Itoa(c))
	}
	if pr.passedAt != 0 {
		panic("pqcouncil: proposal already passed")
	}
	if pr.approvals.Has(id) {
		panic("pqcouncil: " + id + " already approved")
	}
	_, key := pqid.Authorize(cross(cur), id, deadline, approvePayload(c, p, pr.text), sig)

	pr.approvals.Set(id, key)
	chain.Emit("PQApprove", "council", strconv.Itoa(c), "proposal", strconv.Itoa(p), "id", id, "key", key)
	if pr.approvals.Size() >= cl.threshold {
		pr.passedAt = runtime.ChainHeight()
		chain.Emit("PQPassed", "council", strconv.Itoa(c), "proposal", strconv.Itoa(p))
	}
}

// DigestApprove returns the pqid message (base64) id's key signs to approve
// proposal p of council c.
func DigestApprove(c int, p int, id string, deadline int64) string {
	pr := mustProposal(c, p)
	return pqid.DigestAuthorize(selfPath, id, deadline, approvePayload(c, p, pr.text))
}

// approvePayload is "approve|<council>|<proposal>|<text>": two decimal
// numbers, then the text as the last field.
func approvePayload(c, p int, text string) string {
	return "approve|" + strconv.Itoa(c) + "|" + strconv.Itoa(p) + "|" + text
}

// mustProposal returns proposal p, checking that it belongs to council c.
func mustProposal(c, p int) *proposal {
	pr, ok := proposals.Get(seqKey(p)).(*proposal)
	if !ok || pr.council != c {
		panic("pqcouncil: no proposal " + strconv.Itoa(p) + " in council " + strconv.Itoa(c))
	}
	return pr
}

func councilOf(pr *proposal) *council { return councils.Get(seqKey(pr.council)).(*council) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func seqKey(n int) string {
	s := strconv.Itoa(n)
	for len(s) < 10 {
		s = "0" + s
	}
	return s
}
