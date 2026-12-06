// Package pqid binds a post-quantum SLH-DSA (FIPS 205) public key to a
// Gno.land address and lets other realms ask whether that key authorised an
// action.
//
// The account key (secp256k1/ed25519) is used exactly once: to submit Bind
// from the address itself. From then on only the post-quantum key can rotate
// or revoke the binding or authorise anything, so breaking the account key
// gives an attacker none of those powers.
//
// Every signed message is domain-separated by chain ID, this realm's path,
// the action, the calling realm (for Authorize), the address and a
// per-address nonce; see encodeMessage. Failure always panics, so the
// transaction reverts and the nonce is consumed only on success.
package pqid

import (
	"chain"
	"chain/runtime"
	"strconv"

	"gno.land/p/nt/avl/v0"
)

// record is the state kept for one address.
type record struct {
	paramSet  string
	pk        []byte
	nonce     uint64 // next nonce a signature must carry
	boundAt   int64  // block height of Bind
	updatedAt int64  // block height of the last change
	uses      uint64 // successful Authorize calls
	rotations int
	revoked   bool // permanent tombstone
}

var (
	selfPath string    // this realm's package path, set in init
	records  *avl.Tree // address -> *record

	nBound, nActive, nRotations, nRevocations int
	nAuthorizations                           uint64
)

func init(cur realm) {
	selfPath = cur.PkgPath()
	records = avl.NewTree()
}

// Bind registers pk as the post-quantum key of the calling address. It must
// be a direct user call (MsgCall), so the address is the transaction signer.
// sig is a signature by the new key over the bind message for that address:
// proof of possession, which also stops anyone binding a key whose holder did
// not agree to this address. An address can be bound once; a revoked address
// can never be bound again.
func Bind(cur realm, paramSet string, pk []byte, sig []byte) {
	caller := cur.Previous()
	if !caller.IsUserCall() {
		panic("pqid: Bind must be a direct user call (maketx call)")
	}
	if _, _, _, isSession := runtime.GetSessionInfo(); isSession {
		// A session key is a delegated, possibly short-lived and widely
		// held credential; binding is the one step that must come from the
		// account's own key.
		panic("pqid: Bind must be signed by the account's master key, not a session key")
	}
	addr := caller.Address()
	checkKey(paramSet, pk)
	if v, ok := records.Get(string(addr)).(*record); ok {
		if v.revoked {
			panic("pqid: address " + string(addr) + " was revoked and cannot be bound again")
		}
		panic("pqid: address " + string(addr) + " already has a key; use Rotate")
	}
	msg := encodeMessage(ActionBind, "", addr, 0, keyPayload(paramSet, pk))
	if !verify(paramSet, pk, msg, sig) {
		panic("pqid: invalid proof-of-possession signature")
	}

	h := runtime.ChainHeight()
	records.Set(string(addr), &record{
		paramSet:  paramSet,
		pk:        clone(pk),
		boundAt:   h,
		updatedAt: h,
	})
	nBound++
	nActive++
	logEvent(ActionBind, addr, "", 0, KeyID(pk))
	chain.Emit("PQBind", "addr", string(addr), "key", KeyID(pk), "param", paramSet)
}

// Rotate replaces the key of addr with newPk. sig must be by the current
// post-quantum key over the rotate message (current nonce, new parameter set
// and key). Anyone may submit it; the account key is neither needed nor
// sufficient.
func Rotate(cur realm, addr address, newParamSet string, newPk []byte, sig []byte) {
	rec := mustActive(addr)
	checkKey(newParamSet, newPk)
	if newParamSet == rec.paramSet && bytesEqual(newPk, rec.pk) {
		panic("pqid: new key equals the current key")
	}
	msg := encodeMessage(ActionRotate, "", addr, rec.nonce, keyPayload(newParamSet, newPk))
	if !verify(rec.paramSet, rec.pk, msg, sig) {
		panic("pqid: invalid signature by the current key")
	}

	used := rec.nonce
	old := KeyID(rec.pk)
	rec.nonce++
	rec.paramSet = newParamSet
	rec.pk = clone(newPk)
	rec.rotations++
	rec.updatedAt = runtime.ChainHeight()
	nRotations++
	logEvent(ActionRotate, addr, "", used, KeyID(newPk))
	chain.Emit("PQRotate", "addr", string(addr), "old_key", old, "new_key", KeyID(newPk),
		"nonce", strconv.FormatUint(used, 10))
}

// Revoke permanently disables the post-quantum authority of addr. sig must
// be by the current post-quantum key over the revoke message. The address
// stays a tombstone: Bind refuses it, so an attacker who later breaks the
// account key cannot bind a key of their own.
func Revoke(cur realm, addr address, sig []byte) {
	rec := mustActive(addr)
	msg := encodeMessage(ActionRevoke, "", addr, rec.nonce, nil)
	if !verify(rec.paramSet, rec.pk, msg, sig) {
		panic("pqid: invalid signature by the current key")
	}

	used := rec.nonce
	rec.nonce++
	rec.revoked = true
	rec.updatedAt = runtime.ChainHeight()
	nActive--
	nRevocations++
	logEvent(ActionRevoke, addr, "", used, KeyID(rec.pk))
	chain.Emit("PQRevoke", "addr", string(addr), "key", KeyID(rec.pk), "nonce", strconv.FormatUint(used, 10))
}

// Authorize is the primitive for other realms. It checks that the current
// post-quantum key of addr signed payload for the calling realm at the
// current nonce, then increments the nonce. The calling realm's package path
// (cur.Previous().PkgPath()) is part of the signed message, so a signature
// made for one realm is useless in any other. Only realms may call it.
//
// It returns the nonce that was consumed and the ID of the key that signed.
// On any failure it panics, which aborts the caller's transaction.
func Authorize(cur realm, addr address, payload string, sig []byte) (uint64, string) {
	caller := cur.Previous()
	if !caller.IsCode() || caller.IsEphemeral() {
		panic("pqid: Authorize must be called by a realm")
	}
	callerPath := caller.PkgPath()
	if len(payload) > MaxPayload {
		panic("pqid: payload longer than " + strconv.Itoa(MaxPayload) + " bytes")
	}
	rec := mustActive(addr)
	msg := encodeMessage(ActionAuthorize, callerPath, addr, rec.nonce, []byte(payload))
	if !verify(rec.paramSet, rec.pk, msg, sig) {
		panic("pqid: invalid signature for " + callerPath)
	}

	used := rec.nonce
	rec.nonce++
	rec.uses++
	rec.updatedAt = runtime.ChainHeight()
	nAuthorizations++
	key := KeyID(rec.pk)
	logEvent(ActionAuthorize, addr, callerPath, used, key)
	chain.Emit("PQAuthorize", "addr", string(addr), "realm", callerPath, "key", key,
		"nonce", strconv.FormatUint(used, 10))
	return used, key
}

// Read-only helpers. They are plain functions, callable from other realms
// and with `gnokey query vm/qeval`.

// RealmPath returns this realm's package path, the registry path in every
// signed message.
func RealmPath() string { return selfPath }

// Status returns "none", "active" or "revoked".
func Status(addr address) string {
	rec, ok := records.Get(string(addr)).(*record)
	switch {
	case !ok:
		return "none"
	case rec.revoked:
		return "revoked"
	}
	return "active"
}

// IsActive reports whether addr has a usable post-quantum key.
func IsActive(addr address) bool { return Status(addr) == "active" }

// KeyOf returns the parameter set and base64 public key of addr, or two
// empty strings if it has none. A revoked address still reports its last key.
func KeyOf(addr address) (string, string) {
	rec, ok := records.Get(string(addr)).(*record)
	if !ok {
		return "", ""
	}
	return rec.paramSet, encodeB64(rec.pk)
}

// NonceOf returns the nonce the next signature for addr must carry.
func NonceOf(addr address) uint64 {
	rec, ok := records.Get(string(addr)).(*record)
	if !ok {
		return 0
	}
	return rec.nonce
}

// The Digest helpers return, base64-encoded, the exact message a client must
// sign (with context string Context) for the next call. They use the current
// chain ID and nonce, so the client never rebuilds the format itself.

// DigestBind returns the message to sign with the new key for Bind by addr.
func DigestBind(addr address, paramSet string, pkB64 string) string {
	checkAddress(addr)
	pk := decodeB64("public key", pkB64)
	checkKey(paramSet, pk)
	if records.Has(string(addr)) {
		panic("pqid: address " + string(addr) + " is already bound or revoked")
	}
	return encodeB64(encodeMessage(ActionBind, "", addr, 0, keyPayload(paramSet, pk)))
}

// DigestRotate returns the message to sign with the current key of addr to
// rotate to (newParamSet, newPk).
func DigestRotate(addr address, newParamSet string, newPkB64 string) string {
	pk := decodeB64("public key", newPkB64)
	checkKey(newParamSet, pk)
	rec := mustActive(addr)
	return encodeB64(encodeMessage(ActionRotate, "", addr, rec.nonce, keyPayload(newParamSet, pk)))
}

// DigestRevoke returns the message to sign with the current key of addr to
// revoke it.
func DigestRevoke(addr address) string {
	rec := mustActive(addr)
	return encodeB64(encodeMessage(ActionRevoke, "", addr, rec.nonce, nil))
}

// DigestAuthorize returns the message to sign so that the realm at
// callerRealm can call Authorize(addr, payload, sig). Realms built on pqid
// normally wrap it so clients do not assemble payloads either.
func DigestAuthorize(callerRealm string, addr address, payload string) string {
	if callerRealm == "" {
		panic("pqid: caller realm path is required")
	}
	if len(payload) > MaxPayload {
		panic("pqid: payload longer than " + strconv.Itoa(MaxPayload) + " bytes")
	}
	rec := mustActive(addr)
	return encodeB64(encodeMessage(ActionAuthorize, callerRealm, addr, rec.nonce, []byte(payload)))
}

func mustActive(addr address) *record {
	checkAddress(addr)
	rec, ok := records.Get(string(addr)).(*record)
	if !ok {
		panic("pqid: no post-quantum key bound to " + string(addr))
	}
	if rec.revoked {
		panic("pqid: the post-quantum key of " + string(addr) + " was revoked")
	}
	return rec
}

func clone(b []byte) []byte {
	c := make([]byte, len(b))
	copy(c, b)
	return c
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
