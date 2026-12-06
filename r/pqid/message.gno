package pqid

import (
	"chain/runtime"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"

	"gno.land/p/slhgno/slhdsa"
)

// Context is the SLH-DSA context string (FIPS 205, Algorithm 22/24) of every
// signature this realm checks. It separates pqid signatures from any other
// use of the same SLH-DSA key. v2 marks the format with identity IDs and
// deadlines; a v1 signature never verifies under it.
const Context = "pqid/v2"

// Actions. Each public function fixes its own actions; callers never choose
// them, so a signature made for one action cannot be presented to another.
const (
	ActionBind      = "bind"       // new key, address-bound identity
	ActionRegister  = "register"   // new key, standalone identity
	ActionRotate    = "rotate"     // current key agrees to the new key
	ActionRotateNew = "rotate-new" // new key proves possession for this identity
	ActionRevoke    = "revoke"     // current key
	ActionAuthorize = "authorize"  // current key, for the calling realm
)

// Parameter sets. The names are part of the signed key payloads.
const (
	ParamSHA2128s = "SLH-DSA-SHA2-128s"
	ParamSHA2128f = "SLH-DSA-SHA2-128f"
)

// Identity kinds.
const (
	KindAddress    = "address"    // ID is the bech32 address that called Bind
	KindStandalone = "standalone" // ID is derived from the first public key
)

// MaxPayload bounds the caller-supplied payload of Authorize. Verification
// cost grows with the message length (H_msg hashes the whole message).
const MaxPayload = 1024

// standalonePrefix starts every standalone ID. A bech32 address on Gno.land
// starts with "g1", so the two kinds can never share an ID.
const standalonePrefix = "pq1"

// encodeMessage returns the exact bytes a post-quantum key signs:
//
//	msg = lp(chainID) || lp(pqid realm path) || lp(action) || lp(caller realm)
//	   || lp(id) || u64be(nonce) || u64be(deadline) || lp(payload)
//
// lp(x) = u32be(len(x)) || x. Every variable-length field carries its length,
// so no two different field tuples encode to the same bytes, whatever the
// fields contain. caller is the package path of the realm that called
// Authorize, and empty for the registry's own actions. deadline is the last
// block height at which the signature is accepted; callers check it is not
// negative before encoding.
func encodeMessage(action, caller, id string, nonce uint64, deadline int64, payload []byte) []byte {
	chainID := runtime.ChainID()
	size := 7*4 + len(chainID) + len(selfPath) + len(action) + len(caller) + len(id) + 16 + len(payload)
	b := make([]byte, 0, size)
	b = appendLP(b, []byte(chainID))
	b = appendLP(b, []byte(selfPath))
	b = appendLP(b, []byte(action))
	b = appendLP(b, []byte(caller))
	b = appendLP(b, []byte(id))
	b = appendU64(b, nonce)
	b = appendU64(b, uint64(deadline))
	b = appendLP(b, payload)
	return b
}

// keyPayload is the payload of bind, register and both rotate signatures:
// lp(parameter set) || pk.
func keyPayload(paramSet string, pk []byte) []byte {
	b := make([]byte, 0, 4+len(paramSet)+len(pk))
	b = appendLP(b, []byte(paramSet))
	return append(b, pk...)
}

// standaloneID derives the ID of a standalone identity from its first key:
// "pq1" + hex(SHA-256(lp("sequoia/id") || lp(parameter set) || pk)[:20]).
func standaloneID(paramSet string, pk []byte) string {
	b := appendLP(nil, []byte("sequoia/id"))
	h := sha256.Sum256(append(b, keyPayload(paramSet, pk)...))
	return standalonePrefix + hex.EncodeToString(h[:20])
}

func appendLP(b, x []byte) []byte {
	n := uint32(len(x))
	b = append(b, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	return append(b, x...)
}

func appendU64(b []byte, v uint64) []byte {
	return append(b, byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
		byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// kindOf returns the kind of a well-formed ID, or panics. Standalone IDs are
// "pq1" and 40 lower-case hex digits; anything else must be a valid bech32
// address in its canonical lower-case form (records are keyed by the string,
// so a second spelling of one address would split its state).
func kindOf(id string) string {
	if len(id) >= len(standalonePrefix) && id[:len(standalonePrefix)] == standalonePrefix {
		if len(id) != len(standalonePrefix)+40 {
			panic("pqid: invalid standalone ID " + quote(id))
		}
		for i := len(standalonePrefix); i < len(id); i++ {
			c := id[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				panic("pqid: invalid standalone ID " + quote(id))
			}
		}
		return KindStandalone
	}
	if !address(id).IsValid() {
		panic("pqid: invalid ID " + quote(id) + " (want a g1... address or a pq1... standalone ID)")
	}
	for i := 0; i < len(id); i++ {
		if id[i] >= 'A' && id[i] <= 'Z' {
			panic("pqid: address must be lower case")
		}
	}
	return KindAddress
}

// checkDeadline panics if a signature with this deadline is no longer
// accepted: the deadline is the last block height at which it is valid.
func checkDeadline(deadline int64) {
	if h := runtime.ChainHeight(); deadline < h {
		panic("pqid: signature expired (deadline " + strconv.FormatInt(deadline, 10) +
			", height " + strconv.FormatInt(h, 10) + ")")
	}
}

// sigSize returns the signature length of a parameter set, or panics.
func sigSize(paramSet string) int {
	switch paramSet {
	case ParamSHA2128s:
		return slhdsa.SignatureSize
	case ParamSHA2128f:
		return slhdsa.SignatureSize128f
	}
	panic("pqid: unknown parameter set " + quote(paramSet) + " (want " + ParamSHA2128s + " or " + ParamSHA2128f + ")")
}

// checkKey panics unless pk is a well-formed public key for paramSet.
func checkKey(paramSet string, pk []byte) {
	sigSize(paramSet)
	if len(pk) != slhdsa.PublicKeySize {
		panic("pqid: public key must be 32 bytes")
	}
}

// checkSigLen panics unless sig has the length of paramSet's signatures.
func checkSigLen(paramSet string, sig []byte) {
	if len(sig) != sigSize(paramSet) {
		panic("pqid: signature length does not match parameter set " + paramSet)
	}
}

// verify checks sig over msg under (paramSet, pk) with the pqid context.
// The caller has checked the signature length.
func verify(paramSet string, pk, msg, sig []byte) bool {
	if paramSet == ParamSHA2128f {
		return slhdsa.Verify128f(pk, msg, sig, []byte(Context))
	}
	return slhdsa.Verify(pk, msg, sig, []byte(Context))
}

// KeyID is a short fingerprint of a public key: the first 8 bytes of
// SHA-256(pk), in hex. It is for display only.
func KeyID(pk []byte) string {
	h := sha256.Sum256(pk)
	return hex.EncodeToString(h[:8])
}

func decodeB64(what, s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic("pqid: " + what + " is not valid base64")
	}
	return b
}

func encodeB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func quote(s string) string {
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return strconv.Quote(s)
}
