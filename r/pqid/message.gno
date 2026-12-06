package pqid

import (
	"chain/runtime"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"

	"gno.land/p/slhgno/slhdsa"
)

// Context is the SLH-DSA context string (FIPS 205, Algorithm 22/24) of every
// signature this realm checks. It separates pqid signatures from any other
// use of the same SLH-DSA key.
const Context = "pqid/v1"

// Actions. Each public function fixes its own action; callers never choose
// it, so a signature made for one action cannot be presented to another.
const (
	ActionBind      = "bind"
	ActionRotate    = "rotate"
	ActionRevoke    = "revoke"
	ActionAuthorize = "authorize"
)

// Parameter sets. The names are part of the signed bind and rotate payloads.
const (
	ParamSHA2128s = "SLH-DSA-SHA2-128s"
	ParamSHA2128f = "SLH-DSA-SHA2-128f"
)

// MaxPayload bounds the caller-supplied payload of Authorize. Verification
// cost grows with the message length (H_msg hashes the whole message).
const MaxPayload = 1024

// encodeMessage returns the exact bytes a post-quantum key signs:
//
//	msg = lp(chainID) || lp(pqid realm path) || lp(action) || lp(caller realm)
//	   || lp(address) || u64be(nonce) || lp(payload)
//
// lp(x) = u32be(len(x)) || x. Every variable-length field carries its length,
// so no two different field tuples encode to the same bytes, whatever the
// fields contain. caller is the package path of the realm that called
// Authorize, and empty for bind, rotate and revoke.
func encodeMessage(action, caller string, addr address, nonce uint64, payload []byte) []byte {
	chainID := runtime.ChainID()
	size := 7*4 + len(chainID) + len(selfPath) + len(action) + len(caller) + len(addr) + 8 + len(payload)
	b := make([]byte, 0, size)
	b = appendLP(b, []byte(chainID))
	b = appendLP(b, []byte(selfPath))
	b = appendLP(b, []byte(action))
	b = appendLP(b, []byte(caller))
	b = appendLP(b, []byte(string(addr)))
	b = appendU64(b, nonce)
	b = appendLP(b, payload)
	return b
}

// keyPayload is the payload of bind and rotate: lp(parameter set) || pk.
func keyPayload(paramSet string, pk []byte) []byte {
	b := make([]byte, 0, 4+len(paramSet)+len(pk))
	b = appendLP(b, []byte(paramSet))
	return append(b, pk...)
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

// verify checks sig over msg under (paramSet, pk) with the pqid context.
// It panics on a signature of the wrong length and returns false on an
// invalid one.
func verify(paramSet string, pk, msg, sig []byte) bool {
	if len(sig) != sigSize(paramSet) {
		panic("pqid: signature length does not match parameter set " + paramSet)
	}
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

// checkAddress panics unless addr is a valid bech32 address in its canonical
// lower-case form. Records are keyed by the address string, so accepting a
// second spelling of the same address would split its state.
func checkAddress(addr address) {
	if !addr.IsValid() {
		panic("pqid: invalid address " + quote(string(addr)))
	}
	s := string(addr)
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			panic("pqid: address must be lower case")
		}
	}
}

func quote(s string) string {
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return "\"" + s + "\""
}
