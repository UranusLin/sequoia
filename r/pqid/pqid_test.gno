package pqid

import (
	"strings"
	"testing"

	"gno.land/p/nt/uassert/v0"
)

// TestEncodeMessage pins the wire format with a hand-written expectation, so
// a change to encodeMessage cannot go unnoticed even if the fixtures are
// regenerated along with it.
func TestEncodeMessage(t *testing.T) {
	uassert.Equal(t, pqidPath, selfPath)
	got := encodeMessage("act", "gno.land/r/x", address("g1a"), 0x0102030405060708, []byte("p|q"))
	want := "\x00\x00\x00\x03dev" +
		"\x00\x00\x00" + string([]byte{byte(len(pqidPath))}) + pqidPath +
		"\x00\x00\x00\x03act" +
		"\x00\x00\x00\x0cgno.land/r/x" +
		"\x00\x00\x00\x03g1a" +
		"\x01\x02\x03\x04\x05\x06\x07\x08" +
		"\x00\x00\x00\x03p|q"
	uassert.Equal(t, want, string(got))

	// Moving bytes between adjacent fields changes the encoding.
	a := encodeMessage("authorize", "gno.land/r/ab", alice, 1, []byte("c"))
	b := encodeMessage("authorize", "gno.land/r/a", alice, 1, []byte("bc"))
	uassert.NotEqual(t, string(a), string(b))
	uassert.Equal(t, "\x00\x00\x00\x11SLH-DSA-SHA2-128s\x01\x02", string(keyPayload(ParamSHA2128s, []byte{1, 2})))
}

// TestAliceLifecycle walks one address through bind, authorize, rotate and
// revoke, and tries every replay along the way.
func TestAliceLifecycle(cur realm, t *testing.T) {
	param, k1 := keyOf(t, "k1")
	_, k3 := keyOf(t, "k3")
	_, k2 := keyOf(t, "k2")

	// The digest helper returns the bytes the fixture generator signed.
	expectDigest(t, DigestBind(alice, param, encodeB64(k1)), "alice_bind")

	// Bind: only as a direct user call, only for the caller's own address,
	// only with a signature over this chain and this realm path.
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "direct user call", func() {
		Bind(cross(cur), param, k1, sigOf(t, "alice_bind"))
	})
	testing.SetRealm(testing.NewUserRealm(bob))
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Bind(cross(cur), param, k1, sigOf(t, "alice_bind"))
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Bind(cross(cur), param, k1, sigOf(t, "alice_bind_wrong_chain"))
	})
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Bind(cross(cur), param, k1, sigOf(t, "alice_bind_wrong_realm"))
	})
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Bind(cross(cur), param, k2, sigOf(t, "alice_bind")) // signature by k1, key k2
	})
	uassert.Equal(t, "none", Status(alice))
	uassert.Equal(t, "none", Status(bob))

	Bind(cross(cur), param, k1, sigOf(t, "alice_bind"))
	uassert.Equal(t, "active", Status(alice))
	gotParam, gotPk := KeyOf(alice)
	uassert.Equal(t, param, gotParam)
	uassert.Equal(t, encodeB64(k1), gotPk)
	uassert.Equal(t, uint64(0), NonceOf(alice))

	// Replaying the bind, or binding another key with the account key alone.
	uassert.AbortsContains(t, cur, "already has a key", func() {
		Bind(cross(cur), param, k1, sigOf(t, "alice_bind"))
	})
	uassert.AbortsContains(t, cur, "already has a key", func() {
		Bind(cross(cur), param, k2, sigOf(t, "alice_rebind_k2"))
	})

	// Authorize: the signature names appX, so it fails from any other caller.
	expectDigest(t, DigestAuthorize(appX, alice, "hello"), "alice_auth_0")
	auth0 := sigOf(t, "alice_auth_0")
	testing.SetRealm(testing.NewCodeRealm(appY))
	uassert.AbortsContains(t, cur, "invalid signature for "+appY, func() {
		Authorize(cross(cur), alice, "hello", auth0)
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	uassert.AbortsContains(t, cur, "must be called by a realm", func() {
		Authorize(cross(cur), alice, "hello", auth0)
	})
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), alice, "hellO", auth0) // other payload
	})
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), alice, "hello", sigOf(t, "alice_bind")) // other action
	})
	uassert.Equal(t, uint64(0), NonceOf(alice))

	nonce, key := Authorize(cross(cur), alice, "hello", auth0)
	uassert.Equal(t, uint64(0), nonce)
	uassert.Equal(t, KeyID(k1), key)
	uassert.Equal(t, uint64(1), NonceOf(alice))

	// Replay of the same signature by the same realm.
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), alice, "hello", auth0)
	})

	// Rotate needs the current post-quantum key. The account key, an
	// all-zero signature, or a signature for another action are not enough.
	expectDigest(t, DigestRotate(alice, param, encodeB64(k3)), "alice_rotate_1")
	testing.SetRealm(testing.NewUserRealm(alice))
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Rotate(cross(cur), alice, param, k3, make([]byte, 7856))
	})
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Rotate(cross(cur), alice, param, k3, auth0)
	})
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Rotate(cross(cur), alice, param, k2, sigOf(t, "alice_rotate_1")) // signed for k3
	})
	uassert.AbortsContains(t, cur, "signature length", func() {
		Rotate(cross(cur), alice, param, k3, sigOf(t, "alice_rotate_1")[:7855])
	})
	uassert.AbortsContains(t, cur, "equals the current key", func() {
		Rotate(cross(cur), alice, param, k1, sigOf(t, "alice_rotate_1"))
	})

	testing.SetRealm(testing.NewUserRealm(mallory)) // anyone may submit a valid rotation
	Rotate(cross(cur), alice, param, k3, sigOf(t, "alice_rotate_1"))
	_, gotPk = KeyOf(alice)
	uassert.Equal(t, encodeB64(k3), gotPk)
	uassert.Equal(t, uint64(2), NonceOf(alice))
	// Replaying the rotation is refused (k3 is already current, and the
	// nonce has moved on, so the signature would not verify either).
	uassert.AbortsContains(t, cur, "equals the current key", func() {
		Rotate(cross(cur), alice, param, k3, sigOf(t, "alice_rotate_1"))
	})
	// The rotate signature is worthless for a rotation to any other key.
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Rotate(cross(cur), alice, param, k1, sigOf(t, "alice_rotate_1"))
	})

	// After rotation the old key is useless, the new one works.
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), alice, "hello", sigOf(t, "alice_auth_2_k1"))
	})
	nonce, key = Authorize(cross(cur), alice, "hello", sigOf(t, "alice_auth_2_k3"))
	uassert.Equal(t, uint64(2), nonce)
	uassert.Equal(t, KeyID(k3), key)

	// Revoke: the old key cannot, the current key can; then nothing works.
	expectDigest(t, DigestRevoke(alice), "alice_revoke_3")
	testing.SetRealm(testing.NewUserRealm(alice))
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Revoke(cross(cur), alice, sigOf(t, "alice_revoke_3_k1"))
	})
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Revoke(cross(cur), alice, make([]byte, 7856))
	})
	Revoke(cross(cur), alice, sigOf(t, "alice_revoke_3"))
	uassert.Equal(t, "revoked", Status(alice))
	uassert.False(t, IsActive(alice))

	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "was revoked", func() {
		Authorize(cross(cur), alice, "hello", sigOf(t, "alice_auth_2_k3"))
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	uassert.AbortsContains(t, cur, "was revoked", func() {
		Rotate(cross(cur), alice, param, k2, sigOf(t, "alice_rotate_1"))
	})
	uassert.AbortsContains(t, cur, "was revoked", func() {
		Revoke(cross(cur), alice, sigOf(t, "alice_revoke_3"))
	})
	// A valid proof of possession for a fresh key does not reopen the address.
	uassert.AbortsContains(t, cur, "cannot be bound again", func() {
		Bind(cross(cur), param, k2, sigOf(t, "alice_rebind_k2"))
	})
	uassert.Equal(t, uint64(4), NonceOf(alice))
}

// TestAcrossAddresses binds the same key to bob and carol and checks that a
// signature for bob cannot be spent for carol.
func TestAcrossAddresses(cur realm, t *testing.T) {
	param, k2 := keyOf(t, "k2")
	testing.SetRealm(testing.NewUserRealm(bob))
	Bind(cross(cur), param, k2, sigOf(t, "bob_bind"))
	// bob's proof of possession does not bind carol, even for the same key.
	testing.SetRealm(testing.NewUserRealm(carol))
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Bind(cross(cur), param, k2, sigOf(t, "bob_bind"))
	})
	Bind(cross(cur), param, k2, sigOf(t, "carol_bind"))

	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), carol, "hello", sigOf(t, "bob_auth_0"))
	})
	uassert.Equal(t, uint64(0), NonceOf(carol))
	Authorize(cross(cur), bob, "hello", sigOf(t, "bob_auth_0"))
	uassert.Equal(t, uint64(1), NonceOf(bob))
	uassert.Equal(t, uint64(0), NonceOf(carol))

	page := Render(string(bob))
	for _, want := range []string{"| status | active |", "| next nonce | 1 |", "| authorizations | 1 |", KeyID(k2), appX} {
		uassert.True(t, strings.Contains(page, want), "address page lacks "+want)
	}
}

// TestSHA2128f binds a 128f key and uses it once.
func TestSHA2128f(cur realm, t *testing.T) {
	param, kf := keyOf(t, "kf")
	uassert.Equal(t, ParamSHA2128f, param)
	expectDigest(t, DigestBind(dave, param, encodeB64(kf)), "dave_bind")
	testing.SetRealm(testing.NewUserRealm(dave))
	// The parameter set is part of the signed payload and fixes the length.
	uassert.AbortsContains(t, cur, "signature length", func() {
		Bind(cross(cur), ParamSHA2128s, kf, sigOf(t, "dave_bind"))
	})
	Bind(cross(cur), param, kf, sigOf(t, "dave_bind"))
	testing.SetRealm(testing.NewCodeRealm(appX))
	nonce, _ := Authorize(cross(cur), dave, "hello", sigOf(t, "dave_auth_0"))
	uassert.Equal(t, uint64(0), nonce)
}

// TestMalformedInputs covers wrong lengths and encodings. Over MsgCall, []byte
// arguments are base64-decoded by the VM keeper before the realm runs, so a
// malformed base64 transaction argument never reaches this code; that path is
// shown in docs/e2e-gnodev.md. The digest helpers take base64 strings and are
// checked here.
func TestMalformedInputs(cur realm, t *testing.T) {
	param, k1 := keyOf(t, "k1")
	sig := sigOf(t, "alice_bind")
	testing.SetRealm(testing.NewUserRealm(mallory))
	uassert.AbortsContains(t, cur, "public key must be 32 bytes", func() {
		Bind(cross(cur), param, k1[:31], sig)
	})
	uassert.AbortsContains(t, cur, "public key must be 32 bytes", func() {
		Bind(cross(cur), param, append(append([]byte{}, k1...), 0), sig)
	})
	uassert.AbortsContains(t, cur, "public key must be 32 bytes", func() {
		Bind(cross(cur), param, nil, sig)
	})
	uassert.AbortsContains(t, cur, "signature length", func() {
		Bind(cross(cur), param, k1, sig[:7855])
	})
	uassert.AbortsContains(t, cur, "signature length", func() {
		Bind(cross(cur), param, k1, append(append([]byte{}, sig...), 0))
	})
	uassert.AbortsContains(t, cur, "signature length", func() {
		Bind(cross(cur), param, k1, nil)
	})
	uassert.AbortsContains(t, cur, "unknown parameter set", func() {
		Bind(cross(cur), "SLH-DSA-SHAKE-128s", k1, sig)
	})
	uassert.AbortsContains(t, cur, "no post-quantum key", func() {
		Rotate(cross(cur), mallory, param, k1, sig)
	})
	uassert.AbortsContains(t, cur, "invalid address", func() {
		Revoke(cross(cur), address("g1notanaddress"), sig)
	})
	uassert.AbortsContains(t, cur, "lower case", func() {
		Revoke(cross(cur), address(strings.ToUpper(string(bob))), sig)
	})
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "payload longer", func() {
		Authorize(cross(cur), bob, strings.Repeat("x", MaxPayload+1), sig)
	})

	uassert.PanicsContains(t, cur, "not valid base64", func() { DigestBind(mallory, param, "%%%") })
	uassert.PanicsContains(t, cur, "public key must be 32 bytes", func() { DigestBind(mallory, param, "AAAA") })
	uassert.PanicsContains(t, cur, "unknown parameter set", func() { DigestBind(mallory, "128s", encodeB64(k1)) })
	uassert.PanicsContains(t, cur, "not valid base64", func() { DigestRotate(bob, param, "a b") })
	uassert.PanicsContains(t, cur, "no post-quantum key", func() { DigestRevoke(mallory) })
	uassert.PanicsContains(t, cur, "caller realm path is required", func() { DigestAuthorize("", bob, "x") })
	uassert.Equal(t, "none", Status(mallory))
}

func TestRender(t *testing.T) {
	home := Render("")
	for _, s := range []string{"## Totals", "## Recent activity", "## Signed message format", "`pqid/v1`", pqidPath} {
		uassert.True(t, strings.Contains(home, s), "home page lacks "+s)
	}
	uassert.True(t, strings.Contains(Render(string(mallory)), "No post-quantum key"))
	evil := Render("[x](https://example.com) <b>")
	uassert.False(t, strings.Contains(evil, "example.com"), "Render echoed its path")
	uassert.Equal(t, "/r/slhgno/pqid:"+string(bob), webPath(string(bob)))
}

// TestChainIDIsSigned checks that the chain ID in the message is the live
// one: under chain ID "other-chain" the realm encodes exactly the message
// of the alice_bind_wrong_chain fixture (which "dev" rejects above).
func TestChainIDIsSigned(t *testing.T) {
	param, k1 := keyOf(t, "k1")
	ctx := testing.GetContext()
	ctx.ChainID = "other-chain"
	testing.SetContext(ctx)
	got := encodeB64(encodeMessage(ActionBind, "", alice, 0, keyPayload(param, k1)))
	ctx.ChainID = "dev"
	testing.SetContext(ctx)
	expectDigest(t, got, "alice_bind_wrong_chain")
	expectDigest(t, encodeB64(encodeMessage(ActionBind, "", alice, 0, keyPayload(param, k1))), "alice_bind")
}
