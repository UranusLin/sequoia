package pqid

import (
	"strconv"
	"strings"
	"testing"

	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/uassert/v0"
)

// TestEncodeMessage pins the wire format with a hand-written expectation, so
// a change to encodeMessage cannot go unnoticed even if the fixtures are
// regenerated along with it.
func TestEncodeMessage(cur realm, t *testing.T) {
	uassert.Equal(t, pqidPath, selfPath)
	kid := []byte(strings.Repeat("K", 32))
	got := encodeMessage("act", "gno.land/r/x", "g1a", 0x2122232425262728, kid, 0x0102030405060708, 0x1112131415161718, []byte("p|q"))
	want := "\x00\x00\x00\x03dev" +
		"\x00\x00\x00" + string([]byte{byte(len(pqidPath))}) + pqidPath +
		"\x00\x00\x00\x03act" +
		"\x00\x00\x00\x0cgno.land/r/x" +
		"\x00\x00\x00\x03g1a" +
		"\x21\x22\x23\x24\x25\x26\x27\x28" +
		strings.Repeat("K", 32) +
		"\x01\x02\x03\x04\x05\x06\x07\x08" +
		"\x11\x12\x13\x14\x15\x16\x17\x18" +
		"\x00\x00\x00\x03p|q"
	uassert.Equal(t, want, string(got))
	uassert.PanicsContains(t, cur, "key ID must be 32 bytes", func() { encodeMessage("act", "", "g1a", 0, kid[:31], 0, 0, nil) })

	// Moving bytes between adjacent fields changes the encoding.
	a := encodeMessage("authorize", "gno.land/r/ab", string(alice), 0, kid, 1, 9, []byte("c"))
	b := encodeMessage("authorize", "gno.land/r/a", string(alice), 0, kid, 1, 9, []byte("bc"))
	uassert.NotEqual(t, string(a), string(b))
	// The epoch and the key ID are signed.
	uassert.NotEqual(t, string(a), string(encodeMessage("authorize", "gno.land/r/ab", string(alice), 2, kid, 1, 9, []byte("c"))))
	uassert.NotEqual(t, string(a), string(encodeMessage("authorize", "gno.land/r/ab", string(alice), 0, keyHash(nil), 1, 9, []byte("c"))))
	uassert.Equal(t, KeyID([]byte("x")), encodeHex(keyHash([]byte("x"))[:8]))
	uassert.Equal(t, "\x00\x00\x00\x11SLH-DSA-SHA2-128s\x01\x02", string(keyPayload(ParamSHA2128s, []byte{1, 2})))

	// Standalone IDs equal the generator's independent derivation, and
	// carry the whole SHA-256 (64 hex digits).
	for _, name := range []string{"k1", "k4", "kf"} {
		param, pk := keyOf(t, name)
		uassert.Equal(t, fxKeys[name].id, standaloneID(param, pk))
		uassert.Equal(t, fxKeys[name].id, StandaloneID(param, encodeB64(pk)))
		uassert.Equal(t, 3+64, len(fxKeys[name].id))
	}
	// The parameter set is part of the derivation.
	_, k1 := keyOf(t, "k1")
	uassert.NotEqual(t, standaloneID(ParamSHA2128s, k1), standaloneID(ParamSHA2128f, k1))
}

// TestIDKinds checks that the two ID syntaxes are disjoint and strict.
func TestIDKinds(cur realm, t *testing.T) {
	uassert.Equal(t, KindAddress, kindOf(string(alice)))
	uassert.Equal(t, KindStandalone, kindOf(fxKeys["k4"].id))
	sa := fxKeys["k4"].id
	for _, bad := range []string{
		sa[:len(sa)-1],                    // 63 hex digits
		sa + "0",                          // 65
		sa[:43],                           // 40 hex digits: the old, truncated form
		"pq1" + strings.ToUpper(sa[3:]),   // upper-case hex
		"pq1" + strings.Repeat("g", 64),   // not hex
		strings.ToUpper(string(alice)),    // upper-case address
		"g1notanaddress", "", "pq", "pq1", // malformed
	} {
		uassert.PanicsContains(t, cur, "pqid: ", func() { kindOf(bad) }, "accepted ID "+bad)
	}
	uassert.False(t, address(sa).IsValid(), "a standalone ID parses as an address")
	// 10 hex digits after "pq1" and the last 6: 64 bits, not the 44 of the
	// earlier 7+4 abbreviation.
	uassert.Equal(t, sa[:13]+"..."+sa[61:], ShortID(sa))
	uassert.Equal(t, 13+3+6, len(ShortID(sa)))
	uassert.Equal(t, string(alice)[:13]+"..."+string(alice)[34:], ShortID(string(alice)))
	uassert.Equal(t, "short", ShortID("short"))
}

// TestAddressIdentity walks alice through bind, authorize in two realms,
// rotate and revoke, and tries every replay along the way.
func TestAddressIdentity(cur realm, t *testing.T) {
	testing.SetHeight(height)
	param, k1 := keyOf(t, "k1")
	_, k2 := keyOf(t, "k2")
	_, k3 := keyOf(t, "k3")
	id := string(alice)

	expectDigest(t, DigestBind(alice, param, encodeB64(k1), dl), "alice_bind")

	// Bind: only as a direct user call, only for the caller's own address,
	// only with a signature over this chain and this realm path, and only
	// before the deadline.
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "direct user call", func() {
		Bind(cross(cur), param, k1, dl, sigOf(t, "alice_bind"))
	})
	testing.SetRealm(testing.NewUserRealm(bob))
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Bind(cross(cur), param, k1, dl, sigOf(t, "alice_bind"))
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	for _, name := range []string{"alice_bind_wrong_chain", "alice_bind_wrong_realm"} {
		uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
			Bind(cross(cur), param, k1, dl, sigOf(t, name))
		})
	}
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Bind(cross(cur), param, k2, dl, sigOf(t, "alice_bind")) // signature by k1, key k2
	})
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Bind(cross(cur), param, k1, dl+1, sigOf(t, "alice_bind")) // deadline is signed
	})
	uassert.AbortsContains(t, cur, "signature expired", func() {
		Bind(cross(cur), param, k1, expired, sigOf(t, "alice_bind_expired"))
	})
	uassert.Equal(t, "none", Status(id))

	Bind(cross(cur), param, k1, dl, sigOf(t, "alice_bind"))
	uassert.Equal(t, "active", Status(id))
	uassert.Equal(t, KindAddress, KindOf(id))
	gotParam, gotPk := KeyOf(id)
	uassert.Equal(t, param, gotParam)
	uassert.Equal(t, encodeB64(k1), gotPk)

	uassert.AbortsContains(t, cur, "already has a key", func() {
		Bind(cross(cur), param, k1, dl, sigOf(t, "alice_bind"))
	})
	uassert.AbortsContains(t, cur, "already has a key", func() {
		Bind(cross(cur), param, k2, dl, sigOf(t, "alice_rebind_k2"))
	})

	// Authorize: the signature names appX, so it fails from any other caller.
	expectDigest(t, DigestAuthorize(appX, id, dl, "hello"), "alice_x0")
	expectDigest(t, DigestAuthorize(appY, id, dl, "hello"), "alice_y0")
	x0 := sigOf(t, "alice_x0")
	testing.SetRealm(testing.NewCodeRealm(appY))
	uassert.AbortsContains(t, cur, "invalid signature for "+appY, func() {
		Authorize(cross(cur), id, dl, "hello", x0)
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	uassert.AbortsContains(t, cur, "must be called by a realm", func() {
		Authorize(cross(cur), id, dl, "hello", x0)
	})
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), id, dl, "hellO", x0) // other payload
	})
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), id, dl-1, "hello", x0) // other deadline
	})
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), id, dl, "hello", sigOf(t, "alice_bind")) // other action
	})

	nonce, epoch, key := Authorize(cross(cur), id, dl, "hello", x0)
	uassert.Equal(t, uint64(0), nonce)
	uassert.Equal(t, uint64(0), epoch)
	uassert.Equal(t, KeyID(k1), key)
	uassert.Equal(t, uint64(1), RealmNonceOf(id, appX))

	// Replay of the same signature by the same realm.
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), id, dl, "hello", x0)
	})

	// Nonces are per realm: appX's activity did not invalidate the signature
	// prepared for appY at its nonce 0.
	uassert.Equal(t, uint64(0), RealmNonceOf(id, appY))
	testing.SetRealm(testing.NewCodeRealm(appY))
	nonce, _, _ = Authorize(cross(cur), id, dl, "hello", sigOf(t, "alice_y0"))
	uassert.Equal(t, uint64(0), nonce)
	uassert.Equal(t, uint64(1), RealmNonceOf(id, appY))
	uassert.Equal(t, uint64(1), RealmNonceOf(id, appX))
	uassert.Equal(t, uint64(0), NonceOf(id)) // the registry counter did not move

	// Deadline: accepted up to and including the deadline height, refused
	// after it. The digest helper refuses an expired deadline too.
	testing.SetRealm(testing.NewCodeRealm(appX))
	testing.SetHeight(expired + 1)
	uassert.AbortsContains(t, cur, "signature expired", func() {
		Authorize(cross(cur), id, expired, "hello", sigOf(t, "alice_x1_expired"))
	})
	uassert.PanicsContains(t, cur, "signature expired", func() { DigestAuthorize(appX, id, expired, "hello") })
	testing.SetHeight(expired)
	expectDigest(t, DigestAuthorize(appX, id, expired, "hello"), "alice_x1_expired")
	Authorize(cross(cur), id, expired, "hello", sigOf(t, "alice_x1_expired"))
	uassert.Equal(t, uint64(2), RealmNonceOf(id, appX))
	testing.SetHeight(height)

	// Rotate needs the current key's signature AND the new key's proof of
	// possession, both over the same rotation.
	expectDigest(t, DigestRotate(id, param, encodeB64(k3), dl), "alice_rotate")
	expectDigest(t, DigestRotateNew(id, param, encodeB64(k3), dl), "alice_rotate_new")
	rot, rotNew := sigOf(t, "alice_rotate"), sigOf(t, "alice_rotate_new")
	testing.SetRealm(testing.NewUserRealm(alice))
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Rotate(cross(cur), id, param, k3, dl, make([]byte, 7856), rotNew)
	})
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Rotate(cross(cur), id, param, k3, dl, rotNew, rot) // the two signatures swapped
	})
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Rotate(cross(cur), id, param, k2, dl, rot, rotNew) // signed for k3
	})
	// Bad proofs by the new key: none, by the old key, the current key's
	// signature twice, and a valid k3 proof made for another identity.
	uassert.AbortsContains(t, cur, "by the new key", func() {
		Rotate(cross(cur), id, param, k3, dl, rot, make([]byte, 7856))
	})
	uassert.AbortsContains(t, cur, "by the new key", func() {
		Rotate(cross(cur), id, param, k3, dl, rot, rot)
	})
	uassert.AbortsContains(t, cur, "by the new key", func() {
		Rotate(cross(cur), id, param, k3, dl, rot, sigOf(t, "alice_rotate_bob_new"))
	})
	uassert.AbortsContains(t, cur, "signature length", func() {
		Rotate(cross(cur), id, param, k3, dl, rot, rotNew[:7855])
	})
	uassert.AbortsContains(t, cur, "equals the current key", func() {
		Rotate(cross(cur), id, param, k1, dl, rot, rotNew)
	})
	testing.SetHeight(dl + 1)
	uassert.AbortsContains(t, cur, "signature expired", func() {
		Rotate(cross(cur), id, param, k3, dl, rot, rotNew)
	})
	testing.SetHeight(height)
	uassert.Equal(t, encodeB64(k1), keyB64(id))

	testing.SetRealm(testing.NewUserRealm(mallory)) // anyone may submit a valid rotation
	Rotate(cross(cur), id, param, k3, dl, rot, rotNew)
	uassert.Equal(t, encodeB64(k3), keyB64(id))
	uassert.Equal(t, uint64(1), NonceOf(id))
	uassert.Equal(t, uint64(2), RealmNonceOf(id, appX)) // realm nonces are untouched
	uassert.AbortsContains(t, cur, "equals the current key", func() {
		Rotate(cross(cur), id, param, k3, dl, rot, rotNew)
	})

	// After rotation the old key is useless at the same realm nonce; the new
	// key works.
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), id, dl, "hello", sigOf(t, "alice_x2_k1"))
	})
	nonce, epoch, key = Authorize(cross(cur), id, dl, "hello", sigOf(t, "alice_x2_k3"))
	uassert.Equal(t, uint64(2), nonce)
	uassert.Equal(t, uint64(1), epoch)
	uassert.Equal(t, KeyID(k3), key)

	// Revoke: the old key cannot, the current key can; then nothing works.
	expectDigest(t, DigestRevoke(id, dl), "alice_revoke")
	testing.SetRealm(testing.NewUserRealm(alice))
	uassert.AbortsContains(t, cur, "invalid signature by the current key", func() {
		Revoke(cross(cur), id, dl, sigOf(t, "alice_revoke_k1"))
	})
	Revoke(cross(cur), id, dl, sigOf(t, "alice_revoke"))
	uassert.Equal(t, "revoked", Status(id))
	uassert.False(t, IsActive(id))
	// A revoked identity keeps its epoch and key, but is not active: p/pqadmin
	// relies on the first value.
	active, ep, kid := KeyStateOf(id)
	uassert.False(t, active)
	uassert.Equal(t, uint64(1), ep)
	uassert.Equal(t, KeyID(k3), kid)

	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "was revoked", func() {
		Authorize(cross(cur), id, dl, "hello", sigOf(t, "alice_x2_k3"))
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	uassert.AbortsContains(t, cur, "was revoked", func() {
		Rotate(cross(cur), id, param, k2, dl, rot, rotNew)
	})
	uassert.AbortsContains(t, cur, "was revoked", func() {
		Revoke(cross(cur), id, dl, sigOf(t, "alice_revoke"))
	})
	// A valid proof of possession for a fresh key does not reopen the address.
	uassert.AbortsContains(t, cur, "cannot be created again", func() {
		Bind(cross(cur), param, k2, dl, sigOf(t, "alice_rebind_k2"))
	})
	uassert.PanicsContains(t, cur, "already exists or was revoked", func() { DigestBind(alice, param, encodeB64(k2), dl) })
	uassert.Equal(t, uint64(2), NonceOf(id))
}

// TestStandalone registers k4's standalone identity through a third party,
// uses it, rotates it (the ID stays) and revokes it.
func TestStandalone(cur realm, t *testing.T) {
	testing.SetHeight(height)
	param, k4 := keyOf(t, "k4")
	_, k5 := keyOf(t, "k5")
	_, k1 := keyOf(t, "k1")
	sa := fxKeys["k4"].id
	expectDigest(t, DigestRegister(param, encodeB64(k4), dl), "k4_register")

	// mallory submits it: the key holder needs no account.
	testing.SetRealm(testing.NewUserRealm(mallory))
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Register(cross(cur), param, k4, dl, sigOf(t, "k4_register_as_bind")) // other action
	})
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Register(cross(cur), param, k1, dl, sigOf(t, "k4_register")) // other key, other ID
	})
	uassert.AbortsContains(t, cur, "signature expired", func() {
		Register(cross(cur), param, k4, expired, sigOf(t, "k4_register_expired"))
	})
	// The bind fixture of an address does not register anything either.
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Register(cross(cur), param, k1, dl, sigOf(t, "alice_bind"))
	})
	// A realm may submit it too.
	testing.SetRealm(testing.NewCodeRealm(appY))
	got := Register(cross(cur), param, k4, dl, sigOf(t, "k4_register"))
	uassert.Equal(t, sa, got)
	uassert.Equal(t, KindStandalone, KindOf(sa))
	uassert.Equal(t, "active", Status(sa))
	uassert.AbortsContains(t, cur, "already has a key", func() {
		Register(cross(cur), param, k4, dl, sigOf(t, "k4_register"))
	})

	testing.SetRealm(testing.NewCodeRealm(appX))
	nonce, _, _ := Authorize(cross(cur), sa, dl, "hello", sigOf(t, "k4_x0"))
	uassert.Equal(t, uint64(0), nonce)

	testing.SetRealm(testing.NewUserRealm(mallory))
	Rotate(cross(cur), sa, param, k5, dl, sigOf(t, "k4_rotate"), sigOf(t, "k4_rotate_new"))
	uassert.Equal(t, encodeB64(k5), keyB64(sa))
	uassert.Equal(t, "", KindOf(fxKeys["k5"].id)) // the ID did not change
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), sa, dl, "hello", sigOf(t, "k4_x1_k4")) // the replaced key
	})
	Authorize(cross(cur), sa, dl, "hello", sigOf(t, "k4_x1_k5"))

	testing.SetRealm(testing.NewUserRealm(mallory))
	Revoke(cross(cur), sa, dl, sigOf(t, "k4_revoke"))
	uassert.Equal(t, "revoked", Status(sa))
	// k4's own proof of possession cannot bring the ID back.
	uassert.AbortsContains(t, cur, "cannot be created again", func() {
		Register(cross(cur), param, k4, dl, sigOf(t, "k4_register"))
	})
	_ = k5
}

// TestAcrossIdentities binds the same key to bob and carol and checks that a
// signature for bob cannot be spent for carol.
func TestAcrossIdentities(cur realm, t *testing.T) {
	testing.SetHeight(height)
	param, k2 := keyOf(t, "k2")
	testing.SetRealm(testing.NewUserRealm(bob))
	Bind(cross(cur), param, k2, dl, sigOf(t, "bob_bind"))
	testing.SetRealm(testing.NewUserRealm(carol))
	uassert.AbortsContains(t, cur, "invalid proof-of-possession", func() {
		Bind(cross(cur), param, k2, dl, sigOf(t, "bob_bind"))
	})
	Bind(cross(cur), param, k2, dl, sigOf(t, "carol_bind"))

	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "invalid signature", func() {
		Authorize(cross(cur), string(carol), dl, "hello", sigOf(t, "bob_x0"))
	})
	Authorize(cross(cur), string(bob), dl, "hello", sigOf(t, "bob_x0"))
	uassert.Equal(t, uint64(1), RealmNonceOf(string(bob), appX))
	uassert.Equal(t, uint64(0), RealmNonceOf(string(carol), appX))

	// Deadline window: bob_x1_far has deadline height+MaxDeadlineWindow.
	// One block earlier it is one block too far ahead and is refused before
	// any signature work; at the bound it is accepted.
	far := height + MaxDeadlineWindow
	uassert.Equal(t, int64(MaxDeadlineWindow), DeadlineWindow())
	testing.SetHeight(height - 1)
	uassert.AbortsContains(t, cur, "is more than 28800 blocks after height 99", func() {
		Authorize(cross(cur), string(bob), far, "hello", sigOf(t, "bob_x1_far"))
	})
	uassert.PanicsContains(t, cur, "is more than", func() { DigestAuthorize(appX, string(bob), far, "hello") })
	uassert.Equal(t, uint64(1), RealmNonceOf(string(bob), appX))
	testing.SetHeight(height)
	expectDigest(t, DigestAuthorize(appX, string(bob), far, "hello"), "bob_x1_far")
	nonce, _, _ := Authorize(cross(cur), string(bob), far, "hello", sigOf(t, "bob_x1_far"))
	uassert.Equal(t, uint64(1), nonce)

	page := Render(string(bob))
	for _, want := range []string{"| kind | address |", "| status | active |", "| `" + appX + "` | 2 |",
		"| authorizations | 2 |", "| epoch (rotations) | 0 |", KeyID(k2), "Irreversible"} {
		uassert.True(t, strings.Contains(page, want), "identity page lacks "+want)
	}
}

// TestRotateBack is the stale-signature case: frank signs an authorization
// with key k1 and does not submit it, rotates k1 -> k2 -> k1, and the held
// signature (same key, same realm, same realm nonce 0) is still refused,
// because it names epoch 0 and the identity is at epoch 2. Rotation also
// refuses signatures that name the wrong epoch.
func TestRotateBack(cur realm, t *testing.T) {
	testing.SetHeight(height)
	param, k1 := keyOf(t, "k1")
	_, k2 := keyOf(t, "k2")
	id := string(frank)
	testing.SetRealm(testing.NewUserRealm(frank))
	Bind(cross(cur), param, k1, dl, sigOf(t, "frank_bind"))
	expectDigest(t, DigestAuthorize(appX, id, dl, "hello"), "frank_x0")
	held := sigOf(t, "frank_x0") // signed at epoch 0, never submitted
	uassert.Equal(t, uint64(0), EpochOf(id))

	testing.SetRealm(testing.NewUserRealm(mallory))
	expectDigest(t, DigestRotate(id, param, encodeB64(k2), dl), "frank_rotate")
	Rotate(cross(cur), id, param, k2, dl, sigOf(t, "frank_rotate"), sigOf(t, "frank_rotate_new"))
	uassert.Equal(t, uint64(1), EpochOf(id))
	expectDigest(t, DigestRotate(id, param, encodeB64(k1), dl), "frank_rotate_back")
	expectDigest(t, DigestRotateNew(id, param, encodeB64(k1), dl), "frank_rotate_back_new")
	Rotate(cross(cur), id, param, k1, dl, sigOf(t, "frank_rotate_back"), sigOf(t, "frank_rotate_back_new"))
	uassert.Equal(t, uint64(2), EpochOf(id))
	uassert.Equal(t, encodeB64(k1), keyB64(id))
	uassert.Equal(t, uint64(0), RealmNonceOf(id, appX)) // the realm nonce did not move

	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "invalid signature for "+appX, func() {
		Authorize(cross(cur), id, dl, "hello", held)
	})
	expectDigest(t, DigestAuthorize(appX, id, dl, "hello"), "frank_x0_e2")
	nonce, epoch, key := Authorize(cross(cur), id, dl, "hello", sigOf(t, "frank_x0_e2"))
	uassert.Equal(t, uint64(0), nonce)
	uassert.Equal(t, uint64(2), epoch)
	uassert.Equal(t, KeyID(k1), key)
	page := Render(id)
	uassert.True(t, strings.Contains(page, "| epoch (rotations) | 2 |"))

	// Key history: every epoch's key stays readable, so a signature from any
	// epoch can be re-verified from its stored fields after the rotations.
	for e, want := range []string{encodeB64(k1), encodeB64(k2), encodeB64(k1)} {
		p, pk, since := KeyAt(id, uint64(e))
		uassert.Equal(t, param, p)
		uassert.Equal(t, want, pk, "key at epoch "+strconv.Itoa(e))
		uassert.Equal(t, height, since)
	}
	_, none, _ := KeyAt(id, 3)
	uassert.Equal(t, "", none)
	_, none, _ = KeyAt(string(mallory), 0)
	uassert.Equal(t, "", none)
	uassert.True(t, strings.Contains(page, "## Earlier keys"), "identity page lists earlier keys")
	uassert.True(t, strings.Contains(page, "| 1 | "+param+" | `"+KeyID(k2)+"` | `"+encodeB64(k2)+"` |"), "epoch 1 row")
	// The held signature, never submitted, re-verifies against the rebuilt
	// epoch-0 message, and the submitted one against epoch 2.
	expectDigest(t, AuthorizedMessage(appX, id, 0, 0, dl, "hello"), "frank_x0")
	uassert.True(t, verify(param, k1, decodeB64("m", AuthorizedMessage(appX, id, 0, 0, dl, "hello")), held))
	expectDigest(t, AuthorizedMessage(appX, id, 2, 0, dl, "hello"), "frank_x0_e2")
	uassert.False(t, verify(param, k1, decodeB64("m", AuthorizedMessage(appX, id, 1, 0, dl, "hello")), held))
	uassert.PanicsContains(t, cur, "has no key at epoch 3", func() { AuthorizedMessage(appX, id, 3, 0, dl, "hello") })
	uassert.PanicsContains(t, cur, "caller realm path is required", func() { AuthorizedMessage("", id, 0, 0, dl, "hello") })
	active, ep, kid := KeyStateOf(id)
	uassert.True(t, active)
	uassert.Equal(t, uint64(2), ep)
	uassert.Equal(t, KeyID(k1), kid)
	active, _, kid = KeyStateOf(string(mallory))
	uassert.False(t, active)
	uassert.Equal(t, "", kid)
}

// TestSHA2128f binds a 128f key and uses it once.
func TestSHA2128f(cur realm, t *testing.T) {
	testing.SetHeight(height)
	param, kf := keyOf(t, "kf")
	uassert.Equal(t, ParamSHA2128f, param)
	expectDigest(t, DigestBind(dave, param, encodeB64(kf), dl), "dave_bind")
	testing.SetRealm(testing.NewUserRealm(dave))
	// The parameter set is part of the signed payload and fixes the length.
	uassert.AbortsContains(t, cur, "signature length", func() {
		Bind(cross(cur), ParamSHA2128s, kf, dl, sigOf(t, "dave_bind"))
	})
	Bind(cross(cur), param, kf, dl, sigOf(t, "dave_bind"))
	testing.SetRealm(testing.NewCodeRealm(appX))
	nonce, _, _ := Authorize(cross(cur), string(dave), dl, "hello", sigOf(t, "dave_x0"))
	uassert.Equal(t, uint64(0), nonce)
}

// TestMalformedInputs covers wrong lengths and encodings. Over MsgCall, []byte
// arguments are base64-decoded by the VM keeper before the realm runs, so a
// malformed base64 transaction argument never reaches this code. The digest
// helpers take base64 strings and are checked here.
func TestMalformedInputs(cur realm, t *testing.T) {
	testing.SetHeight(height)
	param, k1 := keyOf(t, "k1")
	sig := sigOf(t, "alice_bind")
	testing.SetRealm(testing.NewUserRealm(mallory))
	uassert.AbortsContains(t, cur, "public key must be 32 bytes", func() {
		Bind(cross(cur), param, k1[:31], dl, sig)
	})
	uassert.AbortsContains(t, cur, "public key must be 32 bytes", func() {
		Register(cross(cur), param, append(append([]byte{}, k1...), 0), dl, sig)
	})
	uassert.AbortsContains(t, cur, "public key must be 32 bytes", func() {
		Register(cross(cur), param, nil, dl, sig)
	})
	uassert.AbortsContains(t, cur, "signature length", func() {
		Register(cross(cur), param, k1, dl, sig[:7855])
	})
	uassert.AbortsContains(t, cur, "signature length", func() {
		Register(cross(cur), param, k1, dl, nil)
	})
	uassert.AbortsContains(t, cur, "unknown parameter set", func() {
		Register(cross(cur), "SLH-DSA-SHAKE-128s", k1, dl, sig)
	})
	uassert.AbortsContains(t, cur, "signature expired", func() {
		Register(cross(cur), param, k1, -1, sig)
	})
	uassert.AbortsContains(t, cur, "no identity", func() {
		Rotate(cross(cur), string(mallory), param, k1, dl, sig, sig)
	})
	uassert.AbortsContains(t, cur, "invalid ID", func() {
		Revoke(cross(cur), "g1notanaddress", dl, sig)
	})
	uassert.AbortsContains(t, cur, "lower case", func() {
		Revoke(cross(cur), strings.ToUpper(string(bob)), dl, sig)
	})
	uassert.AbortsContains(t, cur, "invalid standalone ID", func() {
		Revoke(cross(cur), "pq1xyz", dl, sig)
	})
	testing.SetRealm(testing.NewCodeRealm(appX))
	uassert.AbortsContains(t, cur, "payload longer", func() {
		Authorize(cross(cur), string(bob), dl, strings.Repeat("x", MaxPayload+1), sig)
	})

	uassert.PanicsContains(t, cur, "not valid base64", func() { DigestBind(mallory, param, "%%%", dl) })
	uassert.PanicsContains(t, cur, "public key must be 32 bytes", func() { DigestRegister(param, "AAAA", dl) })
	uassert.PanicsContains(t, cur, "unknown parameter set", func() { DigestRegister("128s", encodeB64(k1), dl) })
	uassert.PanicsContains(t, cur, "signature expired", func() { DigestRegister(param, encodeB64(k1), height-1) })
	uassert.PanicsContains(t, cur, "not valid base64", func() { DigestRotate(string(bob), param, "a b", dl) })
	uassert.PanicsContains(t, cur, "no identity", func() { DigestRevoke(string(mallory), dl) })
	uassert.PanicsContains(t, cur, "caller realm path is required", func() { DigestAuthorize("", string(bob), dl, "x") })
	uassert.Equal(t, "none", Status(string(mallory)))
	uassert.Equal(t, "none", Status("not an id")) // read helpers do not panic
}

func TestRender(t *testing.T) {
	testing.SetHeight(height)
	// 45 synthetic standalone records, so the identity list has three pages.
	for i := 0; i < 45; i++ {
		id := "pq1" + strings.Repeat("0", 62) + string("0123456789abcdef"[i/16]) + string("0123456789abcdef"[i%16])
		records.Set(id, &record{kind: KindStandalone, paramSet: ParamSHA2128s, pk: make([]byte, 32), realms: avl.NewTree()})
	}
	home := Render("")
	for _, s := range []string{"## Totals", "## Identities", "## Recent activity", "## Signed message format",
		"`pqid/v3`", pqidPath, "Irreversible", "?page=2", "u64be(epoch) || key ID (32 bytes)", "at most 28800 blocks"} {
		uassert.True(t, strings.Contains(home, s), "home page lacks "+s)
	}
	uassert.Equal(t, pageSize, strings.Count(home, "| standalone |")+strings.Count(home, "| address |"))
	p3 := Render("?page=3")
	uassert.True(t, strings.Contains(p3, "**3**"), "page 3 picker")
	uassert.True(t, strings.Contains(Render("?page=99"), "None on this page"))
	uassert.True(t, strings.Contains(Render("?page=x&size=1000"), "**1**"), "size parameter is ignored")
	uassert.Equal(t, pageSize, strings.Count(Render("?size=1000"), "| standalone |")+strings.Count(Render("?size=1000"), "| address |"))

	uassert.True(t, strings.Contains(Render(string(mallory)), "No such identity"))
	evil := Render("[x](https://example.com) <b>")
	uassert.False(t, strings.Contains(evil, "example.com"), "Render echoed its path")
	uassert.Equal(t, "/r/slhgno/pqid:"+string(bob), webPath(string(bob)))
	// Tables abbreviate IDs and link to the full ID.
	first := "pq1" + strings.Repeat("0", 64)
	uassert.True(t, strings.Contains(home, "| ["+ShortID(first)+"](/r/slhgno/pqid:"+first+") | standalone |"), "abbreviated row")
}

// TestEventRing: the activity log keeps the latest maxEvents events, newest
// first, and each call writes one cell (the ring replaced a slice that was
// rewritten whole on every call).
func TestEventRing(t *testing.T) {
	before := nEvents
	for i := 0; i < maxEvents+7; i++ {
		logEvent("test", "pq1x", "", uint64(i), "k")
	}
	got := recentEvents()
	uassert.Equal(t, maxEvents, len(got))
	uassert.Equal(t, uint64(maxEvents+6), got[0].nonce)
	uassert.Equal(t, uint64(7), got[maxEvents-1].nonce)
	uassert.Equal(t, before+maxEvents+7, nEvents)
	// The ring is a cycle of exactly maxEvents cells.
	c, n := lastEvent.next, 1
	for ; c != lastEvent; c = c.next {
		n++
	}
	uassert.Equal(t, maxEvents, n)
}

// TestChainIDIsSigned checks that the chain ID in the message is the live
// one: under chain ID "other-chain" the realm encodes exactly the message
// of the alice_bind_wrong_chain fixture (which "dev" rejects above).
func TestChainIDIsSigned(t *testing.T) {
	param, k1 := keyOf(t, "k1")
	ctx := testing.GetContext()
	ctx.ChainID = "other-chain"
	testing.SetContext(ctx)
	got := encodeB64(encodeMessage(ActionBind, "", string(alice), 0, keyHash(k1), 0, dl, keyPayload(param, k1)))
	ctx.ChainID = "dev"
	testing.SetContext(ctx)
	expectDigest(t, got, "alice_bind_wrong_chain")
	expectDigest(t, encodeB64(encodeMessage(ActionBind, "", string(alice), 0, keyHash(k1), 0, dl, keyPayload(param, k1))), "alice_bind")
}
