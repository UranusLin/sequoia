package pqid

import (
	"encoding/base64"
	"testing"
)

// Fixture types filled by fixtures_test.gno (tools/fixturegen).
type fxKey struct {
	param string
	pk    string // base64
	id    string // standalone ID, computed independently by the generator
}

type fxSig struct {
	key string // name in fxKeys
	msg string // base64 of the signed pqid/v2 message
	sig string // base64 SLH-DSA signature
}

// Test addresses: testutils.TestAddress(name). tools/fixturegen uses the same.
const (
	alice   = address("g1v9kxjcm9ta047h6lta047h6lta047h6lzd40gh")
	bob     = address("g1vfhkyh6lta047h6lta047h6lta047h6l03vdhu")
	carol   = address("g1vdshymmvta047h6lta047h6lta047h6l2asz94")
	dave    = address("g1v3shve2lta047h6lta047h6lta047h6lel7d9l")
	mallory = address("g1d4skcmr0wfu47h6lta047h6lta047h6lz9cwc9")

	pqidPath = "gno.land/r/slhgno/pqid"
	appX     = "gno.land/r/slhgno/appx" // the realm the authorize fixtures are signed for
	appY     = "gno.land/r/slhgno/appy"

	dl      = int64(1000) // deadline of most fixtures; tests run below it
	expired = int64(50)   // deadline of the *_expired fixtures
	height  = int64(100)  // block height the tests run at
)

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("fixture is not base64: %v", err)
	}
	return b
}

func fx(t *testing.T, name string) fxSig {
	t.Helper()
	f, ok := fxSigs[name]
	if !ok {
		t.Fatalf("no fixture %q", name)
	}
	return f
}

func sigOf(t *testing.T, name string) []byte { return unb64(t, fx(t, name).sig) }

func keyOf(t *testing.T, name string) (string, []byte) {
	t.Helper()
	k, ok := fxKeys[name]
	if !ok {
		t.Fatalf("no key %q", name)
	}
	return k.param, unb64(t, k.pk)
}

// expectDigest checks that a realm digest helper returns the exact bytes the
// independent Go encoder in tools/fixturegen signed.
func expectDigest(t *testing.T, got string, fixture string) {
	t.Helper()
	if want := fx(t, fixture).msg; got != want {
		t.Fatalf("digest for %s differs from the fixture message\n got: %s\nwant: %s", fixture, got, want)
	}
}

// keyB64 returns the current public key of id, base64.
func keyB64(id string) string {
	_, pk := KeyOf(id)
	return pk
}
