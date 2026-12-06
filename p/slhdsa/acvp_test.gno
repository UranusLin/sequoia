package slhdsa

import (
	"encoding/hex"
	"testing"
)

// acvpCase is one NIST ACVP SLH-DSA sigVer test case.
type acvpCase struct {
	tgID, tcID int
	external   bool // external "pure" interface (Verify) vs internal (VerifyInternal)
	want       bool // expected verdict from expectedResults.json
	reason     string
	pk         string
	ctx        string
	msg        string
	sig        string
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// TestACVPCounts guards against the generator silently dropping cases: the
// ACVP SLH-DSA-SHA2-128s pure and internal groups hold 14 cases each, of
// which 2 per group are valid signatures.
func TestACVPCounts(t *testing.T) {
	var ext, internal, valid, invalid int
	for _, c := range acvpSHA2128s {
		if c.external {
			ext++
		} else {
			internal++
		}
		if c.want {
			valid++
		} else {
			invalid++
		}
	}
	if ext != 14 || internal != 14 || valid != 4 || invalid != 24 {
		t.Fatalf("unexpected ACVP case counts: external=%d internal=%d valid=%d invalid=%d", ext, internal, valid, invalid)
	}
}

func TestACVPSHA2128s(t *testing.T) {
	passed := 0
	for _, c := range acvpSHA2128s {
		pk := mustHex(t, c.pk)
		msg := mustHex(t, c.msg)
		sig := mustHex(t, c.sig)
		var got bool
		if c.external {
			got = Verify(pk, msg, sig, mustHex(t, c.ctx))
		} else {
			got = VerifyInternal(pk, msg, sig)
		}
		if got != c.want {
			t.Errorf("tgId %d tcId %d (%s): got %v, want %v", c.tgID, c.tcID, c.reason, got, c.want)
			continue
		}
		passed++
	}
	t.Logf("ACVP SLH-DSA-SHA2-128s: %d/%d cases matched the expected verdict", passed, len(acvpSHA2128s))
}
