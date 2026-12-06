package slhdsa

import (
	"encoding/hex"
	"testing"
)

// acvpCase is one NIST ACVP SLH-DSA sigVer test case. The full ACVP sets
// are run by conformance/slhdsa; this package keeps one valid case per
// parameter set so that a deployed copy still carries a NIST check.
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

func TestACVPSample(t *testing.T) {
	check := func(c acvpCase, verify func(pk, msg, sig, ctx []byte) bool) {
		if !c.external || !c.want {
			t.Fatalf("tcId %d: sample must be a valid external case", c.tcID)
		}
		pk, msg, sig, ctx := mustHex(t, c.pk), mustHex(t, c.msg), mustHex(t, c.sig), mustHex(t, c.ctx)
		if !verify(pk, msg, sig, ctx) {
			t.Errorf("tgId %d tcId %d: valid signature rejected", c.tgID, c.tcID)
		}
		bad := clone(sig)
		bad[len(bad)-1] ^= 0x01
		if verify(pk, msg, bad, ctx) {
			t.Errorf("tgId %d tcId %d: signature with flipped last bit accepted", c.tgID, c.tcID)
		}
	}
	check(acvpSampleSHA2128s[0], Verify)
	check(acvpSampleSHA2128f[0], Verify128f)
}
