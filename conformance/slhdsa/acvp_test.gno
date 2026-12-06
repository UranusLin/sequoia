package conformance

import (
	"encoding/hex"
	"testing"

	"gno.land/p/slhgno/slhdsa"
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

// checkCounts guards against the generator silently dropping cases: each
// ACVP parameter set has a pure external group and an internal group of 14
// cases each, of which 2 per group are valid signatures.
func checkCounts(t *testing.T, cases []acvpCase) {
	t.Helper()
	var ext, internal, valid, invalid int
	for _, c := range cases {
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

// runACVP checks every case against the expected verdict.
func runACVP(t *testing.T, name string, cases []acvpCase,
	verifyExt func(pk, msg, sig, ctx []byte) bool,
	verifyInt func(pk, msg, sig []byte) bool,
) {
	checkCounts(t, cases)
	passed := 0
	for _, c := range cases {
		pk := mustHex(t, c.pk)
		msg := mustHex(t, c.msg)
		sig := mustHex(t, c.sig)
		var got bool
		if c.external {
			got = verifyExt(pk, msg, sig, mustHex(t, c.ctx))
		} else {
			got = verifyInt(pk, msg, sig)
		}
		if got != c.want {
			t.Errorf("tgId %d tcId %d (%s): got %v, want %v", c.tgID, c.tcID, c.reason, got, c.want)
			continue
		}
		passed++
	}
	t.Logf("ACVP %s: %d/%d cases matched the expected verdict", name, passed, len(cases))
}

func TestACVPSHA2128s(t *testing.T) {
	runACVP(t, "SLH-DSA-SHA2-128s", acvpSHA2128s, slhdsa.Verify, slhdsa.VerifyInternal)
}

func TestACVPSHA2128f(t *testing.T) {
	runACVP(t, "SLH-DSA-SHA2-128f", acvpSHA2128f, slhdsa.Verify128f, slhdsa.VerifyInternal128f)
}
