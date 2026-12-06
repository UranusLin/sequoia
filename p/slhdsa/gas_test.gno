package slhdsa

import "testing"

// Gas measurement. `gno test -v -run 'TestGas' ./p/slhdsa` prints a
// "--- GAS:" line per test. The cost of one verification is
//
//	GAS(TestGasVerify) - GAS(TestGasDecodeOnly)
//
// TestGasDecodeOnly does everything TestGasVerify does except the Verify
// call (mostly hex-decoding the 7,856-byte signature); TestGasEmpty is the
// fixed per-test overhead.

const gasVector = "msg33_ctxEmpty"

func TestGasEmpty(t *testing.T) {}

func TestGasDecodeOnly(t *testing.T) {
	pk, msg, sig, ctx := decodeVector(t, findVector(t, gasVector))
	_, _, _, _ = pk, msg, sig, ctx
}

func TestGasVerify(t *testing.T) {
	pk, msg, sig, ctx := decodeVector(t, findVector(t, gasVector))
	if !Verify(pk, msg, sig, ctx) {
		t.Fatal("valid signature rejected")
	}
}

// SLH-DSA-SHA2-128f: one valid external-interface ACVP case (tgId 1,
// tcId 1: 3,775-byte message, 189-byte context).
func gas128fCase(t *testing.T) (pk, msg, sig, ctx []byte) {
	for _, c := range acvpSampleSHA2128f {
		if c.tcID == 1 {
			return mustHex(t, c.pk), mustHex(t, c.msg), mustHex(t, c.sig), mustHex(t, c.ctx)
		}
	}
	t.Fatal("ACVP tcId 1 not found")
	return nil, nil, nil, nil
}

func TestGas128fDecodeOnly(t *testing.T) {
	pk, msg, sig, ctx := gas128fCase(t)
	_, _, _, _ = pk, msg, sig, ctx
}

func TestGas128fVerify(t *testing.T) {
	pk, msg, sig, ctx := gas128fCase(t)
	if !Verify128f(pk, msg, sig, ctx) {
		t.Fatal("valid signature rejected")
	}
}
