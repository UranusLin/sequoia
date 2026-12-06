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
