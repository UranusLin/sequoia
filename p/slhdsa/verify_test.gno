package slhdsa

import (
	"strconv"
	"testing"
)

// sigVector is a valid (pk, msg, ctx, sig) tuple for the external interface.
type sigVector struct {
	name string
	pk   string
	ctx  string
	msg  string
	sig  string
}

func decodeVector(t *testing.T, v sigVector) (pk, msg, sig, ctx []byte) {
	return mustHex(t, v.pk), mustHex(t, v.msg), mustHex(t, v.sig), mustHex(t, v.ctx)
}

func findVector(t *testing.T, name string) sigVector {
	for _, v := range circlSHA2128s {
		if v.name == name {
			return v
		}
	}
	t.Fatalf("no vector %q", name)
	return sigVector{}
}

func clone(b []byte) []byte {
	c := make([]byte, len(b))
	copy(c, b)
	return c
}

func TestParams(t *testing.T) {
	p := sha2128s
	if p.pkLen != PublicKeySize || p.sigLen != SignatureSize {
		t.Fatalf("sizes: pk=%d sig=%d", p.pkLen, p.sigLen)
	}
	if p.wotsLen != 35 || p.len1 != 32 || p.len2 != 3 || p.csumLen != 2 || p.csumShft != 4 {
		t.Fatalf("WOTS+ params: len=%d len1=%d len2=%d csumLen=%d shift=%d", p.wotsLen, p.len1, p.len2, p.csumLen, p.csumShft)
	}
	if p.mdLen != 21 || p.treeLen != 7 || p.leafLen != 2 || p.treeBits != 54 || p.leafBits != 9 {
		t.Fatalf("digest split: md=%d tree=%d leaf=%d bits=%d/%d", p.mdLen, p.treeLen, p.leafLen, p.treeBits, p.leafBits)
	}

	f := sha2128f
	if f.pkLen != PublicKeySize || f.sigLen != SignatureSize128f {
		t.Fatalf("128f sizes: pk=%d sig=%d", f.pkLen, f.sigLen)
	}
	if f.mdLen != 25 || f.treeLen != 8 || f.leafLen != 1 || f.treeBits != 63 || f.leafBits != 3 {
		t.Fatalf("128f digest split: md=%d tree=%d leaf=%d bits=%d/%d", f.mdLen, f.treeLen, f.leafLen, f.treeBits, f.leafBits)
	}
}

func TestCirclVectors(t *testing.T) {
	if len(circlSHA2128s) != 7 {
		t.Fatalf("expected 7 vectors, got %d", len(circlSHA2128s))
	}
	for _, v := range circlSHA2128s {
		pk, msg, sig, ctx := decodeVector(t, v)
		if !Verify(pk, msg, sig, ctx) {
			t.Errorf("%s: valid signature rejected", v.name)
		}
	}
}

// TestInternalMatchesExternal checks the M' encoding of Algorithm 24: the
// external signature verifies through VerifyInternal on
// 0x00 || len(ctx) || ctx || msg, and not on msg alone.
func TestInternalMatchesExternal(t *testing.T) {
	for _, name := range []string{"msg1_ctxShort", "msg0_ctxEmpty"} {
		pk, msg, sig, ctx := decodeVector(t, findVector(t, name))
		mp := append([]byte{0, byte(len(ctx))}, ctx...)
		mp = append(mp, msg...)
		if !VerifyInternal(pk, mp, sig) {
			t.Errorf("%s: VerifyInternal rejected M'", name)
		}
		if VerifyInternal(pk, msg, sig) {
			t.Errorf("%s: VerifyInternal accepted M without the M' prefix", name)
		}
	}
}

// sigRegion names a byte range of the signature to tamper with.
type sigRegion struct {
	name string
	off  int
}

// signatureRegions returns one byte offset inside each structural part of
// an SLH-DSA signature: R, the secret value and the last authentication
// node of every FORS tree, and the first WOTS+ chain value and the last
// authentication node of every hypertree layer.
func signatureRegions(t *testing.T, p *params) []sigRegion {
	n := p.n
	regions := []sigRegion{{"R", 0}}
	forsStart := n
	for i := 0; i < p.k; i++ {
		tree := forsStart + i*(p.a+1)*n
		regions = append(regions,
			sigRegion{"FORS tree " + strconv.Itoa(i) + " sk", tree},
			sigRegion{"FORS tree " + strconv.Itoa(i) + " auth[a-1]", tree + p.a*n + n - 1})
	}
	htStart := forsStart + p.forsSigLen
	for j := 0; j < p.d; j++ {
		layer := htStart + j*p.xmssSigLen
		regions = append(regions,
			sigRegion{"HT layer " + strconv.Itoa(j) + " WOTS+ sig[0]", layer},
			sigRegion{"HT layer " + strconv.Itoa(j) + " WOTS+ sig[len-1]", layer + (p.wotsLen-1)*n + n/2},
			sigRegion{"HT layer " + strconv.Itoa(j) + " auth[h'-1]", layer + p.xmssSigLen - 1})
	}
	if total := n + p.forsSigLen + p.d*p.xmssSigLen; total != SignatureSize {
		t.Fatalf("signature layout adds up to %d bytes, want %d", total, SignatureSize)
	}
	return regions
}

func TestTamperedSignature(t *testing.T) {
	pk, msg, sig, ctx := decodeVector(t, findVector(t, "msg33_ctxEmpty"))
	if !Verify(pk, msg, sig, ctx) {
		t.Fatal("unmodified vector does not verify")
	}
	for _, r := range signatureRegions(t, sha2128s) {
		bad := clone(sig)
		bad[r.off] ^= 0x01
		if Verify(pk, msg, bad, ctx) {
			t.Errorf("flipped bit in %s (offset %d) still verifies", r.name, r.off)
		}
	}
}

func TestWrongInputs(t *testing.T) {
	pk, msg, sig, ctx := decodeVector(t, findVector(t, "msg1_ctxShort"))
	if !Verify(pk, msg, sig, ctx) {
		t.Fatal("unmodified vector does not verify")
	}

	badMsg := clone(msg)
	badMsg[0] ^= 0x80
	ctx255 := make([]byte, 255)
	ctx256 := make([]byte, 256)
	copy(ctx256, ctx)
	badSeed := clone(pk)
	badSeed[0] ^= 0x01
	badRoot := clone(pk)
	badRoot[PublicKeySize-1] ^= 0x01
	otherPK := mustHex(t, findVector(t, "msg0_ctx255").pk)

	cases := []struct {
		name              string
		pk, msg, sig, ctx []byte
	}{
		{"flipped message bit", pk, badMsg, sig, ctx},
		{"appended message byte", pk, append(clone(msg), 0), sig, ctx},
		{"empty message", pk, nil, sig, ctx},
		{"empty context", pk, msg, sig, nil},
		{"different context", pk, msg, sig, []byte("slh-gno tesT")},
		{"255-byte context", pk, msg, sig, ctx255},
		{"256-byte context", pk, msg, sig, ctx256},
		{"flipped PK.seed bit", badSeed, msg, sig, ctx},
		{"flipped PK.root bit", badRoot, msg, sig, ctx},
		{"other public key", otherPK, msg, sig, ctx},
		{"short public key", pk[:PublicKeySize-1], msg, sig, ctx},
		{"long public key", append(clone(pk), 0), msg, sig, ctx},
		{"nil public key", nil, msg, sig, ctx},
		{"truncated signature", pk, msg, sig[:SignatureSize-1], ctx},
		{"signature truncated to R", pk, msg, sig[:16], ctx},
		{"empty signature", pk, msg, nil, ctx},
		{"over-long signature", pk, msg, append(clone(sig), 0), ctx},
		{"all-zero signature", pk, msg, make([]byte, SignatureSize), ctx},
	}
	for _, c := range cases {
		if Verify(c.pk, c.msg, c.sig, c.ctx) {
			t.Errorf("%s: accepted", c.name)
		}
	}
	if VerifyInternal(pk[:PublicKeySize-1], msg, sig) || VerifyInternal(pk, msg, sig[:SignatureSize-1]) ||
		VerifyInternal(pk, msg, append(clone(sig), 0)) {
		t.Error("VerifyInternal accepted a wrong-length input")
	}
}

// TestMaxContext checks that a 255-byte context is accepted and that the
// 255-byte limit is enforced even when everything else is valid.
func TestMaxContext(t *testing.T) {
	pk, msg, sig, ctx := decodeVector(t, findVector(t, "msg1000_ctx255"))
	if len(ctx) != 255 || !Verify(pk, msg, sig, ctx) {
		t.Fatal("255-byte context vector does not verify")
	}
	if Verify(pk, msg, sig, append(clone(ctx), 0)) {
		t.Error("256-byte context accepted")
	}
}

func TestInputsNotModified(t *testing.T) {
	pk, msg, sig, ctx := decodeVector(t, findVector(t, "msg33_ctxShort"))
	pk0, msg0, sig0, ctx0 := clone(pk), clone(msg), clone(sig), clone(ctx)
	if !Verify(pk, msg, sig, ctx) || !Verify(pk, msg, sig, ctx) {
		t.Fatal("valid signature rejected")
	}
	if !bytesEqual(pk, pk0) || !bytesEqual(msg, msg0) || !bytesEqual(sig, sig0) || !bytesEqual(ctx, ctx0) {
		t.Error("Verify modified its inputs")
	}
}

// TestChainMatchesAlgorithm5 checks the optimized chain against a literal
// transcription of FIPS 205, Algorithm 5 built on thash.
func TestChainMatchesAlgorithm5(t *testing.T) {
	seed := mustHex(t, "000102030405060708090a0b0c0d0e0f")
	v := newVerifier(sha2128s, seed)
	var adrs adrsC
	adrs.setLayerAddress(3)
	adrs.setTreeAddress(0x0123456789abcd)
	adrs.setTypeAndClear(addrWotsHash)
	adrs.setKeyPairAddress(77)
	adrs.setChainAddress(5)
	for i := 0; i < 16; i++ {
		for s := 0; i+s < 16; s++ {
			x := mustHex(t, "f0e1d2c3b4a5968778695a4b3c2d1e0f")
			want := clone(x)
			ref := adrs
			for j := i; j < i+s; j++ {
				ref.setHashAddress(uint32(j))
				v.thash(&ref, want, nil, want)
			}
			got := adrs
			v.chain(x, i, s, &got)
			if !bytesEqual(x, want) || (s > 0 && got != ref) {
				t.Fatalf("chain(i=%d, s=%d) differs from Algorithm 5", i, s)
			}
		}
	}
}

// TestClimbMatchesSpec checks climb against a literal transcription of
// Algorithm 11, lines 6-18 (and the identical loop of Algorithm 17).
func TestClimbMatchesSpec(t *testing.T) {
	p := sha2128s
	n := p.n
	v := newVerifier(p, mustHex(t, "0f0e0d0c0b0a09080706050403020100"))
	auth := make([]byte, p.a*n)
	for i := range auth {
		auth[i] = byte(i*7 + 3)
	}
	for _, typ := range []byte{addrTree, addrForsTree} {
		for _, idx := range []uint32{0, 1, 2, 5, 170, 341, 511, 4095} {
			var adrs adrsC
			adrs.setLayerAddress(2)
			adrs.setTreeAddress(0x3fffffffffffff)
			adrs.setTypeAndClear(typ)
			adrs.setKeyPairAddress(9)
			start := idx
			if typ == addrForsTree {
				start = 13<<uint(p.a) + idx // tree 13 of the FORS forest
			}
			adrs.setTreeIndex(start)
			height := p.a
			want := mustHex(t, "00112233445566778899aabbccddeeff")
			got := clone(want)

			ref := adrs
			for j := 0; j < height; j++ {
				ref.setTreeHeight(uint32(j + 1))
				authJ := auth[j*n : (j+1)*n]
				if (idx>>uint(j))&1 == 0 {
					ref.setTreeIndex(ref.getTreeIndex() / 2)
					v.thash(&ref, want, authJ, want)
				} else {
					ref.setTreeIndex((ref.getTreeIndex() - 1) / 2)
					v.thash(&ref, authJ, want, want)
				}
			}
			v.climb(got, auth, height, idx, &adrs)
			if !bytesEqual(got, want) || adrs != ref {
				t.Fatalf("climb(type=%d, idx=%d) differs from the specification", typ, idx)
			}
		}
	}
}
