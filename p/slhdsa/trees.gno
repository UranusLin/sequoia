package slhdsa

// chain is the WOTS+ chaining function (FIPS 205, Algorithm 5). It applies F
// s times to the n-byte value x, starting at chain position i, in place.
// ADRS must already hold the layer, tree, key pair and chain address.
func (v *verifier) chain(x []byte, i, s int, adrs *adrsC) {
	for j := i; j < i+s; j++ {
		adrs.setHashAddress(uint32(j))
		v.thash(adrs, x, nil, x)
	}
}

// wotsPkFromSig is wots_pkFromSig (FIPS 205, Algorithm 8). sig is the
// len*n-byte WOTS+ signature and msg the n-byte signed value. The result is
// written to out (n bytes). adrs is modified (its chain and hash address).
func (v *verifier) wotsPkFromSig(sig, msg []byte, adrs *adrsC, out []byte) {
	p := v.p
	n := p.n
	w := p.w
	digits := v.base

	// Lines 1-7: message and checksum in base w.
	base2b(msg, uint(p.lgw), p.len1, digits)
	csum := 0
	for i := 0; i < p.len1; i++ {
		csum += w - 1 - digits[i]
	}
	csum <<= p.csumShft
	var csumBytes [8]byte // toByte(csum, csumLen); csumLen <= 8
	c := csum
	for i := p.csumLen - 1; i >= 0; i-- {
		csumBytes[i] = byte(c)
		c >>= 8
	}
	base2b(csumBytes[:p.csumLen], uint(p.lgw), p.len2, digits[p.len1:])

	// Lines 8-11: complete each chain. The signature value is copied into
	// tmp first so the caller's signature is never modified.
	tmp := v.tmp[:p.wotsLen*n]
	copy(tmp, sig[:p.wotsLen*n])
	for i := 0; i < p.wotsLen; i++ {
		adrs.setChainAddress(uint32(i))
		v.chain(tmp[i*n:(i+1)*n], digits[i], w-1-digits[i], adrs)
	}

	// Lines 12-15: compress with T_len.
	var wotspkADRS adrsC
	wotspkADRS = *adrs
	wotspkADRS.setTypeAndClear(addrWotsPK)
	wotspkADRS.setKeyPairAddress(adrs.getKeyPairAddress())
	v.thash(&wotspkADRS, tmp, nil, out)
}

// xmssPkFromSig is xmss_pkFromSig (FIPS 205, Algorithm 11). sigXMSS is the
// (len+h')*n-byte XMSS signature; msg is the n-byte signed value. adrs must
// hold the layer and tree address. The root is written to v.node, which may
// also be msg.
func (v *verifier) xmssPkFromSig(idx uint32, sigXMSS, msg []byte, adrs *adrsC) {
	p := v.p
	n := p.n

	// Lines 1-5.
	adrs.setTypeAndClear(addrWotsHash)
	adrs.setKeyPairAddress(idx)
	wotsSig := sigXMSS[:p.wotsLen*n]
	auth := sigXMSS[p.wotsLen*n : (p.wotsLen+p.hp)*n]
	v.wotsPkFromSig(wotsSig, msg, adrs, v.node)

	// Lines 6-18.
	adrs.setTypeAndClear(addrTree)
	adrs.setTreeIndex(idx)
	for k := 0; k < p.hp; k++ {
		adrs.setTreeHeight(uint32(k + 1))
		authK := auth[k*n : (k+1)*n]
		if (idx>>uint(k))&1 == 0 {
			adrs.setTreeIndex(adrs.getTreeIndex() / 2)
			v.thash(adrs, v.node, authK, v.node)
		} else {
			adrs.setTreeIndex((adrs.getTreeIndex() - 1) / 2)
			v.thash(adrs, authK, v.node, v.node)
		}
	}
}

// htVerify is ht_verify (FIPS 205, Algorithm 13).
func (v *verifier) htVerify(msg, sigHT []byte, idxTree uint64, idxLeaf uint32, pkRoot []byte) bool {
	p := v.p
	var adrs adrsC // toByte(0, 32), compressed
	adrs.setTreeAddress(idxTree)
	v.xmssPkFromSig(idxLeaf, sigHT[:p.xmssSigLen], msg, &adrs)
	for j := 1; j < p.d; j++ {
		idxLeaf = uint32(idxTree & ((uint64(1) << uint(p.hp)) - 1))
		idxTree >>= uint(p.hp)
		adrs.setLayerAddress(uint32(j))
		adrs.setTreeAddress(idxTree)
		v.xmssPkFromSig(idxLeaf, sigHT[j*p.xmssSigLen:(j+1)*p.xmssSigLen], v.node, &adrs)
	}
	return bytesEqual(v.node, pkRoot)
}

// forsPkFromSig is fors_pkFromSig (FIPS 205, Algorithm 17). adrs must hold
// the tree address, type FORS_TREE and the key pair address. The returned
// FORS public key is a fresh n-byte slice.
func (v *verifier) forsPkFromSig(sigFors, md []byte, adrs *adrsC) []byte {
	p := v.p
	n := p.n
	a := p.a
	indices := v.base[:p.k]
	base2b(md, uint(a), p.k, indices)

	roots := v.tmp[:p.k*n]
	for i := 0; i < p.k; i++ {
		off := i * (a + 1) * n
		sk := sigFors[off : off+n]
		auth := sigFors[off+n : off+(a+1)*n]
		node := roots[i*n : (i+1)*n]

		// Lines 4-6: leaf.
		adrs.setTreeHeight(0)
		adrs.setTreeIndex(uint32(i)<<uint(a) + uint32(indices[i]))
		v.thash(adrs, sk, nil, node)

		// Lines 8-18: climb to the root of tree i.
		for j := 0; j < a; j++ {
			adrs.setTreeHeight(uint32(j + 1))
			authJ := auth[j*n : (j+1)*n]
			if (indices[i]>>uint(j))&1 == 0 {
				adrs.setTreeIndex(adrs.getTreeIndex() / 2)
				v.thash(adrs, node, authJ, node)
			} else {
				adrs.setTreeIndex((adrs.getTreeIndex() - 1) / 2)
				v.thash(adrs, authJ, node, node)
			}
		}
	}

	// Lines 21-24: compress the k roots with T_k.
	var forspkADRS adrsC
	forspkADRS = *adrs
	forspkADRS.setTypeAndClear(addrForsRoots)
	forspkADRS.setKeyPairAddress(adrs.getKeyPairAddress())
	pk := make([]byte, n)
	v.thash(&forspkADRS, roots, nil, pk)
	return pk
}

// bytesEqual reports whether a and b hold the same bytes. Verification only
// handles public data, so this need not be constant time.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
