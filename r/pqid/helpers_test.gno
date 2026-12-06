package pqid

// Test addresses: testutils.TestAddress(name). tools/fixturegen uses the same.
const (
	alice   = address("g1v9kxjcm9ta047h6lta047h6lta047h6lzd40gh")
	bob     = address("g1vfhkyh6lta047h6lta047h6lta047h6l03vdhu")
	carol   = address("g1vdshymmvta047h6lta047h6lta047h6l2asz94")
	dave    = address("g1v3shve2lta047h6lta047h6lta047h6lel7d9l")
	frank   = address("g1veexzmntta047h6lta047h6lta047h6lthxxu5")
	mallory = address("g1d4skcmr0wfu47h6lta047h6lta047h6lz9cwc9")

	pqidPath = "gno.land/r/slhgno/pqid"
	appX     = "gno.land/r/slhgno/appx" // the realm the authorize fixtures are signed for
	appY     = "gno.land/r/slhgno/appy"

	dl      = int64(1000) // deadline of most fixtures; tests run below it
	expired = int64(50)   // deadline of the *_expired fixtures
	height  = int64(100)  // block height the tests run at
)

func encodeHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// keyB64 returns the current public key of id, base64.
func keyB64(id string) string {
	_, pk := KeyOf(id)
	return pk
}
