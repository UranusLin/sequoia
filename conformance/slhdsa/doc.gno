// Package conformance runs the full NIST ACVP SLH-DSA sigVer vector sets
// (SLH-DSA-SHA2-128s and -128f, 28 cases each) against
// gno.land/p/slhgno/slhdsa through its public API.
//
// It is test-only and is not meant to be deployed: the vector files are
// about 1.9 MB, above the 1 MB transaction limit, which is why they live
// here and not in the verifier's package directory.
package conformance
