# slh-gno: SLH-DSA signature verification in pure Gno

A stateless Gno package (`p/slhdsa`) that verifies **SLH-DSA** signatures as
specified in **FIPS 205** (Stateless Hash-Based Digital Signature Standard,
August 2024), the hash-based post-quantum signature scheme formerly known as
SPHINCS+.

- Parameter sets: **SLH-DSA-SHA2-128s** (primary) and **SLH-DSA-SHA2-128f**.
  Both use the SHA2 security-category-1 instantiation (FIPS 205 §11.2.1) and
  share all code; only the parameters differ.
- Verification only. No key generation or signing.
- Written from the FIPS 205 text. Conformance is checked against the NIST
  ACVP test vectors, and the code has no dependencies beyond Gno's
  `crypto/sha256`.

The module path is set in `p/slhdsa/gnomod.toml`.

## API

```go
const PublicKeySize = 32       // PK.seed || PK.root (both parameter sets)
const SignatureSize = 7856     // SLH-DSA-SHA2-128s
const SignatureSize128f = 17088 // SLH-DSA-SHA2-128f

// slh_verify (FIPS 205 Algorithm 24): pure signature with a context string
// (0 to 255 bytes; nil means empty).
func Verify(pk, msg, sig, ctx []byte) bool

// slh_verify_internal (Algorithm 20): msg is fed to H_msg as-is. Needed for
// the NIST internal-interface vectors; applications should use Verify.
func VerifyInternal(pk, msg, sig []byte) bool

// The same two functions for SLH-DSA-SHA2-128f.
func Verify128f(pk, msg, sig, ctx []byte) bool
func VerifyInternal128f(pk, msg, sig []byte) bool
```

The functions return `false` and do not panic when the public key or signature
has the wrong length, the context is longer than 255 bytes, or the signature is
malformed. They do not modify their arguments.

Pre-hash signatures (HashSLH-DSA, Algorithms 23/25) are not supported.

## Layout

| Path | Contents |
|---|---|
| `p/slhdsa/slhdsa.gno` | public API, `slh_verify`, `slh_verify_internal` |
| `p/slhdsa/trees.gno` | `chain`, `wots_pkFromSig`, `xmss_pkFromSig`, `ht_verify`, `fors_pkFromSig` |
| `p/slhdsa/hash.gno` | F/H/T_l and H_msg (MGF1-SHA-256), `base_2b` |
| `p/slhdsa/address.gno` | 22-byte compressed address ADRSc (Table 3) |
| `p/slhdsa/params.gno` | parameter sets and derived values |
| `tools/acvpconv` | converts the NIST ACVP JSON files into `acvp*_vectors_test.gno` |
| `tools/vecgen` | generates `vectors_test.gno` with Cloudflare CIRCL |

## Running the tests

Requires Gno (tested with v1.8.1).

```sh
export PATH=$HOME/.gno/bin:$PATH GNOROOT=$HOME/.gno/src
gno test -v ./p/slhdsa      # about 5 s wall clock on an Apple-silicon laptop
gno fmt -diff ./p/slhdsa/*.gno
gno lint ./p/slhdsa
```

What the tests cover:

- **NIST ACVP** (`TestACVPSHA2128s`, `TestACVPSHA2128f`): every
  SLH-DSA-SHA2-128s and -128f case from the ACVP-Server `SLH-DSA-sigVer-FIPS205`
  vector set, in both the external "pure" group (with context strings) and the
  internal-interface group. That is 14 + 14 cases per parameter set, 4 valid and
  24 invalid. The invalid cases include a modified R, modified FORS signature,
  modified hypertree signature, modified message, and signatures that are too
  short or too long. Pre-hash groups are skipped. The test checks these counts,
  so a converter bug cannot silently drop cases.
- **CIRCL vectors** (`TestCirclVectors`): 7 SLH-DSA-SHA2-128s signatures from
  an independent implementation. They cover message lengths 0, 1, 33 and 1000
  bytes, contexts of 0, 12 and 255 bytes, and two key pairs.
- **Tampering** (`TestTamperedSignature`): first checks that the vector
  verifies, then flips one bit at a time in R, in the secret value and in the
  authentication path of each of the 14 FORS trees, and in the first and last
  WOTS+ chain value and the authentication path of each of the 7 hypertree
  layers. The test also checks that the region offsets sum to 7,856 bytes.
- **Wrong inputs** (`TestWrongInputs`, `TestMaxContext`): wrong message, wrong
  or missing context, a 256-byte context, a changed PK.seed or PK.root, another
  key, public keys and signatures that are too short, too long, nil or all
  zero, and the wrong-length cases for `VerifyInternal`.
- **Interface consistency** (`TestInternalMatchesExternal`): `VerifyInternal`
  accepts `0x00 || len(ctx) || ctx || msg` and rejects the bare `msg`.
- **Optimized loops** (`TestChainMatchesAlgorithm5`, `TestClimbMatchesSpec`):
  the in-place `chain` and Merkle-path code is compared with direct
  transcriptions of the FIPS 205 pseudocode.

## Regenerating the vectors

NIST ACVP vectors (the JSON files are about 30 MB each and are not committed).
The committed files were made from ACVP-Server commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`:

```sh
mkdir -p acvp-data && cd acvp-data
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205
for f in prompt.json expectedResults.json internalProjection.json; do curl -sSfLO "$base/$f"; done
cd ../tools/acvpconv
go run . -in ../../acvp-data -pkg conformance -out ../../conformance/slhdsa/acvp_vectors_test.gno \
  -commit c719d09ba78c58c8a2083f0967c23fafb2e088bc
go run . -in ../../acvp-data -pkg conformance -param SLH-DSA-SHA2-128f -var acvpSHA2128f \
  -out ../../conformance/slhdsa/acvp128f_vectors_test.gno -commit c719d09ba78c58c8a2083f0967c23fafb2e088bc
```

The verdicts come from `expectedResults.json`. `internalProjection.json` is
read only for the failure-reason labels.

CIRCL vectors (deterministic, so the output is the same on every run):

```sh
cd tools/vecgen && go run . -out ../../p/slhdsa/vectors_test.gno
```

`vecgen` uses `github.com/cloudflare/circl/sign/slhdsa` v1.6.5 as a black-box
oracle. Keys come from a fixed SHA-256 counter stream and signatures use
deterministic signing. Each vector is checked with CIRCL's `Verify` before it is
written.

## Gas

Measured with `gno test -v -run TestGas ./p/slhdsa` (Gno v1.8.1). Each test
prints a `--- GAS:` line. `TestGasVerify` decodes one hex vector and calls
`Verify` once. `TestGasDecodeOnly` does the same work without the `Verify`
call, and is the baseline that gets subtracted.

| | message | context | test gas | decode-only baseline | **gas per verify** |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 33 B | empty | 160,468,390 | 121,596,407 | **≈ 38.9 M** |
| SLH-DSA-SHA2-128f | 3,775 B | 189 B | 448,953,168 | 339,223,636 | **≈ 109.7 M** |

The empty test (`TestGasEmpty`) costs about 0.35-0.6 M, which is negligible
here. The decode-only baseline is the one subtracted: hex-decoding a vector
inside the VM costs more than verifying it. The figures are identical from run
to run.

Each figure is for **one** signature. Cost varies a little between signatures
(WOTS+ chain lengths depend on the signed values) and grows slowly with message
length. In one-off measurements on four of the CIRCL 128s vectors (same method),
it ranged from 38.9 M (33-byte message) to 41.2 M (1,000-byte message,
255-byte context). The two rows above are not directly comparable, because the
128f row uses a much longer message.

The cost is mostly interpreter work around the hashes, not SHA-256 itself. A
bare loop of 2,000 native `sha256.Sum256` calls on 102-byte inputs costs about
8.6 M gas, while 128s verification needs on average about 2,100 hash calls,
around 1,850 of them WOTS+ chain steps. `chain` and the Merkle-path loop write
the address and running value straight into one reusable hash-input buffer
instead of calling the generic tweakable hash at every step. That cut the 128s
cost from about 80 M to 39 M gas. Both loops are tested against the literal
pseudocode.

For reference, Gno v1.8.1's default block gas limit is 3,000,000,000 (`tm2`
`MaxBlockMaxGas`), and so is `vm.DefaultQueryMaxGas`.

## Limits

- **Verification only.** Signing and key generation have to be done off-chain,
  for example with CIRCL.
- **Two parameter sets**, both SHA2 category 1: SLH-DSA-SHA2-128s and -128f.
  The SHAKE sets and the 192/256-bit sets are not implemented. The 192/256-bit
  SHA2 sets would need SHA-512 for H_msg, H and T_l, and Gno has no SHA-512.
  `newParams` refuses (panics on) any set with n ≠ 16. The pure
  and internal interfaces are supported; pre-hash HashSLH-DSA is not.
- **The package directory is too large to deploy as it stands.** `gno`'s
  `addpkg` uploads `_test.gno` files with the package (`MPUserAll`). The
  embedded vectors take about 2 MB: `acvp128f_vectors_test.gno` is 1.17 MB,
  `acvp_vectors_test.gno` 0.69 MB and `vectors_test.gno` 0.12 MB. Gno
  v1.8.1's default `MaxTxBytes` is 1 MB. Before deploying, the vector files
  (at least the 128f ACVP file) have to be moved out of the deployed
  directory, or the package deployed without them.
- **Gas measured with `gno test` only.** The package has not yet been deployed
  or called in a transaction on a Gno chain. Real transactions add the cost of
  receiving the 7.8 KB signature as an argument, plus storage and transaction
  overhead.
- **Not audited.** Conformance claims rest only on the tests above: 56 NIST
  ACVP cases (28 per parameter set), 7 cross-implementation vectors and the
  negative tests. Verification handles only public data, so the code makes no
  attempt at constant time.

## License

Not yet chosen.
