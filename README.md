# slh-gno: post-quantum keys for Gno.land addresses

A Gno.land account is controlled by a secp256k1 or ed25519 key, and a large quantum computer would break
both. This repository gives realms a second authority they can require: an **SLH-DSA** (FIPS 205) public key
bound to an address, with signatures verified on chain in pure Gno.

| Path | What |
|---|---|
| `p/slhdsa` | pure package: SLH-DSA-SHA2-128s and -128f signature verification (FIPS 205) |
| `r/pqid` | registry realm: binds a key to an address; `Authorize` lets other realms require a post-quantum signature |
| `r/pqvault` | vault realm built on `r/pqid`: ugnot per owner, withdrawable only with the owner's post-quantum signature |
| `tools/pqsign` | Go CLI: key file, gets the bytes to sign from the realm, signs with CIRCL, sends with gnokey |
| `conformance/slhdsa` | test-only package: the full NIST ACVP vector sets (1.9 MB, not deployed) |
| `tools/fixturegen` | Go: generates the signed realm test fixtures with CIRCL |
| `tools/e2e/gnodev-e2e.sh` | the end-to-end run on a local gnodev chain ([record](docs/e2e-gnodev.md)) |
| `tools/rename-ns.sh` | changes the placeholder namespace `slhgno` |
| `tools/vecgen`, `tools/acvpconv` | regenerate the `p/slhdsa` and ACVP test vectors |

The design and its reasoning are in [docs/design.md](docs/design.md). **Nothing here is audited.**

## Architecture

```
  owner's account key ─► Bind(paramSet, pk, sig)                direct user call; sig = proof of possession
  anyone ──────────────► Rotate(addr, newParamSet, newPk, sig)  sig by the CURRENT post-quantum key
  anyone ──────────────► Revoke(addr, sig)                      sig by the current key; permanent tombstone
                       ┌──────────────────────┐
                       │       r/pqid         │  per address: parameter set, public key, nonce,
                       │                      │  bound-at height, use count, revoked flag
  other realm ───────► │ Authorize(addr,      │  verifies with p/slhdsa, nonce++, emits event,
  (e.g. r/pqvault)     │   payload, sig)      │  panics on any failure
                       └──────────────────────┘
                                 ▲
  anyone ──► r/pqvault.Withdraw(owner, to, amount, sig)
               checks args and balance ─► pqid.Authorize(owner, "withdraw|to|amountugnot", sig)
               ─► debits the balance ─► banker sends the coins
```

Once an address has bound a key, the account key has no further power in `r/pqid`: it cannot rotate,
revoke, re-bind or authorise. In `r/pqvault` it can deposit but never withdraw.

### Signed message

Every signature is SLH-DSA "pure" `slh_sign` with context string `pqid/v1` over:

```
msg = lp(chain ID) || lp(pqid realm path) || lp(action) || lp(caller realm)
   || lp(address) || u64be(nonce) || lp(payload)            lp(x) = u32be(len(x)) || x
```

| action | caller realm | nonce | payload | signed by |
|---|---|---|---|---|
| `bind` | empty | 0 | lp(parameter set) \|\| public key | the new key |
| `rotate` | empty | current | lp(new parameter set) \|\| new public key | the current key |
| `revoke` | empty | current | empty | the current key |
| `authorize` | `cur.Previous().PkgPath()` of the realm calling `Authorize` | current | chosen by that realm | the current key |

Every variable-length field is length-prefixed, so distinct field tuples never encode to the same bytes.
Each public function fixes its own action, and `Authorize` takes the caller realm from `cur.Previous()`, not
from an argument. The nonce is per address and moves only when a call succeeds (failure panics, which
reverts the transaction).

Clients never assemble this by hand. `pqid.DigestBind`, `DigestRotate`, `DigestRevoke`, `DigestAuthorize`
and `pqvault.DigestWithdraw` return the exact message (base64) for the current chain ID and nonce, and
`pqsign` signs what they return. The format is implemented twice: in `r/pqid/message.gno` and, as a test
oracle, in `tools/fixturegen`. The realm tests check that both produce the same bytes.

### Interfaces

`r/pqid` (keys and signatures are `[]byte` arguments, passed base64-encoded in `gnokey maketx call -args`;
the VM keeper decodes them before the realm runs):

```go
func Bind(cur realm, paramSet string, pk []byte, sig []byte)
func Rotate(cur realm, addr address, newParamSet string, newPk []byte, sig []byte)
func Revoke(cur realm, addr address, sig []byte)
func Authorize(cur realm, addr address, payload string, sig []byte) (nonce uint64, keyID string)

func Status(addr address) string            // "none", "active", "revoked"
func IsActive(addr address) bool
func KeyOf(addr address) (paramSet, pkBase64 string)
func NonceOf(addr address) uint64
func DigestBind(addr address, paramSet, pkB64 string) string
func DigestRotate(addr address, newParamSet, newPkB64 string) string
func DigestRevoke(addr address) string
func DigestAuthorize(callerRealm string, addr address, payload string) string
```

`paramSet` is `SLH-DSA-SHA2-128s` (7,856-byte signatures) or `SLH-DSA-SHA2-128f` (17,088 bytes).
`Authorize` accepts only realm callers (`IsCode()` and not ephemeral), and payloads up to 1,024 bytes.
`Bind` accepts only a direct user call (`cur.Previous().IsUserCall()`) signed by the account's master key:
it refuses transactions signed by a session key (`runtime.GetSessionInfo`).

`r/pqvault`:

```go
func Deposit(cur realm)                   // maketx call -send <n>ugnot; caller must have an active pqid key
func Withdraw(cur realm, owner, to address, amount int64, sig []byte)
func DigestWithdraw(owner, to address, amount int64) string
func BalanceOf(owner address) int64
```

Both realms have `Render` pages: totals, recent activity, a per-address page (`:g1...`), the message format,
and the measured gas. Links are absolute gnoweb paths (`/r/slhgno/pqid:g1...`), and a path that is not an
address is not echoed into the page.

`p/slhdsa`:

```go
const PublicKeySize = 32         // PK.seed || PK.root (both parameter sets)
const SignatureSize = 7856       // SLH-DSA-SHA2-128s
const SignatureSize128f = 17088  // SLH-DSA-SHA2-128f

func Verify(pk, msg, sig, ctx []byte) bool          // slh_verify, Algorithm 24
func VerifyInternal(pk, msg, sig []byte) bool       // slh_verify_internal, Algorithm 20
func Verify128f(pk, msg, sig, ctx []byte) bool
func VerifyInternal128f(pk, msg, sig []byte) bool
```

The `p/slhdsa` functions return `false` (they do not panic) on wrong lengths, a context over 255 bytes or a
malformed signature, and do not modify their arguments. Pre-hash HashSLH-DSA is not supported.

## Running it

Requires Gno v1.8.1 and Go (the tools use `github.com/cloudflare/circl` v1.6.5).

```sh
export PATH=$HOME/.gno/bin:$PATH GNOROOT=$HOME/.gno/src

gno test ./...                      # all four Gno packages, about 5 s
gno test -v ./r/pqid ./r/pqvault    # realm tests only
(cd tools/pqsign && go test ./...)
gno fmt -diff ./p/slhdsa/*.gno ./r/pqid/*.gno ./r/pqvault/*.gno ./conformance/slhdsa/*.gno
gno lint ./p/slhdsa ./r/pqid ./r/pqvault ./conformance/slhdsa

tools/e2e/gnodev-e2e.sh 2>&1 | tee .scratch/e2e.log   # local chain, see docs/e2e-gnodev.md
```

### Using pqsign against a chain

```sh
cd tools/pqsign && go build -o pqsign .
./pqsign keygen -out alice.key                       # SLH-DSA-SHA2-128s by default; file mode 0600
./pqsign bind     -key alice.key -addr g1alice... -from alice            # prints the gnokey command
./pqsign bind     -key alice.key -addr g1alice... -from alice -broadcast # or runs it
./pqsign withdraw -key alice.key -owner g1alice... -to g1bob... -amount 1000000 -from anyone -broadcast
./pqsign rotate   -key alice.key -new alice2.key -addr g1alice... -from anyone -broadcast
./pqsign revoke   -key alice2.key -addr g1alice... -from anyone -broadcast
./pqsign sign     -key alice.key -msg <base64 from any Digest helper>   # for other realms
```

Network flags: `-remote` (default `127.0.0.1:26657`), `-chainid` (default `dev`), `-pqid`, `-vault`, `-home`
(gnokey home), `-gas-wanted` (default 300,000,000), `-gas-fee`, `-simulate`, `-insecure-password-stdin`.
Before signing, pqsign prints the decoded message and refuses if its action, address, chain ID, registry
path, (for withdraw) caller realm, or payload differ from what the command asked for: the payload must
carry the key being bound or rotated to, or the requested recipient and amount. So a wrong or hostile RPC
endpoint cannot obtain a signature for another key or recipient. `pqsign sign` signs any pqid message and
only displays it.

### Deploying

The module paths use the placeholder namespace `slhgno` (`gno.land/p/slhgno/slhdsa`,
`gno.land/r/slhgno/pqid`, `gno.land/r/slhgno/pqvault`). To change it:

```sh
tools/rename-ns.sh <namespace>     # rewrites the paths and regenerates the signed test fixtures
gno test ./...
```

This was checked with a namespace of a different length: all Gno and Go tests pass after the rename. Deploy
in dependency order, `p/slhdsa`, then `r/pqid`, then `r/pqvault`, with `gnokey maketx addpkg`. Nothing here
has been deployed to a public network.

Package directories, as uploaded by `addpkg` (test files included): `p/slhdsa` 228 KB, `r/pqid` 236 KB,
`r/pqvault` 88 KB, all under the 1 MB transaction limit. The realm directories are mostly signed test
fixtures.

## What the tests show

25 Gno tests in four packages, plus 3 Go tests for pqsign (message parsing, payload checks, shell quoting). Realm test signatures are real: `tools/fixturegen`
makes them with CIRCL from deterministic keys (Gno cannot sign), and regenerating them gives identical
files.

**`p/slhdsa`** (15 tests):
- One valid NIST ACVP case per parameter set, plus the same case with the last bit flipped.
- 7 CIRCL signatures (messages of 0-1,000 bytes, contexts of 0-255 bytes, two key pairs).
- 50 single-bit flips: R, each of the 14 FORS trees (secret value and auth path), and each of the 7 hypertree
  layers (first and last WOTS+ value, auth path). Each flip must be rejected.
- Wrong message, context, key, lengths (short, long, nil, all zero), a 256-byte context, and
  `VerifyInternal` consistency.
- The in-place `chain` and Merkle-path loops against literal transcriptions of FIPS 205 Algorithms 5, 11
  and 17.
- Gas measurement tests.

**`conformance/slhdsa`** (2 tests): every SLH-DSA-SHA2-128s and -128f sigVer case of the NIST ACVP-Server
set (vsId 53), pure external and internal interface: 28 cases per parameter set (4 valid, 24 invalid), with
the counts checked. It moved out of `p/slhdsa` so the deployed package stays under 1 MB.

**`r/pqid`** (7 tests):
- Message encoding pinned byte for byte. The Digest helpers equal the generator's independent encoding.
  The live chain ID is the one signed: under chain ID `other-chain` the realm produces the wrong-chain
  fixture's bytes.
- Bind: refused from a realm caller (direct user call only). Refused for another address using someone
  else's proof of possession, for a signature over another chain ID, for another registry path, and for a
  different key. Then accepted. A replay is refused, and so is a second key bound with the account key alone.
- Authorize: refused from another realm (cross-realm replay), from a user call, with another payload, and
  with a signature for another action. Then accepted; it returns nonce 0 and the key ID, and the nonce
  becomes 1. The same signature replayed is refused.
- Across addresses: bob and carol bind the same key, and bob's signature is refused for carol. Carol's
  nonce does not move.
- Rotate: refused with a zero signature, with a signature for another action, with a signature for another
  new key, and with a truncated signature. Then accepted when submitted by an unrelated account. Afterwards
  the old key's signature is refused, and the new key's is accepted.
- Revoke: refused with the old key and with a zero signature. Then accepted, after which Authorize, Rotate,
  Revoke and a fresh valid Bind for the address are all refused (tombstone).
- SLH-DSA-SHA2-128f bind and authorize. A 128f signature under the 128s parameter set is refused.
- Malformed inputs: 31- and 33-byte and nil keys, wrong signature lengths, an unknown parameter set, an
  invalid address, a non-lower-case address, an oversized payload, and malformed base64 in the Digest helpers.
- Render pages.

**`r/pqvault`** (1 scenario test):
- Deposit: refused without an active pqid key, from a realm caller, with another denom, with mixed coins,
  and with nothing sent.
- Two owners, so that balance limits are per owner.
- Withdrawal refused when the owner calls it without a signature, with a zero signature, or with the valid
  signature but another recipient or amount. Refused for zero and negative amounts, for more than the
  owner's balance (even when the vault holds more), and for invalid or upper-case addresses. After all of
  these, the balances, the recipient's coins and the nonce are unchanged.
- A valid withdrawal submitted by a third party moves coins through the banker. The same withdrawal
  replayed is refused, and pqid refuses its signature when another realm presents it.
- After a rotation, the old key's withdrawal is refused and the new key's succeeds. The other owner's
  balance and nonce are untouched.

**End to end** on gnodev ([docs/e2e-gnodev.md](docs/e2e-gnodev.md)): keygen, bind, deposit. The owner's
account-key-only withdrawal is refused on chain, in a block. A signed withdrawal from a relayer delivers
the coins to a fresh address. Rotate, and the old key's withdrawal is refused on chain. The new key's
withdrawal succeeds. Malformed base64 is refused by the VM keeper before the realm runs.

What the tests do not cover:
- The `gno test` runs share realm state between tests and cannot show a real state revert. "State
  unchanged after a failure" holds because every check, including verification, runs before any write.
  The on-chain revert is shown only by the gnodev run.
- Malformed base64 in a transaction argument cannot be tested in `gno test`, because the keeper decodes it
  outside the VM.
- The session-key refusal in `Bind` is not exercised: neither `gno test` nor the gnodev run creates a
  session.

## Measured numbers

**`gno test`** (`gno test -v -run TestGas ./p/slhdsa`). Each figure is the gas of a test that decodes one hex
vector and calls `Verify`, minus a baseline test doing the same work without the call:

| | message | context | test gas | decode-only baseline | **gas per verify** |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 33 B | empty | 160,466,774 | 121,596,407 | **≈ 38.9 M** |
| SLH-DSA-SHA2-128f | 3,775 B | 189 B | 448,951,552 | 339,223,636 | **≈ 109.7 M** |

On four CIRCL 128s vectors, the cost ranged from 38.9 M (33-byte message) to 41.2 M (1,000-byte message,
255-byte context), measured the same way. Most of the cost is interpreter work around about 2,100 SHA-256
calls. Hashing WOTS+ chains and Merkle paths in one reusable buffer cut it from about 80 M to 39 M.

**gnodev** (GAS USED from gnokey, Gno v1.8.1, 128s keys; [docs/e2e-gnodev.md](docs/e2e-gnodev.md)):

| transaction | recorded run | all logged runs |
|---|---|---|
| `pqid.Bind` | 48,703,823 | 47.0 M - 50.4 M |
| `pqvault.Deposit` | 6,209,859 | 6.2 M |
| `pqvault.Withdraw` (one `Authorize`) | 54,269,401 / 54,549,324 | 52.3 M - 55.4 M |
| `pqid.Rotate` | 50,172,276 | 48.5 M - 50.8 M |
| failed `Withdraw` (bad signature, in a block) | 49,167,861 / 49,596,858 | 48.1 M - 50.9 M |
| `addpkg` of a copy of `p/slhdsa` (228 KB) | 272,517,862, storage delta 22,617 bytes | one run |

Gas varies between keys and signatures because WOTS+ chain lengths depend on the signed values. Gno
v1.8.1's default block gas limit is 3,000,000,000; gnodev's is 10,000,000,000. Signatures arrive as `[]byte`
arguments, which the keeper base64-decodes natively. Decoding the same 7,856 bytes in Gno costs about 52 M
gas (`gno test`), more than the verification itself. Deploy gas and storage deposit for the two realms
were not measured: after an `addpkg` of a new path, gnodev reloaded the node and the replay broke the run
(details in the e2e record).

## Limits and open risks

- **Not audited.** The conformance claims rest on the tests above. Verification handles only public data,
  so no attempt at constant time is made.
- **Verification only.** Keys and signatures are made off chain (pqsign uses CIRCL). Two parameter sets,
  both SHA2 category 1. The SHAKE sets and the 192/256-bit sets are not implemented: the latter need
  SHA-512, which Gno does not have.
- **Losing the post-quantum key locks the vault funds for good.** The same happens after a Revoke, or
  after rotating to a key you do not hold: Rotate requires no proof of possession for the new key. No
  recovery path exists by design.
- **Revoke is permanent.** A revoked address can never bind again, so an attacker who later breaks the
  account key cannot bind their own key. The cost is that the address can never use pqid again.
- **One nonce per address across all realms.** Two signatures prepared at the same nonce, for two realms or
  two withdrawals, cannot both be used. The second must be re-signed.
- **Signatures are not bound to a deadline or block height.** An unused signature stays valid until the
  nonce moves.
- **Failed attempts cost the submitter about 49 M gas.** The cost lands on whoever submits a bad
  signature, not on the owner.
- **Trust in the calling realm.** `Authorize` proves that the key signed this payload for this realm. What
  the payload means is the calling realm's business. A realm that signs ambiguous payloads, or acts without
  checking the result, is not protected.
- **The Render gas figures are static text** from the gnodev runs, not live measurements.
- **Binding is first come, first served.** Anyone who holds the account key before the owner binds can bind
  their own post-quantum key first, and the owner cannot undo that. Bind early.
- **Untested on a public network.** Interrealm rules were checked against v1.8.1 (`gno test` and gnodev),
  not against a live testnet node.

## Regenerating test data

Signed realm fixtures (deterministic, so the output is identical on every run):

```sh
cd tools/fixturegen && go run . -root ../..        # add -ns <namespace> after a rename
```

CIRCL vectors for `p/slhdsa`:

```sh
cd tools/vecgen && go run . -out ../../p/slhdsa/vectors_test.gno
```

NIST ACVP vectors. The JSON files are about 30 MB each and are not committed. The committed files were
made from ACVP-Server commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`:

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

The verdicts come from `expectedResults.json`. `internalProjection.json` is read only for the failure-reason
labels. The two ACVP cases kept in `p/slhdsa/acvp_sample_test.gno` (128s tgId 19 tcId 258, 128f tgId 1
tcId 1) are verbatim copies of entries in those files.

## Differences from docs/design.md

- `Bind` and `Rotate` take an explicit parameter-set argument, and the parameter set is part of the signed
  payload.
- The message has an explicit caller-realm field: empty, except for `authorize`.
- `Authorize` returns the consumed nonce and the key ID (the vault shows the key ID in its history).
- `Authorize` refuses calls from users and from ephemeral `/e/` realms; `Bind` refuses session keys.
- Keys and signatures are `[]byte` parameters rather than strings. On the wire they are still base64, but
  the VM keeper decodes them, so malformed base64 never reaches the realm, and the decoding costs no VM gas.
- The Digest helpers return the full message to sign (base64), not a hash. SLH-DSA hashes internally.
- The vault holds ugnot only.

## License

Not yet chosen.
