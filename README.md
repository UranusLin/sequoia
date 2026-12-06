# Sequoia: post-quantum authorisation for Gno.land realms

A Gno.land account is controlled by a secp256k1 or ed25519 key, and a large quantum computer would break
both. Sequoia gives realms a second authority they can require: an **SLH-DSA** (FIPS 205) key held by a
*pqid identity*, verified on chain in pure Gno. An identity is either bound to an address or **standalone**:
a key with no account at all, whose transactions anyone (a relayer) can submit.

**Nothing here is audited.** Nothing has been deployed to a public network.

| Path | What |
|---|---|
| `p/slhdsa` | pure package: SLH-DSA-SHA2-128s and -128f signature verification (FIPS 205) |
| `r/pqid` | identity registry; `Authorize` lets any realm require a post-quantum signature |
| `r/pqvault` | ugnot per identity, withdrawable only with the identity's signature |
| `r/pqnotary` | signed attestations of SHA-256 document hashes, by document and by identity |
| `r/pqboard` | message board whose authors need no account; relayed, rate-limited, plain-text rendering |
| `p/pqadmin` | reusable: a realm's admin is an identity, handed over with offer + accept |
| `r/pqconfig` | example realm for `p/pqadmin` |
| `r/pqcouncil` | M-of-N approval of short text resolutions by identities |
| `tools/pqsign` | Go CLI: key file, fetches the bytes to sign from the realm, checks them, signs, submits |
| `tools/fixturegen` | Go: signed test fixtures for every realm (CIRCL), with an independent message encoder |
| `tools/mutants.sh` | breaks each security check once and requires a failing test |
| `tools/e2e/gnodev-e2e.sh` | end-to-end run on gnodev ([record](docs/e2e-gnodev.md)) |
| `tools/e2e/deploy-cost.sh` | `addpkg` gas and storage of every package on a plain gnoland node |
| `relayer/` | Go HTTP service that submits allowlisted pre-signed calls and pays the gas ([docs](docs/relayer.md)) |
| `tools/e2e/relayer-e2e.sh` | end-to-end run of the relayer on gnodev |
| `conformance/slhdsa` | test-only: the full NIST ACVP vector sets (not deployed) |
| `tools/rename-ns.sh`, `tools/vecgen`, `tools/acvpconv` | namespace rename; regenerate test vectors |

The design and its reasoning are in [docs/design.md](docs/design.md), including the review history. The
exact bytes of every signed message are in [docs/message-format.md](docs/message-format.md).

## Architecture

```
  address owner's account key ─► Bind(param, pk, deadline, sig)       once; sig = proof of possession
  anyone (relayer) ────────────► Register(param, pk, deadline, sig)   standalone ID "pq1…" from the key
  anyone ──► Rotate(id, newParam, newPk, deadline, sig, newSig)       current key + new key both sign; epoch + 1
  anyone ──► Revoke(id, deadline, sig)                                permanent tombstone
                   ┌──────────────────────────────┐
                   │            r/pqid            │ per ID: kind, key, epoch, registry counter,
  any realm ─────► │ Authorize(id, deadline,      │ one nonce per calling realm, status
                   │           payload, sig)      │ verifies with p/slhdsa, bumps that realm's nonce,
                   └──────────────────────────────┘ panics on any failure
                        ▲        ▲        ▲        ▲          ▲
               pqvault  pqnotary  pqboard  pqcouncil  pqconfig (via p/pqadmin)
     each: build the payload ─► pqid.Authorize(cross(cur), id, deadline, payload, sig) ─► act
```

Once an identity exists, no account key has any power over it: not to rotate, revoke or authorise. The
signed message, the two ID kinds, epochs, nonces and deadlines are specified in
[docs/design.md](docs/design.md#signed-message-context-string-pqidv3), byte by byte in
[docs/message-format.md](docs/message-format.md). In short:

```
msg = lp(chain ID) || lp(pqid path) || lp(action) || lp(caller realm) || lp(ID)
   || u64be(epoch) || SHA-256(current pk) || u64be(nonce) || u64be(deadline) || lp(payload)
                                                              SLH-DSA context "pqid/v3"
```

The epoch counts rotations, so a rotation invalidates every signature made before it, even after
rotating back to the same key. A deadline may be at most 28,800 blocks (about a day at 3 s per block)
above the current height. A standalone ID is `pq1` + the 64 hex digits of a SHA-256.

### Interfaces

`r/pqid` (keys and signatures are `[]byte`, base64 in `gnokey maketx call -args`; IDs are strings):

```go
func Bind(cur realm, paramSet string, pk []byte, deadline int64, sig []byte)
func Register(cur realm, paramSet string, pk []byte, deadline int64, sig []byte) string
func Rotate(cur realm, id, newParamSet string, newPk []byte, deadline int64, sig, newSig []byte)
func Revoke(cur realm, id string, deadline int64, sig []byte)
func Authorize(cur realm, id string, deadline int64, payload string, sig []byte) (nonce uint64, epoch uint64, keyID string)

func Status(id) string; IsActive(id) bool; KindOf(id) string; KeyOf(id) (param, pkB64 string)
func EpochOf(id) uint64; NonceOf(id) uint64; RealmNonceOf(id, realm) uint64; DeadlineWindow() int64
func KeyStateOf(id) (active bool, epoch uint64, keyID string)              // for p/pqadmin
func KeyAt(id, epoch) (param, pkB64 string, since int64)                     // every key ever held
func AuthorizedMessage(realm, id, epoch, nonce, deadline, payload) string    // rebuild a past message
func StandaloneID(param, pkB64) string; ShortID(id) string; KeyID(pk) string
func DigestBind / DigestRegister / DigestRotate / DigestRotateNew / DigestRevoke / DigestAuthorize
```

Application realms (anyone may submit every signed call):

```go
pqvault.Deposit(cur, id)                                       // -send ugnot; direct user call
pqvault.Withdraw(cur, id, to, amount, deadline, sig)           // payload withdraw|<to>|<n>ugnot
pqnotary.Attest(cur, id, docHash, note, deadline, sig)         // payload attest|<hash>|<note>
pqboard.Post(cur, id, text, deadline, sig)                     // payload post|<text>
pqcouncil.NewCouncil(cur, "id1,id2,...", threshold) int     // open; members unconfirmed until they sign
pqcouncil.Propose(cur, council, id, text, deadline, sig) int  // payload propose|<c>|<text>; a member; counts as its approval
pqcouncil.Approve(cur, council, proposal, id, deadline, sig)   // payload approve|<c>|<p>|<text>
pqconfig.Init(cur, firstAdmin)                                 // once, by the deploying account
pqconfig.SetMessage / OfferAdmin / CancelOffer / AcceptAdmin   // via p/pqadmin, payloads admin…|config|…
```

Each has a `Digest…` helper returning the exact message to sign. `p/slhdsa`:
`Verify(pk, msg, sig, ctx) bool` and `Verify128f(...)`, returning false (never panicking) on bad input.

## Use it in your realm

The shortest correct use: build a payload that says exactly what is being authorised, call `Authorize`
(it panics unless the identity's current key signed that payload *for your realm*, in the identity's
current epoch, at your realm's next nonce, before the deadline and at most 28,800 blocks ahead), then act. Offer a digest helper so clients never build the message.

```go
import "gno.land/r/slhgno/pqid"

func DoThing(cur realm, id string, arg string, deadline int64, sig []byte) {
	payload := "do-thing|" + arg                       // unambiguous: free text last, fixed fields first
	pqid.Authorize(cross(cur), id, deadline, payload, sig)
	// ... act for id ...
}

func DigestDoThing(id string, arg string, deadline int64) string {
	return pqid.DigestAuthorize("gno.land/r/you/realm", id, deadline, "do-thing|"+arg)
}
```

Clients sign with `pqsign call -realm gno.land/r/you/realm -func DoThing -digest 'DigestDoThing("{id}",
"x", {deadline})' -payload 'do-thing|x' -id <ID> -args '{id}' -args x -args '{deadline}' -key k.key -from
<anyone>`. Anyone can submit the transaction. For admin operations, use `p/pqadmin` as `r/pqconfig` does:
give each `Admin` its own role name, build the `AuthorizeFunc` closure inside your crossing function,
pass `pqid.IsActive` where asked, and never store either function
([why](docs/design.md#admin-pattern-ppqadmin-reusable--rpqconfig-example)).

## Running it

Requires Gno v1.8.1 and Go (the tools use `github.com/cloudflare/circl` v1.6.5).

```sh
export PATH=$HOME/.gno/bin:$PATH GNOROOT=$HOME/.gno/src

gno test ./...                      # all nine Gno packages
(cd tools/pqsign && go test ./...)
(cd relayer && go test -race ./...)
gno fmt -diff ./p/... ./r/... ./conformance/...
gno lint ./p/... ./r/... ./conformance/...
tools/mutants.sh                    # 51 deliberate breaks, each must fail a test (needs the files committed)
tools/e2e/gnodev-e2e.sh 2>&1 | tee .scratch/e2e.log            # local chain, see docs/e2e-gnodev.md
tools/e2e/relayer-e2e.sh 2>&1 | tee .scratch/relayer-e2e.log   # the relayer, see docs/relayer.md
```

### pqsign

```sh
cd tools/pqsign && go build -o pqsign .
./pqsign keygen -out alice.key            # prints the parameter set, public key and standalone ID
./pqsign bind     -key alice.key -addr g1alice... -from alice -broadcast        # address-bound
./pqsign register -key alice.key -from relayer -broadcast                       # standalone, relayed
./pqsign withdraw -key alice.key -id <ID> -to g1bob... -amount 1000000 -from relayer -broadcast
./pqsign rotate   -key alice.key -new alice2.key -id <ID> -from relayer -broadcast
./pqsign revoke   -key alice2.key -id <ID> -from relayer -broadcast
./pqsign call     ...                     # any realm, see "Use it in your realm"
./pqsign sign     -key alice.key -msg <base64> -remote <node>   # shows it; checks only the key and the deadline window
```

Flags: `-remote` (default `127.0.0.1:26657`), `-chainid` (default `dev`), `-pqid`, `-vault`, `-home` (gnokey
home), `-deadline` or `-ttl` (default 100 blocks after the node's current height), `-gas-wanted`,
`-gas-fee`, `-simulate`, `-insecure-password-stdin`; without `-broadcast` it prints the gnokey command.
Before signing, pqsign decodes the message and refuses unless chain, registry, action, caller realm,
identity, signing key, deadline and the exact payload are what was asked for, and the deadline is at most
28,800 blocks above the node's height. The epoch and the nonce are the only fields it takes from the node
unchecked; a wrong value only makes the signature useless.

### Deploying

Module paths use the placeholder namespace `slhgno`; `tools/rename-ns.sh <namespace>` rewrites them and
regenerates the fixtures (checked with `longername42` in round two, before this round's changes). Deploy
order: `p/slhdsa`, `r/pqid`, then the others (`p/pqadmin` before `r/pqconfig`). Deploy `r/pqconfig` from
the account that will choose its first admin: only that account may call `Init(<pqid ID>)`, once, and
the ID must already be active in pqid. Package directories as `addpkg` uploads them (tests included) are
16-504 KB, all under the 1 MB limit; without test files they are 12-44 KB.

## What the tests show

38 Gno tests in nine packages, 7 Go tests for pqsign and 23 for the relayer (also under `-race`). Realm
signatures are real: `tools/fixturegen` makes them with CIRCL from deterministic keys, and regenerating
them gives identical files. Each fixture records the message it signed, and the tests check that the
realm's Digest helper returns exactly those bytes. `tools/mutants.sh` disables or weakens each security
check below, one at a time. All 51 mutants make a test fail.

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

**`r/pqid`** (10 tests):
- The message encoding is pinned byte for byte, with the epoch, the 32-byte key ID and the deadline.
  Standalone IDs equal the generator's independent derivation and have 64 hex digits. The two ID syntaxes
  are disjoint and strict: 63, 65 and 40 hex digits (the old truncated form), upper-case hex, non-hex and
  upper-case addresses are refused. The live chain ID is the one signed.
- **Rotate back** (`TestRotateBack`): an authorization signed by k1 and held back is refused after
  k1 → k2 → k1, although k1 is the key again and the realm nonce has not moved; the same request signed
  at epoch 2 is accepted.
- **Deadline window**: a deadline exactly 28,800 blocks ahead is accepted; one block more is refused
  before any signature work, by `Authorize` and by the Digest helper.
- Bind: refused from a realm, for another address with someone else's proof, over another chain or registry
  path, for another key, with another deadline, and **after its deadline**. Then accepted. Replay and
  re-bind are refused.
- Authorize: refused from another realm, from a user call, with another payload, deadline or action. Then
  accepted. **Replay within the realm is refused.** **Nonce independence**: a signature prepared for appY
  at nonce 0 still works after appX used nonce 0, and the registry counter does not move. **Deadline**:
  accepted at height = deadline, refused at deadline + 1; the Digest helper refuses it too.
- Rotate: refused without a valid current-key signature, with the two signatures swapped, and for another
  key. **Refused with a bad new-key proof**: a zero signature, the current key's signature twice, and a
  valid new-key proof made for another identity. Also refused with a truncated proof and after the
  deadline. Then accepted from an unrelated account. Realm nonces are untouched by it. The old key is
  refused at the same realm nonce, and the new key is accepted.
- Revoke: refused with the old key. Then accepted, after which Authorize, Rotate, Revoke and a fresh valid
  Bind are all refused (tombstone).
- **Standalone register by a third party** (and by a realm): refused with a bind-action signature, another
  key, an expired deadline, or an address's bind fixture. Then accepted. It is used, rotated (the ID stays)
  and revoked; its own valid proof of possession cannot bring it back.
- Same key on two addresses: a signature for one is refused for the other. 128f bind and authorize.
  Malformed keys, signatures, parameter sets, IDs, payloads and base64. Render: pagination (fixed size, the
  `size` parameter ignored), the identity page with per-realm nonces, no echo of the path.

**`r/pqvault`** (2 tests): deposits need an active identity, a direct user call and ugnot only. Anyone
funds a standalone identity. The account key alone cannot withdraw. The signature covers recipient,
amount and deadline. Balances are per identity, and expired signatures are refused. **`to` = the vault's
own address is refused**, by `Withdraw` and by `DigestWithdraw`. A third party submits; replay is refused,
and so is the signature presented by another realm. After a two-signature rotation the old key is refused.
A standalone identity, registered and funded by others, withdraws through a third party. Render is
paginated.

**`r/pqnotary`** (2 tests): hash and note checks run before signature work. The signature covers hash,
note, identity and deadline. Replay is refused. Two identities attest one document. Notes with markdown
and HTML render escaped. Pages by document and by identity, newest first; pagination.

**`r/pqboard`** (2 tests): length, UTF-8 and line-break checks. The signature covers text and identity.
A relayed post; **cooldown**: a validly signed second post is refused until 10 blocks later, without
consuming the nonce, while another identity can still post. Replay is refused. Markdown and HTML render
as literal text. Pagination.

**`p/pqadmin`** (1 test): with a fake authoriser and a fake activity check, which identity is asked to
sign which payload, each naming the role. Inactive first admins and offers to inactive identities are
refused; malformed roles (`a|b`, upper case, 33 characters) are refused. A refused signature changes
nothing. A new offer replaces the old one; `CancelOffer` clears it.

**`r/pqconfig`** (2 tests): before `Init` there is no admin and every admin call panics. `Init` is refused
for a non-deployer, from a realm, twice, and for an identity that is not active. pqid sees `r/pqconfig` as
the caller through the `/p/` closure, also when called via another realm. The same request signed for the
`/p/` path or for another realm is refused. **Two roles, one identity**: the realm also holds an
`operator` admin for erin; an offer signed for one role is refused by the other at the same nonce, both
ways, and so is an acceptance. An offer by a non-admin or to an inactive ID is refused. A cancel by a
non-admin is refused; the admin's cancel clears the offer. An accept naming another admin or signed by
the old admin is refused. After the handover the old admin is refused and the new one is accepted.
Render escapes a message with markdown and HTML set by the admin.

**`r/pqcouncil`** (2 tests): duplicate, inactive, threshold and argument-size checks. Councils created by
a third party list every member as not confirmed. **Propose** is refused for a non-member, without a
valid signature, with other text, for another council, and with one member's signature for another. A
proposal counts as the proposer's approval; its second approval is refused before any signature work;
with threshold 1 it passes when made. Members are confirmed per council by their first signature, and a
council shows as confirmed only when all are. **An approval cannot move** to another proposal or council.
Approvals by non-members are refused, and so is k4's signature for frank. Expired approvals are refused.
The threshold passes the proposal, and a later approval is refused. Councils and proposals are listed 20
per page.

**End to end** on gnodev ([record](docs/e2e-gnodev.md)): a standalone identity is registered, funded,
used in the vault, rotated with two signatures, and used in the notary, the board, the council and the
admin handover. Its owner never sends a transaction. On chain:
- the account key alone cannot withdraw;
- a post signed before a vault withdrawal still goes through (per-realm nonces);
- a post signed and held back, then t1 → t2 → t1, is refused in a block (epoch);
- a deadline 28,900 blocks ahead is refused in a block, and by pqsign;
- the board cooldown is enforced, and an expired deadline and an ephemeral `/e/` caller of `Authorize` are refused in blocks;
- a non-member cannot propose; the owner proposes and tia approves, 2 of 3; sam never signs and the council stays unconfirmed;
- `Init` by a non-deployer is refused in a block; the deployer's is accepted; an offer is cancelled; the old admin is refused after the handover.

The relayer e2e ([record](docs/relayer.md#end-to-end-run-gnodev)) sends `Register`, `Post`, `Attest`,
`Withdraw`, `Propose` and `Approve` through the relayer's HTTP API.

What the tests do not cover:
- `gno test` shares realm state between tests and cannot show a real state revert. "State unchanged after
  a failure" holds because every check, including verification, runs before any write. The on-chain revert
  is shown only by the gnodev run.
- Ephemeral `/e/` callers of `Authorize` are refused only in the gnodev run: `testing.NewCodeRealm` refuses
  `/e/` paths, so `tools/mutants.sh` has no mutant for that clause. Malformed base64 in a transaction
  argument (decoded by the VM keeper) and the session-key refusals in `Bind` and `pqconfig.Init` are not
  exercised.
- Under `gno test` the deployer recorded by `init()` is empty; the tests set it. The capture itself is
  shown only by the gnodev run. The `IsUserCall` clause of `Init` has no mutant: every non-user caller
  that a test can create also has another address.
- `sanitize.TableCell` around the admin IDs in `r/pqconfig.Render` has no mutant: the IDs are checked
  active pqid IDs, which contain only `[a-z0-9]`, so escaping them changes nothing a test can see.

## Measured numbers

**`gno test`** (`gno test -v -run TestGas ./p/slhdsa`, round one): one SLH-DSA-SHA2-128s verification is
about **38.9 M** gas (33-byte message) to 41.2 M (1,000 bytes, 255-byte context); 128f about **109.7 M**.

**gnodev**, GAS USED reported by gnokey, one run at commit `2709afd`, Gno v1.8.1, 128s keys
([record](docs/e2e-gnodev.md)):

| transaction | gas used |
|---|---|
| `pqid.Bind` | 49,594,387 |
| `pqid.Register` (submitted by a relayer) | 51,363,542 / 49,862,371 |
| `pqid.Rotate` (two verifications) | 95,169,427 / 94,633,011 / 94,406,221 |
| `pqvault.Deposit` | 6,679,113 / 6,699,983 |
| `pqvault.Withdraw` | 55,539,164 / 56,675,208 / 55,907,772 |
| `pqnotary.Attest` | 56,401,918 |
| `pqboard.Post` | 53,561,829 / 53,803,902 / 56,530,632 |
| `pqcouncil.NewCouncil` (3 members) | 8,051,497 |
| `pqcouncil.Propose` / `Approve` | 56,455,452 / 57,595,656 |
| `pqconfig.Init` | 5,619,057 |
| `pqconfig.SetMessage` / `OfferAdmin` / `CancelOffer` / `OfferAdmin` / `AcceptAdmin` | 56,755,675 / 56,723,868 / 57,003,136 / 56,763,565 / 56,958,266 |
| failed withdrawal, bad signature, in a block | 49,048,895 |
| held post after rotating back, in a block | 48,969,802 |
| deadline beyond the window, in a block (before verification) | 5,924,173 |
| refused board post (cooldown, before verification; simulation) | 2,963,620 |
| expired attestation, in a block | 5,690,152 |
| `Authorize` from `maketx run` (ephemeral), in a block | 4,959,853 |

Through the relayer (one run, same commit): Register 49,214,629 / 50,352,821, Post 51,945,106 /
55,881,575, Attest 53,981,074, Withdraw 56,490,764, Propose 58,344,764, Approve 56,021,556.

Gas moves by a few million between keys and signatures, because WOTS+ chain lengths depend on the signed
values. Signatures are `[]byte` arguments, which the keeper base64-decodes natively; decoding 7,856 bytes in
Gno would cost about 52 M gas, more than the verification itself.

**Deploy** (`tools/e2e/deploy-cost.sh`, `addpkg` on a plain `gnoland` node built from the v1.8.1 tag, fresh lazy genesis per column, packages at `2709afd`):

| package | gas, with test files | gas, without | storage delta |
|---|---|---|---|
| `p/slhdsa` | 272.5 M | 30.7 M | 22,455 B |
| `r/pqid` | 645.3 M | 52.9 M | 52,515 B |
| `r/pqvault` | 163.2 M | 23.1 M | 19,748 B |
| `r/pqnotary` | 97.0 M | 18.7 M | 16,643 B |
| `r/pqboard` | 93.3 M | 16.2 M | 12,157 B |
| `p/pqadmin` | 14.7 M | 10.0 M | 3,878 B |
| `r/pqconfig` | 269.1 M | 18.2 M | 18,106 B |
| `r/pqcouncil` | 199.2 M | 31.1 M | 29,927 B |

The extra gas with test files comes from parsing the signed fixtures; the stored size is the same.

## Review history

Two independent reviews have read the code; neither reported a finding above medium severity. Details
and the test for each change are in [docs/design.md](docs/design.md#review-history).

- **First review** (after round one), low and medium findings. Changes: `Bind` refuses session keys;
  pqsign checks the payload it signs; Render does not echo paths; pqid v2 (deadlines, per-realm nonces,
  two-signature rotate, standalone identities).
- **Second review** (after round two), five low findings. Changes: the epoch and current key are signed
  (no revival of held signatures after rotating back); deadlines at most 28,800 blocks ahead; council
  proposals need a member's signature and members show as unconfirmed until they sign; pqadmin names the
  role in every payload, checks identities are active, can cancel an offer, and pqconfig's first admin is
  set by its deployer; standalone IDs keep the full 256-bit hash.

## Limits and open risks

- **Not audited.** The conformance claims rest on the tests above. Verification handles only public data,
  so no attempt at constant time is made.
- **Losing the key or revoking is irreversible.** Funds in pqvault for that identity stay there for good.
  So do admin roles held by it, and council seats: a council whose members lose or revoke keys, so that
  fewer active members remain than the threshold, can never pass anything again. No recovery path exists
  by design. Rotation requires the new key's signature, so an identity cannot be rotated to a key nobody
  holds by mistake.
- **A rotation voids every signature made before it**, including ones prepared for other realms and not
  yet submitted. Re-sign after rotating.
- **Deadline window.** A signature can be prepared at most 28,800 blocks ahead. On a chain with blocks
  faster than 3 s that is less than a day; the constant is in `r/pqid/message.gno` and `tools/pqsign`.
- **Coins sent to pqvault's address by a plain transfer** are credited to no one and cannot be withdrawn.
- **Spam and sybils.** Standalone identities cost only gas (about 50 M per registration). The board's
  10-block cooldown is per identity, so many identities post in parallel. Each post still costs its
  submitter a full verification (about 54 M gas), and a public relayer should add its own policy: rate
  limits per submitter, a minimum identity age, or a fee. Council creation is open to anyone (bounded to
  20 members and paginated); such a council shows as unconfirmed until its members sign. Proposals need a
  member's signature.
- **Sequential nonces within a realm.** Two signatures prepared for the same realm must land in order. A
  signature for realm A is not affected by realm B.
- **Failed attempts cost the submitter about 49 M gas.** The cost lands on whoever submits a bad signature.
- **Trust in the calling realm.** `Authorize` proves that the key signed this payload for this realm. What
  the payload means is the realm's business. `p/pqadmin` trusts the `AuthorizeFunc` it is given.
- **Binding is first come, first served** for address-bound identities: whoever holds the account key first
  can bind. Bind early, or use a standalone identity.
- **`r/pqconfig` has no admin until its deployer calls `Init`.** The deployer's classical account key
  chooses the first admin, once; after that it has no power in the realm.
- **Abbreviated IDs.** Tables show `pq13404a36...8e96`. Two IDs can share an abbreviation; the link
  carries the full ID, and the identity page shows it.
- **Static Render gas text**: the pqid Render page quotes measured figures; they are not live.
- **Untested on a public network.** Interrealm behaviour was checked with `gno test`, gnodev and a plain
  local gnoland node (v1.8.1), not a live testnet.
- **Size.** `r/pqcouncil` is 414 lines of non-test code including Render, more than the other example
  realms (136-297).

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

## License

Not yet chosen.
