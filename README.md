# Sequoia: post-quantum authorisation for Gno.land realms

**Try it: https://sequoia-pq.vercel.app** (one click makes a key in your browser, registers it and posts
on the Onyx testnet; no wallet, no account, about 20 seconds).

**Demo video (2:25): https://youtu.be/cCtMxOpWBNA**

## The problem

A Gno.land account is controlled by a secp256k1 or ed25519 key. A large quantum computer breaks both, and
an account has no way to move to another kind of key. A realm that guards something for years (a treasury,
an admin role, a record that must stay attributable) has nothing stronger to ask for.

## What Sequoia adds

A second authority that any realm can require, with one call:

```go
pqid.Authorize(cross(cur), id, deadline, payload, sig)   // panics unless id's post-quantum key signed this
```

- **`p/slhdsa`** verifies SLH-DSA signatures (FIPS 205, the hash-based NIST standard) in pure Gno. No new
  native function, no change to the chain: it runs on Onyx as it is today.
- **`r/pqid`** is a registry of post-quantum identities with rotation, permanent revocation, key history and
  replay protection. An identity can be bound to an address or be **standalone**: a key with no account at
  all, whose signed actions anyone can submit (a relayer pays the gas).
- **Five small realms** show it in use: a vault, a notary, a message board, an M-of-N council and a
  reusable admin role ([use it in your realm](#use-it-in-your-realm)).

## Is it real

| | |
|---|---|
| Cost of one authorised call on Onyx | 52-58 M gas, about 0.06 GNOT in fees at Onyx's gas price, plus a refundable storage deposit; a key rotation (two signatures) 96 M ([record](docs/e2e-onyx.md)) |
| Signature / public key | 7,856 bytes / 32 bytes (SLH-DSA-SHA2-128s) |
| Agreement with other implementations | all 28 + 28 NIST ACVP sample vectors for 128s and 128f; signatures from CIRCL (Go) and noble (JS) are accepted |
| On Onyx | every flow has run there: register, post, attest, withdraw, rotate, revoke, council proposal and approval, admin handover, and the refusals of each ([record](docs/e2e-onyx.md), [deployment](deployments/onyx-1.json)) |
| Tests | 9 Gno packages, a relayer and a signing tool in Go, a website; 114 mutants of the security checks, each killed by a test |
| Review | four rounds of independent review, findings and fixes listed [below](#review-history) |

A call like this costs about seven times one without a signature (`pqvault.Deposit` is 8 M gas), so it is meant for rare, high-value authorisations (moving a treasury,
changing an admin, attesting a document), not for every transaction. **Nothing here is audited, and it is
on a testnet only.** What is not covered is in [Limits and open risks](#limits-and-open-risks).

Registry on Onyx: `gno.land/r/g1y0pgzt825nwc95prvkn4plmmcx6uzh9kj09aj4/pqid`. Relayer:
https://sequoia-relay.45-32-56-151.sslip.io/v1/health

## What is in the repository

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
| `tools/deploy.sh` | deploy everything to a network from a gnokey key: address namespace, dependency order, waits for parked packages, idempotent, `--dry-run` ([docs](docs/deploy.md)) |
| `tools/e2e/deploy-inert.sh` | `deploy.sh` against a local gnoland that parks packages for an approver, with a scripted approver |
| `tools/smoke.sh` | post-deploy check: register and post through the relayer, `pqsign verify` |
| `tools/e2e/onyx-flows.sh` | on a deployed network: rotation and revocation, the demo council, the pqconfig admin handover ([record](docs/e2e-onyx.md)) |
| `tools/e2e/deploy-cost.sh` | `addpkg` gas and storage of every package on a plain gnoland node |
| `relayer/` | Go HTTP service that submits allowlisted pre-signed calls and pays the gas, with proof of work for `Register`; `relayer/cmd/funder`, the demo funder ([docs](docs/relayer.md)) |
| `tools/e2e/relayer-e2e.sh` | end-to-end run of the relayer on gnodev |
| `conformance/slhdsa` | test-only: the full NIST ACVP vector sets (not deployed) |
| `tools/gas-growth.sh`, `tools/gasgrowth` | gas of fixed probe calls as the realms fill up ([results](docs/e2e-gnodev.md#gas-growth)) |
| `web/` | showcase website ([docs](docs/web.md)) |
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

func Status(id) string; IsActive(id) bool; KindOf(id) string; KeyOf(id) (param, pkB64 string)   // current key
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
pqboard.PostMessage(n) / pqnotary.AttestationMessage(n)        // the bytes post / attestation n signed
pqcouncil.NewCouncil(cur, "id1,id2,...", threshold) int     // open; members unconfirmed until they sign
pqcouncil.Propose(cur, council, id, text, deadline, sig) int  // payload propose|<c>|<text>; a member; counts as its approval
pqcouncil.Approve(cur, council, proposal, id, deadline, sig)   // payload approve|<c>|<p>|<text>
pqconfig.Init(cur, firstAdmin)                                 // once, by the deploying account
pqconfig.SetMessage / OfferAdmin / CancelOffer / AcceptAdmin   // via p/pqadmin, payloads admin…|config|…
pqconfig.PendingOffer()   // to, offer number, offering admin, its epoch and key ID, expiry, why it cannot be accepted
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
pass `pqid.KeyStateOf` where asked, and never store either function
([why](docs/design.md#admin-pattern-ppqadmin-reusable--rpqconfig-example)). This is a trust boundary:
`p/pqadmin` is only as strict as the functions it is given. A realm that passes stubs instead of the
registry's real `Authorize` and `KeyStateOf` defeats its accept-time check (an offer signed with a stolen
key would survive a rotation). That is the realm author's responsibility; a caller of the realm cannot pass
other functions, so it is not something a caller can exploit. If your realm keeps records that
someone may want to re-verify later, store the `(nonce, epoch, keyID)` that `Authorize` returns and the
deadline, and offer a helper that calls `pqid.AuthorizedMessage` (as `pqboard.PostMessage` does).

## Running it

Requires Gno v1.8.1 and Go (the tools use `github.com/cloudflare/circl` v1.6.5).

```sh
export PATH=$HOME/.gno/bin:$PATH GNOROOT=$HOME/.gno/src

gno test ./...                      # all nine Gno packages
(cd tools/pqsign && go test ./...)
(cd relayer && go test -race ./...)
gno fmt -diff ./p/... ./r/... ./conformance/...
gno lint ./p/... ./r/... ./conformance/...
tools/mutants.sh                    # 114 deliberate breaks, each must fail a test (needs the files committed)
tools/e2e/gnodev-e2e.sh 2>&1 | tee .scratch/e2e.log            # local chain, see docs/e2e-gnodev.md
tools/e2e/relayer-e2e.sh 2>&1 | tee .scratch/relayer-e2e.log   # the relayer and the funder, see docs/relayer.md
tools/gas-growth.sh 1000            # gas as the realms fill up (about 4 minutes)
tools/dev-stack.sh; (cd web && pnpm test && pnpm e2e:live)     # the website, see docs/web.md
tools/e2e/deploy-inert.sh           # deploy.sh against a local gnoland that parks packages (docs/deploy.md)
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
./pqsign sign     -key alice.key -msg <base64> [-expect-new-key <64 hex> | -expect-revoke <ID>]
./pqsign pow      -url http://relayer -action register -subject <base64 pk>    # {"challenge","nonce"}
./pqsign verify   -pk <base64> -msg <base64> -sig <base64>                      # re-verify a past signature
```

Flags: `-remote` (default `127.0.0.1:26657`), `-chainid` (default `dev`), `-pqid`, `-vault`, `-home` (gnokey
home), `-deadline` or `-ttl` (default 100 blocks after the node's current height), `-gas-wanted`,
`-gas-fee`, `-simulate`, `-insecure-password-stdin`; without `-broadcast` it prints the gnokey command.
Before signing, pqsign prints every field in full (for a binding or rotation: the parameter set, the
base64 public key and its SHA-256) and refuses unless chain, registry, action, caller realm, identity,
signing key, deadline and the exact payload are what was asked for, the deadline is at most 28,800 blocks
above the node's height, and epoch, nonce and key agree with the registry's read functions (`EpochOf`,
`NonceOf`/`RealmNonceOf`, `KeyOf`). That last check asks the same node, so it stops a node that lies only in
the Digest helper (say, a future nonce), not one that lies everywhere; the short default deadline is the
real bound. `bind`, `register`, `rotate` and `revoke` ask for confirmation on the terminal; `-yes` skips it
(scripts pipe gnokey's password on stdin). `sign` refuses a registration, binding or rotation unless
`-expect-new-key` names the full SHA-256 of the key it binds, and a revocation unless `-expect-revoke` names
the identity.

### Deploying

`tools/deploy.sh <chain-id> <rpc-url> <key-name>` deploys the packages, demo identities, `pqconfig.Init` and
a demo council under the deployer's address namespace (`gno.land/{p,r}/<g1 address>/...`, which needs no
registration), waits while a chain's package approver has a package parked, resumes where it stopped, and
writes `deployments/<chain-id>.json`. Run against Onyx on 2026-12-07: all eight packages were parked and then
enabled by the approver within minutes each, and the deploy cost about 31 GNOT, almost all storage deposit
(the script wants 56 GNOT on the account before it starts). Commands for Onyx, the services behind an existing reverse proxy, the
website build and the smoke test: [docs/deploy.md](docs/deploy.md). `tools/rename-ns.sh <namespace>`
rewrites module paths by hand (the deploy script runs it in a scratch copy). Deploy `r/pqconfig` from the
account that will choose its first admin: only that account may call `Init(<pqid ID>)`, once.

## What the tests show

40 Gno tests in nine packages, 15 Go tests for pqsign, 54 for the relayer module (relayer, funder, and
the shared `guard` and `gnochain` packages; also under `-race`), 58 website unit tests and 9 live
Playwright tests against the dev stack (plus one against the offline preview). Realm signatures are real:
`tools/fixturegen` makes them with CIRCL from deterministic keys, and regenerating them gives identical
files. Each fixture records the message it signed, and the tests check that the realm's Digest helper
returns exactly those bytes. `tools/mutants.sh` disables or weakens each security check below, one at a
time (66 in Gno, 39 in Go, 9 in the website's TypeScript), and requires a test to fail.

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

**`r/pqid`** (11 tests):
- The message encoding is pinned byte for byte, with the epoch, the 32-byte key ID and the deadline.
  Standalone IDs equal the generator's independent derivation and have 64 hex digits. The two ID syntaxes
  are disjoint and strict: 63, 65 and 40 hex digits (the old truncated form), upper-case hex, non-hex and
  upper-case addresses are refused. The live chain ID is the one signed.
- **Rotate back** (`TestRotateBack`): an authorization signed by k1 and held back is refused after
  k1 → k2 → k1, although k1 is the key again and the realm nonce has not moved; the same request signed
  at epoch 2 is accepted, and `Authorize` returns epoch 2. **Key history**: `KeyAt` gives k1, k2, k1 for
  epochs 0, 1, 2 with their heights; `AuthorizedMessage` rebuilds the held message for epoch 0 exactly
  (equal to the fixture) and the held signature verifies over it, and not over epoch 1's.
- **IDs**: `ShortID` is 13 + 6 characters. `KeyStateOf` reports active, epoch and key, and inactive after a
  revocation. `TestEventRing`: the activity ring keeps the latest 30 events, newest first, in a cycle of
  exactly 30 cells.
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

**`r/pqvault`** (2 tests): balances and withdrawal history name the full ID, never an abbreviation.
Deposits need an active identity, a direct user call and ugnot only. Anyone
funds a standalone identity. The account key alone cannot withdraw. The signature covers recipient,
amount and deadline. Balances are per identity, and expired signatures are refused. **`to` = the vault's
own address is refused**, by `Withdraw` and by `DigestWithdraw`. A third party submits; replay is refused,
and so is the signature presented by another realm. After a two-signature rotation the old key is refused.
A standalone identity, registered and funded by others, withdraws through a third party. Render is
paginated.

**`r/pqnotary`** (2 tests): hash and note checks run before signature work. The signature covers hash,
note, identity and deadline. Replay is refused. `AttestationMessage(n)` returns exactly the signed
fixture message for each attestation. Two identities attest one document. Notes with markdown
and HTML render escaped. Pages by document and by identity, newest first; pagination.

**`r/pqboard`** (2 tests): length, UTF-8 and line-break checks. The signature covers text and identity.
`PostMessage(n)` returns exactly the signed fixture message for each post, the board page has the post
numbers.
A relayed post; **cooldown**: a validly signed second post is refused until 10 blocks later, without
consuming the nonce, while another identity can still post. Replay is refused. Markdown and HTML render
as literal text. Pagination.

**`p/pqadmin`** (1 test): with a fake authoriser and a fake registry, which identity is asked to sign
which payload, each naming the role and, for cancel and accept, the offer number. Inactive first admins and
offers to inactive identities are refused; malformed roles are refused. A refused signature changes
nothing. A new offer replaces the old one; `CancelOffer` clears it. **An offer is void after the offering
admin rotates** (and a new offer signed with the new key can be accepted), **after it is revoked**, and
**after its expiry** (open at height `expires`, refused one block later).

**`r/pqconfig`** (3 tests): before `Init` there is no admin and every admin call panics. `Init` is refused
for a non-deployer, from a realm, twice, and for an identity that is not active. pqid sees `r/pqconfig` as
the caller through the `/p/` closure, also when called via another realm. The same request signed for the
`/p/` path or for another realm is refused. **Two roles, one identity**: the realm also holds an
`operator` admin for erin; an offer signed for one role is refused by the other at the same nonce, both
ways, and so is an acceptance. An offer by a non-admin or to an inactive ID is refused. A cancel by a
non-admin is refused; the admin's cancel clears the offer. An accept naming another admin or signed by
the old admin is refused. **An acceptance signed for offer 1 is refused for offer 2** (same identity, same
nonce, after a cancel). After the handover the old admin is refused and the new one is accepted. Render
escapes a message with markdown and HTML set by the admin and names the admin in full.
`TestOfferBoundToKey`, with real signatures: the admin offers the role and then rotates its key in pqid,
and the offered identity's valid acceptance is refused; a new offer made with the new key expires and is
refused at `OfferWindow` + 1; a third offer is refused after the admin revokes its identity.

**`r/pqcouncil`** (2 tests): duplicate, inactive, threshold and argument-size checks. Councils created by
a third party list every member as not confirmed. **Propose** is refused for a non-member, without a
valid signature, with other text, for another council, and with one member's signature for another. A
proposal counts as the proposer's approval; its second approval is refused before any signature work;
with threshold 1 it passes when made. Members are confirmed per council by their first signature, and a
council shows as confirmed only when all are. **An approval cannot move** to another proposal or council.
Approvals by non-members are refused, and so is k4's signature for frank. Expired approvals are refused.
The threshold passes the proposal, and a later approval is refused. Councils and proposals are listed 20
per page.

**`tools/pqsign`** (13 Go tests): parsing, every field check, the deadline window, the standalone ID
against the fixtures, **the bound key printed in full**, **`sign` refusing registry actions without the
full SHA-256 of the key (a 16-hex prefix is refused) or the revoked ID**, **the registry cross-check** (a
future nonce, another epoch, another key, a register at a non-zero nonce, a bind of an existing ID are
refused), qeval parsing including `( string)`, the proof-of-work solver, and the gates the commands go
through: a future nonce refused by the action path and by `sign`, and confirmation asked for every
registry action unless `-yes`.

**`relayer/`** (37 Go tests, `-race`): the previous allowlist, limit, queue, CORS and secrecy tests, and:
**proof of work** (forged or foreign token, another key, another action, a nonce that does not solve it,
expiry, a lower difficulty, replay, a full replay set; `Register` without one gets 428 before any budget
or chain work); **the register sub-budget** (registrations refused once their share is spent, while posts go on); **budget
persistence** (survives a restart, open reservations counted, a new day starts at zero, a corrupt file stops
the start); **strict CORS defaults**; and the funder: **once per identity across a restart**, the state
file holding the identity as `pending` when the deposit is sent, the daily and total caps (persisted), an
inactive identity and a refused simulation not counted, an unknown outcome counted, a `pending` entry
after a crash counted, `*` and a missing state file refused. The first proof-of-work nonce for a fixed token
is pinned in Go and in the website's tests, so both solvers agree.

**Website** (52 unit tests, 8 live, 1 preview; [web.md](docs/web.md)): the previous ones, and the registry
cross-check against a node that returns a future nonce or another epoch (nothing is signed), the proof of
work sent only with `Register` and solved after signing, re-verifying a post from data captured on the dev
stack through `PostMessage` and `KeyAt` (refused when the key ID or text differs), the 13+6 abbreviation.
Live: registrations show the bound key and solve the proof of work; the vault flow (funder once, then a
withdrawal) runs against the real stack.

**End to end** on gnodev ([record](docs/e2e-gnodev.md)): a standalone identity is registered, funded,
used in the vault, rotated with two signatures, and used in the notary, the board, the council and the
admin handover. Its owner never sends a transaction. On chain:
- the account key alone cannot withdraw;
- a post signed before a vault withdrawal still goes through (per-realm nonces);
- a post signed and held back, then t1 → t2 → t1, is refused in a block (epoch);
- a deadline 28,900 blocks ahead is refused in a block, and by pqsign;
- the board cooldown is enforced, and an expired deadline and an ephemeral `/e/` caller of `Authorize` are refused in blocks;
- a non-member cannot propose; the owner proposes and tia approves, 2 of 3; sam never signs and the council stays unconfirmed;
- `Init` by a non-deployer is refused in a block; the deployer's is accepted; an offer is cancelled; the old admin is refused after the handover;
- **an admin offer is void after the offering admin rotates**: the offered identity's acceptance, signed before the rotation, is refused in a block;
- **a post is re-verified after its author rotated**, from `PostMessage`, `KeyAt` and the signature in its transaction.

The relayer e2e ([record](docs/relayer.md#end-to-end-run-gnodev)) sends `Register` (refused without a
proof of work, with one for another key, and on reuse), `Post`, `Attest`, `Withdraw`, `Propose` and
`Approve` through the relayer's HTTP API, funds the vault through the demo funder (once; refused again,
also after restarting the funder), and restarts the relayer to show the budget kept.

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
- pqsign's terminal prompt itself (`/dev/tty`) is not tested; the gate that decides to ask is. The
  website's display of the bound key is checked by the live e2e only, not by a mutant.

## Measured numbers

**`gno test`** (`gno test -v -run TestGas ./p/slhdsa`, round one): one SLH-DSA-SHA2-128s verification is
about **38.9 M** gas (33-byte message) to 41.2 M (1,000 bytes, 255-byte context); 128f about **109.7 M**.

**gnodev**, GAS USED reported by gnokey, one run at commit `7bc29ea`, Gno v1.8.1, 128s keys
([record](docs/e2e-gnodev.md)):

| transaction | gas used |
|---|---|
| `pqid.Bind` | 51,571,886 |
| `pqid.Register` (submitted by a relayer account) | 52,588,450 / 53,059,144 |
| `pqid.Rotate` (two verifications) | 93,331,091 / 96,209,017 / 95,264,913 / 96,105,294 |
| `pqvault.Deposit` | 7,892,982 / 7,687,619 |
| `pqvault.Withdraw` | 56,736,859 / 58,114,145 / 55,916,341 |
| `pqnotary.Attest` | 55,364,579 |
| `pqboard.Post` | 56,691,362 / 55,885,245 / 55,934,340 |
| `pqcouncil.NewCouncil` (3 members) | 8,242,977 |
| `pqcouncil.Propose` / `Approve` | 55,999,473 / 57,416,466 |
| `pqconfig.Init` | 6,240,378 |
| `pqconfig.SetMessage` / `OfferAdmin` / `CancelOffer` / `OfferAdmin` / `AcceptAdmin` | 54,842,203 / 56,727,898 / 54,933,910 / 55,851,831 / 57,217,948 |
| failed withdrawal, bad signature, in a block | 49,923,483 |
| held post after rotating back, in a block | 49,525,118 |
| acceptance of an offer whose admin rotated since, in a block (before verification) | 7,250,585 |
| deadline beyond the window, in a block (before verification) | 6,159,787 |
| refused board post (cooldown, before verification; simulation) | 2,973,500 |
| expired attestation, in a block | 5,880,742 |
| `Authorize` from `maketx run` (ephemeral), in a block | 5,256,788 |

Through the relayer (one run, same commit): Register 51,805,188 / 51,303,099, Post 53,153,379 /
56,133,546, Attest 55,649,739, Withdraw 57,596,359, Propose 57,410,632, Approve 55,096,346; the demo
funder's Deposit 7,598,292.

**Storage.** A rotation now stores 3,194-3,453 B (760-814 B at `2709afd`): about 2.4-2.7 KB for the key
history entry. Posts and attestations store three more integers each.

**Gas growth** (`tools/gas-growth.sh`, fixed probe calls simulated as the realms fill,
[record](docs/e2e-gnodev.md#gas-growth)): pqid's activity log was a slice rewritten on every call, adding up
to 4.6 M by 30 calls; it is now a ring written in place. What is left is AVL depth: `Register` 54.1 M at 40
identities, 56.7 M at 1,000 (about 0.5 M per doubling); `Post` 60.7 M at 10 posts, 66.9 M at 1,000 (about
1 M per doubling, two trees).

**Proof of work** for `Register` and the demo funder (21 bits): about 450,000 hashes a second in the
website's worker (headless Chromium, Apple Silicon), 4.6 s expected on average; 18 measured searches took
0.1 to 16.3 s (medians 1.9 and 2.6 s in two runs). Under 0.2 s with `pqsign pow`.

Gas moves by a few million between keys and signatures, because WOTS+ chain lengths depend on the signed
values. Signatures are `[]byte` arguments, which the keeper base64-decodes natively; decoding 7,856 bytes in
Gno would cost about 52 M gas, more than the verification itself.

**Deploy** (`tools/e2e/deploy-cost.sh`, `addpkg` on a plain `gnoland` node built from the v1.8.1 tag, fresh lazy genesis per column, packages at `2709afd`; not re-run this round, see Deploying):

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

Four independent reviews have read the code. Details and the test for each change are in
[docs/design.md](docs/design.md#review-history).

- **First review** (after round one), low and medium findings. Changes: `Bind` refuses session keys;
  pqsign checks the payload it signs; Render does not echo paths; pqid v2 (deadlines, per-realm nonces,
  two-signature rotate, standalone identities).
- **Second review** (after round two), five low findings. Changes: the epoch and current key are signed
  (no revival of held signatures after rotating back); deadlines at most 28,800 blocks ahead; council
  proposals need a member's signature and members show as unconfirmed until they sign; pqadmin names the
  role in every payload, checks identities are active, can cancel an offer, and pqconfig's first admin is
  set by its deployer; standalone IDs keep the full 256-bit hash.
- **Fourth review** (after round four): the realm and package code passed and is unchanged since. One
  confirmed relayer issue: per-IP limiter memory and global-bucket drain (now IPv4 or IPv6 /64 keys, a
  bounded table, the client's token before the cheap checks and the global token after them, trusted-proxy
  CIDRs). Also: `pqsign sign` by allow-list; clients cap proof-of-work difficulty at 40 bits; the funder
  tells "not broadcast" from "unknown" and can reconcile from the chain, and releases count against the
  right day; a solved challenge survives a budget or queue refusal; the website solves the proof of work
  before signing; the `p/pqadmin` trust boundary is stated. Deployment script, CSP and `vercel.json`.
- **Third review** (after round three and the website), two confirmed issues. Changes: an admin offer is
  bound to the offering admin's epoch and key, numbered and expiring, so an offer signed with a stolen key
  dies when the owner rotates; pqsign prints the key a rotation binds and its `sign` needs the key's full
  hash for registry actions; pqsign and the website cross-check nonce and epoch with the registry and use
  short deadlines; longer abbreviations and full IDs where value or authority is at stake; proof of work,
  a register budget and a persisted budget in the relayer; posts and attestations re-verifiable after
  rotations (key history, `AuthorizedMessage`); pqid's activity log no longer grows each call's gas; a Go
  demo funder.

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
- **Spam and sybils.** Standalone identities cost only gas (about 52 M per registration) and, through the
  relayer, a proof of work (seconds in a browser, much less in native code) out of a daily register budget.
  That raises the cost; it does not stop a determined attacker, who can spend the register share each day.
  The board's 10-block cooldown is per identity, so many identities post in parallel. Each post still costs
  its submitter a full verification (about 55 M gas). Council creation is open to anyone (bounded to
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
- **Abbreviated IDs.** Dense lists show `pq13404a36125...7d8e96` (13 + 6 characters). Someone can grind
  keys until an abbreviation matches another's (64 bits of work), so balances, admins and council members
  are always shown in full, and an abbreviation must never be compared; the link carries the full ID.
- **A lying node.** pqsign and the website check every field of the bytes to sign and cross-check nonce,
  epoch and key with the registry, but on the same node. A node that lies consistently can still obtain a
  signature with a wrong nonce; it is useless or only usable until the deadline (100 blocks in pqsign, 40
  on the website). Use a node you trust, or keep deadlines short.
- **Key history** costs about 2.5 KB of storage per rotation, kept for good, so signatures from any epoch
  stay re-verifiable.
- **Admin offers expire** after 28,800 blocks and die with a rotation or revocation of the offering admin;
  the admin must offer again.
- **Static Render gas text**: the pqid Render page quotes measured figures; they are not live.
- **Little time on a public network.** Deployed to Onyx on 2026-12-07. Run there:
  - the smoke test (register and post through the relayer);
  - the site's board, notary and vault flows;
  - one run of `tools/e2e/onyx-flows.sh` ([record](docs/e2e-onyx.md)): rotation and revocation of a throwaway
    identity, a proposal passed by the 2-of-2 demo council, and the `r/pqconfig` admin handover A → B → A,
    each with its refusals.

  That is one run of each flow, and the deployer account submitted those calls directly, not through the
  relayer.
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
