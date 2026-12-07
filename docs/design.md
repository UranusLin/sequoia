# Sequoia: design as built

Sequoia gives Gno.land realms a post-quantum authority they can require: an SLH-DSA (FIPS 205) key held by
a *pqid identity*, with signatures verified on chain in pure Gno. This document describes the code in this
repository after the changes that followed the third review round (see "Review history" at the end).
Measured numbers are in the README and [e2e-gnodev.md](e2e-gnodev.md). The exact bytes of every signed
message are in [message-format.md](message-format.md). Nothing here is audited.

## Why

A Gno.land account is controlled by a secp256k1 or ed25519 key. Both fall to a large quantum computer, and a
realm cannot check any other kind of signature today. A realm that wants its funds or its admin powers to
outlive that break needs a second authority that is not an account key.

## Non-goals

- Signing or key generation on chain. Replacing account-level transaction signatures (a chain change).
- Other parameter sets: the 192/256-bit sets need SHA-512, which Gno does not have. ML-DSA was measured at
  about 2 B gas, which is not practical.

## Anti-goals

- A vault that an account key alone can empty, or a registry where an account key alone can replace the
  post-quantum key. Either would make the post-quantum key decorative.

## Parts

| path | role |
|---|---|
| `p/slhdsa` | SLH-DSA-SHA2-128s/128f verification (NIST ACVP vectors pass) |
| `r/pqid` | registry of identities; `Authorize` is the one primitive other realms call |
| `r/pqvault` | ugnot per identity, withdrawable only with the identity's signature |
| `r/pqnotary` | signed attestations of document hashes |
| `r/pqboard` | message board for authors without an account |
| `p/pqadmin` + `r/pqconfig` | realm admin behind an identity, with a two-step handover |
| `r/pqcouncil` | M-of-N approval of text resolutions |
| `tools/pqsign` | key files, fetches the bytes to sign, checks them, signs, submits with gnokey |
| `relayer/` | HTTP service that submits allowlisted pre-signed calls and pays their gas, and `relayer/cmd/funder`, the demo funder ([relayer.md](relayer.md)) |

Every application realm has the same shape: **build the payload → `pqid.Authorize(...)` → act.**

## Identities (`r/pqid`)

An identity has a string ID, one current key (parameter set + 32-byte public key), an epoch (its number of
rotations), every earlier key with the height it became active (one per epoch), a registry counter, one
nonce per calling realm, and a status (active or revoked).

- **Address-bound**: the ID is a bech32 address. `Bind(paramSet, pk, deadline, sig)` must be a direct
  user call by that address's master key (not a realm, not a session key), and `sig` is the new key's
  proof of possession over the bind message for that address. First come, first served.
- **Standalone**: the ID is `"pq1" + hex(SHA-256(lp("sequoia/id") || lp(paramSet) || pk))`, all 256 bits.
  `Register(paramSet, pk, deadline, sig)` carries the same kind of proof of possession, and *anyone* may
  submit it, so a relayer can pay for someone who has no account. The ID never changes on rotation.

The ID syntaxes are disjoint. A standalone ID is `pq1` followed by exactly 64 lower-case hex digits; any
other ID must be a valid lower-case bech32 address, and Gno.land addresses start with `g1`. One call,
`Authorize(id, …)`, serves both kinds. Until the second review the ID kept only 160 bits of the hash; it
now keeps all 256, so no truncation sits below the hash's own strength.

- `Rotate(id, newParamSet, newPk, deadline, sig, newSig)` needs two signatures over the same fields:
  the current key's (action `rotate`) and the new key's proof of possession (action `rotate-new`). Both
  name the current epoch and the outgoing key. Anyone may submit it. An identity cannot be rotated to a key
  nobody holds by mistake. It increments the epoch.
- `Revoke(id, deadline, sig)`: by the current key. It is a permanent tombstone: the ID can never be bound,
  registered or used again. So an attacker who later breaks an account key cannot bind their own key to
  that address.
- `Authorize(id, deadline, payload, sig) (nonce, keyID)`: callable only by non-ephemeral realms. It checks
  the current key's signature over `payload` for the calling realm (`cur.Previous().PkgPath()`, never an
  argument), in the identity's current epoch, at that realm's next nonce for the identity, within the
  deadline window. It then increments that nonce, emits an event (`PQAuthorize`: ID, realm, key ID, nonce,
  epoch, deadline) and returns the nonce, the epoch and the key ID it verified. On any failure it panics,
  so the caller's transaction reverts.

**Re-verifying later.** A realm that keeps `(nonce, epoch, keyID)` and the deadline with its record lets
anyone re-verify the record after the fact, from the signature in the transaction:
`pqid.AuthorizedMessage(realm, id, epoch, nonce, deadline, payload)` rebuilds the signed bytes, with the key
of that epoch from the key history (`pqid.KeyAt`). `r/pqboard` (`PostMessage(n)`) and `r/pqnotary`
(`AttestationMessage(n)`) do this, so clients need no encoder of their own. Signatures are not stored on
chain: 7,856 bytes each, against 8 + 8 + 8 bytes of fields. The history costs one entry per rotation (the
outgoing key: parameter set, 32-byte key, height, in a per-identity tree created at the first rotation);
the measured storage per rotation is in [e2e-gnodev.md](e2e-gnodev.md). `Register` and `Bind` store no
history entry: the current key is in the record.

### Signed message (context string `pqid/v3`)

```
msg = lp(chain ID) || lp(pqid realm path) || lp(action) || lp(caller realm) || lp(ID)
   || u64be(epoch) || keyID(32) || u64be(nonce) || u64be(deadline) || lp(payload)
                                                     lp(x) = u32be(len(x)) || x
```

| action | caller realm | epoch, key ID | nonce | payload | signed by |
|---|---|---|---|---|---|
| `bind` / `register` | empty | 0, the new key | 0 | lp(param) \|\| pk | the new key |
| `rotate` | empty | current | registry counter | lp(new param) \|\| new pk | the current key |
| `rotate-new` | empty | current | registry counter | same | the new key |
| `revoke` | empty | current | registry counter | empty | the current key |
| `authorize` | the realm calling `Authorize` | current | that realm's nonce for the ID | chosen by that realm | the current key |

The key ID is SHA-256 of the public key, all 32 bytes. The 16-hex-digit key ID shown on pages is its
first 8 bytes. Every variable-length field is length-prefixed, and the two fixed fields have fixed width,
so distinct field tuples never encode to the same bytes. The context string moved from `pqid/v2` to
`pqid/v3` with this format, so no earlier signature verifies. Byte-level tables and a worked example
are in [message-format.md](message-format.md).

**Epoch.** The epoch counts rotations and never decreases. Every signature names it, so a rotation
invalidates every signature made before it. That includes a signature for a realm whose nonce has not
moved, and it still holds if the identity later rotates back to the same key. In v2 the realm nonces
were not touched by a rotation, so a signature by key A that was never submitted became valid again after
A → B → A. The second review found that case.

**Deadline.** The deadline is the last block height at which a signature is accepted. Expired signatures
are refused. So is a deadline more than `MaxDeadlineWindow` = 28,800 blocks above the current height,
before any signature work. `pqid.DeadlineWindow()` returns the window. 28,800 blocks is one day at 3 s
per block, the `consensus.timeout_commit` of the Gno.land test networks
(`misc/deployments/test13.gno.land/VALIDATOR.md` and `misc/deployments/betanet/config.toml` in the Gno
source). Blocks are not produced faster than that setting allows, so on those networks the window is at
least about a day; slower blocks make it longer. Without a bound, an unused signature stayed usable
indefinitely by whoever held it. The Digest helpers and `tools/pqsign` refuse deadlines outside the
window too. The nonce is the replay protection; the deadline limits how long an unused signature stays
usable.

**Nonces.** Each (identity, calling realm) pair has its own nonce, and the registry's own actions use a
separate counter. Activity in realm B never invalidates a signature prepared for realm A. A rotation does,
through the epoch. Within one realm, nonces are sequential, so pre-signed actions for the same realm must
land in order.

**Digest helpers** (`DigestBind`, `DigestRegister`, `DigestRotate`, `DigestRotateNew`, `DigestRevoke`,
`DigestAuthorize`, and each application realm's own) return the exact bytes to sign, base64. Clients never
build the format. It is implemented twice: in the realm, and independently in `tools/fixturegen`. The tests
check that the two produce the same bytes. pqsign derives the standalone ID a third time and is tested
against the generator.

**Render** lists identities 20 per page (no size parameter) and has a page per identity: the full ID,
kind, key ID, parameter set, epoch, the height the current key became active, registry nonce, next nonce
per realm (first 50), status, earlier keys (latest 50), recent activity. Both pages state that losing the
key or revoking is irreversible. The recent-activity logs (pqid, pqvault) are rings of 30 cells written
in place, so a call rewrites one cell, not the whole log.

**IDs on pages.** `pqid.ShortID` abbreviates an ID to its first 13 and last 6 characters (`pq1` and 10 hex
digits, then 6: 64 bits of a standalone ID; it was 7 + 4 hex, 44 bits). Anyone can generate keys until an
abbreviation matches another's, so abbreviations appear only in dense lists that link to the full ID (pqid's
identity list and activity, the board, the notary). Where value or authority is at stake the full ID is
shown: vault balances and withdrawal history, pqconfig's admin and pending admin, council members and
proposers. The website follows the same rule.

## Application realms

**pqvault.** Balances are keyed by identity ID. `Deposit(id)` must be a direct user call with
`-send …ugnot` (coins of a transaction go to the realm it calls first). Anyone may fund any *active*
identity. `Withdraw(id, to, amount, deadline, sig)` signs `withdraw|<to>|<amount>ugnot` and refuses `to`
equal to the vault's own address, where the books and the coins would drift apart. Render is paginated. It
states that a revoked identity's balance is stranded, and that coins sent to the realm address by a plain
transfer are credited to no one.

**pqnotary.** `Attest(id, docHash, note, deadline, sig)` signs `attest|<64 hex>|<note>` and stores
(identity, key ID at the time, height, hash, note). The note is at most 140 bytes of UTF-8 without control
characters. Anyone may submit. Render lists the latest attestations, `:hash/<hex>` and `:id/<ID>`, each
paginated.

**pqboard.** `Post(id, text, deadline, sig)` signs `post|<text>` (1-280 bytes, UTF-8, no control characters
or line breaks). Anyone may submit. An identity may post once every 10 blocks, checked before any signature
work. Text is rendered through `p/nt/markdown/sanitize` (`TableCell`), so markdown and HTML show as literal
text. The posts are paginated, newest first.

**pqcouncil.** `NewCouncil("id1,id2,…", threshold)` is open to anyone. It takes at most 20 distinct
identities, each active at creation, in an argument of at most 1,359 bytes, and a threshold between 1 and
N. `Propose(council, id, text, deadline, sig)` needs a member's signature over `propose|<council>|<text>`
(1-280 bytes), and counts as that member's approval, so with threshold 1 the proposal passes at once. The
proposal number is not signed: it is a global counter that anyone could move by proposing elsewhere, which
would void a pre-signed proposal. The pqid nonce stops a replay. `Approve(council, proposal, id, deadline,
sig)` signs `approve|<council>|<proposal>|<text>`: one member per call, once each (the proposer's counts),
refused after the proposal passed. At the threshold the proposal is marked passed. Payloads keep free
text as the last field, so a `|` in it cannot forge another field.

Listing an identity is not its consent. A member is shown as *confirmed* only after its first valid
signature for that council (a proposal or an approval). A council is shown as *unconfirmed (k of N members
confirmed)* until all are, on its own page, in the council list and on each proposal page. Councils and
proposals are paginated (20 per page; `:councils`, `:council/<n>`, `:<n>`). There is no recovery: a council
whose members lose or revoke keys, so that fewer active members remain than the threshold, can never pass
anything again.

## Admin pattern: `p/pqadmin` (reusable) + `r/pqconfig` (example)

A `/p/` package cannot import `/r/pqid`, and only a realm can call `pqid.Authorize` as itself. So
`pqadmin.Admin` takes the call as a parameter, an `AuthorizeFunc`. The realm builds it per call, inside its
own crossing function:

```go
func auth(cur realm) pqadmin.AuthorizeFunc {
	return func(id string, deadline int64, payload string, sig []byte) (uint64, uint64, string) {
		return pqid.Authorize(cross(cur), id, deadline, payload, sig)
	}
}
```

Under the v1.8.1 interrealm rules (`docs/resources/gno-interrealm-v2.md` §4), the closure is declared in
the realm, so it runs as the realm (borrow rule #1). The `*Admin` lives in the realm's state, so its methods
run with the realm's storage (rule #2). pqid therefore sees the realm as `cur.Previous()`. This was
verified in two ways:

- **In `gno test`**: a signature made for `r/pqconfig` is accepted through the `/p/` code, even when the
  call arrives via another realm. The same request signed for the `/p/` path, or for another realm, is
  refused.
- **On gnodev** (e2e step 14): after the handover, the old admin's signature is refused in a block.

The closure captures `cur`, so it must not be stored: persisting a realm value panics at finalize. The
package also needs an identity's state, and takes that the same way: `pqid.KeyStateOf` is passed in as a
`KeyStateFunc` on each call that needs it (`New`, `Offer`, `Accept`). Neither function is ever stored.
`New` refuses a first admin that is not an active identity, `Offer` refuses to offer the role to one, and
`Accept` uses it as described below.

Every `Admin` has a role name, fixed by `New` (1-32 characters of `a-z`, `0-9`, `-`, so it cannot contain
`|`). Every payload names it:

| call | payload | signed by |
|---|---|---|
| `Authorize` | `admin\|<role>\|<action>` | the admin |
| `Offer` | `admin-offer\|<role>\|<newID>` | the admin |
| `CancelOffer` | `admin-cancel\|<role>\|<pending ID>\|<offer>` | the admin |
| `Accept` | `admin-accept\|<role>\|<fromID>\|<offer>` | the offered identity |

**Offers are bound to the key that made them.** `Offer` records the offering admin's ID, the epoch and key
ID that `pqid.Authorize` verified (its return values, not a second read), a sequence number (`<offer>`, 1 for
the first offer of this `Admin`, never reused) and an expiry `OfferWindow` = 28,800 blocks ahead. `Accept`
is refused if the offer has expired, or if the offering admin is no longer active or has another epoch or
key ID than recorded; `pqid.KeyStateOf(id) (active, epoch, keyID)` is passed in for that, like the
authorise closure, and never stored. Case: an attacker with admin A's stolen key offers the role to B; A's
owner rotates the key; B's acceptance, even pre-signed, is refused, and B would need a new offer signed by
A's new key. Because the acceptance names the sequence number, an acceptance pre-signed for one offer cannot
complete a later offer to the same identity after a cancel, even at the same pqid nonce.

A realm can keep two `Admin` values held by the same identity. A signature for one role is then refused
by the other, even at the same realm nonce. The pqconfig test does this with a second role, `operator`.
The new admin must accept with its own signature, naming the admin it takes over from. `CancelOffer`
names the pending identity, so it cannot cancel a later offer. The package trusts the functions it is
given; a realm that passes anything other than the closure above and `pqid.KeyStateOf` gets no protection.

**Trust boundary.** `p/pqadmin` checks signatures and key state only through the two functions the realm
hands it: the `AuthorizeFunc` closure over `pqid.Authorize` and `pqid.KeyStateOf`. Its accept-time check
(the offering admin still active, at the recorded epoch and key) is exactly as good as the `KeyStateOf` it
is given. A realm that passes a stub, a cached copy or its own bookkeeping instead of the registry's real
read functions turns that check off, and an offer signed with a stolen key would then survive a rotation.
That is the realm author's responsibility, decided once in the realm's code: a caller of the realm cannot
choose or replace these functions, so nobody can exploit it from outside a correctly written realm, and
nobody can repair it from outside a wrongly written one. Reviewers of a realm that embeds `p/pqadmin`
should check that `New` and every `Admin` method receive `pqid.KeyStateOf` and a closure that calls
`pqid.Authorize` with `cross(cur)` inside the crossing function, and nothing else.

**First admin of `r/pqconfig`.** It is set once after deployment by `Init(firstAdmin)`. `init()` records
the deploying account, `cur.Previous().Address()` during package initialisation. Checked on gnodev with
`-deploy-key`; `docs/resources/gno-interrealm-v2.md` §12.3 in the Gno source documents it. `Init` accepts only a
direct call by that account's master key, once, with an active identity. Until then the realm has no
admin and every admin call panics; Render says so. Two other options were considered. A source constant
replaced by a deploy script keeps a test address in deployable code and depends on the script having run.
An open one-time claim can be front-run. Under `gno test` the deployer is empty, so nobody can call `Init`
there. The tests set the variable directly and check that a non-deployer, a realm, and an inactive ID are
refused. The e2e run shows a non-deployer's `Init` refused in a block and the deployer's accepted.

`r/pqconfig.Render` prints every value (admin, pending admin, message) through `sanitize.TableCell`. The
IDs can only be active pqid IDs. The message must be one line of UTF-8 without control characters, at
most 140 bytes. So neither markdown nor HTML can be injected, not even by the admin.

## Signer (`tools/pqsign`)

`keygen`, `pubkey`, `bind`, `register`, `rotate` (both signatures), `revoke`, `withdraw`, a generic `call`,
`sign`, `pow` (solves a relayer or funder challenge) and `verify`. `call` fetches the message from the
called realm's Digest helper, with `{id}` and `{deadline}` filled in. Every command prints every field in
full, including, for `bind`, `register`, `rotate` and `rotate-new`, the parameter set, the public key
(base64) and the SHA-256 of the key being bound. It signs only if chain, registry, action, caller realm,
identity, the key ID (that of the key it signs with, or the outgoing key for `rotate-new`), deadline and the
**exact** payload (`-payload`, required) match the request, and if the epoch, nonce and key agree with the
registry's read functions (`EpochOf`, `NonceOf` or `RealmNonceOf`, `KeyOf`; for `bind` and `register`,
epoch 0, nonce 0 and an unused ID). The cross-check stops a node that lies only in the Digest helper, for
example with a future nonce, which would make a signature that becomes usable later. It is the same node,
so one that lies in every answer is not caught; the deadline is the real bound: `-deadline`, or the node's
height plus `-ttl` (default 100 blocks, about 5 minutes at 3 s), never more than 28,800 blocks ahead.

`bind`, `register`, `rotate` and `revoke` ask for confirmation on the terminal (not stdin, which carries
gnokey's password in scripts); `-yes` skips it. `sign -msg` shows every field and checks chain, registry,
key, window and the registry cross-check. It refuses `bind`, `register`, `rotate` and `rotate-new` unless
`-expect-new-key` names the full SHA-256 (64 hex digits, not the 16-digit key ID, which can be ground) of
the key being bound, and `revoke` unless `-expect-revoke` names the identity. So a phisher's "please sign
this" for a rotation to their own key fails unless the victim types that key's hash.

## Relayer, proof of work and the demo funder

The relayer (`relayer/`, [relayer.md](relayer.md)) pays for strangers' signed calls. `Register` is free
for the caller and permissionless (keys can be made offline), so it carries a proof of work: the relayer
issues a stateless challenge (HMAC-signed, with action, SHA-256 of the public key to register, difficulty
and expiry; random key per process), the client finds a nonce such that SHA-256(challenge || u64be(nonce))
starts with 21 zero bits by default (about 2.1 million hashes on average, a few seconds in a browser), and
each challenge is accepted once within its two-minute life (bounded replay set). It is checked before any
budget is held or any node work is done. Registrations also have their own share of the daily budget
(30 % of gas and ugnot by default), so they cannot use up what posts and attestations need. The daily
counters are kept in a state file across restarts. No browser origin may call it unless listed.

This raises the cost of each free registration; it does not stop an attacker with more CPU, who still
spends the register share of the budget each day, after which registrations wait for 00:00 UTC.

The demo funder (`relayer/cmd/funder`) makes the one call the relayer cannot (a `Deposit` carries coins):
one fixed deposit per `pq1` identity ever, a total cap and a daily cap, all persisted (the identity is
written to the state file before the deposit is broadcast, and an unknown outcome counts as funded), the
same kind of proof of work bound to the identity, rate limits, a CORS allowlist and its own key.

## Approaches considered (round one)

1. Vault only, with its own key table. Smallest, but nothing reusable and it reads as one more vault among
   the 232 entries.
2. Registry only. Reusable, but the demo has nothing at stake to show.
3. Registry plus a vault built on it (chosen by the user on 2026-12-07). Shows the package, a primitive other
   realms can call, and one real use, at the cost of two realms to test and deploy.

Round two kept approach 3 and widened it after review. Identities stopped being only addresses, so that a
key without an account can act through a relayer. Three small realms and the admin package show that the
primitive is general, not built around one vault.

## Risks and limits

See the README's "Limits and open risks". In short: no audit; sybil identities are limited only by gas
(and, through the relayer, by proof of work and its register budget); lost or revoked keys strand funds
and admin roles for good, and can leave a council unable to pass anything; nonces within one realm are
sequential; a node that lies consistently can still get a signature for a wrong nonce, bounded by the
deadline. On a public network (Onyx), registration, the board, the notary and the vault have been run, plus
one run each of rotation, revocation, a council proposal and the pqconfig admin handover
([record](e2e-onyx.md)).

## Review history

Three independent reviews have read the code. The first two reported nothing above medium severity; the
third confirmed two issues (below) and listed integration findings from building the website.

**First review** (after round one: address-bound identities, the vault and pqsign). Its findings were
rated low or medium. The changes that followed:
- `Bind` refuses session keys. `pqsign` refuses a message whose payload does not carry the requested
  key, recipient or amount. Render links are absolute, and Render no longer echoes a path that is not an
  address.
- pqid v2: deadlines in every signed message; nonces per (identity, calling realm); `Rotate` needs the
  new key's proof of possession; standalone identities that anyone may submit; the context moved to
  `pqid/v2`.

Round two then added `r/pqnotary`, `r/pqboard`, `p/pqadmin` with `r/pqconfig`, `r/pqcouncil` and
`tools/mutants.sh`; the relayer followed.

**Second review** (after round two). It found five issues, none above low. The changes that followed:

| finding | change | test |
|---|---|---|
| A signature by key A, never submitted, became valid again after A → B → A: realm nonces did not move on rotation. | Every signed message names the epoch and the current key ID. Context `pqid/v3`. | `TestRotateBack` (r/pqid); e2e step 12c |
| Deadlines had no upper bound, so a signature could stay usable indefinitely. | `MaxDeadlineWindow` = 28,800 blocks, in the realm, the Digest helpers and pqsign. | `TestAcrossIdentities` (bound accepted, one past refused); pqsign `TestDeadlineWindow`; e2e step 12b |
| `r/pqcouncil`: anyone could name others as members and add proposals; councils looked endorsed by identities that never agreed. | `Propose` needs a member's signature and counts as its approval. Members and councils show as unconfirmed until signed. Arguments bounded, lists paginated. | `TestCouncil`, `TestPagination` (r/pqcouncil); e2e step 13; relayer e2e step 4c |
| `p/pqadmin` / `r/pqconfig`: any string accepted as admin; no way to withdraw an offer; payloads named no role; Render printed IDs raw; the first admin was a test constant in deployable code. | Injected `IsActiveFunc`; `CancelOffer`; role in every payload; Render escapes everything; deployer-only `Init`. | `TestAdmin` (p/pqadmin); `TestInit`, `TestAdminThroughP` (r/pqconfig); e2e step 14 |
| Standalone IDs kept 160 bits of the hash. | Full 256 bits (`pq1` + 64 hex); validation in pqid, pqsign and the relayer; abbreviated in tables. | `TestEncodeMessage`, `TestIDKinds` (r/pqid); pqsign `TestStandaloneID`; relayer `TestAllowlistRefuses` |

Each new check has a mutant in `tools/mutants.sh` that a test kills.

**Third review** (after round three, with the website). Two confirmed issues, three hardening items, and
findings from wiring the website to the chain. The changes that followed:

| finding | change | test (mutant in `tools/mutants.sh`) |
|---|---|---|
| **Confirmed:** a pending admin offer survived the offerer's rotation or revocation: with admin A's stolen key an attacker offers the role to B; the owner rotates A; B could still accept. | An offer records the offering admin, the epoch and key ID pqid verified, a sequence number and an expiry (28,800 blocks). `Accept` is refused once the admin is inactive, has another epoch or key, or the offer expired; accept and cancel sign the sequence number. `pqid.KeyStateOf` is injected (never stored). | `TestAdmin` (p/pqadmin, fake registry); `TestOfferBoundToKey` (r/pqconfig, real fixtures: rotate-then-accept, expired, revoke-then-accept, accept for offer 1 refused on offer 2 in `TestAdminThroughP`); e2e step 14b (refused in a block) |
| **Confirmed:** `pqsign` showed a rotation's new key as "53 bytes", so a victim could be talked into signing a rotation to an attacker's key. | Every field in full, the bound key as parameter set, base64 and SHA-256; `sign` refuses registry actions without `-expect-new-key <full SHA-256>` / `-expect-revoke <ID>`; the dedicated commands ask on the terminal (`-yes` for scripts). The website shows the key being bound before and while registering. | `TestDescribeShowsEverything`, `TestSignNeedsExpectation` (pqsign); live e2e (`key-bound` shown); e2e step 2b |
| A node could return a future nonce in a Digest helper, making a signature usable only later. | `pqsign` and the website compare epoch, nonce and key with `EpochOf`, `NonceOf`/`RealmNonceOf`, `KeyOf` (bind/register: 0, 0, unused ID). Same node, so a consistently lying node is not caught; short deadlines are the protection (pqsign 100 blocks, website 40). | `TestCrossCheck` (pqsign); `signedCall.test.ts` (web) |
| Abbreviated IDs (7+4 hex) can be ground to look alike. | `ShortID` is 13+6 characters (10+6 hex); full IDs for vault balances and history, admin and pending admin, council members; abbreviations only in dense lists that link to the full ID; same on the website. | `TestIDKinds`, vault, council and pqconfig Render tests |
| The relayer's budget could be drained by free registrations. | Proof of work for `Register` (stateless HMAC challenge bound to the key, 21 bits, single use), a register sub-budget, budget counters in a state file. | `TestPoW`, `TestRegisterNeedsPoW`, `TestRegisterSubBudget`, `TestBudgetPersist`; relayer e2e step 2 and 10b |
| Posts and attestations could not be re-verified later: no nonce, epoch or deadline stored, and `KeyOf` gave only the current key. | `Authorize` returns and emits `(nonce, epoch, keyID)`; board and notary store them with the deadline; pqid keeps every earlier key (`KeyAt`); `AuthorizedMessage`, `PostMessage`, `AttestationMessage` rebuild the signed bytes; the website re-verifies through them. | `TestRotateBack` (history, rebuilt bytes verify a held signature), `TestPost`, `TestAttest`; e2e step 16b (a post re-verified after its author rotated); `reverify.test.ts` |
| `Register` gas rose from about 51 M to 56.5 M in one browser session. | Measured with `tools/gas-growth.sh`: pqid's 30-entry activity slice was rewritten on every call (about 150 k gas per entry, 4.6 M at 30 on the `Attest` probe); now a ring of cells written in place, made in `init`. The rest is AVL depth (logarithmic). | `TestEventRing`; [e2e-gnodev.md](e2e-gnodev.md#gas-growth) |
| `qeval` prints an unset string as `( string)`. | Parsed by pqsign, the funder and the website. | `TestQevalParsing` (pqsign), `TestQEvalString` (relayer), `evalString` test (web) |
| The demo funder (`funder.mjs`) was not safe on a public network; the relayer's budget reset on restart; CORS defaults listed localhost origins. | Go funder (`relayer/cmd/funder`): once per identity ever (persisted before broadcast), total and daily caps, proof of work, rate limits, CORS allowlist, own key; Dockerfile targets and `compose.yml`. Relayer budget in a state file; no CORS origin by default (`tools/dev-stack.sh` lists the site's). | funder `TestFundOnceEver`, `TestFundCaps`, `TestFundRefusals`, `TestPendingAtCrash`; relayer `TestStrictDefaults`; relayer e2e step 4b |


**Fourth review** (after round four). It passed the realm and package code (`r/`, `p/`, `conformance/`
unchanged since, `gno test ./...` the same), confirmed one issue in the relayer, and listed hardening for the
services, `pqsign` and the website. The changes that followed, each with a test that fails without it (and a
mutant in `tools/mutants.sh`):

| finding | change | test |
|---|---|---|
| **Confirmed:** the relayer's per-IP limiter inserted a bucket per key before any check and swept once a minute, so two million distinct source addresses held 216 MB; a client rotating addresses (one IPv6 /64) could also spend the global bucket with garbage. | Clients keyed by IPv4 address or IPv6 /64; a bounded LRU table (50,000 by default; 9.5 MB at two million /64s); the client's token first, then body size, JSON shape and the allowlist, and only then a global token (refunded to the client if the global bucket refuses); `X-Forwarded-For` read only when the TCP peer is in `*_TRUSTED_PROXIES` (CIDRs), walking from the right; the old `TRUST_PROXY` flag refused. Same in the funder. | `TestRateLimitTableIsBounded`, `TestRateLimitMemoryAtDefaultCap`, `TestRefusedKeyDoesNotSpendGlobal`, `TestClientKey`, `TestClientIP` (guard); `TestGarbageFromOneSlash64DoesNotDrainGlobal` (relayer) |
| `pqsign sign` refused registry actions by a deny-list, so an unknown action (`future-action`) was signed with no flag. | Allow-list: `authorize` as is; `bind`, `register`, `rotate`, `rotate-new`, `revoke` with their expectation flags; anything else refused. | `TestSignAllowList`, `TestSignNeedsExpectation` |
| A hostile service could ask for a 255-bit proof of work and the client would hash forever. | `pqsign pow` and the website refuse a difficulty outside 1-40 bits (the services' own bound, `guard.MaxDifficulty`); the website's search stops at the challenge's expiry, shows elapsed and expected time, and has Cancel. | `TestPowDifficultyCap` (pqsign); `pow.test.ts`, the cap test in `signedCall.test.ts`; e2e:live test 9 |
| Funder: a failed simulation RPC (nothing broadcast) marked the identity `unknown` for good; `Release` after midnight lowered the new day's count. | `gnochain.ErrNotBroadcast` for every error before broadcast: the funder releases the reservation (and the relayer charges nothing); an unknown outcome stays reserved, and `funder -reconcile` settles it from `pqvault.BalanceOf` (no key, no endpoint, locked against a running funder). A release decrements the day's count only if the reservation was made that day. | `TestSubmitSimulationRPCFailureIsNotBroadcast`, `TestSubmitBroadcastFailureIsUnknown` (gnochain, fake node); `TestNotBroadcastIsReleased`, `TestReleaseAcrossMidnight`, `TestReconcile` |
| A solved challenge was spent even when the request was then refused for budget or queue reasons. | Checked first, spent only after the budget (relayer) or the caps (funder) are reserved; refunded once when nothing was broadcast (budget, queue, simulation, node error before broadcast), never a second time. | `TestSolvedChallengeBudgetThenRetry`, `TestSolvedChallengeSurvivesQueueRefusal`, `TestNotBroadcastRefundsOnce`, `TestPoWCheckConsumeRelease`, `TestCapRefusalKeepsChallenge` |
| Known gap: on a slow device the proof of work ate into the signature's 40-block deadline. | The website solves the proof of work before fetching the bytes to sign, and picks the deadline after; challenges live 10 minutes (was 2). | `signedCall.test.ts` (order); e2e:live board test (request order, deadline ≥ 40 blocks above the height at the challenge) |
| The trust boundary of `p/pqadmin` was not stated. | Stated under the admin pattern above and in the README: a realm must pass the registry's real read functions. | (documentation) |

Deployment preparation in the same round: `tools/deploy.sh` (address namespace, parked-package detection and
wait, idempotent, `--dry-run` with measured estimates), proven on two local `gnoland` nodes including one
whose genesis parks packages for an approver (`tools/e2e/deploy-inert.sh`); `tools/smoke.sh`; a CSP built from
the website's configuration and `web/vercel.json`. See [deploy.md](deploy.md).
