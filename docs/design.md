# Sequoia: design as built

Sequoia gives Gno.land realms a post-quantum authority they can require: an SLH-DSA (FIPS 205) key held by
a *pqid identity*, with signatures verified on chain in pure Gno. This document describes the code in this
repository after the changes that followed the second review round (see "Review history" at the end).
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
| `relayer/` | HTTP service that submits allowlisted pre-signed calls and pays their gas ([relayer.md](relayer.md)) |

Every application realm has the same shape: **build the payload → `pqid.Authorize(...)` → act.**

## Identities (`r/pqid`)

An identity has a string ID, one current key (parameter set + 32-byte public key), an epoch (its number of
rotations), a registry counter, one nonce per calling realm, and a status (active or revoked).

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
  deadline window. It then increments that nonce, emits an event and returns. On any failure it panics, so
  the caller's transaction reverts.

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
kind, key ID, parameter set, epoch, registry nonce, next nonce per realm (first 50), status, recent
activity. Both pages state that losing the key or revoking is irreversible. Tables in every realm show
IDs abbreviated by `pqid.ShortID` (first 10 and last 4 characters) and link to the full ID; two IDs can
share an abbreviation, so the link is what identifies the identity.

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
package also needs to know whether an identity is active, and takes that the same way: `pqid.IsActive` is
passed in as an `IsActiveFunc` on each call that needs it (`New`, `Offer`). Neither function is ever
stored. `New` refuses a first admin that is not an active identity, and `Offer` refuses to offer the role
to one.

Every `Admin` has a role name, fixed by `New` (1-32 characters of `a-z`, `0-9`, `-`, so it cannot contain
`|`). Every payload names it:

| call | payload | signed by |
|---|---|---|
| `Authorize` | `admin\|<role>\|<action>` | the admin |
| `Offer` | `admin-offer\|<role>\|<newID>` | the admin |
| `CancelOffer` | `admin-cancel\|<role>\|<pending ID>` | the admin |
| `Accept` | `admin-accept\|<role>\|<fromID>` | the offered identity |

A realm can keep two `Admin` values held by the same identity. A signature for one role is then refused
by the other, even at the same realm nonce. The pqconfig test does this with a second role, `operator`.
The new admin must accept with its own signature, naming the admin it takes over from. `CancelOffer`
names the pending identity, so it cannot cancel a later offer. The package trusts the functions it is
given; a realm that passes anything other than the closure above and `pqid.IsActive` gets no protection.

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
and `sign`. `call` fetches the message from the called realm's Digest helper, with `{id}` and `{deadline}`
filled in. It signs only if chain, registry, action, caller realm, identity, the key ID (that of the key
it signs with, or the outgoing key for `rotate-new`), deadline and the **exact** payload (`-payload`,
required) match the request. A wrong or hostile node can therefore get a signature for nothing else. The
epoch and the nonce are taken from the node unchecked; a wrong value only makes the signature useless.
The deadline is `-deadline`, or the node's height plus `-ttl` (default 100). Either way pqsign refuses one
more than 28,800 blocks above the node's height. `sign -msg` checks the key ID and the window too (it
reads the height from `-remote`) and checks nothing else.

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

See the README's "Limits and open risks". In short: no audit; sybil identities are limited only by gas;
lost or revoked keys strand funds and admin roles for good, and can leave a council unable to pass
anything; nonces within one realm are sequential; nothing has been tested on a public network.

## Review history

Two independent reviews have read the code. Neither reported a finding above medium severity.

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
