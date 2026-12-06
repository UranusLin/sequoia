# Sequoia: design as built

Sequoia gives Gno.land realms a post-quantum authority they can require: an SLH-DSA (FIPS 205) key held by
a *pqid identity*, with signatures verified on chain in pure Gno. This document describes the code in this
repository after the second implementation round. Measured numbers are in the README and
[e2e-gnodev.md](e2e-gnodev.md). Nothing here is audited.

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

Every application realm has the same shape: **build the payload → `pqid.Authorize(...)` → act.**

## Identities (`r/pqid`)

An identity has a string ID, one current key (parameter set + 32-byte public key), a registry counter,
one nonce per calling realm, and a status (active or revoked).

- **Address-bound**: the ID is a bech32 address. `Bind(paramSet, pk, deadline, sig)` must be a direct
  user call by that address's master key (not a realm, not a session key), and `sig` is the new key's
  proof of possession over the bind message for that address. First come, first served.
- **Standalone**: the ID is `"pq1" + hex(SHA-256(lp("sequoia/id") || lp(paramSet) || pk)[:20])`.
  `Register(paramSet, pk, deadline, sig)` carries the same kind of proof of possession, and *anyone* may
  submit it, so a relayer can pay for someone who has no account. The ID never changes on rotation.

The ID syntaxes are disjoint. A standalone ID is `pq1` followed by exactly 40 lower-case hex digits; any
other ID must be a valid lower-case bech32 address, and Gno.land addresses start with `g1`. One call,
`Authorize(id, …)`, serves both kinds. 160 bits of SHA-256 leave a second preimage at about 2^160 classical
work, or about 2^80 with Grover's algorithm, above the 128s/128f security level.

- `Rotate(id, newParamSet, newPk, deadline, sig, newSig)` needs two signatures over the same fields:
  the current key's (action `rotate`) and the new key's proof of possession (action `rotate-new`). Anyone
  may submit it. An identity cannot be rotated to a key nobody holds by mistake.
- `Revoke(id, deadline, sig)`: by the current key. It is a permanent tombstone: the ID can never be bound,
  registered or used again. So an attacker who later breaks an account key cannot bind their own key to
  that address.
- `Authorize(id, deadline, payload, sig) (nonce, keyID)`: callable only by non-ephemeral realms. It checks
  the current key's signature over `payload` for the calling realm (`cur.Previous().PkgPath()`, never an
  argument), at that realm's next nonce for the identity, before the deadline. It then increments that
  nonce, emits an event and returns. On any failure it panics, so the caller's transaction reverts.

### Signed message (context string `pqid/v2`)

```
msg = lp(chain ID) || lp(pqid realm path) || lp(action) || lp(caller realm)
   || lp(ID) || u64be(nonce) || u64be(deadline) || lp(payload)          lp(x) = u32be(len(x)) || x
```

| action | caller realm | nonce | payload | signed by |
|---|---|---|---|---|
| `bind` / `register` | empty | 0 | lp(param) \|\| pk | the new key |
| `rotate` | empty | registry counter | lp(new param) \|\| new pk | the current key |
| `rotate-new` | empty | registry counter | same | the new key |
| `revoke` | empty | registry counter | empty | the current key |
| `authorize` | the realm calling `Authorize` | that realm's nonce for the ID | chosen by that realm | the current key |

Every variable-length field is length-prefixed, so distinct field tuples never encode to the same bytes.
The context string moved from `pqid/v1` to `pqid/v2` with this format, so no round-one signature verifies.

**Deadline.** The deadline is the last block height at which a signature is accepted. Expired signatures
are refused, and the Digest helpers refuse to produce one. There is no upper bound: no principled one
exists. The nonce, not the deadline, is the replay protection, and the deadline only limits how long an
unused signature stays usable.

**Nonces.** Each (identity, calling realm) pair has its own nonce, and the registry's own actions use a
separate counter. A signature prepared for realm A is therefore never invalidated by activity in realm B, or
by a rotation. Rotation still invalidates it, because the key changed. Within one realm, nonces are
sequential, so pre-signed actions for the same realm must land in order.

**Digest helpers** (`DigestBind`, `DigestRegister`, `DigestRotate`, `DigestRotateNew`, `DigestRevoke`,
`DigestAuthorize`, and each application realm's own) return the exact bytes to sign, base64. Clients never
build the format. It is implemented twice: in the realm, and independently in `tools/fixturegen`. The tests
check that the two produce the same bytes. pqsign derives the standalone ID a third time and is tested
against the generator.

**Render** lists identities 20 per page (no size parameter) and has a page per identity: kind, key ID,
parameter set, registry nonce, next nonce per realm (first 50), status, recent activity. Both pages state
that losing the key or revoking is irreversible.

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

**pqcouncil.** `NewCouncil("id1,id2,…", threshold)` takes at most 20 distinct identities, each active at
creation, and a threshold between 1 and N. `Propose(council, text)` is open to anyone. `Approve(council,
proposal, id, deadline, sig)` signs `approve|<council>|<proposal>|<text>`: one member per call, once each,
refused after the proposal passed. At the threshold the proposal is marked passed. Payloads keep free text
as the last field, so a `|` in it cannot forge another field.

## Admin pattern: `p/pqadmin` (reusable) + `r/pqconfig` (example)

A `/p/` package cannot import `/r/pqid`, and only a realm can call `pqid.Authorize` as itself. So
`pqadmin.Admin` takes the call as a parameter, an `AuthorizeFunc`. The realm builds it per call, inside its
own crossing function:

```go
func auth(cur realm) pqadmin.AuthorizeFunc {
	return func(id string, deadline int64, payload string, sig []byte) (uint64, string) {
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
package decides which identity signs and what the payload is: `admin|<action>`, `admin-offer|<newID>`,
`admin-accept|<fromID>`. The new admin must accept with its own signature, naming the admin it takes
over from. The package trusts the function it is given; a realm that passes anything other than the
closure above gets no protection.

`r/pqconfig`'s first admin is the source constant `FirstAdmin`, set before deploying. A one-time claim
could be front-run, and the origin caller is empty under `gno test`. This follows `r/demo/defi/foo20`,
which hard-codes its owner. The value in the repository is a test address and must be replaced.

## Signer (`tools/pqsign`)

`keygen`, `pubkey`, `bind`, `register`, `rotate` (both signatures), `revoke`, `withdraw`, a generic `call`,
and `sign`. `call` fetches the message from the called realm's Digest helper, with `{id}` and `{deadline}`
filled in. It signs only if chain, registry, action, caller realm, identity, deadline and the **exact**
payload (`-payload`, required) match the request. A wrong or hostile node can therefore get a signature
for nothing else. The deadline is `-deadline`, or the node's height plus `-ttl` (default 100).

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
lost or revoked keys strand funds for good; nonces within one realm are sequential; nothing has been tested
on a public network.
