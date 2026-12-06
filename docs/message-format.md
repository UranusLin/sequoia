# Signed message format (pqid v3)

Every post-quantum signature in Sequoia is an SLH-DSA (FIPS 205) signature over one message built by
`r/pqid` (`encodeMessage` in `r/pqid/message.gno`). This page gives the exact bytes for every action. The
format itself is unchanged since the second review round; the third changed the `p/pqadmin` payloads (offer
sequence numbers) and added the rebuild helpers below. A second, independent implementation is in
`tools/fixturegen`. The realm tests check that both produce the same bytes. `tools/pqsign` and the website
parse the format and check it before signing.

Clients do not build these bytes themselves. They ask the realm's `Digest…` helper with `vm/qeval`. The
helper returns the message in base64, with the identity's current epoch, key and nonce filled in. Before
signing, `tools/pqsign` and the website compare the epoch, nonce and key in those bytes with the registry's
read functions (`EpochOf`, `NonceOf` or `RealmNonceOf`, `KeyOf`; for `bind` and `register`: epoch 0, nonce 0
and `Status` = `none`). That catches a node that lies in the Digest helper only, not one that lies in every
answer; the deadline bounds what a signature obtained that way can do.

## Signature

- Algorithm: SLH-DSA, *pure* `slh_sign` (FIPS 205 Algorithm 22), parameter set `SLH-DSA-SHA2-128s`
  (7,856-byte signatures) or `SLH-DSA-SHA2-128f` (17,088 bytes). Public keys are 32 bytes in both.
- Context string: `pqid/v3` (7 bytes). FIPS 205 signs `M' = 0x00 || 0x07 || "pqid/v3" || msg`. A signature
  made under `pqid/v1` or `pqid/v2` never verifies.

## Layout

`lp(x)` is the 4-byte big-endian length of `x`, followed by `x`. `u64be(n)` is 8 bytes, big-endian.

| # | field | encoding | bytes |
|---|---|---|---|
| 1 | chain ID | `lp(chain ID)` | 4 + n |
| 2 | registry | `lp(pqid realm path)`, e.g. `gno.land/r/slhgno/pqid` | 4 + n |
| 3 | action | `lp(action)` | 4 + n |
| 4 | caller realm | `lp(path of the realm calling Authorize)`; empty for registry actions | 4 + n |
| 5 | identity | `lp(ID)`: a `g1…` address or `pq1` + 64 hex digits | 4 + n |
| 6 | epoch | `u64be(epoch)`: the identity's number of rotations | 8 |
| 7 | key ID | `SHA-256(public key)` of the identity's current key, raw | 32 |
| 8 | nonce | `u64be(nonce)` | 8 |
| 9 | deadline | `u64be(deadline)`: the last block height at which the signature is accepted | 8 |
| 10 | payload | `lp(payload)` | 4 + n |

Every variable-length field carries its length, and the two fixed fields have fixed width, so two
different tuples of fields never encode to the same bytes.

**Epoch and key ID.** A rotation increments the epoch, and the epoch never decreases. So a signature made
before a rotation names an old epoch and is refused after it. This holds even if the identity later
rotates back to the same key and the realm nonce has not moved. The key ID names the key that the
identity holds at that epoch.

**Deadline.** A signature is refused after its deadline. It is also refused, before any signature
work, if the deadline is more than `MaxDeadlineWindow` = 28,800 blocks above the current height. The
window is one day at the 3 s `timeout_commit` of the Gno.land test networks. The Digest helpers refuse
such deadlines too, and so does `tools/pqsign`.

**Nonce.** For `authorize`, the nonce is the identity's next nonce for the calling realm. Each (identity,
realm) pair counts separately. For the registry's own actions it is the identity's registry counter.

## pqid actions

The fields not listed are as in the layout. "Current key" means the identity's key before the call.

| action | function | caller realm | epoch | key ID | nonce | payload | signed by |
|---|---|---|---|---|---|---|---|
| `bind` | `Bind` | empty | 0 | the new key | 0 | `lp(param set) \|\| pk` | the new key |
| `register` | `Register` | empty | 0 | the new key | 0 | `lp(param set) \|\| pk` | the new key |
| `rotate` | `Rotate` | empty | current | current key | registry counter | `lp(new param set) \|\| new pk` | the current key |
| `rotate-new` | `Rotate` | empty | current | current key | registry counter | same as `rotate` | the new key |
| `revoke` | `Revoke` | empty | current | current key | registry counter | empty | the current key |
| `authorize` | `Authorize` | the calling realm | current | current key | that realm's nonce | set by the realm (below), at most 1,024 bytes | the current key |

`Rotate` needs both the `rotate` and the `rotate-new` signature in one call. The `rotate-new` signature
names the outgoing key, so a new key's proof of possession is bound to one rotation of one identity.

**Standalone ID.** `"pq1" + hex(SHA-256(lp("sequoia/id") || lp(param set) || pk))`, 67 characters. It is
fixed at registration and does not change on rotation. Gno.land addresses start with `g1`, so the two
kinds of ID never collide.

## Payloads of the application realms

All of these are `authorize` messages. The caller-realm field holds the realm path, and the payload is
the text below. Free text is always the last field, so a `|` inside it cannot shift another field.

| realm | function | payload |
|---|---|---|
| `r/pqvault` | `Withdraw` | `withdraw\|<to address>\|<amount>ugnot` |
| `r/pqnotary` | `Attest` | `attest\|<64 hex SHA-256>\|<note, 0-140 bytes>` |
| `r/pqboard` | `Post` | `post\|<text, 1-280 bytes>` |
| `r/pqcouncil` | `Propose` | `propose\|<council>\|<text, 1-280 bytes>`. Counts as the proposer's approval. |
| `r/pqcouncil` | `Approve` | `approve\|<council>\|<proposal>\|<text>` |
| `p/pqadmin` (in `r/pqconfig`) | `SetMessage` | `admin\|<role>\|set-message\|<message>` |
| `p/pqadmin` | `OfferAdmin` | `admin-offer\|<role>\|<new admin ID>` |
| `p/pqadmin` | `CancelOffer` | `admin-cancel\|<role>\|<pending ID>\|<offer>` |
| `p/pqadmin` | `AcceptAdmin` | `admin-accept\|<role>\|<current admin ID>\|<offer>`, signed by the pending admin |

`<role>` is set when the realm creates its `pqadmin.Admin`. It is 1-32 characters of `a-z`, `0-9` and
`-`, so it cannot contain `|`. In `r/pqconfig` it is `config`. `<offer>` is the offer's sequence number:
1 for the first offer an `Admin` makes, never reused, also across cancels (`pqconfig.PendingOffer()` shows
it). Numbers are decimal without leading zeros.

An offer also records, outside the signed bytes, the epoch and key ID that `pqid.Authorize` verified for
it and an expiry `pqadmin.OfferWindow` = 28,800 blocks after the offer's height. `AcceptAdmin` is refused
once the offering admin is no longer active, has another epoch or key, or the offer has expired.

## Rebuilding a past message

A realm can keep what `Authorize` returns, `(nonce, epoch, keyID)`, with the deadline and its payload
fields, instead of the 7,856-byte signature. The signature stays in the transaction, in its block. Then:

| function | returns |
|---|---|
| `pqid.KeyAt(id, epoch)` | `(paramSet, pkB64, since)`: the key `id` held at `epoch` and the height it became active; `"", "", 0` for an unknown ID or a future epoch. Every key ever held is kept. |
| `pqid.AuthorizedMessage(realm, id, epoch, nonce, deadline, payload)` | the base64 `authorize` message above, with the key ID of `KeyAt(id, epoch)` and the current chain ID. It checks no deadline and does not say that such an authorisation happened. |
| `pqboard.PostMessage(n)` | `AuthorizedMessage` for post `n` (0 for the first), payload `post\|<text>` |
| `pqnotary.AttestationMessage(n)` | `AuthorizedMessage` for attestation `n`, payload `attest\|<hash>\|<note>` |

`pqid.Authorize` also emits them: event `PQAuthorize` with `id`, `realm`, `key`, `nonce`, `epoch` and
`deadline`. The post and attestation numbers are in the last column of the realms' Render tables.

## Worked example

Fixture `erin_w1_k2` in `r/pqvault/fixtures_test.gno`, written by `tools/fixturegen`. It is a
withdrawal of 100 ugnot by the address-bound identity `erin`, signed after one rotation (epoch 1) by her
second key `k2`, at her vault nonce 1, chain ID `dev`, deadline 1000.

The `k2` public key is `94e74eb49dd1e6034e264c77d483c909a5570c4b09dbae313278a768468dc5ba`. SHA-256 of it is
`4ba1b6cbf167a05c6ff6a5426429296edc321d1ca998fcc2529dfef6b1d62411`.

| offset | field | bytes (hex) | value |
|---|---|---|---|
| 0 | chain ID | `00000003 646576` | `dev` |
| 7 | registry | `00000016 676e6f2e6c616e642f722f736c68676e6f2f70716964` | `gno.land/r/slhgno/pqid` |
| 33 | action | `00000009 617574686f72697a65` | `authorize` |
| 46 | caller realm | `00000019 676e6f2e6c616e642f722f736c68676e6f2f70717661756c74` | `gno.land/r/slhgno/pqvault` |
| 75 | identity | `00000028 6731763465786a6d6a6c746130343768366c746130343768366c746130343768366c7638736a3864` | `g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d` |
| 119 | epoch | `0000000000000001` | 1 |
| 127 | key ID | `4ba1b6cbf167a05c6ff6a5426429296edc321d1ca998fcc2529dfef6b1d62411` | SHA-256 of `k2` |
| 159 | nonce | `0000000000000001` | 1 |
| 167 | deadline | `00000000000003e8` | 1000 |
| 175 | payload | `0000003a 77697468647261777c673177666a6b7836747364396a6b75617a6c746130343768366c746130343768366c75307a716d617c31303075676e6f74` | `withdraw\|g1wfjkx6tsd9jkuazlta047h6lta047h6lu0zqma\|100ugnot` |

237 bytes in total:

```
0000000364657600000016676e6f2e6c616e642f722f736c68676e6f2f7071696400000009617574686f72697a6500000019
676e6f2e6c616e642f722f736c68676e6f2f70717661756c74000000286731763465786a6d6a6c746130343768366c746130
343768366c746130343768366c7638736a386400000000000000014ba1b6cbf167a05c6ff6a5426429296edc321d1ca998fc
c2529dfef6b1d62411000000000000000100000000000003e80000003a77697468647261777c673177666a6b783674736439
6a6b75617a6c746130343768366c746130343768366c75307a716d617c31303075676e6f74
```

The fixture's 7,856-byte SLH-DSA-SHA2-128s signature over these bytes, with context `pqid/v3`, starts
`6c214d89a8f70460b527ab313a517396`. `TestVault` in `r/pqvault` checks that `DigestWithdraw` returns
exactly these bytes, and that `Withdraw` accepts the signature after erin's rotation to `k2`. The
signature made by her first key at the same nonce (`erin_w1_k1`) is refused.

Standalone ID example (fixture key `k4`, `SLH-DSA-SHA2-128s`). The hashed input is
`lp("sequoia/id")` = `0000000a736571756f69612f6964`, then `lp(param set)` =
`00000011534c482d4453412d534841322d31323873`, then the 32-byte public key
`35166e9bd202af7de87e22619c3369fb2ac989a7d886a925536ea8748e429e53`. Its SHA-256 is `3fefc95883f91f52b17f871a99b1f83b23aabc23028e08c73534d4b8f1009c07`, so the ID is
`pq13fefc95883f91f52b17f871a99b1f83b23aabc23028e08c73534d4b8f1009c07`.
