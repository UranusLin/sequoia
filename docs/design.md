# Design: post-quantum identity and vault on Gno.land

Status: draft for the Gnome Tavern hackathon (deadline 2026-12-18 09:00 Taipei). Working title only; the
project name must not start with "Gno".

## Why

A Gno.land account is controlled by a secp256k1 or ed25519 key. Both fall to a large quantum computer, and a
realm cannot check any other kind of signature today. This project gives realms a second, post-quantum
authority they can require: an SLH-DSA (FIPS 205) key bound to an address, verified on chain in pure Gno.

## Goals

- A reusable pure package that verifies SLH-DSA-SHA2-128s/128f (done: `p/slhdsa`, NIST ACVP vectors pass).
- A registry realm any other realm can call to ask "did the post-quantum key of address A authorise this?".
- A vault realm that uses the registry, to show the point: funds that stay safe if the account key is broken.
- Everything usable from gnoweb plus a small signer tool; live on the Onyx testnet.

## Non-goals

- Signing or key generation on chain. Replacing account-level transaction signatures (that is a chain change).
- Other parameter sets (no SHA-512 in Gno stdlib), ML-DSA (measured at about 2B gas, not practical).

## Anti-goals

- A vault that the account key alone can empty. A registry where the account key alone can replace the
  post-quantum key. Either one makes the post-quantum key decorative.

## Parts

### 1. `p/slhdsa` (exists)

`Verify(pk, msg, sig, ctx) bool`, 128s about 39M gas, 128f about 110M gas (measured with `gno test`).
To do: move the bulk test vectors out of the package directory so it deploys (under 1 MB), keeping a few
vectors and the negative tests inside the package.

### 2. Registry realm (`r/<ns>/pqid`)

State per address: public key (32 bytes), parameter set (128s or 128f), nonce, block height bound, use count.

Every signed message is domain-separated and never reusable:

    ctx = "pqid/v1"                       (SLH-DSA context string)
    msg = chainID | realm path of pqid | action | address | nonce | payload

- `Bind(cur, pk, sig)`: caller = `cur.Previous()` address, must be a user call. `sig` is by the new key over
  action "bind" with the caller address: proof of possession, and it stops binding someone else's key.
- `Rotate(cur, addr, newPk, sig)`: `sig` by the CURRENT post-quantum key over "rotate" + newPk. Anyone may
  submit it; the account key is not needed and is not enough.
- `Revoke(cur, addr, sig)`: same rule; the address can bind again afterwards only with a fresh `Bind`.
  Open question: after a revoke, a quantum attacker who holds the account key could bind their own key.
  Decision: revoke is permanent for that address (tombstone). Documented.
- `Authorize(cur, addr, payload, sig) `: for other realms. The calling realm's package path
  (`cur.Previous()`) is mixed into the message, so a signature made for one realm cannot be replayed in
  another. Verifies, increments the nonce, emits an event, panics on failure. This is the one primitive
  other realms need.
- Read-only: `KeyOf(addr)`, `NonceOf(addr)`, `Digest(...)` helpers that return the exact bytes to sign, so
  clients never rebuild the message format by hand.
- `Render`: totals, recent events, a per-address page, and the message format.

Arguments are strings over the wire: keys and signatures are passed base64 (a 128s signature is 7,856 bytes,
about 10.5 KB of base64, well under the 1 MB transaction limit).

### 3. Vault realm (`r/<ns>/pqvault`)

- `Deposit(cur)`: credits the coins sent to the caller's address balance inside the vault. The address must
  have a key in the registry.
- `Withdraw(cur, owner, to, amount, sig)`: calls `pqid.Authorize(owner, "withdraw|to|amount", sig)`, then
  sends the coins. Anyone can submit the transaction; only the post-quantum key can authorise it. The
  account key alone cannot withdraw.
- `Render`: balances, history, and for each withdrawal the key that authorised it.

The demo story: bind a key, deposit, show that a plain call from the account cannot withdraw, withdraw with a
post-quantum signature, rotate the key, show the old key no longer works.

### 4. Signer tool (`tools/pqsign`, Go)

`keygen`, `bind`, `rotate`, `withdraw`: fetches the digest from the realm (so the format lives in one place),
signs with CIRCL, prints or sends the `gnokey maketx call`. Keys stay in a local file. A browser signer is a
stretch goal.

## Approaches considered

1. Vault only, with its own key table. Smallest, but nothing reusable and it reads as one more vault among
   the 232 entries.
2. Registry only. Reusable, but the demo has nothing at stake to show.
3. Registry plus a vault built on it (chosen by the user on 2026-12-07). Shows the package, a primitive other
   realms can call, and one real use, at the cost of two realms to test and deploy.

## Risks and checks

- Gas on chain is still unmeasured: `gno test` says 39M per 128s verification. Measure on `gnodev` first,
  then Onyx. Storage deposit for the package is the larger cost.
- Interrealm rules (`cur realm`, `cross`) must be checked against the Onyx node's version, not master docs.
- No audit. Say so in the README.
- Nonce handling and domain separation are the security-critical part: test replay across realms, across
  addresses, across actions, and after rotation.

## Left to the builder

Storage layout, exact Render pages, CLI flags, namespace choice at deploy time.
