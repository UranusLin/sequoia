# End-to-end run on a local gnodev chain

This is a record of one run of `tools/e2e/gnodev-e2e.sh` on 2026-12-07 (Gno v1.8.1, macOS arm64), with
the code at commit `7bc29ea` (after the third review: offers bound to the offering key, key history and
rebuild helpers, the activity rings, pqsign's confirmation and registry cross-check). Every number below
comes from that run's log (`.scratch/e2e.log`). Keys and signatures are random on every run, so gas moves
by a few million between runs. Earlier records are in the git history of this file.

The script builds `tools/pqsign`, creates throwaway gnokey keys in `.scratch/e2e/` (git-ignored), starts
gnodev on port 36657, runs the steps, and stops gnodev on exit. The user's default gnokey home is not used.

```sh
export PATH=$HOME/.gno/bin:$PATH GNOROOT=$HOME/.gno/src
tools/e2e/gnodev-e2e.sh 2>&1 | tee .scratch/e2e.log
```

## Setup

- gnokey accounts: `owner` and `relayer` (premined by gnodev), `recipient` (separate keybase, starts empty).
- Standalone identities **sam** (keys s1, s2, s3) and **tia** (t1, t2): SLH-DSA key files only. They have
  no account and never send a transaction.
- The owner deploys every package (`gnodev -deploy-key owner`). `r/pqconfig`'s `init()` records the
  deploying account, and only that account may call `Init` to set the first admin (step 14). The script
  checks `pqconfig.Deployer()` = owner before it starts.
- gnodev resolves module paths across the whole workspace, so the script stops if any `gnomod.toml`
  exists under `.scratch/`.
- `bind`, `register` and `rotate` run with `-yes`: the script has no terminal to confirm on.

`$NET` below stands for `-remote 127.0.0.1:36657 -chainid dev -home .scratch/e2e/gnokey -insecure-password-stdin -broadcast`.
Every `pqsign` action queries a Digest helper with `vm/qeval` and prints the decoded message in full. It
checks the chain, registry, action, caller realm, identity, signing key, deadline and exact payload, that
the deadline is at most 28,800 blocks above the node's height, and that epoch, nonce and key agree with
`EpochOf`, `NonceOf`/`RealmNonceOf` and `KeyOf`. Then it signs and runs `gnokey maketx call`. Deadlines
are the current height + 100 unless stated.

## Steps and results

| # | transaction (submitted by) | result | GAS USED | storage delta |
|---|---|---|---|---|
| 2 | `pqsign bind -key k1 -addr <owner> -from owner -yes` | OK, `Status(owner)` = active | 51,571,886 | 3,677 B |
| 2b | `pqsign sign -key s1 -msg <DigestRegister of s1>` (no `-expect-new-key`) | **pqsign refuses**, after printing every field and the key in full: `refusing to sign a register: it binds the SLH-DSA-SHA2-128s key yIq5…Xoo= (SHA-256 1fa80fcf…f3c7eaf1) to identity pq18f0a2…243a8; pass -expect-new-key 1fa80fcf…f3c7eaf1 if that is the key you mean` (the log has every value in full) | - | - |
| 3 | `pqsign register -key s1 -from relayer -yes` (sam) | OK, `KindOf(sam)` = standalone | 52,588,450 | 4,742 B |
| 3 | `pqsign register -key t1 -from relayer -yes` (tia) | OK | 53,059,144 | 4,736 B |
| 4 | `pqvault.Deposit(owner)` with `-send 5000000ugnot` (owner) | OK | 7,892,982 | 1,261 B |
| 4 | `pqvault.Deposit(sam)` with `-send 3000000ugnot` (relayer) | OK, `BalanceOf(sam)` = 3000000 | 7,687,619 | 2,325 B |
| 5 | `pqvault.Withdraw(owner, owner, 1000000, <height+100>, <7,856 zero bytes>)` (owner, `-simulate skip`) | **fails in block 13**: `pqid: invalid signature for gno.land/r/slhgno/pqvault`; balance still 5000000 | 49,923,483 | - |
| 6 | `pqsign withdraw -key s1 -id <sam> -to <recipient> -amount 1000000 -from relayer` | OK, recipient `""` → `1000000ugnot` | 56,736,859 | 1,545 B |
| 7 | owner pre-signs a board post (board nonce 0) and holds the command back | - | - | - |
| 8 | `pqsign rotate -key s1 -new s2 -id <sam> -from relayer -yes` (two signatures in one call) | OK, `NonceOf(sam)` = 1 | **93,331,091** | 3,194 B |
| 9 | `pqsign withdraw -key s1 …` with the replaced key | **pqsign refuses to sign**: `message names key d820ab6b…ed827d7f, want 1fa80fcf…f3c7eaf1` | - | - |
| 9 | `pqsign withdraw -key s2 … -amount 500000` | OK, recipient `1500000ugnot` | 58,114,145 | 470 B |
| 10 | `pqsign call -realm pqnotary -func Attest` (sam, key s2) | OK | 55,364,579 | 10,568 B |
| 11 | `pqsign call -realm pqboard -func Post` (sam, s2), command kept to reuse its signature in 16b | OK | 56,691,362 | 5,483 B |
| 11 | second post by sam right away | refused in simulation: `pqboard: cooldown; … may post again at height 33` | 2,973,500 | - |
| 12 | `pqsign withdraw -key k1 -id <owner> -amount 250000` | OK; owner's vault nonce 1, board nonce still 0 | 55,916,341 | 1,464 B |
| 12 | the post held back since step 7 | **OK**; board nonce 0 → 1 | 55,885,245 | 7,388 B |
| 12b | `pqsign withdraw … -deadline <height + 28900>` | **pqsign refuses to sign**: `deadline 28927 is more than 28800 blocks after the current height 28` | - | - |
| 12b | `pqvault.Withdraw(owner, recipient, 1, <height + 28900>, <zero signature>)` (`-simulate skip`) | **fails in block 29**: `pqid: deadline 28927 is more than 28800 blocks after height 29`, before any signature work | 6,159,787 | - |
| 12c | tia signs a board post with t1 at epoch 0 (board nonce 0) and holds the command back | - | - | - |
| 12c | `pqsign rotate -key t1 -new t2 -id <tia>` | OK | 96,209,017 | 3,233 B |
| 12c | `pqsign rotate -key t2 -new t1 -id <tia>` (back to t1) | OK, `EpochOf(tia)` = 2, tia's board nonce still 0 | 95,264,913 | 3,453 B |
| 12c | the post held back, signed by t1 (tia's current key again) at the same board nonce (`-simulate skip`) | **fails in block 35**: `pqid: invalid signature for gno.land/r/slhgno/pqboard` | 49,525,118 | - |
| 12c | the same text, signed now by t1 at epoch 2 | OK | 55,934,340 | 6,466 B |
| 13a | tia signs a notary attestation with `-deadline <height + 2>` (height 37, deadline 39); command held back | - | - | - |
| 13 | `pqcouncil.NewCouncil("<owner>,<sam>,<tia>", 2)` (relayer) | OK, council 0, `unconfirmed (0 of 3 members confirmed)`, members listed in full | 8,242,977 | 4,183 B |
| 13 | `Propose(0, <relayer address>, "x", …, <zero signature>)` (`-simulate skip`) | **fails in block 41**: `pqcouncil: "g1lurx…" is not a member of council 0` | 4,762,160 | - |
| 13 | `pqsign call -func Propose` by the owner (k1): `propose\|0\|Adopt the e2e resolution` | OK, proposal 0, `1 of 2, open` | 55,999,473 | 8,413 B |
| 13 | `Approve` by tia (relayer) | OK, `2 of 2, passed at height 45`; council `unconfirmed (2 of 3 members confirmed)` | 57,416,466 | 6,486 B |
| 13 | `Approve` by sam | refused in simulation: `pqcouncil: proposal already passed` | 4,037,042 | - |
| 14 | `pqconfig.Init(<relayer>)` by the relayer (`-simulate skip`) | **fails in block 47**: `pqconfig: only the deploying account may call Init, directly` | 1,691,374 | - |
| 14 | `pqconfig.Init(<owner>)` by the owner (the deployer) | OK, `Admin()` = owner | 6,240,378 | 957 B |
| 14 | `SetMessage("hello pq")` signed by k1: `admin\|config\|set-message\|hello pq` | OK | 54,842,203 | 2,258 B |
| 14 | `OfferAdmin(<tia>)` signed by k1 (offer 1) | OK | 56,727,898 | 1,301 B |
| 14 | `CancelOffer` signed by k1: `admin-cancel\|config\|<tia>\|1` | OK, no pending offer | 54,933,910 | -887 B |
| 14 | `OfferAdmin(<sam>)` signed by k1 (offer 2) | OK | 55,851,831 | 1,285 B |
| 14 | `AcceptAdmin` signed by sam's s2: `admin-accept\|config\|<owner>\|2` | OK, `Admin()` = sam | 57,217,948 | 1,189 B |
| 14 | `SetMessage("old admin")` with a valid pqid signature by the old admin (`-simulate skip`) | **fails in block 61**: `pqid: invalid signature for gno.land/r/slhgno/pqconfig`; `Message()` still `"hello pq"` | 50,533,575 | - |
| 14b | `OfferAdmin(<tia>)` signed by sam's s2 (offer 3); `PendingOffer()` = tia, 3, sam, epoch 1, s2's key ID, expiry, `""` | OK | 55,994,982 | 1,345 B |
| 14b | tia signs `admin-accept\|config\|<sam>\|3` and holds it; then `pqsign rotate -key s2 -new s3 -id <sam>` | OK; `PendingOffer()` status now `the offering admin "pq1…" has rotated its key since the offer; the offer is void` | 96,105,294 | 3,453 B |
| 14b | `pqsign call … AcceptAdmin` | **pqsign cannot fetch the message**: `DigestAcceptAdmin` panics with the same reason | - | - |
| 14b | tia's held acceptance, validly signed (`-simulate skip`) | **fails in block 67**: `pqadmin: the offering admin "pq1…" has rotated its key since the offer; the offer is void`, before any signature work; `Admin()` still sam | 7,250,585 | - |
| 15 | the attestation from step 13a, submitted at height 69 (`-simulate skip`) | **fails in block 69**: `pqid: signature expired (deadline 39, height 69)` | 5,880,742 | - |
| 15b | `gnokey maketx run` of a script calling `pqid.Authorize` from an ephemeral `/e/` realm (`-simulate skip`) | **fails in block 71**: `pqid: Authorize must be called by a realm` | 5,256,788 | - |
| 16b | sam's post from step 11 (signed by s2 at epoch 1), after sam rotated to s3: `pqboard.PostMessage(<n>)`, `pqid.KeyAt(sam, 1)`, the signature from the step-11 command, `pqsign verify` | **VALID** with `KeyAt(sam, 1)` (s2); **INVALID** with s3 | - | - |

Rotations are two SLH-DSA verifications in one transaction, 93-96 M gas. The other successful signed
calls each do one verification, 51 M to 59 M.

**Storage per rotation.** A rotation now also writes the outgoing key to the identity's key history.
Storage per rotation went from 760-814 B (run at `2709afd`) to 3,194-3,453 B here: about 2.4-2.7 KB per
rotation for the history entry (the per-identity tree is created at the first rotation: 3,194 and 3,233 B
for the first rotations of sam and tia, 3,453 B for later ones). `Register` and `Bind` write no history.

Step 2b: the generic `sign` will not sign a registration unless `-expect-new-key` names the full SHA-256 of
the key it binds; it prints the parameter set, the base64 key and its hash first.

Step 9: the message for sam now names s2's key, so pqsign will not sign it with s1. `TestAddressIdentity`,
`TestStandalone` (r/pqid) and `TestVault` (r/pqvault) cover the in-block refusal of a replaced key.

Step 12 shows per-realm nonces on chain: the owner signed a board post at board nonce 0, then used the
vault, which moved only the vault nonce. The held-back post still went through.

Step 12b shows the deadline window twice: pqsign refuses locally, and the realm refuses in a block. The
bound itself (accepted at exactly 28,800, refused at 28,801) is tested in `r/pqid`.

Step 12c is the stale-signature case: after t1 → t2 → t1 the held post is refused, because the identity
is at epoch 2.

Step 13: the relayer created a council naming three identities that had not agreed to anything. Each
member became confirmed only by its own signature; sam never signed, so the council stays unconfirmed.

Step 14 shows `/p/pqadmin` on a real node, with the offer sequence numbers in the cancel and accept
payloads. After the handover, a correctly formed signature by the old admin is refused in a block.

Step 14b is the third review's confirmed finding, on chain: an offer made with sam's key s2 cannot be
accepted after sam rotated to s3, even with an acceptance signed before the rotation. The realm refuses it
before any signature work. (The other cases, expiry and revocation, and an acceptance for one offer
refused on the next, are in `TestOfferBoundToKey` and `TestAdminThroughP`.)

Steps 15 and 15b show that the deadline check and the ephemeral-caller check run in a block.

Step 16b re-verifies a post after its author rotated: the realm rebuilt the exact bytes from the nonce,
epoch and deadline it stored, the key history gave the epoch-1 key, and the signature from the transaction
verified; with the current key it does not.

Step 16 loads the Render pages: sam's pqid page shows the full ID, epoch 2, an "Earlier keys" table with s1
(epoch 0) and s2 (epoch 1), and the activity log; the vault page shows balances and withdrawals with the
full ID; pqconfig shows sam as admin in full and offer 3 as `cannot be accepted: …`.

**sam never sent a transaction.** Its identity was registered, funded, used and rotated entirely through
the relayer account.

## Gas growth

`Register` gas rose from about 51 M to 56.5 M during one browser session on the dev stack. To find out
why, `tools/gas-growth.sh [N]` starts a fresh gnodev with pqid, pqboard and pqnotary and runs
`tools/gasgrowth`: it registers N filler identities, then makes N filler posts (one per identity), with real
CIRCL signatures. Gas varies by a few million between signatures (WOTS+ chain lengths depend on the signed
bytes), more than the effect being measured, so the measurement uses **fixed probes**: one `Register` of a
key that is never registered, one `Post` and one `Attest` by an identity that never posts or attests, each
signed once with a far deadline. At each checkpoint the identical call is simulated, never broadcast, so
the signature work is the same every time and any change in gas comes from the state.

Two runs with N = 1000 (1,000 registrations in 1 min 43 s and 1,000 posts in 1 min 43 s on gnodev): before
and after the fix below. Gas in millions; `Register` and `Attest` against the number of identities, `Post`
against the number of posts (with 1,000 identities registered).

| identities | Register before | Register after | Attest before | Attest after |
|---|---|---|---|---|
| 0 | 49.93 | 50.84 | 55.63 | 56.55 |
| 1 | 50.60 | 51.38 | 55.99 | 56.76 |
| 10 | 53.46 | 53.02 | 57.55 | 57.11 |
| 20 | 55.46 | 53.66 | 59.06 | 57.26 |
| 30 | 56.55 | 53.53 | 60.24 | 57.22 |
| 40 | 57.08 | 54.06 | 60.39 | 57.37 |
| 100 | 57.44 | 54.42 | 60.54 | 57.53 |
| 300 | 58.51 | 55.48 | 60.85 | 57.83 |
| 1000 | 59.69 | 56.67 | 61.00 | 57.98 |

| posts | Post before | Post after |
|---|---|---|
| 0 | 58.97 | 55.95 |
| 1 | 59.46 | 56.44 |
| 10 | 63.71 | 60.68 |
| 20 | 64.83 | 61.79 |
| 30 | 65.31 | 62.26 |
| 40 | 65.83 | 62.78 |
| 100 | 67.39 | 64.34 |
| 300 | 68.33 | 65.27 |
| 1000 | 69.96 | 66.91 |

**Found: an O(n) part, now fixed.** pqid kept its recent-activity log (`events`, at most 30) as a slice
that every `Bind`, `Register`, `Rotate`, `Revoke` and `Authorize` rewrote whole. The cost grew by about
150 k gas per entry until the log was full: +4.6 M on the `Attest` probe from 0 to 30 identities, which
touch nothing else that grows (the notary was empty). After 30 it stayed, on every call. That and the
tree depth below account for the 51 M → 56.5 M seen in the browser session. The log (and pqvault's withdrawal history,
the same pattern) is now a ring of 30 cells made in `init` and written in place: each call rewrites one
cell. The same probe grows by +0.7 M from 0 to 30 identities and +1.4 M to 1,000. A ring made lazily
put its storage on the first caller: the first `Register` through the relayer then needed 44,531 B of
deposit (about 40 KB more than a `Register` otherwise does), over the relayer's 2,000,000 ugnot cap, which
is why the ring is made in `init` and paid by the deployer. With an almost empty log the ring costs more
than the slice did (about +0.9 M at 0 identities); from 10 entries on it costs less, and from 30 on about
3 M less on every call.

**The rest is logarithmic.** `Register` inserts into pqid's identity tree; after the fix it costs about
0.5 M more per doubling of identities (54.1 M at 40, 56.7 M at 1,000). `Post` inserts into two trees (the
posts and each author's last-post height) and costs about 1 M more per doubling of posts (60.7 M at 10,
66.9 M at 1,000). These are AVL insertions whose path is rewritten; the cost per level is high, but it does
not grow with n beyond the depth. Nothing else scales with n: `Register` does not move while posts are
added, nor `Attest`.

The runs' data are in `.scratch/gasgrowth-before-ring.json` and `.scratch/gasgrowth-final.json`
(git-ignored), each with every filler transaction's gas and storage delta.

## Deploy cost (plain gnoland node)

gnodev cannot measure deploys. It loads workspace packages at genesis (no gas is reported). In round one,
an `addpkg` of a new path made it reload the node and replay, which broke the run. So
`tools/e2e/deploy-cost.sh` deploys every package with `gnokey maketx addpkg` to a plain `gnoland` node
instead. That binary was built from `~/.gno/src` at tag v1.8.1 (commit `296f29a`) and started with
`gnoland start -lazy -skip-failing-genesis-txs`. Without the last flag, the lazy genesis stops on one of
its own example transactions (`PubKey does not match Signer address g1manfred…`). The key is the lazy
genesis's premined `test1`, imported into a scratch keybase. Two fresh nodes were used, one per mode. The
packages were at commit `2709afd`. On the first attempt the first `addpkg` was refused as
`unauthorized` while the node was still settling; the script now waits for height 3 before sending.

| package | with test files (as `addpkg -pkgdir` uploads the directory) | without `*_test.gno` | storage delta (both) | storage fee |
|---|---|---|---|---|
| `p/slhgno/slhdsa` | 272,505,108 gas (228 KB) | 30,667,664 gas (32 KB) | 22,455 B | 2,245,500 ugnot |
| `r/slhgno/pqid` | 645,273,546 (504 KB) | 52,891,973 (44 KB) | 52,515 B | 5,251,500 ugnot |
| `r/slhgno/pqvault` | 163,196,772 (132 KB) | 23,118,872 (20 KB) | 19,748 B | 1,974,800 ugnot |
| `r/slhgno/pqnotary` | 96,972,703 (76 KB) | 18,663,232 (12 KB) | 16,643 B | 1,664,300 ugnot |
| `r/slhgno/pqboard` | 93,331,530 (72 KB) | 16,203,345 (12 KB) | 12,157 B | 1,215,700 ugnot |
| `p/slhgno/pqadmin` | 14,725,429 (16 KB) | 9,960,485 (12 KB) | 3,878 B | 387,800 ugnot |
| `r/slhgno/pqconfig` | 269,143,099 (208 KB) | 18,152,580 (12 KB) | 18,106 B | 1,810,600 ugnot |
| `r/slhgno/pqcouncil` | 199,191,283 (156 KB) | 31,079,280 (24 KB) | 29,927 B | 2,992,700 ugnot |

The storage delta was the same with and without test files. The gas difference is the cost of the
uploaded test files, mostly the signed fixtures. Storage fees are at this node's default price. All
packages deployed with OK at the namespace `slhgno`; the lazy node does not enforce namespace ownership.
On a third fresh node after `-notests` deploys, `pqconfig.Deployer()` returned `test1`'s address. `Init`
sent by another funded account failed in its block (`pqconfig: only the deploying account may call Init,
directly`, 1,572,242 gas). After `test1` bound a key with `pqsign bind`, `Init(<test1>)` from `test1`
succeeded (5,322,090 gas), and `Admin()` returned `test1`. So the deployer is recorded through a real
`addpkg` too, not only by gnodev's genesis load.
