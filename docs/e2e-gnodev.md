# End-to-end run on a local gnodev chain

This is a record of one run of `tools/e2e/gnodev-e2e.sh` on 2026-12-07 (Gno v1.8.1, macOS arm64), with
the code at commit `2709afd` (pqid v3: epoch and key in every signed message, deadline window, 256-bit
standalone IDs). Every number below comes from that run's log. Keys and signatures are random on every
run, so gas moves by a few million between runs. Earlier records (pqid v1 and v2) are in the git history
of this file.

The script builds `tools/pqsign`, creates throwaway gnokey keys in `.scratch/e2e/` (git-ignored), starts
gnodev on port 36657, runs the steps, and stops gnodev on exit. The user's default gnokey home is not used.

```sh
export PATH=$HOME/.gno/bin:$PATH GNOROOT=$HOME/.gno/src
tools/e2e/gnodev-e2e.sh 2>&1 | tee .scratch/e2e.log
```

## Setup

- gnokey accounts: `owner` and `relayer` (premined by gnodev), `recipient` (separate keybase, starts empty).
- Standalone identities **sam** and **tia**: SLH-DSA key files only. They have no account and never send a
  transaction. In this run sam = `pq13404a36125697d7bb95765b0e3d4e728f56d1561978399d68af72d49987d8e96`,
  tia = `pq105c85657e207e81faa1e8e22cc40f4b11318e48b688315be60113814e831a86d`, owner =
  `g1v7rykau5ztlwxfeqlvcceduncjumkyy0zlam0h`.
- The owner deploys every package (`gnodev -deploy-key owner`). `r/pqconfig`'s `init()` records the
  deploying account, and only that account may call `Init` to set the first admin (step 14). The script
  checks `pqconfig.Deployer()` = owner before it starts.
- gnodev resolves module paths across the whole workspace. An earlier round loaded a stale copy of a
  package left under `.scratch/`, so the script stops if any `gnomod.toml` exists under `.scratch/`.

```sh
gnodev local -home .scratch/e2e/gnokey -deploy-key owner -no-web -no-watch -node-rpc-listener 127.0.0.1:36657 \
  ./p/slhdsa ./r/pqid ./r/pqvault ./r/pqnotary ./r/pqboard ./p/pqadmin ./r/pqconfig ./r/pqcouncil
```

`$NET` below stands for `-remote 127.0.0.1:36657 -chainid dev -home .scratch/e2e/gnokey -insecure-password-stdin -broadcast`.
Every `pqsign` action queries a Digest helper with `vm/qeval` and prints the decoded message. It checks the
chain, registry, action, caller realm, identity, signing key, deadline and exact payload, and that the
deadline is at most 28,800 blocks above the node's height. Then it signs and runs `gnokey maketx call`.
Deadlines are the current height + 100 unless stated.

## Steps and results

| # | transaction (submitted by) | result | GAS USED | storage delta |
|---|---|---|---|---|
| 2 | `pqsign bind -key k1 -addr <owner> -from owner` | OK, `Status(owner)` = active | 49,594,387 | 4,388 B |
| 3 | `pqsign register -key s1 -from relayer` (sam) | OK, `KindOf(sam)` = standalone | 51,363,542 | 5,152 B |
| 3 | `pqsign register -key t1 -from relayer` (tia) | OK | 49,862,371 | 5,158 B |
| 4 | `pqvault.Deposit(owner)` with `-send 5000000ugnot` (owner) | OK | 6,679,113 | 2,174 B |
| 4 | `pqvault.Deposit(sam)` with `-send 3000000ugnot` (relayer) | OK, `BalanceOf(sam)` = 3000000 | 6,699,983 | 2,921 B |
| 5 | `pqvault.Withdraw(owner, owner, 1000000, <height+100>, <7,856 zero bytes>)` (owner, `-simulate skip`) | **fails in block 13**: `pqid: invalid signature for gno.land/r/slhgno/pqvault`; balance still 5000000 | 49,048,895 | - |
| 6 | `pqsign withdraw -key s1 -id <sam> -to <recipient> -amount 1000000 -from relayer` | OK, recipient `""` → `1000000ugnot` | 55,539,164 | 2,706 B |
| 7 | owner pre-signs a board post (board nonce 0) and holds the command back | - | - | - |
| 8 | `pqsign rotate -key s1 -new s2 -id <sam> -from relayer` (two signatures in one call) | OK, `NonceOf(sam)` = 1 | **95,169,427** | 767 B |
| 9 | `pqsign withdraw -key s1 …` with the replaced key | **pqsign refuses to sign**: `message names key 1f5b72d4…, want 73ded9df…` | - | - |
| 9 | `pqsign withdraw -key s2 … -amount 500000` | OK, recipient `1500000ugnot` | 56,675,208 | 1,646 B |
| 10 | `pqsign call -realm pqnotary -func Attest` (sam, key s2) | OK | 56,401,918 | 11,018 B |
| 11 | `pqsign call -realm pqboard -func Post` (sam) | OK | 53,561,829 | 5,932 B |
| 11 | second post by sam right away | refused in simulation: `pqboard: cooldown; … may post again at height 33` | 2,963,620 | - |
| 12 | `pqsign withdraw -key k1 -id <owner> -amount 250000` | OK; owner's vault nonce 1, board nonce still 0 | 55,907,772 | 2,643 B |
| 12 | the post held back since step 7 | **OK**; board nonce 0 → 1 | 53,803,902 | 7,836 B |
| 12b | `pqsign withdraw … -deadline <height + 28900>` | **pqsign refuses to sign**: `deadline 28927 is more than 28800 blocks after the current height 28` | - | - |
| 12b | `pqvault.Withdraw(owner, recipient, 1, <height + 28900>, <zero signature>)` (`-simulate skip`) | **fails in block 29**: `pqid: deadline 28927 is more than 28800 blocks after height 29`, before any signature work | 5,924,173 | - |
| 12c | tia signs a board post with t1 at epoch 0 (board nonce 0) and holds the command back | - | - | - |
| 12c | `pqsign rotate -key t1 -new t2 -id <tia>` | OK | 94,633,011 | 814 B |
| 12c | `pqsign rotate -key t2 -new t1 -id <tia>` (back to t1) | OK, `EpochOf(tia)` = 2, tia's board nonce still 0 | 94,406,221 | 760 B |
| 12c | the post held back, signed by t1 (tia's current key again) at the same board nonce (`-simulate skip`) | **fails in block 35**: `pqid: invalid signature for gno.land/r/slhgno/pqboard` | 48,969,802 | - |
| 12c | the same text, signed now by t1 at epoch 2 | OK | 56,530,632 | 6,913 B |
| 13a | tia signs a notary attestation with `-deadline <height + 2>` (height 37, deadline 39); command held back | - | - | - |
| 13 | `pqcouncil.NewCouncil("<owner>,<sam>,<tia>", 2)` (relayer) | OK, council 0, page: `unconfirmed (0 of 3 members confirmed)`, each member "no: listed, has not signed for this council" | 8,051,497 | 4,183 B |
| 13 | `Propose(0, <relayer address>, "x", …, <zero signature>)` (`-simulate skip`) | **fails in block 41**: `pqcouncil: "g1mjzh…" is not a member of council 0` | 4,762,160 | - |
| 13 | `pqsign call -func Propose` by the owner (k1): `propose\|0\|Adopt the e2e resolution` | OK, proposal 0, `1 of 2, open`; the owner is confirmed | 56,455,452 | 8,980 B |
| 13 | `Approve` by tia (relayer) | OK, `2 of 2, passed at height 45`; council `unconfirmed (2 of 3 members confirmed)` | 57,595,656 | 7,053 B |
| 13 | `Approve` by sam | refused in simulation: `pqcouncil: proposal already passed` | 4,037,042 | - |
| 14 | `pqconfig` page before `Init` | "Not initialised: the deploying account has not called `Init` yet" | - | - |
| 14 | `pqconfig.Init(<relayer>)` by the relayer (`-simulate skip`) | **fails in block 47**: `pqconfig: only the deploying account may call Init, directly` | 1,573,434 | - |
| 14 | `pqconfig.Init(<owner>)` by the owner (the deployer) | OK, `Admin()` = owner | 5,619,057 | 870 B |
| 14 | `SetMessage("hello pq")` signed by k1: `admin\|config\|set-message\|hello pq` | OK | 56,755,675 | 2,825 B |
| 14 | `OfferAdmin(<tia>)` signed by k1 | OK | 56,723,868 | 873 B |
| 14 | `CancelOffer` signed by k1: `admin-cancel\|config\|<tia>` | OK, no pending offer | 57,003,136 | 695 B |
| 14 | `OfferAdmin(<sam>)` signed by k1 | OK | 56,763,565 | 837 B |
| 14 | `AcceptAdmin` signed by sam's s2: `admin-accept\|config\|<owner>` | OK, `Admin()` = sam | 56,958,266 | 2,771 B |
| 14 | `SetMessage("old admin")` with a valid pqid signature by the old admin (`-simulate skip`) | **fails in block 61**: `pqid: invalid signature for gno.land/r/slhgno/pqconfig`; `Message()` still `"hello pq"` | 50,714,502 | - |
| 15 | the attestation from step 13a, submitted when the height was 61 (`-simulate skip`; tia's notary nonce is still 0) | **fails in block 63**: `pqid: signature expired (deadline 39, height 63)` | 5,690,152 | - |
| 15b | `gnokey maketx run` of a script calling `pqid.Authorize` from an ephemeral `/e/` realm (`-simulate skip`) | **fails in block 65**: `pqid: Authorize must be called by a realm` | 4,959,853 | - |

Steps 8 and 12c are the two-signature rotate: two SLH-DSA verifications in one transaction, 94-95 M gas.
The other successful signed calls each do one verification, at 49 M to 58 M.

Step 9: the message for sam now names s2's key (the key ID field), so pqsign will not sign it with s1.
In earlier runs this step sent the s1 signature and showed it refused in a block. This run has no
on-chain case of a replaced key's signature; `TestAddressIdentity`, `TestStandalone` (r/pqid) and
`TestVault` (r/pqvault) cover it. Step 12c is a different case: there the key is current again and the
epoch is stale.

Step 12 shows per-realm nonces on chain. The owner signed a board post at board nonce 0, then used the
vault, which moved only the vault nonce. The held-back post still went through.

Step 12b shows the deadline window twice: pqsign refuses locally, and the realm refuses in a block. The
deadline is 100 blocks past the window. After each transaction gnodev makes one more block, so a deadline
exactly one block past the window can fall back inside it by the time the transaction runs. The bound
itself (accepted at exactly 28,800, refused at 28,801) is tested in `r/pqid`.

Step 12c is the stale-signature case on chain. tia's held post was signed by t1 at epoch 0. After
t1 → t2 → t1, t1 is the current key again and the board nonce has not moved. The post is still refused,
because the identity is at epoch 2.

Step 13: the relayer created a council naming three identities that had not agreed to anything. The page
said so. Each member became confirmed only by its own signature. sam never signed, so the council stays
unconfirmed.

Step 14 shows the `/p/pqadmin` pattern on a real node. The admin's signatures, passed through the `/p/`
package via the closure, are accepted as signed for `gno.land/r/slhgno/pqconfig`. Every payload names
the role `config`. `Init` was refused for the relayer and accepted for the deployer. After the handover,
a correctly formed signature by the old admin is refused in a block. For that signature the script
queries `pqid.DigestAuthorize` and uses `pqsign sign`, because `pqsign call` refuses to sign: by then
`DigestSetMessage` names sam.

Steps 15 and 15b show that the deadline check and the ephemeral-caller check run in a block, not only in
`gno test` (where `/e/` callers cannot be emulated). The ephemeral refusal comes before any signature work.

Step 16 loads the Render pages. sam's pqid page shows the full 67-character ID, kind standalone, epoch 1,
five authorizations, and next nonces per realm: pqboard 1, pqconfig 1, pqnotary 1, pqvault 2. Tables show
IDs abbreviated (`pq13404a36...8e96`) and link to the full ID. The vault page shows sam's balance of
1500000ugnot and each withdrawal with the key ID that authorised it. pqconfig shows sam as admin, no
pending offer, and the message. The board page shows three posts as plain text, newest first, the
newest being tia's post re-signed at epoch 2.

**sam never sent a transaction.** Its identity was registered, funded, used and rotated entirely through
the relayer.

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
