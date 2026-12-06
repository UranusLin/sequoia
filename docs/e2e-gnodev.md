# End-to-end run on a local gnodev chain

This is a record of one run of `tools/e2e/gnodev-e2e.sh` on 2026-12-07 (Gno v1.8.1, macOS arm64), with
the code at commit `7bde9ec`. Every number below comes from that run's log. Keys and signatures are random on
every run, so gas moves by a few million between runs. The round-one record (pqid v1, address-only
identities) is in the git history of this file.

The script builds `tools/pqsign`, creates throwaway gnokey keys in `.scratch/e2e/` (git-ignored), starts
gnodev on port 36657, runs the steps, and stops gnodev on exit. The user's default gnokey home is not used.

```sh
export PATH=$HOME/.gno/bin:$PATH GNOROOT=$HOME/.gno/src
tools/e2e/gnodev-e2e.sh 2>&1 | tee .scratch/e2e.log
```

## Setup

- gnokey accounts: `owner` and `relayer` (premined by gnodev), `recipient` (separate keybase, starts empty).
- Standalone identities **sam** and **tia**: SLH-DSA key files only. They have no account and never send a
  transaction. In this run sam = `pq18ceb9f8d6688ebf86fa3a19abe49b4773568aee9`, tia =
  `pq1b2075c59adc6bd6a855326c2c1b066eeaf92add9`, owner = `g1hldr57va5gc8qdzq57y4tttja9haj4tdskc4vt`.
- `r/pqconfig`'s first admin is a source constant. The script copies the realm, sets the constant to the
  owner's address (what a deployer does with their own ID), and loads the copy. It checks that gnodev
  loaded that copy: gnodev resolves module paths across the whole workspace, and an earlier attempt picked
  up a stale copy of `pqconfig` left under `.scratch/`.

```sh
gnodev local -home .scratch/e2e/gnokey -no-web -no-watch -node-rpc-listener 127.0.0.1:36657 \
  ./p/slhdsa ./r/pqid ./r/pqvault ./r/pqnotary ./r/pqboard ./p/pqadmin .scratch/e2e/pkgs/pqconfig ./r/pqcouncil
```

`$NET` below stands for `-remote 127.0.0.1:36657 -chainid dev -home .scratch/e2e/gnokey -insecure-password-stdin -broadcast`.
Every `pqsign` action queries a Digest helper with `vm/qeval` and prints the decoded message. It checks the
chain, registry, action, caller realm, identity, deadline and exact payload, then signs and runs
`gnokey maketx call`. Deadlines are the current height + 100 unless stated.

## Steps and results

| # | transaction (submitted by) | result | GAS USED | storage delta |
|---|---|---|---|---|
| 2 | `pqsign bind -key k1 -addr <owner> -from owner` | OK, `Status(owner)` = active | 48,843,149 | 4,386 B |
| 3 | `pqsign register -key s1 -from relayer` (sam) | OK, `KindOf(sam)` = standalone | 48,860,581 | 5,078 B |
| 3 | `pqsign register -key t1 -from relayer` (tia) | OK | 50,714,922 | 5,073 B |
| 4 | `pqvault.Deposit(owner)` with `-send 5000000ugnot` (owner) | OK | 6,509,302 | 2,174 B |
| 4 | `pqvault.Deposit(sam)` with `-send 3000000ugnot` (relayer) | OK, `BalanceOf(sam)` = 3000000 | 6,823,336 | 2,849 B |
| 5 | `pqvault.Withdraw(owner, owner, 1000000, …, <7,856 zero bytes>)` (owner, `-simulate skip`) | **fails in block 13**: `pqid: invalid signature for gno.land/r/slhgno/pqvault`; balance still 5000000 | 49,628,800 | - |
| 6 | `pqsign withdraw -key s1 -id <sam> -to <recipient> -amount 1000000 -from relayer` | OK, recipient `""` → `1000000ugnot` | 56,519,745 | 2,669 B |
| 7 | owner pre-signs a board post (board nonce 0) and holds the command back | - | - | - |
| 8 | `pqsign rotate -key s1 -new s2 -id <sam> -from relayer` (two signatures in one call) | OK, `NonceOf(sam)` = 1 | **91,926,538** | 743 B |
| 9 | `pqsign withdraw -key s1 …` with the replaced key (`-simulate skip`) | **fails in block 19**: `invalid signature` | 51,724,457 | - |
| 9 | `pqsign withdraw -key s2 … -amount 500000` | OK, recipient `1500000ugnot` | 56,189,717 | 1,598 B |
| 10 | `pqsign call -realm pqnotary -func Attest` (sam, key s2) | OK | 56,794,426 | 10,945 B |
| 11 | `pqsign call -realm pqboard -func Post` (sam) | OK | 54,203,429 | 5,861 B |
| 11 | second post by sam right away | refused in simulation: `pqboard: cooldown; … may post again at height 35` | 2,962,859 | - |
| 12 | `pqsign withdraw -key k1 -id <owner> -amount 250000` | OK; owner's vault nonce 1, board nonce still 0 | 56,091,693 | 2,643 B |
| 12 | the post held back since step 7 | **OK**; board nonce 0 → 1 | 54,467,959 | 7,812 B |
| 13 | `pqcouncil.NewCouncil("<owner>,<sam>,<tia>", 2)` (relayer) | OK, council 0 | 7,249,911 | 2,438 B |
| 13 | `pqcouncil.Propose(0, "Adopt the e2e resolution")` (relayer) | OK, proposal 0 | 4,614,644 | 2,772 B |
| 13 | `Approve` by tia (relayer) | OK, page shows `1 of 2, open` | 54,950,918 | 2,955 B |
| 13 | `Approve` by sam (relayer) | OK, page shows `2 of 2, passed at height 37` | 58,532,237 | 4,873 B |
| 13 | `Approve` by owner | refused in simulation: `pqcouncil: proposal already passed` | 3,913,598 | - |
| 14 | `pqconfig.SetMessage("hello pq")` signed by the owner's k1 | OK | 55,043,215 | 2,825 B |
| 14 | `pqconfig.OfferAdmin(<sam>)` signed by k1 | OK | 55,519,184 | 843 B |
| 14 | `pqconfig.AcceptAdmin` signed by sam's s2 | OK, `Admin()` = sam | 56,535,774 | 2,753 B |
| 14 | `SetMessage("old admin")` with a valid pqid signature by the old admin (`-simulate skip`) | **fails in block 45**: `pqid: invalid signature for gno.land/r/slhgno/pqconfig`; `Message()` still `"hello pq"` | 50,763,773 | - |
| 13a | tia signs a notary attestation with `-deadline <height + 2>` (height 29, deadline 31); command held back | - | - | - |
| 15 | that attestation, submitted at height 47 (`-simulate skip`; tia's notary nonce is still 0) | **fails in block 47**: `pqid: signature expired (deadline 31, height 47)` | 5,516,885 | - |
| 15b | `gnokey maketx run` of a script calling `pqid.Authorize` from an ephemeral `/e/` realm (`-simulate skip`) | **fails in block 49**: `pqid: Authorize must be called by a realm` | 4,831,654 | - |

Step 8 is the two-signature rotate: two SLH-DSA verifications in one transaction, about 92 M gas. The other
successful signed calls each do one verification, at 49 M to 59 M.

Step 12 shows per-realm nonces on chain. The owner signed a board post at board nonce 0, then used the
vault, which moved only the vault nonce. The held-back post still went through.

Step 14 shows the `/p/pqadmin` pattern on a real node. The admin's signatures, passed through the `/p/`
package via the closure, are accepted as signed for `gno.land/r/slhgno/pqconfig`. After the handover, a
correctly formed signature by the old admin is refused in a block. For the old admin's signature, the
script queries `pqid.DigestAuthorize` and uses `pqsign sign`, because `pqsign call` refuses to sign:
`DigestSetMessage` now names sam.

Steps 15 and 15b show that the deadline check and the ephemeral-caller check run in a block, not only in
`gno test` (where `/e/` callers cannot be emulated). The ephemeral refusal comes before any signature work.

Step 16 loads the Render pages. sam's pqid page shows kind standalone, one rotation, six authorizations, and
next nonces per realm: pqboard 1, pqconfig 1, pqcouncil 1, pqnotary 1, pqvault 2. The vault page shows sam's
balance of 1500000ugnot and each withdrawal with the key ID that authorised it. The board page shows both
posts as plain text, and pqconfig shows sam as admin.

**sam never sent a transaction.** Its identity was registered, funded, used and rotated entirely through
the relayer.

## Deploy cost (plain gnoland node)

gnodev cannot measure deploys. It loads workspace packages at genesis (no gas is reported). In round one,
an `addpkg` of a new path made it reload the node and replay, which broke the run. So
`tools/e2e/deploy-cost.sh` deploys every package with `gnokey maketx addpkg` to a plain `gnoland` node
instead. That binary was built from `~/.gno/src` at tag v1.8.1 (commit `296f29a`) and started with
`gnoland start -lazy -skip-failing-genesis-txs`. Without the last flag, the lazy genesis stops on one of
its own example transactions (`PubKey does not match Signer address g1manfred…`). The key is the lazy
genesis's premined `test1`, imported into a scratch keybase. Two fresh nodes were used, one per mode. The packages were at commit `f9c8984`; since then only a
Render string in `r/pqconfig` and a doc comment in `p/pqadmin` changed.

| package | with test files (as `addpkg -pkgdir` uploads the directory) | without `*_test.gno` | storage delta (both) | storage fee |
|---|---|---|---|---|
| `p/slhgno/slhdsa` | 272,505,108 gas (228 KB) | 30,667,664 gas (32 KB) | 22,455 B | 2,245,500 ugnot |
| `r/slhgno/pqid` | 521,418,410 (408 KB) | 47,746,757 (36 KB) | 49,401 B | 4,940,100 ugnot |
| `r/slhgno/pqvault` | 161,881,464 (132 KB) | 22,931,155 (20 KB) | 19,748 B | 1,974,800 ugnot |
| `r/slhgno/pqnotary` | 96,174,775 (76 KB) | 18,545,945 (12 KB) | 16,643 B | 1,664,300 ugnot |
| `r/slhgno/pqboard` | 92,453,185 (72 KB) | 16,086,058 (12 KB) | 12,157 B | 1,215,700 ugnot |
| `p/slhgno/pqadmin` | 9,518,694 (12 KB) | 6,833,949 (8 KB) | 4,156 B | 415,600 ugnot |
| `r/slhgno/pqconfig` | 173,695,214 (132 KB) | 14,080,373 (8 KB) | 13,113 B | 1,311,300 ugnot |
| `r/slhgno/pqcouncil` | 139,090,144 (112 KB) | 20,171,995 (16 KB) | 17,665 B | 1,766,500 ugnot |

The storage delta was the same with and without test files. The gas difference is the cost of the
uploaded test files, mostly the signed fixtures. Storage fees are at this node's default price. All
packages deployed with OK at the namespace `slhgno`; the lazy node does not enforce namespace ownership.
