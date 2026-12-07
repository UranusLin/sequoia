# Rotation, revocation, council and admin handover on Onyx

A record of `tools/e2e/onyx-flows.sh` run against the `onyx-1` deployment (`deployments/onyx-1.json`) on
2026-12-07 UTC (2026-12-08 in Taipei), heights 1692642 to 1692721. By the block header times, that is
16:03:01 to 16:08:10 UTC. Every number below is from the run's output (`.scratch/onyx-flows/run*/run.log` and
`calls.tsv`, git-ignored) or read from the chain afterwards.

```sh
export GNOROOT=$HOME/.gno/src PATH=$HOME/.gno/bin:$PATH
{ cat ~/.sequoia/pass; echo; } | tools/e2e/onyx-flows.sh deployments/onyx-1.json deployer ~/.sequoia/gnokey [flows]
```

The deployer account (`g1y0pgzt825nwc95prvkn4plmmcx6uzh9kj09aj4`) submitted and paid for every
transaction, with `-gas-wanted 150000000 -gas-fee 200000ugnot`. The SLH-DSA keys signed: a throwaway
identity's two keys (made for this run, in the run's directory) and the demo identities A
(`pq15ae3b9f…046628`) and B (`pq170a3b85…c9f07c`), whose keys are in `.scratch/deploy/onyx-1/`.

Refusals are of four kinds:

- **block**: sent with `-simulate skip`, included in a block, failed there, fee paid;
- **sim**: refused by the node's simulation (`gnokey -simulate test`); nothing broadcast, no fee;
- **query**: a realm's Digest helper panicked, so nothing could be signed;
- **client**: `pqsign` refused to sign.

A step passes only if the output contains the expected panic text.

The script ran in three parts:

1. `rotate`: all passed except one offline check, a bug in the script (see below).
2. `council admin`: the council flow passed. Then the first `OfferAdmin` broadcast came back from the
   RPC node as `RPC error -32603 - Internal error: request timeout`. The transaction was included anyway
   (found by scanning the blocks, below).
3. `admin`: read the pending offer and did not send it again, then finished.

## Flow 1: rotation and revocation of a throwaway identity

Identity `pq1041d2da1466227c315dee1e331b1aea67a6433fb73dd6d677c796f1964323da1`, keys k1
(`BZoUwq8J…`) and k2 (`KdMkHMwA…`), SLH-DSA-SHA2-128s.

| step | call | result | tx hash | height | gas used | storage |
|---|---|---|---|---|---|---|
| 1.1 | `pqsign register -key k1` | OK. Status `active`, KindOf `standalone`, EpochOf 0 | `MX7oPxh8iPeAzvMRucj9gGKjTVcKWxnMH1C94VyQGkw=` | 1692645 | 53,155,827 | 4,771 B (477,100 ugnot) |
| 1.2 | k1 signs a board post at epoch 0, command held | - | - | - | - | - |
| 1.3 | `pqsign rotate -key k1 -new k2` | OK. EpochOf 1, NonceOf 1, KeyOf = k2, `KeyAt(id, 0)` = k1, `KeyAt(id, 1)` = k2, `KeyAt(id, 2)` = "" | `x80khJlx2+SQsvcRx7cWnx6fPvtIYRXAV+HHS4U9P34=` | 1692650 | 96,444,279 | 3,331 B (333,100) |
| 1.4a | `pqsign call` board post with k1 | **client**: `refusing to sign: message names key fe3764a1…f6ec5d, want 585d0675…4be823` | - | - | - | - |
| 1.4b | the post held since 1.2 (k1, epoch 0) | **block**: `pqid: invalid signature for gno.land/r/g1y0pgzt825nwc95prvkn4plmmcx6uzh9kj09aj4/pqboard` | `sxNWN/6VPUUrGvKSB72VlKMCh/cbz7LSbsLY5kNxX1M=` | 1692653 | 51,200,078 | - |
| 1.5 | board post signed by k2 | OK, post 3 | `7fKI/amTSWWWyE/LrSAAE2NXfmzVQfdLeybFisoYFlQ=` | 1692654 | 58,274,285 | 6,626 B (662,600) |
| 1.6 | k2 signs a notary attestation, command held | - | - | - | - | - |
| 1.7 | `pqsign revoke -key k2` | OK. Status `revoked`; `KeyAt(id, 0)` = k1 and `KeyAt(id, 1)` = k2 still readable | `HX94IibZ5sn7/0stw5I0a3OlatnemXn6OqzbYHAX8SM=` | 1692656 | 52,342,281 | 199 B (19,900) |
| 1.8a | the attestation held since 1.6 (k2, signed before the revocation) | **block**: `pqid: identity pq1041d2…323da1 was revoked` | `2rFfwM7vJU3sd9ekwwLufw2669Ivf6lqSQKXFQgWcIs=` | 1692658 | 5,822,325 | - |
| 1.8b | `pqsign register -key k1` again | **query**: `pqid: pq1041d2…323da1 already exists or was revoked` (DigestRegister) | - | - | - | - |
| 1.8c | `pqid.Register(k1, …, <7,856 zero bytes>)` | **sim**: `pqid: pq1041d2…323da1 was revoked and cannot be created again` (checked before the signature) | - | - | 4,851,139 (simulated) | - |
| 1.8d | `pqid.Rotate(id, …, <zero signatures>)` | **sim**: `pqid: identity pq1041d2…323da1 was revoked` | - | - | 4,731,069 (simulated) | - |

Re-verification of post 3 (step 1.5). The script's check of this step had a bug, so it was done by hand
after the run:

- the signature was taken from the transaction (`/tx?hash=…`);
- the signed message is `pqboard.PostMessage(3)`;
- `pqsign verify` against `pqid.KeyAt(id, 1)` (k2): **VALID**;
- against `KeyAt(id, 0)` (k1): **INVALID**.

The script's bug: under `pipefail`, `pqsign verify … | grep` failed on the non-zero exit that INVALID
gives, so the script reported the k1 check as FAIL. It now compares the printed word. The fixed lines,
with the script's own helpers, were then run offline against post 3: `VALID` under epoch 1, `INVALID`
under epoch 0. They have not been run inside a full run on chain.

## Flow 2: council 0 (2 of 2, A and B)

r/pqcouncil has no confirm call. A member is confirmed by its first valid signature for the council, a
proposal or an approval.

- Before: `IsConfirmed(0, A)` = false, `IsConfirmed(0, B)` = false. The council page said
  `unconfirmed (0 of 2 members confirmed)`.

| step | call | result | tx hash | height | gas used | storage |
|---|---|---|---|---|---|---|
| 2.1 | A: `Propose(0, A, "Sequoia council check on onyx-1, 2026-12-07")` | OK, proposal 0. `IsConfirmed(0, A)` = true; page: `unconfirmed (1 of 2 members confirmed)` | `F1cjOEf4I9WjF8a9YrSzf4SpR6bfC/mHpPJ+hgwg/tk=` | 1692680 | 57,123,307 | 7,739 B (773,900) |
| 2.2 | B: `Approve(0, 0, B)` | OK. `IsConfirmed(0, B)` = true; proposal 0 `2 of 2, passed at height 1692683`; council `confirmed` | `OKAf4nYQinDkEmMVNYHvbrNuETczW4EjfPTNBNP/VEI=` | 1692683 | 55,963,245 | 5,583 B (558,300) |
| 2.3a | B's approve transaction replayed as is | **sim**: `pqcouncil: proposal already passed` | - | - | 4,060,907 (simulated) | - |
| 2.3b | A's propose transaction replayed as is | **sim**: `pqid: invalid signature for gno.land/r/g1y0pgzt825nwc95prvkn4plmmcx6uzh9kj09aj4/pqcouncil` (the signature names nonce 0; `RealmNonceOf(A, pqcouncil)` read 1 after the run) | - | - | 50,237,935 (simulated) | - |
| 2.3c | a new approval by A, freshly signed | **sim**: `pqcouncil: proposal already passed` | - | - | 4,059,814 (simulated) | - |

A replayed approval is refused before any signature check: once a proposal has passed, Approve stops at
`proposal already passed`. The replayed Propose (2.3b) is the case that reaches pqid's nonce check.

## Flow 3: pqconfig admin handover (A → B → A)

- Before: admin A, no pending offer, message empty.

| step | call | result | tx hash | height | gas used | storage |
|---|---|---|---|---|---|---|
| 3.1 | A: `OfferAdmin(B)` | OK: offer 1 to B, signed by A's key `391e9836d871ce99` at epoch 0, open until height 1721488. gnokey printed `RPC error -32603 - Internal error: request timeout`; the hash, height and gas are from the block and `/tx` | `1UWFoUCls52VQVejA01vlU89+qztgqlvYqzoe9anBzg=` | 1692688 | 53,721,392 | 1,157 B pqconfig + 2,351 B pqid (350,800) |
| 3.2 | B (not admin) signs a valid pqid message for pqconfig, `admin\|config\|set-message\|not the admin yet`, sent to `SetMessage` | **sim**: `pqid: invalid signature for gno.land/r/g1y0pgzt825nwc95prvkn4plmmcx6uzh9kj09aj4/pqconfig` | - | - | 51,726,079 (simulated) | - |
| 3.3 | B: `AcceptAdmin` (offer 1) | OK. Admin B, no pending | `QVEQOIyvLw/ZxVV+dlt/HW0lCiDF4hUVjW0+32fpEEA=` | 1692713 | 55,550,650 | 1,204 B (120,400) |
| 3.4a | B's accept transaction replayed as is (stale offer) | **sim**: `pqadmin: no pending offer` | - | - | 3,945,183 (simulated) | - |
| 3.4b | A (old admin) signs `set-message\|old admin` for pqconfig, sent to `SetMessage` | **sim**: `pqid: invalid signature for …/pqconfig` | - | - | 51,177,320 (simulated) | - |
| 3.5 | B: `SetMessage("Set by B during the admin handover check on onyx-1, 2026-12-07")` | OK. `Message()` matches | `BzhJvxQ72qMiqyoxO9OrLDhtpZ2GDalRTf6PMp9n8CY=` | 1692716 | 56,840,094 | 351 B (35,100) |
| 3.6 | B: `OfferAdmin(A)` | OK. Pending A | `iG8q/8PF3s0S6PT63+CsZtHZhcqYSe+Wze49261xjZQ=` | 1692718 | 56,915,340 | 1,407 B (140,700) |
| 3.7 | A: `AcceptAdmin` | OK. Admin A, no pending | `ysyc05FLIW2jvlK1tn7uMmN9LCUbBzgfxftY80ZZFzY=` | 1692721 | 56,700,134 | −887 B net: pqconfig −1,147 B (refund 114,700), pqid +260 B (26,000); from the transaction's storage events |

- After: admin A, no pending offer. The message stays as B set it (3.5). A and B are both `active`.

## Cost

The deployer's balance went from **79,000,196 ugnot** before the run to **73,016,996 ugnot** after:
**5,983,200 ugnot** spent.

| | ugnot |
|---|---|
| fees: 13 transactions in blocks × 200,000 (11 succeeded, 2 refused in a block) | 2,600,000 |
| net storage deposits (the per-step figures above, less the net 88,700 refunded in 3.7) | 3,383,200 |
| total | 5,983,200 |

Simulated refusals cost nothing.

## Not covered here

- The fixed re-verification check in flow 1 was run offline against post 3 (above), not in a run.
- Every transaction was submitted by the deployer account directly, none through the relayer.
- The script's timeout handling has not been run on chain. It records an RPC timeout as `timeout`.
- Flow 3's resume was exercised: run 3 found the pending offer and did not send it again.

## Second run: all three flows in one invocation

After the fixes above, the script was run once more, all three flows in one invocation, on 2026-12-07 UTC
(heights 1695896 to 1695932): **PASS 38, FAIL 0**, exit status 0, with the fixed re-verification check
of flow 1 run in place. The deployer's balance went from 73,016,996 to 68,052,396 ugnot (4,964,600 spent).
A new throwaway identity was registered, rotated and revoked; council 0 passed a second proposal; the admin
went A to B and back to A. Successful transactions of this run (the refusals are in the run's `calls.tsv`):

| step | tx hash | height | gas used |
|---|---|---|---|
| 1.1-register | `xhEZTMINqjmkE26SY3fSSztzrPNLt50CMrl78VuTfeg=` | 1695896 | 53,304,851 |
| 1.3-rotate | `vt1bqCdKoMaJo5QT232XDbvYNYi66llHNLq4xZaMwcs=` | 1695899 | 94,212,538 |
| 1.5-post-k2 | `qCwRMuviIs+wIX3NmWM/Z16OUvHShBif0R11l4wCqrU=` | 1695903 | 59,518,758 |
| 1.7-revoke | `u8n3ewwdNXCUeua9kSd3Bfm1yfqbVfojObYz6uIYZ0g=` | 1695907 | 50,647,856 |
| 2.1-propose | `27kCOjqrPGOdRARtCDJJJ3PWqcMoUSGy1P4FkSvS09I=` | 1695913 | 58,891,263 |
| 2.2-approve | `ppHH2pn97atd2oCpC7jv0O5EkXtG9b5qx0n2xkLiN/E=` | 1695915 | 57,730,173 |
| 3.1-offer-a-to-b | `cHkzNoaK7LxRB7z5cVf9N5X4Slc13ZfZTWWvqf0m50Q=` | 1695920 | 55,131,533 |
| 3.3-accept-b | `6zcmXmM/d4YM0J3Wp3AnyTLwY5093BrEb/FAfmTLE9U=` | 1695924 | 55,356,437 |
| 3.5-set-b | `hnzFFXA0kYux0oPUaJ3UsElKsUy47T34JphOxf3x6Ik=` | 1695928 | 57,219,598 |
| 3.6-offer-b-to-a | `KrcSNfmi+eyLRoA6W3YCoCYa3P6D+jaWpnYvJLDvyyU=` | 1695930 | 57,761,434 |
| 3.7-accept-a | `n5fGUud2rBkZ+MtNo268qgVS51W5arI8gePolOnoRBE=` | 1695932 | 57,245,367 |
