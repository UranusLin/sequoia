# End-to-end run on a local gnodev chain

This is a record of one run of `tools/e2e/gnodev-e2e.sh` on 2026-12-07 (Gno v1.8.1, macOS arm64), at commit
`1209e40`. Later commits changed `Bind` (session-key refusal), the Render pages and pqsign's checks; the
same script was re-run at those commits, see [Re-runs](#re-runs). All
numbers below come from that run's log. Keys and signatures are random on every run, so gas moves by a few
million between runs. The ranges at the end include every logged run of the script, including the re-runs.

The script does everything: it builds `tools/pqsign`, creates throwaway gnokey keys in `.scratch/e2e/`
(git-ignored), starts gnodev on port 36657, runs the steps, and stops gnodev on exit. The user's default
gnokey home is not used. To repeat it:

```sh
export PATH=$HOME/.gno/bin:$PATH GNOROOT=$HOME/.gno/src
tools/e2e/gnodev-e2e.sh 2>&1 | tee .scratch/e2e.log
```

## Setup

```sh
# keys: owner and relayer in the keybase gnodev premines; recipient in a separate keybase, so it starts at 0
gnokey add owner     -home .scratch/e2e/gnokey    -insecure-password-stdin
gnokey add relayer   -home .scratch/e2e/gnokey    -insecure-password-stdin
gnokey add recipient -home .scratch/e2e/recipient -insecure-password-stdin

gnodev local -home .scratch/e2e/gnokey -no-web -no-watch -node-rpc-listener 127.0.0.1:36657 \
  ./p/slhdsa ./r/pqid ./r/pqvault
```

gnodev premines every key in the keybase given with `-home`, and loads the three packages at genesis.

Addresses in this run: owner `g1wuwc3qyy3t5xu5wvl7z67cafwveuqf80788drs`, relayer
`g1pexjax2tx9m5ctz0ktmyc9r5vw2np0tfhw34jg`, recipient `g14hayfcj9nzjpwstam2zysqv7a2pt5zuadtw899`.

In the commands below, `$NET` stands for
`-remote 127.0.0.1:36657 -chainid dev -home .scratch/e2e/gnokey -insecure-password-stdin -broadcast`.
Each `pqsign` action first runs `gnokey query vm/qeval` on the realm's Digest helper, prints the decoded
message, signs it with CIRCL, and runs `gnokey maketx call`.

## Steps and results

### 1. keygen

```sh
pqsign keygen -out .scratch/e2e/k1.key
pqsign keygen -out .scratch/e2e/k2.key
```

Two SLH-DSA-SHA2-128s key files (mode 0600).

### 2. bind k1 to the owner

The owner's account key signs the transaction; k1 signs the proof of possession.

```
$ pqsign bind -key k1.key -addr g1wuwc3qyy3t5xu5wvl7z67cafwveuqf80788drs -from owner $NET
signing pqid/v1 message:
  chain:   dev
  registry: gno.land/r/slhgno/pqid
  action:  bind
  caller:
  address: g1wuwc3qyy3t5xu5wvl7z67cafwveuqf80788drs
  nonce:   0
  payload: 53 bytes (parameter set and public key)
OK!
GAS WANTED: 300000000
GAS USED:   48703823
HEIGHT:     3
STORAGE DELTA:  3516 bytes
STORAGE FEE:    351600ugnot
EVENTS:     [{"type":"PQBind","attrs":[{"key":"addr",...},{"key":"key","value":"c5af122d6024230b"},{"key":"param","value":"SLH-DSA-SHA2-128s"}],...}]
```

`pqid.Status(owner)` then returns `"active"`.

### 3. deposit

```
$ gnokey maketx call -pkgpath gno.land/r/slhgno/pqvault -func Deposit -send 5000000ugnot \
    -gas-fee 1000000ugnot -gas-wanted 20000000 $NET owner
OK!
GAS USED:   6209859
HEIGHT:     5
STORAGE DELTA:  2183 bytes
```

`pqvault.BalanceOf(owner)` returns `5000000`.

### 4. the owner's account key alone cannot withdraw

4a. The owner calls `Withdraw` directly with an all-zero 7,856-byte signature. This one is sent with
`-simulate skip`, so it goes into a block and fails there:

```
$ gnokey maketx call -pkgpath gno.land/r/slhgno/pqvault -func Withdraw \
    -args <owner> -args <owner> -args 1000000 -args <base64 of 7856 zero bytes> \
    -gas-fee 1000000ugnot -gas-wanted 300000000 -simulate skip $NET owner
GAS USED:   49167861
HEIGHT:     7
--= Error =--
Data: pqid: invalid signature for gno.land/r/slhgno/pqvault
Stacktrace:
panic: pqid: invalid signature for gno.land/r/slhgno/pqvault
Authorize at gno.land/r/slhgno/pqid/pqid.gno:155
Withdraw at gno.land/r/slhgno/pqvault/pqvault.gno:81
```

The failed transaction still cost the submitter its gas (about 49 M, the verification ran).

4b. The same call with an empty signature (`-args ""`) is refused by gnokey's simulation, before broadcast
(`HEIGHT: 0`, `GAS USED: 5652655`): `pqid: signature length does not match parameter set SLH-DSA-SHA2-128s`.

4c. Malformed base64 (`-args AAAA=`) is refused by the VM keeper while it converts the arguments, before any
realm code runs. It shows up as `internal error` (simulation, `HEIGHT: 0`, `GAS USED: 995025`):

```
deliver transaction failed: log:recovered: error parsing byte array "AAAA=": illegal base64 data at input byte 4
```

After the three attempts: `pqvault.BalanceOf(owner)` is still `5000000` and `pqid.NonceOf(owner)` is still `0`.

### 5. withdraw with a k1 signature, submitted by the relayer

```
$ pqsign withdraw -key k1.key -owner g1wuwc3qyy3t5xu5wvl7z67cafwveuqf80788drs \
    -to g14hayfcj9nzjpwstam2zysqv7a2pt5zuadtw899 -amount 1000000 -from relayer $NET
signing pqid/v1 message:
  chain:   dev
  registry: gno.land/r/slhgno/pqid
  action:  authorize
  caller:  gno.land/r/slhgno/pqvault
  address: g1wuwc3qyy3t5xu5wvl7z67cafwveuqf80788drs
  nonce:   0
  payload: "withdraw|g14hayfcj9nzjpwstam2zysqv7a2pt5zuadtw899|1000000ugnot"
OK!
GAS USED:   54269401
HEIGHT:     9
STORAGE DELTA:  1642 bytes
EVENTS:     [{"type":"PQAuthorize",...,"nonce":"0"}, {"type":"PQWithdraw",...},
             {"from":"g1d5n5kflzym2lnrh6r0eqk7eee2mz6mwxaapwq5","to":"g14hayfcj9nzjpwstam2zysqv7a2pt5zuadtw899","coins":[{"denom":"ugnot","amount":1000000}]}, ...]
```

Recipient balance: empty before, `1000000ugnot` after. Owner's vault balance: `4000000`.

### 6. rotate k1 to k2, signed by k1, submitted by the relayer

```
$ pqsign rotate -key k1.key -new k2.key -addr g1wuwc3qyy3t5xu5wvl7z67cafwveuqf80788drs -from relayer $NET
  action:  rotate
  nonce:   1
OK!
GAS USED:   50172276
HEIGHT:     11
STORAGE DELTA:  744 bytes
```

### 7. the old key k1 is rejected

Also sent with `-simulate skip`, so it fails in a block:

```
$ pqsign withdraw -key k1.key -owner <owner> -to <recipient> -amount 500000 -from relayer -simulate skip $NET
  action:  authorize
  caller:  gno.land/r/slhgno/pqvault
  nonce:   2
  payload: "withdraw|g14hayfcj9nzjpwstam2zysqv7a2pt5zuadtw899|500000ugnot"
GAS USED:   49596858
HEIGHT:     13
--= Error =--
Data: pqid: invalid signature for gno.land/r/slhgno/pqvault
```

Recipient balance still `1000000ugnot`; `pqid.NonceOf(owner)` still `2`.

### 8. the new key k2 works

```
$ pqsign withdraw -key k2.key -owner <owner> -to <recipient> -amount 500000 -from relayer $NET
OK!
GAS USED:   54549324
HEIGHT:     15
STORAGE DELTA:  1607 bytes
```

Recipient balance: `1500000ugnot`.

### 9. Render

`gnokey query vm/qrender -data 'gno.land/r/slhgno/pqid:<owner>'` shows status active, next nonce 3, two
authorizations, one rotation, and the four events (bind, authorize with k1, rotate, authorize with k2).
`gno.land/r/slhgno/pqvault:` shows 3500000ugnot held, the balance table and the two withdrawals with the key
ID that authorised each.

### 10. deploying p/slhdsa with addpkg

gnodev loads the workspace packages at genesis, which reports no gas. To measure a real deploy, the script
copies `p/slhdsa` (228 KB on disk, tests included) to `gno.land/p/e2edeploy/slhdsa` and deploys it:

```
$ gnokey maketx addpkg -pkgpath gno.land/p/e2edeploy/slhdsa -pkgdir .scratch/e2e/deploy/slhdsa \
    -gas-fee 10000000ugnot -gas-wanted 3000000000 -max-deposit 100000000000ugnot $NET owner
OK!
GAS USED:   272517862
HEIGHT:     17
STORAGE DELTA:  22617 bytes
STORAGE FEE:    2261700ugnot
```

`gno.land/p/e2edeploy/slhdsa.SignatureSize` then evaluates to `7856`.

The realms were not deployed this way. In an earlier attempt, after an `addpkg` of a new path gnodev's lazy
loader reloaded the node and replayed the transaction. The replay failed with "package already exists", and
the next transaction failed with "unauthorized" (the account sequence had been reset). So the realms' deploy
gas and storage deposit are not measured.

## Summary of measured gas (SLH-DSA-SHA2-128s)

| transaction | this run | range over all logged runs |
|---|---|---|
| `pqid.Bind` | 48,703,823 | 47.0 M - 50.4 M |
| `pqvault.Deposit` | 6,209,859 | 6.2 M |
| `pqvault.Withdraw` (one `pqid.Authorize`) | 54,269,401 and 54,549,324 | 52.3 M - 55.4 M |
| `pqid.Rotate` | 50,172,276 | 48.5 M - 50.8 M |
| failed `Withdraw`, bad signature, in a block | 49,167,861 and 49,596,858 | 48.1 M - 50.9 M |
| `addpkg` of `p/slhdsa` (copy) | 272,517,862 | one run |

About 39 M of each of these is the SLH-DSA verification itself (`gno test`, see README). Signatures are
`[]byte` arguments, so the VM keeper base64-decodes them in Go, outside the metered VM.

## Re-runs

The same script, unchanged in its steps, passed every step again after the record above:

| commit | bind | deposit | withdraw k1 | rotate | old key (fails in block) | withdraw k2 | recipient |
|---|---|---|---|---|---|---|---|
| `6cceb5b` | 48,833,504 | 6,225,157 | 53,257,165 | 49,795,547 | 48,079,626 | 54,789,813 | 1500000ugnot |
| `e747b10` | 48,723,828 | 6,225,157 | 53,816,143 | 49,931,067 | 48,205,984 | 52,343,951 | 1500000ugnot |
| `6cceb5b`, namespace renamed to `longername42` | 50,355,027 | 6,229,709 | 55,186,882 | 48,530,074 | 50,001,819 | 54,679,120 | 1500000ugnot |

The renamed run used a scratch copy after `tools/rename-ns.sh longername42`. It shows the rename works on a
chain, not just in `gno test`.

At `6cceb5b` the Render pages were also loaded through gnoweb from a gnodev started for that purpose:
`/r/slhgno/pqid`, `/r/slhgno/pqid:<address>` and `/r/slhgno/pqvault:<address>` served the expected pages,
and the vault page contained the link `href="/r/slhgno/pqid"`.
