# Relayer

`relayer/` is a small HTTP service that submits pre-signed Sequoia calls and pays their gas. A visitor to
a demo website has no Gno account and no wallet. The browser makes an SLH-DSA key, signs a pqid message,
and POSTs the call here. The relayer sends it as one `MsgCall` from its own funded account and returns the
transaction hash, height and gas used.

**Not audited. Not deployed anywhere.** Tested on a local gnodev chain only (Gno v1.8.1).

## What it is and is not

- It **cannot act for a user.** Every allowlisted function checks an SLH-DSA signature in the realm
  (`pqid.Authorize`, or pqid's own register/rotate/revoke). The relayer holds no user key. It forwards
  only the bytes it is given, and it sees nothing secret: signatures, public keys and identity IDs are
  public chain data once submitted.
- It gains **no authority** on chain. The realm sees the relayer's address as the transaction's caller,
  and no Sequoia realm grants that caller anything for a signed call.
- It **can censor, delay, or go offline.** Then a user (or anyone) can submit the same signed call
  through any account, for example with `pqsign ... -broadcast` or `gnokey maketx call`. The signature
  stays valid until its deadline.
- It **spends its own funds** on strangers' calls. The limits below are what keeps that bounded.

## API

All bodies are JSON. Errors are `{"error": "..."}` with the status codes below.

### `POST /v1/relay`

```json
{ "realm": "pqboard", "func": "Post", "args": ["pq1…", "hello", "1234", "<base64 signature>"] }
```

- `realm` is either the short name (`pqid`, `pqboard`, `pqnotary`, `pqvault`, `pqcouncil`) or the
  full configured path (`gno.land/r/<ns>/pqboard`).
- `args` must be JSON strings, in the realm function's order, with the signature(s) last. `[]byte`
  arguments are standard base64 with padding, as the VM keeper decodes them.
- Unknown fields are refused (400). There is no way to attach coins: `Send` is always empty.

| Status | Meaning | Body |
|---|---|---|
| 200 | included in a block and succeeded | `{txHash, height, gasUsed, broadcast: true, ugnotSpent}` |
| 422 | the realm refused the call: in simulation (`broadcast: false`, nothing paid) or in its block (`broadcast: true`, paid) | `{gasUsed, broadcast, error, txHash?, height?}`; `error` is the realm's panic message |
| 400 | malformed JSON, wrong argument count, an argument fails its type or size check | `{error}` |
| 403 | realm or function not on the allowlist | `{error}` |
| 413 | body over `RELAYER_MAX_BODY_BYTES` | `{error}` |
| 429 | per-IP or global rate limit, daily budget spent, or queue full | `{error, retryAfterSeconds}` and a `Retry-After` header |
| 502 | node error (could not sign, simulate or broadcast) | `{error}` |
| 504 | no result within `RELAYER_REQUEST_TIMEOUT_SEC`; the call may still land | `{error}` |

`txHash` is base64 of the transaction hash, as gnokey prints it. `ugnotSpent` is the relayer's balance
change for the call: the gas fee plus any storage deposit the realm's new state locked.

### `GET /v1/health`

Chain reachable, height, relayer address, balance, today's budget and queue length. Chain reads are
cached for 5 s. 503 when the node does not answer. No secrets.

### `GET /v1/config`

Chain ID, RPC URL, relayer address, realm paths, the allowlist (realm, path, function, gas cap,
argument names and types), simulation on/off, gas fee, deposit cap, and all limits. The website can
build its requests from this.

## Allowlist

Built in (from the realm code; `relayer/allowlist.go`):

| Function | Arguments (after `cur realm`) | Gas cap |
|---|---|---|
| `pqid.Register` | `paramSet, pk, deadline, sig` | 80 M |
| `pqid.Rotate` | `id, newParamSet, newPk, deadline, sig, newSig` | 150 M |
| `pqid.Revoke` | `id, deadline, sig` | 80 M |
| `pqboard.Post` | `id, text, deadline, sig` | 90 M |
| `pqnotary.Attest` | `id, docHash, note, deadline, sig` | 90 M |
| `pqvault.Withdraw` | `id, to, amount, deadline, sig` | 90 M |
| `pqcouncil.Propose` | `council, id, text, deadline, sig` | 90 M |
| `pqcouncil.Approve` | `council, proposal, id, deadline, sig` | 90 M |

Argument checks (cheap pre-filters; the realm still checks everything itself):
`paramSet` is `SLH-DSA-SHA2-128s` (and `-128f` only with `RELAYER_ALLOW_128F=true`); public keys are
canonical base64 of exactly 32 bytes; signatures are canonical base64 of exactly 7,856 bytes (17,088 with
128f), length checked before decoding; IDs are `pq1` + 64 hex digits or a `g1` address; `to` is a `g1`
address; integers are canonical non-negative decimal int64; `docHash` is 64 lower-case hex digits; board
posts and council proposals are 1-280 bytes and notary notes 0-140 bytes of UTF-8 without control
characters. The relayer does not check deadlines; the realm refuses one that has passed or is more than
28,800 blocks ahead (`pqid.MaxDeadlineWindow`), in simulation, at no cost to the relayer.

Not on the list, deliberately: `pqid.Bind` (needs the user's own account key anyway), `pqid.Authorize`
(only realms may call it), `pqvault.Deposit` (moves coins), `pqcouncil.NewCouncil` (unsigned, anyone
could spam it on the relayer's money), and `r/pqconfig` (an example realm). `pqcouncil.Propose` is on the
list since it needs a member's signature.

128f is off by default: one 128f verification is about 110 M gas against 39-50 M for 128s, so a 128f
call costs the relayer more than twice as much. Identities with a 128f key can still submit through
their own account. To allow it, set `RELAYER_ALLOW_128F=true` and raise the gas caps with an allowlist
file.

`RELAYER_ALLOWLIST_FILE` replaces the built-in list with a JSON array of
`{"realm": "pqboard", "func": "Post", "gasWanted": 90000000, "args": [{"name": "id", "type": "id"}, …]}`.
Types: `param`, `pubkey`, `sig`, `id`, `address`, `int`, `hash`, `text` (with `min`, `max` in bytes).
`realm` is a short name (`[a-z][a-z0-9_]*`); its path is `RELAYER_REALM_<NAME>`, or
`gno.land/r/<namespace>/<name>`, so a file can add realms beyond the five built in (tested with a
temporary file: a custom entry is served, unknown types and bad realm names are refused).

## Configuration

Environment variables (see `relayer/.env.example`). Defaults suit a local gnodev.

| Variable | Default | |
|---|---|---|
| `RELAYER_MNEMONIC` | - | relayer key, BIP39 (account 0, index 0, as `gnokey add -recover`) |
| `RELAYER_KEYBASE_DIR`, `RELAYER_KEY_NAME`, `RELAYER_KEY_PASSWORD` | - | or a gnokey keybase directory, key name and password |
| `RELAYER_RPC_URL` | `http://127.0.0.1:26657` | node RPC |
| `RELAYER_CHAIN_ID` | `dev` | |
| `RELAYER_NAMESPACE` | `slhgno` | realm paths are `gno.land/r/<ns>/<name>` |
| `RELAYER_REALM_PQID` … `_PQCOUNCIL` | from the namespace | override one path |
| `RELAYER_ALLOWLIST_FILE` | built in | see above |
| `RELAYER_GAS_FEE` | `1000000ugnot` | fee per transaction (flat; must meet the chain's gas price for the cap) |
| `RELAYER_MAX_DEPOSIT` | `2000000ugnot` | storage-deposit ceiling per call (`MaxDeposit` of the `MsgCall`) |
| `RELAYER_SIMULATE` | `true` | simulate first, never broadcast a call that fails |
| `RELAYER_ALLOW_128F` | `false` | |
| `RELAYER_LISTEN` | `127.0.0.1:8090` | (`0.0.0.0:8090` in the Docker image) |
| `RELAYER_ALLOWED_ORIGINS` | `http://localhost:5173,http://localhost:3000` | CORS; `*` is refused |
| `RELAYER_TRUST_PROXY` | `false` | take the client IP from the last `X-Forwarded-For` entry |
| `RELAYER_MAX_BODY_BYTES` | `65536` | |
| `RELAYER_IP_PER_MIN`, `RELAYER_IP_BURST` | `6`, `3` | per-IP token bucket |
| `RELAYER_GLOBAL_PER_MIN`, `RELAYER_GLOBAL_BURST` | `30`, `10` | global token bucket |
| `RELAYER_DAILY_GAS` | `10000000000` | gas per UTC day (0: none) |
| `RELAYER_DAILY_UGNOT` | `300000000` | ugnot per UTC day, fee + deposit (0: none) |
| `RELAYER_QUEUE_SIZE` | `8` | calls waiting behind the one being sent |
| `RELAYER_REQUEST_TIMEOUT_SEC` | `120` | |

### The key

The relayer reads the key variables once at start, unsets `RELAYER_MNEMONIC` and
`RELAYER_KEY_PASSWORD` (so a process it started would not inherit them; this does not scrub the
process's initial environment block, `/proc/<pid>/environ` or `docker inspect`), and keeps the key only in an in-memory gnoclient keybase
(mnemonic) or the given keybase directory. It never logs, returns or writes the key: errors about it do not
echo it (tested), `/v1/config` is built field by field from public values, and a unit test builds the
real gnoclient signer from a mnemonic and checks that neither endpoint nor the log contains it. The e2e
run checks the same against the live relayer. Use a dedicated testnet key holding only what you are willing to
lose.

## Limits and cost control

In order, for each `POST /v1/relay`:

1. **Rate limit**: one token from the client's bucket and one from the global bucket, before the body is
   read. Every request counts, including ones refused later. At most once a minute, per-IP entries whose
   bucket has refilled are dropped. CORS preflights are not counted.
2. **Body size**: `Content-Length` over the cap → 413; bodies without one are cut at the cap. The
   largest valid call, a 128f `Rotate` with two 17,088-byte signatures, is about 46 KB, under the 64 KB default (tested).
3. **Allowlist and argument checks** (400/403).
4. **Daily budget**: the call reserves its gas cap and its worst-case ugnot (gas fee + deposit cap). If
   the reservations of queued calls plus today's spend would pass a limit → 429 until 00:00 UTC. After
   the call, the reservation is replaced by what was actually spent: gas used and balance change for a
   broadcast call, nothing for one refused in simulation. A node error with unknown outcome is charged
   the full reservation. The budget is in memory and resets on restart.
5. **Queue**: one worker signs, simulates, broadcasts and waits for the block, one call at a time, so
   the account sequence is read fresh for each call and never raced. When `RELAYER_QUEUE_SIZE` calls are
   already waiting → 429.
6. **Simulation** (gnoclient `SimulateResult`, with the signature bytes zeroed, as gnokey does): a call
   that would fail is answered 422
   with the realm's panic message and is never broadcast, so it costs no fee. Simulation is free for the
   relayer but not for the node: a bad signature still makes the node run one SLH-DSA verification
   (about 50 M gas of CPU). Only the rate limits bound that. Shown on chain: a bad signature and the board
   cooldown (steps 7 and 8b below). Expired deadlines, replays and out-of-gas go through the same path
   (a failing `DeliverTx` in simulation) but were not run through the relayer.
7. **Gas cap**: the transaction's `GasWanted` is the function's cap; the call cannot use more.

## Running it

Local, against gnodev (the realms deployed as in `tools/e2e/gnodev-e2e.sh`):

```sh
cd relayer
go test ./...
go build -o relayer .
RELAYER_MNEMONIC="$(cat /path/to/throwaway-mnemonic)" RELAYER_RPC_URL=http://127.0.0.1:26657 ./relayer
curl -s localhost:8090/v1/health
```

With a keybase instead of a mnemonic:

```sh
RELAYER_KEYBASE_DIR=/tmp/relayer-home RELAYER_KEY_NAME=relayer RELAYER_KEY_PASSWORD=... ./relayer
```

`RELAYER_KEYBASE_DIR` is the directory given to `gnokey -home` (the keys are in its `data/`). Checked once by hand with the e2e run's scratch home: the relayer started with the same address, and refused a wrong password.

### Docker

```sh
docker build -t sequoia-relayer relayer/
```

Multi-stage: `golang:1.27-alpine` builds a static binary (`CGO_ENABLED=0`), which runs as `nonroot` on
`gcr.io/distroless/static-debian12`. **The Dockerfile has not been built in this round**: no Docker
daemon was running on the development machine. The same `CGO_ENABLED=0` build was checked natively.

`docker compose` snippet (the `.env` file holds the key; keep it out of git):

```yaml
services:
  relayer:
    build: ./relayer
    env_file: ./relayer/.env
    environment:
      RELAYER_LISTEN: 0.0.0.0:8090
      RELAYER_RPC_URL: https://rpc.testnet.example:443   # your node
      RELAYER_CHAIN_ID: test-chain-id
      RELAYER_NAMESPACE: yournamespace
      RELAYER_ALLOWED_ORIGINS: https://demo.example
      RELAYER_TRUST_PROXY: "true"                         # only behind your own reverse proxy
    ports:
      - "127.0.0.1:8090:8090"
    read_only: true
    restart: unless-stopped
```

## End-to-end run (gnodev)

`tools/e2e/relayer-e2e.sh` starts gnodev on port 46657 with `p/slhdsa`, `r/pqid`, `r/pqvault`,
`r/pqnotary`, `r/pqboard` and `r/pqcouncil`. It generates a throwaway relayer key and a second key,
`funder`, into a scratch gnokey home (`.scratch/relayer-e2e/gnokey`) that gnodev premines. It starts two
relayers on the relayer key, one with simulation on (port 48090) and one with it off (48091), with the
per-IP limit at burst 14, then 1 per minute. Every signed call goes through `curl` to the relayer.
`pqsign keygen` makes the visitors' keys. The digests come from the realms' `Digest…` helpers via
`gnokey query vm/qeval`, and `pqsign sign` signs them. The funder sends the two unsigned calls the
relayer does not serve, with gnokey: a vault `Deposit` (it carries coins) and `NewCouncil`. The relayer's
account sends nothing except through the relayer. gnodev and both relayers are stopped on exit.

One run on 2026-12-07 at commit `2709afd`, Gno v1.8.1, 128s keys, full log in
`.scratch/relayer-e2e.log` (git-ignored):

| Step | Request | Result | Gas used | Relayer paid (ugnot) |
|---|---|---|---|---|
| 0 | `GET /v1/health`, `GET /v1/config`; CORS preflight from the allowed and another origin | 200, 200; 204, 403 | - | - |
| 2 | `pqid.Register` (10,650-byte body) | 200, standalone identity created (`KindOf` = `standalone`) | 49,214,629 | 1,444,900 |
| 3 | `pqboard.Post` | 200 | 51,945,106 | 1,496,100 |
| 4 | `pqnotary.Attest` | 200, shown on the notary's document page | 53,981,074 | 2,100,000 |
| 4b | (funder, gnokey) `pqvault.Deposit(<visitor>)` with 2000000ugnot | OK | 6,384,507 | - |
| 4b | `pqvault.Withdraw(<visitor>, <fresh address>, 750000, …)` | 200; vault balance 2000000 → 1250000, recipient `""` → `750000ugnot` | 56,490,764 | 1,366,000 |
| 4c | `pqid.Register` of a second visitor | 200 | 50,352,821 | 1,518,800 |
| 4c | (funder, gnokey) `pqcouncil.NewCouncil("<visitor 1>,<visitor 2>", 2)` | OK, council 0 | 7,214,605 | - |
| 4c | `pqcouncil.Propose(0, <visitor 1>, "Fund the relayer for another month", …)` | 200, proposal 0 | 58,344,764 | 1,912,300 |
| 4c | `pqcouncil.Approve(0, 0, <visitor 2>, …)` | 200; the proposal page's title then read `# Proposal 0 (council [0](…), confirmed)` | 56,021,556 | 1,609,000 |
| 5 | `pqvault.Deposit` | 403 not on the allowlist | - | 0 |
| 5 | body with a `"send"` field | 400 unknown field | - | 0 |
| 6 | 70,067-byte body | 413 | - | 0 |
| 7 | `Attest` with a valid signature over another note, simulation **on** | 422 `pqid: invalid signature for gno.land/r/slhgno/pqnotary`, `broadcast: false`; balance and sequence unchanged (sequence 7 before and after) | 50,955,547 (simulated) | **0** |
| 8 | the same request, simulation **off** | 422, same message, in block 21; sequence 7 → 8 | 50,955,547 | **1,000,000** |
| 8b | a board post, then a second one right away | 200; then 422 `pqboard: cooldown; pq15a46…4cab may post again at height 33` (simulation) | 55,881,575; 2,978,424 (simulated) | 1,379,200; 0 |
| 9 | cheap requests from the same IP until refused | the first 403 (not on the allowlist), the second 429 with `Retry-After: 57` | - | 0 |

The fee is flat (1,000,000 ugnot per transaction whatever the gas). The rest of "paid" is the storage
deposit for the realm state the call created, at 100 ugnot per byte on gnodev: 4,449 B for the first
Register, 4,961 B for the first post, 11,000 B for the attestation, 3,660 B for the withdrawal, 9,123 B for
the proposal, 6,090 B for the approval. After the run `/v1/health` showed the budget at 432,232,289 gas and
12,826,300 ugnot spent: the eight successful calls through this relayer (the second relayer, which paid
for step 8, keeps its own budget).

The relayer's log has one JSON line per request with the client IP, realm, function, identity, argument
sizes (`"argBytes":[67,64,11,3,10476]`), gas, fee and outcome; the longest line was 488 bytes. The script
fails if the bad signature appears in either relayer's log, or if the mnemonic (or its first three words)
appears in either log or in the saved `/v1/health` and `/v1/config` responses.

## Abuse and what is not handled

- **Sybils.** A standalone identity costs only a registration, about 50 M gas and 1.44 M ugnot (fee plus
  4.4 KB deposit) of the relayer's money, and needs nothing from the visitor but a fresh key. The board's
  cooldown is per identity, so many identities post in parallel. The relayer bounds this only by IP rate,
  the global rate, and the daily budget: an attacker with many IPs can spend the whole daily budget, after
  which the relayer refuses everyone until 00:00 UTC. There is no proof of work, captcha, account age or
  fee; add one in front of it for anything beyond a demo.
- **Shared IPs and IPv6.** Visitors behind one NAT share one bucket. The bucket is per address, not per
  prefix, so one IPv6 host with a /64 has as many buckets as it likes; only the global limit and the
  budget stop it. With `RELAYER_TRUST_PROXY=true` and no proxy
  in front, a client can pick its own IP: enable it only behind a proxy you run.
- **Simulated failures** cost the relayer nothing on chain but cost the node an SLH-DSA verification each.
  Only rate limits bound them. With simulation off, each bad signature costs one full fee (step 8).
- **Simulation is not a guarantee.** State can change between simulation and the block (another call
  using the same nonce first); that call then fails in its block and is paid for.
- **Storage deposits** stay locked in the realms. They are refunded only if the realm later frees the
  storage, which these realms do not do. Budget them as spent.
- **Budget and limits are per process, in memory.** A restart resets them; several replicas each get the
  full budget. One replica per key is required anyway (the queue only serialises one process).
- **Front-running/censorship.** The relayer sees calls before they are public and could hold them back
  until a deadline passes. A user who suspects this submits elsewhere.
- **Node trust.** The relayer believes its RPC node about simulation results and balances.
- **Not covered by tests:** the Dockerfile build; a public testnet; behaviour under real concurrent
  load; a full queue and the 504 timeout against a real node (the queue, the 502 path and its budget
  charge are tested with a fake chain). `Register`, `Post`, `Attest`, `Withdraw`, `Propose` and
  `Approve` were sent through the relayer on chain; `Rotate` and `Revoke` are checked by the unit tests
  for argument shape only (`Rotate` ran on chain through `pqsign` in the gnodev e2e). 128f was never run
  on chain through the relayer.
