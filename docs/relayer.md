# Relayer

`relayer/` is a small HTTP service that submits pre-signed Sequoia calls and pays their gas. A visitor to
a demo website has no Gno account and no wallet. The browser makes an SLH-DSA key, signs a pqid message,
and POSTs the call here. The relayer sends it as one `MsgCall` from its own funded account and returns the
transaction hash, height and gas used. The same Go module builds the demo funder (`relayer/cmd/funder`,
[below](#demo-funder)), which makes the one call the relayer never makes: a vault deposit.

Layout: `relayer/*.go` (the relayer), `relayer/cmd/funder` (the funder), `relayer/internal/guard` (rate
limits, daily budget with a state file, proof of work, the one-worker queue, CORS) and
`relayer/internal/gnochain` (the service key, node reads, `MsgCall` submission), shared by both.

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
{ "realm": "pqid", "func": "Register", "args": ["SLH-DSA-SHA2-128s", "<pk>", "1234", "<sig>"],
  "pow": { "challenge": "<base64, from /v1/challenge>", "nonce": "1378381" } }
```

- `realm` is either the short name (`pqid`, `pqboard`, `pqnotary`, `pqvault`, `pqcouncil`) or the
  full configured path (`gno.land/r/<ns>/pqboard`).
- `args` must be JSON strings, in the realm function's order, with the signature(s) last. `[]byte`
  arguments are standard base64 with padding, as the VM keeper decodes them.
- Unknown fields are refused (400). There is no way to attach coins: `Send` is always empty.
- `pow` is required for calls marked `pow` in the allowlist (built in: `pqid.Register`), and ignored
  otherwise. See [Proof of work](#proof-of-work-for-register).

| Status | Meaning | Body |
|---|---|---|
| 200 | included in a block and succeeded | `{txHash, height, gasUsed, broadcast: true, ugnotSpent}` |
| 422 | the realm refused the call: in simulation (`broadcast: false`, nothing paid) or in its block (`broadcast: true`, paid) | `{gasUsed, broadcast, error, txHash?, height?}`; `error` is the realm's panic message |
| 400 | malformed JSON, wrong argument count, an argument fails its type or size check | `{error}` |
| 403 | realm or function not on the allowlist; or a proof of work that is wrong, for another key, expired, reused or not issued by this process | `{error}` |
| 428 | `Register` without a proof of work | `{error}` |
| 413 | body over `RELAYER_MAX_BODY_BYTES` | `{error}` |
| 429 | per-IP or global rate limit, daily budget spent, or queue full | `{error, retryAfterSeconds}` and a `Retry-After` header |
| 502 | node error: before broadcast (could not sign or simulate; nothing was sent, retry) or during broadcast (outcome unknown) | `{error}`, saying which |
| 504 | no result within `RELAYER_REQUEST_TIMEOUT_SEC`; the call may still land | `{error}` |

`txHash` is base64 of the transaction hash, as gnokey prints it. `ugnotSpent` is the relayer's balance
change for the call: the gas fee plus any storage deposit the realm's new state locked.

### `POST /v1/challenge`

```json
{ "action": "register", "subject": "<base64 public key to be registered>" }
→ { "challenge": "<base64, 91 bytes>", "difficulty": 21, "expiresAt": 1765000000, "algorithm": "…" }
```

Rate-limited like `/v1/relay` (the client's token first; a global token only for a well-formed request). 400
for another action or a subject that is not canonical base64 of 32 bytes.

### `GET /v1/health`

Chain reachable, height, relayer address, balance, today's budget (total, and the `register` share under
`classes`) and queue length. Chain reads are cached for 5 s. 503 when the node does not answer. No secrets.

### `GET /v1/config`

Chain ID, RPC URL, relayer address, realm paths, the allowlist (realm, path, function, gas cap,
argument names and types, `pow`, budget `class`), simulation on/off, gas fee, deposit cap, and all limits
including `powBits` and the register budget. The website can build its requests from this.

## Allowlist

Built in (from the realm code; `relayer/allowlist.go`):

| Function | Arguments (after `cur realm`) | Gas cap |
|---|---|---|
| `pqid.Register` | `paramSet, pk, deadline, sig` | 80 M; proof of work, budget class `register` |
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
`{"realm": "pqboard", "func": "Post", "gasWanted": 90000000, "args": [{"name": "id", "type": "id"}, …]}`,
optionally with `"pow": true` (the proof of work is bound to the entry's first `pubkey` argument; an entry
without one is refused at start) and `"class": "register"` (counts against the register budget).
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
| `RELAYER_ALLOWED_ORIGINS` | none | CORS: exact origins, comma-separated; `*` is refused. With none, no browser page may call the relayer. `tools/dev-stack.sh` lists the site's local origins; a deployment lists its site, e.g. `https://demo.example` |
| `RELAYER_TRUSTED_PROXIES` | none | addresses or CIDRs of your reverse proxies. Only when the TCP peer is one of them is `X-Forwarded-For` read (all its lines, from the right, skipping trusted hops; a malformed entry stops at the proxy). Empty: the client is the TCP peer. `RELAYER_TRUST_PROXY` is refused at start (replaced) |
| `RELAYER_MAX_TRACKED_CLIENTS` | `50000` | clients (IPv4 addresses, IPv6 /64s) the rate limiter remembers; the least recently seen is forgotten when full |
| `RELAYER_MAX_BODY_BYTES` | `65536` | |
| `RELAYER_IP_PER_MIN`, `RELAYER_IP_BURST` | `6`, `3` | per-IP token bucket |
| `RELAYER_GLOBAL_PER_MIN`, `RELAYER_GLOBAL_BURST` | `30`, `10` | global token bucket |
| `RELAYER_DAILY_GAS` | `10000000000` | gas per UTC day (0: none) |
| `RELAYER_DAILY_UGNOT` | `300000000` | ugnot per UTC day, fee + deposit (0: none) |
| `RELAYER_DAILY_GAS_REGISTER`, `RELAYER_DAILY_UGNOT_REGISTER` | `3000000000`, `90000000` | the share of the above that `Register` may use (30 %) |
| `RELAYER_STATE_FILE` | `relayer-budget.json` (`/data/relayer-budget.json` in the image) | the day's budget counters, kept across restarts; `none` keeps them in memory |
| `RELAYER_POW_BITS` | `21` | proof-of-work difficulty for `Register`, 1-40 |
| `RELAYER_POW_TTL_SEC` | `600` | lifetime of a challenge: a slow phone's solve, then signing and submitting, must fit |
| `RELAYER_POW_MAX_OUTSTANDING` | `100000` | bound of the used-challenge set; when full of live entries, proofs are refused until some expire |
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

1. **Client rate limit**: one token from the client's own bucket, before the body is read. A client is an
   IPv4 address, or an IPv6 /64 (one host usually holds a whole /64; per address it could take a fresh bucket
   for every request). Every request counts, including ones refused later and `/v1/challenge`. The table of
   clients is bounded (`RELAYER_MAX_TRACKED_CLIENTS`, least recently used forgotten first; idle full buckets
   are also dropped once a minute): two million distinct /64s leave 50,000 entries and 9.5 MB of heap
   (`TestRateLimitMemoryAtDefaultCap`; before, two million addresses held 216 MB). CORS preflights are not
   counted.
2. **Body size**: `Content-Length` over the cap → 413; bodies without one are cut at the cap. The
   largest valid call, a 128f `Rotate` with two 17,088-byte signatures, is about 46 KB, under the 64 KB default (tested).
3. **Allowlist and argument checks** (400/403).
3a. **Global rate limit**: only now one token from the global bucket, so a refused, malformed or
   off-allowlist request never spends it, and one client (or one /64) sending garbage cannot starve the
   others (`TestGarbageFromOneSlash64DoesNotDrainGlobal`). A global refusal gives the client its token back.
3b. **Proof of work** for `Register` (428/403), checked but not yet spent, before any budget is held or any
   node work is done.
4. **Daily budget**: the call reserves its gas cap and its worst-case ugnot (gas fee + deposit cap). If
   the reservations of queued calls plus today's spend would pass a limit, in total or in the call's
   class (`register`) → 429 until 00:00 UTC. After the call, the reservation is replaced by what was
   actually spent: gas used and balance change for a broadcast call, nothing for one refused in
   simulation or failing before broadcast (`gnochain.ErrNotBroadcast`: signing, the simulation RPC). A node
   error during broadcast (unknown outcome) is charged the full reservation.
4b. **The proof of work is spent** only now, once the budget is held. A `Register` refused for the budget or
   a full queue keeps its solved challenge; one that reaches no block (refused in simulation, a node error
   before broadcast, refused by the mempool) gets it back once, so the same solution may be sent once more
   within its lifetime, never a third time (`TestSolvedChallengeBudgetThenRetry`,
   `TestSolvedChallengeSurvivesQueueRefusal`, `TestNotBroadcastRefundsOnce`). The counters are written
   to `RELAYER_STATE_FILE` after every change (temporary file, then rename) and read back at start if they
   are today's; reservations still open when the process stopped count as spent.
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
docker build --target relayer -t sequoia-relayer relayer/
docker build --target funder  -t sequoia-funder  relayer/
docker compose -f relayer/compose.yml up -d --build     # both, with relayer.env and funder.env next to it
```

One multi-stage `Dockerfile`: `golang:1.27-alpine` builds both static binaries (`CGO_ENABLED=0`), each
target runs one as `nonroot` on `gcr.io/distroless/static-debian12`, with its state file in `/data` (a
volume owned by `nonroot`). `relayer/compose.yml` runs both with `read_only: true`, a named volume each,
ports on 127.0.0.1 only (18090 and 18091 by default), a fixed network whose gateway is the one trusted
proxy, and an env file each (`relayer.env` from `.env.example`, `funder.env` from `funder.env.example`;
never commit them). Running it behind a reverse proxy that already serves other sites, and what the proxy
must send: [deploy.md](deploy.md#relayer-and-funder-on-a-small-linux-server).

**Not built with Docker in this round**: the Docker CLI is installed on the development machine but no
daemon was running. Checked instead: `docker compose config` accepts `compose.yml` (with empty env files),
and `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w"` of `.` and `./cmd/funder`
gives two statically linked ELF binaries.

## Proof of work for Register

`Register` is the one call whose cost the relayer pays with nothing at stake for the caller: anyone can
make SLH-DSA keys offline, for free, and ask the relayer to register them. So it needs a proof of work.

1. `POST /v1/challenge {"action": "register", "subject": "<base64 public key>"}` returns a token:
   `version(1) || action(1) || difficulty(1) || u64be(expiry, unix s) || SHA-256(subject)(32) ||
   random(16) || HMAC-SHA256(key, all before)(32)`, 91 bytes, base64. The HMAC key is random per process,
   so a restart voids outstanding challenges (they live two minutes). Nothing is stored at issue time.
2. The client finds a nonce such that `SHA-256(token || u64be(nonce))` starts with `difficulty` zero bits
   (2^21 hashes on average by default) and sends `{"challenge", "nonce"}` as `pow` with the `Register`.
3. The relayer checks, before holding any budget or asking the node anything: the MAC (constant time),
   the action, that the subject is the public key in the call, that the difficulty is at least the
   current one, the expiry, the nonce, and that the token was not used before. The last two steps hold
   one lock, so a token passes at most once; used tokens are remembered until they expire (at most
   `RELAYER_POW_MAX_OUTSTANDING`; when that many live tokens are remembered, proofs are refused, 403,
   until some expire). The token is checked before the budget is reserved and spent after (step 4b above).
4. Clients refuse a challenge outside 1-40 bits (the most a service can be set to): `pqsign pow` and the
   website both stop at once instead of hashing forever, and the website gives up when the challenge expires
   and has a Cancel button.

**Cost.** The website solves it in its worker: about 460,000 hashes a second in headless Chromium on an
Apple Silicon laptop, so 2^21 takes 4.6 s on average and 3.2 s at the median; the time of one search is
geometric, so some take much longer (measured in [web.md](web.md#measured-in-this-round)). `pqsign pow`
(Go) takes well under a second. Operators tune `RELAYER_POW_BITS`: each bit doubles the expected work.
The website solves the proof of work before it fetches the bytes to sign, so the signature's 40-block
deadline does not have to cover the solve; the 10-minute challenge lifetime does.

**What it does not do.** It raises the cost of each free registration; it does not stop a determined
attacker. Someone with a few cores solves a challenge every fraction of a second, and registrations are
then bounded only by the rate limits and the register share of the daily budget (30 % by default,
`RELAYER_DAILY_GAS_REGISTER` / `_UGNOT_REGISTER`). When that share is spent, registrations are refused
until 00:00 UTC (429), and posts, attestations and the rest keep the other 70 %. To raise the cost
further: more bits, a smaller register share, stricter per-IP limits, or a captcha or account check in
front, which this relayer does not have.

## Demo funder

`relayer/cmd/funder` makes one fixed `pqvault.Deposit` for a visitor's own standalone identity, so the
website's Vault plate has something to withdraw. The relayer cannot: a deposit carries coins, and the
relayer never attaches coins. It replaces the Node script `tools/demo-funder/funder.mjs` of the previous
round, and is meant to be safe on a public testnet with a throwaway key:

- **Once per identity, ever.** The identity is written to `FUNDER_STATE_FILE` as `pending` (temporary
  file, fsync, rename) before the deposit is broadcast. A deposit that certainly did not happen (refused in
  simulation or by the mempool, or a node error before broadcast such as a failed simulation RPC) releases
  it, and its proof of work is good once more; an unknown outcome keeps it (`unknown`), and an entry still
  `pending` at start becomes `unknown`. A crash can therefore cost an identity its deposit, never pay it
  twice. A release counts against the day the reservation was made: one made before midnight UTC and
  released after it does not lower the new day's count (`TestReleaseAcrossMidnight`).
- **Reconcile.** `funder -reconcile` (no key, no endpoint; it refuses to run while a funder holds the state
  file's lock) settles `unknown` entries older than `-min-age` (10 min) from the chain: failed in its block
  → released; `pqvault.BalanceOf(id) > 0` → `funded`; balance 0 → kept, or released with `-release-empty`
  (the identity may have withdrawn everything, so that risks paying it twice) (`TestReconcile`; run against
  the local chain in [deploy.md](deploy.md)).
- **Caps**: `FUNDER_MAX_TOTAL` identities ever (default 200) and `FUNDER_MAX_PER_DAY` per UTC day
  (default 50), both from the state file.
- **Proof of work** bound to the identity (`POST /v1/challenge {"action": "fund", "subject": "pq1…"}`,
  then `POST /v1/fund {"id", "pow"}`), the same scheme and default difficulty as the relayer's, spent only
  after the caps are reserved: a request refused for a cap or a full queue keeps its solution
  (`TestCapRefusalKeepsChallenge`).
- The identity must be `pq1` + 64 hex digits and `pqid.Status` must say `active` (a `( string)` answer
  is read as empty, so refused). Per-IP and global rate limits (2 and 10 a minute by default), CORS for
  the listed origins only (none by default), one deposit at a time, its own key (`FUNDER_MNEMONIC` or a
  keybase), which must not be the relayer's.

`GET /v1/health` shows the funder address, amount, funded so far, the caps and what remains of them. The
caps are the real bound on what it gives away: identities are free to register.

| Variable | Default | |
|---|---|---|
| `FUNDER_MNEMONIC` / `FUNDER_KEYBASE_DIR`, `FUNDER_KEY_NAME`, `FUNDER_KEY_PASSWORD` | - | its own key; read once, the secrets removed from the environment |
| `FUNDER_RPC_URL`, `FUNDER_CHAIN_ID` | `http://127.0.0.1:26657`, `dev` | |
| `FUNDER_PQID`, `FUNDER_VAULT` | `gno.land/r/slhgno/pqid`, `…/pqvault` | |
| `FUNDER_AMOUNT` | `1000000` | ugnot per identity |
| `FUNDER_MAX_TOTAL`, `FUNDER_MAX_PER_DAY` | `200`, `50` | |
| `FUNDER_STATE_FILE` | `funder-state.json` (`/data/funder-state.json` in the image) | required; the funder will not start without one |
| `FUNDER_ALLOWED_ORIGINS` | none | exact origins; `*` is refused |
| `FUNDER_POW_BITS`, `FUNDER_POW_TTL_SEC` | `21`, `600` | |
| `FUNDER_IP_PER_MIN`, `FUNDER_IP_BURST`, `FUNDER_GLOBAL_PER_MIN`, `FUNDER_GLOBAL_BURST` | `2`, `2`, `10`, `5` | |
| `FUNDER_GAS_FEE`, `FUNDER_GAS_WANTED`, `FUNDER_MAX_DEPOSIT`, `FUNDER_SIMULATE` | `1000000ugnot`, `30000000`, `1000000ugnot`, `true` | |
| `FUNDER_LISTEN`, `FUNDER_TRUSTED_PROXIES`, `FUNDER_MAX_TRACKED_CLIENTS`, `FUNDER_QUEUE_SIZE`, `FUNDER_REQUEST_TIMEOUT_SEC` | `127.0.0.1:8091`, none, `50000`, `4`, `90` | as the relayer's |

## End-to-end run (gnodev)

`tools/e2e/relayer-e2e.sh` starts gnodev on port 46657 with `p/slhdsa`, `r/pqid`, `r/pqvault`,
`r/pqnotary`, `r/pqboard` and `r/pqcouncil`. It generates a throwaway relayer key and a second key,
`funder`, into a scratch gnokey home (`.scratch/relayer-e2e/gnokey`) that gnodev premines. It starts two
relayers on the relayer key, one with simulation on (port 48090) and one with it off (48091), each with its
own budget state file, and the demo funder on 48092 with the `funder` key. Every signed call goes through
`curl` to the relayer; `pqsign pow` solves the proofs of work, `pqsign keygen` makes the visitors' keys, and
`pqsign sign` signs the digests from the realms' `Digest…` helpers (with `-expect-new-key` for the
registrations). The funder account also sends `NewCouncil` with gnokey (unsigned, not served by the
relayer). The relayer's account sends nothing except through the relayer. Everything is stopped on exit.

One run on 2026-12-07 at the commit that made the activity rings in `init` (`7bc29ea`), Gno v1.8.1, 128s
keys, default difficulty 21 bits; full log in `.scratch/relayer-e2e.log` (git-ignored):

| Step | Request | Result | Gas used | Relayer paid (ugnot) |
|---|---|---|---|---|
| 0 | `GET /v1/health`, `GET /v1/config`; CORS preflight from the listed and another origin | 200, 200; 204, 403 | - | - |
| 2 | `pqid.Register` without `pow` | 428 | - | 0 |
| 2 | with a proof of work solved for another key (pqsign: 21 bits, 89 ms) | 403 `the challenge is for another subject` | - | 0 |
| 2 | with a proof of work for this key (93 ms) | 200, standalone identity created | 51,805,188 | 1,373,800 |
| 2 | the same request again | 403 `the challenge was already used` | - | 0 |
| 3 | `pqboard.Post` | 200 | 53,153,379 | 1,453,300 |
| 4 | `pqnotary.Attest` | 200 | 55,649,739 | 2,057,300 |
| 4b | funder `POST /v1/fund` without `pow` | 428 | - | - |
| 4b | funder, with a proof of work (69 ms) | 200, 2,000,000 ugnot deposited for the visitor | 7,598,292 (funder's account) | - |
| 4b | funder, the same identity again; and again after restarting the funder | 409 `already funded once`, status `funded`, both times | - | - |
| 4b | `pqvault.Withdraw(<visitor>, <fresh address>, 750000, …)` | 200; vault 2000000 → 1250000, recipient `""` → `750000ugnot` | 57,596,359 | 1,249,800 |
| 4c | `pqid.Register` of a second visitor (with proof of work) | 200 | 51,303,099 | 1,473,000 |
| 4c | (funder account, gnokey) `pqcouncil.NewCouncil("<visitor 1>,<visitor 2>", 2)` | OK, council 0 | - | - |
| 4c | `pqcouncil.Propose`, then `Approve` by the second visitor | 200, 200; the proposal page's title then read `# Proposal 0 (council [0](…), confirmed)` | 57,410,632; 55,096,346 | 1,854,600; 1,552,400 |
| 5 | `pqvault.Deposit`; a body with a `"send"` field | 403 not on the allowlist; 400 unknown field | - | 0 |
| 6 | 70,067-byte body | 413 | - | 0 |
| 7 | `Attest` with a valid signature over another note, simulation **on** | 422 `pqid: invalid signature for gno.land/r/slhgno/pqnotary`, `broadcast: false`; balance and sequence unchanged | 50,713,377 (simulated) | **0** |
| 8 | the same request, simulation **off** | 422, same message, in block 21 | 50,713,377 | **1,000,000** |
| 8b | a board post, then a second one right away | 200; then 422 `pqboard: cooldown; … may post again at height 33` (simulation) | 56,133,546; 2,988,191 (simulated) | 1,333,600; 0 |
| 9 | cheap requests from the same IP until refused | 403 (not on the allowlist), then 429 with `Retry-After` | - | 0 |
| 10, 10b | `/v1/health`; then the relayer is stopped and started on the same state file | the same budget before and after the restart: 438,148,288 gas and 12,347,800 ugnot spent today, of which `register` 103,108,287 gas and 2,846,800 ugnot | - | - |

The script fails if the bad signature appears in either relayer's log, or if the mnemonic (or its first
three words) or the funder's key password appears in any log or in the saved `/v1/health` and
`/v1/config` responses.

## Abuse and what is not handled

- **Sybils.** A standalone identity costs a registration, about 52 M gas and 1.47 M ugnot (fee plus
  about 4.7 KB deposit) of the relayer's money, and a proof of work from the visitor (seconds in a browser,
  less with native code). The board's cooldown is per identity, so many identities post in parallel. An
  attacker with CPU and many IPs can still spend the register share of the daily budget each day; the
  other 70 % stays for the rest. There is no captcha, account age or fee; add one in front for anything
  beyond a demo.
- **Shared IPs and IPv6.** Visitors behind one NAT, or in one IPv6 /64, share one bucket. A client with
  many /64s (or many IPv4 addresses) still gets a bucket per prefix: the global limit and the budget bound
  it, and the bounded table means it can only make the limiter forget the least recently seen clients,
  which gives them back their burst. `X-Forwarded-For` is read only from `RELAYER_TRUSTED_PROXIES`; a proxy
  must set it to the address it saw, not append to one the client sent.
- **Simulated failures** cost the relayer nothing on chain but cost the node an SLH-DSA verification each.
  Only rate limits bound them. With simulation off, each bad signature costs one full fee (step 8).
- **Simulation is not a guarantee.** State can change between simulation and the block (another call
  using the same nonce first); that call then fails in its block and is paid for.
- **Storage deposits** stay locked in the realms. They are refunded only if the realm later frees the
  storage, which these realms do not do. Budget them as spent.
- **Budget and limits are per process.** The budget survives a restart (state file); the rate-limit
  buckets and the used-challenge set do not (a restart voids outstanding challenges anyway). Several
  replicas each get the full budget; one replica per key is required anyway (the queue only serialises
  one process).
- **Front-running/censorship.** The relayer sees calls before they are public and could hold them back
  until a deadline passes. A user who suspects this submits elsewhere.
- **Node trust.** The relayer believes its RPC node about simulation results and balances.
- **Not covered by tests:** the Docker build; a public testnet; behaviour under real concurrent
  load; a full queue and the 504 timeout against a real node (the queue, the 502 path and its budget
  charge are tested with a fake chain). `Register`, `Post`, `Attest`, `Withdraw`, `Propose` and
  `Approve` were sent through the relayer on chain, and `Deposit` through the funder; `Rotate` and
  `Revoke` are checked by the unit tests for argument shape only (`Rotate` ran on chain through `pqsign` in
  the gnodev e2e). 128f was never run on chain through the relayer. The funder's crash path (an entry
  left `pending`) is a unit test, not a killed process.
