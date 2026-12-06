# Showcase website (`web/`)

A static site that explains Sequoia and lets a visitor use it from a browser: generate an SLH-DSA key,
register it, post to the board without an account, use the vault, notary, council and admin realms, and
verify any SLH-DSA-SHA2-128s signature while watching where it passes or fails. Vite + React + TypeScript,
no server, no analytics, no third-party requests (fonts are self-hosted through `@fontsource`).

## Run, test, build

```sh
cd web
pnpm install
pnpm dev            # http://localhost:5288: live if web/.env.local names a chain, else the offline preview
pnpm test           # vitest: trace, messages, encoder, render readers and tx decoder (real captured pages), mock flows, RPC/relayer client
pnpm lint           # eslint + prettier --check
pnpm build          # static output in web/dist (relative paths, can be served from any directory)
pnpm e2e:live       # Playwright against the live local stack (needs tools/dev-stack.sh), see below
pnpm e2e:preview    # Playwright against the offline preview build (no stack needed)
pnpm screenshots    # Playwright against the live local stack: web/screenshots/*.png at 1440x900 and 390x844
pnpm fixtures       # re-extract web/src/fixtures/realm-fixtures.json from r/*/fixtures_test.gno at git HEAD
```

Vite reads `web/.env.local` in every mode, so with the stack's file in place `pnpm dev` and `pnpm build`
are live. Delete the file (or set `VITE_GNO_RPC_URL=` in the environment, which wins over the file) for
the offline preview. The unit tests do not depend on it.

## The local demo stack

```sh
export PATH=$HOME/.gno/bin:$PATH GNOROOT=$HOME/.gno/src
tools/dev-stack.sh            # about 15 s; prints the VITE_* values and writes web/.env.local
cd web && pnpm dev            # http://localhost:5288
tools/dev-stack.sh status
tools/dev-stack.sh stop       # also removes the web/.env.local it wrote
```

`tools/dev-stack.sh` stops a previous run of itself, refuses to start if 26657, 8090 or 8091 is taken by
something else, and keeps everything in `.scratch/dev-stack` (git-ignored): a scratch gnokey home with
throwaway keys `owner`, `funder` and `relayer`, the logs and the pid files. It never touches the default gno
home and prints no key or password. It runs the same stale-module check as the e2e scripts. Every start is
a fresh in-memory chain:

- **gnodev** on 127.0.0.1:26657 with every package (`-deploy-key owner`, so `r/pqconfig` records `owner`
  as the deployer) and `-empty-blocks -empty-blocks-interval 2`: a block every 2 s, so heights move without
  transactions, deadlines are real and the board cooldown expires by waiting.
- **Demo state**, made with `tools/pqsign` and gnokey: two standalone identities A and B (key files in the
  scratch dir); `pqconfig.Init(A)` by the deployer and a `SetMessage` signed by A; council 0 = {A, B},
  threshold 2, with proposal 0 passed (A proposes, B approves) and proposal 1 open (1 of 2); a vault
  deposit of 5,000,000 ugnot for A; one board post and one notary attestation by A.
- **The relayer** (built from `relayer/`) on 127.0.0.1:8090 with a fresh throwaway mnemonic passed only in
  its environment, simulation on, `RELAYER_ALLOWED_ORIGINS` = `http://localhost:5288`,
  `http://127.0.0.1:5288`, `http://localhost:5289`, `http://127.0.0.1:5289` (exact matches, so both host
  spellings are listed), and dev rate limits (per IP burst 20, then 30 a minute) so a local test run is not
  refused by its own limit. The relayer's defaults are not changed.
- **The demo funder** (`tools/demo-funder/funder.mjs`, Node, no dependencies) on 127.0.0.1:8091: see Vault
  below.

The RPC endpoint itself answers CORS with `Access-Control-Allow-Origin: *` (gnodev v1.8.1), so the browser
reads the node directly.

## Configure

`tools/dev-stack.sh` writes `web/.env.local`; for another chain copy `web/.env.example`. Variables are read at
build time (`import.meta.env`).

| variable | meaning | default |
|---|---|---|
| `VITE_GNO_RPC_URL` | Gno RPC endpoint (JSON-RPC). Empty: offline preview. | empty |
| `VITE_GNO_CHAIN_ID` | chain ID the realms' messages must name | `dev` |
| `VITE_RELAYER_URL` | relayer base URL (`/v1/relay`, `/v1/config`, `/v1/health`) | empty |
| `VITE_DEMO_FUNDER_URL` | demo funder base URL (`/v1/fund`); empty hides the "fund my identity" button | empty |
| `VITE_DEMO_IDENTITY` | a pre-funded identity shown read-only on the Vault plate | empty |
| `VITE_DEMO_COUNCIL` | council number shown read-only on the Council plate | empty |
| `VITE_REALM_PQID`, `_PQBOARD`, `_PQVAULT`, `_PQNOTARY`, `_PQCOUNCIL`, `_PQCONFIG` | realm paths | `gno.land/r/slhgno/...` |

## Structure

| path | what |
|---|---|
| `src/crypto/slhTrace.ts` | step-by-step SLH-DSA-SHA2-128s verifier, a line-for-line port of `p/slhdsa`; returns every intermediate value |
| `src/crypto/stages.ts`, `src/components/CrossSection.tsx`, `TraceLegend.tsx` | the cross-section diagram and its text equivalent, drawn from a trace |
| `src/crypto/slh.ts`, `signer.worker.ts`, `signer.ts` | `@noble/post-quantum` keygen and signing, in a Web Worker |
| `src/crypto/keystore.ts` | passphrase-sealed keys in IndexedDB; export and import as a file |
| `src/lib/message.ts` | decodes the pqid message and checks every field and the deadline window against the request (as `tools/pqsign` does) |
| `src/lib/encode.ts` | the pqid v3 encoder, used only by the simulator and to re-verify a post on chain; pinned to `fixturegen` |
| `src/lib/render.ts` | readers for the realms' Render pages (tables, escaped cells, `[ShortID](…:<ID>)` links); tested on pages captured from gnodev (`src/chain/testdata/`) |
| `src/lib/tx.ts` | reads `MsgCall`s from a block's raw transaction (protobuf wire format) |
| `src/lib/gnokey.ts` | the "submit it yourself" `gnokey maketx call` text for a failed relay |
| `src/chain/types.ts` | `ChainClient`: `render`, `eval`, `relay`, `txStatus`, `height`, `blockTxs`; `RelayError`, `NodeDownError` |
| `src/chain/mock.ts` | `MockChain`, the offline preview and the walkthrough simulator |
| `src/chain/rpc.ts`, `src/chain/relayer.ts` | `RpcChain` (abci_query `vm/qrender`, `vm/qeval`, `status`, `tx`, `block`) and the relayer HTTP client (`/v1/relay`, `/v1/health`) |
| `src/flows/signedCall.ts` | one signed call: Digest helper via `eval` → decode → check (with `DeadlineWindow()`) → sign → relay; the call specs for every plate |
| `src/flows/reverify.ts` | re-verify a board post from its block, `KeyOf`, the activity log and `EpochOf` |
| `src/components/LiveStatus.tsx` | the masthead status line (chain, height, relayer budget) |
| `e2e/live.test.mjs`, `scripts/e2e-live.mjs`, `scripts/serve.mjs` | live Playwright tests, their runner, and a `vite preview` wrapper that cannot leak a server |
| `src/content/snippet.ts` | the "Use it in your realm" snippet; a test requires it to appear verbatim in `README.md` |
| `src/sections/*` | the ten plates |

## What is real and what is preview

Real in every mode:

- **Keys and signatures.** Keys are generated and messages signed with `@noble/post-quantum`
  (`slh_dsa_sha2_128s`, context `pqid/v3`) in a worker. The secret key is never sent anywhere.
- **The cross-section is driven by a real per-layer trace.** `traceVerify` walks the FIPS 205 structure
  with SHA-256 (`@noble/hashes`): H_msg, the 14 FORS trees, the 7 XMSS layers (WOTS+ chains and Merkle
  paths), and the root comparison. Each ring's state, width (hashes that layer took) and outline (bytes of
  the root it produced) come from that walk. Tests check that it accepts every repo fixture exactly as
  noble does, verifies fresh noble signatures, rejects wrong context, message and lengths, and that hash
  counts add up.
- **Verification on the Verify plate** runs twice, through the trace and through noble; both verdicts are
  shown.
- **The message checks.** Signing never starts from bytes the site built. It asks the realm's Digest helper
  with `vm/qeval`, decodes the bytes (pqid v3: `lp(chain) lp(pqid) lp(action) lp(caller) lp(ID) u64(epoch)
  SHA-256(current pk) u64(nonce) u64(deadline) lp(payload)`) and refuses to sign unless chain, pqid path,
  action, caller realm, identity, the key (SHA-256 of the key about to sign), deadline and the exact payload
  are what the user asked for, and the deadline lies between the node's current height and that height plus
  `pqid.DeadlineWindow()`, which it reads from the realm once. Nonce and epoch are the only fields taken
  unchecked. The flow log shows epoch, key ID, nonce, deadline, height and window. Unit tests cover a node
  that lies about the payload or names another key, and both window bounds. A live e2e test rewrites the
  Digest query so the real node returns valid bytes for a different text: the page refuses and nothing reaches
  the relayer.

### Live, per plate (chain configured)

| plate | mode | what runs |
|---|---|---|
| masthead | live | one status line: chain ID, height (polled every 5 s), the relayer's remaining daily gas and ugnot budget from `/v1/health`; "node not answering", "relayer offline" or a chain-ID mismatch instead when that happens |
| III Board | live | generate a key, `pqid.Register` and `pqboard.Post` through the relayer; the receipt shows the relayer's tx hash (base64, as gnokey prints it), height, the gas the node reported and what the relayer paid; the list is read back from `pqboard`'s `Render` and your post is marked |
| IV Vault | live | the demo identity's balance read-only (the visitor does not hold its key, which is the point); "Fund my identity (testnet demo)" asks the demo funder for one 1,000,000 ugnot `Deposit` to the visitor's own identity; then a signed `Withdraw` through the relayer. Without a funder URL the plate shows the gnokey `Deposit` command instead |
| V Notary | live | a dropped or chosen file is hashed in the page with WebCrypto (the file is never uploaded; the e2e test checks no request carries its content); `Attest` through the relayer; "Look up this hash" reads `pqnotary`'s `hash/<hex>` page, with or without a key |
| VI Council | read-only + walkthrough | the demo council's members, confirmation and proposals from `pqcouncil`'s `council/<n>` page; the 2-of-2 walkthrough (you and a second browser key) runs on an in-page simulator and is labelled "simulated in this page, not on the chain" |
| VII Admin | read-only + walkthrough | `pqconfig.Admin()`, `Message()`, `Deployer()`; the `SetMessage` walkthrough runs on the simulator, labelled the same way |
| VIII Verify | browser, plus live re-verify | unchanged; plus "Re-verify from the chain" for any post on the board (below) |

**Why the vault uses a separate funder.** A deposit must carry coins, and the relayer never attaches coins
(`Send` is always empty; `pqvault.Deposit` is deliberately not on its allowlist). Changing that would be a
change to the relayer's security model, so the stack adds `tools/demo-funder` instead: a single-purpose
service that holds its own throwaway key and can only call `pqvault.Deposit(<id>)` with a fixed amount. It
accepts only `pq1` + 64 hex IDs that `pqid.Status` reports active, funds each ID once, stops after a total
cap (50 in the stack), sends one transaction at a time, answers CORS only for the listed origins, and binds to
127.0.0.1. It is a local testnet convenience: anyone can register identities for free through a relayer, so
on a public network the cap is its only real limit.

**Why council and admin are read-only.** Approving needs a member's key and changing pqconfig needs the
admin's key; a visitor holds neither, and handing one out would make the demo meaningless. `NewCouncil` is an
unsigned account call the relayer does not make (anyone could spam it on the relayer's money), and
`r/pqconfig` is not on the allowlist. So the plates show the chain's real state and run the calls on the
simulator, with every simulated result labelled.

**Re-verifying a live post.** `pqboard` stores only (ID, key ID, height, text) per post: no signature,
nonce, deadline or epoch, so the realm's state alone is not enough. The chain is: the page fetches the block at
the post's height (RPC `block`), decodes the transaction's `MsgCall` (`src/lib/tx.ts`, a 60-line protobuf
reader) to get the exact text, the deadline and the signature, takes the public key from `pqid.KeyOf`, the
board nonce from the pqid page's activity log at that height, and the epoch from `pqid.EpochOf` (trying
lower epochs if the current one does not verify). It then rebuilds the message with `src/lib/encode.ts`, since
no Digest helper returns a message whose deadline has passed, and verifies it through the trace and noble. A
unit test does the same offline with a transaction captured from a gnodev block. Limits: if the identity has
rotated since, pqid exposes only the current public key and the page says it cannot re-verify; the nonce falls
back to counting the identity's posts on the board's first page when the activity log no longer lists that
height.

### Errors

Every relayer outcome documented in `docs/relayer.md` is mapped in `src/chain/relayer.ts` to a `RelayError`
that keeps the signed call:

- **422 in simulation**: "refused by the realm", the realm's panic message, the simulated gas and "nothing
  was submitted and no gas was paid" (live e2e: a tampered signature, and a second post inside the board
  cooldown, where the page also says at which height the identity may post again).
- **422 in a block**: the height and the gas the relayer paid.
- **429** rate limit (with `retryAfterSeconds`), **429** daily budget spent, **429** queue full, **413**,
  **502**, **504**, and a relayer that does not answer: what happened, and a "Submit the same signed call
  yourself" panel with the exact `gnokey maketx call … -args <signature>` command and a copy button. The
  signature stays valid from any account until its deadline. Not offered for refusals the realm would repeat.
- **Node down**: RPC network or HTTP errors become `NodeDownError`; nothing is signed, and the status line
  says the node is not answering.
- **qeval panics** show `Error.value` (the realm's message), not the VM stack trace.

The live e2e run renders 429 (rate limit, with `Retry-After`), 429 (budget), 413 and an unreachable relayer
in the browser at 375 px, with stubbed responses (`page.route`) in the relayer's documented shapes, and checks
the gnokey command carries the signature; it also blocks the RPC origin and checks "Node not answering". 502
and 504 are unit tests only. Killing the real relayer and the real node during a session was checked once by
hand: the status line and the flow log said so (this found and fixed a bug where a down node, failing before
the flow started, showed nothing).

### Preview only (no `VITE_GNO_RPC_URL`), and the walkthroughs

- `MockChain` simulates the realms in memory: identities, per-realm nonces, deadlines, the board cooldown,
  vault balances, notary records, councils and the pqconfig admin. It really verifies each signature with
  noble against the message it encodes with `src/lib/encode.ts`, the encoder pinned byte for byte to
  `fixturegen`'s messages (`pqboard/k4_register`, `pqboard/k4_p0`) in the tests. It enforces the
  28,800-block deadline window and answers `DeadlineWindow()`. It never rotates, so the epoch is always 0.
- Every preview result says so: the masthead states "Offline preview", each receipt carries "recorded, not
  measured", the transaction hash is a local SHA-256 digest, and the gas shown is the figure
  `docs/e2e-gnodev.md` records for that call (the run at `2709afd`), not a measurement.
- Preview-only conveniences, labelled in the page: crediting a vault deposit, setting pqconfig's admin to the
  visitor's identity, advancing 10 blocks after a board cooldown, and creating the council directly. With a
  chain configured, the council and admin walkthroughs use a separate `MockChain` (`walkthrough` in
  `src/chain/index.ts`), never the chain client; the visitor's key is first registered in it with a real
  signature.

## Live end-to-end tests

`pnpm e2e:live` (with `tools/dev-stack.sh` up) builds the site from `web/.env.local` into `web/dist-live`,
serves it with `vite preview` on 127.0.0.1:5289 (refusing to start if the port is taken), and runs
`web/e2e/live.test.mjs` with Playwright Chromium and `node --test`, serially, each test with a fresh browser
context and a fresh key registered through the relayer:

1. **Board**: generate, register, sign, post; the post appears marked as yours with the relayer's height; the
   realm's own Render page (queried by the test) has the row; the flow log shows window 28,800 and epoch 0; a
   second post right away is refused in simulation with the realm's cooldown message and the page names the
   height; the post is re-verified from the chain on the Verify plate (Valid, noble valid). No request leaves
   localhost.
2. **Notary**: a file set on the drop zone is hashed in the page (checked against Node's SHA-256), attested,
   and the lookup table shows the identity at the attestation's height; no request body contains the file's
   text.
3. **Tampered signature**: one byte of the signature in the page's `/v1/relay` request is flipped; the page
   shows "Refused by the realm … pqid: invalid signature for gno.land/r/slhgno/pqboard" with the simulated
   gas, and the relayer's balance and account sequence are unchanged.
4. **Payload mismatch**: the Digest query is rewritten so the real node answers for another text; the page
   shows "refused to sign: payload: realm returned "post|what the node says", expected "post|what I meant""
   and no request reaches the relayer.
5. **Identity and key mismatch**: the Digest query names the demo identity instead; the real node returns its
   message, and the page refuses on both the identity and the key field.
6. **Failures** (375 px, stubbed as above): 429, 429 budget, 413, relayer unreachable, node unreachable; each
   explained, no horizontal overflow, the gnokey command present where it helps.
7. **Council and admin**: the live read-only views show the demo council and pqconfig's admin; both
   walkthroughs run to the end (council passed, message set) with "recorded, not measured" receipts, nothing
   is sent to the relayer, and the chain's `pqconfig.Message()` is unchanged.

The vault's fund-and-withdraw flow runs live in `pnpm screenshots` (below), not in `e2e:live`.

`pnpm e2e:preview` needs no stack: it builds with `VITE_GNO_RPC_URL=` etc. in the environment (which wins over
`web/.env.local`; the bundle then contains no RPC URL) into `web/dist-preview`, serves it on 127.0.0.1:5290 and
runs `web/e2e/preview.test.mjs`: board, vault credit and withdraw, notary, council to passed, admin, all on the
simulator, with no request beyond the page's origin.

`pnpm screenshots` (stack up) builds the live site, runs register, post, attest, fund my identity, withdraw and
a live re-verify in Chromium at 1440, 390, 1024, 768 and 375 px, fails on horizontal overflow or an off-site
request, and saves 1440x900 and 390x844 shots. Names with `live` show chain data; `08/09-verify-*` and
`11-limits` are pure browser.

Results (tx hash, height, gas as the page showed them) go to `web/test-results/live-e2e.json`.

## Where a tampered signature breaks

A verifier learns only one thing from a bad signature: the final root does not equal PK.root. Nothing inside
SLH-DSA verification says which layer was wrong. So the site shows divergence two ways:

- **With a reference** (the Verify plate after loading a fixture or verifying a valid signature, then
  "Flip one bit"): both traces are computed and the first stage whose output differs is hatched in bark red;
  rings outside it are left unreached. A flip in R or in the message diverges at the digest, in a FORS tree
  at the core, in layer j's WOTS+ values or auth path at ring j+1. The tests run the repo's flip matrix
  (R, all 14 FORS trees, each of the 7 layers' first and last WOTS+ value and auth path) and check each lands
  where expected.
- **Without a reference** (a pasted invalid signature): the rings are drawn as computed but unconfirmed and
  only the bark is hatched. The page says this in the margin.

## Measured in this round

Playwright Chromium (headless, Apple Silicon), in the worker: one 128s signature 2.30–2.37 s at each of the
five widths of `pnpm screenshots`. Node 26 on the same machine (earlier round): keygen 148 ms, sign 1.04 s,
noble verify 2 ms. The trace (about 2,100 SHA-256 calls) runs on the main thread in a few milliseconds.

One `pnpm e2e:live` run (its first four tests) on a fresh `tools/dev-stack.sh` chain (2026-12-07, Gno v1.8.1), as the page showed
the relayer's response:

| call | height | gas used | relayer paid (ugnot) |
|---|---|---|---|
| `pqid.Register` (four fresh identities) | 40, 47, 54, 62 | 51,754,552; 51,161,915; 53,191,434; 52,675,634 | 1,515,200–1,518,200 |
| `pqboard.Post` | 43 | 55,576,285 | 1,697,200 |
| `pqnotary.Attest` | 50 | 58,224,681 | 2,309,700 |
| `pqboard.Post`, one signature byte flipped | refused in simulation | 49,740,682 (simulated) | 0; balance and sequence unchanged |

Gas is not constant across a session (not investigated; plausibly the realms' growing trees): in an earlier session on one chain, at height 716 after a few dozen
relayed calls, `Register` took 56,462,384 and `Post` 61,831,811.

## Keeping in step with the realms

The site follows pqid v3 (commit `9cdae7f`), signed council proposals (`4452f1c`) and role-named pqadmin
payloads (`9a7a42c`). If the message format, the context string or the ID derivation changes again, update
`src/lib/message.ts` (parser and `PQID_CONTEXT`), `src/lib/ids.ts` and `src/lib/encode.ts`, then run
`pnpm fixtures` and `pnpm test`: the fixture tests fail until all of them agree with `tools/fixturegen`. If a
Render page changes, re-capture `src/chain/testdata/*.md` from the dev stack (the readers' tests use them).

## Deploying to a static host

Not done; notes for whoever does it.

- Build with the target's values in the environment (they are compiled in): `VITE_GNO_RPC_URL`,
  `VITE_GNO_CHAIN_ID`, `VITE_RELAYER_URL`, the realm paths if the namespace is not `slhgno`, and optionally
  `VITE_DEMO_IDENTITY` / `VITE_DEMO_COUNCIL`. Leave `VITE_DEMO_FUNDER_URL` empty on a public network unless
  you run a funder with real abuse controls. `pnpm build` output is relative-path static files.
- **CORS**: add the site's exact origin (scheme, host, port; no trailing slash) to the relayer's
  `RELAYER_ALLOWED_ORIGINS`; `*` is refused. The RPC endpoint must also allow the origin (gnodev sends `*`;
  check your node or proxy). The demo funder has its own `FUNDER_ORIGINS`.
- The relayer should run with its default limits (or stricter) and `RELAYER_TRUST_PROXY=true` only behind
  your own proxy; see `docs/relayer.md`.
- The page makes no third-party requests (fonts are bundled), so a strict CSP works:
  `default-src 'self'; connect-src 'self' <rpc origin> <relayer origin>; worker-src 'self' blob:`
  (not tested on a host).

## Known gaps

- **Only the local stack was tested.** No public testnet, no static host, no TLS, no CSP in front.
- **Error paths**: 422 ran against the real relayer (tampered signature, cooldown). 429, 413 and the
  unreachable cases were rendered in the browser with stubbed responses; 502 and 504 are unit tests only; a
  really killed relayer and node were checked once by hand.
- **Re-verify** cannot check a post whose identity has rotated since (pqid keeps only the current key); the
  nonce fallback reads one board page.
- **Not built:** rotate and revoke in the UI; `txStatus` polling in the UI (the relayer waits for the block);
  128f keys; a live council or admin flow for visitors (by design, see above).
- **Key custody** is demo-grade: a passphrase-sealed record in IndexedDB (PBKDF2-SHA-256, 600,000 rounds,
  AES-256-GCM, public key and ID as additional data). The decrypted key stays in page memory while the tab
  is open.
- **Hero and margin numbers** are quoted from `docs/e2e-gnodev.md` (one gnodev run at `2709afd`), not measured
  by the site; the receipts in live mode are measured.
