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
  its environment, simulation on, its budget in `.scratch/dev-stack/relayer-budget.json`, the default
  proof of work (21 bits; `DEV_STACK_POW_BITS` overrides it for both services), and dev rate limits (per IP
  burst 20, then 30 a minute) so a local test run is not refused by its own limit. The relayer allows no
  browser origin by default; the script sets `RELAYER_ALLOWED_ORIGINS` = `http://localhost:5288`,
  `http://127.0.0.1:5288`, `http://localhost:5289`, `http://127.0.0.1:5289` (exact matches, so both host
  spellings are listed).
- **The demo funder** (`relayer/cmd/funder`, Go) on 127.0.0.1:8091 with its own throwaway key (`funder`),
  the same origins, a state file in the scratch directory, 50 identities in total and per day: see Vault
  below.

The RPC endpoint itself answers CORS with `Access-Control-Allow-Origin: *` (gnodev v1.8.1), so the browser
reads the node directly.

## Configure

`tools/dev-stack.sh` writes `web/.env.local`; for another chain copy `web/.env.example` (or, after
`tools/deploy.sh`, generate it from `deployments/<chain-id>.json`: [deploy.md](deploy.md#the-website)).
Variables are read at build time (`import.meta.env`), and the same values build the page's
Content-Security-Policy (below). `VITE_BASE=/` builds absolute asset paths for a host with an SPA
fallback; the default `./` opens from any directory.

| variable                                                                          | meaning                                                                      | default                 |
| --------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ----------------------- |
| `VITE_GNO_RPC_URL`                                                                | Gno RPC endpoint (JSON-RPC). Empty: offline preview.                         | empty                   |
| `VITE_GNO_CHAIN_ID`                                                               | chain ID the realms' messages must name                                      | `dev`                   |
| `VITE_RELAYER_URL`                                                                | relayer base URL (`/v1/relay`, `/v1/config`, `/v1/health`)                   | empty                   |
| `VITE_DEMO_FUNDER_URL`                                                            | demo funder base URL (`/v1/fund`); empty hides the "fund my identity" button | empty                   |
| `VITE_DEMO_IDENTITY`                                                              | a pre-funded identity shown read-only on the Vault plate                     | empty                   |
| `VITE_DEMO_COUNCIL`                                                               | council number shown read-only on the Council plate                          | empty                   |
| `VITE_REALM_PQID`, `_PQBOARD`, `_PQVAULT`, `_PQNOTARY`, `_PQCOUNCIL`, `_PQCONFIG` | realm paths                                                                  | `gno.land/r/slhgno/...` |

## Structure

| path                                                                         | what                                                                                                                                                                                  |
| ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/crypto/slhTrace.ts`                                                     | step-by-step SLH-DSA-SHA2-128s verifier, a line-for-line port of `p/slhdsa`; returns every intermediate value                                                                         |
| `src/crypto/stages.ts`, `src/components/CrossSection.tsx`, `TraceLegend.tsx` | the cross-section diagram and its text equivalent, drawn from a trace                                                                                                                 |
| `src/crypto/slh.ts`, `signer.worker.ts`, `signer.ts`                         | `@noble/post-quantum` keygen and signing, and proof-of-work searches (`src/lib/pow.ts`), in a Web Worker                                                                              |
| `src/crypto/keystore.ts`                                                     | passphrase-sealed keys in IndexedDB; export and import as a file                                                                                                                      |
| `src/lib/message.ts`                                                         | decodes the pqid message and checks every field and the deadline window against the request (as `tools/pqsign` does)                                                                  |
| `src/lib/encode.ts`                                                          | the pqid v3 encoder, used only by the offline simulator (re-verifying a live post uses the realm's `PostMessage`); pinned to `fixturegen`                                             |
| `src/lib/render.ts`                                                          | readers for the realms' Render pages (tables, escaped cells, `[ShortID](…:<ID>)` links); tested on pages captured from gnodev (`src/chain/testdata/`)                                 |
| `src/lib/tx.ts`                                                              | reads `MsgCall`s from a block's raw transaction (protobuf wire format)                                                                                                                |
| `src/lib/gnokey.ts`                                                          | the "submit it yourself" `gnokey maketx call` text for a failed relay                                                                                                                 |
| `src/chain/types.ts`                                                         | `ChainClient`: `render`, `eval`, `relay`, `txStatus`, `height`, `blockTxs`; `RelayError`, `NodeDownError`                                                                             |
| `src/chain/mock.ts`                                                          | `MockChain`, the offline preview and the walkthrough simulator                                                                                                                        |
| `src/chain/rpc.ts`, `src/chain/relayer.ts`                                   | `RpcChain` (abci_query `vm/qrender`, `vm/qeval`, `status`, `tx`, `block`) and the relayer HTTP client (`/v1/relay`, `/v1/health`)                                                     |
| `src/flows/signedCall.ts`                                                    | one signed call: Digest helper via `eval` → decode → check (with `DeadlineWindow()`) → registry cross-check → sign → proof of work (Register) → relay; the call specs for every plate |
| `src/flows/quickRun.ts`                                                      | the Board quick run's steps: which call to start or wait for, bound to the run's identity                                                                                             |
| `src/state/identity.tsx`, `src/state/regStatus.ts`                           | the visitor's key and its registry status (read, failed with a reason, or known)                                                                                                      |
| `src/lib/jump.ts`                                                            | the plate jump and its hold                                                                                                                                                           |
| `src/flows/reverify.ts`                                                      | re-verify a board post: `pqboard.PostMessage(n)`, `pqid.KeyAt`, the signature from its block                                                                                          |
| `src/components/LiveStatus.tsx`                                              | the masthead status line (chain, height, relayer budget)                                                                                                                              |
| `e2e/live.test.mjs`, `scripts/e2e-live.mjs`, `scripts/serve.mjs`             | live Playwright tests, their runner, and a `vite preview` wrapper that cannot leak a server                                                                                           |
| `src/content/snippet.ts`                                                     | the "Use it in your realm" snippet; a test requires it to appear verbatim in `README.md`                                                                                              |
| `src/sections/*`                                                             | the ten plates                                                                                                                                                                        |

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
  `pqid.DeadlineWindow()`, which it reads from the realm once. Then it compares the epoch, nonce and key
  with the registry's read functions (`EpochOf`, `RealmNonceOf`, `KeyOf`; for a registration epoch 0, nonce
  0 and `Status` = `none`), as `tools/pqsign` does: a node whose Digest helper returns a future nonce is
  refused. It is the same node, so a node that lies everywhere is not caught; the short deadline (below)
  bounds what such a signature can do. The flow log shows epoch, key ID, nonce, deadline, height and window,
  and for a registration the key being bound in full (parameter set, base64 public key, SHA-256). Unit
  tests cover a node that lies about the payload, names another key, returns a future nonce or another
  epoch, or serves a register message for an existing identity, and both window bounds. A live e2e test
  rewrites the Digest query so the real node returns valid bytes for a different text: the page refuses and
  nothing reaches the relayer.
- **Deadlines are short.** The site signs with a deadline 40 blocks after the node's height (about two
  minutes at 3 s per block, 80 s on the 2 s dev stack; `TTL` in `src/flows/signedCall.ts`), against
  pqsign's 100. That is enough to sign (about 2.5 s), solve a proof of work and submit, or to copy the
  gnokey command and send it yourself, and it bounds how long a signature obtained through a lying node, or
  held back by a relayer, stays usable.
- **Proof of work.** `Register` through the relayer, and the demo funder, need a proof of work (see
  [relayer.md](relayer.md#proof-of-work-for-register)). The page asks for the challenge, solves it in the
  worker after signing, and shows honest progress: the difficulty, the average number of hashes it takes,
  hashes tried, the rate and the time, no percentage (a search can take much more or less than average).
- **IDs.** Dense lists (the board, notary lookups, the Verify picker) abbreviate IDs to 13 + 6 characters,
  as `pqid.ShortID` does, with the full ID on hover and in the copy button. Where value or authority is at
  stake the full ID is printed: the vault (demo identity and yours), council members, pqconfig's admin,
  pending admin and deployer, and the walkthroughs' participants.

### Live, per plate (chain configured)

| plate       | mode                         | what runs                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ----------- | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| masthead    | live                         | one status line: chain ID, height (polled every 5 s), the relayer's remaining daily gas and ugnot budget from `/v1/health`; "node not answering", "relayer offline" or a chain-ID mismatch instead when that happens                                                                                                                                                                                                                                                  |
| III Board   | live                         | generate a key, `pqid.Register` (the relayer's proof of work first, with elapsed and expected time and a Cancel button; only then the bytes to sign, so the 40-block deadline covers signing and submitting only) and `pqboard.Post` through the relayer; the receipt shows the relayer's tx hash (base64, as gnokey prints it), height, the gas the node reported and what the relayer paid; the list is read back from `pqboard`'s `Render` and your post is marked |
| IV Vault    | live                         | the demo identity's balance read-only (the visitor does not hold its key, which is the point); "Fund my identity (testnet demo)" solves the funder's proof of work in the worker (progress, elapsed and expected time, Cancel) and asks the demo funder for one 1,000,000 ugnot `Deposit` to the visitor's own identity, once ever; then a signed `Withdraw` through the relayer. Without a funder URL the plate shows the gnokey `Deposit` command instead           |
| V Notary    | live                         | a dropped or chosen file is hashed in the page with WebCrypto (the file is never uploaded; the e2e test checks no request carries its content); `Attest` through the relayer; "Look up this hash" reads `pqnotary`'s `hash/<hex>` page, with or without a key                                                                                                                                                                                                         |
| VI Council  | read-only + walkthrough      | the demo council's members, confirmation and proposals from `pqcouncil`'s `council/<n>` page; the 2-of-2 walkthrough (you and a second browser key) runs on an in-page simulator and is labelled "simulated in this page, not on the chain"                                                                                                                                                                                                                           |
| VII Admin   | read-only + walkthrough      | `pqconfig.Admin()`, `Message()`, `Deployer()`; the `SetMessage` walkthrough runs on the simulator, labelled the same way                                                                                                                                                                                                                                                                                                                                              |
| VIII Verify | browser, plus live re-verify | unchanged; plus "Re-verify from the chain" for any post on the board (below)                                                                                                                                                                                                                                                                                                                                                                                          |

**Why the vault uses a separate funder.** A deposit must carry coins, and the relayer never attaches coins
(`Send` is always empty; `pqvault.Deposit` is deliberately not on its allowlist). Changing that would be a
change to the relayer's security model, so the stack runs the demo funder (`relayer/cmd/funder`, Go; it
replaced the Node script of the previous round): a single-purpose service with its own throwaway key that
can only call `pqvault.Deposit(<id>)` with a fixed amount, once per `pq1` identity ever (kept in a state file
written before each deposit), within a total and a daily cap, after a proof of work bound to the identity,
with rate limits and CORS for the listed origins only. See [relayer.md](relayer.md#demo-funder). Identities
are free to register, so on a public network its caps are the real bound on what it gives away.

**Why council and admin are read-only.** Approving needs a member's key and changing pqconfig needs the
admin's key; a visitor holds neither, and handing one out would make the demo meaningless. `NewCouncil` is an
unsigned account call the relayer does not make (anyone could spam it on the relayer's money), and
`r/pqconfig` is not on the allowlist. So the plates show the chain's real state and run the calls on the
simulator, with every simulated result labelled.

**Re-verifying a live post.** `pqboard` stores, with each post, the nonce, epoch and key ID that pqid
verified and the deadline (not the 7,856-byte signature). The page asks the realm for the signed bytes,
`pqboard.PostMessage(n)` (n is the post column of the board page), which pqid rebuilds from those fields
(`AuthorizedMessage`); takes the key from `pqid.KeyAt(id, epoch)`, every key the identity has held, so this
works after a rotation; and takes the signature and the exact text from the post's transaction (RPC
`block`, decoded by `src/lib/tx.ts`). It encodes nothing itself. Before verifying, it checks that the
rebuilt message names this chain, registry, the board, this identity, this text and the transaction's
deadline, and the key the board row shows; then it verifies through the trace and noble. A unit test does
the same offline with the board page, `PostMessage(0)`, `KeyAt` and the transaction captured from the dev
stack, and refuses a row whose key ID or text does not match. (`src/lib/encode.ts` remains, used only by
the offline simulator, and is still pinned to `fixturegen`.)

### Errors

Every relayer outcome documented in `docs/relayer.md` is mapped in `src/chain/relayer.ts` to a `RelayError`
that keeps the signed call:

- **422 in simulation**: "refused by the realm", the realm's panic message, the simulated gas and "nothing
  was submitted and no gas was paid" (live e2e: a tampered signature).
- **Board cooldown**: before signing a post (by hand or in the quick run) the page reads
  `pqboard.NextPostAt(id)` and the height, and refuses a post inside the 10-block cooldown itself, with the
  realm's message, the height the identity may post again at, and "nothing was signed or sent". The realm
  refuses while `runtime.ChainHeight() < NextPostAt`; the page compares the height the node reports, which
  is also the height the relayer's simulation runs at, so it never lets through a post that simulation
  refuses (it refuses one block earlier than the realm would in a block).
- **422 in a block**: the height and the gas the relayer paid.
- **429** rate limit (with `retryAfterSeconds`), **429** daily budget spent, **429** queue full, **413**,
  **502**, **504**, and a relayer that does not answer: what happened, and a "Submit the same signed call
  yourself" panel with the exact `gnokey maketx call … -args <signature>` command and a copy button. The
  signature stays valid from any account until its deadline. Not offered for refusals the realm would repeat.
- **Node down**: RPC network or HTTP errors, and a request not answered within 15 s, become `NodeDownError`;
  nothing is signed, and the status line says the node is not answering.
- **Registry status of an unlocked or imported key**: read with `pqid.Status` (failed after 20 s at most). A
  read that fails is shown as "could not read the registry (reason)" with a Try again button, never as "not
  registered yet"; Register waits for an answer and says so, and the quick run stops with the reason. If a
  Register is refused (for instance because a stale read said "none" and the identity exists), the page reads
  the status again and shows the key registered if the registry says it is.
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
  `docs/e2e-gnodev.md` records for that call (the run at `7bc29ea`), not a measurement.
- Preview-only conveniences, labelled in the page: crediting a vault deposit, setting pqconfig's admin to the
  visitor's identity, advancing 10 blocks after a board cooldown, and creating the council directly. With a
  chain configured, the council and admin walkthroughs use a separate `MockChain` (`walkthrough` in
  `src/chain/index.ts`), never the chain client; the visitor's key is first registered in it with a real
  signature.
- Test hooks: a bundle built with `VITE_E2E_HOOKS=1` (only `pnpm e2e:preview` sets it) has
  `window.sequoiaTest`, which lists the simulator's relayed calls by function name (no arguments) and arms
  one-shot faults: a failed or stale `eval`, a relay held until released. Any other build has none of it.

## Live end-to-end tests

`pnpm e2e:live` (with `tools/dev-stack.sh` up) builds the site from `web/.env.local` into `web/dist-live`,
serves it with `vite preview` on 127.0.0.1:5289 (refusing to start if the port is taken), and runs
`web/e2e/live.test.mjs` with Playwright Chromium and `node --test`, serially, each test with a fresh browser
context and a fresh key registered through the relayer:

Every test registers a fresh key through the relayer, so each one also checks that the registration's flow
log shows the key being bound (the same base64 key as the key panel), that the proof of work was solved
(its time is recorded) and listed first. The board test also checks the order of the requests: the
relayer's challenge before the `DigestRegister` query, that before the relay, and the signature's deadline
40 or more blocks above a height read when the challenge was asked for (41 in the run below). Any
Content-Security-Policy violation in any test's console fails the run.

1. **Board**: generate, register, sign, post; the post appears marked as yours with the relayer's height; the
   realm's own Render page (queried by the test) has the row with the 13+6 abbreviation; the flow log shows
   window 28,800 and epoch 0; a second post right away is refused by the page before signing (nothing
   reaches the relayer), with the realm's cooldown message, and the page names the height; the post is
   re-verified from the chain on the Verify plate (Valid, noble valid) through `PostMessage` and `KeyAt`. No
   request leaves localhost.
2. **Vault**: the plate names the visitor's identity in full; "Fund my identity" solves the funder's proof of
   work and the deposit lands (`BalanceOf` = 1,000,000, read from the node by the test); asked again
   directly, the funder answers 409; a signed withdrawal of 250,000 through the relayer leaves 750,000 and
   the recipient's bank balance changes.
3. **Notary**: a file set on the drop zone is hashed in the page (checked against Node's SHA-256), attested,
   and the lookup table shows the identity at the attestation's height; no request body contains the file's
   text.
4. **Tampered signature**: one byte of the signature in the page's `/v1/relay` request is flipped; the page
   shows "Refused by the realm … pqid: invalid signature for gno.land/r/slhgno/pqboard" with the simulated
   gas, and the relayer's balance and account sequence are unchanged.
5. **Payload mismatch**: the Digest query is rewritten so the real node answers for another text; the page
   shows "refused to sign: payload: realm returned "post|what the node says", expected "post|what I meant""
   and no request reaches the relayer.
6. **Identity and key mismatch**: the Digest query names the demo identity instead; the real node returns its
   message, and the page refuses on both the identity and the key field.
7. **Failures** (375 px, stubbed as above): 429, 429 budget, 413, relayer unreachable, node unreachable; each
   explained, no horizontal overflow, the gnokey command present where it helps.
8. **Council and admin**: the live read-only views show the demo council and pqconfig's admin; both
   walkthroughs run to the end (council passed, message set) with "recorded, not measured" receipts, nothing
   is sent to the relayer, and the chain's `pqconfig.Message()` is unchanged.
9. **Proof-of-work limits**: the relayer's challenge answer is rewritten to 255 bits: the page refuses at
   once ("refuses anything outside 1-40 bits"); rewritten to 34 bits, the progress line shows elapsed and
   expected time, Cancel stops it ("Proof of work cancelled. Nothing was signed or sent."), no Digest query
   and no relay was made, and a normal registration then goes through on a fresh worker.

`pnpm e2e:preview` needs no stack: it builds with `VITE_GNO_RPC_URL=` etc. in the environment (which wins over
`web/.env.local`; the bundle then contains no RPC URL) into `web/dist-preview`, serves it on 127.0.0.1:5290 and
runs `web/e2e/preview.test.mjs`: board, vault credit and withdraw, notary, council to passed, admin, all on the
simulator, with no request beyond the page's origin, the CSP `<meta>` present with `connect-src 'self'`, no
CSP violation, and the layout shift on load measured. It also runs the quick run (the hero's button, double
clicked: exactly one Register and one Post, counted in the simulator; a second run is refused on the cooldown
before signing; started from the keyboard, the button keeps focus and is `aria-disabled` while it runs),
forgets or replaces the key while Register is being signed (the run stops; nothing is posted, and the new key
is not registered unasked), replaces the key while the old key's Register is held at the relay and runs again
at once (the new run waits for the old Register, then registers its own key and posts once: Register,
Register, Post), fails the registry read after unlocking a saved key (the failure, the retry and a stopped
quick run are shown; a stale "none" read followed by a refused Register ends with the key shown registered),
and jumps with the plate index at 390 and 1280 px (the plate lands 51 px from the top and is marked, a short
plate at the end of the page too; a change above the plate is undone while the hold lasts, including after
the browser's scroll anchoring has scrolled the window 600 ms after the click, and no longer once focus has
moved elsewhere; a modifier click does not scroll the page).

**The plate jump** (`src/lib/jump.ts`) holds the plate jumped to for up to 4 s: it is placed again only when
its own position in the document moves (content above it changed height), not when content inside or below
it grows. Only reader input (wheel, touch, a key, a pointer press) or focus moving outside the plate and the
plate index ends the hold early; a scroll event alone does not, since scroll anchoring also scrolls the window.
When the hold runs out, every listener is released and the plate index keeps its mark until the reader next
scrolls.

**The quick run** ("Do all three for me" on the Board plate, and the hero's button) is bound to the identity
it is for: if that key is forgotten, replaced or unlocked over while it runs, it stops and says so, and a
result for the old key never marks the new one registered. Board has one Register and one Post call: a run
adopts one already in flight only if it is for the run's own key, and otherwise waits for it to end and then
starts its own. It waits for the registry status of an unlocked or imported key before registering it, and
says so; if that read failed, it stops and says why. With a registered key the button reads "Post again".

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

Playwright Chromium (headless, Apple Silicon), in the worker: one 128s signature 2.31–2.42 s at each of the
five widths of `pnpm screenshots`. The trace (about 2,100 SHA-256 calls) runs on the main thread in a few
milliseconds.

**Proof of work in the browser** (21 bits, the default; `pnpm e2e:live`, two runs on the dev stack, each
search recorded from the page's progress line): the worker does about 450,000-470,000 SHA-256 a second
(9 searches in the final run: 452,000 a second over all of them). Times of the 9 searches in the final run:
0.1, 0.3, 1.3, 1.4, 2.6, 8.5, 10.4, 12.7, 14.8 s (median 2.6 s, mean 5.8 s); in the run before: 0.2, 0.7,
1.3, 1.4, 1.9, 4.8, 9.3, 9.8, 16.3 s (median 1.9 s, mean 5.1 s). The expected mean is 2^21 / 452,000 = 4.6 s;
a single search is geometric, so one in ten takes more than about 2.3 times the mean. At 20 bits (the first
run of this round) the same worker measured about 460,000 a second, an expected mean of 2.3 s, at the low end
of the 2-5 s aimed for, with a median of 1.6 s; 21 bits doubles the expected work for an expected mean of
4.6 s and a median near 3 s.

One `pnpm e2e:live` run on a fresh `tools/dev-stack.sh` chain at `7bc29ea` (2026-12-07, Gno v1.8.1), as the
page showed the relayer's or the funder's response:

| call                                                                | height                          | gas used                                                                                       | relayer paid (ugnot)              |
| ------------------------------------------------------------------- | ------------------------------- | ---------------------------------------------------------------------------------------------- | --------------------------------- |
| `pqid.Register` (eight fresh identities, each with a proof of work) | 36, 45, 58, 65, 79, 87, 91, 102 | 51,810,788; 52,639,592; 52,406,569; 53,037,472; 51,946,674; 51,976,129; 52,629,575; 53,576,961 | 1,469,100–1,473,300               |
| `pqboard.Post`                                                      | 39                              | 54,580,539                                                                                     | 1,652,400                         |
| `pqvault.Deposit` by the demo funder (its own account)              | 47                              | 7,838,556                                                                                      | -                                 |
| `pqvault.Withdraw`                                                  | 50                              | 57,007,238                                                                                     | 1,156,600                         |
| `pqnotary.Attest`                                                   | 61                              | 58,224,697                                                                                     | 2,266,100                         |
| `pqboard.Post`, one signature byte flipped                          | refused in simulation           | 50,393,644 (simulated)                                                                         | 0; balance and sequence unchanged |

**Gas across a session.** An earlier session saw `Register` rise from about 51 M to 56.5 M. Measured with
`tools/gas-growth.sh` ([e2e-gnodev.md](e2e-gnodev.md#gas-growth)): pqid's activity log was a slice rewritten
on every call, up to 4.6 M more by 30 calls (measured on the `Attest` probe) (fixed: a ring written in place), and the rest is AVL depth,
about 0.5 M more per doubling of identities.

## Keeping in step with the realms

The site follows pqid v3 (commit `9cdae7f`), signed council proposals (`4452f1c`), role-named pqadmin
payloads (`9a7a42c`), and the third review's offer sequence numbers, `Authorize` returning the epoch,
`PostMessage`/`KeyAt`, the 13+6 `ShortID` and the relayer's proof of work. If the message format, the context string or the ID derivation changes again, update
`src/lib/message.ts` (parser and `PQID_CONTEXT`), `src/lib/ids.ts` and `src/lib/encode.ts`, then run
`pnpm fixtures` and `pnpm test`: the fixture tests fail until all of them agree with `tools/fixturegen`. If a
Render page changes, re-capture `src/chain/testdata/*.md` from the dev stack (the readers' tests use them).

## Deploying to a static host

Not deployed. Commands for Onyx and Vercel: [deploy.md](deploy.md#the-website). What the build does:

- **Content-Security-Policy**, as a `<meta>` written into `index.html` at build time from the `VITE_*`
  values (`web/build/csp.ts`), so any static host serves it and it cannot drift from the configuration:
  `default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; font-src 'self'; img-src
'self' data:; connect-src 'self' <RPC origin> <relayer origin> <funder origin>; manifest-src 'self';
base-uri 'none'; form-action 'none'`. No `unsafe-inline`, `unsafe-eval` or `wasm-unsafe-eval`: the build
  has no inline script or style element, React sets styles through the CSSOM, the signer and the proof of
  work are plain JavaScript in a same-origin worker, and assets are never inlined as `data:` (Vite's default
  inlined the small fonts, which the e2e run caught as violations; `assetsInlineLimit: 0`). The offline
  preview's `connect-src` is `'self'` only. `img-src data:` is for the inline SVG favicon.
- **`web/vercel.json`**: build with `VITE_BASE=/`, an SPA fallback to `index.html` (everything but
  `assets/`), immutable caching of `assets/`, and the headers a `<meta>` cannot set: `frame-ancestors 'none'`,
  `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy`,
  `Permissions-Policy`, HSTS. `vite preview` sends the same headers (read from `vercel.json`), so
  `pnpm e2e:preview` and `pnpm e2e:live` run under the real policy; both fail on any CSP violation in the
  console.
- **No source maps** (`build.sourcemap: false`; no `.map` file and no `sourceMappingURL` in `dist/`). Nothing
  secret is built in: only `VITE_*` values, which are public by design (endpoints, realm paths, a demo ID).
- **CORS**: the relayer and the funder allow no browser origin by default. Add the site's exact origin to
  `RELAYER_ALLOWED_ORIGINS` and `FUNDER_ALLOWED_ORIGINS`; `*` is refused. The RPC node must also allow the
  origin (gnodev sends `*`; not checked for Onyx).

Measured on the production build (`VITE_BASE=/`, Onyx-style values): JavaScript 431.7 KB (172.3 KB gzip)
in one chunk, CSS 31.5 KB (7.1 KB gzip), the signing worker 23.0 KB; fonts self-hosted, 19 `woff2` files
(and `woff` fallbacks), loaded from the page's own origin (the e2e runs check that no request leaves it);
`dist/` 1.0 MB in all. Cumulative layout shift on load, measured by a `layout-shift` observer in
`pnpm e2e:preview` (1280×900, after `document.fonts.ready`): 0.0048. No Lighthouse run.

## Known gaps

- **Only the local stack was tested.** No public testnet, no static host, no TLS. The CSP is enforced in
  the e2e runs (as a `<meta>` plus `vite preview` sending `vercel.json`'s headers), not on Vercel.
- **Error paths**: 422 ran against the real relayer (tampered signature; the cooldown too, before the page
  began checking it before signing). 429, 413 and the unreachable cases were rendered in the browser with
  stubbed responses; 502 and 504 are unit tests only; a really killed relayer and node were checked once by
  hand.
- **Re-verify after a rotation** works through `pqid.KeyAt` (shown on chain in the gnodev e2e, step 16b);
  the website's own live test re-verifies a post by an identity that never rotated (the site has no rotate
  flow).
- **Not built:** rotate and revoke in the UI (so the site signs no rotation; it does sign registrations, and
  shows the key they bind); `txStatus` polling in the UI (the relayer waits for the block); 128f keys; a live
  council or admin flow for visitors (by design, see above).
- **Key custody** is demo-grade: a passphrase-sealed record in IndexedDB (PBKDF2-SHA-256, 600,000 rounds,
  AES-256-GCM, public key and ID as additional data). The decrypted key stays in page memory while the tab
  is open.
- **Hero and margin numbers** are quoted from `docs/e2e-gnodev.md` (one gnodev run at `7bc29ea`), not measured
  by the site; the receipts in live mode are measured.
