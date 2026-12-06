# Showcase website (`web/`)

A static site that explains Sequoia and lets a visitor use it from a browser: generate an SLH-DSA key,
register it, post to the board without an account, use the vault, notary, council and admin realms, and
verify any SLH-DSA-SHA2-128s signature while watching where it passes or fails. Vite + React + TypeScript,
no server, no analytics, no third-party requests (fonts are self-hosted through `@fontsource`).

## Run, test, build

```sh
cd web
pnpm install
pnpm dev            # http://localhost:5288, offline preview unless VITE_GNO_RPC_URL is set
pnpm test           # vitest: trace, messages, mock flows, keystore, RPC client, README snippet
pnpm lint           # eslint + prettier --check
pnpm build          # static output in web/dist (relative paths, can be served from any directory)
pnpm screenshots    # after build: Playwright Chromium, writes web/screenshots/*.png at 1440x900 and 390x844
pnpm fixtures       # re-extract web/src/fixtures/realm-fixtures.json from r/*/fixtures_test.gno at git HEAD
```

`pnpm screenshots` starts `vite preview` on 127.0.0.1:5289, drives the board flow, the verify plate with a
valid and a tampered signature, and fails if the page requests anything that is not on localhost.

## Configure

Copy `web/.env.example` to `web/.env.local`. Variables are read at build time (`import.meta.env`).

| variable | meaning | default |
|---|---|---|
| `VITE_GNO_RPC_URL` | Gno RPC endpoint (JSON-RPC). Empty: offline preview. | empty |
| `VITE_GNO_CHAIN_ID` | chain ID the realms' messages must name | `dev` |
| `VITE_RELAYER_URL` | relayer base URL (`/v1/relay`, `/v1/config`, `/v1/health`) | empty |
| `VITE_REALM_PQID`, `_PQBOARD`, `_PQVAULT`, `_PQNOTARY`, `_PQCOUNCIL`, `_PQCONFIG` | realm paths | `gno.land/r/slhgno/...` |

## Structure

| path | what |
|---|---|
| `src/crypto/slhTrace.ts` | step-by-step SLH-DSA-SHA2-128s verifier, a line-for-line port of `p/slhdsa`; returns every intermediate value |
| `src/crypto/stages.ts`, `src/components/CrossSection.tsx`, `TraceLegend.tsx` | the cross-section diagram and its text equivalent, drawn from a trace |
| `src/crypto/slh.ts`, `signer.worker.ts`, `signer.ts` | `@noble/post-quantum` keygen and signing, in a Web Worker |
| `src/crypto/keystore.ts` | passphrase-sealed keys in IndexedDB; export and import as a file |
| `src/lib/message.ts` | decodes the pqid message and checks every field against the request (as `tools/pqsign` does) |
| `src/chain/types.ts` | `ChainClient`: `render`, `eval`, `relay`, `txStatus`, `height` |
| `src/chain/mock.ts` | `MockChain`, the offline preview |
| `src/chain/rpc.ts`, `src/chain/relayer.ts` | `RpcChain` (abci_query `vm/qrender`, `vm/qeval`, `status`, `tx`) and the relayer HTTP client |
| `src/flows/signedCall.ts` | one signed call: Digest helper via `eval` → decode → check → sign → relay; the call specs for every plate |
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
- **The message checks.** The site never builds the pqid message. It asks the realm's Digest helper with
  `vm/qeval`, decodes the bytes (pqid v3: `lp(chain) lp(pqid) lp(action) lp(caller) lp(ID) u64(epoch)
  SHA-256(current pk) u64(nonce) u64(deadline) lp(payload)`) and refuses to sign unless chain, pqid path,
  action, caller realm, identity, the key (SHA-256 of the key about to sign), deadline and the exact payload
  are what the user asked for. Nonce and epoch are the only fields taken unchecked. Tests show that a node
  that lies about the payload, or names another key, gets no signature.

Preview only (no `VITE_GNO_RPC_URL`):

- `MockChain` simulates the realms in memory: identities, per-realm nonces, deadlines, the board cooldown,
  vault balances, notary records, councils and the pqconfig admin. It really verifies each signature with
  noble against the message it encodes itself. That encoder is the only one in the site and it is pinned
  byte for byte to `fixturegen`'s messages (`pqboard/k4_register`, `pqboard/k4_p0`) in the tests. It
  enforces pqid's 28,800-block deadline window. It never rotates, so the epoch is always 0.
- Every preview result says so: the masthead states "Offline preview", each receipt carries "recorded, not
  measured", the transaction hash is a local SHA-256 digest, and the gas shown is the figure
  `docs/e2e-gnodev.md` records for that call, not a measurement.
- Preview-only conveniences, labelled in the page: crediting a vault deposit (Deposit needs `-send`
  coins, which a relayed call cannot carry), setting pqconfig's admin to the visitor's identity (on chain it
  is set once by the deployer's `Init`), advancing 10 blocks after a board cooldown, and creating the
  council and proposal directly.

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

Playwright Chromium (headless, Apple Silicon), in the worker: keygen about 310 ms, one 128s signature about
2.3 s. Node 26 on the same machine: keygen 148 ms, sign 1.04 s, noble verify 2 ms. The trace (about 2,100
SHA-256 calls) runs on the main thread in a few milliseconds.

## Keeping in step with the realms

The site follows pqid v3 (commit `9cdae7f`), signed council proposals (`4452f1c`) and role-named pqadmin
payloads (`9a7a42c`). If the message format, the context string or the ID derivation
changes again, update `src/lib/message.ts` (parser and `PQID_CONTEXT`), `src/lib/ids.ts`, the encoder in
`src/chain/mock.ts`, then run `pnpm fixtures` and `pnpm test`: the fixture tests fail until all of them agree
with `tools/fixturegen`.

## Known gaps

- **`RpcChain` has not been run against a node.** This round did not start gnodev or gnoland (another agent
  was using the ports). It is tested against stubbed JSON-RPC and relayer responses that follow
  `relayer/server.go` and `relayer/queue.go` (`{txHash, height, gasUsed, broadcast, error, ugnotSpent}`;
  HTTP 422 with `error` for a call the realm refused), as documented in `docs/relayer.md`. The qeval data
  format (`<realm>.<expr>`) and the result format (`("…" string)`) follow `tools/pqsign`.
- **The relayer's default allowlist** has `pqid.Register/Rotate/Revoke`, `pqboard.Post`,
  `pqnotary.Attest`, `pqvault.Withdraw` and `pqcouncil.Propose/Approve`. Against a chain, the Council plate
  cannot create a council (`NewCouncil` is an account call), and its live propose and approve forms are not
  built this round. `Propose` is signed since commit `4452f1c` and counts as the proposer's approval; the
  preview follows that. The Admin plate is code only on a chain (`pqconfig` calls are not allowlisted, and
  its first admin is set by the deployer's `Init`).
- **Not built yet:** rotate and revoke in the UI; reading vault, notary and council state from Render pages
  on a chain (the preview reads them from MockChain); `txStatus` polling in the UI; 128f keys.
- **Relayer responses** follow `docs/relayer.md` and are read in one file, `src/chain/relayer.ts`. A 422
  is shown with where it happened (refused in simulation, or failed in a block with the gas paid).
  `txHash` is base64, as gnokey prints it; `txStatus` passes it to the RPC `tx` method unchanged.
- **CORS:** the relayer's default `RELAYER_ALLOWED_ORIGINS` is `http://localhost:5173,http://localhost:3000`.
  This site's dev server is on 5288 and `vite preview` on 5289, so add those origins to the relayer, or
  run the site on an allowed origin.
- **Key custody** is demo-grade: a passphrase-sealed record in IndexedDB (PBKDF2-SHA-256, 600,000 rounds,
  AES-256-GCM, public key and ID as additional data). The decrypted key stays in page memory while the tab
  is open.
- **Hero numbers** are quoted from `README.md` and `docs/e2e-gnodev.md` (one gnodev run, Gno v1.8.1), not
  measured by the site.
