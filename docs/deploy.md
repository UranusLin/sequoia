# Deploying Sequoia

**Deployed to Onyx on 2026-12-07** (record: `deployments/onyx-1.json`; cost about 31 GNOT). The measurements
below were made before that, against local plain `gnoland`
nodes (Gno v1.8.1, the tree in `~/.gno/src`): one with the default policy and one whose genesis parks new
packages for an approver, as the public testnet does. The Onyx figures are estimates computed from those runs.

## What gets deployed

`tools/deploy.sh` deploys, in dependency order, from an existing gnokey key:

| package | imports | source without tests |
|---|---|---|
| `p/<addr>/slhdsa` | - | 19,688 bytes |
| `p/<addr>/pqadmin` | - | 8,960 |
| `r/<addr>/pqid` | slhdsa, `p/nt/avl/v0`, `p/nt/avl/pager/v0` | 38,709 |
| `r/<addr>/pqvault`, `pqnotary`, `pqboard` | pqid, `p/nt/avl/...`, `p/nt/markdown/sanitize/v0` | 11,694; 7,161; 5,751 |
| `r/<addr>/pqconfig` | pqid, pqadmin | 7,587 |
| `r/<addr>/pqcouncil` | pqid, `p/nt/avl/...` | 14,956 |

`<addr>` is the deployer's own address. A Gno.land account may always publish under
`gno.land/{p,r}/<its address>/...` with no registration (`~/.gno/src/docs/resources/gno-packages.md`,
"Namespaces"; `r/sys/names`' verifier accepts a namespace equal to the signing address). The script exports
the committed tree into a temporary directory outside the repository, runs `tools/rename-ns.sh <addr>`
there (so `gno.land/r/slhgno/pqid` becomes `gno.land/r/g1.../pqid` everywhere, including the realm paths
inside signed messages), drops `*_test.gno` (the bulk SLH-DSA vectors are test files; `conformance/` is
never deployed) and refuses any package within 50 KB of the 1,000,000-byte transaction limit. The largest
is 38,709 bytes. The `p/nt/...` imports are in Onyx's genesis package set
(`misc/deployments/onyx.gno.land/gen-genesis.sh`, resolved with `gno tool deplist` in the local tree);
the script checks they are live on the target before it sends anything.

Then the demo state: two demo identities (SLH-DSA keys made by `pqsign keygen`, kept in the state
directory, never in the repository), registered from the deployer's account; `r/pqconfig.Init(<identity A>)`,
which only the deploying account may call, once; and a 2-of-2 demo council of A and B. The result goes to
`deployments/<chain-id>.json`: package paths, transaction hashes, heights, gas used, fees, storage, the
demo identities and the council number.

## Package approval on the public testnet

Onyx runs with `code_submission_policy = inert` and one package approver, the `gpao` oracle
(`misc/deployments/onyx.gno.land/README.md`, `gen-genesis.sh`). An `addpkg` there succeeds but only
*parks* the package: nothing is type-checked or run, and the transaction is charged 1,250 gas per source
byte (`preprocess_gas_per_byte`). The approver later sends `MsgEnablePackage`; only then does `init()` run
and the creator (the deployer, not the approver) pay the storage deposit, up to the `-max-deposit` given at
submission (`gno.land/pkg/sdk/vm/keeper_inert.go`). A package is usable only once it is enabled, and an
importer is enabled only after its imports.

How the script detects it: `gnokey query vm/qpkgmeta_json -data <path>` returns
`{"status": "live" | "inert" | "absent", "reason": ..., "pending": ...}`. After each `addpkg` it polls every
5 s; while the package is `inert` it prints the chain's reason ("waiting for a package approver to enable
it"); when it is `live` it goes on to the next package. If a submitted package turns `absent`, an approver
rejected it (`MsgRejectPackage` deletes the parked copy; the chain keeps no reason). The script then stops
with exit code 3 and prints `<--approver-status URL>/status/<path>`: gpao keeps its reasons in memory and
serves them there when run with `--status-listen` (`contribs/gpao/README.md`); for Onyx, ask the chain's
operators for that address. It also stops with exit 3 if a package stays parked past `--wait` seconds
(default 1800). Run it again to resume: every package already `live` is skipped, one still parked is not
sent again, and the registrations, `Init` and the council are each checked on chain first.

Proven locally by `tools/e2e/deploy-inert.sh`: a lazy genesis rewritten to `inert` with one approver key,
an approver loop that enables each parked package from its own renamed copy of the source (`gnokey maketx
enablepkg -pkgdir`, which hashes the reviewed bytes) and rejects `r/pqnotary`'s first submission. Run on
2026-12-07: run 1 parked and waited for each package, then stopped at the rejected `r/pqnotary` (exit 3,
reason URL printed); run 2 skipped the four live packages, resubmitted `r/pqnotary` and finished; run 3
sent nothing (deployer balance unchanged). All eight packages `live`; `deployments/sequoia-inert.json`.

## Cost

Both local nodes use the same parameters as Onyx: gas price 1 ugnot per 1,000 gas
(`auth.initial_gasprice`) and storage 100 ugnot per byte (`vm.storage_price`). A transaction pays its whole
`-gas-fee` whatever it uses, so the script sets each fee from the gas it asks for: measured gas × 1.3 (for
an inert chain, at least the parking charge), × the price, + 10 %.

| run | deployer paid | of which fees | of which storage deposits |
|---|---|---|---|
| local, default policy, first deploy (`deployments/sequoia-local.json`; fees from the provisional estimates, before the measurement below) | **31,327,900 ugnot**, the deployer's balance change | 851,400 | 30,476,500 (304,765 bytes) |
| local, inert policy, with the measured estimates (`deployments/sequoia-inert.json`) | **31,009,504 ugnot**, including a second parking of the rejected `r/pqnotary` (29,700) | 503,304 + 29,700 | 30,476,500 (at enable) |

Gas used, default policy (deploy + `init`): slhdsa 30.8 M, pqadmin 14.6 M, pqid 64.6 M (it builds its
activity ring in `init`: 107,623 bytes of storage), pqvault 28.1 M (67,530 bytes), pqnotary 20.7 M, pqboard
18.6 M, pqconfig 21.0 M, pqcouncil 31.7 M; registrations 50.7 M and 52.2 M, `Init` 6.2 M, `NewCouncil`
7.4 M. On the inert chain the submissions used less (parking only: pqid 50.5 M, slhdsa 26.3 M); the
approver paid the `init` gas. These figures are in `tools/deploy-estimates.tsv`, which `--dry-run` reads.

Idempotence, default policy: the second run skipped the packages, registrations and `Init`, but created a
second council (`NewCouncil` 1): the check read only the first line of the council's page. Fixed (the page
is now read whole); the third run sent nothing and the balance did not change (168,149,954 ugnot before and
after).

**Onyx estimate** (same gas and storage prices, same code): about **31.0 GNOT** for the deployer, 0.5
of it fees and 30.5 storage deposits. A real run asks for fees plus the deposit caps (×1.5) plus 20 %
before it starts: **56 GNOT** on the account (most of it is not spent). The dynamic gas price can rise
under load; fees are a small part of the total, so even a fivefold price adds about 2 GNOT. Measured
locally, not on Onyx.

## Exact commands for Onyx

Prerequisites: Go 1.27, the Gno toolchain (`gnokey`) from the tree Onyx runs (`chain/onyx`), `git`,
`jq`, `curl`; a gnokey key holding at least 56 GNOT on `onyx-1` (`gnokey add sequoia-deployer`, funded from
a source you trust); this repository at the commit you mean to deploy, committed.

```sh
export PATH=$HOME/.gno/bin:$PATH
# 1. What it will do and cost (no password, nothing sent):
tools/deploy.sh onyx-1 https://rpc.onyx.testnets.gno.land:443 sequoia-deployer --dry-run
# 2. Deploy (the password is asked once on the terminal; or DEPLOY_KEY_PASSWORD, never echoed):
tools/deploy.sh onyx-1 https://rpc.onyx.testnets.gno.land:443 sequoia-deployer \
  --approver-status <gpao status URL, if the operators publish one> --wait 3600
# exit 3: a package is still parked or was rejected; read the printed reason, run the same command again.
git add deployments/onyx-1.json   # public data only: paths, hashes, heights, gas, demo identity IDs
```

The demo identities' secret keys stay in `.scratch/deploy/onyx-1/` (git-ignored, mode 700): keep them if you
want to act as the pqconfig admin or post as the demo identity later.

## Keys and funds for the services

Three keys, each a throwaway testnet key holding only what you accept to lose: the deployer (above), the
relayer and the funder. Never the same key for two of them.

Measured per call through the relayer on gnodev (docs/relayer.md): `Register` 51-53 M gas and 3.8-4.8 KB of
deposit, `Post` about 55 M gas and 6.5 KB, `Attest` 56 M and 12.7 KB, `Withdraw` 58 M and 1.6 KB. The
relayer's fee is flat per transaction: on Onyx set `RELAYER_GAS_FEE=200000ugnot` (covers the largest gas cap,
150 M, at 1 ugnot per 1,000 gas, with room), so a call costs about 0.2 GNOT plus its deposit: 0.6-1.5 GNOT.
Checked on the local deployment: a register and a post through a relayer with that fee cost it 1,348,800
ugnot together (`tools/smoke.sh`, below). Suggested start: relayer 50 GNOT with
`RELAYER_DAILY_UGNOT=20000000` (20 GNOT a day, about 20 calls) and `RELAYER_DAILY_UGNOT_REGISTER=6000000`;
funder 25 GNOT with `FUNDER_AMOUNT=1000000`, `FUNDER_MAX_TOTAL=20`, `FUNDER_MAX_PER_DAY=10`,
`FUNDER_GAS_FEE=50000ugnot` (the deposit is under 30 M gas). The caps, not the balance, are what bound the
spend; set them to what you are willing to give away.

## Relayer and funder on a small Linux server

The server already hosts other sites behind its own reverse proxy. Nothing here binds 80 or 443 or runs a
proxy: `relayer/compose.yml` publishes the relayer on `127.0.0.1:18090` and the funder on `127.0.0.1:18091`
(change with `SEQUOIA_RELAYER_PORT` / `SEQUOIA_FUNDER_PORT`), and your proxy forwards a hostname to each.

```sh
git clone <this repository> sequoia && cd sequoia/relayer
cp .env.example relayer.env && cp funder.env.example funder.env && chmod 600 relayer.env funder.env
# relayer.env: RELAYER_MNEMONIC (or a keybase), RELAYER_RPC_URL=https://rpc.onyx.testnets.gno.land:443,
#   RELAYER_CHAIN_ID=onyx-1, RELAYER_NAMESPACE=<deployer address>, RELAYER_GAS_FEE=200000ugnot,
#   RELAYER_ALLOWED_ORIGINS=https://sequoia.example.org, the budget lines above
# funder.env: FUNDER_MNEMONIC, FUNDER_RPC_URL, FUNDER_CHAIN_ID=onyx-1,
#   FUNDER_PQID / FUNDER_VAULT = realms.pqid / realms.pqvault from deployments/onyx-1.json,
#   FUNDER_ALLOWED_ORIGINS=https://sequoia.example.org, the caps above
docker compose up -d --build
curl -s 127.0.0.1:18090/v1/health; curl -s 127.0.0.1:18091/v1/health
```

Client addresses. The relayer and the funder rate-limit per client (an IPv4 address, or an IPv6 /64) and
believe `X-Forwarded-For` only from the addresses in `*_TRUSTED_PROXIES`. Behind Docker's port forwarder
the connection reaches the container from the compose network's gateway, which `compose.yml` pins to
`172.31.90.1` (subnet `172.31.90.0/24`; change `SEQUOIA_SUBNET` and `SEQUOIA_GATEWAY` if that range is
taken) and lists as the trusted proxy. Your proxy must *set* the header to the address it saw, not append
to one the client sent. With nginx:

```nginx
server {
    server_name relay.sequoia.example.org;            # inside your existing TLS server setup
    location / {
        proxy_pass http://127.0.0.1:18090;
        proxy_set_header X-Forwarded-For $remote_addr;  # replace, never $proxy_add_x_forwarded_for
        proxy_set_header Host $host;
        client_max_body_size 64k;
        proxy_read_timeout 150s;                        # the relayer waits up to 120 s for a block
    }
}
# the same for funder.sequoia.example.org -> 127.0.0.1:18091 (client_max_body_size 4k)
```

After the first request, check the relayer's log: the `ip` field must be the visitor's address, not
`172.31.90.1`. If it is the gateway, the proxy is not setting the header; if it is `127.0.0.1`, Docker runs
without its userland proxy on this host and `*_TRUSTED_PROXIES` must be `127.0.0.1` instead. With no trusted
proxy configured the services ignore the header and every visitor shares the proxy's bucket, which is safe
but strict. Under Caddy: `reverse_proxy 127.0.0.1:18090 { header_up X-Forwarded-For {remote_host} }`.

Funder maintenance: a deposit whose outcome was unknown (a node error after broadcast, a crash) stays
reserved. With the funder stopped, `docker compose run --rm funder -reconcile` settles those entries from
the vault balance on chain (`-release-empty` also releases ones whose balance is 0, at the risk of funding an
identity twice if it withdrew everything). The funder holds a lock on its state file, so reconcile refuses to
run beside it. Checked against the local chain: an unknown entry whose vault held 1,000,000 ugnot became
`funded`; one with 0 was kept.

Not built here: the Docker daemon was not running on the development machine, so the images are unbuilt.
Checked instead: `docker compose config` accepts `compose.yml`, and `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go
build -trimpath -ldflags="-s -w"` of the relayer and the funder gives two statically linked x86-64 ELF
binaries (35.5 MB each).

## The website

Build-time configuration, from `deployments/onyx-1.json`:

```sh
cd web
D=../deployments/onyx-1.json
cat > .env.production.local <<EOF
VITE_GNO_RPC_URL=https://rpc.onyx.testnets.gno.land:443
VITE_GNO_CHAIN_ID=onyx-1
VITE_RELAYER_URL=https://relay.sequoia.example.org
VITE_DEMO_FUNDER_URL=https://funder.sequoia.example.org
VITE_DEMO_IDENTITY=$(jq -r .demo.identityA $D)
VITE_DEMO_COUNCIL=$(jq -r .demo.council $D)
VITE_REALM_PQID=$(jq -r .realms.pqid $D)
VITE_REALM_PQBOARD=$(jq -r .realms.pqboard $D)
VITE_REALM_PQVAULT=$(jq -r .realms.pqvault $D)
VITE_REALM_PQNOTARY=$(jq -r .realms.pqnotary $D)
VITE_REALM_PQCOUNCIL=$(jq -r .realms.pqcouncil $D)
VITE_REALM_PQCONFIG=$(jq -r .realms.pqconfig $D)
EOF
VITE_BASE=/ pnpm build    # dist/: static files, a CSP <meta> whose connect-src is exactly these three origins
```

On Vercel set the same `VITE_*` values as project environment variables; `web/vercel.json` builds with
`VITE_BASE=/`, sends the headers a `<meta>` cannot carry (`frame-ancestors 'none'`, `nosniff`,
`no-referrer`, COOP, Permissions-Policy, HSTS), caches `assets/` for a year and falls back to `index.html`.
The site's origin must be in `RELAYER_ALLOWED_ORIGINS` and `FUNDER_ALLOWED_ORIGINS` exactly (scheme, host,
port). The browser talks to the RPC node directly (reads and Digest helpers); Onyx's RPC must allow the
site's origin in CORS, which was not checked from here.

## Smoke test after deploying

```sh
tools/smoke.sh deployments/onyx-1.json https://relay.sequoia.example.org
```

It checks the relayer serves this chain and this pqid, makes a throwaway key, solves the relayer's proof of
work, registers the key through the relayer, posts to the board through the relayer, finds the post on the
board's page at its height, and checks the post's signature with `pqsign verify` against the key
`pqid.KeyOf` returns. It makes three rate-limited requests (with the default limits, wait 30 s before
running it again). Run on the local deployment (`deployments/sequoia-local.json`, relayer on
`127.0.0.1:18090` with `RELAYER_NAMESPACE=<deployer address>`): `SMOKE OK`, register and post 1,348,800
ugnot for the relayer; an immediate second run was refused 429 by the per-client limit, as configured.
