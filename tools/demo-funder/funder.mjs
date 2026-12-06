#!/usr/bin/env node
// A testnet-only demo funder for the local dev stack (tools/dev-stack.sh).
//
// The relayer cannot fund a vault: pqvault.Deposit must be a direct user call
// that carries coins, and the relayer never attaches coins. This service does
// exactly one thing: from a throwaway funded gnokey key, it calls
// pqvault.Deposit(<id>) with a fixed amount, for a visitor's own identity, so
// the Vault plate has something to withdraw.
//
// Bounds: the ID must be pq1 + 64 hex digits and active in pqid (checked on
// the node); each ID is funded once; a fixed amount; a total cap per process;
// one call at a time; exact-origin CORS; it binds to 127.0.0.1 by default.
// It holds no user key and gains nothing on chain. Not for a public network
// as is: anyone can register identities for free through a relayer, so the
// total cap is the only real limit.
//
// Environment:
//   FUNDER_LISTEN       127.0.0.1:8091
//   FUNDER_RPC          127.0.0.1:26657 (host:port, as gnokey -remote takes it)
//   FUNDER_CHAIN_ID     dev
//   FUNDER_HOME         gnokey -home holding the key
//   FUNDER_KEY          key name in that home
//   FUNDER_PASSWORD     its password (throwaway; read once, removed from the environment)
//   FUNDER_VAULT        gno.land/r/slhgno/pqvault
//   FUNDER_PQID         gno.land/r/slhgno/pqid
//   FUNDER_AMOUNT       1000000 (ugnot per identity)
//   FUNDER_MAX_TOTAL    20 (identities funded per process)
//   FUNDER_ORIGINS      comma-separated exact origins
import { createServer } from 'node:http';
import { execFile } from 'node:child_process';

const env = process.env;
const LISTEN = env.FUNDER_LISTEN || '127.0.0.1:8091';
const RPC = env.FUNDER_RPC || '127.0.0.1:26657';
const CHAIN = env.FUNDER_CHAIN_ID || 'dev';
const HOME = env.FUNDER_HOME;
const KEY = env.FUNDER_KEY;
const PASSWORD = env.FUNDER_PASSWORD ?? '';
delete process.env.FUNDER_PASSWORD;
const VAULT = env.FUNDER_VAULT || 'gno.land/r/slhgno/pqvault';
const PQID = env.FUNDER_PQID || 'gno.land/r/slhgno/pqid';
const AMOUNT = Number(env.FUNDER_AMOUNT || 1_000_000);
const MAX_TOTAL = Number(env.FUNDER_MAX_TOTAL || 20);
const ORIGINS = (env.FUNDER_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
if (!HOME || !KEY) {
  console.error('FUNDER_HOME and FUNDER_KEY are required');
  process.exit(2);
}
if (!Number.isSafeInteger(AMOUNT) || AMOUNT <= 0) {
  console.error('FUNDER_AMOUNT must be a positive integer');
  process.exit(2);
}

const ID = /^pq1[0-9a-f]{64}$/;
const funded = new Map(); // id -> {height, gasUsed}
let busy = Promise.resolve();
const log = (o) => console.log(JSON.stringify({ t: new Date().toISOString(), ...o }));

async function qeval(expr) {
  const data = Buffer.from(expr).toString('base64');
  const r = await fetch(`http://${RPC}/`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'abci_query', params: { path: 'vm/qeval', data } }),
  });
  const j = await r.json();
  const base = j.result?.response?.ResponseBase;
  if (!base || base.Error) throw new Error('qeval failed');
  return Buffer.from(base.Data || '', 'base64').toString();
}

function deposit(id) {
  return new Promise((resolve, reject) => {
    const child = execFile(
      'gnokey',
      [
        'maketx', 'call', '-pkgpath', VAULT, '-func', 'Deposit', '-args', id,
        '-send', `${AMOUNT}ugnot`, '-gas-fee', '1000000ugnot', '-gas-wanted', '30000000',
        '-broadcast', '-chainid', CHAIN, '-remote', RPC, '-home', HOME, '-insecure-password-stdin', KEY,
      ],
      { timeout: 60_000 },
      (err, stdout, stderr) => {
        const out = `${stdout}\n${stderr}`;
        if (err || !/OK!/.test(out)) {
          const m = /panic: ([^\n]+)|Data: ([^\n]+)/.exec(out);
          return reject(new Error(m ? (m[1] || m[2]).slice(0, 200) : 'deposit failed'));
        }
        const gas = /GAS USED:\s*(\d+)/.exec(out);
        const height = /HEIGHT:\s*(\d+)/.exec(out);
        const hash = /TX HASH:\s*(\S+)/.exec(out);
        resolve({
          gasUsed: gas ? Number(gas[1]) : null,
          height: height ? Number(height[1]) : null,
          txHash: hash ? hash[1] : null,
        });
      },
    );
    child.stdin.end(PASSWORD + '\n');
  });
}

function send(res, origin, status, body) {
  const h = { 'content-type': 'application/json', vary: 'Origin' };
  if (origin && ORIGINS.includes(origin)) {
    h['access-control-allow-origin'] = origin;
    h['access-control-allow-methods'] = 'GET, POST, OPTIONS';
    h['access-control-allow-headers'] = 'Content-Type';
  }
  res.writeHead(status, h);
  res.end(status === 204 ? undefined : JSON.stringify(body));
}

const server = createServer(async (req, res) => {
  const origin = req.headers.origin;
  if (req.method === 'OPTIONS') return send(res, origin, ORIGINS.includes(origin) ? 204 : 403, {});
  const url = new URL(req.url, 'http://x');
  if (req.method === 'GET' && url.pathname === '/v1/health') {
    return send(res, origin, 200, {
      amountUgnot: AMOUNT,
      funded: funded.size,
      remaining: Math.max(0, MAX_TOTAL - funded.size),
      vault: VAULT,
    });
  }
  if (req.method !== 'POST' || url.pathname !== '/v1/fund') return send(res, origin, 404, { error: 'not found' });
  let raw = '';
  for await (const c of req) {
    raw += c;
    if (raw.length > 512) return send(res, origin, 413, { error: 'body too large' });
  }
  let id;
  try {
    id = JSON.parse(raw).id;
  } catch {
    return send(res, origin, 400, { error: 'body must be {"id": "pq1..."}' });
  }
  if (typeof id !== 'string' || !ID.test(id))
    return send(res, origin, 400, { error: 'id must be a standalone pqid ID: pq1 followed by 64 hex digits' });
  if (funded.has(id)) return send(res, origin, 409, { error: 'this identity was already funded once', ...funded.get(id) });
  if (funded.size >= MAX_TOTAL) return send(res, origin, 429, { error: 'the demo funder has reached its cap' });

  const job = busy.then(async () => {
    if (funded.has(id)) throw Object.assign(new Error('this identity was already funded once'), { status: 409 });
    const st = await qeval(`${PQID}.Status(${JSON.stringify(id)})`);
    if (!st.includes('"active"'))
      throw Object.assign(new Error('not an active pqid identity; register it first'), { status: 422 });
    const r = await deposit(id);
    funded.set(id, r);
    return r;
  });
  busy = job.catch(() => {});
  try {
    const r = await job;
    log({ ev: 'funded', id, amount: AMOUNT, ...r });
    send(res, origin, 200, { amountUgnot: AMOUNT, ...r });
  } catch (e) {
    log({ ev: 'refused', id, error: e.message });
    send(res, origin, e.status || 502, { error: e.message });
  }
});

const [host, port] = LISTEN.split(':');
server.listen(Number(port), host, () => log({ ev: 'listening', listen: LISTEN, amount: AMOUNT, maxTotal: MAX_TOTAL }));
