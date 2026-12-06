// Playwright end-to-end tests against the live local stack (tools/dev-stack.sh):
// a real gnodev node, the real relayer, the site built with web/.env.local.
// No mock is involved. Run with `pnpm e2e:live` (builds into dist-live and
// serves it on 127.0.0.1:5289), or set E2E_BASE_URL to test a running server.
//
// Each test uses a fresh browser context and a fresh SLH-DSA key. Results
// (tx hash, height, gas as the page showed them) are written to
// web/test-results/live-e2e.json.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const env = Object.fromEntries(
  readFileSync(join(here, '..', '.env.local'), 'utf8')
    .split('\n')
    .filter((l) => /^VITE_\w+=/.test(l))
    .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]),
);
const BASE = process.env.E2E_BASE_URL || 'http://127.0.0.1:5289/';
const RPC = env.VITE_GNO_RPC_URL;
const RELAYER = env.VITE_RELAYER_URL;
const BOARD = env.VITE_REALM_PQBOARD;
const SIGN_TIMEOUT = 90_000;

const results = { base: BASE, rpc: RPC, relayer: RELAYER, at: new Date().toISOString(), calls: [] };
let browser;

async function abci(path, data) {
  const r = await fetch(RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'abci_query',
      params: { path, data: Buffer.from(data).toString('base64') },
    }),
  });
  const base = (await r.json()).result.response.ResponseBase;
  if (base.Error) throw new Error(base.Error.value || 'abci error');
  return Buffer.from(base.Data || '', 'base64').toString();
}
const health = async () => (await fetch(`${RELAYER}/v1/health`)).json();
const relayerAddr = async () => (await health()).relayer;
const balance = async (addr) => abci(`bank/balances/${addr}`, '');
async function sequence(addr) {
  const out = await abci(`auth/accounts/${addr}`, '');
  return /"sequence":\s*"(\d+)"/.exec(out)?.[1];
}

async function newPage() {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const offsite = [];
  const relays = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (!['127.0.0.1', 'localhost'].includes(u.hostname) && !['data:', 'blob:'].includes(u.protocol))
      offsite.push(r.url());
    if (u.pathname === '/v1/relay' && r.method() === 'POST') relays.push(r);
  });
  page.on('pageerror', (e) => console.error('page error:', e.message));
  await page.goto(BASE, { waitUntil: 'networkidle' });
  return { ctx, page, offsite, relays };
}

/** Generates a key in the page and registers it through the relayer. Returns the ID. */
async function register(page) {
  await page.locator('#board').scrollIntoViewIfNeeded();
  await page.getByRole('button', { name: /^Generate a key/ }).click();
  await page.getByRole('button', { name: /Register it \(relayed\)/ }).click();
  await page.locator('.keypanel .ok').waitFor({ timeout: SIGN_TIMEOUT });
  const id = (await page.locator('.keypanel .specimen dd').first().textContent()).trim();
  assert.match(id, /^pq1[0-9a-f]{64}$/);
  const r = await receipt(page.locator('.keypanel .flow'));
  results.calls.push({ call: 'pqid.Register', id, ...r });
  return id;
}

async function receipt(flow) {
  await flow.locator('.receipt').waitFor({ timeout: SIGN_TIMEOUT });
  const dd = flow.locator('.receipt dd');
  const hash = (await dd.nth(0).locator('.wrap').textContent()).trim();
  const height = Number((await dd.nth(1).textContent()).trim());
  const gas = Number((await dd.nth(2).textContent()).replace(/[^0-9]/g, ''));
  const paid = Number(((await dd.nth(3).textContent()) || '').replace(/[^0-9]/g, '')) || null;
  return { txHash: hash, height, gasUsed: gas, ugnotSpent: paid };
}

before(async () => {
  const h = await health();
  assert.equal(h.chainReachable, true, 'dev stack is not up: run tools/dev-stack.sh');
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  mkdirSync(join(here, '..', 'test-results'), { recursive: true });
  writeFileSync(join(here, '..', 'test-results', 'live-e2e.json'), JSON.stringify(results, null, 2));
  for (const c of results.calls)
    console.log(
      c.txHash
        ? `  ${c.call}: height ${c.height}, gas ${c.gasUsed}, relayer paid ${c.ugnotSpent} ugnot, tx ${c.txHash}`
        : `  ${c.call}: ${c.simulatedGas ? `simulated ${c.simulatedGas} gas, ` : ''}${c.refused}`,
    );
});

test('board: key, register through the relayer, sign, post, read back from the realm', async () => {
  const { ctx, page, offsite } = await newPage();
  await page.locator('.netstate-live .dot-ok').waitFor({ timeout: 15_000 });
  const id = await register(page);
  const text = `live e2e post ${Date.now()}`;
  await page.locator('.compose textarea').fill(text);
  await page.getByRole('button', { name: 'Sign and post' }).click();
  const r = await receipt(page.locator('.compose ~ .flow'));
  assert.match(r.txHash, /^[A-Za-z0-9+/]{43}=$/, 'base64 tx hash from the relayer');
  assert.ok(r.gasUsed > 40_000_000 && r.gasUsed < 90_000_000, `gas ${r.gasUsed}`);
  results.calls.push({ call: 'pqboard.Post', id, ...r });
  // The post is on the board, read back by the page, with the relayer's height.
  const mine = page.locator('.posts li.post-mine');
  await mine.waitFor({ timeout: 15_000 });
  assert.equal((await mine.locator('.post-text').textContent()).trim(), text);
  assert.match(await mine.textContent(), new RegExp(`height ${r.height}\\b`));
  // And independently from the node.
  const md = await abci('vm/qrender', `${BOARD}:`);
  assert.ok(md.includes(`| ${r.height} | [${id.slice(0, 10)}...${id.slice(-4)}](`), 'row on the realm page');
  // The page checked the deadline window it read from the realm.
  const detail = await page.locator('.compose ~ .flow .flow-detail').textContent();
  assert.match(detail, /window 28,800/);
  assert.match(detail, /epoch 0 · key [0-9a-f]{16}…/);
  // Re-verify the post from the chain on the Verify plate.
  await page.locator('#verify').scrollIntoViewIfNeeded();
  await page.locator('.live-verify button.link').click();
  await page.locator('.live-verify select').selectOption(`${r.height}|${id}`);
  await page.getByRole('button', { name: 'Re-verify from the chain' }).click();
  await page.locator('#verify .verdict').waitFor();
  assert.match(await page.locator('#verify .verdict').textContent(), /^Valid\s+noble: valid/);
  assert.deepEqual(offsite, []);
  await ctx.close();
});

test('notary: hash a dropped file in the page, attest, look it up', async () => {
  const { ctx, page, offsite } = await newPage();
  const sent = [];
  page.on('request', (r) => sent.push(r.postData() ?? ''));
  const id = await register(page);
  const content = `Sequoia live e2e document ${Date.now()}\n`;
  const want = createHash('sha256').update(content).digest('hex');
  await page.locator('#notary').scrollIntoViewIfNeeded();
  await page
    .locator('#notary .dropzone input[type=file]')
    .setInputFiles({ name: 'doc.txt', mimeType: 'text/plain', buffer: Buffer.from(content) });
  await page.locator('#notary .hash-out', { hasText: want }).waitFor();
  await page.getByRole('button', { name: 'Sign and attest' }).click();
  const r = await receipt(page.locator('#notary .flow'));
  results.calls.push({ call: 'pqnotary.Attest', id, ...r });
  const row = page.locator('#notary .lookup tbody tr');
  await row.first().waitFor({ timeout: 15_000 });
  assert.match(await row.first().textContent(), new RegExp(`^${r.height}`));
  assert.equal(await row.first().locator('.id .mono').getAttribute('title'), id);
  // The file's content never left the page (only its hash did).
  assert.ok(!sent.some((b) => b.includes('live e2e document')), 'file content sent');
  assert.deepEqual(offsite, []);
  await ctx.close();
});

test('a tampered signature is refused in the relayer simulation; no gas is spent', async () => {
  const { ctx, page } = await newPage();
  const id = await register(page);
  const addr = await relayerAddr();
  // Flip one byte of the signature in the request the page sends to the relayer.
  await page.route('**/v1/relay', async (route) => {
    const body = JSON.parse(route.request().postData());
    const sig = Buffer.from(body.args[body.args.length - 1], 'base64');
    sig[100] ^= 0x01;
    body.args[body.args.length - 1] = sig.toString('base64');
    await route.continue({ postData: JSON.stringify(body) });
  });
  await new Promise((r) => setTimeout(r, 6000)); // let the post-registration block settle
  const before = { balance: await balance(addr), seq: await sequence(addr) };
  await page.locator('.compose textarea').fill('this signature will be tampered with');
  await page.getByRole('button', { name: 'Sign and post' }).click();
  const err = page.locator('.compose ~ .flow .flow-error');
  await err.waitFor({ timeout: SIGN_TIMEOUT });
  const t = await err.textContent();
  assert.match(t, /Refused by the realm/);
  assert.match(
    t,
    /nothing was submitted and no gas was paid: pqid: invalid signature for gno\.land\/r\/slhgno\/pqboard/,
  );
  const simulated = Number(/\(([\d,]+) gas simulated\)/.exec(t)?.[1].replace(/,/g, ''));
  assert.ok(simulated > 40_000_000, `simulated gas ${simulated}`);
  const afterState = { balance: await balance(addr), seq: await sequence(addr) };
  assert.deepEqual(afterState, before, 'relayer balance and sequence unchanged');
  results.calls.push({
    call: 'pqboard.Post (tampered)',
    id,
    simulatedGas: simulated,
    refused: t.trim(),
    relayer: { before, after: afterState },
  });
  await ctx.close();
});

test('the page refuses to sign when the realm returns bytes for another request', async () => {
  const { ctx, page, relays } = await newPage();
  const id = await register(page);
  // Rewrite the Digest query so the real node answers for a different text.
  const rpcOrigin = new URL(RPC).origin;
  await page.route(
    (u) => u.origin === rpcOrigin,
    async (route) => {
      const req = route.request();
      const body = req.method() === 'POST' ? JSON.parse(req.postData() || '{}') : null;
      if (body?.params?.path === 'vm/qeval') {
        const q = Buffer.from(body.params.data, 'base64').toString();
        if (q.includes('.DigestPost(')) {
          body.params.data = Buffer.from(q.replace('what I meant', 'what the node says')).toString('base64');
          return route.continue({ postData: JSON.stringify(body) });
        }
      }
      return route.continue();
    },
  );
  const relaysBefore = relays.length;
  await page.locator('.compose textarea').fill('what I meant');
  await page.getByRole('button', { name: 'Sign and post' }).click();
  const err = page.locator('.compose ~ .flow .flow-error');
  await err.waitFor({ timeout: 30_000 });
  const t = await err.textContent();
  assert.match(
    t,
    /refused to sign: payload: realm returned "post\|what the node says", expected "post\|what I meant"/,
  );
  assert.equal(relays.length, relaysBefore, 'nothing was sent to the relayer');
  results.calls.push({ call: 'pqboard.Post (mismatch)', id, refused: t.trim() });
  await ctx.close();
});
