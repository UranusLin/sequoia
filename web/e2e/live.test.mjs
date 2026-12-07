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
// The only hosts the page may talk to: itself and the three configured services.
const KNOWN_HOSTS = new Set(
  ['127.0.0.1', 'localhost', new URL(BASE).hostname, new URL(RPC).hostname, new URL(RELAYER).hostname].concat(
    env.VITE_DEMO_FUNDER_URL ? [new URL(env.VITE_DEMO_FUNDER_URL).hostname] : [],
  ),
);
const LOCAL = ['127.0.0.1', 'localhost'].includes(new URL(BASE).hostname);

const FUNDER = env.VITE_DEMO_FUNDER_URL;
const VAULT = env.VITE_REALM_PQVAULT;
const results = { base: BASE, rpc: RPC, relayer: RELAYER, at: new Date().toISOString(), calls: [], pow: [] };
let browser;
// Content-Security-Policy violations in any page (the built page carries the policy from build/csp.ts).
const cspViolations = [];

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

async function height() {
  const r = await fetch(`${RPC}/status`);
  return Number((await r.json()).result.sync_info.latest_block_height);
}

async function newPage() {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const offsite = [];
  const relays = [];
  // The order of the requests a register makes: challenge, then the Digest helper, then relay.
  const order = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (!KNOWN_HOSTS.has(u.hostname) && !['data:', 'blob:'].includes(u.protocol)) offsite.push(r.url());
    if (u.pathname === '/v1/relay' && r.method() === 'POST') relays.push(r);
    if (u.pathname === '/v1/challenge' && u.origin === new URL(RELAYER).origin) {
      const at = { what: 'challenge' };
      order.push(at);
      height().then((h) => (at.height = h));
    }
    if (u.pathname === '/v1/relay') order.push({ what: 'relay', body: r.postData() });
    if (r.method() === 'POST' && r.postData()?.includes('abci_query')) {
      const data = JSON.parse(r.postData()).params?.data;
      if (data && Buffer.from(data, 'base64').toString().includes('.DigestRegister('))
        order.push({ what: 'digest' });
    }
  });
  page.on('pageerror', (e) => console.error('page error:', e.message));
  page.on(
    'console',
    (m) => /Content Security Policy|Refused to /.test(m.text()) && cspViolations.push(m.text()),
  );
  await page.goto(BASE, { waitUntil: 'networkidle' });
  return { ctx, page, offsite, relays, order };
}

/**
 * Generates a key in the page and registers it through the relayer. Returns
 * the ID. With `order` (from newPage), checks that the proof of work came
 * first: the challenge was asked for before the bytes to sign were fetched,
 * and the signature's deadline is 40 blocks above a height read after the
 * challenge, so the solve did not eat into it.
 */
async function register(page, order) {
  await page.locator('#board').scrollIntoViewIfNeeded();
  await page.getByRole('button', { name: /^Generate a key/ }).click();
  await page.getByRole('button', { name: /Register it \(relayed\)/ }).click();
  await page.locator('.keypanel .ok').waitFor({ timeout: SIGN_TIMEOUT });
  const id = (await page.locator('.keypanel .specimen dd').first().textContent()).trim();
  assert.match(id, /^pq1[0-9a-f]{64}$/);
  const r = await receipt(page.locator('.keypanel .flow'));
  results.calls.push({ call: 'pqid.Register', id, ...r });
  // The flow log showed the key being bound, in full: the same key the panel shows.
  const pk = (await page.locator('[data-testid=pk-b64]').textContent()).trim();
  assert.match(pk, /^[A-Za-z0-9+/]{43}=$/);
  assert.ok(
    (await page.locator('.keypanel [data-testid=key-bound]').textContent()).includes(pk),
    'key bound shown',
  );
  const pow = powOf(await page.locator('.keypanel [data-testid=pow-progress]').textContent());
  results.pow.push({ for: 'relayer Register', ...pow });
  if (order) {
    const what = order.map((o) => o.what);
    const ch = what.lastIndexOf('challenge');
    assert.ok(ch >= 0 && ch < what.lastIndexOf('digest'), `proof of work before the digest: ${what}`);
    assert.ok(what.lastIndexOf('digest') < what.lastIndexOf('relay'), `digest before relay: ${what}`);
    const deadline = Number(JSON.parse(order.findLast((o) => o.what === 'relay').body).args[2]);
    const h0 = order[ch].height;
    assert.ok(
      h0 > 0 && deadline >= h0 + 40,
      `deadline ${deadline} chosen after the solve (height ${h0} at the challenge)`,
    );
    results.pow.at(-1).deadlineAboveChallengeHeight = deadline - h0;
  }
  // The flow log lists the proof of work first.
  assert.match(await page.locator('.keypanel .flow-steps li').first().textContent(), /^Proof of work/);
  return id;
}

/** "21 bits (about 2,097,152 hashes on average) · 1,234,567 tried · 460,000/s · 2.7 s elapsed · solved" */
function powOf(text) {
  const m = /(\d+) bits .*· ([\d,]+) tried.* · ([\d.]+) s elapsed · solved/.exec(text);
  assert.ok(m, `proof of work not solved: ${text}`);
  return { bits: Number(m[1]), tried: Number(m[2].replace(/,/g, '')), seconds: Number(m[3]) };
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
  assert.deepEqual(cspViolations, [], 'Content-Security-Policy violations');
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
  const { ctx, page, offsite, order, relays } = await newPage();
  await page.locator('.netstate-live .dot-ok').waitFor({ timeout: 15_000 });
  const id = await register(page, order);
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
  // The page checked (before the second post, which replaces this log) the deadline window it read from the realm.
  const detail = await page.locator('.compose ~ .flow .flow-detail').textContent();
  assert.match(detail, /window 28,800/);
  assert.match(detail, /epoch 0 · key [0-9a-f]{16}…/);
  // A second post right away: the page reads NextPostAt and refuses it before signing, and says when.
  await page.locator('.compose textarea').fill('a second post too soon');
  const relaysBeforeCooldown = relays.length;
  await page.getByRole('button', { name: 'Sign and post' }).click();
  const cool = page.locator('.compose ~ .flow .flow-error');
  await cool.waitFor({ timeout: SIGN_TIMEOUT });
  assert.match(
    await cool.textContent(),
    new RegExp(
      `pqboard: cooldown; ${id} may post again at height ${r.height + 10} .*nothing was signed or sent`,
    ),
  );
  assert.equal(relays.length, relaysBeforeCooldown, 'nothing sent to the relayer');
  assert.match(
    await page.locator('.compose .actions').textContent(),
    new RegExp(`may post again at height ${r.height + 10}`),
  );
  // And independently from the node.
  const md = await abci('vm/qrender', `${BOARD}:`);
  assert.ok(md.includes(`| ${r.height} | [${id.slice(0, 13)}...${id.slice(-6)}](`), 'row on the realm page');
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

test('vault: the demo funder deposits once (proof of work), then a signed withdrawal through the relayer', async () => {
  const { ctx, page, offsite } = await newPage();
  const id = await register(page);
  await page.locator('#vault').scrollIntoViewIfNeeded();
  // Value is at stake: the page names the identity in full.
  assert.ok((await page.locator('#vault').textContent()).includes(id), 'full ID on the vault plate');
  await page.getByRole('button', { name: /Fund my identity/ }).click();
  await page.locator('#vault [data-testid=fund-ok]').waitFor({ timeout: SIGN_TIMEOUT });
  const fund = await page.locator('#vault [data-testid=fund-ok]').textContent();
  const m = /deposited ([\d,]+) ugnot at height (\d+), gas ([\d,]+)/.exec(fund);
  assert.ok(m, fund);
  results.calls.push({
    call: 'pqvault.Deposit (demo funder)',
    id,
    height: Number(m[2]),
    gasUsed: Number(m[3].replace(/,/g, '')),
  });
  results.pow.push({
    for: 'funder Fund',
    ...powOf(await page.locator('#vault [data-testid=fund-pow]').textContent()),
  });
  assert.equal(await abci('vm/qeval', `${VAULT}.BalanceOf("${id}")`), '(1000000 int64)');
  // Once per identity: the funder refuses the same identity again (asked directly).
  // A public funder's per-client limit (2 a minute) would answer 429 first: wait it out.
  if (!LOCAL) await new Promise((r) => setTimeout(r, 61_000));
  const again = await fetch(`${FUNDER}/v1/fund`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ id }),
  });
  assert.equal(again.status, 409);
  // Withdraw to a fresh address through the relayer.
  const to = 'g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d';
  const before = await balance(to);
  await page.locator('#vault input').first().fill(to);
  await page.locator('#vault input').nth(1).fill('250000');
  await page.getByRole('button', { name: 'Sign and withdraw' }).click();
  const r = await receipt(page.locator('#vault .flow'));
  results.calls.push({ call: 'pqvault.Withdraw', id, ...r });
  assert.equal(await abci('vm/qeval', `${VAULT}.BalanceOf("${id}")`), '(750000 int64)');
  assert.notEqual(await balance(to), before);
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
    new RegExp(
      'nothing was submitted and no gas was paid: pqid: invalid signature for ' +
        BOARD.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&'),
    ),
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

test('the page refuses to sign when the realm names another identity and key', async () => {
  const { ctx, page, relays } = await newPage();
  const id = await register(page);
  const other = env.VITE_DEMO_IDENTITY;
  const rpcOrigin = new URL(RPC).origin;
  await page.route(
    (u) => u.origin === rpcOrigin,
    async (route) => {
      const body =
        route.request().method() === 'POST' ? JSON.parse(route.request().postData() || '{}') : null;
      if (body?.params?.path === 'vm/qeval') {
        const q = Buffer.from(body.params.data, 'base64').toString();
        if (q.includes('.DigestPost(')) {
          body.params.data = Buffer.from(q.replace(id, other)).toString('base64');
          return route.continue({ postData: JSON.stringify(body) });
        }
      }
      return route.continue();
    },
  );
  const before = relays.length;
  await page.locator('.compose textarea').fill('signed by whom?');
  await page.getByRole('button', { name: 'Sign and post' }).click();
  const err = page.locator('.compose ~ .flow .flow-error');
  await err.waitFor({ timeout: 30_000 });
  const t = await err.textContent();
  assert.match(t, new RegExp(`identity: realm returned "${other}", expected "${id}"`));
  assert.match(t, /key: the message names another key than the one about to sign/);
  assert.equal(relays.length, before, 'nothing was sent to the relayer');
  results.calls.push({ call: 'pqboard.Post (other identity)', id, refused: t.trim() });
  await ctx.close();
});

test('relayer and node failures are explained with the gnokey path (stubbed 429, 413; relayer and node unreachable; 375px)', async () => {
  const ctx = await browser.newContext({ viewport: { width: 375, height: 812 } });
  const page = await ctx.newPage();
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await register(page);
  const post = async () => {
    await page.getByRole('button', { name: 'Sign and post' }).click();
    const err = page.locator('.compose ~ .flow .flow-error');
    await err.waitFor({ timeout: SIGN_TIMEOUT });
    const [sw, iw] = await page.evaluate(() => [document.documentElement.scrollWidth, window.innerWidth]);
    assert.ok(sw <= iw, `page ${sw}px wide at ${iw}px`);
    return err;
  };
  const relayRoute = (fn) => page.route('**/v1/relay', fn);
  const cases = [
    {
      name: '429 rate limit',
      fn: (r) =>
        r.fulfill({
          status: 429,
          headers: { 'Retry-After': '57', 'Access-Control-Allow-Origin': new URL(BASE).origin },
          contentType: 'application/json',
          body: JSON.stringify({
            error: 'rate limit: too many requests, retry later',
            retryAfterSeconds: 57,
          }),
        }),
      want: /Rate limited.*Try again in 57 seconds/,
    },
    {
      name: '429 budget',
      fn: (r) =>
        r.fulfill({
          status: 429,
          headers: { 'Access-Control-Allow-Origin': new URL(BASE).origin },
          contentType: 'application/json',
          body: JSON.stringify({
            error: "the relayer's daily gas budget is spent; it resets at 00:00 UTC",
            retryAfterSeconds: 3600,
          }),
        }),
      want: /Relayer budget spent.*submit it yourself/,
    },
    {
      name: '413',
      fn: (r) =>
        r.fulfill({
          status: 413,
          headers: { 'Access-Control-Allow-Origin': new URL(BASE).origin },
          contentType: 'application/json',
          body: JSON.stringify({ error: 'request body larger than 65536 bytes' }),
        }),
      want: /Too large.*request body larger than 65536 bytes/,
    },
    {
      name: 'relayer unreachable',
      fn: (r) => r.abort('connectionrefused'),
      want: /Relayer offline.*did not answer/,
    },
  ];
  for (const c of cases) {
    await page.unroute('**/v1/relay');
    await relayRoute(c.fn);
    const err = await post();
    const t = await err.textContent();
    assert.match(t, c.want, c.name);
    await err.locator('summary', { hasText: 'Submit the same signed call yourself' }).click();
    const cmd = await err.locator('pre.cmd').textContent();
    assert.match(cmd, /gnokey maketx call/);
    assert.match(cmd, /-func Post/);
    assert.match(cmd, /-args [A-Za-z0-9+/]{10000,}={0,2}\s/, 'the signature is in the command');
    // The command names the configured chain and node.
    assert.ok(
      cmd.includes(
        `-chainid ${env.VITE_GNO_CHAIN_ID} -remote ${RPC.replace(/^https?:\/\//, '').replace(/\/+$/, '')}`,
      ),
      cmd,
    );
    results.calls.push({ call: `pqboard.Post (${c.name}, stubbed)`, refused: t.trim().slice(0, 160) });
  }
  // The node does not answer: nothing is signed.
  await page.unroute('**/v1/relay');
  const rpcOrigin = new URL(RPC).origin;
  await page.route(
    (u) => u.origin === rpcOrigin,
    (r) => r.abort('connectionrefused'),
  );
  const err = await post();
  assert.match(await err.textContent(), /Node not answering.*did not answer.*Nothing was signed or sent/);
  await page.locator('.netstate-bad', { hasText: 'not answering' }).waitFor({ timeout: 15_000 });
  await ctx.close();
});

test('council and admin: live read-only state; walkthroughs run in the simulator, labelled, never relayed', async () => {
  const { ctx, page, relays } = await newPage();
  await register(page);
  const live = page.locator('#council .readout');
  await live.locator('tbody tr').first().waitFor();
  assert.match(await live.textContent(), /Council 0.*read-only, from the realm.*Threshold 2 of 2/);
  // The local stack seeds one open and one passed proposal; a public deployment has whatever was run there.
  assert.match(
    await live.textContent(),
    LOCAL ? /1 of 2, open.*2 of 2, passed at height/ : /2 of 2, passed at height/,
  );
  const admin = page.locator('#admin .readout');
  await admin.locator('.specimen').waitFor();
  assert.equal(
    await admin.locator('.specimen .id .mono').first().getAttribute('title'),
    env.VITE_DEMO_IDENTITY,
  );
  const before = relays.length;
  await page.getByRole('button', { name: /Set up a 2-of-2 council/ }).click();
  await page.getByRole('button', { name: /Propose as you/ }).waitFor({ timeout: SIGN_TIMEOUT });
  await page.getByRole('button', { name: /Propose as you/ }).click();
  await page.locator('#council .tally li.ok').first().waitFor({ timeout: SIGN_TIMEOUT });
  await page.getByRole('button', { name: /Approve as the second key/ }).click();
  await page
    .locator('#council .tally-state .ok', { hasText: 'Passed at height' })
    .waitFor({ timeout: SIGN_TIMEOUT });
  assert.match(await page.locator('#council .walkthrough .receipt').textContent(), /recorded, not measured/);
  await page.locator('#admin input').fill('set in the walkthrough');
  await page.getByRole('button', { name: 'Sign and set (simulated)' }).click();
  await page
    .locator('#admin .walkthrough p.small', { hasText: 'set in the walkthrough' })
    .waitFor({ timeout: SIGN_TIMEOUT });
  assert.equal(relays.length, before, 'the walkthroughs sent nothing to the relayer');
  // The chain's pqconfig is untouched.
  const onChain = await abci('vm/qeval', `${env.VITE_REALM_PQCONFIG}.Message()`);
  assert.doesNotMatch(onChain, /set in the walkthrough/);
  // The local stack seeds this message; a public deployment has whatever its admin last set.
  if (LOCAL) assert.match(onChain, /Set by the demo admin's post-quantum key/);
  await ctx.close();
});

/** Rewrites the difficulty in the relayer's challenge answers. */
async function forceDifficulty(page, bits) {
  await page.route(
    (u) => u.pathname === '/v1/challenge' && u.origin === new URL(RELAYER).origin,
    async (route) => {
      const res = await route.fetch();
      const body = await res.json();
      await route.fulfill({ response: res, json: { ...body, difficulty: bits } });
    },
  );
}

test('proof of work: a hostile difficulty is refused at once; a long one can be cancelled; nothing is signed or sent', async () => {
  const { ctx, page, relays, order } = await newPage();
  await page.locator('#board').scrollIntoViewIfNeeded();
  await page.getByRole('button', { name: /^Generate a key/ }).click();
  await forceDifficulty(page, 255);
  await page.getByRole('button', { name: /Register it \(relayed\)/ }).click();
  const err = page.locator('.keypanel .flow-error');
  await err.waitFor({ timeout: 15_000 });
  assert.match(await err.textContent(), /asks for 255 bits.*refuses anything outside 1-40 bits/);
  await page.unrouteAll();
  // 34 bits: about 2^34 hashes, hours in a browser. Cancel it.
  await forceDifficulty(page, 34);
  await page.getByRole('button', { name: /Register it \(relayed\)/ }).click();
  const progress = page.locator('.keypanel [data-testid=pow-progress]');
  await progress.filter({ hasText: 'expected at this rate' }).waitFor({ timeout: 15_000 });
  assert.match(await progress.textContent(), /34 bits .* elapsed of about .* expected at this rate/);
  await page.getByTestId('pow-cancel').click();
  await err.waitFor({ timeout: 5_000 });
  assert.match(await err.textContent(), /Proof of work cancelled\. Nothing was signed or sent\./);
  assert.equal(relays.length, 0, 'nothing relayed');
  assert.ok(!order.some((o) => o.what === 'digest'), 'no bytes to sign were fetched');
  // The worker is usable again: a normal registration goes through.
  await page.unrouteAll();
  await page.getByRole('button', { name: /Register it \(relayed\)/ }).click();
  await page.locator('.keypanel .ok').waitFor({ timeout: SIGN_TIMEOUT });
  await ctx.close();
});
