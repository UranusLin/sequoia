// The offline preview in a real browser: built with no chain configured
// (VITE_GNO_RPC_URL empty in the environment, which wins over web/.env.local),
// served on 127.0.0.1:5290. Every realm is the in-page simulator; the page
// must make no request beyond its own origin. Run with `pnpm e2e:preview`.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const BASE = process.env.E2E_BASE_URL || 'http://127.0.0.1:5290/';
const SIGN = 90_000;
let browser;

before(async () => {
  browser = await chromium.launch();
});
after(async () => {
  await browser?.close();
});

test('offline preview: every plate runs on the simulator and says so', async () => {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const foreign = [];
  const origin = new URL(BASE).origin;
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (u.origin !== origin && !['data:', 'blob:'].includes(u.protocol)) foreign.push(r.url());
  });
  page.on('pageerror', (e) => console.error('page error:', e.message));
  // The built page carries the Content-Security-Policy (build/csp.ts); nothing may break it.
  const csp = [];
  page.on('console', (m) => /Content Security Policy|Refused to /.test(m.text()) && csp.push(m.text()));
  // Layout shift on load (the hero), as Lighthouse's CLS counts it: shifts without recent input.
  await page.addInitScript(() => {
    window.__cls = 0;
    new PerformanceObserver((l) => {
      for (const e of l.getEntries()) if (!e.hadRecentInput) window.__cls += e.value;
    }).observe({ type: 'layout-shift', buffered: true });
  });
  await page.goto(BASE, { waitUntil: 'networkidle' });
  assert.match(await page.locator('.netstate').textContent(), /Offline preview/);
  assert.match(
    (await page.locator('meta[http-equiv=Content-Security-Policy]').getAttribute('content')) ?? '',
    /^default-src 'none'; .*connect-src 'self';/,
  );
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(1500);
  const cls = await page.evaluate(() => window.__cls);
  console.log(`  cumulative layout shift on load: ${cls.toFixed(4)}`);
  assert.ok(cls < 0.1, `layout shift ${cls}`);

  // Board.
  await page.getByRole('button', { name: /^Generate a key/ }).click();
  await page.getByRole('button', { name: /Register it \(preview\)/ }).click();
  await page.locator('.keypanel .ok').waitFor({ timeout: SIGN });
  await page.locator('.compose textarea').fill('a preview post');
  await page.getByRole('button', { name: 'Sign and post' }).click();
  await page.locator('.posts li.post-mine', { hasText: 'a preview post' }).waitFor({ timeout: SIGN });
  assert.match(await page.locator('.compose ~ .flow .receipt').textContent(), /recorded, not measured/);

  // Vault: preview credit, then a signed withdrawal.
  await page.getByRole('button', { name: /Credit 5,000,000 ugnot \(preview only\)/ }).click();
  await page.locator('#vault .form-grid', { hasText: '5,000,000 ugnot' }).waitFor();
  await page.getByRole('button', { name: 'Sign and withdraw' }).click();
  await page.locator('#vault .receipt').waitFor({ timeout: SIGN });
  await page.locator('#vault .form-grid', { hasText: '4,750,000 ugnot' }).waitFor();

  // Notary: hash text, attest, look up.
  await page.locator('#notary details.text-doc summary').click();
  await page.getByRole('button', { name: 'Hash the text' }).click();
  await page.getByRole('button', { name: 'Sign and attest' }).click();
  await page.locator('#notary .lookup tbody tr').first().waitFor({ timeout: SIGN });

  // Council: 2-of-2 to passed. Admin: set the message.
  await page.getByRole('button', { name: /Set up a 2-of-2 council/ }).click();
  await page.getByRole('button', { name: /Propose as you/ }).waitFor({ timeout: SIGN });
  await page.getByRole('button', { name: /Propose as you/ }).click();
  await page.locator('#council .tally li.ok').first().waitFor({ timeout: SIGN });
  await page.getByRole('button', { name: /Approve as the second key/ }).click();
  await page.locator('#council .tally-state .ok', { hasText: 'Passed at height' }).waitFor({ timeout: SIGN });
  await page.locator('#admin input').fill('preview message');
  await page.getByRole('button', { name: 'Sign and set' }).click();
  await page.locator('#admin p.small', { hasText: 'preview message' }).waitFor({ timeout: SIGN });

  // No live-only parts in the preview.
  assert.equal(await page.locator('.live-verify, .netstate-live, #council .readout').count(), 0);
  assert.deepEqual(foreign, []);
  assert.deepEqual(csp, [], 'Content-Security-Policy violations');
  await ctx.close();
});

test('offline preview: the hero button runs key, register and post in one click', async () => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.error('page error:', e.message));
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await page.locator('[data-testid=hero-quickrun]').click();
  await page
    .locator('.posts li.post-mine', { hasText: 'First post from a key with no account.' })
    .waitFor({ timeout: SIGN });
  assert.equal(await page.locator('.keypanel .ok').textContent(), 'registered');
  // The run is over: the button is offered again, and a second click posts into the cooldown, not a second key.
  const id = await page.locator('.keypanel .specimen dd').first().textContent();
  assert.equal(await page.locator('[data-testid=quickrun]').textContent(), 'Do all three for me');
  assert.ok(await page.locator('[data-testid=quickrun]').isEnabled());
  await page.locator('[data-testid=quickrun]').click();
  await page.locator('.compose ~ .flow .flow-error').waitFor({ timeout: SIGN });
  assert.equal(await page.locator('.keypanel .specimen dd').first().textContent(), id);
  await page.screenshot({ path: 'test-results/quickrun-mobile.png' });
  await ctx.close();
});
