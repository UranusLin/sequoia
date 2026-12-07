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

/** Waits until the window has stopped scrolling. */
async function still(page) {
  let y = -1;
  for (let i = 0; i < 40; i++) {
    const now = await page.evaluate(() => window.scrollY);
    if (now === y) return;
    y = now;
    await page.waitForTimeout(150);
  }
}
const relays = (page) => page.evaluate(() => window.sequoiaPreviewRelays());
const runButton = (page) => page.locator('[data-testid=quickrun]');
const registerSigning = (page) =>
  page.locator('.keypanel .flow li.flow-active', { hasText: 'Sign with SLH-DSA' }).waitFor({ timeout: SIGN });

test('offline preview: the hero button runs key, register and post in one click', async () => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.error('page error:', e.message));
  // Count how often the page attaches its quick-run listener (once, not on every render).
  await page.addInitScript(() => {
    window.__quickrunListeners = 0;
    const add = window.addEventListener;
    window.addEventListener = function (type, ...rest) {
      if (type === 'sequoia:quickrun') window.__quickrunListeners++;
      return add.call(this, type, ...rest);
    };
  });
  await page.goto(BASE, { waitUntil: 'networkidle' });
  // A double click starts one run: one Register, one Post.
  await page.locator('[data-testid=hero-quickrun]').dblclick();
  // The hero's button jumps to the Board plate like the plate index does, and it lands below the bar.
  await still(page);
  const top = await page.evaluate(() => document.getElementById('board').getBoundingClientRect().top);
  assert.ok(Math.abs(top - 51) <= 4, `board plate at ${top}px`);
  await page
    .locator('.posts li.post-mine', { hasText: 'First post from a key with no account.' })
    .waitFor({ timeout: SIGN });
  assert.equal(await page.locator('.keypanel .ok').textContent(), 'registered');
  await runButton(page).filter({ hasText: 'Post again' }).waitFor();
  assert.deepEqual(await relays(page), ['Register', 'Post']);
  assert.equal(await page.evaluate(() => window.__quickrunListeners), 1, 'quick-run listener attached once');
  // A second click posts again with the same key: inside the cooldown it is refused before signing.
  const id = await page.locator('.keypanel .specimen dd').first().textContent();
  assert.ok(await runButton(page).isEnabled());
  await runButton(page).click();
  const err = page.locator('.compose ~ .flow .flow-error', { hasText: 'cooldown' });
  await err.waitFor({ timeout: SIGN });
  assert.match(await err.textContent(), new RegExp(`cooldown; ${id} may post again at height \\d+`));
  assert.match(await err.textContent(), /nothing was signed or sent/);
  assert.equal(await page.locator('.compose ~ .flow', { hasText: 's in this browser' }).count(), 0);
  assert.deepEqual(await relays(page), ['Register', 'Post'], 'no second Register, no second Post');
  assert.equal(await page.locator('.keypanel .specimen dd').first().textContent(), id);
  await runButton(page).filter({ hasText: 'Post again' }).waitFor();
  await page.screenshot({ path: 'test-results/quickrun-mobile.png' });
  await ctx.close();
});

test('offline preview: forgetting the key mid-run stops the run; a new key is not registered unasked', async () => {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.error('page error:', e.message));
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await runButton(page).click();
  await registerSigning(page);
  await page.locator('details.custody summary').click();
  await page.getByRole('button', { name: 'Forget key in memory' }).click();
  // The Register already being signed finishes (for the key it was for); nothing follows it.
  await page.locator('.keypanel .flow .receipt').waitFor({ timeout: SIGN });
  await runButton(page).filter({ hasText: 'Do all three for me' }).waitFor({ timeout: 5000 });
  assert.match(await page.locator('.quickrun').textContent(), /Stopped: the key changed/);
  await page.getByRole('button', { name: /^Generate a key/ }).click();
  await page.locator('.keypanel .specimen').waitFor({ timeout: SIGN });
  await page.waitForTimeout(4000);
  assert.equal(await page.locator('.keypanel .ok').count(), 0, 'the new key is not marked registered');
  assert.equal(await runButton(page).textContent(), 'Do all three for me');
  assert.deepEqual(await relays(page), ['Register'], 'no Post, no second Register');
  await ctx.close();
});

test('offline preview: generating a new key mid-run stops the run; nothing is posted or registered for it', async () => {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.error('page error:', e.message));
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await runButton(page).click();
  await registerSigning(page);
  const first = await page.locator('.keypanel .specimen dd').first().textContent();
  await page.getByRole('button', { name: 'Generate a new key' }).click();
  await page
    .locator('.keypanel .specimen dd')
    .first()
    .filter({ hasNotText: first })
    .waitFor({ timeout: SIGN });
  await runButton(page).filter({ hasText: 'Do all three for me' }).waitFor({ timeout: SIGN });
  await page.waitForTimeout(4000);
  assert.equal(await page.locator('.keypanel .ok').count(), 0, 'the new key is not marked registered');
  assert.deepEqual(await relays(page), ['Register'], 'no Post, no Register for the new key');
  assert.equal(await page.locator('.posts li').count(), 0);
  await ctx.close();
});

for (const width of [390, 1280]) {
  test(`offline preview: the plate index at ${width} px marks and lands the plate jumped to`, async () => {
    const ctx = await browser.newContext({ viewport: { width, height: 844 } });
    const page = await ctx.newPage();
    page.on('pageerror', (e) => console.error('page error:', e.message));
    await page.goto(BASE, { waitUntil: 'networkidle' });
    const nav = (id) => page.locator(`nav.plates a[href="#${id}"]`);
    const topOf = (id) => page.evaluate((i) => document.getElementById(i).getBoundingClientRect().top, id);
    // Anything in the page scrolled into view (a plate, a focused field) lands below the sticky bar.
    const [margins, bar] = await page.evaluate(() => [
      ['#board', '#main', '#board textarea', '#notary button'].map((q) =>
        parseFloat(getComputedStyle(document.querySelector(q)).scrollMarginTop),
      ),
      document.querySelector('nav.plates').getBoundingClientRect().height,
    ]);
    for (const m of margins) assert.ok(m >= bar && m < bar + 20, `scroll-margin-top ${m}px, bar ${bar}px`);
    // Right after load.
    await nav('vault').click();
    await page.waitForTimeout(2000);
    const top = await topOf('vault');
    assert.ok(Math.abs(top - 51) <= 4, `vault plate at ${top}px`);
    assert.equal(await nav('vault').getAttribute('aria-current'), 'location');
    // The hold: a plate above changes height while the window travels; the target is put back in place.
    await nav('notary').click();
    await page.waitForTimeout(150);
    await page.evaluate(() => {
      const d = document.createElement('div');
      d.style.height = '400px';
      document.getElementById('how').append(d);
    });
    await still(page);
    await page.waitForTimeout(500);
    const notary = await topOf('notary');
    assert.ok(Math.abs(notary - 51) <= 4, `notary plate held at ${notary}px`);
    // A short plate near the end, which cannot reach the marking line: still the one marked.
    await nav('use').click();
    await page.waitForTimeout(2000);
    assert.equal(await nav('use').getAttribute('aria-current'), 'location');
    // Moving focus elsewhere ends the hold: a later change in height does not pull the page back.
    await nav('verify').click();
    await page.waitForTimeout(300);
    await page.evaluate(() => document.querySelector('#board .board-head button').focus());
    await still(page);
    await page.evaluate(() => {
      const d = document.createElement('div');
      d.style.height = '300px';
      document.getElementById('how').append(d);
    });
    await page.waitForTimeout(1200);
    const verify = await topOf('verify');
    assert.ok(Math.abs(verify - 51) > 20, `pulled back to the verify plate (${verify}px)`);
    const btn = await page.evaluate(() =>
      document.querySelector('#board .board-head button').getBoundingClientRect(),
    );
    assert.ok(btn.top >= 0 && btn.bottom <= 844, `focused button in view (${btn.top}px)`);
    // Focus on a link in the sticky index itself does not move the page.
    const at = await page.evaluate(() => window.scrollY);
    await page.evaluate(() => document.querySelector('nav.plates a[href="#limits"]').focus());
    await page.waitForTimeout(500);
    assert.equal(await page.evaluate(() => window.scrollY), at, 'focus in the plate index scrolled the page');
    // A modifier click leaves this tab where it is (the browser opens the link elsewhere).
    const before = await page.evaluate(() => window.scrollY);
    const popup = ctx.waitForEvent('page', { timeout: 3000 }).catch(() => null);
    await nav('limits').click({ modifiers: ['ControlOrMeta'] });
    await page.waitForTimeout(1200);
    assert.equal(await page.evaluate(() => window.scrollY), before, 'no jump on a modifier click');
    await (await popup)?.close();
    // A short plate near the end, on a window tall enough that the page ends before it reaches the top:
    // the plate jumped to is still the one marked, not the last plate.
    const tail = await page.evaluate(
      () =>
        document.documentElement.scrollHeight -
        document.getElementById('use').getBoundingClientRect().top -
        scrollY,
    );
    await page.setViewportSize({ width, height: Math.round(tail + 100) });
    await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
    await page.waitForTimeout(300);
    await nav('use').click();
    await still(page);
    await page.waitForTimeout(300);
    assert.ok(
      await page.evaluate(() => innerHeight + scrollY >= document.documentElement.scrollHeight - 2),
      'at the end of the page',
    );
    assert.equal(await nav('use').getAttribute('aria-current'), 'location');
    await ctx.close();
  });
}
