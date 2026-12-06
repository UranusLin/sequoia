// Review screenshots of the site against the live local stack
// (tools/dev-stack.sh), with Playwright's Chromium. Builds into dist-live,
// serves it on 127.0.0.1:5289, runs the flows for real (register, post,
// attest, fund, withdraw), and writes web/screenshots/*.png at 1440x900 and
// 390x844. Files whose content came from the chain have "live" in the name.
// Also checks for horizontal overflow at 1440, 1024, 768, 390 and 375 px, and
// fails if the page requests anything that is not on localhost.
// Usage: tools/dev-stack.sh && pnpm screenshots
import { chromium } from 'playwright';
import { mkdirSync, readdirSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, serve } from './serve.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, '..', 'screenshots');
mkdirSync(out, { recursive: true });
for (const f of readdirSync(out)) if (f.endsWith('.png')) rmSync(join(out, f));

await build({ outDir: 'dist-live' });
const server = await serve({ outDir: 'dist-live', port: 5289 });

const offsite = [];
const overflow = [];
const timings = {};
const SIGN = 90_000;

async function shoot(browser, vp, tag, save) {
  const ctx = await browser.newContext({ viewport: vp, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (!['127.0.0.1', 'localhost'].includes(u.hostname) && !['data:', 'blob:'].includes(u.protocol))
      offsite.push(r.url());
  });
  page.on('pageerror', (e) => console.error(`[${tag}] page error:`, e.message));
  await page.goto(server.url, { waitUntil: 'networkidle' });
  await page.evaluate(() => document.fonts.ready);
  await page.locator('.netstate-live .dot-ok').waitFor({ timeout: 15_000 });
  await page.waitForTimeout(3200); // the hero's rings ink in
  const check = async (name) => {
    const [sw, iw] = await page.evaluate(() => [document.documentElement.scrollWidth, window.innerWidth]);
    if (sw > iw) overflow.push(`${tag} ${name}: page is ${sw}px wide in a ${iw}px viewport`);
    const wide = await page.evaluate(() =>
      [...document.querySelectorAll('main *')]
        .filter((el) => {
          const r = el.getBoundingClientRect();
          return r.width > 0 && r.right > window.innerWidth + 1 && !el.closest('.table-wrap, .cmd, pre');
        })
        .slice(0, 3)
        .map((el) => `${el.tagName.toLowerCase()}.${[...el.classList].join('.')}`),
    );
    if (wide.length) overflow.push(`${tag} ${name}: elements past the right edge: ${wide.join(', ')}`);
  };
  const snap = async (name) => {
    await check(name);
    if (save) await page.screenshot({ path: join(out, `${name}-${tag}.png`) });
  };
  const at = async (sel, offset = 16) => {
    await page.evaluate(
      ([s, o]) => {
        const el = document.querySelector(s);
        window.scrollTo({ top: el.getBoundingClientRect().top + window.scrollY - o, behavior: 'instant' });
      },
      [sel, offset],
    );
    await page.waitForTimeout(300);
  };

  await snap('01-hero-live');

  // Board: generate, register, sign a post; all through the relayer.
  await at('#board');
  await page.getByRole('button', { name: /^Generate a key/ }).click();
  await page.getByRole('button', { name: /Register it \(relayed\)/ }).click();
  await page.locator('.keypanel .ok').waitFor({ timeout: SIGN });
  await page.locator('.compose textarea').fill(`Posted from a ${vp.width}px browser with no account.`);
  await page.getByRole('button', { name: 'Sign and post' }).click();
  await page.locator('.posts li.post-mine').waitFor({ timeout: SIGN });
  timings[`sign-${tag}`] = await page.locator('.compose ~ .flow .flow-timer').first().textContent();
  await page.waitForTimeout(3200); // the small cross-section inks in
  await at('.compose ~ .flow');
  await snap('02-board-posted-live');
  await at('.board');
  await snap('03-board-list-live');

  // Notary: a file hashed in the page, attested, looked up.
  await at('#notary');
  await page.locator('#notary .dropzone input[type=file]').setInputFiles({
    name: 'minutes.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from(`minutes ${Date.now()}\n`),
  });
  await page.getByRole('button', { name: 'Sign and attest' }).click();
  await page.locator('#notary .lookup tbody tr').first().waitFor({ timeout: SIGN });
  await at('#notary .dropzone', 40);
  await snap('04-notary-live');

  // Vault: fund my identity (demo funder), then withdraw part of it.
  await at('#vault');
  await page.getByRole('button', { name: /Fund my identity/ }).click();
  await page.locator('#vault .actions .mono', { hasText: 'deposited' }).waitFor({ timeout: 60_000 });
  await page.getByRole('button', { name: 'Sign and withdraw' }).click();
  await page.locator('#vault .receipt').waitFor({ timeout: SIGN });
  await page.waitForTimeout(2500);
  await page.locator('#vault .form-grid .link').click();
  await page.waitForTimeout(600);
  await at('#vault .readout');
  await snap('05-vault-live');

  await at('#council');
  await page.locator('#council .readout tbody tr').first().waitFor();
  await at('#council .readout');
  await snap('06-council-live');
  await at('#admin');
  await page.locator('#admin .readout .specimen').waitFor();
  await at('#admin .readout');
  await snap('07-admin-live');

  // Verify: a valid fixture, then a flipped bit in layer 3 (pure browser).
  await at('#verify');
  await page.locator('#verify .verify-inputs select').first().selectOption('pqboard/k4_p0');
  await page.waitForTimeout(3000);
  await at('.verify-out');
  await snap('08-verify-valid');
  await page.locator('#verify .verify-inputs select').nth(1).selectOption('l3');
  await page.getByRole('button', { name: 'Flip one bit' }).click();
  await page.waitForTimeout(3000);
  await at('.verify-out');
  await snap('09-verify-tampered');
  // And a live post re-verified from the chain.
  await at('.live-verify');
  await page.locator('.live-verify button.link').click();
  await page.waitForTimeout(500);
  await page.locator('.live-verify select').selectOption({ index: 1 });
  await page.getByRole('button', { name: 'Re-verify from the chain' }).click();
  await page.locator('.live-verify .sources').waitFor({ timeout: 30_000 });
  await page.waitForTimeout(3000);
  await at('.live-verify');
  await snap('10-verify-live-post-live');

  await at('#limits');
  await snap('11-limits');
  await ctx.close();
}

try {
  const browser = await chromium.launch();
  await shoot(browser, { width: 1440, height: 900 }, 'desktop', true);
  await shoot(browser, { width: 390, height: 844 }, 'mobile', true);
  for (const w of [1024, 768, 375]) await shoot(browser, { width: w, height: 900 }, `w${w}`, false);
  await browser.close();
  console.log('timings', JSON.stringify(timings));
  if (overflow.length) {
    console.error('Horizontal overflow:', overflow);
    process.exitCode = 1;
  } else console.log('No horizontal overflow at 1440, 1024, 768, 390 or 375 px.');
  if (offsite.length) {
    console.error('Off-site requests:', offsite);
    process.exitCode = 1;
  } else console.log('No off-site requests.');
} finally {
  server.stop();
}
