// Captures review screenshots of the built site (offline preview) with
// Playwright's Chromium. Fails if the page requests anything off localhost.
// Usage: pnpm build && pnpm screenshots   (starts vite preview on :5289)
import { chromium } from 'playwright';
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, '..', 'screenshots');
mkdirSync(out, { recursive: true });
const PORT = 5289;
const URL_ = `http://127.0.0.1:${PORT}/`;

const server = spawn(
  'pnpm',
  ['exec', 'vite', 'preview', '--port', String(PORT), '--strictPort', '--host', '127.0.0.1'],
  {
    cwd: join(here, '..'),
    stdio: 'ignore',
  },
);
const stop = () => server.kill('SIGTERM');
process.on('exit', stop);

async function waitUp() {
  for (let i = 0; i < 50; i++) {
    try {
      if ((await fetch(URL_)).ok) return;
    } catch {
      /* not yet */
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('preview server did not start');
}

const offsite = [];
const overflow = [];
const timings = {};

async function shoot(browser, vp, tag, save = true) {
  const ctx = await browser.newContext({ viewport: vp, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (!['127.0.0.1', 'localhost'].includes(u.hostname) && !['data:', 'blob:'].includes(u.protocol))
      offsite.push(r.url());
  });
  page.on('pageerror', (e) => console.error(`[${tag}] page error:`, e.message));
  await page.goto(URL_, { waitUntil: 'networkidle' });
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(3200); // the hero's rings ink in
  const snap = async (name) => {
    const [sw, iw] = await page.evaluate(() => [document.documentElement.scrollWidth, window.innerWidth]);
    if (sw > iw) overflow.push(`${tag} ${name}: page is ${sw}px wide in a ${iw}px viewport`);
    if (save) await page.screenshot({ path: join(out, `${name}-${tag}.png`) });
  };
  const at = async (sel, offset = 0) => {
    await page.evaluate(
      ([s, o]) => {
        const el = document.querySelector(s);
        window.scrollTo({ top: el.getBoundingClientRect().top + window.scrollY - o, behavior: 'instant' });
      },
      [sel, offset],
    );
    await page.waitForTimeout(250);
  };

  await snap('01-hero');
  await at('#how');
  await snap('02-how-it-works');
  await at('.specimen-msg', 20);
  await snap('03-message-specimen');

  // Board: generate, register, sign a post; capture mid-flow and done.
  await at('#board');
  await page.getByRole('button', { name: /Generate a key/ }).click();
  await page.getByRole('button', { name: /Register it/ }).waitFor();
  timings.keygen = await page.locator('text=/keygen \\d+ ms/').first().textContent();
  await page.getByRole('button', { name: /Register it/ }).click();
  await page.locator('.flow-active').first().waitFor();
  await at('.keypanel', 20);
  await snap('04-board-registering');
  await page.locator('.keypanel .ok').waitFor({ timeout: 60_000 });
  await page.getByRole('button', { name: 'Sign and post' }).click();
  await page.locator('.compose ~ .flow .flow-active').waitFor();
  await at('.compose', 20);
  await page.waitForTimeout(300);
  await snap('05-board-signing');
  await page.locator('.own-trace').waitFor({ timeout: 60_000 });
  timings.sign = await page.locator('.compose ~ .flow .flow-timer').first().textContent();
  await page.waitForTimeout(3000);
  await at('.compose ~ .flow', 20);
  await snap('06-board-posted');
  await at('.own-trace', 20);
  await snap('07-board-own-section');

  // Verify: a valid fixture, then a flipped bit in layer 3.
  await at('#verify');
  await page.locator('#verify select').first().selectOption('pqboard/k4_p0');
  await page.waitForTimeout(3000);
  await at('.verify-out', 20);
  await snap('08-verify-valid');
  await page.locator('#verify select').nth(1).selectOption('l3');
  await page.getByRole('button', { name: 'Flip one bit' }).click();
  await page.waitForTimeout(3000);
  await at('.verify-out', 20);
  await snap('09-verify-tampered');
  await at('#verify .legend', 40);
  await snap('10-verify-tampered-legend');

  // Council: second key, 2-of-2, propose (signed), approve with the second key.
  await at('#council');
  await page.getByRole('button', { name: /Set up a 2-of-2 council/ }).click();
  await page.getByRole('button', { name: /Propose as you/ }).waitFor({ timeout: 60_000 });
  await page.getByRole('button', { name: /Propose as you/ }).click();
  await page.locator('#council .tally li.ok').first().waitFor({ timeout: 60_000 });
  await page.getByRole('button', { name: /Approve as the second key/ }).click();
  await page.locator('#council .tally-state .ok').waitFor({ timeout: 60_000 });
  await at('#council .council', 20);
  await snap('14-council-passed');

  await at('#vault');
  await snap('11-vault');
  await at('#use');
  await snap('12-use');
  await at('#limits');
  await snap('13-limits');
  await ctx.close();
}

try {
  await waitUp();
  const browser = await chromium.launch();
  await shoot(browser, { width: 1440, height: 900 }, 'desktop');
  await shoot(browser, { width: 390, height: 844 }, 'mobile');
  await shoot(browser, { width: 375, height: 812 }, 'w375', false); // overflow check only
  await browser.close();
  console.log('timings', JSON.stringify(timings));
  if (overflow.length) {
    console.error('Horizontal overflow:', overflow);
    process.exitCode = 1;
  } else console.log('No horizontal overflow at 1440, 390 or 375 px.');
  if (offsite.length) {
    console.error('Off-site requests:', offsite);
    process.exitCode = 1;
  } else console.log('No off-site requests.');
} finally {
  stop();
}
