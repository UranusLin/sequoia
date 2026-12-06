// Copies a few signed fixtures from the realms' generated test files
// (tools/fixturegen, CIRCL, chain ID "dev") into src/fixtures/realm-fixtures.json.
// Reads the committed files (git HEAD), so a mutant that tools/mutants.sh has
// applied to the working tree is never picked up. Run from web/: pnpm fixtures
import { writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..');

const wanted = {
  pqboard: ['k4_register', 'k4_p0', 'erin_p0'],
  pqvault: ['k4_w0'],
  pqnotary: ['k4_a0'],
  pqcouncil: ['k4_c0p0'],
  pqconfig: ['k4_accept0'],
};

const commit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
const out = { source: `r/*/fixtures_test.gno at ${commit} (tools/fixturegen)`, keys: {}, sigs: {} };
for (const [realm, names] of Object.entries(wanted)) {
  const src = execFileSync('git', ['show', `HEAD:r/${realm}/fixtures_test.gno`], {
    cwd: root,
    encoding: 'utf8',
  });
  for (const m of src.matchAll(/"(\w+)": \{param: "([^"]+)", pk: "([^"]+)", id: "([^"]+)"\}/g)) {
    out.keys[m[1]] = { param: m[2], pk: m[3], id: m[4] };
  }
  const re = /"(\w+)": \{\s*key: "(\w+)",\s*msg: "([^"]*)",\s*sig: "([^"]*)",\s*\}/g;
  const all = {};
  for (const m of src.matchAll(re)) all[m[1]] = { key: m[2], msg: m[3], sig: m[4] };
  const pick = names.length ? names : Object.keys(all).slice(0, 1);
  for (const n of pick) {
    if (!all[n]) throw new Error(`no fixture ${n} in ${realm}`);
    out.sigs[`${realm}/${n}`] = { realm, ...all[n] };
  }
}
writeFileSync(
  join(here, '..', 'src', 'fixtures', 'realm-fixtures.json'),
  JSON.stringify(out, null, 2) + '\n',
);
console.log(Object.keys(out.sigs).join('\n'));
