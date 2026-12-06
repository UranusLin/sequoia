// The readers against Render pages captured from gnodev (Gno v1.8.1) running
// the realms at this commit, by tools/dev-stack.sh.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { keyValues, parseActivity, parseBoard, parseCouncil, parseNotary } from './render';

const here = dirname(fileURLToPath(import.meta.url));
const page = (n: string) => readFileSync(join(here, '../chain/testdata', n), 'utf8');
const [ids, pk] = page('demo-ids.txt').trim().split('\n');
const [A, DOC] = ids.split(' ');
const B = 'pq1d7210a281f69429f277157782c57f988cb5320ebe96c4c39ac71b25165dc4063';

describe('Render readers (real pages)', () => {
  it('pqboard: full ID from the link, text unescaped', () => {
    expect(parseBoard(page('board.md'))).toEqual([
      {
        height: 21,
        id: A,
        key: '3c779c7e3bfb5060',
        text: 'Welcome to the Sequoia demo board. This post was signed with SLH-DSA.',
      },
    ]);
  });

  it('pqboard: escaped pipes and markdown characters', () => {
    const md = [
      '| height | author | key ID | text |',
      '|---|---|---|---|',
      '| 35 | [pq1abcdef0...cdef](/r/slhgno/pqid:pq1abcdef0123cdef) | `0011223344556677` | a \\| b \\<i\\> \\[x\\]\\(y\\) |',
    ].join('\n');
    expect(parseBoard(md)[0].text).toBe('a | b <i> [x](y)');
  });

  it('pqnotary: document page', () => {
    expect(parseNotary(page('notary-hash.md'))).toEqual([
      { height: 23, id: A, key: '3c779c7e3bfb5060', hash: DOC, note: 'demo attestation' },
    ]);
  });

  it('pqcouncil: council page with members and proposals', () => {
    const c = parseCouncil(page('council-0.md'))!;
    expect(c.title).toBe('Council 0');
    expect(c.threshold).toBe('2 of 2');
    expect(c.status).toBe('confirmed');
    expect(c.members).toEqual([
      { id: A, status: 'active', confirmed: 'yes, at height 13' },
      { id: B, status: 'active', confirmed: 'yes, at height 15' },
    ]);
    expect(c.proposals).toEqual([
      { n: 1, approvals: '1 of 2, open', text: 'Keep the relayer funded for another month' },
      {
        n: 0,
        approvals: '2 of 2, passed at height 15',
        text: 'Adopt post-quantum approval for the demo treasury',
      },
    ]);
  });

  it('pqconfig, pqvault and pqid key-value tables', () => {
    expect(keyValues(page('pqconfig.md'))).toEqual({
      admin: A,
      'pending admin': 'none',
      message: "Set by the demo admin's post-quantum key",
    });
    expect(keyValues(page('vault-id.md')).balance).toBe('5000000ugnot');
    const id = keyValues(page('pqid-id.md'));
    expect(id['public key (base64)']).toBe(pk);
    expect(id['epoch (rotations)']).toBe('0');
  });

  it('pqid activity log: board nonce at the post height', () => {
    const a = parseActivity(page('pqid-id.md'));
    expect(a.find((x) => x.height === 21)).toEqual({
      height: 21,
      action: 'authorize',
      realm: 'gno.land/r/slhgno/pqboard',
      nonce: 0,
      key: '3c779c7e3bfb5060',
    });
  });
});
