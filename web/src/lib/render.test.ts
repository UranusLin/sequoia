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
const B = 'pq1a4e252e7b3d38e6b89c2055aab38c6ca7b24764738f7a78da7f6ab98eb7d8734';

describe('Render readers (real pages)', () => {
  it('pqboard: full ID from the link, text unescaped', () => {
    expect(parseBoard(page('board.md'))).toEqual([
      {
        height: 22,
        id: A,
        key: '407bb3cce77a1623',
        text: 'Welcome to the Sequoia demo board. This post was signed with SLH-DSA.',
        n: 0,
      },
    ]);
  });

  it('the council page names members in full; dense lists abbreviate 13+6', () => {
    expect(page('council-0.md')).toContain(`| [${A}](/r/slhgno/pqid:${A}) |`);
    expect(page('board.md')).toContain(`[${A.slice(0, 13)}...${A.slice(-6)}](/r/slhgno/pqid:${A})`);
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
      { height: 24, id: A, key: '407bb3cce77a1623', hash: DOC, note: 'demo attestation' },
    ]);
  });

  it('pqcouncil: council page with members and proposals', () => {
    const c = parseCouncil(page('council-0.md'))!;
    expect(c.title).toBe('Council 0');
    expect(c.threshold).toBe('2 of 2');
    expect(c.status).toBe('confirmed');
    expect(c.members).toEqual([
      { id: A, status: 'active', confirmed: 'yes, at height 14' },
      { id: B, status: 'active', confirmed: 'yes, at height 16' },
    ]);
    expect(c.proposals).toEqual([
      { n: 1, approvals: '1 of 2, open', text: 'Keep the relayer funded for another month' },
      {
        n: 0,
        approvals: '2 of 2, passed at height 16',
        text: 'Adopt post-quantum approval for the demo treasury',
      },
    ]);
  });

  it('pqconfig, pqvault and pqid key-value tables', () => {
    expect(keyValues(page('pqconfig.md'))).toEqual({
      'admin (full ID)': A,
      'pending admin (full ID)': 'none',
      message: "Set by the demo admin's post-quantum key",
    });
    expect(keyValues(page('vault-id.md')).balance).toBe('5000000ugnot');
    const id = keyValues(page('pqid-id.md'));
    expect(id['public key (base64)']).toBe(pk);
    expect(id['epoch (rotations)']).toBe('0');
  });

  it('pqid activity log: board nonce at the post height', () => {
    const a = parseActivity(page('pqid-id.md'));
    expect(a.find((x) => x.height === 22)).toEqual({
      height: 22,
      action: 'authorize',
      realm: 'gno.land/r/slhgno/pqboard',
      nonce: 0,
      key: '407bb3cce77a1623',
    });
  });
});
