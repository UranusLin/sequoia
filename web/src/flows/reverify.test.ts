// reverifyPost against data captured from the dev stack: the board page, the
// realm's PostMessage(0), pqid.KeyAt and the post's transaction. The page
// encodes nothing; it checks the rebuilt bytes against the row and the
// transaction, then verifies.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { reverifyPost } from './reverify';
import { parseBoard } from '../lib/render';
import { fromB64, utf8 } from '../lib/bytes';
import { verify } from '../crypto/slh';
import { PQID_CONTEXT } from '../lib/message';
import { defaultRealms } from '../chain/config';
import type { ChainClient } from '../chain/types';

const here = dirname(fileURLToPath(import.meta.url));
const data = (n: string) => readFileSync(join(here, '../chain/testdata', n), 'utf8');

function fakeClient(evals: Record<string, string>): ChainClient {
  return {
    kind: 'rpc',
    chainId: 'dev',
    label: 'captured',
    height: async () => 100,
    render: async () => data('board.md'),
    eval: async (realm, expr) => {
      const v = evals[`${realm}.${expr}`];
      if (v == null) throw new Error(`unexpected eval ${realm}.${expr}`);
      return v;
    },
    relay: async () => {
      throw new Error('no relay');
    },
    txStatus: async () => ({ state: 'pending' }),
    blockTxs: async () => [fromB64(data('board-post-tx.b64').trim())],
  };
}

const [ids] = data('demo-ids.txt').trim().split('\n');
const A = ids.split(' ')[0];
const evals = {
  [`${defaultRealms.pqboard}.PostMessage(0)`]: data('board-postmessage.txt'),
  [`${defaultRealms.pqid}.KeyAt(${JSON.stringify(A)}, 0)`]: data('keyat-0.txt'),
};
const noble = (pk: Uint8Array, m: Uint8Array, s: Uint8Array) => verify(pk, m, s, utf8(PQID_CONTEXT));

describe('reverifyPost (captured from the dev stack)', () => {
  it('rebuilds nothing itself and the signature verifies', async () => {
    const [row] = parseBoard(data('board.md'));
    const r = await reverifyPost(fakeClient(evals), defaultRealms, row, noble);
    expect(r.valid).toBe(true);
    expect(noble(r.pk, r.msg, r.sig)).toBe(true);
    expect(r.epoch).toBe(0n);
    expect(r.nonce).toBe(0n);
    expect(r.sources[0]).toContain('pqboard.PostMessage(0)');
  });

  it('refuses when the rebuilt message does not match the row', async () => {
    const [row] = parseBoard(data('board.md'));
    // Another post number's bytes would name other fields; a row whose key ID differs is refused.
    await expect(
      reverifyPost(fakeClient(evals), defaultRealms, { ...row, key: '0000000000000000' }, noble),
    ).rejects.toThrow(/key ID/);
    // A row whose text differs finds no such transaction.
    await expect(
      reverifyPost(fakeClient(evals), defaultRealms, { ...row, text: 'something else' }, noble),
    ).rejects.toThrow(/no pqboard.Post/);
  });
});
