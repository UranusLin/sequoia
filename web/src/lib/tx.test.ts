// A real pqboard.Post transaction from a gnodev block (tools/dev-stack.sh),
// decoded and its signature re-verified against the message rebuilt by
// lib/encode.ts: the "verify a live post" path, offline.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';
import { msgCalls } from './tx';
import { encodeMessage } from './encode';
import { fromB64, utf8 } from './bytes';
import { verify } from '../crypto/slh';
import { PQID_CONTEXT } from './message';

const here = dirname(fileURLToPath(import.meta.url));
const data = (n: string) => readFileSync(join(here, '../chain/testdata', n), 'utf8');
const DEADLINE = 120n; // the post's deadline, as tools/dev-stack.sh signed it (height + TTL)

describe('msgCalls', () => {
  it('reads a real pqboard.Post MsgCall and its signature verifies', () => {
    const tx = fromB64(data('board-post-tx.b64').trim());
    const [call, ...rest] = msgCalls(tx);
    expect(rest).toEqual([]);
    expect(call.pkgPath).toBe('gno.land/r/slhgno/pqboard');
    expect(call.func).toBe('Post');
    const [ids, pkB64] = data('demo-ids.txt').trim().split('\n');
    const id = ids.split(' ')[0];
    expect(call.args.slice(0, 3)).toEqual([
      id,
      'Welcome to the Sequoia demo board. This post was signed with SLH-DSA.',
      DEADLINE.toString(),
    ]);
    const sig = fromB64(call.args[3]);
    expect(sig.length).toBe(7856);
    const pk = fromB64(pkB64);
    const msg = (nonce: bigint) =>
      encodeMessage(
        'dev',
        'gno.land/r/slhgno/pqid',
        'authorize',
        'gno.land/r/slhgno/pqboard',
        id,
        0n,
        sha256(pk),
        nonce,
        DEADLINE,
        utf8(`post|${call.args[1]}`),
      );
    expect(verify(pk, msg(0n), sig, utf8(PQID_CONTEXT))).toBe(true);
    expect(verify(pk, msg(1n), sig, utf8(PQID_CONTEXT))).toBe(false);
  });

  it('refuses truncated input', () => {
    const tx = fromB64(data('board-post-tx.b64').trim());
    expect(() => msgCalls(tx.subarray(0, 100))).toThrow();
  });
});
