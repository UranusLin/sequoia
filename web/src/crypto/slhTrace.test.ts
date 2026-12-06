import { describe, expect, it } from 'vitest';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import fixtures from '../fixtures/realm-fixtures.json';
import { fromB64, utf8 } from '../lib/bytes';
import { PQID_CONTEXT } from '../lib/message';
import { P, firstDivergence, regionOf, traceVerify, type Trace } from './slhTrace';

const ctx = utf8(PQID_CONTEXT);
const fx = fixtures.sigs['pqboard/k4_p0'];
const pk = fromB64(fixtures.keys[fx.key as 'k4'].pk);
const msg = fromB64(fx.msg);
const sig = fromB64(fx.sig);

function flip(b: Uint8Array, at: number): Uint8Array {
  const c = b.slice();
  c[at] ^= 1;
  return c;
}

const okTrace = (t: Trace) => {
  if (!t.ok) throw new Error(t.error);
  return t;
};

describe('traceVerify', () => {
  it('accepts every repo fixture, as noble does', () => {
    for (const [name, f] of Object.entries(fixtures.sigs)) {
      const k = fromB64(fixtures.keys[f.key as keyof typeof fixtures.keys].pk);
      const t = okTrace(traceVerify(k, fromB64(f.msg), fromB64(f.sig), ctx));
      expect(t.valid, name).toBe(true);
      expect(slh_dsa_sha2_128s.verify(fromB64(f.sig), fromB64(f.msg), k, { context: ctx }), name).toBe(true);
    }
  });

  it('has 7 rings, 14 FORS trees and real hash counts', () => {
    const t = okTrace(traceVerify(pk, msg, sig, ctx));
    expect(t.rings).toHaveLength(P.d);
    expect(t.core.trees).toHaveLength(P.k);
    expect(t.core.hashes).toBe(14 + 14 * 12 + 1);
    for (const r of t.rings) {
      expect(r.hashes).toBe(r.chainSteps + 1 + P.hp);
      expect(r.authRange[1] - r.wotsRange[0]).toBe(P.xmssSigLen);
    }
    expect(t.rings[6].out).toEqual(t.bark.expected);
    expect(t.rings[6].authRange[1]).toBe(P.sigLen);
    expect(t.totalHashes).toBe(t.digest.hashes + t.core.hashes + t.rings.reduce((s, r) => s + r.hashes, 0));
  });

  it('rejects wrong context, message and lengths', () => {
    expect(okTrace(traceVerify(pk, msg, sig, utf8('pqid/v2'))).valid).toBe(false);
    expect(okTrace(traceVerify(pk, flip(msg, 3), sig, ctx)).valid).toBe(false);
    expect(traceVerify(pk, msg, sig.subarray(1), ctx).ok).toBe(false);
    expect(traceVerify(pk.subarray(1), msg, sig, ctx).ok).toBe(false);
  });

  it('locates a flipped bit at the stage that holds it (the repo flip matrix)', () => {
    const ref = traceVerify(pk, msg, sig, ctx);
    const cases: [number, string][] = [
      [0, 'digest'],
      [15, 'digest'],
    ];
    for (let i = 0; i < P.k; i++) {
      const off = P.n + i * 13 * P.n;
      cases.push([off, 'core'], [off + P.n + 5, 'core']); // secret value, auth path
    }
    for (let j = 0; j < P.d; j++) {
      const base = P.n + P.forsSigLen + j * P.xmssSigLen;
      cases.push([base, `ring${j}`]); // first WOTS+ value
      cases.push([base + 34 * P.n + 3, `ring${j}`]); // last WOTS+ value
      cases.push([base + 35 * P.n + 7, `ring${j}`]); // auth path
    }
    for (const [at, want] of cases) {
      const t = okTrace(traceVerify(pk, msg, flip(sig, at), ctx));
      expect(t.valid, `byte ${at}`).toBe(false);
      expect(firstDivergence(t, ref), `byte ${at}`).toBe(want);
      expect(regionOf(at)).toBe(want);
    }
    expect(firstDivergence(ref, ref)).toBeNull();
    expect(firstDivergence(okTrace(traceVerify(pk, flip(msg, 0), sig, ctx)), ref)).toBe('digest');
  });

  it('verifies a fresh noble signature', () => {
    const seed = new Uint8Array(48).fill(7);
    const keys = slh_dsa_sha2_128s.keygen(seed);
    const m = utf8('hello from the browser');
    const s = slh_dsa_sha2_128s.sign(m, keys.secretKey, { context: ctx });
    expect(okTrace(traceVerify(keys.publicKey, m, s, ctx)).valid).toBe(true);
    expect(okTrace(traceVerify(keys.publicKey, m, s, new Uint8Array())).valid).toBe(false);
  });
});
