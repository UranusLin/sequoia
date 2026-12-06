// Proof of work for the relayer's Register and the demo funder (see
// relayer/internal/guard/pow.go): find a nonce such that
// SHA-256(challenge || u64be(nonce)) starts with `bits` zero bits. On average
// that takes 2^bits hashes, but any single search may take much more or much
// less (the count is geometric), so progress is shown as hashes tried, never
// as a percentage.
import { sha256 } from '@noble/hashes/sha2.js';

export type PowChallenge = { challenge: string; difficulty: number; expiresAt: number };
export type PowSolution = { challenge: string; nonce: string };
export type PowProgress = { tried: number; ms: number; bits: number; done?: boolean };

export function leadingZeroBits(h: Uint8Array): number {
  let n = 0;
  for (const c of h) {
    if (c === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(c) - 24;
  }
  return n;
}

/** Whether nonce solves token at `bits`. */
export function solves(token: Uint8Array, nonce: bigint, bits: number): boolean {
  const buf = new Uint8Array(token.length + 8);
  buf.set(token);
  new DataView(buf.buffer).setBigUint64(token.length, nonce);
  return leadingZeroBits(sha256(buf)) >= bits;
}

/**
 * Searches from nonce 0 and calls onProgress about every `every` ms with the
 * number of hashes tried. Synchronous: run it in a worker.
 */
export function solve(
  token: Uint8Array,
  bits: number,
  onProgress?: (tried: number, ms: number) => void,
  every = 250,
): { nonce: bigint; tried: number; ms: number } {
  const buf = new Uint8Array(token.length + 8);
  buf.set(token);
  const dv = new DataView(buf.buffer);
  const t0 = performance.now();
  let last = t0;
  for (let hi = 0; hi < 0x100000000; hi++) {
    dv.setUint32(token.length, hi);
    for (let lo = 0; lo < 0x100000000; lo++) {
      dv.setUint32(token.length + 4, lo);
      if (leadingZeroBits(sha256(buf)) >= bits) {
        const tried = hi * 0x100000000 + lo + 1;
        return { nonce: (BigInt(hi) << 32n) | BigInt(lo), tried, ms: performance.now() - t0 };
      }
      if ((lo & 0x3fff) === 0x3fff && onProgress) {
        const now = performance.now();
        if (now - last >= every) {
          last = now;
          onProgress(hi * 0x100000000 + lo + 1, now - t0);
        }
      }
    }
  }
  throw new Error('no solution');
}

const fmt = (n: number) => n.toLocaleString('en-US');

/** Honest progress text: bits, the expected count, hashes tried, rate and time; no percentage. */
export function powText(p: PowProgress): string {
  const rate = p.ms > 0 ? Math.round((p.tried / p.ms) * 1000) : 0;
  return (
    `${p.bits} bits (about ${fmt(2 ** p.bits)} hashes on average) · ${fmt(p.tried)} tried` +
    `${rate ? ` · ${fmt(rate)}/s` : ''} · ${(p.ms / 1000).toFixed(1)} s${p.done ? ' · solved' : ''}`
  );
}
