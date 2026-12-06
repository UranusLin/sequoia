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

/**
 * The most a Sequoia relayer or funder can ask for (guard.MaxDifficulty in
 * relayer/internal/guard). 2^40 hashes is weeks in a browser worker, so a
 * service asking for more is broken or hostile; the page refuses instead of
 * hashing forever.
 */
export const MAX_POW_BITS = 40;

/** Throws unless bits is a whole number of bits from 1 to MAX_POW_BITS. */
export function checkDifficulty(bits: unknown): number {
  if (typeof bits !== 'number' || !Number.isInteger(bits) || bits < 1 || bits > MAX_POW_BITS)
    throw new Error(
      `The service asks for ${String(bits)} bits of proof of work. This page refuses anything outside 1-${MAX_POW_BITS} bits (no Sequoia service can be set higher; 2^40 hashes would take weeks here).`,
    );
  return bits;
}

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
 * number of hashes tried. `stop`, checked as often, may end the search with
 * an error (the challenge expired). Synchronous: run it in a worker.
 */
export function solve(
  token: Uint8Array,
  bits: number,
  onProgress?: (tried: number, ms: number) => void,
  every = 250,
  stop?: () => string | null,
): { nonce: bigint; tried: number; ms: number } {
  checkDifficulty(bits);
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
      if ((lo & 0x3fff) === 0x3fff) {
        const now = performance.now();
        if (now - last >= every) {
          last = now;
          const why = stop?.();
          if (why) throw new Error(why);
          onProgress?.(hi * 0x100000000 + lo + 1, now - t0);
        }
      }
    }
  }
  throw new Error('no solution');
}

const fmt = (n: number) => n.toLocaleString('en-US');

const secs = (s: number) =>
  s < 10 ? `${s.toFixed(1)} s` : s < 120 ? `${Math.round(s)} s` : `${Math.round(s / 60)} min`;

/**
 * Honest progress text: bits, the expected count, hashes tried, rate,
 * elapsed time and the expected time at the measured rate; no percentage
 * (any one search may take much longer or shorter than the average).
 */
export function powText(p: PowProgress): string {
  const rate = p.ms > 0 ? Math.round((p.tried / p.ms) * 1000) : 0;
  const expected = rate && !p.done ? ` of about ${secs(2 ** p.bits / rate)} expected at this rate` : '';
  return (
    `${p.bits} bits (about ${fmt(2 ** p.bits)} hashes on average) · ${fmt(p.tried)} tried` +
    `${rate ? ` · ${fmt(rate)}/s` : ''} · ${secs(p.ms / 1000)} elapsed${expected}${p.done ? ' · solved' : ''}`
  );
}
