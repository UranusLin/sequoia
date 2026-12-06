import { describe, expect, it } from 'vitest';
import { checkDifficulty, leadingZeroBits, MAX_POW_BITS, powText, solve, solves } from './pow';

describe('proof of work', () => {
  it('counts leading zero bits', () => {
    expect(leadingZeroBits(new Uint8Array([0, 0x10, 1]))).toBe(11);
    expect(leadingZeroBits(new Uint8Array([0x80]))).toBe(0);
    expect(leadingZeroBits(new Uint8Array([0, 0]))).toBe(16);
  });
  it('finds a nonce that the Go side would accept', () => {
    const tok = new TextEncoder().encode('challenge-token');
    const r = solve(tok, 12);
    expect(solves(tok, r.nonce, 12)).toBe(true);
    expect(r.tried).toBe(Number(r.nonce) + 1);
    // The first solution: every smaller nonce fails.
    for (let n = 0n; n < r.nonce; n++) expect(solves(tok, n, 12)).toBe(false);
  });
  it('matches the Go solver on a fixed token', () => {
    // guard.Solve([]byte("challenge-token"), 12) and pqsign's solvePow give
    // the same first nonce: both hash token || u64be(nonce) with SHA-256.
    const tok = new TextEncoder().encode('challenge-token');
    expect(solve(tok, 12).nonce).toBe(GO_NONCE_12);
  });
});

describe('proof-of-work bounds and progress', () => {
  it('caps the difficulty at 40 bits, the most a service can be set to', () => {
    expect(MAX_POW_BITS).toBe(40);
    expect(checkDifficulty(40)).toBe(40);
    for (const bad of [41, 255, 0, -1, 1.5, NaN, '21'])
      expect(() => checkDifficulty(bad)).toThrow(/1-40 bits/);
    expect(() => solve(new Uint8Array(3), 255)).toThrow(/1-40 bits/);
  });
  it('stops when told to (the challenge expired)', () => {
    let calls = 0;
    expect(() => solve(new Uint8Array(91), 40, undefined, 0, () => (++calls > 2 ? 'expired' : null))).toThrow(
      'expired',
    );
  });
  it('shows elapsed and expected time, never a percentage', () => {
    const t = powText({ tried: 920_000, ms: 2000, bits: 21 });
    expect(t).toContain('2.0 s elapsed');
    expect(t).toContain('of about 4.6 s expected at this rate');
    expect(t).not.toContain('%');
    expect(powText({ tried: 3_000_000, ms: 6500, bits: 21, done: true })).toMatch(/6\.5 s elapsed · solved$/);
  });
});

const GO_NONCE_12 = 12812n; // printed by the Go loop of guard.Solve for this token
