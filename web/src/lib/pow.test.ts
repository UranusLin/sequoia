import { describe, expect, it } from 'vitest';
import { leadingZeroBits, solve, solves } from './pow';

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

const GO_NONCE_12 = 12812n; // printed by the Go loop of guard.Solve for this token
