// The pre-sign registry cross-check (a node whose Digest helper returns a
// future nonce or another epoch is refused) and the relayer's proof of work
// for Register.
import { describe, expect, it } from 'vitest';
import { keygen, sign } from '../crypto/slh';
import { fromB64, toB64 } from '../lib/bytes';
import { encodeMessage } from '../lib/encode';
import { parseMessage } from '../lib/message';
import { MAX_POW_BITS, solve } from '../lib/pow';
import { standaloneId, PARAM_128S } from '../lib/ids';
import { MockChain } from '../chain/mock';
import { defaultRealms as R } from '../chain/config';
import { evalString } from '../chain/types';
import type { PowSolution } from '../lib/pow';
import {
  checkPostCooldown,
  deadlineFromNow,
  postSpec,
  registerSpec,
  signedCall,
  solveChallenge,
  TTL,
  type Signer,
  type Step,
} from './signedCall';

function signer(): Signer {
  const { pk, sk } = keygen();
  return { pk, sign: async (m) => sign(sk, m) };
}

/** A node that answers Digest helpers with one field changed, and the registry's read functions honestly. */
function lyingDigests(chain: MockChain, change: { nonce?: bigint; epoch?: bigint }): MockChain {
  const lying = Object.create(chain) as MockChain;
  lying.eval = async (realm, expr) => {
    const raw = await chain.eval(realm, expr);
    if (!/^Digest/.test(expr)) return raw;
    const m = parseMessage(fromB64(evalString(raw)));
    const b = encodeMessage(
      m.chainId,
      m.pqidPath,
      m.action,
      m.caller,
      m.id,
      m.epoch + (change.epoch ?? 0n),
      m.keyHash,
      m.nonce + (change.nonce ?? 0n),
      m.deadline,
      m.payload,
    );
    return `(${JSON.stringify(toB64(b))} string)`;
  };
  return lying;
}

describe('registry cross-check before signing', () => {
  it('refuses a future nonce or another epoch from a Digest helper, and signs nothing', async () => {
    const chain = new MockChain('dev', R, 1);
    const s = signer();
    await signedCall(chain, R, registerSpec(R, s.pk, await deadlineFromNow(chain)), s);
    const id = standaloneId(PARAM_128S, s.pk);
    let signed = 0;
    const spy: Signer = { pk: s.pk, sign: async (m) => (signed++, s.sign(m)) };
    for (const [change, want] of [
      [{ nonce: 1n }, /nonce 1, pqid.RealmNonceOf.* says 0/],
      [{ epoch: 1n }, /epoch 1, pqid.EpochOf says 0/],
    ] as const) {
      await expect(
        signedCall(lyingDigests(chain, change), R, postSpec(R, id, 'hi', await deadlineFromNow(chain)), spy),
      ).rejects.toThrow(want);
    }
    expect(signed).toBe(0);
    // Honest digests pass.
    await signedCall(chain, R, postSpec(R, id, 'hi', await deadlineFromNow(chain)), spy);
    expect(signed).toBe(1);
  });

  it('refuses a register message at a non-zero nonce, or for an identity that already exists', async () => {
    const chain = new MockChain('dev', R, 1);
    const s = signer();
    await expect(
      signedCall(
        lyingDigests(chain, { nonce: 3n }),
        R,
        registerSpec(R, s.pk, await deadlineFromNow(chain)),
        s,
      ),
    ).rejects.toThrow(/epoch 0 and nonce 0/);
    await signedCall(chain, R, registerSpec(R, s.pk, await deadlineFromNow(chain)), s);
    // A node that still serves a register digest for an existing identity.
    const stale = Object.create(chain) as MockChain;
    const fresh = new MockChain('dev', R, 1);
    stale.eval = (realm, expr) =>
      /^DigestRegister/.test(expr) ? fresh.eval(realm, expr) : chain.eval(realm, expr);
    await expect(
      signedCall(stale, R, registerSpec(R, s.pk, await deadlineFromNow(chain)), s),
    ).rejects.toThrow(/Status says "active"/);
  });

  it('uses a short deadline', () => expect(TTL).toBeLessThanOrEqual(50));
});

describe('proof of work for Register', () => {
  it('solves the relayer challenge before fetching the bytes to sign, and sends it with the call; other calls send none', async () => {
    const chain = new MockChain('dev', R, 1);
    const sent: (PowSolution | undefined)[] = [];
    const withRelayer = Object.create(chain) as MockChain & {
      powChallenge(subject: string): Promise<{ challenge: string; difficulty: number; expiresAt: number }>;
    };
    let subject = '';
    // What reached the node and the relayer, in order.
    const calls: string[] = [];
    withRelayer.eval = async (realm, expr) => {
      if (/^Digest/.test(expr)) calls.push('digest');
      return chain.eval(realm, expr);
    };
    withRelayer.powChallenge = async (s) => {
      calls.push('challenge');
      subject = s;
      return { challenge: toB64(new TextEncoder().encode('tok')), difficulty: 8, expiresAt: 0 };
    };
    withRelayer.relay = (realm, func, args, pow) => {
      sent.push(pow);
      return chain.relay(realm, func, args);
    };
    const s = signer();
    const steps: Step[] = [];
    await signedCall(
      withRelayer,
      R,
      registerSpec(R, s.pk, await deadlineFromNow(chain)),
      s,
      (st, _m, _c, p) => {
        steps.push(st);
        if (p?.done) expect(p.bits).toBe(8);
      },
      async (token, bits, onProgress) => {
        const r = solve(token, bits);
        onProgress({ tried: r.tried, ms: r.ms });
        return { nonce: r.nonce.toString(), tried: r.tried, ms: r.ms };
      },
    );
    expect(subject).toBe(toB64(s.pk));
    // The proof of work is over before the bytes to sign are fetched.
    expect(calls).toEqual(['challenge', 'digest']);
    expect(steps).toContain('pow');
    expect(steps.lastIndexOf('pow')).toBeLessThan(steps.indexOf('digest'));
    expect(steps.indexOf('digest')).toBeLessThan(steps.indexOf('sign'));
    expect(steps.indexOf('sign')).toBeLessThan(steps.indexOf('relay'));
    expect(sent[0]?.challenge).toBe(toB64(new TextEncoder().encode('tok')));
    const id = standaloneId(PARAM_128S, s.pk);
    await signedCall(withRelayer, R, postSpec(R, id, 'hi', await deadlineFromNow(chain)), s);
    expect(sent[1]).toBeUndefined();
    expect(fromB64(sent[0]!.challenge).length).toBe(3);
  });
});

describe('proof-of-work difficulty cap', () => {
  it('refuses a challenge above 40 bits (or not a whole number) before hashing anything', async () => {
    const chain = new MockChain('dev', R, 1);
    for (const difficulty of [255, MAX_POW_BITS + 1, 0, 21.5]) {
      const hostile = Object.create(chain) as MockChain & {
        powChallenge(s: string): Promise<{ challenge: string; difficulty: number; expiresAt: number }>;
      };
      hostile.powChallenge = async () => ({ challenge: toB64(new Uint8Array(91)), difficulty, expiresAt: 0 });
      let hashed = false;
      await expect(
        solveChallenge(
          hostile,
          'pk',
          () => {},
          async () => {
            hashed = true;
            return { nonce: '0', tried: 0, ms: 0 };
          },
        ),
      ).rejects.toThrow(/refuses anything outside 1-40 bits/);
      expect(hashed).toBe(false);
    }
  });
});

describe('board cooldown, checked before signing a post', () => {
  it('reads NextPostAt and refuses a post inside the cooldown without signing or relaying it', async () => {
    const chain = new MockChain('dev', R, 1);
    const s = signer();
    const id = standaloneId(PARAM_128S, s.pk);
    await signedCall(chain, R, registerSpec(R, s.pk, await deadlineFromNow(chain)), s);
    // A new identity has never posted.
    await expect(checkPostCooldown(chain, R, id)).resolves.toBeUndefined();
    const first = await signedCall(chain, R, postSpec(R, id, 'one', await deadlineFromNow(chain)), s);
    const next = first.relay.height + 10;
    const relays = chain.relays.length;
    const err = await checkPostCooldown(chain, R, id).catch((e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    // Board parses "cooldown" and "post again at height N" from this message.
    expect((err as Error).message).toMatch(new RegExp(`cooldown; ${id} may post again at height ${next}\\b`));
    expect((err as Error).message).toMatch(/nothing was signed or sent/);
    expect(chain.relays.length).toBe(relays);
    chain.previewAdvance(9);
    await expect(checkPostCooldown(chain, R, id)).resolves.toBeUndefined();
  });

  it('compares NextPostAt with the height the post would execute at, for either kind of client', async () => {
    // pqboard.Post refuses when runtime.ChainHeight() < NextPostAt(id), at the height it executes at.
    const next = 20;
    const at = (kind: 'mock' | 'rpc', height: number) =>
      ({
        kind,
        chainId: 'dev',
        height: async () => height,
        eval: async () => `(${next} int64)`,
      }) as unknown as MockChain;
    // The simulator executes the next call at height() itself.
    await expect(checkPostCooldown(at('mock', 19), R, 'pq1x')).rejects.toThrow(/cooldown/);
    await expect(checkPostCooldown(at('mock', 20), R, 'pq1x')).resolves.toBeUndefined();
    // A node reports its latest committed block; a call sent now executes in the next one, at the earliest.
    await expect(checkPostCooldown(at('rpc', 18), R, 'pq1x')).rejects.toThrow(
      /may post again at height 20 \(the chain is at height 18\)/,
    );
    await expect(checkPostCooldown(at('rpc', 19), R, 'pq1x')).resolves.toBeUndefined();
  });
});
