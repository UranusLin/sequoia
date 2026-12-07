import { describe, expect, it } from 'vitest';
import fixtures from '../fixtures/realm-fixtures.json';
import { fromB64, fromUtf8, toB64 } from '../lib/bytes';
import { parseMessage } from '../lib/message';
import { keygen, sign } from '../crypto/slh';
import { standaloneId, PARAM_128S } from '../lib/ids';
import { defaultRealms as R } from './config';
import { MockChain, parseCall } from './mock';
import { evalInt, evalString } from './types';
import {
  approveSpec,
  proposeSpec,
  attestSpec,
  deadlineFromNow,
  postSpec,
  registerSpec,
  setMessageSpec,
  signedCall,
  withdrawSpec,
  type Signer,
} from '../flows/signedCall';

const k4 = fixtures.keys.k4;
const fx = (n: keyof typeof fixtures.sigs) => fixtures.sigs[n];

function signer(): Signer {
  const { pk, sk } = keygen();
  return { pk, sign: async (m) => sign(sk, m) };
}

describe('MockChain encoder matches the repo fixtures byte for byte', () => {
  it('register, then a board post signed by CIRCL', async () => {
    const reg = parseMessage(fromB64(fx('pqboard/k4_register').msg));
    const chain = new MockChain('dev', R, 1);
    const d = await chain.eval(R.pqid, `DigestRegister("${k4.param}", "${k4.pk}", ${reg.deadline})`);
    expect(evalString(d)).toBe(fx('pqboard/k4_register').msg);
    await chain.relay(R.pqid, 'Register', [
      k4.param,
      k4.pk,
      String(reg.deadline),
      fx('pqboard/k4_register').sig,
    ]);

    const post = parseMessage(fromB64(fx('pqboard/k4_p0').msg));
    const text = fromUtf8(post.payload).slice('post|'.length);
    const p = await chain.eval(
      R.pqboard,
      `DigestPost(${JSON.stringify(k4.id)}, ${JSON.stringify(text)}, ${post.deadline})`,
    );
    expect(evalString(p)).toBe(fx('pqboard/k4_p0').msg);
    const res = await chain.relay(R.pqboard, 'Post', [
      k4.id,
      text,
      String(post.deadline),
      fx('pqboard/k4_p0').sig,
    ]);
    expect(res.preview).toBe(true);
    expect(res.gasUsed).toBe(56_691_362);
    expect(await chain.render(R.pqboard, '')).toContain(text);
    // replay is refused: the nonce moved
    await expect(
      chain.relay(R.pqboard, 'Post', [k4.id, text, String(post.deadline), fx('pqboard/k4_p0').sig]),
    ).rejects.toThrow(/cooldown|invalid signature/);
  });
});

describe('flows against MockChain', () => {
  it('register and post with a browser key; refuses a tampered digest', async () => {
    const chain = new MockChain('dev', R, 10);
    const s = signer();
    const id = standaloneId(PARAM_128S, s.pk);
    const steps: string[] = [];
    const reg = await signedCall(chain, R, registerSpec(R, s.pk, await deadlineFromNow(chain)), s, (x) =>
      steps.push(x),
    );
    expect(steps).toEqual(['digest', 'check', 'sign', 'relay', 'done']);
    expect(reg.message.id).toBe(id);
    expect(evalString(await chain.eval(R.pqid, `Status("${id}")`))).toBe('active');

    const r = await signedCall(chain, R, postSpec(R, id, 'first post', await deadlineFromNow(chain)), s);
    expect(r.relay.hash).toMatch(/^[0-9A-F]{64}$/);
    expect(await chain.txStatus(r.relay.hash)).toMatchObject({ state: 'committed' });

    // cooldown
    await expect(
      signedCall(chain, R, postSpec(R, id, 'second', await deadlineFromNow(chain)), s),
    ).rejects.toThrow(/cooldown/);

    // A node that returns the digest for different text is refused before signing.
    const lying = Object.create(chain) as MockChain;
    lying.eval = (realm, expr) => chain.eval(realm, expr.replace('"third"', '"evil"'));
    chain.previewAdvance(10);
    let signed = false;
    const spy: Signer = { pk: s.pk, sign: async (m) => ((signed = true), s.sign(m)) };
    await expect(
      signedCall(lying, R, postSpec(R, id, 'third', await deadlineFromNow(chain)), spy),
    ).rejects.toThrow(/refused to sign: payload/);
    expect(signed).toBe(false);
  });

  it('refuses a signature by another key, and an expired deadline', async () => {
    const chain = new MockChain('dev', R, 10);
    const a = signer();
    const b = signer();
    const id = standaloneId(PARAM_128S, a.pk);
    await signedCall(chain, R, registerSpec(R, a.pk, await deadlineFromNow(chain)), a);
    const wrong: Signer = { pk: a.pk, sign: b.sign };
    await expect(
      signedCall(chain, R, postSpec(R, id, 'hi', await deadlineFromNow(chain)), wrong),
    ).rejects.toThrow(/invalid signature for gno.land\/r\/slhgno\/pqboard/);
    await expect(chain.eval(R.pqboard, `DigestPost("${id}", "hi", 5)`)).rejects.toThrow(/expired/);
  });

  it('vault, notary, council and admin', async () => {
    const chain = new MockChain('dev', R, 10);
    const a = signer();
    const b = signer();
    const idA = standaloneId(PARAM_128S, a.pk);
    const idB = standaloneId(PARAM_128S, b.pk);
    await signedCall(chain, R, registerSpec(R, a.pk, await deadlineFromNow(chain)), a);
    await signedCall(chain, R, registerSpec(R, b.pk, await deadlineFromNow(chain)), b);

    chain.previewDeposit(idA, 5_000_000);
    const to = 'g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d';
    await signedCall(chain, R, withdrawSpec(R, idA, to, 1_000_000, await deadlineFromNow(chain)), a);
    expect(evalInt(await chain.eval(R.pqvault, `BalanceOf("${idA}")`))).toBe(4_000_000);
    await expect(
      signedCall(chain, R, withdrawSpec(R, idA, to, 1, await deadlineFromNow(chain)), b),
    ).rejects.toThrow(/refused to sign: key/); // b's key is not the identity's key: refused before signing

    const hash = 'ab'.repeat(32);
    await signedCall(
      chain,
      R,
      attestSpec(R, idA, hash, 'v1.0 release notes', await deadlineFromNow(chain)),
      a,
    );
    expect(chain.attestationsOf(hash)).toHaveLength(1);

    const c = await chain.relay(R.pqcouncil, 'NewCouncil', [`${idA},${idB}`, '2']);
    const p = (
      await signedCall(
        chain,
        R,
        proposeSpec(R, c.returned!, idA, 'Adopt the resolution', await deadlineFromNow(chain)),
        a,
      )
    ).relay;
    expect(chain.proposal(c.returned!, p.returned!).approvals).toEqual([idA]); // proposing approves
    expect(chain.proposal(c.returned!, p.returned!).passedAt).toBe(0);
    await expect(
      signedCall(
        chain,
        R,
        approveSpec(R, c.returned!, p.returned!, 'Adopt the resolution', idA, await deadlineFromNow(chain)),
        a,
      ),
    ).rejects.toThrow(/already approved/);
    await signedCall(
      chain,
      R,
      approveSpec(R, c.returned!, p.returned!, 'Adopt the resolution', idB, await deadlineFromNow(chain)),
      b,
    );
    expect(chain.proposal(c.returned!, p.returned!).passedAt).toBeGreaterThan(0);

    chain.previewSetAdmin(idA);
    await signedCall(chain, R, setMessageSpec(R, idA, 'hello pq', await deadlineFromNow(chain)), a);
    expect(chain.configState().message).toBe('hello pq');
    await expect(
      signedCall(chain, R, setMessageSpec(R, idB, 'not admin', await deadlineFromNow(chain)), b),
    ).rejects.toThrow(/refused to sign: identity/);
  });

  it('parses call expressions with escaped strings', () => {
    expect(parseCall('DigestPost("a\\"b|c", "x", 12)')).toEqual({
      fn: 'DigestPost',
      args: ['a"b|c', 'x', 12],
    });
    expect(toB64(new Uint8Array([1, 2]))).toBe('AQI=');
  });
});

describe('preview relay log', () => {
  it('records each relayed call that the simulated realm accepted, in order', async () => {
    const chain = new MockChain('dev', R, 1);
    const s = signer();
    const id = standaloneId(PARAM_128S, s.pk);
    await signedCall(chain, R, registerSpec(R, s.pk, await deadlineFromNow(chain)), s);
    await signedCall(chain, R, postSpec(R, id, 'hi', await deadlineFromNow(chain)), s);
    // Refused by the realm (cooldown): not recorded.
    await expect(
      signedCall(chain, R, postSpec(R, id, 'again', await deadlineFromNow(chain)), s),
    ).rejects.toThrow(/cooldown/);
    expect(chain.relays.map((r) => r.func)).toEqual(['Register', 'Post']);
  });
});
