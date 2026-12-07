import { describe, expect, it, vi } from 'vitest';
import { keygen, sign } from '../crypto/slh';
import { MockChain } from '../chain/mock';
import { defaultRealms as R } from '../chain/config';
import { standaloneId, PARAM_128S } from '../lib/ids';
import { deadlineFromNow, registerSpec, signedCall } from '../flows/signedCall';
import type { ChainClient } from '../chain/types';
import { readRegistryStatus, registryView } from './regStatus';

describe('the registry status of an unlocked or imported key', () => {
  it('reads pqid.Status: active for a registered identity, none for a new one', async () => {
    const chain = new MockChain('dev', R, 1);
    const { pk, sk } = keygen();
    const id = standaloneId(PARAM_128S, pk);
    await expect(readRegistryStatus(chain, R.pqid, id)).resolves.toBe('none');
    await signedCall(chain, R, registerSpec(R, pk, await deadlineFromNow(chain)), {
      pk,
      sign: async (m) => sign(sk, m),
    });
    await expect(readRegistryStatus(chain, R.pqid, id)).resolves.toBe('active');
  });

  it('a failed read is an error, never "none"', async () => {
    const chain = new MockChain('dev', R, 1);
    chain.testFailEval('Status');
    await expect(readRegistryStatus(chain, R.pqid, 'pq1x')).rejects.toThrow(/Status failed/);
  });

  it('a read that never answers fails after the timeout', async () => {
    vi.useFakeTimers();
    try {
      const hung = { eval: () => new Promise<string>(() => {}) } as unknown as ChainClient;
      const p = readRegistryStatus(hung, R.pqid, 'pq1x', 3000).catch((e: Error) => e);
      await vi.advanceTimersByTimeAsync(3000);
      expect(((await p) as Error).message).toMatch(/did not answer within 3 s/);
    } finally {
      vi.useRealTimers();
    }
  });

  it('shows a failed read as its own state: not known, not registered, with the reason', () => {
    expect(registryView(null, 'A')).toEqual({ registered: false, statusKnown: false, statusError: null });
    expect(registryView({ id: 'A', status: 'unknown' }, 'A').statusKnown).toBe(false);
    expect(registryView({ id: 'A', status: 'none' }, 'A')).toEqual({
      registered: false,
      statusKnown: true,
      statusError: null,
    });
    expect(registryView({ id: 'A', status: 'active' }, 'A').registered).toBe(true);
    expect(registryView({ id: 'A', status: 'failed', error: 'node down' }, 'A')).toEqual({
      registered: false,
      statusKnown: false,
      statusError: 'node down',
    });
    // A status kept for another identity says nothing about this one.
    expect(registryView({ id: 'Z', status: 'active' }, 'A')).toEqual({
      registered: false,
      statusKnown: false,
      statusError: null,
    });
  });
});
