import { describe, expect, it, vi } from 'vitest';
import { fromB64, fromUtf8, toB64, utf8 } from '../lib/bytes';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { RpcChain } from './rpc';
import { NodeDownError, RelayError, evalString, evalStrings } from './types';

const here = dirname(fileURLToPath(import.meta.url));

type Call = { url: string; body: unknown };

function stub(handler: (url: string, body: Record<string, unknown> | null) => unknown) {
  const calls: Call[] = [];
  const f = (async (url: string, init?: RequestInit) => {
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : null;
    calls.push({ url, body });
    const out = handler(url, body);
    return new Response(JSON.stringify(out), { status: 200 });
  }) as typeof fetch;
  return { f, calls };
}

describe('RpcChain (stubbed responses in the shapes captured from gnodev and relayer/)', () => {
  it('sends vm/qeval as base64 "<realm>.<expr>" and decodes the result', async () => {
    const { f, calls } = stub(() => ({
      result: { response: { ResponseBase: { Error: null, Data: toB64(utf8('("AAAA" string)')) } } },
    }));
    const c = new RpcChain('http://rpc', 'dev', 'http://relayer', f);
    expect(evalString(await c.eval('gno.land/r/slhgno/pqboard', 'DigestPost("x", "y", 3)'))).toBe('AAAA');
    const p = calls[0].body as { method: string; params: { path: string; data: string } };
    expect(p.method).toBe('abci_query');
    expect(p.params.path).toBe('vm/qeval');
    expect(fromUtf8(fromB64(p.params.data))).toBe('gno.land/r/slhgno/pqboard.DigestPost("x", "y", 3)');
  });

  it('render uses vm/qrender "<realm>:<path>"; errors surface the log', async () => {
    const { f, calls } = stub((_, b) =>
      (b as { params: { path: string } }).params.path === 'vm/qrender'
        ? { result: { response: { ResponseBase: { Data: toB64(utf8('# hi')) } } } }
        : {
            result: {
              response: {
                ResponseBase: {
                  Error: { x: 1 },
                  Log: 'Msg Traces:\n    0  errors.go:103 - VM panic: pqid: signature expired\n',
                },
              },
            },
          },
    );
    const c = new RpcChain('http://rpc', 'dev', '', f);
    expect(await c.render('gno.land/r/slhgno/pqboard', '?page=2')).toBe('# hi');
    expect(fromUtf8(fromB64((calls[0].body as { params: { data: string } }).params.data))).toBe(
      'gno.land/r/slhgno/pqboard:?page=2',
    );
    await expect(c.eval('r', 'X()')).rejects.toThrow(/signature expired/);
    await expect(c.relay('r', 'F', [])).rejects.toThrow(/no relayer/);
  });

  it('relays through POST /v1/relay {realm, func, args} and reads the relayer response', async () => {
    // The shape relayer/queue.go returns (relayer.Result).
    const { f, calls } = stub(() => ({
      txHash: 'q83vEjRWeJA=',
      height: 42,
      gasUsed: 53561829,
      broadcast: true,
      ugnotSpent: 1496100,
    }));
    const c = new RpcChain('http://rpc', 'dev', 'http://relayer/', f);
    const r = await c.relay('gno.land/r/slhgno/pqboard', 'Post', ['pq1x', 'hi', '100', 'c2ln']);
    expect(calls[0].url).toBe('http://relayer/v1/relay');
    expect(calls[0].body).toEqual({
      realm: 'gno.land/r/slhgno/pqboard',
      func: 'Post',
      args: ['pq1x', 'hi', '100', 'c2ln'],
    });
    expect(r).toEqual({
      hash: 'q83vEjRWeJA=',
      height: 42,
      gasUsed: 53561829,
      ugnotSpent: 1496100,
      preview: false,
    });
  });

  const respond = (status: number, body: unknown, headers: Record<string, string> = {}) =>
    (async () => new Response(JSON.stringify(body), { status, headers })) as typeof fetch;
  const failure = async (f: typeof fetch) => {
    const c = new RpcChain('http://rpc', 'dev', 'http://relayer', f);
    try {
      await c.relay('gno.land/r/slhgno/pqboard', 'Post', ['pq1x', 'hi', '100', 'c2ln']);
    } catch (e) {
      return e as RelayError;
    }
    throw new Error('no error');
  };

  it('422 in simulation: the realm panic message, nothing paid', async () => {
    const e = await failure(
      respond(422, {
        gasUsed: 2962896,
        broadcast: false,
        error: 'pqboard: cooldown; pq1x may post again at height 15',
      }),
    );
    expect(e).toBeInstanceOf(RelayError);
    expect(e.failure).toBe('refused-in-simulation');
    expect(e.detail.realmError).toBe('pqboard: cooldown; pq1x may post again at height 15');
    expect(e.message).toMatch(/nothing was submitted and no gas was paid: pqboard: cooldown/);
  });

  it('422 in a block: says the relayer paid', async () => {
    const e = await failure(
      respond(422, {
        txHash: 'AAAA',
        height: 21,
        gasUsed: 50955547,
        broadcast: true,
        error: 'pqid: invalid signature for gno.land/r/slhgno/pqnotary',
      }),
    );
    expect(e.failure).toBe('failed-in-block');
    expect(e.message).toMatch(/block 21.*50,955,547 gas/);
  });

  it('429 rate limit, 429 budget, 413 and an unreachable relayer keep the signed call for gnokey', async () => {
    const rate = await failure(
      respond(
        429,
        { error: 'rate limit: too many requests, retry later', retryAfterSeconds: 57 },
        { 'Retry-After': '57' },
      ),
    );
    expect(rate.failure).toBe('rate-limited');
    expect(rate.message).toMatch(/57 seconds/);
    expect(rate.call.args).toEqual(['pq1x', 'hi', '100', 'c2ln']);
    const budget = await failure(
      respond(429, {
        error: "the relayer's daily gas budget is spent; it resets at 00:00 UTC",
        retryAfterSeconds: 3600,
      }),
    );
    expect(budget.failure).toBe('budget-spent');
    const big = await failure(respond(413, { error: 'request body larger than 65536 bytes' }));
    expect(big.failure).toBe('too-large');
    const down = await failure((async () => {
      throw new TypeError('Failed to fetch');
    }) as typeof fetch);
    expect(down.failure).toBe('unreachable');
    expect(down.call.func).toBe('Post');
  });

  it('a node that does not answer is a NodeDownError', async () => {
    const c = new RpcChain('http://rpc', 'dev', '', (async () => {
      throw new TypeError('Failed to fetch');
    }) as typeof fetch);
    await expect(c.height()).rejects.toBeInstanceOf(NodeDownError);
  });

  it('a node that never answers is a NodeDownError after the timeout, and the request is aborted', async () => {
    vi.useFakeTimers();
    try {
      let signal: AbortSignal | undefined;
      // A fetch that ignores its signal and never settles: the timeout must not depend on it.
      const f = ((_url: string, init?: RequestInit) => {
        signal = init?.signal ?? undefined;
        return new Promise<Response>(() => {});
      }) as typeof fetch;
      const c = new RpcChain('http://rpc', 'dev', '', f, 5000);
      const p = c.eval('gno.land/r/slhgno/pqid', 'Status("pq1x")');
      const caught = p.catch((e: Error) => e);
      await vi.advanceTimersByTimeAsync(4999);
      expect(signal?.aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      const e = await caught;
      expect(e).toBeInstanceOf(NodeDownError);
      expect((e as Error).message).toMatch(/did not answer within 5 s \(abci_query\)/);
      expect(signal?.aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it('a qeval panic surfaces Error.value (response captured from gnodev v1.8.1)', async () => {
    const real = JSON.parse(readFileSync(join(here, 'testdata/qeval-panic.json'), 'utf8')) as unknown;
    const c = new RpcChain(
      'http://rpc',
      'dev',
      '',
      (async () => new Response(JSON.stringify(real))) as typeof fetch,
    );
    await expect(c.eval('gno.land/r/slhgno/pqboard', 'DigestPost("pq1aaaa", "hi", 100)')).rejects.toThrow(
      /^pqid: invalid standalone ID "pq1aaaa"$/,
    );
  });

  it('reads multi-value qeval results, including a zero-value string printed as ( string)', () => {
    // pqconfig.Admin() with no pending offer, as gnodev v1.8.1 prints it.
    expect(evalStrings('("pq1f4ef" string)\n( string)')).toEqual(['pq1f4ef', '']);
    expect(evalStrings('("" string)\n("" string)')).toEqual(['', '']);
  });

  it('looks up a base64 txHash with the tx method', async () => {
    const { f, calls } = stub(() => ({
      result: { height: '9', tx_result: { GasUsed: '50973619', ResponseBase: {} } },
    }));
    const c = new RpcChain('http://rpc', 'dev', '', f);
    expect(await c.txStatus('q83vEjRWeJA=')).toEqual({
      state: 'committed',
      height: 9,
      gasUsed: 50973619,
      error: undefined,
    });
    expect((calls[0].body as { params: { hash: string } }).params.hash).toBe('q83vEjRWeJA=');
  });
});
