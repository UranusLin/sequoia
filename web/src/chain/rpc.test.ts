import { describe, expect, it } from 'vitest';
import { fromB64, fromUtf8, toB64, utf8 } from '../lib/bytes';
import { RpcChain } from './rpc';
import { evalString } from './types';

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

describe('RpcChain (stubbed responses; not run against a node this round)', () => {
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
        : { result: { response: { ResponseBase: { Error: { x: 1 }, Log: 'pqid: signature expired' } } } },
    );
    const c = new RpcChain('http://rpc', 'dev', '', f);
    expect(await c.render('gno.land/r/slhgno/pqboard', '?page=2')).toBe('# hi');
    expect(fromUtf8(fromB64((calls[0].body as { params: { data: string } }).params.data))).toBe(
      'gno.land/r/slhgno/pqboard:?page=2',
    );
    await expect(c.eval('r', 'X()')).rejects.toThrow(/signature expired/);
    await expect(c.relay('r', 'F', [])).rejects.toThrow(/no relayer/);
  });

  it('relays through POST /v1/relay {realm, func, args}', async () => {
    const { f, calls } = stub(() => ({ hash: 'AB12', height: 42, gasUsed: 54203429 }));
    const c = new RpcChain('http://rpc', 'dev', 'http://relayer/', f);
    const r = await c.relay('gno.land/r/slhgno/pqboard', 'Post', ['pq1x', 'hi', '100', 'c2ln']);
    expect(calls[0].url).toBe('http://relayer/v1/relay');
    expect(calls[0].body).toEqual({
      realm: 'gno.land/r/slhgno/pqboard',
      func: 'Post',
      args: ['pq1x', 'hi', '100', 'c2ln'],
    });
    expect(r).toEqual({ hash: 'AB12', height: 42, gasUsed: 54203429, preview: false });
  });
});
