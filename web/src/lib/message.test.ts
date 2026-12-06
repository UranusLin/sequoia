import { describe, expect, it } from 'vitest';
import fixtures from '../fixtures/realm-fixtures.json';
import { fromB64, utf8 } from './bytes';
import { checkMessage, keyPayload, parseMessage } from './message';
import { standaloneId, keyId } from './ids';

const k4 = fixtures.keys.k4;

describe('parseMessage', () => {
  it('decodes a board post fixture field by field', () => {
    const b = fromB64(fixtures.sigs['pqboard/k4_p0'].msg);
    const m = parseMessage(b);
    expect(m.chainId).toBe('dev');
    expect(m.pqidPath).toBe('gno.land/r/slhgno/pqid');
    expect(m.action).toBe('authorize');
    expect(m.caller).toBe('gno.land/r/slhgno/pqboard');
    expect(m.id).toBe(k4.id);
    expect(m.nonce).toBe(0n);
    expect(new TextDecoder().decode(m.payload).startsWith('post|')).toBe(true);
    expect(m.fields.map((f) => f.name)).toEqual([
      'chain ID',
      'pqid path',
      'action',
      'caller realm',
      'identity',
      'nonce',
      'deadline',
      'payload',
    ]);
    expect(m.fields.at(-1)!.end).toBe(b.length);
  });

  it('decodes a register fixture whose payload is lp(param) || pk', () => {
    const m = parseMessage(fromB64(fixtures.sigs['pqboard/k4_register'].msg));
    expect(m.action).toBe('register');
    expect(m.caller).toBe('');
    expect(m.payload).toEqual(keyPayload(k4.param, fromB64(k4.pk)));
  });

  it('rejects truncated and trailing bytes', () => {
    const b = fromB64(fixtures.sigs['pqboard/k4_p0'].msg);
    expect(() => parseMessage(b.subarray(0, b.length - 1))).toThrow();
    expect(() => parseMessage(new Uint8Array([...b, 0]))).toThrow(/trailing/);
  });

  it('checkMessage lists every field that differs', () => {
    const m = parseMessage(fromB64(fixtures.sigs['pqboard/k4_p0'].msg));
    const want = {
      chainId: 'dev',
      pqidPath: m.pqidPath,
      action: 'authorize',
      caller: m.caller,
      id: m.id,
      deadline: Number(m.deadline),
      payload: m.payload,
    };
    expect(checkMessage(m, want)).toEqual([]);
    expect(checkMessage(m, { ...want, payload: utf8('post|other') })).toHaveLength(1);
    expect(checkMessage(m, { ...want, chainId: 'test5', caller: 'gno.land/r/x', deadline: 1 })).toHaveLength(
      3,
    );
  });
});

describe('ids', () => {
  it('derives the standalone ID the generator recorded', () => {
    for (const k of Object.values(fixtures.keys)) expect(standaloneId(k.param, fromB64(k.pk))).toBe(k.id);
  });
  it('key ID is 16 hex digits', () => expect(keyId(fromB64(k4.pk))).toMatch(/^[0-9a-f]{16}$/));
});
