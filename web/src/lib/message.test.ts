import { describe, expect, it } from 'vitest';
import { sha256 } from '@noble/hashes/sha2.js';
import fixtures from '../fixtures/realm-fixtures.json';
import { fromB64, utf8 } from './bytes';
import { checkMessage, keyPayload, parseMessage } from './message';
import { standaloneId, keyId, shortId, shortenId } from './ids';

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
    expect(m.epoch).toBe(0n);
    expect(m.keyHash).toEqual(sha256(fromB64(k4.pk)));
    expect(m.nonce).toBe(0n);
    expect(new TextDecoder().decode(m.payload).startsWith('post|')).toBe(true);
    expect(m.fields.map((f) => f.name)).toEqual([
      'chain ID',
      'pqid path',
      'action',
      'caller realm',
      'identity',
      'epoch',
      'key',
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
      keyHash: sha256(fromB64(k4.pk)),
    };
    expect(checkMessage(m, want)).toEqual([]);
    expect(checkMessage(m, { ...want, payload: utf8('post|other') })).toHaveLength(1);
    expect(checkMessage(m, { ...want, chainId: 'test5', caller: 'gno.land/r/x', deadline: 1 })).toHaveLength(
      3,
    );
    expect(checkMessage(m, { ...want, keyHash: new Uint8Array(32) })).toEqual([
      'key: the message names another key than the one about to sign',
    ]);
  });
});

describe('realm payloads in the fixtures', () => {
  const payload = (n: keyof typeof fixtures.sigs) =>
    new TextDecoder().decode(parseMessage(fromB64(fixtures.sigs[n].msg)).payload);
  it('checkMessage enforces the deadline window read from the realm (pqid.DeadlineWindow)', () => {
    const b = fromB64(fixtures.sigs['pqboard/k4_p0'].msg);
    const m = parseMessage(b);
    const d = Number(m.deadline);
    const want = {
      chainId: m.chainId,
      pqidPath: m.pqidPath,
      action: m.action,
      caller: m.caller,
      id: m.id,
      deadline: d,
      payload: m.payload,
      keyHash: m.keyHash,
      window: 28_800,
    };
    expect(checkMessage(m, { ...want, height: d - 28_800 })).toEqual([]);
    expect(checkMessage(m, { ...want, height: d })).toEqual([]);
    expect(checkMessage(m, { ...want, height: d - 28_801 })).toEqual([
      `deadline: ${d} is more than 28800 blocks (pqid.DeadlineWindow) after height ${d - 28_801}`,
    ]);
    expect(checkMessage(m, { ...want, height: d + 1 })).toEqual([
      `deadline: ${d} has already passed (height ${d + 1})`,
    ]);
  });

  it('match the payloads the site expects (postSpec, proposeSpec, approveSpec, pqadmin role)', () => {
    expect(payload('pqboard/k4_p0')).toMatch(/^post\|/);
    expect(payload('pqvault/k4_w0')).toMatch(/^withdraw\|g1[0-9a-z]+\|\d+ugnot$/);
    expect(payload('pqnotary/k4_a0')).toMatch(/^attest\|[0-9a-f]{64}\|/);
    expect(payload('pqcouncil/k4_c0p0')).toMatch(/^(approve\|\d+\|\d+|propose\|\d+)\|/);
    expect(payload('pqconfig/k4_accept0')).toMatch(/^admin-accept\|config\|/);
  });
});

describe('ids', () => {
  it('derives the standalone ID the generator recorded', () => {
    for (const k of Object.values(fixtures.keys)) expect(standaloneId(k.param, fromB64(k.pk))).toBe(k.id);
  });
  it('key ID is 16 hex digits', () => expect(keyId(fromB64(k4.pk))).toMatch(/^[0-9a-f]{16}$/));
  it('abbreviates IDs as pqid.ShortID: 13 + 6 characters (10 + 6 hex digits)', () => {
    expect(shortId(k4.id)).toBe(`${k4.id.slice(0, 13)}...${k4.id.slice(-6)}`);
    expect(shortenId(k4.id)).toBe(`${k4.id.slice(0, 13)}…${k4.id.slice(-6)}`);
    expect(shortId('g1short')).toBe('g1short');
  });
  it('standalone IDs are pq1 + 64 hex digits (pqid v3)', () => expect(k4.id).toMatch(/^pq1[0-9a-f]{64}$/));
});
