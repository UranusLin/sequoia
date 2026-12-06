// Decoding and checking of the pqid message a realm's Digest helper returns.
// The site never builds this format: it fetches the bytes with vm/qeval, then,
// like tools/pqsign, decodes them and refuses to sign unless every field is
// what the user asked for. Nonce and epoch are checked separately, against
// the registry's read functions (crossCheck in flows/signedCall.ts).
//
//   msg = lp(chain ID) || lp(pqid path) || lp(action) || lp(caller realm) || lp(ID)
//      || u64be(epoch) || SHA-256(current pk) || u64be(nonce) || u64be(deadline) || lp(payload)
import { fromUtf8, equalBytes } from './bytes';

export type PqidMessage = {
  chainId: string;
  pqidPath: string;
  action: string;
  caller: string;
  id: string;
  /** The identity's rotation counter (0 for bind and register). */
  epoch: bigint;
  /** SHA-256 of the identity's current public key (of the new key for bind and register). */
  keyHash: Uint8Array;
  nonce: bigint;
  deadline: bigint;
  payload: Uint8Array;
  /** Byte layout, for the specimen diagram. */
  fields: { name: string; start: number; end: number; lenPrefix: boolean }[];
};

export const PQID_CONTEXT = 'pqid/v3';

export function parseMessage(b: Uint8Array): PqidMessage {
  let off = 0;
  const fields: PqidMessage['fields'] = [];
  const lp = (name: string): Uint8Array => {
    if (off + 4 > b.length) throw new Error(`message ends inside the length of ${name}`);
    const n = ((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0;
    if (off + 4 + n > b.length) throw new Error(`message ends inside ${name}`);
    fields.push({ name, start: off, end: off + 4 + n, lenPrefix: true });
    const v = b.subarray(off + 4, off + 4 + n);
    off += 4 + n;
    return v;
  };
  const u64 = (name: string): bigint => {
    if (off + 8 > b.length) throw new Error(`message ends inside ${name}`);
    let x = 0n;
    for (let i = 0; i < 8; i++) x = (x << 8n) | BigInt(b[off + i]);
    fields.push({ name, start: off, end: off + 8, lenPrefix: false });
    off += 8;
    return x;
  };
  const chainId = fromUtf8(lp('chain ID'));
  const pqidPath = fromUtf8(lp('pqid path'));
  const action = fromUtf8(lp('action'));
  const caller = fromUtf8(lp('caller realm'));
  const id = fromUtf8(lp('identity'));
  const epoch = u64('epoch');
  if (off + 32 > b.length) throw new Error('message ends inside the key ID');
  fields.push({ name: 'key', start: off, end: off + 32, lenPrefix: false });
  const keyHash = b.slice(off, off + 32);
  off += 32;
  const nonce = u64('nonce');
  const deadline = u64('deadline');
  const payload = lp('payload');
  if (off !== b.length) throw new Error(`${b.length - off} trailing bytes after the payload`);
  return {
    chainId,
    pqidPath,
    action,
    caller,
    id,
    epoch,
    keyHash,
    nonce,
    deadline,
    payload: payload.slice(),
    fields,
  };
}

export type Expect = {
  chainId: string;
  pqidPath: string;
  action: string;
  caller: string;
  id: string;
  deadline: number;
  payload: Uint8Array;
  /** SHA-256 of the key that will sign: the message must name it (pqid v3). */
  keyHash: Uint8Array;
  /** The node's height and pqid.DeadlineWindow(): the deadline must be in [height, height + window]. */
  height?: number;
  window?: number;
};

/** Returns a list of mismatches; empty means the message is what was asked for. */
export function checkMessage(m: PqidMessage, want: Expect): string[] {
  const bad: string[] = [];
  const cmp = (what: string, got: string, exp: string) => {
    if (got !== exp)
      bad.push(`${what}: realm returned ${JSON.stringify(got)}, expected ${JSON.stringify(exp)}`);
  };
  cmp('chain ID', m.chainId, want.chainId);
  cmp('pqid path', m.pqidPath, want.pqidPath);
  cmp('action', m.action, want.action);
  cmp('caller realm', m.caller, want.caller);
  cmp('identity', m.id, want.id);
  cmp('deadline', m.deadline.toString(), String(want.deadline));
  if (want.height != null && m.deadline < BigInt(want.height))
    bad.push(`deadline: ${m.deadline} has already passed (height ${want.height})`);
  if (want.height != null && want.window != null && m.deadline > BigInt(want.height + want.window))
    bad.push(
      `deadline: ${m.deadline} is more than ${want.window} blocks (pqid.DeadlineWindow) after height ${want.height}`,
    );
  if (!equalBytes(m.keyHash, want.keyHash))
    bad.push('key: the message names another key than the one about to sign');
  if (!equalBytes(m.payload, want.payload)) {
    bad.push(
      `payload: realm returned ${JSON.stringify(fromUtf8(m.payload))}, expected ${JSON.stringify(fromUtf8(want.payload))}`,
    );
  }
  return bad;
}

/** lp(paramSet) || pk: the payload of register/bind/rotate messages (decoded for the check). */
export function keyPayload(param: string, pk: Uint8Array): Uint8Array {
  const p = new TextEncoder().encode(param);
  const out = new Uint8Array(4 + p.length + pk.length);
  new DataView(out.buffer).setUint32(0, p.length);
  out.set(p, 4);
  out.set(pk, 4 + p.length);
  return out;
}

/** A Go string literal. JSON string syntax is a subset of Go's interpreted string literals. */
export const goString = (s: string): string => JSON.stringify(s);

/** lp(parameter set) || pk, decoded: the key a registration or rotation binds, shown in full. */
export function splitKeyPayload(p: Uint8Array): { param: string; pk: Uint8Array } | null {
  if (p.length < 4) return null;
  const n = new DataView(p.buffer, p.byteOffset).getUint32(0);
  if (p.length !== 4 + n + 32) return null;
  return { param: fromUtf8(p.subarray(4, 4 + n)), pk: p.subarray(4 + n) };
}
