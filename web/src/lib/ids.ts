import { sha256 } from '@noble/hashes/sha2.js';
import { toHex } from './bytes';
import { keyPayload } from './message';

const lpUtf8 = (s: string) => {
  const b = new TextEncoder().encode(s);
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length);
  out.set(b, 4);
  return out;
};

/**
 * Standalone ID of a key (pqid v3): "pq1" + hex(SHA-256(lp("sequoia/id") || lp(param) || pk)), 64 hex digits.
 * Used for display before the key is registered; the flows check it against the
 * identity field of the message the realm returns.
 */
export function standaloneId(param: string, pk: Uint8Array): string {
  const a = lpUtf8('sequoia/id');
  const b = keyPayload(param, pk);
  const buf = new Uint8Array(a.length + b.length);
  buf.set(a);
  buf.set(b, a.length);
  return 'pq1' + toHex(sha256(buf));
}

/** pqid.KeyID: first 8 bytes of SHA-256(pk), hex. Display only. */
export const keyId = (pk: Uint8Array): string => toHex(sha256(pk).subarray(0, 8));

export const PARAM_128S = 'SLH-DSA-SHA2-128s';

/** pqid.ShortID: how Render pages print an ID. */
export const shortId = (id: string): string =>
  id.length <= 16 ? id : `${id.slice(0, 10)}...${id.slice(-4)}`;

/** pqid.ShortID with an ellipsis, for display ("pq1f4efe59…2c77"); the full ID goes in title and copy. */
export const shortenId = (id: string): string =>
  id.length <= 16 ? id : `${id.slice(0, 10)}…${id.slice(-4)}`;
