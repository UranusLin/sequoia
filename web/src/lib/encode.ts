// The pqid v3 message encoder (docs/message-format.md). The site never uses it
// to decide what to sign: signing always starts from the bytes a realm's
// Digest helper returns. It is used by the offline preview (MockChain) and to
// re-verify a post already on chain, whose deadline has passed so no Digest
// helper will return its message any more. The tests pin it byte for byte to
// tools/fixturegen's messages.
import { utf8 } from './bytes';

export function encodeMessage(
  chainId: string,
  pqidPath: string,
  action: string,
  caller: string,
  id: string,
  epoch: bigint,
  keyHash: Uint8Array,
  nonce: bigint,
  deadline: bigint,
  payload: Uint8Array,
): Uint8Array {
  const parts: Uint8Array[] = [];
  const lp = (b: Uint8Array) => {
    const h = new Uint8Array(4);
    new DataView(h.buffer).setUint32(0, b.length);
    parts.push(h, b);
  };
  const u64 = (v: bigint) => {
    const h = new Uint8Array(8);
    new DataView(h.buffer).setBigUint64(0, v);
    parts.push(h);
  };
  lp(utf8(chainId));
  lp(utf8(pqidPath));
  lp(utf8(action));
  lp(utf8(caller));
  lp(utf8(id));
  u64(epoch);
  parts.push(keyHash);
  u64(nonce);
  u64(deadline);
  lp(payload);
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
