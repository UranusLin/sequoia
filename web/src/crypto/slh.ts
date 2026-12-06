// Pure SLH-DSA operations (used by the worker and by the tests).
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { utf8 } from '../lib/bytes';
import { PQID_CONTEXT } from '../lib/message';

export function keygen(): { pk: Uint8Array; sk: Uint8Array } {
  const k = slh_dsa_sha2_128s.keygen();
  return { pk: k.publicKey, sk: k.secretKey };
}

export function sign(sk: Uint8Array, msg: Uint8Array, ctx = PQID_CONTEXT): Uint8Array {
  return slh_dsa_sha2_128s.sign(msg, sk, { context: utf8(ctx) });
}

export function verify(pk: Uint8Array, msg: Uint8Array, sig: Uint8Array, ctx: Uint8Array): boolean {
  try {
    return slh_dsa_sha2_128s.verify(sig, msg, pk, { context: ctx });
  } catch {
    return false;
  }
}
