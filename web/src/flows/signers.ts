import { workerSign } from '../crypto/signer';
import type { Signer } from './signedCall';

export type Ident = { pk: Uint8Array; sk: Uint8Array; id: string; keygenMs?: number };

/** A Signer that signs in the worker and reports the time it took. */
export function makeSigner(ident: Ident, onMs?: (ms: number) => void): Signer {
  return {
    pk: ident.pk,
    sign: async (msg) => {
      const r = await workerSign(ident.sk, msg);
      onMs?.(r.ms);
      return r.sig;
    },
  };
}
