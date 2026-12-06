// Keygen, signing and proof-of-work searches run here so the page never
// blocks: SLH-DSA-SHA2-128s signing takes on the order of a second, a proof
// of work a few seconds.
import { keygen, sign } from './slh';
import { solve } from '../lib/pow';

export type WorkerRequest =
  | { seq: number; op: 'keygen' }
  | { seq: number; op: 'sign'; sk: Uint8Array; msg: Uint8Array; ctx?: string }
  | { seq: number; op: 'pow'; token: Uint8Array; bits: number; stopAt?: number };

export type WorkerResponse =
  | {
      seq: number;
      ok: true;
      ms: number;
      pk?: Uint8Array;
      sk?: Uint8Array;
      sig?: Uint8Array;
      nonce?: string;
      tried?: number;
    }
  | { seq: number; ok: false; error: string }
  | { seq: number; progress: { tried: number; ms: number } };

self.onmessage = (e: MessageEvent<WorkerRequest>) => {
  const req = e.data;
  const t0 = performance.now();
  try {
    if (req.op === 'keygen') {
      const { pk, sk } = keygen();
      self.postMessage({
        seq: req.seq,
        ok: true,
        ms: performance.now() - t0,
        pk,
        sk,
      } satisfies WorkerResponse);
    } else if (req.op === 'pow') {
      const stopAt = req.stopAt;
      const r = solve(
        req.token,
        req.bits,
        (tried, ms) => self.postMessage({ seq: req.seq, progress: { tried, ms } } satisfies WorkerResponse),
        250,
        () =>
          stopAt != null && Date.now() > stopAt
            ? 'The challenge expired before a solution was found; try again for a new one.'
            : null,
      );
      self.postMessage({
        seq: req.seq,
        ok: true,
        ms: r.ms,
        nonce: r.nonce.toString(),
        tried: r.tried,
      } satisfies WorkerResponse);
    } else {
      const sig = sign(req.sk, req.msg, req.ctx);
      self.postMessage({ seq: req.seq, ok: true, ms: performance.now() - t0, sig } satisfies WorkerResponse);
    }
  } catch (err) {
    self.postMessage({ seq: req.seq, ok: false, error: (err as Error).message } satisfies WorkerResponse);
  }
};
