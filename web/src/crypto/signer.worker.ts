// Keygen and signing run here so the page never blocks: SLH-DSA-SHA2-128s
// signing takes on the order of a second.
import { keygen, sign } from './slh';

export type WorkerRequest =
  { seq: number; op: 'keygen' } | { seq: number; op: 'sign'; sk: Uint8Array; msg: Uint8Array; ctx?: string };

export type WorkerResponse =
  | { seq: number; ok: true; ms: number; pk?: Uint8Array; sk?: Uint8Array; sig?: Uint8Array }
  | { seq: number; ok: false; error: string };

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
    } else {
      const sig = sign(req.sk, req.msg, req.ctx);
      self.postMessage({ seq: req.seq, ok: true, ms: performance.now() - t0, sig } satisfies WorkerResponse);
    }
  } catch (err) {
    self.postMessage({ seq: req.seq, ok: false, error: (err as Error).message } satisfies WorkerResponse);
  }
};
