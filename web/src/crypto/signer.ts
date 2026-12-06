// Promise wrapper around the signing worker. Timings are reported so the UI
// can show what the browser actually took.
import type { WorkerRequest, WorkerResponse } from './signer.worker';
import { checkDifficulty } from '../lib/pow';

type Done = Extract<WorkerResponse, { ok: true }>;
type Pending = {
  resolve: (r: Done) => void;
  reject: (e: Error) => void;
  progress?: (p: { tried: number; ms: number }) => void;
};

let worker: Worker | null = null;
let seq = 0;
const pending = new Map<number, Pending>();

export type Timing = { op: 'keygen' | 'sign' | 'pow'; ms: number };
const timings: Timing[] = [];
const listeners = new Set<(t: Timing[]) => void>();

export function onTiming(f: (t: Timing[]) => void) {
  listeners.add(f);
  f(timings);
  return () => void listeners.delete(f);
}

function w(): Worker {
  if (!worker) {
    worker = new Worker(new URL('./signer.worker.ts', import.meta.url), { type: 'module' });
    worker.onmessage = (e: MessageEvent<WorkerResponse>) => {
      const d = e.data;
      const p = pending.get(d.seq);
      if (!p) return;
      if ('progress' in d) {
        p.progress?.(d.progress);
        return;
      }
      pending.delete(d.seq);
      if (d.ok) p.resolve(d);
      else p.reject(new Error(d.error));
    };
  }
  return worker;
}

type Req =
  | { op: 'keygen' }
  | { op: 'sign'; sk: Uint8Array; msg: Uint8Array; ctx?: string }
  | { op: 'pow'; token: Uint8Array; bits: number; stopAt?: number };

function call(req: Req, op: Timing['op'], progress?: Pending['progress']) {
  const s = ++seq;
  return new Promise<Done>((resolve, reject) => {
    pending.set(s, {
      resolve: (r) => {
        timings.push({ op, ms: r.ms });
        listeners.forEach((l) => l([...timings]));
        resolve(r);
      },
      reject,
      progress,
    });
    w().postMessage({ ...req, seq: s } as WorkerRequest);
  });
}

export async function workerKeygen(): Promise<{ pk: Uint8Array; sk: Uint8Array; ms: number }> {
  const r = await call({ op: 'keygen' }, 'keygen');
  return { pk: r.pk!, sk: r.sk!, ms: r.ms };
}

export async function workerSign(sk: Uint8Array, msg: Uint8Array): Promise<{ sig: Uint8Array; ms: number }> {
  const r = await call({ op: 'sign', sk, msg }, 'sign');
  return { sig: r.sig!, ms: r.ms };
}

/** The error a cancelled proof of work rejects with. */
export class CancelledError extends Error {
  constructor() {
    super('Proof of work cancelled. Nothing was signed or sent.');
  }
}

/**
 * Stops the worker: a search cannot be interrupted from outside, so the
 * worker is terminated, every pending request is rejected, and the next
 * request starts a fresh worker.
 */
function stopWorker() {
  worker?.terminate();
  worker = null;
  const all = [...pending.values()];
  pending.clear();
  for (const p of all) p.reject(new CancelledError());
}

export type PowOptions = {
  /** Aborting it stops the search (the Cancel button). */
  signal?: AbortSignal;
  /** The challenge's expiry, unix seconds: the search gives up after it. */
  expiresAt?: number;
};

/**
 * Solves a proof-of-work challenge in the worker, reporting hashes tried as
 * it goes. Refuses a difficulty above MAX_POW_BITS before starting.
 */
export async function workerPow(
  token: Uint8Array,
  bits: number,
  onProgress?: (p: { tried: number; ms: number }) => void,
  opts: PowOptions = {},
): Promise<{ nonce: string; tried: number; ms: number }> {
  checkDifficulty(bits);
  const { signal, expiresAt } = opts;
  if (signal?.aborted) throw new CancelledError();
  const onAbort = () => stopWorker();
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    const stopAt = expiresAt ? expiresAt * 1000 : undefined;
    const r = await call({ op: 'pow', token, bits, stopAt }, 'pow', onProgress);
    return { nonce: r.nonce!, tried: r.tried!, ms: r.ms };
  } finally {
    signal?.removeEventListener('abort', onAbort);
  }
}
