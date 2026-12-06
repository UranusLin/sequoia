// Promise wrapper around the signing worker. Timings are reported so the UI
// can show what the browser actually took.
import type { WorkerRequest, WorkerResponse } from './signer.worker';

type Pending = { resolve: (r: WorkerResponse & { ok: true }) => void; reject: (e: Error) => void };

let worker: Worker | null = null;
let seq = 0;
const pending = new Map<number, Pending>();

export type Timing = { op: 'keygen' | 'sign'; ms: number };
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
      const p = pending.get(e.data.seq);
      if (!p) return;
      pending.delete(e.data.seq);
      if (e.data.ok) p.resolve(e.data);
      else p.reject(new Error(e.data.error));
    };
  }
  return worker;
}

type Req = { op: 'keygen' } | { op: 'sign'; sk: Uint8Array; msg: Uint8Array; ctx?: string };

function call(req: Req, op: Timing['op']) {
  const s = ++seq;
  return new Promise<WorkerResponse & { ok: true }>((resolve, reject) => {
    pending.set(s, {
      resolve: (r) => {
        timings.push({ op, ms: r.ms });
        listeners.forEach((l) => l([...timings]));
        resolve(r);
      },
      reject,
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
