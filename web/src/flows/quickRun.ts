// The Board plate's quick run: generate a key, register it, post. Each run is
// bound to the identity it is for; if the key is forgotten or replaced while
// it runs, the run stops and nothing more is registered or posted.
import type { Step } from './signedCall';

type CallStep = Step | 'idle' | 'error';

export type QuickRun = {
  stage: 'key' | 'register' | 'post';
  /** The identity the run is for (null while its key is being generated). */
  id: string | null;
  /** This stage's call has been started (or one already running was adopted). */
  fired: boolean;
};

/** What the page shows now. */
export type QuickView = {
  id: string | null;
  /** A key is being generated. */
  generating: boolean;
  /** The registry's status of this identity has been read (or is known: a fresh key). */
  statusKnown: boolean;
  registered: boolean;
  regStep: CallStep;
  postStep: CallStep;
};

export type Advance = {
  run: QuickRun | null;
  /** The call to start now. */
  act?: 'register' | 'post';
  /** Why the run stopped, when the page should say so. */
  stopped?: string;
};

export const callBusy = (s: CallStep) => s !== 'idle' && s !== 'done' && s !== 'error';

export function startRun(v: QuickView): QuickRun {
  if (!v.id) return { stage: 'key', id: null, fired: false };
  if (v.registered) return { stage: 'post', id: v.id, fired: callBusy(v.postStep) };
  return { stage: 'register', id: v.id, fired: callBusy(v.regStep) };
}

export function advance(run: QuickRun, v: QuickView): Advance {
  if (run.stage === 'key') {
    // No key and none on its way: generating it failed (the caller says why).
    if (!v.id) return v.generating ? { run } : { run: null };
    return advance({ stage: 'register', id: v.id, fired: callBusy(v.regStep) }, v);
  }
  // A new key on its way (the visitor asked for one) or another key now: this run's key is being replaced.
  if (v.id !== run.id || v.generating)
    return { run: null, stopped: 'Stopped: the key changed during the run. Nothing more was sent.' };
  if (run.stage === 'register') {
    if (v.registered) return advance({ stage: 'post', id: run.id, fired: callBusy(v.postStep) }, v);
    if (!run.fired) {
      if (!v.statusKnown || callBusy(v.regStep)) return { run };
      return { run: { ...run, fired: true }, act: 'register' };
    }
    // The flow log says why it failed. 'done' without the mark: the mark is on its way.
    return v.regStep === 'error' ? { run: null } : { run };
  }
  if (!v.registered) return { run: null };
  if (!run.fired) {
    if (callBusy(v.postStep)) return { run };
    return { run: { ...run, fired: true }, act: 'post' };
  }
  return v.postStep === 'done' || v.postStep === 'error' ? { run: null } : { run };
}
