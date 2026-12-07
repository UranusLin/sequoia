// The Board plate's quick run: generate a key, register it, post. Each run is
// bound to the identity it is for; if the key is forgotten or replaced while
// it runs, the run stops and nothing more is registered or posted. Board has
// one Register call and one Post call; a run adopts one already in flight only
// if it is for the run's own key, and otherwise waits for it to end.
import type { Step } from './signedCall';

type CallStep = Step | 'idle' | 'error';

export type QuickRun = {
  stage: 'key' | 'register' | 'post';
  /** The identity the run is for (null while its key is being generated). */
  id: string | null;
  /** This stage's call has been started (or one already running for this key was adopted). */
  fired: boolean;
};

/** What the page shows now. */
export type QuickView = {
  id: string | null;
  /** A key is being generated. */
  generating: boolean;
  /** The registry's status of this identity has been read (or is known: a fresh key). */
  statusKnown: boolean;
  /** Reading the registry's status of this identity failed (the page offers to try again). */
  statusFailed: boolean;
  registered: boolean;
  regStep: CallStep;
  /** The identity the last Register call was for (null: none yet). */
  regFor: string | null;
  postStep: CallStep;
  /** The identity the last Post call was for. */
  postFor: string | null;
};

export type Advance = {
  run: QuickRun | null;
  /** The call to start now. */
  act?: 'register' | 'post';
  /** Why the run stopped, when the page should say so. */
  stopped?: string;
};

export const callBusy = (s: CallStep) => s !== 'idle' && s !== 'done' && s !== 'error';

/** The call in flight is this identity's own. */
const ownBusy = (step: CallStep, owner: string | null, id: string | null) =>
  callBusy(step) && !!id && owner === id;

export function startRun(v: QuickView): QuickRun {
  if (!v.id) return { stage: 'key', id: null, fired: false };
  return stageFor(v.id, v);
}

/** The stage for a run on `id`, adopting this stage's call only if one is in flight for `id`. */
function stageFor(id: string, v: QuickView): QuickRun {
  if (v.registered) return { stage: 'post', id, fired: ownBusy(v.postStep, v.postFor, id) };
  return { stage: 'register', id, fired: ownBusy(v.regStep, v.regFor, id) };
}

export function advance(run: QuickRun, v: QuickView): Advance {
  if (run.stage === 'key') {
    // No key and none on its way: generating it failed (the caller says why).
    if (!v.id) return v.generating ? { run } : { run: null };
    return advance(stageFor(v.id, v), v);
  }
  // A new key on its way (the visitor asked for one) or another key now: this run's key is being replaced.
  if (v.id !== run.id || v.generating)
    return { run: null, stopped: 'Stopped: the key changed during the run. Nothing more was sent.' };
  if (run.stage === 'register') {
    if (v.registered)
      return advance({ stage: 'post', id: run.id, fired: ownBusy(v.postStep, v.postFor, run.id) }, v);
    if (!run.fired) {
      if (v.statusFailed)
        return {
          run: null,
          stopped:
            'Stopped: the page could not read the registry, so it cannot tell whether this key is registered. Nothing was sent. Try again above, then run again.',
        };
      if (!v.statusKnown) return { run };
      if (callBusy(v.regStep))
        // This key's own Register, started by hand: adopt it. Another key's: wait for it to end.
        return v.regFor === run.id ? { run: { ...run, fired: true } } : { run };
      return { run: { ...run, fired: true }, act: 'register' };
    }
    // The flow log says why it failed. 'done' without the mark: the mark is on its way.
    return v.regStep === 'error' ? { run: null } : { run };
  }
  if (!v.registered) return { run: null };
  if (!run.fired) {
    if (callBusy(v.postStep)) return v.postFor === run.id ? { run: { ...run, fired: true } } : { run };
    return { run: { ...run, fired: true }, act: 'post' };
  }
  return v.postStep === 'done' || v.postStep === 'error' ? { run: null } : { run };
}

/** The line beside the button while a run is under way. */
export function runNote(run: QuickRun, v: QuickView): string {
  if (run.stage === 'key') return 'Step 1 of 3: generating a key in a worker…';
  if (run.stage === 'register') {
    if (!run.fired && !v.statusKnown)
      return 'Step 2 of 3: waiting for the registry to say whether this key is already registered…';
    if (!run.fired && callBusy(v.regStep))
      return 'Step 2 of 3: waiting for the Register still running for another key to end…';
    return 'Step 2 of 3: registering the key. The log below shows each part.';
  }
  if (!run.fired && callBusy(v.postStep))
    return 'Step 3 of 3: waiting for the post still running for another key to end…';
  return 'Step 3 of 3: checking the board cooldown, then signing the post…';
}
