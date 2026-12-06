// Runs one signed call and exposes its progress for FlowLog.
import { useCallback, useEffect, useRef, useState } from 'react';
import { client } from '../chain';
import { config } from '../chain/config';
import {
  signedCall,
  type CallSpec,
  type SignedCallResult,
  type Signer,
  type Step,
} from '../flows/signedCall';
import type { PqidMessage } from '../lib/message';

export type CallState = {
  step: Step | 'idle' | 'error';
  message?: PqidMessage;
  signStarted?: number;
  signMs?: number;
  result?: SignedCallResult;
  error?: string;
};

export function useSignedCall() {
  const [s, setS] = useState<CallState>({ step: 'idle' });
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const run = useCallback(async (spec: CallSpec, signer: Signer) => {
    setS({ step: 'digest' });
    let t0 = 0;
    const timed: Signer = {
      pk: signer.pk,
      sign: async (m) => {
        t0 = performance.now();
        const sig = await signer.sign(m);
        if (alive.current) setS((p) => ({ ...p, signMs: performance.now() - t0 }));
        return sig;
      },
    };
    try {
      const result = await signedCall(client, config.realms, spec, timed, (step, message) => {
        if (!alive.current) return;
        setS((p) => ({
          ...p,
          step,
          message: message ?? p.message,
          signStarted: step === 'sign' ? performance.now() : p.signStarted,
        }));
      });
      if (alive.current) setS((p) => ({ ...p, step: 'done', result }));
      return result;
    } catch (e) {
      if (alive.current) setS((p) => ({ ...p, step: 'error', error: (e as Error).message }));
      return null;
    }
  }, []);

  const reset = useCallback(() => setS({ step: 'idle' }), []);
  return { state: s, run, reset };
}

/** Elapsed milliseconds since `start`, updated every 100 ms while `active`. */
export function useElapsed(start: number | undefined, active: boolean) {
  const [now, setNow] = useState(() => performance.now());
  useEffect(() => {
    if (!active) return;
    const id = window.setInterval(() => setNow(performance.now()), 100);
    return () => window.clearInterval(id);
  }, [active]);
  return start && active ? Math.max(0, now - start) : 0;
}
