// Runs one signed call and exposes its progress for FlowLog.
import { useCallback, useEffect, useRef, useState } from 'react';
import { client as defaultClient } from '../chain';
import { config } from '../chain/config';
import type { ChainClient } from '../chain/types';
import {
  signedCall,
  type CallSpec,
  type CheckContext,
  type SignedCallResult,
  type Signer,
  type Step,
} from '../flows/signedCall';
import type { PqidMessage } from '../lib/message';
import type { PowProgress } from '../lib/pow';

export type CallState = {
  step: Step | 'idle' | 'error';
  message?: PqidMessage;
  context?: CheckContext;
  /** The call that was signed, for the "submit it yourself" text. */
  spec?: CallSpec;
  signStarted?: number;
  signMs?: number;
  result?: SignedCallResult;
  error?: string;
  /** The thrown error itself (a RelayError carries the status and the signed call). */
  cause?: unknown;
  /** Whether this run talked to the offline simulator. */
  preview: boolean;
  /** The relayer's proof of work, while it runs and once solved (Register). */
  pow?: PowProgress;
};

export function useSignedCall(client: ChainClient = defaultClient) {
  const preview = client.kind === 'mock';
  const [s, setS] = useState<CallState>({ step: 'idle', preview });
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  /** `spec` may be a function, so that errors while building it (a node that is down) land in the log too. */
  const run = useCallback(
    async (specOrBuild: CallSpec | (() => Promise<CallSpec>), signer: Signer) => {
      setS({ step: 'digest', preview });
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
        const spec = typeof specOrBuild === 'function' ? await specOrBuild() : specOrBuild;
        if (alive.current) setS((p) => ({ ...p, spec }));
        const result = await signedCall(client, config.realms, spec, timed, (step, message, context, pow) => {
          if (!alive.current) return;
          setS((p) => ({
            ...p,
            step,
            message: message ?? p.message,
            context: context ?? p.context,
            pow: pow ?? p.pow,
            signStarted: step === 'sign' ? performance.now() : p.signStarted,
          }));
        });
        if (alive.current) setS((p) => ({ ...p, step: 'done', result }));
        return result;
      } catch (e) {
        if (alive.current) setS((p) => ({ ...p, step: 'error', error: (e as Error).message, cause: e }));
        return null;
      }
    },
    [client, preview],
  );

  const reset = useCallback(() => setS({ step: 'idle', preview }), [preview]);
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
