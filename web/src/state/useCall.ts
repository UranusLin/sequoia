// Runs one signed call and exposes its progress for FlowLog.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { workerPow } from '../crypto/signer';
import { client as defaultClient } from '../chain';
import { config } from '../chain/config';
import type { ChainClient } from '../chain/types';
import {
  signedCall,
  solveChallenge,
  type CallSpec,
  type CheckContext,
  type SignedCallResult,
  type Signer,
  type Step,
} from '../flows/signedCall';
import type { PqidMessage } from '../lib/message';
import type { PowProgress, PowSolution } from '../lib/pow';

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
  /** This call needs a proof of work (known before the spec is built). */
  needsPow?: boolean;
  /** The identity the call is for, as the caller named it (Board's quick run tells its own calls apart). */
  owner?: string;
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

  const abort = useRef<AbortController | null>(null);
  /** Stops a running proof of work (the Cancel button). */
  const cancel = useCallback(() => abort.current?.abort(), []);

  /**
   * `spec` may be a function, so that errors while building it (a node that
   * is down) land in the log too. With `powSubject` (Register), the proof of
   * work is solved before the spec is built, so its deadline is chosen only
   * once the slow part is over. `owner` is recorded in the state from the
   * first step on.
   */
  const run = useCallback(
    async (
      specOrBuild: CallSpec | (() => Promise<CallSpec>),
      signer: Signer,
      opts: { powSubject?: string; owner?: string } = {},
    ) => {
      const ctrl = new AbortController();
      abort.current = ctrl;
      const powFirst = !!opts.powSubject && !!client.powChallenge;
      setS({ step: powFirst ? 'pow' : 'digest', preview, needsPow: powFirst, owner: opts.owner });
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
      const onStep = (step: Step, message?: PqidMessage, context?: CheckContext, pow?: PowProgress) => {
        if (!alive.current) return;
        setS((p) => ({
          ...p,
          step,
          message: message ?? p.message,
          context: context ?? p.context,
          pow: pow ?? p.pow,
          needsPow: p.needsPow || step === 'pow',
          signStarted: step === 'sign' ? performance.now() : p.signStarted,
        }));
      };
      try {
        let pow: PowSolution | undefined;
        if (powFirst)
          pow = await solveChallenge(
            client,
            opts.powSubject!,
            (p) => onStep('pow', undefined, undefined, p),
            workerPow,
            ctrl.signal,
          );
        const spec = typeof specOrBuild === 'function' ? await specOrBuild() : specOrBuild;
        if (alive.current) setS((p) => ({ ...p, spec }));
        const result = await signedCall(client, config.realms, spec, timed, onStep, workerPow, {
          pow,
          signal: ctrl.signal,
        });
        if (alive.current) setS((p) => ({ ...p, step: 'done', result }));
        return result;
      } catch (e) {
        if (alive.current) setS((p) => ({ ...p, step: 'error', error: (e as Error).message, cause: e }));
        return null;
      } finally {
        if (abort.current === ctrl) abort.current = null;
      }
    },
    [client, preview],
  );

  const reset = useCallback(() => setS({ step: 'idle', preview }), [preview]);
  // One object per state, so that callers can depend on it.
  return useMemo(() => ({ state: s, run, reset, cancel }), [s, run, reset, cancel]);
}

export type SignedCall = ReturnType<typeof useSignedCall>;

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
