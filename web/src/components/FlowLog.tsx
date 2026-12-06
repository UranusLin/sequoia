// Progress of one signed call: (for Register) the relayer's proof of work,
// then fetch the digest, check it, sign, relay. On a failed relay it says
// what happened and how to submit the same signed call without the relayer.
import { sha256 } from '@noble/hashes/sha2.js';
import { fromUtf8, shortHex, toB64, toHex } from '../lib/bytes';
import { powText, type PowProgress } from '../lib/pow';
import { splitKeyPayload } from '../lib/message';
import { useElapsed, type CallState } from '../state/useCall';
import { NodeDownError, RelayError, type RelayCall } from '../chain/types';
import { gnokeyCommand } from '../lib/gnokey';
import { CopyButton } from './ui';

const fmt = (n: number) => n.toLocaleString('en-US');

const stepsFor = (preview: boolean) =>
  [
    [
      'pow',
      preview
        ? 'Proof of work for the relayer (not needed: the preview has no relayer)'
        : "Proof of work for the relayer's Register (bound to your public key), before anything is signed",
    ],
    [
      'digest',
      preview
        ? "Fetch the bytes to sign from the realm's Digest helper (simulated)"
        : "Fetch the bytes to sign from the realm's Digest helper (vm/qeval)",
    ],
    ['check', 'Decode them; check chain, realm, identity, key, deadline window, payload'],
    ['sign', 'Sign with SLH-DSA-SHA2-128s in a worker'],
    ['relay', preview ? 'Submit (offline preview: simulated, not a chain)' : 'Submit through the relayer'],
  ] as const;

export function FlowLog({
  state,
  title,
  onCancel,
}: {
  state: CallState;
  title: string;
  /** Stops a running proof of work. */
  onCancel?: () => void;
}) {
  const elapsed = useElapsed(state.signStarted, state.step === 'sign');
  if (state.step === 'idle') return null;
  // Only Register needs a proof of work; other calls do not list the step.
  const needsPow = powNeeded(state);
  const steps = stepsFor(state.preview).filter(([k]) => k !== 'pow' || needsPow);
  const keys: string[] = steps.map(([k]) => k);
  const at = state.step === 'error' ? -1 : state.step === 'done' ? keys.length : keys.indexOf(state.step);
  const failedAt = state.step === 'error' ? keys.indexOf(stepOfError(state)) : -1;
  const m = state.message;
  const c = state.context;
  const r = state.result?.relay;
  const relayErr = state.cause instanceof RelayError ? state.cause : null;
  return (
    <div className="flow" aria-live="polite">
      <p className="label">{title}</p>
      <ol className="flow-steps">
        {steps.map(([k, text], i) => {
          const status =
            failedAt === i
              ? 'failed'
              : at > i || (state.step === 'error' && i < failedAt)
                ? 'done'
                : at === i
                  ? 'active'
                  : 'todo';
          return (
            <li key={k} className={`flow-${status}`}>
              <span className="flow-mark" aria-hidden="true" />
              <span>
                {text}
                {k === 'sign' && status === 'active' && (
                  <span className="mono flow-timer"> {(elapsed / 1000).toFixed(1)} s elapsed</span>
                )}
                {k === 'sign' && state.signMs != null && status !== 'active' && (
                  <span className="mono flow-timer">
                    {' '}
                    {(state.signMs / 1000).toFixed(2)} s in this browser
                  </span>
                )}
                {k === 'pow' && state.pow && status !== 'todo' && <PowLine p={state.pow} />}
                {k === 'pow' && status === 'active' && onCancel && (
                  <button
                    type="button"
                    className="link flow-cancel"
                    onClick={onCancel}
                    data-testid="pow-cancel"
                  >
                    Cancel
                  </button>
                )}
                {k === 'check' && m && status !== 'todo' && isKeyAction(m.action) && (
                  <KeyBound payload={m.payload} action={m.action} />
                )}
                {k === 'check' && m && status !== 'todo' && (
                  <span className="flow-detail mono">
                    {m.action} · {m.caller || '(registry)'} · epoch {m.epoch.toString()} · key{' '}
                    {toHex(m.keyHash.subarray(0, 8))}… · nonce {m.nonce.toString()} · deadline{' '}
                    {m.deadline.toString()}
                    {c && (
                      <>
                        {' '}
                        (height {c.height}, window {fmt(c.window)})
                      </>
                    )}{' '}
                    · payload {showPayload(m.payload)}
                  </span>
                )}
              </span>
            </li>
          );
        })}
      </ol>
      {state.step === 'error' && (
        <div className="flow-error" role="alert">
          <p>
            <span className="label">
              {relayErr
                ? labelOf(relayErr)
                : state.cause instanceof NodeDownError
                  ? 'Node not answering'
                  : 'Refused'}
            </span>{' '}
            {state.error}
          </p>
          {relayErr?.detail.realmError && relayErr.failure !== 'refused-in-simulation' && (
            <p className="mono small">realm: {relayErr.detail.realmError}</p>
          )}
          {state.cause instanceof NodeDownError && (
            <p className="small">
              Nothing was signed or sent. Check that the node is running (for the local stack:{' '}
              <code>tools/dev-stack.sh status</code>).
            </p>
          )}
          {relayErr && selfSubmit(relayErr) && <SubmitYourself call={relayErr.call} />}
        </div>
      )}
      {r && (
        <dl className="receipt">
          <div>
            <dt>tx hash</dt>
            <dd className="mono receipt-hash">
              <span className="wrap">{r.hash || '–'}</span>
              {r.hash && !r.preview && <CopyButton text={r.hash} />}
            </dd>
          </div>
          <div>
            <dt>height</dt>
            <dd className="mono">{r.height}</dd>
          </div>
          <div>
            <dt>gas used</dt>
            <dd className="mono">
              {r.gasUsed != null ? fmt(r.gasUsed) : '–'}
              {r.preview && r.gasUsed != null && <span className="tag">recorded, not measured</span>}
              {!r.preview && <span className="tag tag-live">measured by the node</span>}
            </dd>
          </div>
          {r.ugnotSpent != null && (
            <div>
              <dt>relayer paid</dt>
              <dd className="mono">{fmt(r.ugnotSpent)} ugnot</dd>
            </div>
          )}
          {r.preview && (
            <p className="receipt-note">
              Offline preview. The hash is a local digest, not a transaction. Gas: {r.gasNote}. The signature
              was really made and really checked.
            </p>
          )}
        </dl>
      )}
    </div>
  );
}

const labelOf = (e: RelayError) =>
  ({
    'refused-in-simulation': 'Refused by the realm',
    'failed-in-block': 'Failed in its block',
    'rate-limited': 'Rate limited',
    'budget-spent': 'Relayer budget spent',
    'queue-full': 'Relayer busy',
    'too-large': 'Too large',
    'bad-request': 'Refused by the relayer',
    'not-allowed': 'Not on the allowlist',
    'pow-refused': 'Proof of work refused',
    'node-error': 'Node error',
    timeout: 'Timed out',
    unreachable: 'Relayer offline',
    other: 'Relayer error',
  })[e.failure];

/** A signature the realm refused would be refused from any account too; only offer the gnokey path when it can help. */
const selfSubmit = (e: RelayError) =>
  !['refused-in-simulation', 'failed-in-block', 'bad-request'].includes(e.failure);

function SubmitYourself({ call }: { call: RelayCall }) {
  const cmd = gnokeyCommand(call);
  return (
    <details className="self-submit">
      <summary>Submit the same signed call yourself, without the relayer</summary>
      <p className="small">
        The signature is valid from any account until its deadline. With a funded gnokey key (the realm does
        not care who sends it):
      </p>
      <pre className="cmd">
        <code>{cmd}</code>
      </pre>
      <CopyButton text={cmd.replace(/ \\\n {2}/g, ' ')} label="copy command" />
    </details>
  );
}

const powNeeded = (s: CallState) => !!s.needsPow || s.spec?.powSubject != null;

/** The step an error belongs to, from what the call got through before it. */
function stepOfError(s: CallState): string {
  if (powNeeded(s) && !s.pow?.done) return 'pow';
  if (!s.message) return 'digest';
  if (s.error?.startsWith('refused to sign')) return 'check';
  if (s.signMs == null) return 'sign';
  return 'relay';
}

const isKeyAction = (a: string) => ['register', 'bind', 'rotate', 'rotate-new'].includes(a);

function KeyBound({ payload, action }: { payload: Uint8Array; action: string }) {
  const k = splitKeyPayload(payload);
  if (!k) return <span className="flow-detail flow-warn">malformed key payload</span>;
  return (
    <span className="flow-detail key-bound" data-testid="key-bound">
      {action === 'register' || action === 'bind' ? 'binds this key' : 'rotates to this key'}:{' '}
      <span className="mono">{k.param}</span>, public key <span className="mono wrap">{toB64(k.pk)}</span>,
      SHA-256 <span className="mono wrap">{toHex(sha256(k.pk))}</span>
    </span>
  );
}

/** Honest progress: hashes tried and rate, and the expected count; a geometric search has no percentage. */
function PowLine({ p }: { p: PowProgress }) {
  return (
    <span className="flow-detail mono" data-testid="pow-progress">
      {powText(p)}
    </span>
  );
}

const truncate = (s: string, n = 60) => (s.length > n ? s.slice(0, n) + '…' : s);

/** Text payloads are quoted; binary ones (register: lp(param) || pk) are shown as hex. */
function showPayload(p: Uint8Array): string {
  const s = fromUtf8(p);
  // eslint-disable-next-line no-control-regex
  if (!/[\u0000-\u001f\u007f�]/.test(s)) return `“${truncate(s)}”`;
  return `${p.length} bytes, ${shortHex(p, 10, 8)}`;
}
