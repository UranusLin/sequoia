// Progress of one signed call: fetch the digest, check it, sign, relay.
import { fromUtf8, shortHex } from '../lib/bytes';
import { useElapsed, type CallState } from '../state/useCall';
import { isPreview } from '../chain';
const fmtGas = (n: number) => n.toLocaleString('en-US');

const steps = [
  [
    'digest',
    isPreview
      ? "Fetch the bytes to sign from the realm's Digest helper (simulated)"
      : 'Fetch the bytes to sign from the realm (vm/qeval)',
  ],
  ['check', 'Decode them; check chain, realm, identity, deadline, payload'],
  ['sign', 'Sign with SLH-DSA-SHA2-128s in a worker'],
  ['relay', isPreview ? 'Submit (offline preview: simulated, not a chain)' : 'Submit through the relayer'],
] as const;
const order = ['digest', 'check', 'sign', 'relay', 'done'];

export function FlowLog({ state, title }: { state: CallState; title: string }) {
  const elapsed = useElapsed(state.signStarted, state.step === 'sign');
  if (state.step === 'idle') return null;
  const at = state.step === 'error' ? -1 : order.indexOf(state.step);
  const failedAt = state.step === 'error' ? stepOfError(state) : -1;
  const m = state.message;
  const r = state.result?.relay;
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
                {k === 'check' && m && status !== 'todo' && status !== 'failed' && (
                  <span className="flow-detail mono">
                    {m.action} · {m.caller || '(registry)'} · nonce {m.nonce.toString()} · deadline{' '}
                    {m.deadline.toString()} · payload {showPayload(m.payload)}
                  </span>
                )}
              </span>
            </li>
          );
        })}
      </ol>
      {state.step === 'error' && (
        <p className="flow-error" role="alert">
          <span className="label">Refused</span> {state.error}
        </p>
      )}
      {r && (
        <dl className="receipt">
          <div>
            <dt>tx hash</dt>
            <dd className="mono">{r.hash || '–'}</dd>
          </div>
          <div>
            <dt>height</dt>
            <dd className="mono">{r.height}</dd>
          </div>
          <div>
            <dt>gas</dt>
            <dd className="mono">
              {r.gasUsed != null ? fmtGas(r.gasUsed) : '–'}
              {r.preview && <span className="tag">recorded, not measured</span>}
            </dd>
          </div>
          {r.preview && (
            <p className="receipt-note">
              Offline preview. The hash is a local digest, not a transaction; the gas figure is the one{' '}
              {r.gasNote?.includes('e2e') ? 'docs/e2e-gnodev.md records for this call' : 'recorded'}. The
              signature was really made and really checked.
            </p>
          )}
        </dl>
      )}
    </div>
  );
}

function stepOfError(s: CallState) {
  if (!s.message) return 0;
  if (s.error?.startsWith('refused to sign')) return 1;
  if (s.signMs == null) return 2;
  return 3;
}

const truncate = (s: string, n = 60) => (s.length > n ? s.slice(0, n) + '…' : s);

/** Text payloads are quoted; binary ones (register: lp(param) || pk) are shown as hex. */
function showPayload(p: Uint8Array): string {
  const s = fromUtf8(p);
  // eslint-disable-next-line no-control-regex
  if (!/[\u0000-\u001f\u007f\ufffd]/.test(s)) return `“${truncate(s)}”`;
  return `${p.length} bytes, ${shortHex(p, 10, 8)}`;
}
