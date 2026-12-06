import { useMemo, useState } from 'react';
import fixtures from '../fixtures/realm-fixtures.json';
import { decodeAuto, toB64, utf8 } from '../lib/bytes';
import { PQID_CONTEXT } from '../lib/message';
import { P, traceVerify, type Trace } from '../crypto/slhTrace';
import { verify as nobleVerify } from '../crypto/slh';
import { CrossSection } from '../components/CrossSection';
import { TraceLegend } from '../components/TraceLegend';
import { Fig, Note, Plate } from '../components/ui';

type Fx = keyof typeof fixtures.sigs;
const names = Object.keys(fixtures.sigs) as Fx[];

const regions = [
  { k: 'r', label: 'R, the randomiser (byte 3)', at: 3 },
  ...Array.from({ length: P.k }, (_, i) => ({
    k: `f${i}`,
    label: `FORS tree ${i + 1} (auth path)`,
    at: P.n + i * 13 * P.n + P.n + 9,
  })),
  ...Array.from({ length: P.d }, (_, j) => ({
    k: `l${j}`,
    label: `Layer ${j}, ring ${['I', 'II', 'III', 'IV', 'V', 'VI', 'VII'][j]} (WOTS+ value)`,
    at: P.n + P.forsSigLen + j * P.xmssSigLen + 17 * P.n + 5,
  })),
];

type Inputs = { pk: string; msg: string; sig: string; ctx: string; msgIsText: boolean };

function decode(inp: Inputs) {
  const pk = decodeAuto(inp.pk);
  const msg = inp.msgIsText ? { bytes: utf8(inp.msg), encoding: 'utf8' as const } : decodeAuto(inp.msg);
  const sig = decodeAuto(inp.sig);
  return { pk, msg, sig, ctx: utf8(inp.ctx) };
}

type Ref = { pk: string; msg: string; ctx: string; msgIsText: boolean; trace: Trace };

export function Verify() {
  const [inp, setInp] = useState<Inputs>({ pk: '', msg: '', sig: '', ctx: PQID_CONTEXT, msgIsText: false });
  const [ref, setRef] = useState<Ref | null>(null);
  const [res, setRes] = useState<{ trace: Trace; noble: boolean; enc: string } | { error: string } | null>(
    null,
  );
  const [region, setRegion] = useState(regions[regions.length - 4].k);
  const [play, setPlay] = useState(0);

  /** Verifies; a valid result becomes the reference for later tampering. */
  function run(i: Inputs = inp) {
    try {
      const d = decode(i);
      const trace = traceVerify(d.pk.bytes, d.msg.bytes, d.sig.bytes, d.ctx);
      const noble = nobleVerify(d.pk.bytes, d.msg.bytes, d.sig.bytes, d.ctx);
      setRes({
        trace,
        noble,
        enc: `key ${d.pk.encoding}, message ${d.msg.encoding}, signature ${d.sig.encoding}`,
      });
      if (trace.ok && trace.valid)
        setRef({ pk: i.pk, msg: i.msg, ctx: i.ctx, msgIsText: i.msgIsText, trace });
      setPlay((p) => p + 1);
    } catch (e) {
      setRes({ error: `Could not decode the input: ${(e as Error).message}.` });
    }
  }

  function load(name: Fx) {
    const f = fixtures.sigs[name];
    const k = fixtures.keys[f.key as keyof typeof fixtures.keys];
    const next = { pk: k.pk, msg: f.msg, sig: f.sig, ctx: PQID_CONTEXT, msgIsText: false };
    setInp(next);
    run(next);
  }

  function tamper() {
    try {
      const { bytes } = decodeAuto(inp.sig);
      const at = regions.find((r) => r.k === region)!.at;
      if (at >= bytes.length) throw new Error('signature too short for that region');
      const c = bytes.slice();
      c[at] ^= 0x01;
      const next = { ...inp, sig: toB64(c) };
      setInp(next);
      run(next);
    } catch (e) {
      setRes({ error: (e as Error).message });
    }
  }

  const trace = res && 'trace' in res ? res.trace : null;
  // The reference applies only while key, message and context are those of the valid original.
  const reference = useMemo(
    () =>
      ref &&
      trace &&
      trace.ok &&
      !trace.valid &&
      ref.pk === inp.pk &&
      ref.msg === inp.msg &&
      ref.ctx === inp.ctx &&
      ref.msgIsText === inp.msgIsText
        ? ref.trace
        : null,
    [ref, trace, inp],
  );

  const set = (k: keyof Inputs) => (e: { target: { value: string } }) =>
    setInp({ ...inp, [k]: e.target.value });

  return (
    <Plate
      id="verify"
      numeral="VIII"
      name="Verify"
      title="Verify anything, and see where it breaks"
      margin={
        <>
          <Note label="Two verifiers">
            Each check runs twice: through this site's step-by-step trace (a TypeScript port of{' '}
            <code>p/slhdsa</code>) and through <code>@noble/post-quantum</code>. Both verdicts are shown.
          </Note>
          <Note label="Where it breaks">
            A verifier only learns, at the bark, that the root does not match. When the untampered signature
            is known (a fixture, then “flip one bit”), the first ring whose output differs is where the change
            took effect. For a pasted signature with no reference, the rings are drawn as computed and only
            the bark is marked.
          </Note>
        </>
      }
    >
      <p>
        Paste a public key, a message and an SLH-DSA-SHA2-128s signature, in hex or base64, or load one of the
        repository's signed fixtures. Everything runs in this page.
      </p>
      <div className="verify-grid">
        <div className="verify-inputs">
          <div className="actions">
            <label className="field field-inline">
              <span>Fixture</span>
              <select onChange={(e) => e.target.value && load(e.target.value as Fx)} defaultValue="">
                <option value="" disabled>
                  choose…
                </option>
                {names.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <label className="field">
            <span>Public key (32 bytes)</span>
            <input value={inp.pk} onChange={set('pk')} spellCheck={false} className="mono" />
          </label>
          <div className="field">
            <span>
              <label htmlFor="verify-msg">Message</label>
              <label className="check">
                <input
                  type="checkbox"
                  checked={inp.msgIsText}
                  onChange={(e) => setInp({ ...inp, msgIsText: e.target.checked })}
                />{' '}
                as text
              </label>
            </span>
            <textarea
              id="verify-msg"
              rows={2}
              value={inp.msg}
              onChange={set('msg')}
              spellCheck={false}
              className="mono"
            />
          </div>
          <label className="field">
            <span>Signature (7,856 bytes)</span>
            <textarea rows={3} value={inp.sig} onChange={set('sig')} spellCheck={false} className="mono" />
          </label>
          <label className="field field-narrow">
            <span>Context string</span>
            <input value={inp.ctx} onChange={set('ctx')} spellCheck={false} className="mono" />
          </label>
          <div className="actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => run()}
              disabled={!inp.sig || !inp.pk}
            >
              Verify
            </button>
            <label className="field field-inline">
              <span className="sr-only">Region to tamper</span>
              <select value={region} onChange={(e) => setRegion(e.target.value)}>
                {regions.map((r) => (
                  <option key={r.k} value={r.k}>
                    {r.label}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" className="btn" onClick={tamper} disabled={!inp.sig}>
              Flip one bit
            </button>
          </div>
        </div>
        <div className="verify-out" aria-live="polite">
          {res && 'error' in res && <p className="flow-error">{res.error}</p>}
          {trace && (
            <>
              <p className={`verdict ${trace.ok && trace.valid ? 'verdict-ok' : 'verdict-bad'}`}>
                {!trace.ok ? 'Not checked' : trace.valid ? 'Valid' : 'Not valid'}
                <span className="small mono">
                  {' '}
                  noble: {res && 'noble' in res ? (res.noble ? 'valid' : 'not valid') : '–'}
                </span>
              </p>
              <CrossSection
                trace={trace}
                reference={reference}
                playKey={play}
                title={
                  !trace.ok
                    ? 'No verification'
                    : trace.valid
                      ? 'Cross-section: every ring computed, the bark matches the public key'
                      : 'Cross-section: the signature does not verify'
                }
                className="verify-section"
              />
              <Fig n="4">{res && 'enc' in res ? `Read as ${res.enc}.` : ''}</Fig>
            </>
          )}
          {!res && <div className="placeholder">Load a fixture or paste values to draw the section.</div>}
        </div>
      </div>
      {trace && <TraceLegend trace={trace} reference={reference} />}
    </Plate>
  );
}
