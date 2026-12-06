import { useCallback, useEffect, useMemo, useState } from 'react';
import { client, isPreview } from '../chain';
import { config } from '../chain/config';
import { reverifyPost } from '../flows/reverify';
import { parseBoard, type BoardRow } from '../lib/render';
import fixtures from '../fixtures/realm-fixtures.json';
import { decodeAuto, toB64, toHex, utf8 } from '../lib/bytes';
import { PQID_CONTEXT } from '../lib/message';
import { P, traceVerify, type Trace } from '../crypto/slhTrace';
import { verify as nobleVerify } from '../crypto/slh';
import { CrossSection } from '../components/CrossSection';
import { TraceLegend } from '../components/TraceLegend';
import { Fig, Note, Plate } from '../components/ui';
import { shortenId } from '../lib/ids';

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
  const [fixture, setFixture] = useState('');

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

  // ---- Verify a live post (chain configured only) ----
  const [posts, setPosts] = useState<BoardRow[]>([]);
  const [pick, setPick] = useState('');
  const [live, setLive] = useState<{ busy?: boolean; sources?: string[]; error?: string } | null>(null);
  const loadPosts = useCallback(async () => {
    if (isPreview) return;
    try {
      setPosts(parseBoard(await client.render(config.realms.pqboard, '')));
    } catch {
      setPosts([]);
    }
  }, []);
  useEffect(() => {
    void Promise.resolve().then(loadPosts);
    window.addEventListener('sequoia:board-changed', loadPosts);
    return () => window.removeEventListener('sequoia:board-changed', loadPosts);
  }, [loadPosts]);

  async function verifyLive() {
    const row = posts.find((p) => `${p.height}|${p.id}` === pick);
    if (!row) return;
    setLive({ busy: true });
    try {
      const r = await reverifyPost(client, config.realms, row, (pk, m, sg) =>
        nobleVerify(pk, m, sg, utf8(PQID_CONTEXT)),
      );
      const next = {
        pk: toHex(r.pk),
        msg: toHex(r.msg),
        sig: toB64(r.sig),
        ctx: PQID_CONTEXT,
        msgIsText: false,
      };
      setInp(next);
      setFixture('');
      run(next);
      setLive({ sources: r.sources });
    } catch (e) {
      setLive({ error: (e as Error).message });
    }
  }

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
        repository's signed fixtures{isPreview ? '' : ', or any post on the live board'}. Everything runs in
        this page.
      </p>
      {!isPreview && (
        <div className="live-verify">
          <div className="actions">
            <label className="field field-inline">
              <span>Live post</span>
              <select value={pick} onChange={(e) => setPick(e.target.value)}>
                <option value="">{posts.length ? 'choose a post…' : 'no posts on the board yet'}</option>
                {posts.map((p) => (
                  <option key={`${p.height}|${p.id}`} value={`${p.height}|${p.id}`}>
                    height {p.height} · {shortenId(p.id)} ·{' '}
                    {p.text.length > 40 ? `${p.text.slice(0, 40)}…` : p.text}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" className="btn" onClick={verifyLive} disabled={!pick || live?.busy}>
              {live?.busy ? 'Fetching…' : 'Re-verify from the chain'}
            </button>
            <button type="button" className="link" onClick={loadPosts}>
              reload posts
            </button>
          </div>
          {live?.error && <p className="flow-error">{live.error}</p>}
          {live?.sources && (
            <ul className="sources small">
              {live.sources.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ul>
          )}
          <p className="small muted">
            pqboard stores, with each post, the nonce, epoch and key ID that pqid verified and the deadline,
            not the 7,856-byte signature. <code>pqboard.PostMessage(n)</code> rebuilds the exact signed bytes
            from them; the key comes from <code>pqid.KeyAt</code> (every key the identity ever held, so this
            works after a rotation) and the signature from the post's transaction in its block. The page
            encodes nothing: it checks that the rebuilt message names this identity, realm, text and deadline,
            then verifies.
          </p>
        </div>
      )}
      <div className="verify-grid">
        <div className="verify-inputs">
          <div className="actions">
            <label className="field field-inline">
              <span>Fixture</span>
              <select
                value={fixture}
                onChange={(e) => {
                  setFixture(e.target.value);
                  if (e.target.value) load(e.target.value as Fx);
                }}
              >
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
