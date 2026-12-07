import { useCallback, useEffect, useMemo, useState } from 'react';
import { client, isPreview } from '../chain';
import { config } from '../chain/config';
import { RECORDED_GAS, type MockChain } from '../chain/mock';
import { deadlineFromNow, postSpec } from '../flows/signedCall';
import { useIdentity } from '../state/identity';
import { useSignedCall } from '../state/useCall';
import { KeyPanel } from '../components/KeyPanel';
import { FlowLog } from '../components/FlowLog';
import { Code, Fig, Id, Note, Plate } from '../components/ui';
import { parseBoard, type BoardRow } from '../lib/render';
import { utf8 } from '../lib/bytes';
import { traceVerify } from '../crypto/slhTrace';
import { CrossSection } from '../components/CrossSection';
import { TraceLegend } from '../components/TraceLegend';
import { PQID_CONTEXT } from '../lib/message';

const mgas = (n: number) => `${(n / 1e6).toFixed(1)} M`;

const gno = `func Post(cur realm, id string, text string, deadline int64, sig []byte) {
	payload := postPayload(text)                         // "post|" + text
	if next := NextPostAt(id); runtime.ChainHeight() < next {
		panic("pqboard: cooldown; ...")                  // before any signature work
	}
	nonce, epoch, key := pqid.Authorize(cross(cur), id, deadline, payload, sig)
	posts.Set(seqKey(posts.Size()), &post{id: id, key: key, nonce: nonce, epoch: epoch, deadline: deadline, ...})
}

// PostMessage(n) rebuilds the bytes post n's author signed, from what is stored.
func PostMessage(n int) string { ... pqid.AuthorizedMessage(selfPath, p.id, p.epoch, p.nonce, p.deadline, "post|"+p.text) }`;

export function Board() {
  const { ident, registered, signer, lastSignMs, generate, generating } = useIdentity();
  // The quick run: 'register' until the key is registered (KeyPanel does it), then 'post'.
  const [auto, setAuto] = useState<'off' | 'register' | 'post'>('off');
  const post = useSignedCall();
  const [text, setText] = useState('First post from a key with no account.');
  const [rows, setRows] = useState<BoardRow[]>([]);
  const [loadErr, setLoadErr] = useState('');
  const bytes = utf8(text).length;

  const load = useCallback(async () => {
    try {
      setRows(parseBoard(await client.render(config.realms.pqboard, '')));
      setLoadErr('');
    } catch (e) {
      setLoadErr((e as Error).message);
    }
  }, []);
  useEffect(() => {
    void Promise.resolve().then(load);
  }, [load]);

  async function send() {
    if (!ident || !signer) return;
    const r = await post.run(
      async () => postSpec(config.realms, ident.id, text, await deadlineFromNow(client)),
      signer,
    );
    if (r) {
      await load();
      window.dispatchEvent(new Event('sequoia:board-changed'));
    }
  }

  const postStep = post.state.step;
  const postBusy = !['idle', 'done', 'error'].includes(postStep);
  const quickRun = useCallback(async () => {
    if (auto !== 'off' || generating || postBusy) return;
    post.reset();
    setAuto(registered ? 'post' : 'register');
    if (!ident) {
      try {
        await generate();
      } catch {
        setAuto('off');
      }
    }
  }, [auto, generating, postBusy, post, registered, ident, generate]);
  useEffect(() => {
    const h = () => void quickRun();
    window.addEventListener('sequoia:quickrun', h);
    return () => window.removeEventListener('sequoia:quickrun', h);
  }, [quickRun]);
  useEffect(() => {
    if (auto === 'off' || !registered || !signer || postStep !== 'idle') return;
    void Promise.resolve()
      .then(send)
      .finally(() => setAuto('off'));
    // send reads the current identity and text; this effect runs again when the stage changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [auto, registered, signer, postStep]);
  const autoNote =
    auto === 'off'
      ? ''
      : !ident
        ? 'Step 1 of 3: generating a key in a worker…'
        : !registered
          ? 'Step 2 of 3: registering the key. The log below shows each part.'
          : 'Step 3 of 3: signing the post…';

  const res = post.state.result;
  const trace = useMemo(
    () => (res && ident ? traceVerify(ident.pk, res.messageBytes, res.sig, utf8(PQID_CONTEXT)) : null),
    [res, ident],
  );
  const busy = !['idle', 'done', 'error'].includes(post.state.step);
  const cooldown = post.state.step === 'error' && post.state.error?.includes('cooldown');
  const nextAt = cooldown ? /post again at height (\d+)/.exec(post.state.error ?? '')?.[1] : undefined;

  return (
    <Plate
      id="board"
      numeral="III"
      name="Board"
      title="Try it without a wallet"
      margin={
        <>
          <Note label={isPreview ? 'Measured' : 'Gas'}>
            {isPreview ? (
              <>
                <code>pqid.Register</code> {mgas(RECORDED_GAS.Register)}, <code>pqboard.Post</code>{' '}
                {mgas(RECORDED_GAS.Post)} gas, submitted by a relayer on gnodev. Source: docs/e2e-gnodev.md,
                steps 3 and 11.
              </>
            ) : (
              <>
                The receipt below shows the gas the node reported for your call, as the relayer returned it.
                One SLH-DSA verification is most of it.
              </>
            )}
          </Note>
          <Note label="Signing time">
            {lastSignMs != null ? (
              <>
                Your last signature took <strong className="mono">{(lastSignMs / 1000).toFixed(2)} s</strong>{' '}
                in this browser's worker.
              </>
            ) : (
              <>
                SLH-DSA-SHA2-128s signing is slow: about 2.3 s per signature in headless Chromium on an Apple
                Silicon laptop, 1 s in Node. It runs in a worker, so the page stays usable.
              </>
            )}
          </Note>
          <Note label="Limits">
            One post per identity every 10 blocks, at most 280 bytes, plain text. Many identities can still
            post in parallel; a public relayer adds its own rate limits.
          </Note>
        </>
      }
    >
      <p>
        Generate an SLH-DSA key in this page, register it as a standalone identity, and post. You never hold
        an account or pay gas: the relayer submits each signed call
        {isPreview ? ' (in this offline preview, the page simulates the realms)' : ''}. The key stays in this
        tab.
      </p>
      <ol className="steps-inline">
        <li>Generate a key</li>
        <li>Register it</li>
        <li>Sign a post</li>
      </ol>
      <div className="quickrun">
        <button
          type="button"
          className="btn btn-primary"
          data-testid="quickrun"
          onClick={() => void quickRun()}
          disabled={auto !== 'off' || generating || postBusy}
        >
          {auto !== 'off' ? 'Running…' : 'Do all three for me'}
        </button>
        <span className="small" role="status">
          {autoNote ||
            (isPreview
              ? 'About ten seconds, most of it two signatures. Or take the steps one at a time below.'
              : 'About half a minute: a proof of work, two signatures, two blocks. Or take the steps one at a time below.')}
        </span>
      </div>
      <KeyPanel auto={auto === 'register'} onAutoStop={() => setAuto('off')} />

      <div className={`compose ${!registered ? 'is-disabled' : ''}`}>
        <label className="field">
          <span>
            Post text <span className="mono small">{bytes}/280 bytes</span>
          </span>
          <textarea
            value={text}
            maxLength={280}
            rows={2}
            onChange={(e) => setText(e.target.value.replace(/[\r\n]/g, ' '))}
            disabled={!registered}
          />
        </label>
        <div className="actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={!registered || busy || bytes === 0 || bytes > 280}
            onClick={send}
          >
            {busy ? 'Working…' : 'Sign and post'}
          </button>
          {!registered && <span className="small muted">Register a key first.</span>}
          {cooldown && !isPreview && nextAt && (
            <span className="small">
              One post every 10 blocks: this identity may post again at height {nextAt} (a block every few
              seconds).
            </span>
          )}
          {cooldown && isPreview && (
            <button
              type="button"
              className="btn btn-quiet"
              onClick={() => {
                (client as MockChain).previewAdvance(10);
                post.reset();
              }}
            >
              Advance 10 blocks (preview only)
            </button>
          )}
        </div>
      </div>
      <FlowLog state={post.state} title="Post · pqboard.Post" />

      {trace && trace.ok && (
        <figure className="own-trace">
          <CrossSection
            trace={trace}
            className="small-section"
            title="Cross-section of your own signature's verification"
          />
          <div>
            <Fig n="3">
              Your signature, verified again in this page from its bytes:{' '}
              {trace.valid
                ? 'every ring computed and the bark matched your public key.'
                : 'it did not verify.'}
            </Fig>
            <TraceLegend trace={trace} compact />
          </div>
        </figure>
      )}

      <div className="board">
        <div className="board-head">
          <p className="label">pqboard · {isPreview ? 'offline preview' : config.realms.pqboard}</p>
          <button type="button" className="link" onClick={load}>
            reload
          </button>
        </div>
        {loadErr && <p className="flow-error">{loadErr}</p>}
        {rows.length === 0 ? (
          <p className="muted small">No posts yet{isPreview ? ' in this preview session' : ''}.</p>
        ) : (
          <ul className="posts">
            {rows.map((r, i) => {
              const mine = !!res && r.height === res.relay.height && r.id === ident?.id;
              return (
                <li key={`${r.height}-${i}`} className={mine ? 'post-mine' : ''}>
                  <p className="post-text">{r.text}</p>
                  <p className="small muted post-meta">
                    <span className="mono">height {r.height}</span> · <Id id={r.id} /> ·{' '}
                    <span className="mono">key {r.key}</span>
                    {mine && <span className="tag tag-live">your post, read back from the realm</span>}
                  </p>
                </li>
              );
            })}
          </ul>
        )}
        {!isPreview && (
          <p className="small muted">
            Read from <code>{config.realms.pqboard}</code>'s <code>Render</code> through{' '}
            <code>vm/qrender</code>. Re-verify any of these posts on <a href="#verify">Plate VIII</a>.
          </p>
        )}
      </div>
      <Code label="r/pqboard · the realm side">{gno}</Code>
    </Plate>
  );
}
