// Key generation, registration, and demo-grade custody.
import { useEffect, useRef, useState } from 'react';
import { useIdentity } from '../state/identity';
import { useSignedCall } from '../state/useCall';
import { FlowLog } from './FlowLog';
import { client, isPreview } from '../chain';
import { config } from '../chain/config';
import { deadlineFromNow, registerSpec } from '../flows/signedCall';
import { listKeys, parseKeyFile, type StoredKey } from '../crypto/keystore';
import { sha256 } from '@noble/hashes/sha2.js';
import { keyId, PARAM_128S } from '../lib/ids';
import { toB64, toHex } from '../lib/bytes';
import { goString } from '../lib/message';
import { evalString } from '../chain/types';

/**
 * `auto`: the quick run on the Board plate is in its register stage; register as soon as there is a
 * key, and tell the plate (`onAutoStop`) if that fails so it stops waiting.
 */
export function KeyPanel({ auto = false, onAutoStop }: { auto?: boolean; onAutoStop?: () => void }) {
  const { ident, generating, generate, registered, setRegistered, signer, seal, unlock, forget } =
    useIdentity();
  const reg = useSignedCall();
  const [saved, setSaved] = useState<StoredKey[]>([]);
  const [pass, setPass] = useState('');
  const [unlockFor, setUnlockFor] = useState<StoredKey | null>(null);
  const [note, setNote] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    listKeys().then(setSaved, () => setSaved([]));
  }, []);

  // An unlocked or imported key may already be registered.
  useEffect(() => {
    if (!ident) return;
    client
      .eval(config.realms.pqid, `Status(${goString(ident.id)})`)
      .then((r) => evalString(r) === 'active' && setRegistered(true))
      .catch(() => {});
  }, [ident, setRegistered]);

  async function register() {
    if (!ident || !signer) return;
    // The proof of work runs first; the deadline is read from the chain only after it.
    const r = await reg.run(
      async () => registerSpec(config.realms, ident.pk, await deadlineFromNow(client)),
      signer,
      { powSubject: toB64(ident.pk) },
    );
    if (r) setRegistered(true);
  }

  const regStep = reg.state.step;
  const autoFired = useRef<string | null>(null);
  useEffect(() => {
    if (!auto) {
      autoFired.current = null;
      return;
    }
    if (!ident || !signer || registered) return;
    if (autoFired.current === ident.id) {
      if (regStep === 'error') onAutoStop?.();
      return;
    }
    if (regStep !== 'idle' && regStep !== 'done' && regStep !== 'error') return;
    autoFired.current = ident.id;
    void register();
    // register reads the current ident and signer; this effect runs again when they change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [auto, ident, signer, registered, regStep]);

  async function doSeal(download: boolean) {
    try {
      const rec = await seal(pass);
      setSaved(await listKeys());
      if (download) {
        const blob = new Blob([JSON.stringify(rec, null, 2)], { type: 'application/json' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `sequoia-${rec.id.slice(0, 12)}.key.json`;
        a.click();
        URL.revokeObjectURL(a.href);
      }
      setNote(
        download
          ? 'Encrypted key saved in this browser and downloaded.'
          : 'Encrypted key saved in this browser.',
      );
      setPass('');
    } catch (e) {
      setNote((e as Error).message);
    }
  }

  async function doUnlock() {
    if (!unlockFor) return;
    try {
      await unlock(unlockFor, pass);
      setNote(`Unlocked ${unlockFor.id.slice(0, 14)}…`);
      setPass('');
      setUnlockFor(null);
    } catch (e) {
      setNote((e as Error).message);
    }
  }

  async function onFile(f: File | undefined) {
    if (!f) return;
    try {
      setUnlockFor(parseKeyFile(await f.text()));
      setNote('Key file read. Enter its passphrase to unlock.');
    } catch (e) {
      setNote((e as Error).message);
    }
  }

  return (
    <div className="keypanel">
      <div className="keypanel-row">
        <p className="label">Your key</p>
        {!ident ? (
          <p className="muted">No key yet. Generating one takes a moment and happens in a worker thread.</p>
        ) : (
          <dl className="specimen">
            <div>
              <dt>identity</dt>
              <dd className="mono wrap">{ident.id}</dd>
            </div>
            <div>
              <dt>key ID</dt>
              <dd className="mono">{keyId(ident.pk)}</dd>
            </div>
            <div>
              <dt>public key</dt>
              <dd className="mono wrap" data-testid="pk-b64">
                {toB64(ident.pk)}
              </dd>
            </div>
            <div>
              <dt>SHA-256 of the key</dt>
              <dd className="mono wrap">{toHex(sha256(ident.pk))}</dd>
            </div>
            <div>
              <dt>status</dt>
              <dd>{registered ? <span className="ok">registered</span> : 'not registered yet'}</dd>
            </div>
          </dl>
        )}
      </div>
      {ident && !registered && (
        <p className="small" data-testid="register-binds">
          Registering asks you to sign a message that binds exactly this key ({PARAM_128S}, the public key and
          SHA-256 above) to the identity {ident.id}. Before signing, the page checks that the realm's message
          names this key and no other, and shows the key it binds in the log below.
          {!isPreview && ' The relayer also asks for a few seconds of proof of work, bound to this key.'}
        </p>
      )}
      <div className="actions">
        <button type="button" className="btn" onClick={() => generate()} disabled={generating}>
          {generating ? 'Generating…' : ident ? 'Generate a new key' : 'Generate a key'}
        </button>
        {ident && !registered && (
          <button
            type="button"
            className="btn btn-primary"
            onClick={register}
            disabled={reg.state.step !== 'idle' && reg.state.step !== 'done' && reg.state.step !== 'error'}
          >
            {isPreview ? 'Register it (preview)' : 'Register it (relayed)'}
          </button>
        )}
        {ident?.keygenMs != null && (
          <span className="mono small">keygen {Math.round(ident.keygenMs)} ms</span>
        )}
      </div>
      <FlowLog
        state={reg.state}
        onCancel={reg.cancel}
        title={`Register · pqid.Register${isPreview ? ', simulated' : ', submitted by the relayer'}`}
      />

      <details className="custody">
        <summary>Keep, export or import this key</summary>
        <p className="warn">
          Demo-grade custody. The secret key is encrypted with your passphrase (PBKDF2-SHA-256, 600,000
          rounds, AES-256-GCM) and kept in this browser's IndexedDB. It is never sent anywhere. Anyone with
          the file and the passphrase holds the identity; if you lose both, the identity is gone for good.
        </p>
        <label className="field">
          <span>Passphrase (8 characters or more)</span>
          <input
            type="password"
            value={pass}
            onChange={(e) => setPass(e.target.value)}
            autoComplete="new-password"
          />
        </label>
        <div className="actions">
          <button
            type="button"
            className="btn"
            disabled={!ident || pass.length < 8}
            onClick={() => doSeal(false)}
          >
            Save in this browser
          </button>
          <button
            type="button"
            className="btn"
            disabled={!ident || pass.length < 8}
            onClick={() => doSeal(true)}
          >
            Save and download
          </button>
          <button type="button" className="btn" onClick={() => fileRef.current?.click()}>
            Import a key file
          </button>
          <input
            ref={fileRef}
            type="file"
            accept="application/json,.json"
            hidden
            onChange={(e) => onFile(e.target.files?.[0])}
          />
          {ident && (
            <button type="button" className="btn btn-quiet" onClick={forget}>
              Forget key in memory
            </button>
          )}
        </div>
        {saved.length > 0 && (
          <ul className="saved">
            {saved.map((k) => (
              <li key={k.id}>
                <span className="mono">{k.id.slice(0, 18)}…</span>{' '}
                <button type="button" className="link" onClick={() => setUnlockFor(k)}>
                  unlock
                </button>
              </li>
            ))}
          </ul>
        )}
        {unlockFor && (
          <div className="actions">
            <span className="small">Unlock {unlockFor.id.slice(0, 14)}… with the passphrase above.</span>
            <button type="button" className="btn" onClick={doUnlock} disabled={pass.length < 8}>
              Unlock
            </button>
          </div>
        )}
        {note && (
          <p className="small" role="status">
            {note}
          </p>
        )}
      </details>
    </div>
  );
}
