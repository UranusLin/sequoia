// Key generation, registration, and demo-grade custody.
import { useEffect, useRef, useState } from 'react';
import { useIdentity } from '../state/identity';
import type { SignedCall } from '../state/useCall';
import { FlowLog } from './FlowLog';
import { isPreview } from '../chain';
import { callBusy } from '../flows/quickRun';
import { listKeys, parseKeyFile, type StoredKey } from '../crypto/keystore';
import { sha256 } from '@noble/hashes/sha2.js';
import { keyId, PARAM_128S } from '../lib/ids';
import { toB64, toHex } from '../lib/bytes';

/**
 * The key, its status, and the Register call. Board owns the call (`reg`, `onRegister`), so that its quick
 * run and this panel's button share one Register and one log.
 */
export function KeyPanel({ reg, onRegister }: { reg: SignedCall; onRegister: () => void }) {
  const {
    ident,
    generating,
    generate,
    registered,
    statusKnown,
    statusError,
    retryStatus,
    seal,
    unlock,
    forget,
  } = useIdentity();
  const [saved, setSaved] = useState<StoredKey[]>([]);
  const [pass, setPass] = useState('');
  const [unlockFor, setUnlockFor] = useState<StoredKey | null>(null);
  const [note, setNote] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    listKeys().then(setSaved, () => setSaved([]));
  }, []);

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
              <dd>
                {registered ? (
                  <span className="ok">registered</span>
                ) : statusKnown ? (
                  'not registered yet'
                ) : statusError ? (
                  <span data-testid="status-failed">
                    could not read the registry ({statusError}), so it is not known whether this key is
                    registered.{' '}
                    <button type="button" className="link" onClick={retryStatus}>
                      Try again
                    </button>
                  </span>
                ) : (
                  'reading the registry…'
                )}
              </dd>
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
        <button
          type="button"
          className="btn"
          onClick={() => generate().catch((e: Error) => setNote(`Could not generate a key: ${e.message}`))}
          disabled={generating}
        >
          {generating ? 'Generating…' : ident ? 'Generate a new key' : 'Generate a key'}
        </button>
        {ident && !registered && (
          <button
            type="button"
            className="btn btn-primary"
            onClick={onRegister}
            disabled={!statusKnown || callBusy(reg.state.step)}
          >
            {isPreview ? 'Register it (preview)' : 'Register it (relayed)'}
          </button>
        )}
        {ident && !registered && !statusKnown && (
          <span className="small muted" data-testid="register-waits">
            Register waits for the registry's answer: a key unlocked or imported here may be registered
            already{statusError ? '. Try again above' : ''}.
          </span>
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
