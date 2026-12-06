// Demo-grade key custody: the SLH-DSA secret key is encrypted with a key
// derived from the user's passphrase (PBKDF2-SHA-256, AES-256-GCM) and kept in
// IndexedDB. Export writes the same encrypted record to a file. Nothing here
// is sent anywhere. A browser profile is not a hardware wallet.
import { fromB64, toB64, utf8 } from '../lib/bytes';

export const PBKDF2_ITERATIONS = 600_000;
const DB = 'sequoia';
const STORE = 'keys';

export type StoredKey = {
  format: 'sequoia-key/1';
  id: string; // standalone pqid ID
  param: string;
  pk: string; // base64
  kdf: { name: 'PBKDF2-SHA-256'; iterations: number; salt: string };
  cipher: { name: 'AES-256-GCM'; iv: string; ct: string };
  createdAt: string;
};

async function deriveKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', utf8(passphrase) as BufferSource, 'PBKDF2', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/** Additional data binds the ciphertext to its public key and ID. */
const aad = (r: Pick<StoredKey, 'id' | 'param' | 'pk'>) => utf8(`${r.id}|${r.param}|${r.pk}`) as BufferSource;

export async function sealKey(
  sk: Uint8Array,
  meta: { id: string; param: string; pk: Uint8Array },
  passphrase: string,
  iterations = PBKDF2_ITERATIONS,
): Promise<StoredKey> {
  if (passphrase.length < 8) throw new Error('passphrase must be at least 8 characters');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = { id: meta.id, param: meta.param, pk: toB64(meta.pk) };
  const k = await deriveKey(passphrase, salt, iterations);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(base) }, k, sk as BufferSource),
  );
  return {
    format: 'sequoia-key/1',
    ...base,
    kdf: { name: 'PBKDF2-SHA-256', iterations, salt: toB64(salt) },
    cipher: { name: 'AES-256-GCM', iv: toB64(iv), ct: toB64(ct) },
    createdAt: new Date().toISOString(),
  };
}

export async function openKey(rec: StoredKey, passphrase: string): Promise<Uint8Array> {
  const k = await deriveKey(passphrase, fromB64(rec.kdf.salt), rec.kdf.iterations);
  try {
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(rec.cipher.iv) as BufferSource, additionalData: aad(rec) },
      k,
      fromB64(rec.cipher.ct) as BufferSource,
    );
    return new Uint8Array(pt);
  } catch {
    throw new Error('wrong passphrase, or the key file was altered');
  }
}

export function parseKeyFile(text: string): StoredKey {
  const r = JSON.parse(text) as StoredKey;
  if (r?.format !== 'sequoia-key/1' || !r.cipher?.ct || !r.kdf?.salt || !r.pk || !r.id) {
    throw new Error('not a Sequoia key file');
  }
  return r;
}

// ---- IndexedDB ----

function db(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE, { keyPath: 'id' });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function tx<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return db().then(
    (d) =>
      new Promise<T>((resolve, reject) => {
        const t = d.transaction(STORE, mode);
        const r = f(t.objectStore(STORE));
        t.oncomplete = () => {
          d.close();
          resolve(r.result);
        };
        t.onerror = () => reject(t.error);
      }),
  );
}

export const saveKey = (r: StoredKey) => tx('readwrite', (s) => s.put(r)).then(() => undefined);
export const listKeys = () => tx<StoredKey[]>('readonly', (s) => s.getAll() as IDBRequest<StoredKey[]>);
export const deleteKey = (id: string) => tx('readwrite', (s) => s.delete(id)).then(() => undefined);
