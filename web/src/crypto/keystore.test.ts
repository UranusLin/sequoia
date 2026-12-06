import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { deleteKey, listKeys, openKey, parseKeyFile, saveKey, sealKey } from './keystore';

const sk = Uint8Array.from({ length: 64 }, (_, i) => i);
const pk = sk.subarray(32);
const meta = { id: 'pq1' + '0'.repeat(40), param: 'SLH-DSA-SHA2-128s', pk };

describe('keystore', () => {
  it('seals and opens with the passphrase, through IndexedDB and a file', async () => {
    const rec = await sealKey(sk, meta, 'correct horse', 1000);
    expect(rec.cipher.ct).not.toContain('AAECAwQF'); // not the plaintext
    await saveKey(rec);
    const [got] = await listKeys();
    expect(await openKey(got, 'correct horse')).toEqual(sk);
    const file = JSON.stringify(got);
    expect(await openKey(parseKeyFile(file), 'correct horse')).toEqual(sk);
    await deleteKey(rec.id);
    expect(await listKeys()).toHaveLength(0);
  });

  it('refuses a wrong passphrase, an altered public key, and short passphrases', async () => {
    const rec = await sealKey(sk, meta, 'correct horse', 1000);
    await expect(openKey(rec, 'wrong horse!')).rejects.toThrow(/wrong passphrase/);
    await expect(openKey({ ...rec, pk: 'AAAA' + rec.pk.slice(4) }, 'correct horse')).rejects.toThrow();
    await expect(sealKey(sk, meta, 'short')).rejects.toThrow(/at least 8/);
    expect(() => parseKeyFile('{"a":1}')).toThrow(/not a Sequoia key file/);
  });
});
