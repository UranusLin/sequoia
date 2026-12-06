// The visitor's SLH-DSA identity: generated in the worker, kept in memory,
// optionally sealed into IndexedDB with a passphrase. The secret key is only
// ever passed to the worker.
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { workerKeygen } from '../crypto/signer';
import { openKey, saveKey, sealKey, type StoredKey } from '../crypto/keystore';
import { standaloneId, PARAM_128S } from '../lib/ids';
import { fromB64 } from '../lib/bytes';
import type { Signer } from '../flows/signedCall';
import { makeSigner, type Ident } from '../flows/signers';

type Ctx = {
  ident: Ident | null;
  registered: boolean;
  setRegistered: (v: boolean) => void;
  generating: boolean;
  generate: () => Promise<Ident>;
  unlock: (rec: StoredKey, pass: string) => Promise<void>;
  seal: (pass: string) => Promise<StoredKey>;
  forget: () => void;
  signer: Signer | null;
  lastSignMs: number | null;
};

const IdentityContext = createContext<Ctx | null>(null);

export function IdentityProvider({ children }: { children: ReactNode }) {
  const [ident, setIdent] = useState<Ident | null>(null);
  const [registered, setRegistered] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [lastSignMs, setLastSignMs] = useState<number | null>(null);

  const generate = useCallback(async () => {
    setGenerating(true);
    try {
      const k = await workerKeygen();
      const next = { pk: k.pk, sk: k.sk, id: standaloneId(PARAM_128S, k.pk), keygenMs: k.ms };
      setIdent(next);
      setRegistered(false);
      return next;
    } finally {
      setGenerating(false);
    }
  }, []);

  const unlock = useCallback(async (rec: StoredKey, pass: string) => {
    const sk = await openKey(rec, pass);
    const pk = fromB64(rec.pk);
    setIdent({ pk, sk, id: standaloneId(rec.param, pk) });
    setRegistered(false);
  }, []);

  const seal = useCallback(
    async (pass: string) => {
      if (!ident) throw new Error('no key to save');
      const rec = await sealKey(ident.sk, { id: ident.id, param: PARAM_128S, pk: ident.pk }, pass);
      await saveKey(rec);
      return rec;
    },
    [ident],
  );

  const forget = useCallback(() => {
    setIdent(null);
    setRegistered(false);
  }, []);

  const signer = useMemo(() => (ident ? makeSigner(ident, setLastSignMs) : null), [ident]);

  const value = useMemo(
    () => ({
      ident,
      registered,
      setRegistered,
      generating,
      generate,
      unlock,
      seal,
      forget,
      signer,
      lastSignMs,
    }),
    [ident, registered, generating, generate, unlock, seal, forget, signer, lastSignMs],
  );
  return <IdentityContext.Provider value={value}>{children}</IdentityContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useIdentity(): Ctx {
  const c = useContext(IdentityContext);
  if (!c) throw new Error('useIdentity outside IdentityProvider');
  return c;
}
