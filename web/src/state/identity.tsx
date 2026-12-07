// The visitor's SLH-DSA identity: generated in the worker, kept in memory,
// optionally sealed into IndexedDB with a passphrase. The secret key is only
// ever passed to the worker.
import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from 'react';
import { workerKeygen } from '../crypto/signer';
import { openKey, saveKey, sealKey, type StoredKey } from '../crypto/keystore';
import { standaloneId, PARAM_128S } from '../lib/ids';
import { fromB64 } from '../lib/bytes';
import type { Signer } from '../flows/signedCall';
import { makeSigner, type Ident } from '../flows/signers';
import { client } from '../chain';
import { config } from '../chain/config';
import { goString } from '../lib/message';
import { evalString } from '../chain/types';

/** The registry's status of one identity: unknown until read (an unlocked or imported key). */
type RegStatus = { id: string; status: 'unknown' | 'none' | 'active' };

type Ctx = {
  ident: Ident | null;
  /** The current key is registered. */
  registered: boolean;
  /** The current key's registry status has been read (or is known: a key generated here). */
  statusKnown: boolean;
  /** Marks `id` registered, if it is still the current key (a Register can outlive the key it was for). */
  markRegistered: (id: string) => void;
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
  // Kept by identity, so that a result for one key never marks another.
  const [reg, setReg] = useState<RegStatus | null>(null);
  const current = useRef<string | null>(null);
  const [generating, setGenerating] = useState(false);
  const [lastSignMs, setLastSignMs] = useState<number | null>(null);

  const adopt = useCallback((next: Ident | null, status: RegStatus['status']) => {
    current.current = next?.id ?? null;
    setIdent(next);
    setReg(next ? { id: next.id, status } : null);
  }, []);
  const settle = useCallback((id: string, status: RegStatus['status']) => {
    if (current.current === id) setReg({ id, status });
  }, []);

  const generate = useCallback(async () => {
    setGenerating(true);
    try {
      const k = await workerKeygen();
      const next = { pk: k.pk, sk: k.sk, id: standaloneId(PARAM_128S, k.pk), keygenMs: k.ms };
      // A key made here a moment ago cannot be registered yet.
      adopt(next, 'none');
      return next;
    } finally {
      setGenerating(false);
    }
  }, [adopt]);

  const unlock = useCallback(
    async (rec: StoredKey, pass: string) => {
      const sk = await openKey(rec, pass);
      const pk = fromB64(rec.pk);
      const id = standaloneId(rec.param, pk);
      adopt({ pk, sk, id }, 'unknown');
      // An unlocked or imported key may already be registered. If the read fails, the status counts as
      // read: Register's own check before signing refuses an identity that exists.
      client
        .eval(config.realms.pqid, `Status(${goString(id)})`)
        .then((r) => settle(id, evalString(r) === 'active' ? 'active' : 'none'))
        .catch(() => settle(id, 'none'));
    },
    [adopt, settle],
  );

  const markRegistered = useCallback((id: string) => settle(id, 'active'), [settle]);

  const seal = useCallback(
    async (pass: string) => {
      if (!ident) throw new Error('no key to save');
      const rec = await sealKey(ident.sk, { id: ident.id, param: PARAM_128S, pk: ident.pk }, pass);
      await saveKey(rec);
      return rec;
    },
    [ident],
  );

  const forget = useCallback(() => adopt(null, 'none'), [adopt]);

  const registered = !!ident && reg?.id === ident.id && reg.status === 'active';
  const statusKnown = !!ident && reg?.id === ident.id && reg.status !== 'unknown';

  const signer = useMemo(() => (ident ? makeSigner(ident, setLastSignMs) : null), [ident]);

  const value = useMemo(
    () => ({
      ident,
      registered,
      statusKnown,
      markRegistered,
      generating,
      generate,
      unlock,
      seal,
      forget,
      signer,
      lastSignMs,
    }),
    [
      ident,
      registered,
      statusKnown,
      markRegistered,
      generating,
      generate,
      unlock,
      seal,
      forget,
      signer,
      lastSignMs,
    ],
  );
  return <IdentityContext.Provider value={value}>{children}</IdentityContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useIdentity(): Ctx {
  const c = useContext(IdentityContext);
  if (!c) throw new Error('useIdentity outside IdentityProvider');
  return c;
}
