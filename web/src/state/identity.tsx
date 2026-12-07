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
import { readRegistryStatus, registryView, type RegStatus } from './regStatus';

type Ctx = {
  ident: Ident | null;
  /** The current key is registered. */
  registered: boolean;
  /** The current key's registry status has been read (or is known: a key generated here). */
  statusKnown: boolean;
  /** Why reading the current key's registry status failed (null: it did not). */
  statusError: string | null;
  /** Reads the current key's registry status again (after a failed read). */
  retryStatus: () => void;
  /**
   * Reads `id`'s registry status again without hiding what is shown meanwhile, if it is still the current
   * key: after a Register that failed, which may have been refused because the identity already exists.
   */
  recheckStatus: (id: string) => void;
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
  const settle = useCallback((id: string, status: RegStatus['status'], error?: string) => {
    if (current.current === id) setReg({ id, status, error });
  }, []);
  /**
   * Reads pqid.Status(id). A read that fails or times out is 'failed', never 'none'. A quiet read (after a
   * refused Register) only ever marks the key registered: it keeps what is shown otherwise, so a slow answer
   * cannot undo a Register that succeeded meanwhile.
   */
  const read = useCallback(
    (id: string, quiet: boolean) => {
      if (!quiet) settle(id, 'unknown');
      readRegistryStatus(client, config.realms.pqid, id).then(
        (st) => {
          if (!quiet || st === 'active') settle(id, st);
        },
        (e: Error) => {
          if (!quiet) settle(id, 'failed', e.message);
        },
      );
    },
    [settle],
  );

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
      // An unlocked or imported key may already be registered.
      read(id, false);
    },
    [adopt, read],
  );

  const retryStatus = useCallback(() => {
    if (current.current) read(current.current, false);
  }, [read]);
  const recheckStatus = useCallback((id: string) => read(id, true), [read]);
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

  const { registered, statusKnown, statusError } = registryView(reg, ident?.id ?? null);

  const signer = useMemo(() => (ident ? makeSigner(ident, setLastSignMs) : null), [ident]);

  const value = useMemo(
    () => ({
      ident,
      registered,
      statusKnown,
      statusError,
      retryStatus,
      recheckStatus,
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
      statusError,
      retryStatus,
      recheckStatus,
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
