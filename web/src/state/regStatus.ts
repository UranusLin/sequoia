// The registry's status of the current key, as the page knows it. A key
// generated here is new ("none"); an unlocked or imported one is read from
// pqid.Status. A read that fails is its own state, with the reason and a way
// to try again: it never counts as "not registered".
import type { ChainClient } from '../chain/types';
import { evalString } from '../chain/types';
import { goString } from '../lib/message';

export type RegStatus = {
  id: string;
  status: 'unknown' | 'none' | 'active' | 'failed';
  /** Why the read failed ('failed'). */
  error?: string;
};

/** A Status read not answered in this time has failed (the node's own requests time out sooner). */
export const STATUS_TIMEOUT_MS = 20_000;

/** pqid.Status(id): 'active' or 'none' (a revoked identity cannot be used either). Throws if it cannot be read. */
export async function readRegistryStatus(
  client: ChainClient,
  pqid: string,
  id: string,
  timeoutMs = STATUS_TIMEOUT_MS,
): Promise<'active' | 'none'> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`the registry did not answer within ${Math.round(timeoutMs / 1000)} s`)),
      timeoutMs,
    );
  });
  try {
    const raw = await Promise.race([client.eval(pqid, `Status(${goString(id)})`), late]);
    return evalString(raw) === 'active' ? 'active' : 'none';
  } finally {
    clearTimeout(timer);
  }
}

/** What the page shows for the key `identId` (null: no key). */
export function registryView(reg: RegStatus | null, identId: string | null) {
  const mine = !!identId && reg?.id === identId ? reg : null;
  return {
    registered: mine?.status === 'active',
    statusKnown: mine?.status === 'active' || mine?.status === 'none',
    statusError: mine?.status === 'failed' ? (mine.error ?? 'the registry could not be read') : null,
  };
}
