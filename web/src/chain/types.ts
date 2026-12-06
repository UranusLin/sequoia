// The one seam between the site and a chain. Everything the UI does goes
// through ChainClient; MockChain (offline preview) and RpcChain (Gno RPC +
// relayer) implement it.

export type RelayResult = {
  hash: string;
  height: number;
  gasUsed: number | null;
  /** True when this result came from the offline preview, not a chain. */
  preview: boolean;
  /** For the preview: where the gas figure comes from. */
  gasNote?: string;
  /** The call's return value, when the preview knows it (NewCouncil, Propose). */
  returned?: number;
};

export type TxStatus =
  | { state: 'pending' }
  | { state: 'committed'; height: number; gasUsed: number | null; error?: string }
  | { state: 'unknown'; detail: string };

export interface ChainClient {
  readonly kind: 'mock' | 'rpc';
  readonly chainId: string;
  /** Human label, e.g. "offline preview" or the RPC URL. */
  readonly label: string;
  height(): Promise<number>;
  /** vm/qrender: the realm's Render(path) output. */
  render(realm: string, path: string): Promise<string>;
  /** vm/qeval: raw result, e.g. `("…" string)`. */
  eval(realm: string, expr: string): Promise<string>;
  /** Submits realm.func(args...) through the relayer; args as gnokey -args strings. */
  relay(realm: string, func: string, args: string[]): Promise<RelayResult>;
  txStatus(hash: string): Promise<TxStatus>;
}

export class ChainError extends Error {}

/** Extracts the string from a qeval result such as `("abc" string)`. */
export function evalString(raw: string): string {
  const m = /^\s*\(("(?:[^"\\]|\\.)*") string\)\s*$/m.exec(raw);
  if (!m) throw new ChainError(`unexpected qeval result: ${raw.slice(0, 200)}`);
  return JSON.parse(m[1]) as string;
}

/** Extracts an integer from a qeval result such as `(42 int64)`. */
export function evalInt(raw: string): number {
  const m = /^\s*\((-?\d+) u?int\d*\)\s*$/m.exec(raw);
  if (!m) throw new ChainError(`unexpected qeval result: ${raw.slice(0, 200)}`);
  return Number(m[1]);
}
