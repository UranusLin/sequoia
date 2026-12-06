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
  /** What the relayer's balance changed by (fee plus storage deposit), when it reports it. */
  ugnotSpent?: number;
};

export type TxStatus =
  | { state: 'pending' }
  | { state: 'committed'; height: number; gasUsed: number | null; error?: string }
  | { state: 'unknown'; detail: string };

/** GET /v1/health of the relayer (relayer/server.go). */
export type RelayerHealth = {
  chainReachable: boolean;
  chainId?: string;
  height?: number;
  relayer?: string;
  balanceUgnot?: number;
  queued?: number;
  budget?: {
    day: string;
    gasLimit: number;
    gasUsed: number;
    gasRemaining: number;
    ugnotLimit: number;
    ugnotSpent: number;
    ugnotRemaining: number;
  };
};

import type { PowChallenge, PowSolution } from '../lib/pow';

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
  relay(realm: string, func: string, args: string[], pow?: PowSolution): Promise<RelayResult>;
  /** The relayer's proof-of-work challenge for registering a public key; absent in the preview (no relayer). */
  powChallenge?(subject: string): Promise<PowChallenge>;
  txStatus(hash: string): Promise<TxStatus>;
  /** The raw transactions of the block at `height` (RPC `block`); absent in the preview. */
  blockTxs?(height: number): Promise<Uint8Array[]>;
}

export class ChainError extends Error {}

/** The node did not answer (network error or HTTP error from the RPC endpoint). */
export class NodeDownError extends ChainError {}

export type RelayCall = { realm: string; func: string; args: string[]; pow?: PowSolution };

export type RelayFailure =
  | 'refused-in-simulation' // 422, broadcast false: the realm refused it, nothing paid
  | 'failed-in-block' // 422, broadcast true: included, failed, the relayer paid
  | 'rate-limited' // 429 rate limit
  | 'budget-spent' // 429 daily budget
  | 'queue-full' // 429 queue
  | 'too-large' // 413
  | 'bad-request' // 400
  | 'not-allowed' // 403
  | 'pow-refused' // 428 or 403: proof of work missing, wrong or reused
  | 'node-error' // 502
  | 'timeout' // 504: may still land
  | 'unreachable' // the relayer did not answer at all
  | 'other';

/** A relayed call that did not succeed, with everything needed to submit it another way. */
export class RelayError extends ChainError {
  constructor(
    message: string,
    readonly failure: RelayFailure,
    readonly status: number,
    readonly call: RelayCall,
    readonly detail: {
      realmError?: string;
      retryAfterSeconds?: number;
      gasUsed?: number;
      height?: number;
      txHash?: string;
    } = {},
  ) {
    super(message);
  }
}

/** Extracts the string from a qeval result such as `("abc" string)`. */
export function evalString(raw: string): string {
  // Gno v1.8.1 prints a zero-value (never assigned) string result as `( string)`.
  if (/^\s*\( string\)\s*$/.test(raw)) return '';
  const m = /^\s*\(("(?:[^"\\]|\\.)*") string\)\s*$/m.exec(raw);
  if (!m) throw new ChainError(`unexpected qeval result: ${raw.slice(0, 200)}`);
  return JSON.parse(m[1]) as string;
}

/** Every string of a multi-value qeval result, e.g. `("a" string)\n("b" string)`. */
export function evalStrings(raw: string): string[] {
  return raw
    .split('\n')
    .filter((l) => l.trim())
    .map((l) => evalString(l));
}

/** Extracts an integer from a qeval result such as `(42 int64)`. */
export function evalInt(raw: string): number {
  const m = /^\s*\((-?\d+) u?int\d*\)\s*$/m.exec(raw);
  if (!m) throw new ChainError(`unexpected qeval result: ${raw.slice(0, 200)}`);
  return Number(m[1]);
}
