// The relayer HTTP API (relayer/server.go, docs/relayer.md), isolated here:
//   POST /v1/relay {realm, func, args}   GET /v1/config   GET /v1/health
import type { PowChallenge, PowSolution } from '../lib/pow';
import {
  ChainError,
  RelayError,
  type RelayCall,
  type RelayFailure,
  type RelayResult,
  type RelayerHealth,
} from './types';

export type RelayerConfig = Record<string, unknown>;

type Fetch = typeof fetch;

type RelayBody = {
  txHash?: string;
  height?: number;
  gasUsed?: number;
  broadcast?: boolean;
  error?: string;
  ugnotSpent?: number;
  retryAfterSeconds?: number;
};

function failureOf(status: number, body: RelayBody): RelayFailure {
  switch (status) {
    case 422:
      return body.broadcast ? 'failed-in-block' : 'refused-in-simulation';
    case 429:
      if (/budget/i.test(body.error ?? '')) return 'budget-spent';
      if (/queue/i.test(body.error ?? '')) return 'queue-full';
      return 'rate-limited';
    case 413:
      return 'too-large';
    case 400:
      return 'bad-request';
    case 403:
      return /proof of work/.test(body.error ?? '') ? 'pow-refused' : 'not-allowed';
    case 428:
      return 'pow-refused';
    case 502:
      return 'node-error';
    case 504:
      return 'timeout';
  }
  return 'other';
}

function explain(f: RelayFailure, body: RelayBody, status: number): string {
  const e = body.error ?? `HTTP ${status}`;
  switch (f) {
    case 'refused-in-simulation':
      return `The realm refused the call in simulation${body.gasUsed ? ` (${body.gasUsed.toLocaleString('en-US')} gas simulated)` : ''}, so nothing was submitted and no gas was paid: ${e}`;
    case 'failed-in-block':
      return `The call was included in block ${body.height ?? '?'} and failed there; the relayer paid ${body.gasUsed?.toLocaleString('en-US') ?? '?'} gas: ${e}`;
    case 'rate-limited':
      return `The relayer is rate limiting this address. Try again in ${body.retryAfterSeconds ?? 'a few'} seconds.`;
    case 'budget-spent':
      return `The relayer's daily budget is spent (${e}). Your signed call is still valid until its deadline: submit it yourself.`;
    case 'queue-full':
      return `The relayer's queue is full. Try again in ${body.retryAfterSeconds ?? 'a few'} seconds.`;
    case 'too-large':
      return `The relayer refused the request as too large: ${e}`;
    case 'pow-refused':
      return `The relayer refused the proof of work: ${e}`;
    case 'timeout':
      return `The relayer gave up waiting for the chain; the call may still be included. Check the realm before retrying.`;
    default:
      return `The relayer refused the call (HTTP ${status}): ${e}`;
  }
}

export class RelayerClient {
  constructor(
    readonly baseUrl: string,
    private readonly f: Fetch = (...a) => fetch(...a),
  ) {}

  private url(p: string) {
    return this.baseUrl.replace(/\/+$/, '') + p;
  }

  /** /v1/health, or null when the relayer does not answer. A 503 (chain unreachable) still has a body. */
  async health(): Promise<RelayerHealth | null> {
    try {
      const r = await this.f(this.url('/v1/health'));
      return (await r.json()) as RelayerHealth;
    } catch {
      return null;
    }
  }

  async config(): Promise<RelayerConfig> {
    const r = await this.f(this.url('/v1/config'));
    if (!r.ok) throw new ChainError(`relayer /v1/config: HTTP ${r.status}`);
    return (await r.json()) as RelayerConfig;
  }

  /** POST /v1/challenge: a proof-of-work challenge bound to the public key to be registered. */
  async challenge(action: 'register', subject: string): Promise<PowChallenge> {
    let r: Response;
    try {
      r = await this.f(this.url('/v1/challenge'), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action, subject }),
      });
    } catch {
      throw new ChainError(`The relayer at ${this.baseUrl} did not answer.`);
    }
    const body = (await r.json().catch(() => ({}))) as Partial<PowChallenge> & { error?: string };
    if (!r.ok || !body.challenge || !body.difficulty)
      throw new ChainError(`relayer /v1/challenge: ${body.error ?? `HTTP ${r.status}`}`);
    return body as PowChallenge;
  }

  async relay(realm: string, func: string, args: string[], pow?: PowSolution): Promise<RelayResult> {
    const call: RelayCall = { realm, func, args, ...(pow ? { pow } : {}) };
    let r: Response;
    try {
      r = await this.f(this.url('/v1/relay'), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(call),
      });
    } catch {
      throw new RelayError(
        `The relayer at ${this.baseUrl} did not answer. Your signed call is still valid until its deadline: submit it yourself.`,
        'unreachable',
        0,
        call,
      );
    }
    const body = (await r.json().catch(() => ({}))) as RelayBody;
    if (!r.ok || body.error) {
      const retry = body.retryAfterSeconds ?? (Number(r.headers.get('Retry-After')) || undefined);
      const b = { ...body, retryAfterSeconds: retry };
      const f = failureOf(r.status, b);
      throw new RelayError(explain(f, b, r.status), f, r.status, call, {
        realmError: r.status === 422 ? body.error : undefined,
        retryAfterSeconds: retry,
        gasUsed: body.gasUsed,
        height: body.height,
        txHash: body.txHash,
      });
    }
    return {
      hash: body.txHash ?? '',
      height: body.height ?? 0,
      gasUsed: body.gasUsed ?? null,
      ugnotSpent: body.ugnotSpent,
      preview: false,
    };
  }
}
