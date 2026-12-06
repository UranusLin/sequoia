// The relayer HTTP API, isolated here. The service is being built under
// relayer/ in this repo; this file codes to the agreed shape:
//   POST /v1/relay {realm, func, args}   GET /v1/config   GET /v1/health
// Response field names are read leniently until docs/relayer.md fixes them.
import { ChainError, type RelayResult } from './types';

export type RelayerConfig = Record<string, unknown>;

type Fetch = typeof fetch;

export class RelayerClient {
  constructor(
    readonly baseUrl: string,
    private readonly f: Fetch = (...a) => fetch(...a),
  ) {}

  private url(p: string) {
    return this.baseUrl.replace(/\/+$/, '') + p;
  }

  async health(): Promise<boolean> {
    try {
      const r = await this.f(this.url('/v1/health'));
      return r.ok;
    } catch {
      return false;
    }
  }

  async config(): Promise<RelayerConfig> {
    const r = await this.f(this.url('/v1/config'));
    if (!r.ok) throw new ChainError(`relayer /v1/config: HTTP ${r.status}`);
    return (await r.json()) as RelayerConfig;
  }

  async relay(realm: string, func: string, args: string[]): Promise<RelayResult> {
    const r = await this.f(this.url('/v1/relay'), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ realm, func, args }),
    });
    const body = (await r.json().catch(() => ({}))) as Record<string, unknown>;
    if (!r.ok || body.error) {
      const msg = String(body.error ?? body.message ?? `relayer: HTTP ${r.status}`);
      // 422: the realm refused the call, in simulation (nothing paid) or in its block (gas paid).
      const where =
        r.status !== 422
          ? ''
          : body.broadcast
            ? ` (failed in block ${String(body.height ?? '?')}; the relayer paid ${String(body.gasUsed ?? '?')} gas)`
            : ' (refused in simulation; nothing was submitted)';
      throw new ChainError(msg + where);
    }
    const pick = (...ks: string[]) => ks.map((k) => body[k]).find((v) => v !== undefined && v !== null);
    const gas = pick('gasUsed', 'gas_used', 'gas');
    return {
      hash: String(pick('hash', 'txHash', 'tx_hash') ?? ''),
      height: Number(pick('height') ?? 0),
      gasUsed: gas === undefined ? null : Number(gas),
      preview: false,
    };
  }
}
