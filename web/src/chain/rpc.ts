// RpcChain: Gno RPC (JSON-RPC abci_query on vm/qrender and vm/qeval, status,
// tx, block) for reads, and the relayer for writes. Nothing here signs or
// builds messages; it only moves bytes.
import { fromB64, fromHex, fromUtf8, toB64, utf8 } from '../lib/bytes';
import { RelayerClient } from './relayer';
import type { PowChallenge, PowSolution } from '../lib/pow';
import {
  ChainError,
  NodeDownError,
  type ChainClient,
  type RelayResult,
  type RelayerHealth,
  type TxStatus,
} from './types';

type Fetch = typeof fetch;

type AbciResponse = {
  result?: {
    response?: { ResponseBase?: { Error?: unknown; Data?: string | null; Log?: string } };
  };
  error?: { message?: string; data?: string };
};

/** The realm's panic message: `Error.value` of a VM error, or the "VM panic:" line of the log. */
export function abciError(base: { Error?: unknown; Log?: string }, what: string): string {
  const e = base.Error as { value?: unknown } | null | undefined;
  if (e && typeof e.value === 'string' && e.value) return e.value;
  const m = /VM panic: ([^\n]+)/.exec(base.Log ?? '');
  if (m) return m[1];
  return (base.Log ?? '').split('\n')[0] || `${what} failed`;
}

/** Reads only: a request to the node that has not been answered in this time has failed. */
export const RPC_TIMEOUT_MS = 15_000;

export class RpcChain implements ChainClient {
  readonly kind = 'rpc' as const;
  readonly label: string;
  readonly relayer: RelayerClient | null;

  constructor(
    readonly rpcUrl: string,
    readonly chainId: string,
    relayerUrl: string,
    private readonly f: Fetch = (...a) => fetch(...a),
    /** How long one RPC request may take before the node counts as not answering. */
    private readonly timeoutMs = RPC_TIMEOUT_MS,
  ) {
    this.label = rpcUrl;
    this.relayer = relayerUrl ? new RelayerClient(relayerUrl, f) : null;
  }

  /** One JSON-RPC request, failed with NodeDownError if the node has not answered within timeoutMs. */
  private async rpc<T>(method: string, params: Record<string, unknown>): Promise<T> {
    const ctrl = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        ctrl.abort();
        reject(
          new NodeDownError(
            `The Gno node at ${this.rpcUrl} did not answer within ${Math.round(this.timeoutMs / 1000)} s (${method}).`,
          ),
        );
      }, this.timeoutMs);
    });
    try {
      return await Promise.race([this.send<T>(method, params, ctrl.signal), late]);
    } finally {
      clearTimeout(timer);
    }
  }

  private async send<T>(method: string, params: Record<string, unknown>, signal: AbortSignal): Promise<T> {
    let r: Response;
    try {
      r = await this.f(this.rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal,
      });
    } catch {
      throw new NodeDownError(`The Gno node at ${this.rpcUrl} did not answer (${method}).`);
    }
    if (!r.ok)
      throw new NodeDownError(`The Gno node at ${this.rpcUrl} answered HTTP ${r.status} (${method}).`);
    const j = (await r.json()) as T & { error?: { message?: string; data?: string } };
    if (j.error) throw new ChainError(`${method}: ${j.error.data || j.error.message}`);
    return j;
  }

  private async query(path: string, data: string): Promise<string> {
    const j = await this.rpc<AbciResponse>('abci_query', { path, data: toB64(utf8(data)) });
    const base = j.result?.response?.ResponseBase;
    if (!base) throw new ChainError(`${path}: malformed response`);
    if (base.Error) throw new ChainError(abciError(base, path));
    return base.Data ? fromUtf8(fromB64(base.Data)) : '';
  }

  async height(): Promise<number> {
    const j = await this.rpc<{ result: { sync_info: { latest_block_height: string } } }>('status', {});
    return Number(j.result.sync_info.latest_block_height);
  }

  /** The chain ID the node reports, to compare with the configured one. */
  async networkId(): Promise<string> {
    const j = await this.rpc<{ result: { node_info: { network: string } } }>('status', {});
    return j.result.node_info.network;
  }

  render(realm: string, path: string): Promise<string> {
    return this.query('vm/qrender', `${realm}:${path}`);
  }

  eval(realm: string, expr: string): Promise<string> {
    return this.query('vm/qeval', `${realm}.${expr}`);
  }

  async relay(realm: string, func: string, args: string[], pow?: PowSolution): Promise<RelayResult> {
    if (!this.relayer) throw new ChainError('no relayer configured (VITE_RELAYER_URL)');
    return this.relayer.relay(realm, func, args, pow);
  }

  powChallenge(subject: string): Promise<PowChallenge> {
    if (!this.relayer) throw new ChainError('no relayer configured (VITE_RELAYER_URL)');
    return this.relayer.challenge('register', subject);
  }

  relayerHealth(): Promise<RelayerHealth | null> {
    return this.relayer ? this.relayer.health() : Promise.resolve(null);
  }

  async blockTxs(height: number): Promise<Uint8Array[]> {
    const j = await this.rpc<{ result?: { block?: { data?: { txs?: string[] | null } } } }>('block', {
      height: String(height),
    });
    return (j.result?.block?.data?.txs ?? []).map(fromB64);
  }

  async txStatus(hash: string): Promise<TxStatus> {
    try {
      // The relayer reports txHash in base64, as gnokey prints it; accept hex too.
      const b64 = /^(0x)?[0-9a-fA-F]{64}$/.test(hash) ? toB64(fromHex(hash)) : hash;
      const j = await this.rpc<{
        result?: {
          height: string;
          tx_result?: { ResponseBase?: { Error?: unknown; Log?: string }; GasUsed?: string };
        };
      }>('tx', { hash: b64 });
      if (!j.result) return { state: 'pending' };
      const tr = j.result.tx_result;
      return {
        state: 'committed',
        height: Number(j.result.height),
        gasUsed: tr?.GasUsed ? Number(tr.GasUsed) : null,
        error: tr?.ResponseBase?.Error ? tr.ResponseBase.Log || 'failed' : undefined,
      };
    } catch (e) {
      return { state: 'unknown', detail: (e as Error).message };
    }
  }
}
