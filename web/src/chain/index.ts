import { config } from './config';
import { MockChain } from './mock';
import { RpcChain } from './rpc';
import type { ChainClient } from './types';

/** The client the site uses: RpcChain when an RPC URL is configured, otherwise the offline preview. */
export function createClient(): ChainClient {
  if (config.rpcUrl) return new RpcChain(config.rpcUrl, config.chainId, config.relayerUrl);
  return new MockChain(config.chainId, config.realms, 1);
}

export const client: ChainClient = createClient();
export const isPreview = client.kind === 'mock';
