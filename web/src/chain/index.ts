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
export const rpc: RpcChain | null = client instanceof RpcChain ? client : null;

/**
 * The simulator for the labelled walkthroughs (council, admin) that cannot run
 * live for a visitor. In the offline preview it is the main client; with a
 * chain configured it is a separate in-memory MockChain, never mixed with it.
 */
export const walkthrough: MockChain = isPreview
  ? (client as MockChain)
  : new MockChain(config.chainId, config.realms, 1);

// The offline preview's browser test counts the relayed calls (e2e/preview.test.mjs). Preview only.
if (isPreview && typeof window !== 'undefined')
  (window as unknown as { sequoiaPreviewRelays?: () => string[] }).sequoiaPreviewRelays = () =>
    (client as MockChain).relays.map((r) => r.func);
