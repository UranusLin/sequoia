// The masthead's one-line chain status: chain ID, height, and the relayer's
// remaining daily budget from /v1/health. Polls every 5 s (the relayer caches
// its chain reads for 5 s anyway).
import { useEffect, useState } from 'react';
import { client, rpc } from '../chain';
import { config } from '../chain/config';
import type { RelayerHealth } from '../chain/types';

type S = { height?: number; nodeDown?: boolean; network?: string; health?: RelayerHealth | null };

const g = (n: number) =>
  n >= 1e9 ? `${(n / 1e9).toFixed(2)} G` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} M` : n.toLocaleString('en-US');

export function LiveStatus() {
  const [s, setS] = useState<S>({});
  useEffect(() => {
    if (!rpc) return;
    let alive = true;
    const tick = async () => {
      const [h, net, health] = await Promise.all([
        client.height().catch(() => undefined),
        rpc!.networkId().catch(() => undefined),
        rpc!.relayerHealth(),
      ]);
      if (alive) setS({ height: h, nodeDown: h === undefined, network: net, health });
    };
    void tick();
    const id = window.setInterval(tick, 5000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, []);

  const b = s.health?.budget;
  const wrongChain = s.network && s.network !== client.chainId;
  return (
    <p className={`netstate netstate-live ${s.nodeDown || wrongChain ? 'netstate-bad' : ''}`} role="status">
      <span className={`dot ${s.nodeDown ? 'dot-bad' : s.height ? 'dot-ok' : ''}`} aria-hidden="true" />
      <strong>Live</strong> <span className="sep">·</span> chain{' '}
      <span className="mono">{client.chainId}</span>
      <span className="sep">·</span>
      {s.nodeDown ? (
        <span>node at {config.rpcUrl} not answering</span>
      ) : (
        <span>
          height <span className="mono">{s.height ?? '…'}</span>
        </span>
      )}
      {wrongChain && (
        <>
          <span className="sep">·</span>
          <span>node reports chain {s.network}</span>
        </>
      )}
      <span className="sep">·</span>
      {!config.relayerUrl ? (
        <span>no relayer configured</span>
      ) : s.health === null ? (
        <span>relayer offline</span>
      ) : b ? (
        <span>
          <span className="long">relayer </span>budget <span className="mono">{g(b.gasRemaining)}</span> gas,{' '}
          <span className="mono">{g(b.ugnotRemaining)}</span> ugnot<span className="long"> left today</span>
        </span>
      ) : (
        <span>relayer …</span>
      )}
    </p>
  );
}
