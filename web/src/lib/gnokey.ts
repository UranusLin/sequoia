import { config } from '../chain/config';
import type { RelayCall } from '../chain/types';

/** The relayer's gas caps (relayer/allowlist.go), for the gnokey command. */
const GAS_CAP: Record<string, number> = { Register: 80_000_000, Revoke: 80_000_000, Rotate: 150_000_000 };

const shq = (s: string) => (/^[A-Za-z0-9_./:=,+-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`);

/** The gnokey command that submits the same signed call from any funded account. */
export function gnokeyCommand(call: RelayCall): string {
  const remote = config.rpcUrl.replace(/^https?:\/\//, '').replace(/\/+$/, '') || '<node host:port>';
  return [
    'gnokey maketx call',
    `-pkgpath ${shq(call.realm)}`,
    `-func ${call.func}`,
    ...call.args.map((a) => `-args ${shq(a)}`),
    `-gas-fee 1000000ugnot -gas-wanted ${GAS_CAP[call.func] ?? 90_000_000}`,
    `-broadcast -chainid ${shq(config.chainId)} -remote ${shq(remote)}`,
    '<your gnokey key>',
  ].join(' \\\n  ');
}
