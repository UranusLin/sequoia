// Chain configuration from VITE_* variables (see .env.example). With no RPC
// URL the site runs the offline preview.
export type Realms = {
  pqid: string;
  pqboard: string;
  pqvault: string;
  pqnotary: string;
  pqcouncil: string;
  pqconfig: string;
};

export type SiteConfig = {
  rpcUrl: string;
  chainId: string;
  relayerUrl: string;
  /** tools/demo-funder: one fixed vault deposit per visitor identity (local testnet demo only). */
  demoFunderUrl: string;
  /** A pre-funded demo identity set up by tools/dev-stack.sh (read-only for visitors). */
  demoIdentity: string;
  /** The demo council's number, shown read-only. */
  demoCouncil: number | null;
  realms: Realms;
};

const env = import.meta.env as Record<string, string | undefined>;
const ns = 'gno.land/r/slhgno';

export const config: SiteConfig = {
  rpcUrl: env.VITE_GNO_RPC_URL?.trim() ?? '',
  chainId: env.VITE_GNO_CHAIN_ID?.trim() || 'dev',
  relayerUrl: env.VITE_RELAYER_URL?.trim() ?? '',
  demoFunderUrl: env.VITE_DEMO_FUNDER_URL?.trim() ?? '',
  demoIdentity: env.VITE_DEMO_IDENTITY?.trim() ?? '',
  demoCouncil: /^\d+$/.test(env.VITE_DEMO_COUNCIL?.trim() ?? '') ? Number(env.VITE_DEMO_COUNCIL) : null,
  realms: {
    pqid: env.VITE_REALM_PQID || `${ns}/pqid`,
    pqboard: env.VITE_REALM_PQBOARD || `${ns}/pqboard`,
    pqvault: env.VITE_REALM_PQVAULT || `${ns}/pqvault`,
    pqnotary: env.VITE_REALM_PQNOTARY || `${ns}/pqnotary`,
    pqcouncil: env.VITE_REALM_PQCOUNCIL || `${ns}/pqcouncil`,
    pqconfig: env.VITE_REALM_PQCONFIG || `${ns}/pqconfig`,
  },
};

export const defaultRealms: Realms = {
  pqid: `${ns}/pqid`,
  pqboard: `${ns}/pqboard`,
  pqvault: `${ns}/pqvault`,
  pqnotary: `${ns}/pqnotary`,
  pqcouncil: `${ns}/pqcouncil`,
  pqconfig: `${ns}/pqconfig`,
};
