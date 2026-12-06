// The site's Content-Security-Policy, built from the same VITE_* values the
// page reads (src/chain/config.ts), so connect-src names exactly the
// configured RPC node, relayer and demo funder and nothing else. It goes into
// index.html as a <meta> at build time: any static host serves it, with no
// per-deployment header to keep in step. Directives a <meta> cannot carry
// (frame-ancestors) are headers in vercel.json.
//
// No 'unsafe-inline', no 'unsafe-eval', no 'wasm-unsafe-eval': the build has
// no inline script or style element, React sets styles through the CSSOM
// (which CSP does not govern), and the signer and the proof of work are plain
// JavaScript in a same-origin worker.
export type CspEnv = Record<string, string | undefined>;

/** The origin of a configured URL, or null for an empty or malformed one. */
export function originOf(url: string | undefined): string | null {
  const u = url?.trim();
  if (!u) return null;
  try {
    const o = new URL(u);
    if (o.protocol !== 'http:' && o.protocol !== 'https:') return null;
    return o.origin;
  } catch {
    return null;
  }
}

export function connectSources(env: CspEnv): string[] {
  const out = ["'self'"];
  for (const k of ['VITE_GNO_RPC_URL', 'VITE_RELAYER_URL', 'VITE_DEMO_FUNDER_URL']) {
    const o = originOf(env[k]);
    if (o && !out.includes(o)) out.push(o);
  }
  return out;
}

export function contentSecurityPolicy(env: CspEnv): string {
  return [
    "default-src 'none'",
    "script-src 'self'",
    "worker-src 'self'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self' data:",
    `connect-src ${connectSources(env).join(' ')}`,
    "manifest-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
}
