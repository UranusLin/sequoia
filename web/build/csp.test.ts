import { describe, expect, it } from 'vitest';
import { connectSources, contentSecurityPolicy, originOf } from './csp';

describe('Content-Security-Policy', () => {
  it('limits connect-src to the configured RPC, relayer and funder origins', () => {
    const p = contentSecurityPolicy({
      VITE_GNO_RPC_URL: 'https://rpc.onyx.testnets.gno.land:443',
      VITE_RELAYER_URL: 'https://relay.example.org/sequoia/',
      VITE_DEMO_FUNDER_URL: 'https://relay.example.org/funder',
    });
    expect(p).toContain("connect-src 'self' https://rpc.onyx.testnets.gno.land https://relay.example.org;");
    expect(p).toMatch(/^default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self';/);
    expect(p).not.toMatch(/unsafe|wasm|\*/);
  });
  it('names only the page itself for the offline preview, and ignores malformed values', () => {
    expect(connectSources({})).toEqual(["'self'"]);
    expect(
      connectSources({ VITE_GNO_RPC_URL: 'javascript:alert(1)', VITE_RELAYER_URL: 'not a url' }),
    ).toEqual(["'self'"]);
    expect(originOf('http://127.0.0.1:26657')).toBe('http://127.0.0.1:26657');
  });
});
