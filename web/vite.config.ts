import { readFileSync } from 'node:fs';
import { defineConfig, loadEnv, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { contentSecurityPolicy } from './build/csp';

// The headers vercel.json sets for every path, also sent by `vite preview`, so
// the e2e runs see the same policy a deployment does.
const vercel = JSON.parse(readFileSync(new URL('./vercel.json', import.meta.url), 'utf8')) as {
  headers: { source: string; headers: { key: string; value: string }[] }[];
};
const hostHeaders = Object.fromEntries(
  (vercel.headers.find((h) => h.source === '/(.*)')?.headers ?? [])
    .filter((h) => h.key !== 'Strict-Transport-Security')
    .map((h) => [h.key, h.value]),
);

/** Puts the Content-Security-Policy <meta> into the built index.html (not in dev: Vite's dev client is inline). */
function csp(env: Record<string, string>): Plugin {
  return {
    name: 'sequoia-csp',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler: () => [
        {
          tag: 'meta',
          attrs: { 'http-equiv': 'Content-Security-Policy', content: contentSecurityPolicy(env) },
          injectTo: 'head-prepend',
        },
      ],
    },
  };
}

export default defineConfig(({ mode }) => {
  // process.env wins over .env files, as Vite itself does for import.meta.env.
  const env = { ...loadEnv(mode, process.cwd(), 'VITE_'), ...pick(process.env) };
  return {
    plugins: [react(), csp(env)],
    // Relative by default (the build opens from any directory); a host with an SPA fallback builds with VITE_BASE=/.
    base: env.VITE_BASE || './',
    worker: { format: 'es' },
    build: { sourcemap: false, assetsInlineLimit: 0 }, // no data: fonts or images: the policy allows only the page's own files
    preview: { headers: hostHeaders },
    test: { environment: 'node', include: ['src/**/*.test.ts', 'build/**/*.test.ts'], testTimeout: 120_000 },
  };
});

function pick(e: NodeJS.ProcessEnv): Record<string, string> {
  return Object.fromEntries(
    Object.entries(e).filter(([k, v]) => k.startsWith('VITE_') && v != null),
  ) as Record<string, string>;
}
