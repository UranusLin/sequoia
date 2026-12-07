// pnpm e2e:preview: build the offline preview (no chain, whatever web/.env.local
// says, with the test hooks) into dist-preview, serve it on 127.0.0.1:5290 and run e2e/preview.test.mjs.
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, serve } from './serve.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
await build({
  outDir: 'dist-preview',
  env: {
    VITE_GNO_RPC_URL: '',
    VITE_RELAYER_URL: '',
    VITE_DEMO_FUNDER_URL: '',
    VITE_DEMO_IDENTITY: '',
    VITE_DEMO_COUNCIL: '',
    // The test hooks (chain/index.ts): only in this build, never in one that is deployed.
    VITE_E2E_HOOKS: '1',
  },
});
const server = await serve({ outDir: 'dist-preview', port: 5290 });
const code = await new Promise((resolve) => {
  const t = spawn(process.execPath, ['--test', 'e2e/preview.test.mjs'], {
    cwd: root,
    stdio: 'inherit',
    env: { ...process.env, E2E_BASE_URL: server.url },
  });
  t.once('exit', resolve);
});
server.stop();
process.exit(code ?? 1);
