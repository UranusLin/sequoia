// pnpm e2e:live: build the site against the live stack (web/.env.local, written
// by tools/dev-stack.sh) into dist-live, serve it on 127.0.0.1:5289 and run
// e2e/live.test.mjs. Assumes tools/dev-stack.sh is up.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, serve } from './serve.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
if (!existsSync(join(root, '.env.local'))) {
  console.error('web/.env.local is missing: run tools/dev-stack.sh first');
  process.exit(1);
}
await build({ outDir: 'dist-live' });
const server = await serve({ outDir: 'dist-live', port: 5289 });
const code = await new Promise((resolve) => {
  const t = spawn(process.execPath, ['--test', '--test-concurrency=1', 'e2e/live.test.mjs'], {
    cwd: root,
    stdio: 'inherit',
    env: { ...process.env, E2E_BASE_URL: server.url },
  });
  t.once('exit', resolve);
});
server.stop();
process.exit(code ?? 1);
