// Starts `vite preview` for a built directory and stops it for sure: vite is
// spawned directly (not through pnpm, whose child outlived it before), and
// startup fails if the port is taken or the server exits early, so a run
// never talks to a stale server from an earlier run.
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createConnection } from 'node:net';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const viteBin = join(dirname(createRequire(import.meta.url).resolve('vite/package.json')), 'bin', 'vite.js');

const portBusy = (port) =>
  new Promise((resolve) => {
    const s = createConnection({ host: '127.0.0.1', port });
    s.once('connect', () => (s.destroy(), resolve(true)));
    s.once('error', () => resolve(false));
  });

export async function serve({ outDir, port, mode }) {
  if (await portBusy(port)) throw new Error(`port ${port} is already in use; stop whatever is serving it`);
  const args = [
    viteBin,
    'preview',
    '--port',
    String(port),
    '--strictPort',
    '--host',
    '127.0.0.1',
    '--outDir',
    outDir,
  ];
  if (mode) args.push('--mode', mode);
  const child = spawn(process.execPath, args, { cwd: root, stdio: ['ignore', 'ignore', 'inherit'] });
  let exited = null;
  child.once('exit', (code) => (exited = code ?? 'signal'));
  const stop = () => {
    if (exited === null) child.kill('SIGTERM');
  };
  process.once('exit', stop);
  process.once('SIGINT', () => (stop(), process.exit(130)));
  const url = `http://127.0.0.1:${port}/`;
  for (let i = 0; i < 100; i++) {
    if (exited !== null) throw new Error(`vite preview exited (${exited}) before serving ${url}`);
    try {
      if ((await fetch(url)).ok) return { url, stop };
    } catch {
      /* not yet */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  stop();
  throw new Error(`vite preview did not start on ${url}`);
}

/** Runs `vite build` into outDir with extra environment (process env beats .env files in Vite). */
export function build({ outDir, env = {} }) {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [viteBin, 'build', '--outDir', outDir, '--emptyOutDir'], {
      cwd: root,
      stdio: ['ignore', 'ignore', 'inherit'],
      env: { ...process.env, ...env },
    });
    p.once('exit', (code) => (code === 0 ? resolve() : reject(new Error(`vite build exited ${code}`))));
  });
}
