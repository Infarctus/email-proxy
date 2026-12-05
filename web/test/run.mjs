// Test harness: compile the TypeScript tests with the existing esbuild dev
// dependency into a throwaway temp directory, then run Node's built-in runner.
// No extra packages, and nothing test-related is written into the repo.

import { spawn } from 'node:child_process';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const root = fileURLToPath(new URL('..', import.meta.url));
const testDir = join(root, 'test');
const outDir = await mkdtemp(join(tmpdir(), 'email-proxy-web-test-'));

try {
  const entries = (await readdir(testDir))
    .filter((name) => name.endsWith('.test.ts'))
    .sort()
    .map((name) => join(testDir, name));

  await build({
    entryPoints: entries,
    outdir: outDir,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: ['node20'],
    outExtension: { '.js': '.mjs' },
    sourcemap: false,
    logLevel: 'warning',
  });

  const files = (await readdir(outDir))
    .filter((name) => name.endsWith('.test.mjs'))
    .sort()
    .map((name) => join(outDir, name));

  const code = await new Promise((resolve) => {
    const child = spawn(process.execPath, ['--test', ...files], { stdio: 'inherit', cwd: root });
    child.on('error', () => resolve(1));
    child.on('exit', (exitCode, signal) => resolve(exitCode ?? (signal ? 1 : 0)));
  });

  process.exitCode = code;
} finally {
  await rm(outDir, { recursive: true, force: true });
}
