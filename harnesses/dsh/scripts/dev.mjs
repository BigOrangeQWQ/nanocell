#!/usr/bin/env node
/**
 * Development watchers for `@nanocell/dsh-nanocell`.
 *
 * Keeps `dist/` fresh while DSH's built-in HMR does the actual hot swap:
 * - host: `tsc --watch` rewrites `dist/*.js`; `@deepseek-ai/dsh-hmr` replaces the
 *   loaded plugin when those files change (root watch configured in the profile).
 * - client: esbuild watch rewrites `dist/client.js`; `@deepseek-ai/dsh-client-hmr`
 *   stat-polls that artifact and swaps the bundle in open Web pages.
 */
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { watchClient } from './bundle-client.mjs';
import { renderHmrRow, resolvePackages, resolveWasmDirs, toPosix } from './dev-hmr.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(scriptDir, '..');
const require = createRequire(import.meta.url);
const tscBin = require.resolve('typescript/bin/tsc');

const USAGE = `Usage: node scripts/dev.mjs [options]

Watch and rebuild dsh-nanocell for DSH hot reload:
  host   tsc --watch    -> dist/*.js
  client esbuild watch  -> dist/client.js
  wasm   DSH hmr root   -> packages/toolbox/wasm/*.wasm (hmr/change resets the shared engine)

Options:
  --extra <dir>   Also watch and rebuild another workspace package (repeatable),
                  for example --extra ../runtime to iterate on @nanocell/harness-runtime.
  --print-hmr     Print the hmr row for the iterated profile's cordis.patch.yml and exit.
  -h, --help      Show this help.
`;

function fail(message) {
  console.error(`[dev] ${message}`);
  process.exit(2);
}

/** @type {{ dir: string, distDir: string }[]} */
const extraDirs = [];
let printHmr = false;
const argv = process.argv.slice(2);
for (let index = 0; index < argv.length; index += 1) {
  const arg = argv[index];
  if (arg === '--extra') {
    const value = argv[index + 1];
    if (value === undefined || value.startsWith('-')) fail('--extra needs a package directory');
    extraDirs.push(path.resolve(process.cwd(), value));
    index += 1;
  } else if (arg === '--print-hmr') {
    printHmr = true;
  } else if (arg === '-h' || arg === '--help') {
    console.log(USAGE);
    process.exit(0);
  } else {
    fail(`unknown argument: ${arg}\n\n${USAGE}`);
  }
}

let packages;
try {
  packages = resolvePackages(pkgDir, extraDirs);
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}

if (printHmr) {
  const wasmDirs = resolveWasmDirs(pkgDir);
  console.log(renderHmrRow(packages, { extraWatchDirs: wasmDirs }));
  process.exit(0);
}

/** @type {import('node:child_process').ChildProcess[]} */
const children = [];
/** @type {import('esbuild').BuildContext | undefined} */
let clientContext;
let stopping = false;

async function stop(code) {
  if (stopping) return;
  stopping = true;
  for (const child of children) {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
  }
  try {
    await clientContext?.dispose();
  } catch {
    // Disposal is best effort during shutdown.
  }
  process.exit(code);
}

process.once('SIGINT', () => void stop(0));
process.once('SIGTERM', () => void stop(0));

function startTsc(pkg) {
  const child = spawn(
    process.execPath,
    [tscBin, '-p', path.join(pkg.dir, 'tsconfig.json'), '--watch', '--preserveWatchOutput'],
    { cwd: pkg.dir, stdio: 'inherit' }
  );
  children.push(child);
  child.on('error', (error) => {
    console.error(`[dev] failed to start tsc for ${pkg.dir}: ${error.message}`);
    void stop(1);
  });
  child.on('exit', (code, signal) => {
    if (stopping) return;
    console.error(`[dev] tsc for ${pkg.dir} exited unexpectedly (${signal ?? code})`);
    void stop(code && code !== 0 ? code : 1);
  });
}

const rel = (p) => toPosix(path.relative(process.cwd(), p)) || '.';
console.log('[dev] starting dsh-nanocell development watchers');
for (const pkg of packages) console.log(`[dev]   host   ${rel(pkg.dir)} -> ${rel(pkg.distDir)} (tsc --watch)`);
console.log(`[dev]   client ${rel(pkgDir)}/src/client -> ${rel(path.join(pkgDir, 'dist', 'client.js'))} (esbuild watch)`);
const wasmDirs = resolveWasmDirs(pkgDir);
for (const wasmDir of wasmDirs) {
  console.log(`[dev]   wasm   ${rel(wasmDir)} -> DSH hmr/change reloads shared & isolated native engines`);
}
console.log('[dev] DSH hot-swaps rebuilt host modules and the browser bundle; no publish or reinstall needed.');
console.log(`[dev] hmr row for the iterated profile: node ${rel(path.join(scriptDir, 'dev.mjs'))}${extraDirs.length ? ' ' + extraDirs.map((dir) => `--extra ${rel(dir)}`).join(' ') : ''} --print-hmr`);

for (const pkg of packages) startTsc(pkg);

try {
  clientContext = await watchClient();
} catch (error) {
  console.error(`[dev] failed to start the client watcher: ${error instanceof Error ? error.message : String(error)}`);
  await stop(1);
}
