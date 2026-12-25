#!/usr/bin/env node
/**
 * Zero-pnpm Node.js N-API smoke test for freshly compiled `nanocell.<platform>.node` binaries.
 *
 * Designed to run directly inside platform release jobs (manylinux_2_28, macOS arm64, Windows x64)
 * without requiring `pnpm install` or TypeScript compilation. Verifies:
 *   1. Native `.node` binary loads cleanly on the host Node.js runtime.
 *   2. `getToolboxMetadata()` reports all bundled WASI 0.3 `.wasm` components and each exists in `wasmDir`.
 *   3. `NativeVfs.sqlite()` + built-in stdlib + tmpfs mount + file I/O work.
 *   4. `NativeEngine` executes QuickJS (TS), Monty (Python), and Brush Bash pipelines
 *      including WASI toolbox (`jq`, `sort`, `tr`) and shell-to-interpreter bridges (`python3`, `node`).
 *
 * Usage:
 *   node scripts/test-napi-smoke.mjs
 *   node scripts/test-napi-smoke.mjs --rounds 10
 *   node scripts/test-napi-smoke.mjs --native-path packages/native/npm/linux-x64-gnu/nanocell.linux-x64-gnu.node
 *   node scripts/test-napi-smoke.mjs --wasm-dir dist/toolbox-wasm/base
 */

import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import { TARGET_MAP, detectHostTarget, repoRoot } from './_lib.mjs';

const argv = process.argv.slice(2);
let nativePathArg = process.env.NANOCELL_NATIVE_PATH?.trim() || null;
let wasmDir = path.join(repoRoot, 'dist/toolbox-wasm/base');
let rounds = 1;

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--native-path' && i + 1 < argv.length) {
    nativePathArg = argv[++i];
  } else if (arg === '--wasm-dir' && i + 1 < argv.length) {
    wasmDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--rounds' && i + 1 < argv.length) {
    rounds = Number.parseInt(argv[++i], 10);
    if (!Number.isInteger(rounds) || rounds < 1) {
      throw new Error(`Invalid --rounds value: ${argv[i]}`);
    }
  } else if (arg === '--help' || arg === '-h') {
    console.log(
      'Usage: node scripts/test-napi-smoke.mjs [--rounds <n>] [--native-path <path/to/nanocell.node>] [--wasm-dir <dir>]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

const hostInfo = TARGET_MAP[detectHostTarget()];
const tag = hostInfo.platformTag;

const candidates = nativePathArg
  ? [path.resolve(repoRoot, nativePathArg)]
  : [
      path.join(repoRoot, `packages/native/npm/${tag}/nanocell.${tag}.node`),
      path.join(repoRoot, `packages/native/native/nanocell.${tag}.node`),
    ];

const binaryPath = candidates.find((p) => fs.existsSync(p));
if (!binaryPath) {
  throw new Error(
    `Native N-API binary not found for '${tag}'. Checked:\n${candidates.map((p) => `  - ${p}`).join('\n')}`
  );
}

if (!fs.existsSync(path.join(wasmDir, 'brush.wasm'))) {
  throw new Error(`Missing brush.wasm in ${wasmDir}`);
}

const req = createRequire(import.meta.url);
const binding = req(binaryPath);

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`Assertion failed: ${msg}`);
  }
}

async function main() {
  const meta = binding.getToolboxMetadata(wasmDir);
  assert(
    Array.isArray(meta?.wasmFiles) && meta.wasmFiles.length > 0,
    `expected non-empty toolbox wasmFiles list, got ${JSON.stringify(meta?.wasmFiles)}`
  );
  assert(
    meta.wasmFiles.includes('brush.wasm') && meta.wasmFiles.includes('coreutils.wasm'),
    'missing core components (brush.wasm / coreutils.wasm) in toolbox metadata'
  );
  const missingWasm = meta.wasmFiles.filter((f) => !fs.existsSync(path.join(wasmDir, f)));
  assert(
    missingWasm.length === 0,
    `missing toolbox wasm files in ${wasmDir}: ${missingWasm.join(', ')}`
  );

  const vfs = binding.NativeVfs.sqlite();
  vfs.mkdir('/work', { recursive: true });
  vfs.mountBuiltinStdlib();
  vfs.mountTmpfs('/tmp');
  vfs.writeFile('/work/items.json', '{"items":[3,1,2]}\n');

  const engine = new binding.NativeEngine({
    wasmDir,
    aotCache: false,
  });

  for (let round = 1; round <= rounds; round++) {
    // 1. In-process QuickJS (TypeScript)
    const jsRes = await engine.execJs(
      'const n: number = 21 * 2; fs.writeFile("/work/from-js.txt", String(n)); return n;',
      { language: 'ts', cwd: '/work' },
      vfs
    );
    assert(jsRes.exitCode === 0, `round ${round}: QuickJS failed: ${jsRes.error ?? jsRes.stderr}`);
    assert(
      JSON.parse(jsRes.valueJson) === 42,
      `round ${round}: unexpected QuickJS value: ${jsRes.valueJson}`
    );

    // 2. In-process Monty (Python 3) reading the file written by QuickJS
    const pyRes = await engine.execPy(
      'from pathlib import Path\nint(Path("/work/from-js.txt").read_text()) + 8',
      { cwd: '/work' },
      vfs
    );
    assert(pyRes.exitCode === 0, `round ${round}: Monty failed: ${pyRes.error ?? pyRes.stderr}`);
    assert(
      JSON.parse(pyRes.valueJson) === 50,
      `round ${round}: unexpected Monty value: ${pyRes.valueJson}`
    );

    // 3. Wasmtime Brush + WASI toolbox (`jq`, `sort`, `tr`) + shell-to-interpreter bridges (`python3`, `node`)
    const bashRes = await engine.execBash(
      vfs,
      `jq -r '.items[]' /work/items.json | sort -n | tr '\\n' ','; echo; python3 -c 'print(6*7)'; node -p '21*2'`,
      { cwd: '/work' }
    );
    const stdout = bashRes.stdoutBytes.toString('utf8');
    const stderr = bashRes.stderrBytes.toString('utf8');
    assert(
      bashRes.exitCode === 0,
      `round ${round}: Bash failed (exit ${bashRes.exitCode}): ${stderr}`
    );
    assert(
      stdout === '1,2,3,\n42\n42\n',
      `round ${round}: unexpected Bash stdout: ${JSON.stringify(stdout)}`
    );
  }

  console.log(
    `[test-napi-smoke] OK (${tag}, ${rounds} round${rounds === 1 ? '' : 's'}): loaded ${path.relative(repoRoot, binaryPath)} (${meta.wasmFiles.length} toolbox components, QuickJS + Monty + Brush/WASI verified)`
  );
}

main().catch((err) => {
  console.error(`[test-napi-smoke] FAILED: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
