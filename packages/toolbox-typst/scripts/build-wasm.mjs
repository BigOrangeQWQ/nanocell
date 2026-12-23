#!/usr/bin/env node
/**
 * Build, optimize, and verify `typst.wasm` for `@nanocell/toolbox-typst`.
 *
 * Usage:
 *   node packages/toolbox-typst/scripts/build-wasm.mjs --minify
 *   node packages/toolbox-typst/scripts/build-wasm.mjs --verify-only
 */

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { findWasmOpt, optimizeWasmFile } from '../../../scripts/optimize-toolbox-wasm.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(pkgRoot, '../..');

const WASM_TARGET = 'wasm32-wasip3';
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);
const MANIFEST_PATH = path.join(repoRoot, 'wasi/typst/Cargo.toml');
const BUILT_PATH = path.join(
  repoRoot,
  'wasi/typst/target/wasm32-wasip3/release/nanocell-typst.wasm'
);
const DEFAULT_DEST_DIR = path.join(pkgRoot, 'wasm');

function verifyWasmBinary(filePath) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Missing wasm component at ${filePath}`);
  }
  const stat = fs.statSync(filePath);
  if (!stat.isFile() || stat.size < 8) {
    throw new Error(`Invalid or empty wasm file (${stat.size} bytes): ${filePath}`);
  }
  const fd = fs.openSync(filePath, 'r');
  try {
    const header = Buffer.alloc(8);
    fs.readSync(fd, header, 0, 8, 0);
    if (!header.subarray(0, 4).equals(WASM_MAGIC)) {
      throw new Error(`Invalid WebAssembly magic header in ${filePath}`);
    }
    const layer = header.readUInt16LE(6);
    if (layer !== 1) {
      throw new Error(`Expected WASI 0.3 Component (layer 1) in ${filePath}, got layer ${layer}`);
    }
  } finally {
    fs.closeSync(fd);
  }
  return stat.size;
}

const argv = process.argv.slice(2);
let minify = false;
let verifyOnly = false;
let toolchain = 'nightly';
let destDir = DEFAULT_DEST_DIR;

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--minify') {
    minify = true;
  } else if (arg === '--verify-only') {
    verifyOnly = true;
  } else if (arg === '--toolchain' && i + 1 < argv.length) {
    toolchain = argv[++i];
  } else if (arg === '--out-dir' && i + 1 < argv.length) {
    destDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--help' || arg === '-h') {
    console.log(
      'Usage: node scripts/build-wasm.mjs [--minify] [--verify-only] [--toolchain <nightly>] [--out-dir <dir>]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

const destPath = path.join(destDir, 'typst.wasm');

if (verifyOnly) {
  const bytes = verifyWasmBinary(destPath);
  console.log(
    `[toolbox-typst] OK: verified typst.wasm (${(bytes / 1024 / 1024).toFixed(2)} MB, WASI 0.3 Component)`
  );
  process.exit(0);
}

const res = spawnSync(
  'cargo',
  [
    `+${toolchain}`,
    'build',
    '--manifest-path',
    MANIFEST_PATH,
    '--target',
    WASM_TARGET,
    '--release',
  ],
  { cwd: repoRoot, stdio: 'inherit', shell: process.platform === 'win32' }
);
if (res.status !== 0) {
  process.exit(res.status ?? 1);
}

verifyWasmBinary(BUILT_PATH);
fs.mkdirSync(path.dirname(destPath), { recursive: true });
fs.copyFileSync(BUILT_PATH, destPath);

if (minify) {
  const wasmOptTool = findWasmOpt();
  if (wasmOptTool) {
    const r = await optimizeWasmFile(destPath, destPath, {
      wasmOptBin: wasmOptTool.bin,
      level: 'Oz',
      stripCustom: true,
    });
    const pct = (((r.beforeBytes - r.afterBytes) / r.beforeBytes) * 100).toFixed(1);
    console.log(
      `[toolbox-typst] wasm-opt -Oz typst.wasm: ${(r.beforeBytes / 1024 / 1024).toFixed(2)} MB -> ${(r.afterBytes / 1024 / 1024).toFixed(2)} MB (-${pct}%) [gzip ${(r.afterGzip / 1024 / 1024).toFixed(2)} MB]`
    );
  }
}

const finalBytes = verifyWasmBinary(destPath);
console.log(
  `[toolbox-typst] staged typst.wasm (${(finalBytes / 1024 / 1024).toFixed(2)} MB) -> ${path.relative(repoRoot, destPath)}`
);
