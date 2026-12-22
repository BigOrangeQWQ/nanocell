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
const DEST_PATH = path.join(pkgRoot, 'wasm/typst.wasm');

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
const minify = argv.includes('--minify');
const verifyOnly = argv.includes('--verify-only');

if (verifyOnly) {
  const bytes = verifyWasmBinary(DEST_PATH);
  console.log(
    `[toolbox-typst] OK: verified typst.wasm (${(bytes / 1024 / 1024).toFixed(2)} MB, WASI 0.3 Component)`
  );
  process.exit(0);
}

const res = spawnSync(
  'cargo',
  [
    '+nightly',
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
fs.mkdirSync(path.dirname(DEST_PATH), { recursive: true });
fs.copyFileSync(BUILT_PATH, DEST_PATH);

if (minify) {
  const wasmOptTool = findWasmOpt();
  if (wasmOptTool) {
    const r = await optimizeWasmFile(DEST_PATH, DEST_PATH, {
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

const finalBytes = verifyWasmBinary(DEST_PATH);
console.log(
  `[toolbox-typst] staged typst.wasm (${(finalBytes / 1024 / 1024).toFixed(2)} MB) -> ${path.relative(repoRoot, DEST_PATH)}`
);
