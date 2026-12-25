#!/usr/bin/env node
/**
 * Cross-compile `crates/nanocell-brush` (`wasm32-wasip3`) into `brush.wasm`.
 *
 * Usage:
 *   node scripts/build-brush-wasm.mjs
 *   node scripts/build-brush-wasm.mjs --brush-dir ../brush --out-dir dist/toolbox-wasm/base
 *   node scripts/build-brush-wasm.mjs --toolchain nightly --no-opt
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { commandExists, repoRoot, runCommand } from './_lib.mjs';

const WASM_TARGET = 'wasm32-wasip3';
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);
const MANIFEST_REL = 'crates/nanocell-brush/Cargo.toml';
const BUILT_REL = 'crates/nanocell-brush/target/wasm32-wasip3/release/nanocell-brush-probe.wasm';

const argv = process.argv.slice(2);
let toolchain = 'nightly';
let outDir = path.join(repoRoot, 'dist/toolbox-wasm/base');
let brushDir = null;
let noOpt = false;

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--toolchain' && i + 1 < argv.length) {
    toolchain = argv[++i];
  } else if (arg === '--out-dir' && i + 1 < argv.length) {
    outDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--brush-dir' && i + 1 < argv.length) {
    brushDir = argv[++i];
  } else if (arg === '--no-opt') {
    noOpt = true;
  } else if (arg === '-h' || arg === '--help') {
    console.log(
      'Usage: node scripts/build-brush-wasm.mjs [--brush-dir <dir>] [--toolchain <nightly>] [--out-dir <dir>] [--no-opt]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

const manifestAbs = path.join(repoRoot, MANIFEST_REL);
let originalManifest = null;

if (brushDir) {
  const resolvedBrushDir = path.resolve(repoRoot, brushDir);
  const coreDir = path.join(resolvedBrushDir, 'brush-core');
  const builtinsDir = path.join(resolvedBrushDir, 'brush-builtins');
  if (!fs.existsSync(coreDir) || !fs.existsSync(builtinsDir)) {
    throw new Error(
      `--brush-dir '${resolvedBrushDir}' must contain both 'brush-core' and 'brush-builtins'.`
    );
  }
  const manifestDir = path.dirname(manifestAbs);
  const relCore = path.relative(manifestDir, coreDir).split(path.sep).join('/');
  const relBuiltins = path.relative(manifestDir, builtinsDir).split(path.sep).join('/');
  originalManifest = fs.readFileSync(manifestAbs, 'utf8');
  const patched = originalManifest
    .replace(/brush-core\s*=\s*\{\s*path\s*=\s*"[^"]+"\s*\}/, `brush-core = { path = "${relCore}" }`)
    .replace(
      /brush-builtins\s*=\s*\{\s*path\s*=\s*"[^"]+"\s*\}/,
      `brush-builtins = { path = "${relBuiltins}" }`
    );
  fs.writeFileSync(manifestAbs, patched, 'utf8');
}

try {
  const cargoArgs = [];
  if (toolchain) cargoArgs.push(`+${toolchain}`);
  cargoArgs.push(
    'build',
    '--manifest-path',
    MANIFEST_REL,
    '--target',
    WASM_TARGET,
    '--release',
    '--config',
    'profile.release.opt-level="s"',
    '--config',
    'profile.release.lto=true',
    '--config',
    'profile.release.codegen-units=1',
    '--config',
    'profile.release.strip=true',
    '--config',
    'profile.release.panic="abort"'
  );
  console.log(`[build-brush-wasm] cargo ${cargoArgs.join(' ')}`);
  runCommand('cargo', cargoArgs, { cwd: repoRoot });
} finally {
  if (originalManifest !== null) {
    fs.writeFileSync(manifestAbs, originalManifest, 'utf8');
  }
}

const builtAbs = path.join(repoRoot, BUILT_REL);
if (!fs.existsSync(builtAbs)) {
  throw new Error(`Expected built brush.wasm not found at ${builtAbs}`);
}
const fd = fs.openSync(builtAbs, 'r');
try {
  const header = Buffer.alloc(4);
  fs.readSync(fd, header, 0, 4, 0);
  if (!header.equals(WASM_MAGIC)) {
    throw new Error(`Invalid WebAssembly magic header in ${builtAbs}`);
  }
} finally {
  fs.closeSync(fd);
}

fs.mkdirSync(outDir, { recursive: true });
const destAbs = path.join(outDir, 'brush.wasm');
fs.copyFileSync(builtAbs, destAbs);

if (!noOpt && commandExists('wasm-opt')) {
  const before = fs.statSync(destAbs).size;
  const tmpOpt = `${destAbs}.opt.tmp`;
  runCommand('wasm-opt', ['-Os', '--strip-producers', '--enable-bulk-memory', '--enable-simd', '--enable-nontrapping-float-to-int', '--enable-sign-ext', '--enable-mutable-globals', '--enable-reference-types', '--enable-multivalue', destAbs, '-o', tmpOpt], {
    cwd: repoRoot,
  });
  fs.renameSync(tmpOpt, destAbs);
  const after = fs.statSync(destAbs).size;
  console.log(
    `[build-brush-wasm] wasm-opt -Os brush.wasm: ${(before / 1024 / 1024).toFixed(2)} MB -> ${(after / 1024 / 1024).toFixed(2)} MB`
  );
}

const sizeMb = (fs.statSync(destAbs).size / (1024 * 1024)).toFixed(2);
console.log(`[build-brush-wasm] staged brush.wasm (${sizeMb} MB) -> ${path.relative(repoRoot, destAbs)}`);
