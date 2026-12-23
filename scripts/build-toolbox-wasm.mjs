#!/usr/bin/env node
/**
 * Cross-compile in-repo WASI 0.3 (`wasm32-wasip3`) toolbox components using the
 * single canonical release profile (`opt-level="s"`, fat LTO, `codegen-units=1`,
 * `strip=true`, `panic="abort"`) followed by Binaryen `wasm-opt -Os` when available.
 *
 * Designed for both local rebuilds and per-component parallel CI matrix jobs
 * in `.github/workflows/toolbox.yml`.
 *
 * Usage:
 *   node scripts/build-toolbox-wasm.mjs --list
 *   node scripts/build-toolbox-wasm.mjs --component find
 *   node scripts/build-toolbox-wasm.mjs --component curl --toolchain nightly-2026-10-01
 *   node scripts/build-toolbox-wasm.mjs --all --out-dir dist/toolbox-overrides
 *   node scripts/build-toolbox-wasm.mjs --component brush --brush-dir ../brush
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { repoRoot, runCommand } from './_lib.mjs';
import { findWasmOpt, optimizeWasmFile } from './optimize-toolbox-wasm.mjs';

const WASM_TARGET = 'wasm32-wasip3';
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);

const COMPONENTS = {
  find: {
    outputName: 'find.wasm',
    manifestPath: 'wasi/find/Cargo.toml',
    extraCargoArgs: [],
    rustflags: null,
    builtPath: 'wasi/find/target/wasm32-wasip3/release/nanocell-find.wasm',
    inRepoDefault: true,
  },
  jaq: {
    outputName: 'jaq.wasm',
    manifestPath: 'wasi/jaq/Cargo.toml',
    extraCargoArgs: [],
    rustflags: null,
    builtPath: 'wasi/jaq/target/wasm32-wasip3/release/nanocell-jaq.wasm',
    inRepoDefault: true,
  },
  archive: {
    outputName: 'archive.wasm',
    manifestPath: 'wasi/archive/Cargo.toml',
    extraCargoArgs: [],
    rustflags: null,
    builtPath: 'wasi/archive/target/wasm32-wasip3/release/nanocell-archive.wasm',
    inRepoDefault: true,
  },
  bc: {
    outputName: 'bc.wasm',
    manifestPath: 'wasi/bc/Cargo.toml',
    extraCargoArgs: [],
    rustflags: null,
    builtPath: 'wasi/bc/target/wasm32-wasip3/release/nanocell-bc.wasm',
    inRepoDefault: true,
  },
  strings: {
    outputName: 'strings.wasm',
    manifestPath: 'wasi/strings/Cargo.toml',
    extraCargoArgs: [],
    rustflags: null,
    builtPath: 'wasi/strings/target/wasm32-wasip3/release/nanocell-strings.wasm',
    inRepoDefault: true,
  },
  git: {
    outputName: 'git.wasm',
    manifestPath: 'wasi/git/Cargo.toml',
    extraCargoArgs: [],
    rustflags: null,
    builtPath: 'wasi/git/target/wasm32-wasip3/release/nanocell-git.wasm',
    inRepoDefault: true,
  },
  curl: {
    outputName: 'curl.wasm',
    manifestPath: 'Cargo.toml',
    extraCargoArgs: ['-p', 'nanocell-curl', '--bin', 'curl-wasi', '--features', 'wasi'],
    rustflags: null,
    builtPath: 'target/wasm32-wasip3/release/curl-wasi.wasm',
    inRepoDefault: true,
  },
  wget: {
    outputName: 'wget.wasm',
    manifestPath: 'Cargo.toml',
    extraCargoArgs: ['-p', 'nanocell-curl', '--bin', 'wget-wasi', '--features', 'wasi'],
    rustflags: null,
    builtPath: 'target/wasm32-wasip3/release/wget-wasi.wasm',
    inRepoDefault: true,
  },
  xh: {
    outputName: 'xh.wasm',
    manifestPath: 'Cargo.toml',
    extraCargoArgs: ['-p', 'nanocell-xh', '--bin', 'xh-wasi', '--features', 'wasi'],
    rustflags: null,
    builtPath: 'target/wasm32-wasip3/release/xh-wasi.wasm',
    inRepoDefault: true,
  },
  brush: {
    outputName: 'brush.wasm',
    manifestPath: 'wasi/brush/Cargo.toml',
    extraCargoArgs: [],
    rustflags: null,
    builtPath: 'wasi/brush/target/wasm32-wasip3/release/nanocell-brush-probe.wasm',
    inRepoDefault: false,
  },
};

function verifyWasmFile(filePath) {
  const stat = fs.statSync(filePath);
  if (stat.size < 8) {
    throw new Error(`Built wasm file is unexpectedly small (${stat.size} bytes): ${filePath}`);
  }
  const fd = fs.openSync(filePath, 'r');
  try {
    const header = Buffer.alloc(4);
    fs.readSync(fd, header, 0, 4, 0);
    if (!header.equals(WASM_MAGIC)) {
      throw new Error(`Invalid WebAssembly magic header in ${filePath}`);
    }
  } finally {
    fs.closeSync(fd);
  }
}

async function buildComponent(name, { toolchain, outDir, brushDir, wasmOptTool }) {
  const spec = COMPONENTS[name];
  if (!spec) {
    throw new Error(
      `Unknown toolbox component '${name}'. Available: ${Object.keys(COMPONENTS).join(', ')}`
    );
  }

  const manifestAbs = path.join(repoRoot, spec.manifestPath);
  let originalBrushManifest = null;

  if (name === 'brush' && brushDir) {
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
    originalBrushManifest = fs.readFileSync(manifestAbs, 'utf8');
    const patched = originalBrushManifest
      .replace(/brush-core\s*=\s*\{\s*path\s*=\s*"[^"]+"\s*\}/, `brush-core = { path = "${relCore}" }`)
      .replace(
        /brush-builtins\s*=\s*\{\s*path\s*=\s*"[^"]+"\s*\}/,
        `brush-builtins = { path = "${relBuiltins}" }`
      );
    fs.writeFileSync(manifestAbs, patched, 'utf8');
  }

  try {
    const cargoArgs = [];
    if (toolchain) {
      cargoArgs.push(`+${toolchain}`);
    }
    cargoArgs.push(
      'build',
      '--manifest-path',
      spec.manifestPath,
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
      'profile.release.panic="abort"',
      ...spec.extraCargoArgs
    );

    const env = { ...process.env };
    if (spec.rustflags) {
      env.RUSTFLAGS = env.RUSTFLAGS ? `${env.RUSTFLAGS} ${spec.rustflags}` : spec.rustflags;
    }

    console.log(`[build-toolbox-wasm] (${name}) cargo ${cargoArgs.join(' ')}`);
    runCommand('cargo', cargoArgs, { cwd: repoRoot, env });
  } finally {
    if (originalBrushManifest !== null) {
      fs.writeFileSync(manifestAbs, originalBrushManifest, 'utf8');
    }
  }

  const builtAbs = path.join(repoRoot, spec.builtPath);
  if (!fs.existsSync(builtAbs)) {
    throw new Error(`Expected built wasm artifact not found at ${builtAbs}`);
  }
  verifyWasmFile(builtAbs);

  fs.mkdirSync(outDir, { recursive: true });
  const destAbs = path.join(outDir, spec.outputName);
  fs.copyFileSync(builtAbs, destAbs);
  if (wasmOptTool) {
    const r = await optimizeWasmFile(destAbs, destAbs, {
      wasmOptBin: wasmOptTool.bin,
      level: 'Os',
      stripCustom: true,
    });
    const pct = (((r.beforeBytes - r.afterBytes) / r.beforeBytes) * 100).toFixed(1);
    console.log(
      `[build-toolbox-wasm] wasm-opt -Os ${spec.outputName}: ${(r.beforeBytes / 1024 / 1024).toFixed(2)} MB -> ${(r.afterBytes / 1024 / 1024).toFixed(2)} MB (-${pct}%)`
    );
  }
  const sizeMb = (fs.statSync(destAbs).size / (1024 * 1024)).toFixed(2);
  console.log(
    `[build-toolbox-wasm] staged ${spec.outputName} (${sizeMb} MB) -> ${path.relative(repoRoot, destAbs)}`
  );
}

const argv = process.argv.slice(2);
const requested = [];
let buildAll = false;
let listOnly = false;
let noOpt = false;
let toolchain = 'nightly';
let outDir = path.join(repoRoot, 'packages/toolbox/wasm');
let brushDir = null;

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--component' && i + 1 < argv.length) {
    for (const part of argv[++i].split(',')) {
      const trimmed = part.trim();
      if (trimmed) requested.push(trimmed);
    }
  } else if (arg === '--all') {
    buildAll = true;
  } else if (arg === '--no-opt') {
    noOpt = true;
  } else if (arg === '--list') {
    listOnly = true;
  } else if (arg === '--toolchain' && i + 1 < argv.length) {
    toolchain = argv[++i];
  } else if (arg === '--out-dir' && i + 1 < argv.length) {
    outDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--brush-dir' && i + 1 < argv.length) {
    brushDir = argv[++i];
  } else if (arg === '--help' || arg === '-h') {
    console.log(
      'Usage: node scripts/build-toolbox-wasm.mjs (--component <name> | --all | --list) [--no-opt] [--toolchain <nightly>] [--out-dir <dir>] [--brush-dir <dir>]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

if (listOnly) {
  const summary = Object.entries(COMPONENTS).map(([name, spec]) => ({
    name,
    outputName: spec.outputName,
    manifestPath: spec.manifestPath,
    inRepoDefault: spec.inRepoDefault,
  }));
  console.log(JSON.stringify(summary, null, 2));
  process.exit(0);
}

const targets = buildAll
  ? Object.entries(COMPONENTS)
      .filter(([, spec]) => spec.inRepoDefault)
      .map(([name]) => name)
  : requested;

if (targets.length === 0) {
  throw new Error('Specify --component <name> or --all (or --list to view components).');
}

const wasmOptTool = noOpt ? null : findWasmOpt();
if (!noOpt && !wasmOptTool) {
  console.warn(
    '[build-toolbox-wasm] WARN: wasm-opt not found on PATH; skipping post-link wasm-opt -Os pass (install Binaryen to enable).'
  );
}

for (const name of targets) {
  await buildComponent(name, { toolchain, outDir, brushDir, wasmOptTool });
}
