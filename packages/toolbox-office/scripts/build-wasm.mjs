#!/usr/bin/env node
/**
 * Build, optimize, and verify the independent WASI 0.3 (`wasm32-wasip3`) `.wasm` components
 * for `@nanocell/toolbox-office`:
 *   - `excel.wasm`  (`xlsx`, `xlsx2csv`, `xls2csv`)
 *   - `docx.wasm`   (`docx`, `docx2txt`, `doc2txt`)
 *   - `pptx.wasm`   (`pptx`, `pptx2txt`, `ppt2txt`)
 *   - `pdf.wasm`    (`pdf`, `pdftotext`, `pdfinfo`, `pdfmerge`, `pdfsplit`)
 *   - `office.wasm` (`office`, `office2md`)
 *
 * Usage:
 *   node packages/toolbox-office/scripts/build-wasm.mjs --minify
 *   node packages/toolbox-office/scripts/build-wasm.mjs --component pdf --minify
 *   node packages/toolbox-office/scripts/build-wasm.mjs --verify-only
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
const MANIFEST_PATH = path.join(repoRoot, 'wasi/office/Cargo.toml');
const TARGET_RELEASE_DIR = path.join(repoRoot, 'wasi/office/target/wasm32-wasip3/release');
const DEFAULT_DEST_DIR = path.join(pkgRoot, 'wasm');

const COMPONENTS = [
  { id: 'excel', bin: 'excel', features: 'excel', outputFile: 'excel.wasm' },
  { id: 'docx', bin: 'docx', features: 'docx', outputFile: 'docx.wasm' },
  { id: 'pptx', bin: 'pptx', features: 'pptx', outputFile: 'pptx.wasm' },
  { id: 'pdf', bin: 'pdf', features: 'pdf', outputFile: 'pdf.wasm' },
  { id: 'office', bin: 'office', features: 'all', outputFile: 'office.wasm' },
  { id: 'email', bin: 'email', features: 'email', outputFile: 'email.wasm' },
  { id: 'ical', bin: 'ical', features: 'ical', outputFile: 'ical.wasm' },
  { id: 'chart', bin: 'chart', features: 'chart', outputFile: 'chart.wasm' },
  { id: 'image', bin: 'image', features: 'img', outputFile: 'image.wasm' },
  { id: 'render', bin: 'render', features: 'render', outputFile: 'render.wasm' },
  { id: 'diagram', bin: 'diagram', features: 'diagram', outputFile: 'diagram.wasm' },
];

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
      throw new Error(
        `Expected WASI 0.3 Component (layer 1) in ${filePath}, got layer ${layer}`
      );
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
const requested = [];

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--minify') {
    minify = true;
  } else if (arg === '--verify-only') {
    verifyOnly = true;
  } else if (arg === '--component' && i + 1 < argv.length) {
    for (const part of argv[++i].split(',')) {
      const trimmed = part.trim();
      if (trimmed) requested.push(trimmed);
    }
  } else if (arg === '--toolchain' && i + 1 < argv.length) {
    toolchain = argv[++i];
  } else if (arg === '--out-dir' && i + 1 < argv.length) {
    destDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--help' || arg === '-h') {
    console.log(
      'Usage: node scripts/build-wasm.mjs [--component <excel|docx|pptx|pdf|office|email|ical|chart|image|render|diagram>] [--minify] [--verify-only] [--toolchain <nightly>] [--out-dir <dir>]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

const selected =
  requested.length > 0
    ? requested.map((id) => {
        const found = COMPONENTS.find((c) => c.id === id);
        if (!found) {
          throw new Error(
            `Unknown component '${id}'. Available: ${COMPONENTS.map((c) => c.id).join(', ')}`
          );
        }
        return found;
      })
    : COMPONENTS;

if (verifyOnly) {
  let totalBytes = 0;
  for (const comp of selected) {
    const p = path.join(destDir, comp.outputFile);
    const bytes = verifyWasmBinary(p);
    totalBytes += bytes;
    console.log(
      `[toolbox-office]   ${comp.outputFile.padEnd(14)} ${(bytes / 1024 / 1024).toFixed(2)} MB (WASI 0.3 Component)`
    );
  }
  console.log(
    `[toolbox-office] OK: verified ${selected.length} components (${(totalBytes / 1024 / 1024).toFixed(2)} MB total)`
  );
  process.exit(0);
}

const wasmOptTool = minify ? findWasmOpt() : null;
if (minify && !wasmOptTool) {
  console.warn('[toolbox-office] WARN: wasm-opt not found; skipping post-link optimization.');
}

fs.mkdirSync(destDir, { recursive: true });
let totalFinal = 0;

for (const comp of selected) {
  const cargoArgs = [
    `+${toolchain}`,
    'build',
    '--manifest-path',
    MANIFEST_PATH,
    '--target',
    WASM_TARGET,
    '--release',
    '--no-default-features',
    '--features',
    comp.features,
    '--bin',
    comp.bin,
  ];

  console.log(`[toolbox-office] (${comp.id}) cargo ${cargoArgs.join(' ')}`);
  const res = spawnSync('cargo', cargoArgs, {
    cwd: repoRoot,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }

  const builtPath = path.join(TARGET_RELEASE_DIR, `${comp.bin}.wasm`);
  verifyWasmBinary(builtPath);

  const destPath = path.join(destDir, comp.outputFile);
  fs.copyFileSync(builtPath, destPath);

  if (minify && wasmOptTool) {
    const r = await optimizeWasmFile(destPath, destPath, {
      wasmOptBin: wasmOptTool.bin,
      level: 'Oz',
      stripCustom: true,
    });
    const pct = (((r.beforeBytes - r.afterBytes) / r.beforeBytes) * 100).toFixed(1);
    console.log(
      `[toolbox-office] wasm-opt -Oz ${comp.outputFile}: ${(r.beforeBytes / 1024 / 1024).toFixed(2)} MB -> ${(r.afterBytes / 1024 / 1024).toFixed(2)} MB (-${pct}%) [gzip ${(r.afterGzip / 1024 / 1024).toFixed(2)} MB]`
    );
  }

  const finalBytes = verifyWasmBinary(destPath);
  totalFinal += finalBytes;
  console.log(
    `[toolbox-office] staged ${comp.outputFile} (${(finalBytes / 1024 / 1024).toFixed(2)} MB) -> ${path.relative(repoRoot, destPath)}`
  );
}

console.log(
  `[toolbox-office] DONE: ${selected.length} components (${(totalFinal / 1024 / 1024).toFixed(2)} MB total)`
);
