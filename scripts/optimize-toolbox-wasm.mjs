#!/usr/bin/env node
/**
 * Optimize WASI 0.3 Component Model (and core) `.wasm` binaries using Binaryen `wasm-opt`.
 *
 * WASI 0.3 `.wasm` files are WebAssembly Components whose bulk (~99%) is an embedded
 * Core WebAssembly Module in Section ID 1. `wasm-opt` operates on core modules directly,
 * so this tool:
 *   1. Parses the Component binary sections (ULEB128-framed).
 *   2. Runs `wasm-opt -Os` (default) on each embedded Core Module (Section ID 1 >= 4 KiB),
 *      preserving all core module imports/exports by name so Component canonical ABI bindings remain intact.
 *   3. Strips non-essential Component custom sections (`component-name`, `producers`, `name`, `.debug_*`).
 *   4. Re-assembles the Component binary and keeps the optimized output only when smaller.
 *
 * Usage:
 *   node scripts/optimize-toolbox-wasm.mjs                                # optimize packages/toolbox/wasm in-place (-Os)
 *   node scripts/optimize-toolbox-wasm.mjs --out-dir dist/wasm-opt        # write optimized copies without touching source
 *   node scripts/optimize-toolbox-wasm.mjs --file path/to/foo.wasm
 *   node scripts/optimize-toolbox-wasm.mjs --level Os --no-strip-custom
 */

import { spawn, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as zlib from 'node:zlib';
import { repoRoot } from './_lib.mjs';

const CORE_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const COMPONENT_MAGIC_PREFIX = Buffer.from([0x00, 0x61, 0x73, 0x6d]);
const MIN_CORE_MODULE_BYTES = 4096;

const STRIPPABLE_CUSTOM_SECTIONS = new Set(['component-name', 'producers', 'name']);

function readUleb128(buf, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, nextOffset: pos };
    }
    shift += 7;
    if (shift > 35) {
      throw new Error(`Invalid ULEB128 at offset ${offset}`);
    }
  }
  throw new Error(`Truncated ULEB128 at offset ${offset}`);
}

function encodeUleb128(value) {
  const bytes = [];
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (v !== 0);
  return Buffer.from(bytes);
}

function readCustomSectionName(payload) {
  try {
    const { value: nameLen, nextOffset } = readUleb128(payload, 0);
    if (nextOffset + nameLen > payload.length) return '';
    return payload.subarray(nextOffset, nextOffset + nameLen).toString('utf8');
  } catch {
    return '';
  }
}

export function findWasmOpt() {
  const probe = spawnSync('wasm-opt', ['--version'], { encoding: 'utf8' });
  if (probe.status === 0) {
    return { bin: 'wasm-opt', version: (probe.stdout || probe.stderr || '').trim() };
  }
  return null;
}

function runWasmOptAsync(wasmOptBin, inputBytes, level) {
  return new Promise((resolve, reject) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-wasm-opt-'));
    const inFile = path.join(tmpDir, 'in.wasm');
    const outFile = path.join(tmpDir, 'out.wasm');
    fs.writeFileSync(inFile, inputBytes);

    // Explicit Wasmtime Component Model safe feature set (avoid `--all-features`, which lets
    // Binaryen emit experimental proposals like `tail-call`/`gc` rejected by Wasmtime 51).
    const args = [
      `-${level}`,
      '--enable-bulk-memory',
      '--enable-sign-ext',
      '--enable-mutable-globals',
      '--enable-nontrapping-float-to-int',
      '--enable-simd',
      '--enable-multivalue',
      '--enable-reference-types',
      '--enable-extended-const',
      '--strip-debug',
      '--strip-producers',
      '--converge',
      inFile,
      '-o',
      outFile,
    ];
    const child = spawn(wasmOptBin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let stderr = '';
    child.stderr.on('data', (d) => {
      stderr += d.toString('utf8');
    });
    child.on('error', (err) => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      reject(err);
    });
    child.on('close', (code) => {
      try {
        if (code !== 0) {
          reject(new Error(`wasm-opt exited with ${code}: ${stderr.trim()}`));
          return;
        }
        const outBytes = fs.readFileSync(outFile);
        resolve(outBytes);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });
}

/**
 * Optimize a WASI 0.3 Component or core `.wasm` binary using `wasm-opt`.
 */
export async function optimizeWasmBytes(
  input,
  { wasmOptBin = 'wasm-opt', level = 'Os', stripCustom = true } = {}
) {
  if (input.length < 8 || !input.subarray(0, 4).equals(COMPONENT_MAGIC_PREFIX)) {
    throw new Error('Not a WebAssembly binary');
  }

  // Plain core WebAssembly module (version 1, layer 0)
  if (input.subarray(0, 8).equals(CORE_MAGIC)) {
    const opt = await runWasmOptAsync(wasmOptBin, input, level);
    return opt.length < input.length ? opt : input;
  }

  // WebAssembly Component Model binary (version >= 0x0d, layer 0x01)
  const layer = input.readUInt16LE(6);
  if (layer !== 1) {
    throw new Error(`Unsupported WebAssembly layer ${layer}`);
  }

  const outChunks = [input.subarray(0, 8)];
  let pos = 8;
  let coreModulesOptimized = 0;

  while (pos < input.length) {
    const sectionId = input[pos++];
    const { value: sectionLen, nextOffset } = readUleb128(input, pos);
    pos = nextOffset;
    const payload = input.subarray(pos, pos + sectionLen);
    pos += sectionLen;

    if (sectionId === 0 && stripCustom) {
      const name = readCustomSectionName(payload);
      if (STRIPPABLE_CUSTOM_SECTIONS.has(name) || name.startsWith('.debug_')) {
        continue;
      }
    }

    if (
      sectionId === 1 &&
      payload.length >= MIN_CORE_MODULE_BYTES &&
      payload.subarray(0, 8).equals(CORE_MAGIC)
    ) {
      const optimized = await runWasmOptAsync(wasmOptBin, payload, level);
      const chosen = optimized.length < payload.length ? optimized : payload;
      outChunks.push(Buffer.from([sectionId]), encodeUleb128(chosen.length), chosen);
      coreModulesOptimized++;
      continue;
    }

    outChunks.push(Buffer.from([sectionId]), encodeUleb128(payload.length), payload);
  }

  const rebuilt = Buffer.concat(outChunks);
  return {
    bytes: rebuilt.length < input.length ? rebuilt : input,
    coreModulesOptimized,
  };
}

export async function optimizeWasmFile(srcPath, destPath, opts = {}) {
  const before = fs.readFileSync(srcPath);
  const res = await optimizeWasmBytes(before, opts);
  const after = Buffer.isBuffer(res) ? res : res.bytes;
  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  fs.writeFileSync(destPath, after);
  return {
    file: path.basename(srcPath),
    beforeBytes: before.length,
    afterBytes: after.length,
    beforeGzip: zlib.gzipSync(before, { level: 9 }).length,
    afterGzip: zlib.gzipSync(after, { level: 9 }).length,
    coreModulesOptimized: Buffer.isBuffer(res) ? 1 : res.coreModulesOptimized,
  };
}

async function runCli() {
  const argv = process.argv.slice(2);
  let dir = path.join(repoRoot, 'packages/toolbox/wasm');
  let outDir = null;
  const files = [];
  let level = 'Os';
  let stripCustom = true;
  let concurrency = Math.max(1, Math.min(os.cpus().length, 6));

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--dir' && i + 1 < argv.length) {
      dir = path.resolve(repoRoot, argv[++i]);
    } else if (arg === '--out-dir' && i + 1 < argv.length) {
      outDir = path.resolve(repoRoot, argv[++i]);
    } else if (arg === '--file' && i + 1 < argv.length) {
      files.push(path.resolve(repoRoot, argv[++i]));
    } else if (arg === '--level' && i + 1 < argv.length) {
      level = argv[++i];
    } else if (arg === '--concurrency' && i + 1 < argv.length) {
      concurrency = Math.max(1, Number(argv[++i]) || 1);
    } else if (arg === '--no-strip-custom') {
      stripCustom = false;
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node scripts/optimize-toolbox-wasm.mjs [--dir <dir>] [--out-dir <dir>] [--file <path>] [--level Os|Oz|O3] [--concurrency N] [--no-strip-custom]'
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  const tool = findWasmOpt();
  if (!tool) {
    throw new Error(
      'wasm-opt not found on PATH. Install Binaryen (e.g. `brew install binaryen` or `apt install binaryen`).'
    );
  }
  console.log(
    `[optimize-toolbox-wasm] using ${tool.version} (level=-${level}, concurrency=${concurrency})`
  );

  const targets =
    files.length > 0
      ? files
      : fs
          .readdirSync(dir)
          .filter((f) => f.endsWith('.wasm'))
          .sort()
          .map((f) => path.join(dir, f));

  const results = [];
  let idx = 0;
  const workers = Array.from({ length: Math.min(concurrency, targets.length) }, async () => {
    while (idx < targets.length) {
      const cur = targets[idx++];
      const dest = outDir ? path.join(outDir, path.basename(cur)) : cur;
      const r = await optimizeWasmFile(cur, dest, {
        wasmOptBin: tool.bin,
        level,
        stripCustom,
      });
      results.push(r);
      const pct = (((r.beforeBytes - r.afterBytes) / r.beforeBytes) * 100).toFixed(1);
      console.log(
        `  ${r.file.padEnd(18)} ${(r.beforeBytes / 1024 / 1024).toFixed(2)} MB -> ${(r.afterBytes / 1024 / 1024).toFixed(2)} MB (-${pct}%)  [gzip ${(r.beforeGzip / 1024 / 1024).toFixed(2)} -> ${(r.afterGzip / 1024 / 1024).toFixed(2)} MB]`
      );
    }
  });
  await Promise.all(workers);

  const totBefore = results.reduce((s, r) => s + r.beforeBytes, 0);
  const totAfter = results.reduce((s, r) => s + r.afterBytes, 0);
  const gzBefore = results.reduce((s, r) => s + r.beforeGzip, 0);
  const gzAfter = results.reduce((s, r) => s + r.afterGzip, 0);
  const totPct = totBefore > 0 ? (((totBefore - totAfter) / totBefore) * 100).toFixed(1) : '0.0';
  const gzPct = gzBefore > 0 ? (((gzBefore - gzAfter) / gzBefore) * 100).toFixed(1) : '0.0';
  console.log(
    `[optimize-toolbox-wasm] TOTAL (${results.length} files): ${(totBefore / 1024 / 1024).toFixed(2)} MB -> ${(totAfter / 1024 / 1024).toFixed(2)} MB (-${totPct}%) | gzip ${(gzBefore / 1024 / 1024).toFixed(2)} MB -> ${(gzAfter / 1024 / 1024).toFixed(2)} MB (-${gzPct}%)`
  );
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  runCli().catch((err) => {
    console.error(`[optimize-toolbox-wasm] ERROR: ${err.message}`);
    process.exit(1);
  });
}
