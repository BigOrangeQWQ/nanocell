#!/usr/bin/env node
/**
 * Compile and run the standalone C11 smoke test (`crates/nanocell-ffi/tests/c_smoke.c`)
 * against a staged or archived `nanocell-ffi` SDK bundle and L2 `.wasm` toolbox.
 *
 * Usage:
 *   node scripts/test-ffi-smoke.mjs
 *   node scripts/test-ffi-smoke.mjs --ffi-dir dist/ffi/nanocell-ffi-0.2.2-win32-x64-msvc
 *   node scripts/test-ffi-smoke.mjs --ffi-archive dist/ffi/nanocell-ffi-0.2.2-linux-x64-gnu.tar.gz --toolbox-archive dist/toolbox/nanocell-l2-toolbox-0.2.2.tar.gz
 */

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const smokeSrc = path.join(repoRoot, 'crates/nanocell-ffi/tests/c_smoke.c');

function runCommand(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { stdio: 'inherit', ...opts });
  if (res.error) {
    throw new Error(`Failed to execute '${cmd}': ${res.error.message}`);
  }
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

function commandExists(cmd) {
  const probe = spawnSync(cmd, ['--version'], { stdio: 'pipe' });
  if (!probe.error) {
    return true;
  }
  // MSVC `cl` exits non-zero on `--version` but spawns without ENOENT when present.
  return probe.error.code !== 'ENOENT';
}

function extractArchive(archivePath, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  if (archivePath.endsWith('.tar.gz') || archivePath.endsWith('.tgz')) {
    runCommand('tar', ['-xzf', archivePath, '-C', destDir]);
  } else if (archivePath.endsWith('.zip')) {
    const bsdtar = spawnSync('tar', ['-xf', archivePath, '-C', destDir], { stdio: 'pipe' });
    if (bsdtar.status !== 0) {
      if (process.platform === 'win32') {
        runCommand('pwsh', [
          '-NoProfile',
          '-Command',
          `Expand-Archive -Path '${archivePath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`,
        ]);
      } else {
        runCommand('unzip', ['-q', archivePath, '-d', destDir]);
      }
    }
  } else {
    throw new Error(`Unsupported archive extension: ${archivePath}`);
  }
  const entries = fs.readdirSync(destDir, { withFileTypes: true }).filter((e) => e.isDirectory());
  if (entries.length !== 1) {
    throw new Error(`Expected single top-level directory in ${archivePath}, found ${entries.length}`);
  }
  return path.join(destDir, entries[0].name);
}

function detectPlatformTag() {
  if (process.platform === 'darwin' && process.arch === 'arm64') return 'darwin-arm64';
  if (process.platform === 'darwin' && process.arch === 'x64') return 'darwin-x64';
  if (process.platform === 'linux' && process.arch === 'x64') return 'linux-x64-gnu';
  if (process.platform === 'linux' && process.arch === 'arm64') return 'linux-arm64-gnu';
  if (process.platform === 'win32' && process.arch === 'x64') return 'win32-x64-msvc';
  if (process.platform === 'win32' && process.arch === 'arm64') return 'win32-arm64-msvc';
  throw new Error(`Unsupported host platform: ${process.platform}-${process.arch}`);
}

const argv = process.argv.slice(2);
let ffiDir = null;
let ffiArchive = null;
let wasmDir = null;
let toolboxArchive = null;
let fromDist = false;
let skipL2 = false;

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--ffi-dir' && i + 1 < argv.length) {
    ffiDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--ffi-archive' && i + 1 < argv.length) {
    ffiArchive = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--wasm-dir' && i + 1 < argv.length) {
    wasmDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--toolbox-archive' && i + 1 < argv.length) {
    toolboxArchive = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--from-dist') {
    fromDist = true;
  } else if (arg === '--skip-l2') {
    skipL2 = true;
  } else if (arg === '--help' || arg === '-h') {
    console.log(
      'Usage: node scripts/test-ffi-smoke.mjs [--from-dist] [--ffi-dir <dir> | --ffi-archive <file>] [--wasm-dir <dir> | --toolbox-archive <file>] [--skip-l2]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

function findSingleArchive(dirPath, predicate, label) {
  if (!fs.existsSync(dirPath)) {
    return null;
  }
  const matches = fs
    .readdirSync(dirPath)
    .filter(predicate)
    .sort()
    .map((name) => path.join(dirPath, name));
  if (matches.length === 0) {
    return null;
  }
  if (matches.length > 1) {
    throw new Error(`Multiple ${label} archives found in ${dirPath}: ${matches.join(', ')}`);
  }
  return matches[0];
}

if (fromDist) {
  const tag = detectPlatformTag();
  if (!ffiArchive && !ffiDir) {
    const ext = process.platform === 'win32' ? '.zip' : '.tar.gz';
    ffiArchive = findSingleArchive(
      path.join(repoRoot, 'dist/ffi'),
      (name) => name.startsWith('nanocell-ffi-') && name.endsWith(`-${tag}${ext}`),
      `FFI (${tag})`
    );
    if (!ffiArchive) {
      throw new Error(`No FFI archive for '${tag}' found under dist/ffi.`);
    }
  }
  if (!skipL2 && !toolboxArchive && !wasmDir) {
    const ext = process.platform === 'win32' ? '.zip' : '.tar.gz';
    toolboxArchive = findSingleArchive(
      path.join(repoRoot, 'dist/toolbox'),
      (name) => name.startsWith('nanocell-l2-toolbox-') && name.endsWith(ext),
      'L2 toolbox'
    );
  }
}

const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-ffi-smoke-'));

try {
  let resolvedFfiDir = ffiDir;
  if (ffiArchive) {
    resolvedFfiDir = extractArchive(ffiArchive, path.join(workDir, 'ffi-extracted'));
  } else if (!resolvedFfiDir) {
    const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    const tag = detectPlatformTag();
    resolvedFfiDir = path.join(repoRoot, 'dist/ffi', `nanocell-ffi-${rootPkg.version}-${tag}`);
  }

  const includeDir = path.join(resolvedFfiDir, 'include');
  const libDir = path.join(resolvedFfiDir, 'lib');
  if (!fs.existsSync(path.join(includeDir, 'nanocell_ffi.h'))) {
    throw new Error(`Missing nanocell_ffi.h in ${includeDir}`);
  }

  let resolvedWasmDir = '';
  if (!skipL2) {
    if (toolboxArchive) {
      const extractedToolbox = extractArchive(
        toolboxArchive,
        path.join(workDir, 'toolbox-extracted')
      );
      resolvedWasmDir = path.join(extractedToolbox, 'wasm');
    } else {
      resolvedWasmDir = wasmDir ?? path.join(repoRoot, 'packages/runtime-brush/wasm');
    }
    if (!fs.existsSync(path.join(resolvedWasmDir, 'brush.wasm'))) {
      throw new Error(`Missing brush.wasm in ${resolvedWasmDir}`);
    }
  }

  const buildDir = path.join(workDir, 'build');
  fs.mkdirSync(buildDir, { recursive: true });
  const exePath = path.join(buildDir, process.platform === 'win32' ? 'c_smoke.exe' : 'c_smoke');

  if (process.platform === 'win32') {
    const dllSrc = path.join(libDir, 'nanocell_ffi.dll');
    const importLib = path.join(libDir, 'nanocell_ffi.dll.lib');
    if (!fs.existsSync(dllSrc)) {
      throw new Error(`Missing nanocell_ffi.dll in ${libDir}`);
    }
    fs.copyFileSync(dllSrc, path.join(buildDir, 'nanocell_ffi.dll'));

    if (commandExists('cl') && fs.existsSync(importLib)) {
      console.log('[test-ffi-smoke] compiling c_smoke.c with MSVC cl');
      runCommand(
        'cl',
        ['/nologo', '/std:c11', '/W4', '/WX', `/I${includeDir}`, smokeSrc, importLib, `/Fe:${exePath}`],
        { cwd: buildDir }
      );
    } else if (commandExists('clang') && fs.existsSync(importLib)) {
      console.log('[test-ffi-smoke] compiling c_smoke.c with clang');
      runCommand(
        'clang',
        ['-std=c11', '-Wall', '-Wextra', '-Werror', `-I${includeDir}`, smokeSrc, importLib, '-o', exePath],
        { cwd: buildDir }
      );
    } else if (commandExists('gcc')) {
      console.log('[test-ffi-smoke] compiling c_smoke.c with gcc');
      runCommand(
        'gcc',
        ['-std=c11', '-Wall', '-Wextra', '-Werror', `-I${includeDir}`, smokeSrc, dllSrc, '-o', exePath],
        { cwd: buildDir }
      );
    } else {
      throw new Error('No C compiler found on Windows (tried cl, clang, gcc).');
    }
  } else {
    const compiler = commandExists('cc') ? 'cc' : commandExists('clang') ? 'clang' : 'gcc';
    console.log(`[test-ffi-smoke] compiling c_smoke.c with ${compiler}`);
    runCommand(
      compiler,
      [
        '-std=c11',
        '-Wall',
        '-Wextra',
        '-Werror',
        `-I${includeDir}`,
        smokeSrc,
        `-L${libDir}`,
        '-lnanocell_ffi',
        `-Wl,-rpath,${libDir}`,
        '-o',
        exePath,
      ],
      { cwd: buildDir }
    );
  }

  const aotCacheDir = path.join(workDir, 'aot-cache');
  const runArgs = resolvedWasmDir ? [resolvedWasmDir, aotCacheDir] : [];
  console.log(`[test-ffi-smoke] running ${path.basename(exePath)}`);
  runCommand(exePath, runArgs, { cwd: buildDir });
} finally {
  fs.rmSync(workDir, { recursive: true, force: true });
}
