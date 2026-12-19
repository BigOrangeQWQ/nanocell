#!/usr/bin/env node
/**
 * Build and package `crates/nanocell-ffi` as a standalone C-ABI SDK bundle for
 * non-Node.js hosts (C#, C/C++, Go, Python, Java, etc.).
 *
 * Usage:
 *   node scripts/build-ffi.mjs                                  # host target, release
 *   node scripts/build-ffi.mjs --debug                          # host target, debug
 *   node scripts/build-ffi.mjs --target x86_64-unknown-linux-gnu --archive
 *   node scripts/build-ffi.mjs --target x86_64-pc-windows-msvc --stage-only --archive
 *   node scripts/build-ffi.mjs --version 0.2.3 --out-dir dist/ffi --archive
 *   node scripts/build-ffi.mjs --target x86_64-unknown-linux-gnu --glibc 2.28 --archive
 */

import { spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

const TARGET_MAP = {
  'aarch64-apple-darwin': {
    platformTag: 'darwin-arm64',
    os: 'darwin',
    arch: 'arm64',
    libName: 'libnanocell_ffi.dylib',
    importLibName: null,
    symbolsName: null,
    archiveExt: 'tar.gz',
  },
  'x86_64-apple-darwin': {
    platformTag: 'darwin-x64',
    os: 'darwin',
    arch: 'x64',
    libName: 'libnanocell_ffi.dylib',
    importLibName: null,
    symbolsName: null,
    archiveExt: 'tar.gz',
  },
  'x86_64-unknown-linux-gnu': {
    platformTag: 'linux-x64-gnu',
    os: 'linux',
    arch: 'x64',
    libName: 'libnanocell_ffi.so',
    importLibName: null,
    symbolsName: null,
    archiveExt: 'tar.gz',
  },
  'aarch64-unknown-linux-gnu': {
    platformTag: 'linux-arm64-gnu',
    os: 'linux',
    arch: 'arm64',
    libName: 'libnanocell_ffi.so',
    importLibName: null,
    symbolsName: null,
    archiveExt: 'tar.gz',
  },
  'x86_64-pc-windows-msvc': {
    platformTag: 'win32-x64-msvc',
    os: 'win32',
    arch: 'x64',
    libName: 'nanocell_ffi.dll',
    importLibName: 'nanocell_ffi.dll.lib',
    symbolsName: 'nanocell_ffi.pdb',
    archiveExt: 'zip',
  },
  'aarch64-pc-windows-msvc': {
    platformTag: 'win32-arm64-msvc',
    os: 'win32',
    arch: 'arm64',
    libName: 'nanocell_ffi.dll',
    importLibName: 'nanocell_ffi.dll.lib',
    symbolsName: 'nanocell_ffi.pdb',
    archiveExt: 'zip',
  },
};

function detectHostTarget() {
  if (process.platform === 'darwin' && process.arch === 'arm64') {
    return 'aarch64-apple-darwin';
  }
  if (process.platform === 'darwin' && process.arch === 'x64') {
    return 'x86_64-apple-darwin';
  }
  if (process.platform === 'linux' && process.arch === 'x64') {
    return 'x86_64-unknown-linux-gnu';
  }
  if (process.platform === 'linux' && process.arch === 'arm64') {
    return 'aarch64-unknown-linux-gnu';
  }
  if (process.platform === 'win32' && process.arch === 'x64') {
    return 'x86_64-pc-windows-msvc';
  }
  if (process.platform === 'win32' && process.arch === 'arm64') {
    return 'aarch64-pc-windows-msvc';
  }
  throw new Error(
    `Unsupported host platform ${process.platform}-${process.arch}. Pass --target explicitly.`
  );
}

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function runCommand(cmd, args, cwd = repoRoot) {
  const res = spawnSync(cmd, args, { cwd, stdio: 'inherit' });
  if (res.error) {
    throw new Error(`Failed to execute '${cmd}': ${res.error.message}`);
  }
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

function readGitSha() {
  const res = spawnSync('git', ['rev-parse', 'HEAD'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  return res.status === 0 ? res.stdout.trim() : null;
}

function readMetadataFromRepo() {
  const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
  const rootCargo = fs.readFileSync(path.join(repoRoot, 'Cargo.toml'), 'utf8');
  const ffiLibRs = fs.readFileSync(path.join(repoRoot, 'crates/nanocell-ffi/src/lib.rs'), 'utf8');
  const aotRs = fs.readFileSync(path.join(repoRoot, 'crates/nanocell-engine/src/aot.rs'), 'utf8');

  const crateVersionMatch = rootCargo.match(/\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"/m);
  const wasmtimeMatch = rootCargo.match(/^wasmtime\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/m);
  const abiMatch = ffiLibRs.match(/pub const NANOCELL_FFI_ABI_VERSION:\s*u32\s*=\s*(\d+)\s*;/);
  const engineTagMatch = aotRs.match(/pub const ENGINE_CONFIG_TAG:\s*&str\s*=\s*"([^"]+)"\s*;/);

  return {
    packageVersion: String(rootPkg.version),
    crateVersion: crateVersionMatch ? crateVersionMatch[1] : null,
    wasmtimeVersion: wasmtimeMatch ? wasmtimeMatch[1] : null,
    abiVersion: abiMatch ? Number(abiMatch[1]) : null,
    engineConfigTag: engineTagMatch ? engineTagMatch[1] : null,
  };
}

function createPkgConfig({ version, os }) {
  const libsPrivate =
    os === 'linux'
      ? ' -ldl -lpthread -lm'
      : os === 'darwin'
        ? ' -framework Security -framework CoreFoundation'
        : '';
  return [
    'prefix=${pcfiledir}/../..',
    'exec_prefix=${prefix}',
    'libdir=${exec_prefix}/lib',
    'includedir=${prefix}/include',
    '',
    'Name: nanocell-ffi',
    'Description: Panic-safe C-ABI dynamic library for the pure-Rust Nanocell sandbox runtime',
    `Version: ${version}`,
    'Libs: -L${libdir} -lnanocell_ffi',
    `Libs.private:${libsPrivate}`,
    'Cflags: -I${includedir}',
    '',
  ].join('\n');
}

function collectFilesRecursive(baseDir, currentDir = baseDir) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  const results = [];
  for (const entry of entries) {
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFilesRecursive(baseDir, full));
    } else if (entry.isFile()) {
      results.push({
        path: path.relative(baseDir, full).split(path.sep).join('/'),
        size: fs.statSync(full).size,
        sha256: sha256File(full),
      });
    }
  }
  return results;
}

function createArchive({ archivePath, parentDir, entryName, format }) {
  fs.rmSync(archivePath, { force: true });
  if (format === 'tar.gz') {
    runCommand('tar', ['-czf', archivePath, '-C', parentDir, entryName]);
    return;
  }
  if (format === 'zip') {
    // Prefer bsdtar `-a` (bundled on Windows 10/11 and macOS) and fall back to zip / PowerShell.
    const bsdtar = spawnSync('tar', ['-a', '-cf', archivePath, '-C', parentDir, entryName], {
      cwd: repoRoot,
      stdio: 'pipe',
    });
    if (bsdtar.status === 0 && fs.existsSync(archivePath)) {
      return;
    }
    if (process.platform === 'win32') {
      const src = path.join(parentDir, entryName);
      runCommand('pwsh', [
        '-NoProfile',
        '-Command',
        `Compress-Archive -Path '${src.replace(/'/g, "''")}' -DestinationPath '${archivePath.replace(/'/g, "''")}' -Force`,
      ]);
      return;
    }
    runCommand('zip', ['-r', '-q', archivePath, entryName], parentDir);
    return;
  }
  throw new Error(`Unsupported archive format: ${format}`);
}

const argv = process.argv.slice(2);
let rustTarget = null;
let explicitTargetFlag = false;
let isDebug = false;
let stageOnly = false;
let shouldArchive = false;
let versionOverride = null;
let outDirArg = path.join(repoRoot, 'dist', 'ffi');
let glibcVersion = null;

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--target' && i + 1 < argv.length) {
    rustTarget = argv[++i];
    explicitTargetFlag = true;
  } else if (arg === '--version' && i + 1 < argv.length) {
    versionOverride = argv[++i].replace(/^v/, '');
  } else if (arg === '--out-dir' && i + 1 < argv.length) {
    outDirArg = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--glibc' && i + 1 < argv.length) {
    glibcVersion = argv[++i];
  } else if (arg === '--debug') {
    isDebug = true;
  } else if (arg === '--stage-only') {
    stageOnly = true;
  } else if (arg === '--archive') {
    shouldArchive = true;
  } else if (arg === '--help' || arg === '-h') {
    console.log(
      'Usage: node scripts/build-ffi.mjs [--target <triple>] [--version <semver>] [--out-dir <dir>] [--glibc <ver>] [--debug] [--stage-only] [--archive]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

const hostTarget = detectHostTarget();
const effectiveTarget = rustTarget ?? hostTarget;
const info = TARGET_MAP[effectiveTarget];
if (!info) {
  throw new Error(
    `Unsupported target '${effectiveTarget}'. Supported targets: ${Object.keys(TARGET_MAP).join(', ')}`
  );
}

const meta = readMetadataFromRepo();
const releaseVersion = versionOverride ?? meta.packageVersion;
const profile = isDebug ? 'debug' : 'release';
const useZigbuild = Boolean(glibcVersion);
const useTargetSubdir = useZigbuild || (explicitTargetFlag && effectiveTarget !== hostTarget);

if (!stageOnly) {
  const cargoSubcmd = useZigbuild ? 'zigbuild' : 'build';
  const cargoArgs = [cargoSubcmd, '-p', 'nanocell-ffi'];
  if (!isDebug) {
    cargoArgs.push('--release');
  }
  if (useZigbuild) {
    cargoArgs.push('--target', `${effectiveTarget}.${glibcVersion}`);
  } else if (useTargetSubdir) {
    cargoArgs.push('--target', effectiveTarget);
  }
  console.log(`[nanocell-ffi] cargo ${cargoArgs.join(' ')}`);
  runCommand('cargo', cargoArgs);
}

const artifactDir = useTargetSubdir
  ? path.join(repoRoot, 'target', effectiveTarget, profile)
  : path.join(repoRoot, 'target', profile);

const builtLib = path.join(artifactDir, info.libName);
if (!fs.existsSync(builtLib)) {
  throw new Error(`Built FFI library not found at ${builtLib}`);
}

const bundleName = `nanocell-ffi-${releaseVersion}-${info.platformTag}`;
const bundleDir = path.join(outDirArg, bundleName);
const libDir = path.join(bundleDir, 'lib');
const pkgConfigDir = path.join(libDir, 'pkgconfig');
const includeDir = path.join(bundleDir, 'include');

fs.rmSync(bundleDir, { recursive: true, force: true });
fs.mkdirSync(pkgConfigDir, { recursive: true });
fs.mkdirSync(includeDir, { recursive: true });

const stagedLib = path.join(libDir, info.libName);
fs.copyFileSync(builtLib, stagedLib);

// Normalize macOS dylib install_name so downstream loaders can resolve via @rpath.
if (info.os === 'darwin' && process.platform === 'darwin') {
  runCommand('install_name_tool', ['-id', `@rpath/${info.libName}`, stagedLib]);
}

if (info.importLibName) {
  const builtImportLib = path.join(artifactDir, info.importLibName);
  if (fs.existsSync(builtImportLib)) {
    fs.copyFileSync(builtImportLib, path.join(libDir, info.importLibName));
  }
}

fs.copyFileSync(
  path.join(repoRoot, 'crates/nanocell-ffi/include/nanocell_ffi.h'),
  path.join(includeDir, 'nanocell_ffi.h')
);
fs.copyFileSync(path.join(repoRoot, 'LICENSE'), path.join(bundleDir, 'LICENSE'));
fs.copyFileSync(
  path.join(repoRoot, 'THIRD_PARTY_NOTICES.md'),
  path.join(bundleDir, 'THIRD_PARTY_NOTICES.md')
);
fs.writeFileSync(
  path.join(pkgConfigDir, 'nanocell-ffi.pc'),
  createPkgConfig({ version: releaseVersion, os: info.os }),
  'utf8'
);

const stagedFiles = collectFilesRecursive(bundleDir);
const manifest = {
  schemaVersion: 1,
  package: 'nanocell-ffi',
  version: releaseVersion,
  crateVersion: meta.crateVersion,
  abiVersion: meta.abiVersion,
  target: effectiveTarget,
  platformTag: info.platformTag,
  profile,
  glibcBaseline: glibcVersion ?? null,
  wasmtimeVersion: meta.wasmtimeVersion,
  engineConfigTag: meta.engineConfigTag,
  gitSha: readGitSha(),
  files: stagedFiles,
};
fs.writeFileSync(
  path.join(bundleDir, 'manifest.json'),
  JSON.stringify(manifest, null, 2) + '\n',
  'utf8'
);

const libSizeMb = (fs.statSync(stagedLib).size / (1024 * 1024)).toFixed(2);
console.log(`[nanocell-ffi] staged ${bundleName} (${info.libName}: ${libSizeMb} MB):`);
console.log(`  - ${path.relative(repoRoot, bundleDir)}`);

if (shouldArchive) {
  const archivePath = path.join(outDirArg, `${bundleName}.${info.archiveExt}`);
  createArchive({
    archivePath,
    parentDir: outDirArg,
    entryName: bundleName,
    format: info.archiveExt,
  });
  const archiveSizeMb = (fs.statSync(archivePath).size / (1024 * 1024)).toFixed(2);
  console.log(`  - ${path.relative(repoRoot, archivePath)} (${archiveSizeMb} MB)`);

  // Keep large Windows PDB symbols in a separate optional archive so runtime downloads stay lean.
  if (info.symbolsName) {
    const builtSymbols = path.join(artifactDir, info.symbolsName);
    if (fs.existsSync(builtSymbols)) {
      const symArchivePath = path.join(outDirArg, `${bundleName}-symbols.zip`);
      createArchive({
        archivePath: symArchivePath,
        parentDir: artifactDir,
        entryName: info.symbolsName,
        format: 'zip',
      });
      const symSizeMb = (fs.statSync(symArchivePath).size / (1024 * 1024)).toFixed(2);
      console.log(`  - ${path.relative(repoRoot, symArchivePath)} (${symSizeMb} MB)`);
    }
  }
}
