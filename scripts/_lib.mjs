/**
 * Shared helpers for Nanocell build, packaging, checksum, and smoke-test scripts.
 */

import { spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const repoRoot = path.resolve(__dirname, '..');

const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);

export const TARGET_MAP = {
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

export function detectHostTarget() {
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

export function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

/**
 * Execute a subprocess synchronously, throwing an Error with `.exitCode` on non-zero exit
 * so callers' `try { ... } finally { ... }` cleanup blocks always run.
 */
export function runCommand(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { cwd: repoRoot, stdio: 'inherit', ...opts });
  if (res.error) {
    throw new Error(`Failed to execute '${cmd}': ${res.error.message}`);
  }
  if (res.status !== 0) {
    const err = new Error(`Command '${cmd}' exited with code ${res.status ?? 1}`);
    err.exitCode = res.status ?? 1;
    throw err;
  }
}

export function commandExists(cmd) {
  const probe = spawnSync(cmd, ['--version'], { stdio: 'pipe' });
  if (!probe.error) {
    return true;
  }
  // MSVC `cl` exits non-zero on `--version` but spawns without ENOENT when present.
  return probe.error.code !== 'ENOENT';
}

export function readGitSha() {
  const res = spawnSync('git', ['rev-parse', 'HEAD'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  return res.status === 0 ? res.stdout.trim() : null;
}

let cachedTarBin = null;
function resolveTarBin() {
  if (cachedTarBin !== null) {
    return cachedTarBin;
  }
  // On Windows under Git Bash / MSYS2, bare `tar` resolves to GNU tar which treats
  // drive-letter paths (`C:\...`) as remote `host:path` specs. Prefer Windows' native
  // BSD `tar.exe` when present.
  if (process.platform === 'win32') {
    const systemRoot = process.env.SystemRoot || 'C:\\Windows';
    const sysTar = path.join(systemRoot, 'System32', 'tar.exe');
    if (fs.existsSync(sysTar)) {
      cachedTarBin = sysTar;
      return cachedTarBin;
    }
  }
  cachedTarBin = 'tar';
  return cachedTarBin;
}

let cachedIsBsdtar = null;
function isBsdtar() {
  if (cachedIsBsdtar !== null) {
    return cachedIsBsdtar;
  }
  const probe = spawnSync(resolveTarBin(), ['--version'], { encoding: 'utf8', stdio: 'pipe' });
  cachedIsBsdtar = probe.status === 0 && /bsdtar/i.test(`${probe.stdout}${probe.stderr}`);
  return cachedIsBsdtar;
}

function resolveWindowsShell() {
  return commandExists('pwsh') ? 'pwsh' : 'powershell';
}

export function assertZipMagic(filePath) {
  const fd = fs.openSync(filePath, 'r');
  try {
    const header = Buffer.alloc(4);
    const bytesRead = fs.readSync(fd, header, 0, 4, 0);
    if (bytesRead < 4 || !header.equals(ZIP_MAGIC)) {
      throw new Error(`Archive is not a valid ZIP file (bad magic header): ${filePath}`);
    }
  } finally {
    fs.closeSync(fd);
  }
}

export function createArchive({ archivePath, parentDir, entryName, format }) {
  fs.rmSync(archivePath, { force: true });
  if (format === 'tar.gz') {
    runCommand(resolveTarBin(), ['-czf', archivePath, '-C', parentDir, entryName]);
    return;
  }
  if (format === 'zip') {
    // Only invoke `tar -a` when `tar` is genuinely bsdtar: GNU tar silently writes an
    // uncompressed POSIX tar archive with exit code 0 for `.zip` outputs.
    if (isBsdtar()) {
      const bsdtar = spawnSync(
        resolveTarBin(),
        ['-a', '-cf', archivePath, '-C', parentDir, entryName],
        {
          cwd: repoRoot,
          stdio: 'pipe',
        }
      );
      if (bsdtar.status === 0 && fs.existsSync(archivePath)) {
        assertZipMagic(archivePath);
        return;
      }
      fs.rmSync(archivePath, { force: true });
    }
    if (process.platform === 'win32') {
      const src = path.join(parentDir, entryName);
      runCommand(resolveWindowsShell(), [
        '-NoProfile',
        '-Command',
        `Compress-Archive -Path '${src.replace(/'/g, "''")}' -DestinationPath '${archivePath.replace(/'/g, "''")}' -Force`,
      ]);
      assertZipMagic(archivePath);
      return;
    }
    runCommand('zip', ['-r', '-q', archivePath, entryName], { cwd: parentDir });
    assertZipMagic(archivePath);
    return;
  }
  throw new Error(`Unsupported archive format: ${format}`);
}

export function extractArchive(archivePath, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  if (archivePath.endsWith('.tar.gz') || archivePath.endsWith('.tgz')) {
    runCommand(resolveTarBin(), ['-xzf', archivePath, '-C', destDir]);
  } else if (archivePath.endsWith('.zip')) {
    assertZipMagic(archivePath);
    if (isBsdtar()) {
      runCommand(resolveTarBin(), ['-xf', archivePath, '-C', destDir]);
    } else if (process.platform === 'win32') {
      runCommand(resolveWindowsShell(), [
        '-NoProfile',
        '-Command',
        `Expand-Archive -Path '${archivePath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`,
      ]);
    } else {
      runCommand('unzip', ['-q', archivePath, '-d', destDir]);
    }
  } else {
    throw new Error(`Unsupported archive extension: ${archivePath}`);
  }
  const entries = fs.readdirSync(destDir, { withFileTypes: true }).filter((e) => e.isDirectory());
  if (entries.length !== 1) {
    throw new Error(
      `Expected single top-level directory in ${archivePath}, found ${entries.length}`
    );
  }
  return path.join(destDir, entries[0].name);
}
