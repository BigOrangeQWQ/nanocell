#!/usr/bin/env node
/**
 * Validate and package the platform-independent L2 WASI 0.3 `.wasm` toolbox
 * for distribution to all host languages (Node.js, C#, C/C++, Go, Python, Rust).
 *
 * Usage:
 *   node scripts/package-toolbox.mjs --verify-only
 *   node scripts/package-toolbox.mjs
 *   node scripts/package-toolbox.mjs --version 0.2.3 --out-dir dist/toolbox
 *   node scripts/package-toolbox.mjs --override-dir dist/l2-overrides --version l2-dev
 */

import { spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);

const REQUIRED_COMPONENTS = [
  { file: 'brush.wasm', source: 'external-fork', commands: ['sh', 'bash', 'brush'] },
  { file: 'coreutils.wasm', source: 'upstream-prebuilt', commands: ['coreutils (78 GNU utilities)'] },
  { file: 'rg.wasm', source: 'upstream-prebuilt', commands: ['rg', 'grep'] },
  { file: 'sed.wasm', source: 'upstream-prebuilt', commands: ['sed'] },
  { file: 'diffutils.wasm', source: 'upstream-prebuilt', commands: ['diff', 'cmp'] },
  { file: 'awk-rs.wasm', source: 'upstream-prebuilt', commands: ['awk'] },
  { file: 'jaq.wasm', source: 'in-repo', commands: ['jq', 'jaq'] },
  { file: 'find.wasm', source: 'in-repo', commands: ['find'] },
  { file: 'tar.wasm', source: 'in-repo', commands: ['tar'] },
  { file: 'strings.wasm', source: 'in-repo', commands: ['strings'] },
  { file: 'monty.wasm', source: 'in-repo', commands: ['python3', 'python'] },
  { file: 'curl.wasm', source: 'in-repo', commands: ['curl'] },
  { file: 'git.wasm', source: 'in-repo', commands: ['git'] },
];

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

function assertToolboxListSyncedWithCode() {
  const expectedFiles = new Set(REQUIRED_COMPONENTS.map((c) => c.file));

  // Cross-check TypeScript toolbox list (`DEFAULT_TOOLBOX_WASM_FILES`).
  const toolboxTs = fs.readFileSync(
    path.join(repoRoot, 'packages/runtime-brush/src/toolbox.ts'),
    'utf8'
  );
  const tsBlockMatch = toolboxTs.match(
    /DEFAULT_TOOLBOX_WASM_FILES\s*=\s*\[([\s\S]*?)\]\s*as const/
  );
  if (!tsBlockMatch) {
    throw new Error('Could not locate DEFAULT_TOOLBOX_WASM_FILES in packages/runtime-brush/src/toolbox.ts');
  }
  const tsFiles = new Set(
    [...tsBlockMatch[1].matchAll(/'([^']+\.wasm)'/g)].map((m) => m[1])
  );

  // Cross-check Rust registry (`crates/nanocell-engine/src/registry.rs`) + `brush.wasm` (`engine.rs`).
  const registryRs = fs.readFileSync(
    path.join(repoRoot, 'crates/nanocell-engine/src/registry.rs'),
    'utf8'
  );
  const engineRs = fs.readFileSync(
    path.join(repoRoot, 'crates/nanocell-engine/src/engine.rs'),
    'utf8'
  );
  const rustFiles = new Set([
    ...[...registryRs.matchAll(/wasm_dir\.join\("([^"]+\.wasm)"\)/g)].map((m) => m[1]),
    ...[...engineRs.matchAll(/wasm_dir\.join\("([^"]+\.wasm)"\)/g)].map((m) => m[1]),
  ]);

  const diffs = [];
  for (const f of expectedFiles) {
    if (!tsFiles.has(f)) {
      diffs.push(`'${f}' is in package-toolbox.mjs but missing from toolbox.ts`);
    }
    if (!rustFiles.has(f)) {
      diffs.push(`'${f}' is in package-toolbox.mjs but missing from nanocell-engine`);
    }
  }
  for (const f of tsFiles) {
    if (!expectedFiles.has(f)) {
      diffs.push(`'${f}' is in toolbox.ts but missing from package-toolbox.mjs`);
    }
  }
  for (const f of rustFiles) {
    if (!expectedFiles.has(f)) {
      diffs.push(`'${f}' is in nanocell-engine but missing from package-toolbox.mjs`);
    }
  }
  if (diffs.length > 0) {
    throw new Error(`L2 toolbox component list drift detected:\n  - ${diffs.join('\n  - ')}`);
  }
}

function validateWasmBinary(filePath) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Missing required L2 wasm component: ${filePath}`);
  }
  const stat = fs.statSync(filePath);
  if (!stat.isFile() || stat.size < 8) {
    throw new Error(`Invalid or empty wasm component (${stat.size} bytes): ${filePath}`);
  }
  const fd = fs.openSync(filePath, 'r');
  try {
    const magic = Buffer.alloc(4);
    fs.readSync(fd, magic, 0, 4, 0);
    if (!magic.equals(WASM_MAGIC)) {
      throw new Error(`File does not have a valid WebAssembly magic header: ${filePath}`);
    }
  } finally {
    fs.closeSync(fd);
  }
  return stat.size;
}

function createArchive({ archivePath, parentDir, entryName, format }) {
  fs.rmSync(archivePath, { force: true });
  if (format === 'tar.gz') {
    runCommand('tar', ['-czf', archivePath, '-C', parentDir, entryName]);
    return;
  }
  if (format === 'zip') {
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
let verifyOnly = false;
let versionOverride = null;
let wasmDir = path.join(repoRoot, 'packages/runtime-brush/wasm');
let overrideDir = null;
let outDir = path.join(repoRoot, 'dist/toolbox');

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--verify-only') {
    verifyOnly = true;
  } else if (arg === '--version' && i + 1 < argv.length) {
    versionOverride = argv[++i].replace(/^v/, '');
  } else if (arg === '--wasm-dir' && i + 1 < argv.length) {
    wasmDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--override-dir' && i + 1 < argv.length) {
    overrideDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--out-dir' && i + 1 < argv.length) {
    outDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--help' || arg === '-h') {
    console.log(
      'Usage: node scripts/package-toolbox.mjs [--verify-only] [--version <semver>] [--wasm-dir <dir>] [--override-dir <dir>] [--out-dir <dir>]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

assertToolboxListSyncedWithCode();

const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
const rootCargo = fs.readFileSync(path.join(repoRoot, 'Cargo.toml'), 'utf8');
const aotRs = fs.readFileSync(path.join(repoRoot, 'crates/nanocell-engine/src/aot.rs'), 'utf8');

const releaseVersion = versionOverride ?? String(rootPkg.version);
const wasmtimeMatch = rootCargo.match(/^wasmtime\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/m);
const engineTagMatch = aotRs.match(/pub const ENGINE_CONFIG_TAG:\s*&str\s*=\s*"([^"]+)"\s*;/);

const resolvedComponents = [];
let totalBytes = 0;

for (const spec of REQUIRED_COMPONENTS) {
  const overridePath = overrideDir ? path.join(overrideDir, spec.file) : null;
  const useOverride = Boolean(overridePath && fs.existsSync(overridePath));
  const resolvedPath = useOverride ? overridePath : path.join(wasmDir, spec.file);
  const size = validateWasmBinary(resolvedPath);
  totalBytes += size;
  resolvedComponents.push({
    file: spec.file,
    source: spec.source,
    overridden: useOverride,
    resolvedPath,
    size,
    sha256: sha256File(resolvedPath),
    commands: spec.commands,
  });
}

if (verifyOnly) {
  const totalMb = (totalBytes / (1024 * 1024)).toFixed(2);
  console.log(
    `[package-toolbox] OK: verified ${resolvedComponents.length} WASI 0.3 components (${totalMb} MB) in sync with TS and Rust registries.`
  );
  process.exit(0);
}

const bundleName = `nanocell-l2-toolbox-${releaseVersion}`;
const bundleDir = path.join(outDir, bundleName);
const bundleWasmDir = path.join(bundleDir, 'wasm');

fs.rmSync(bundleDir, { recursive: true, force: true });
fs.mkdirSync(bundleWasmDir, { recursive: true });

for (const comp of resolvedComponents) {
  fs.copyFileSync(comp.resolvedPath, path.join(bundleWasmDir, comp.file));
}

fs.copyFileSync(path.join(repoRoot, 'LICENSE'), path.join(bundleDir, 'LICENSE'));
fs.copyFileSync(
  path.join(repoRoot, 'THIRD_PARTY_NOTICES.md'),
  path.join(bundleDir, 'THIRD_PARTY_NOTICES.md')
);

const manifest = {
  schemaVersion: 1,
  package: 'nanocell-l2-toolbox',
  version: releaseVersion,
  wasmTarget: 'wasm32-wasip3',
  wasmtimeVersion: wasmtimeMatch ? wasmtimeMatch[1] : null,
  engineConfigTag: engineTagMatch ? engineTagMatch[1] : null,
  gitSha: readGitSha(),
  totalBytes,
  components: resolvedComponents.map((comp) => ({
    file: `wasm/${comp.file}`,
    name: comp.file,
    source: comp.source,
    rebuilt: comp.overridden,
    size: comp.size,
    sha256: comp.sha256,
    commands: comp.commands,
  })),
};

const manifestJson = JSON.stringify(manifest, null, 2) + '\n';
fs.writeFileSync(path.join(bundleDir, 'toolbox-manifest.json'), manifestJson, 'utf8');
fs.writeFileSync(path.join(outDir, 'toolbox-manifest.json'), manifestJson, 'utf8');

const tarGzPath = path.join(outDir, `${bundleName}.tar.gz`);
const zipPath = path.join(outDir, `${bundleName}.zip`);

createArchive({
  archivePath: tarGzPath,
  parentDir: outDir,
  entryName: bundleName,
  format: 'tar.gz',
});
createArchive({
  archivePath: zipPath,
  parentDir: outDir,
  entryName: bundleName,
  format: 'zip',
});

console.log(`[package-toolbox] packaged ${bundleName} (${resolvedComponents.length} components):`);
console.log(
  `  - ${path.relative(repoRoot, tarGzPath)} (${(fs.statSync(tarGzPath).size / (1024 * 1024)).toFixed(2)} MB)`
);
console.log(
  `  - ${path.relative(repoRoot, zipPath)} (${(fs.statSync(zipPath).size / (1024 * 1024)).toFixed(2)} MB)`
);
console.log(`  - ${path.relative(repoRoot, path.join(outDir, 'toolbox-manifest.json'))}`);
