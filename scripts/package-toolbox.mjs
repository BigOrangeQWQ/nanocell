#!/usr/bin/env node
/**
 * Validate and package the platform-independent WASI 0.3 `.wasm` toolbox
 * for distribution to all host languages (Node.js, C#, C/C++, Go, Python, Rust).
 *
 * Usage:
 *   node scripts/package-toolbox.mjs --verify-only
 *   node scripts/package-toolbox.mjs
 *   node scripts/package-toolbox.mjs --version 0.3.0 --out-dir dist/toolbox
 *   node scripts/package-toolbox.mjs --override-dir dist/toolbox-overrides --version toolbox-dev
 *   node scripts/package-toolbox.mjs --version latest --include-optional --no-zip --out-dir dist/toolbox-rolling
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { createArchive, readGitSha, repoRoot, sha256File } from './_lib.mjs';

const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);

const OPTIONAL_SUITES = [
  {
    id: 'office',
    archivePrefix: 'nanocell-toolbox-office',
    defaultWasmDir: path.join(repoRoot, 'packages/toolbox-office/wasm'),
    files: [
      'chart.wasm',
      'diagram.wasm',
      'docx.wasm',
      'email.wasm',
      'excel.wasm',
      'ical.wasm',
      'image.wasm',
      'office.wasm',
      'pdf.wasm',
      'pptx.wasm',
      'render.wasm',
    ],
  },
  {
    id: 'typst',
    archivePrefix: 'nanocell-toolbox-typst',
    defaultWasmDir: path.join(repoRoot, 'packages/toolbox-typst/wasm'),
    files: ['typst.wasm'],
  },
];

const REQUIRED_COMPONENTS = [
  { file: 'brush.wasm', source: 'external-fork', commands: ['sh', 'bash', 'brush'] },
  { file: 'coreutils.wasm', source: 'upstream-prebuilt', commands: ['coreutils (78 GNU utilities)'] },
  { file: 'rg.wasm', source: 'upstream-prebuilt', commands: ['rg'] },
  { file: 'sed.wasm', source: 'upstream-prebuilt', commands: ['sed'] },
  { file: 'diffutils.wasm', source: 'upstream-prebuilt', commands: ['diff', 'cmp'] },
  { file: 'awk-rs.wasm', source: 'upstream-prebuilt', commands: ['awk'] },
  { file: 'jaq.wasm', source: 'in-repo', commands: ['jq', 'jaq', 'yq', 'tomlq', 'xq'] },
  { file: 'find.wasm', source: 'in-repo', commands: ['find'] },
  {
    file: 'archive.wasm',
    source: 'in-repo',
    commands: [
      'tar',
      'zip',
      'unzip',
      'gzip',
      'gunzip',
      'zcat',
      '7z',
      '7za',
      'zstd',
      'unzstd',
      'zstdcat',
      'xz',
      'unxz',
      'xzcat',
      'bzip2',
      'bunzip2',
      'bzcat',
      'ouch',
      'unar',
      'lsar',
    ],
  },
  { file: 'bc.wasm', source: 'in-repo', commands: ['bc'] },
  { file: 'strings.wasm', source: 'in-repo', commands: ['strings'] },
  { file: 'curl.wasm', source: 'in-repo', commands: ['curl'] },
  { file: 'git.wasm', source: 'in-repo', commands: ['git'] },
  { file: 'wget.wasm', source: 'in-repo', commands: ['wget'] },
  { file: 'xh.wasm', source: 'in-repo', commands: ['xh', 'http', 'https'] },
];

function assertToolboxListSyncedWithCode() {
  const expectedFiles = new Set(REQUIRED_COMPONENTS.map((c) => c.file));

  const registryRs = fs.readFileSync(
    path.join(repoRoot, 'crates/nanocell-engine/src/registry.rs'),
    'utf8'
  );
  const engineRs = fs.readFileSync(
    path.join(repoRoot, 'crates/nanocell-engine/src/engine.rs'),
    'utf8'
  );
  const constBlockMatch = registryRs.match(
    /DEFAULT_TOOLBOX_WASM_FILES:\s*&\[&str\]\s*=\s*&\[([\s\S]*?)\];/
  );
  if (!constBlockMatch) {
    throw new Error(
      'Could not locate DEFAULT_TOOLBOX_WASM_FILES in crates/nanocell-engine/src/registry.rs'
    );
  }
  const constFiles = new Set(
    [...constBlockMatch[1].matchAll(/"([^"]+\.wasm)"/g)].map((m) => m[1])
  );
  const specsBlockMatch = registryRs.match(
    /TOOLBOX_SPECS:\s*&\[ToolboxSpec\]\s*=\s*&\[([\s\S]*?)\n\];/
  );
  if (!specsBlockMatch) {
    throw new Error(
      'Could not locate TOOLBOX_SPECS in crates/nanocell-engine/src/registry.rs'
    );
  }
  const rustFiles = new Set([
    ...[...specsBlockMatch[1].matchAll(/file:\s*"([^"]+\.wasm)"/g)].map((m) => m[1]),
    ...[...registryRs.matchAll(/wasm_dir\.join\("([^"]+\.wasm)"\)/g)].map((m) => m[1]),
    ...[...engineRs.matchAll(/wasm_dir\.join\("([^"]+\.wasm)"\)/g)].map((m) => m[1]),
  ]);

  const diffs = [];
  for (const f of expectedFiles) {
    if (!constFiles.has(f)) {
      diffs.push(`'${f}' is in package-toolbox.mjs but missing from DEFAULT_TOOLBOX_WASM_FILES`);
    }
    if (!rustFiles.has(f)) {
      diffs.push(`'${f}' is in package-toolbox.mjs but missing from nanocell-engine`);
    }
  }
  for (const f of constFiles) {
    if (!expectedFiles.has(f)) {
      diffs.push(`'${f}' is in DEFAULT_TOOLBOX_WASM_FILES but missing from package-toolbox.mjs`);
    }
  }
  for (const f of rustFiles) {
    if (!expectedFiles.has(f)) {
      diffs.push(`'${f}' is in nanocell-engine but missing from package-toolbox.mjs`);
    }
  }
  if (diffs.length > 0) {
    throw new Error(`Toolbox component list drift detected:\n  - ${diffs.join('\n  - ')}`);
  }
}

function validateWasmBinary(filePath) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Missing required toolbox wasm component: ${filePath}`);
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

const argv = process.argv.slice(2);
let verifyOnly = false;
let includeOptional = false;
let noZip = false;
let versionOverride = null;
let wasmDir = path.join(repoRoot, 'packages/toolbox/wasm');
let overrideDir = null;
let officeOverrideDir = null;
let typstOverrideDir = null;
let outDir = path.join(repoRoot, 'dist/toolbox');

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--verify-only') {
    verifyOnly = true;
  } else if (arg === '--include-optional') {
    includeOptional = true;
  } else if (arg === '--no-zip') {
    noZip = true;
  } else if (arg === '--version' && i + 1 < argv.length) {
    versionOverride = argv[++i].replace(/^v/, '');
  } else if (arg === '--wasm-dir' && i + 1 < argv.length) {
    wasmDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--override-dir' && i + 1 < argv.length) {
    overrideDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--office-override-dir' && i + 1 < argv.length) {
    officeOverrideDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--typst-override-dir' && i + 1 < argv.length) {
    typstOverrideDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--out-dir' && i + 1 < argv.length) {
    outDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--help' || arg === '-h') {
    console.log(
      'Usage: node scripts/package-toolbox.mjs [--verify-only] [--include-optional] [--no-zip] [--version <semver|latest>] [--wasm-dir <dir>] [--override-dir <dir>] [--office-override-dir <dir>] [--typst-override-dir <dir>] [--out-dir <dir>]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

assertToolboxListSyncedWithCode();

if (overrideDir && !fs.existsSync(overrideDir)) {
  throw new Error(`--override-dir does not exist: ${overrideDir}`);
}

const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
const rootCargo = fs.readFileSync(path.join(repoRoot, 'Cargo.toml'), 'utf8');
const aotRs = fs.readFileSync(path.join(repoRoot, 'crates/nanocell-engine/src/aot.rs'), 'utf8');

const releaseVersion = versionOverride ?? String(rootPkg.version);
const wasmtimeMatch = rootCargo.match(/^wasmtime\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/m);
const engineTagMatch = aotRs.match(/pub const ENGINE_CONFIG_TAG:\s*&str\s*=\s*"([^"]+)"\s*;/);

const resolvedComponents = [];
let totalBytes = 0;
let overrideMatches = 0;

for (const spec of REQUIRED_COMPONENTS) {
  const overridePath = overrideDir ? path.join(overrideDir, spec.file) : null;
  const useOverride = Boolean(overridePath && fs.existsSync(overridePath));
  if (useOverride) {
    overrideMatches++;
  }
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

if (overrideDir && overrideMatches === 0) {
  throw new Error(
    `--override-dir '${overrideDir}' did not contain any recognized toolbox .wasm component.`
  );
}

if (verifyOnly) {
  const totalMb = (totalBytes / (1024 * 1024)).toFixed(2);
  console.log(
    `[package-toolbox] OK: verified ${resolvedComponents.length} WASI 0.3 components (${totalMb} MB) in sync with Rust registries.`
  );
  process.exit(0);
}

const bundleName = `nanocell-toolbox-${releaseVersion}`;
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
  package: 'nanocell-toolbox',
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

const manifestName = 'toolbox-manifest.json';
const manifestJson = JSON.stringify(manifest, null, 2) + '\n';
fs.writeFileSync(path.join(bundleDir, 'toolbox-manifest.json'), manifestJson, 'utf8');
fs.writeFileSync(path.join(outDir, manifestName), manifestJson, 'utf8');

const tarGzPath = path.join(outDir, `${bundleName}.tar.gz`);
const zipPath = path.join(outDir, `${bundleName}.zip`);

createArchive({
  archivePath: tarGzPath,
  parentDir: outDir,
  entryName: bundleName,
  format: 'tar.gz',
});
if (!noZip) {
  createArchive({
    archivePath: zipPath,
    parentDir: outDir,
    entryName: bundleName,
    format: 'zip',
  });
}

console.log(`[package-toolbox] packaged ${bundleName} (${resolvedComponents.length} components):`);
console.log(
  `  - ${path.relative(repoRoot, tarGzPath)} (${(fs.statSync(tarGzPath).size / (1024 * 1024)).toFixed(2)} MB)`
);
if (!noZip) {
  console.log(
    `  - ${path.relative(repoRoot, zipPath)} (${(fs.statSync(zipPath).size / (1024 * 1024)).toFixed(2)} MB)`
  );
}
console.log(`  - ${path.relative(repoRoot, path.join(outDir, manifestName))}`);

if (includeOptional) {
  const overrideDirs = {
    office: officeOverrideDir,
    typst: typstOverrideDir,
  };
  for (const suite of OPTIONAL_SUITES) {
    const suiteOverrideDir = overrideDirs[suite.id];
    const suiteBundleName = `${suite.archivePrefix}-${releaseVersion}`;
    const suiteBundleDir = path.join(outDir, suiteBundleName);
    const suiteWasmDir = path.join(suiteBundleDir, 'wasm');
    fs.rmSync(suiteBundleDir, { recursive: true, force: true });
    fs.mkdirSync(suiteWasmDir, { recursive: true });

    for (const file of suite.files) {
      const overridePath = suiteOverrideDir ? path.join(suiteOverrideDir, file) : null;
      const srcPath =
        overridePath && fs.existsSync(overridePath)
          ? overridePath
          : path.join(suite.defaultWasmDir, file);
      validateWasmBinary(srcPath);
      fs.copyFileSync(srcPath, path.join(suiteWasmDir, file));
    }

    const suiteTarGz = path.join(outDir, `${suiteBundleName}.tar.gz`);
    createArchive({
      archivePath: suiteTarGz,
      parentDir: outDir,
      entryName: suiteBundleName,
      format: 'tar.gz',
    });
    console.log(
      `  - ${path.relative(repoRoot, suiteTarGz)} (${(fs.statSync(suiteTarGz).size / (1024 * 1024)).toFixed(2)} MB, ${suite.files.length} components)`
    );
  }
}
