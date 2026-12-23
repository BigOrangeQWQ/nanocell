#!/usr/bin/env node
/**
 * Synchronize the release version across the root package.json, all workspace
 * packages (including platform native binary packages), and the CLI banner.
 *
 * Usage:
 *   pnpm version:set 0.1.0
 *   node scripts/set-version.mjs v0.1.0
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { syncWasiCrateVersions } from './set-wasi-version.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

const rawArg = process.argv[2];
const skipChangelog = process.argv.includes('--skip-changelog');
if (!rawArg || rawArg.startsWith('-')) {
  console.error('Usage: node scripts/set-version.mjs <semver> [--skip-changelog]');
  process.exit(2);
}

const version = rawArg.startsWith('v') ? rawArg.slice(1) : rawArg;
const versionMatch = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.exec(version);
if (!versionMatch) {
  console.error(`Invalid semver version: ${rawArg}`);
  process.exit(2);
}
const wasiMinorVersion = `${versionMatch[1]}.${versionMatch[2]}.0`;

const packageJsonPaths = [
  'package.json',
  'packages/core/package.json',
  'packages/native/package.json',
  'packages/vfs/package.json',
  'packages/wasi-host/package.json',
  'packages/toolbox/package.json',
  'packages/toolbox-office/package.json',
  'packages/toolbox-typst/package.json',
  'packages/runtime-wasm-os/package.json',
  'packages/native/npm/darwin-arm64/package.json',
  'packages/native/npm/linux-x64-gnu/package.json',
  'packages/native/npm/linux-arm64-gnu/package.json',
  'packages/native/npm/win32-x64-msvc/package.json',
  'harnesses/runtime/package.json',
  'harnesses/dsh/package.json',
  'harnesses/ai-sdk/package.json',
];

for (const rel of packageJsonPaths) {
  const full = path.join(repoRoot, rel);
  const pkg = JSON.parse(fs.readFileSync(full, 'utf8'));
  pkg.version = version;
  fs.writeFileSync(full, JSON.stringify(pkg, null, 2) + '\n');
}

for (const rel of [
  'packages/toolbox-office/nanocell-toolbox.toml',
  'packages/toolbox-typst/nanocell-toolbox.toml',
]) {
  const full = path.join(repoRoot, rel);
  if (fs.existsSync(full)) {
    const src = fs.readFileSync(full, 'utf8');
    const updated = src.replace(/^version\s*=\s*"[^"]+"/m, `version = "${version}"`);
    if (updated !== src) {
      fs.writeFileSync(full, updated, 'utf8');
    }
  }
}

const cliPath = path.join(repoRoot, 'packages/core/src/cli.ts');
const cliSrc = fs.readFileSync(cliPath, 'utf8');
const updatedCli = cliSrc.replace(/const VERSION = '[^']+';/, `const VERSION = '${version}';`);
if (updatedCli !== cliSrc) {
  fs.writeFileSync(cliPath, updatedCli);
}

const cargoTomlPath = path.join(repoRoot, 'Cargo.toml');
const cargoSrc = fs.readFileSync(cargoTomlPath, 'utf8');
const updatedCargo = cargoSrc.replace(
  /(\[workspace\.package\]\r?\n(?:(?!\[)[^\r\n]*\r?\n)*?version\s*=\s*")[^"]+(")/,
  `$1${version}$2`,
);
if (updatedCargo === cargoSrc && !cargoSrc.includes(`version = "${version}"`)) {
  console.error('Failed to update [workspace.package] version in Cargo.toml');
  process.exit(1);
}
if (updatedCargo !== cargoSrc) {
  fs.writeFileSync(cargoTomlPath, updatedCargo);
}

// Sync standalone WASI 0.3 guest crates (`wasi/*/Cargo.toml`) only on major.minor changes
// (patch `z` bumps keep `x.y.*` so host patch releases don't needlessly trigger WASI rebuilds).
const updatedWasiCount = syncWasiCrateVersions(wasiMinorVersion, {
  onlyIfMajorMinorDiffers: true,
}).length;

function promoteChangelog(fileName) {
  const filePath = path.join(repoRoot, fileName);
  if (skipChangelog || !fs.existsSync(filePath)) return 'unchanged';
  const rawChangelog = fs.readFileSync(filePath, 'utf8').replace(/\r\n/g, '\n');
  const escapedVersion = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const hasVersionSection = new RegExp(`^##\\s+\\[${escapedVersion}\\]`, 'm').test(rawChangelog);
  if (hasVersionSection) return 'unchanged';
  const unreleasedRe = /^(##\s+\[Unreleased\][^\n]*\n)([\s\S]*?)(?=^##\s+\[|(?![\s\S]))/m;
  const match = unreleasedRe.exec(rawChangelog);
  if (!match || match[2].trim().length === 0) return 'unchanged';
  const today = new Date().toISOString().slice(0, 10);
  const promoted = `${match[1]}\n## [${version}] - ${today}\n\n${match[2].trim()}\n\n`;
  const updatedChangelog =
    rawChangelog.slice(0, match.index) +
    promoted +
    rawChangelog.slice(match.index + match[0].length);
  fs.writeFileSync(filePath, updatedChangelog.replace(/\n{3,}$/, '\n'), 'utf8');
  return `promoted [Unreleased] -> [${version}] - ${today}`;
}

const changelogStatus = promoteChangelog('CHANGELOG.md');
const changelogCnStatus = promoteChangelog('CHANGELOG_CN.md');

console.log(
  `Updated ${packageJsonPaths.length} package.json files, CLI version, Cargo.toml workspace version to ${version}, and ${updatedWasiCount} wasi/* crate(s) to ${wasiMinorVersion} (CHANGELOG.md: ${changelogStatus}, CHANGELOG_CN.md: ${changelogCnStatus})`,
);
