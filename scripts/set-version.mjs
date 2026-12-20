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

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

const rawArg = process.argv[2];
if (!rawArg) {
  console.error('Usage: node scripts/set-version.mjs <semver>');
  process.exit(2);
}

const version = rawArg.startsWith('v') ? rawArg.slice(1) : rawArg;
if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version)) {
  console.error(`Invalid semver version: ${rawArg}`);
  process.exit(2);
}

const packageJsonPaths = [
  'package.json',
  'packages/core/package.json',
  'packages/native/package.json',
  'packages/vfs/package.json',
  'packages/wasi-host/package.json',
  'packages/runtime-brush/package.json',
  'packages/runtime-monty/package.json',
  'packages/runtime-quickjs/package.json',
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

console.log(
  `Updated ${packageJsonPaths.length} package.json files, CLI version, and Cargo.toml workspace version to ${version}`,
);
