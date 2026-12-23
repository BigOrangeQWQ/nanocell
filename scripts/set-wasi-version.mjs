#!/usr/bin/env node
/**
 * Inspect or bump `[package].version` across standalone WASI 0.3 guest crates
 * under `wasi/<name>/Cargo.toml`.
 *
 * Versioning rule:
 *   - `x.y` stays aligned with the root `package.json` minor track (unless `--force` is passed).
 *   - `z` (patch) can bump independently from Nanocell's patch version (`0.3.0` -> `0.3.1` -> `0.3.2`).
 *
 * Usage:
 *   pnpm version:wasi                          # List current versions of all wasi/* crates
 *   pnpm version:wasi --check                  # Verify all wasi/* crates share root x.y track
 *   pnpm version:wasi patch                    # Bump patch z across all wasi/* crates (e.g. 0.3.0 -> 0.3.1)
 *   pnpm version:wasi 0.3.2                    # Set exact version across all wasi/* crates
 *   pnpm version:wasi --component find,git patch
 *   pnpm version:wasi patch --dry-run
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { repoRoot } from './_lib.mjs';

const PKG_VERSION_RE = /(\[package\]\r?\n(?:(?!\[)[^\r\n]*\r?\n)*?version\s*=\s*")([^"]+)(")/;
const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export function listWasiCrates() {
  const wasiRoot = path.join(repoRoot, 'wasi');
  if (!fs.existsSync(wasiRoot)) return [];
  const crates = [];
  for (const entry of fs.readdirSync(wasiRoot, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name)
  )) {
    if (!entry.isDirectory()) continue;
    const manifestPath = path.join(wasiRoot, entry.name, 'Cargo.toml');
    if (!fs.existsSync(manifestPath)) continue;
    const src = fs.readFileSync(manifestPath, 'utf8');
    const match = PKG_VERSION_RE.exec(src);
    if (!match) continue;
    crates.push({
      name: entry.name,
      manifestPath,
      relPath: path.relative(repoRoot, manifestPath),
      version: match[2],
    });
  }
  return crates;
}

/**
 * Update `[package].version` in `wasi/*` Cargo.toml files.
 *
 * When `onlyIfMajorMinorDiffers` is true (used by `scripts/set-version.mjs`),
 * crates already on the same `x.y` track are left untouched so host patch bumps
 * do not needlessly trigger WASI rebuilds.
 */
export function syncWasiCrateVersions(
  targetVersion,
  { components = null, onlyIfMajorMinorDiffers = false, dryRun = false } = {}
) {
  const targetMatch = SEMVER_RE.exec(targetVersion);
  if (!targetMatch) {
    throw new Error(`Invalid semver version: ${targetVersion}`);
  }
  const targetMajorMinor = `${targetMatch[1]}.${targetMatch[2]}`;
  const allCrates = listWasiCrates();
  const filterSet = components ? new Set(components) : null;

  if (filterSet) {
    const known = new Set(allCrates.map((c) => c.name));
    for (const req of filterSet) {
      if (!known.has(req)) {
        throw new Error(
          `Unknown wasi crate '${req}'. Available: ${allCrates.map((c) => c.name).join(', ')}`
        );
      }
    }
  }

  const changed = [];
  for (const crate of allCrates) {
    if (filterSet && !filterSet.has(crate.name)) continue;
    const curMatch = SEMVER_RE.exec(crate.version);
    const curMajorMinor = curMatch ? `${curMatch[1]}.${curMatch[2]}` : null;
    if (onlyIfMajorMinorDiffers && curMajorMinor === targetMajorMinor) continue;
    if (crate.version === targetVersion) continue;

    if (!dryRun) {
      const src = fs.readFileSync(crate.manifestPath, 'utf8');
      const m = PKG_VERSION_RE.exec(src);
      if (!m) continue;
      const updated =
        src.slice(0, m.index) +
        `${m[1]}${targetVersion}${m[3]}` +
        src.slice(m.index + m[0].length);
      fs.writeFileSync(crate.manifestPath, updated, 'utf8');
    }
    changed.push({ ...crate, from: crate.version, to: targetVersion });
  }
  return changed;
}

function readRootTrack() {
  const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
  const m = SEMVER_RE.exec(String(rootPkg.version || '0.0.0'));
  if (!m) {
    throw new Error(`Invalid root package.json version: ${rootPkg.version}`);
  }
  return {
    full: rootPkg.version,
    major: Number(m[1]),
    minor: Number(m[2]),
    track: `${m[1]}.${m[2]}`,
  };
}

function runCli() {
  const argv = process.argv.slice(2);
  let mode = null; // 'list' | 'check' | 'patch' | 'version'
  let versionArg = null;
  let components = null;
  let dryRun = false;
  let force = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--list' || arg === '-l') {
      mode = 'list';
    } else if (arg === '--check') {
      mode = 'check';
    } else if (arg === '--patch' || arg === 'patch') {
      mode = 'patch';
    } else if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--force') {
      force = true;
    } else if ((arg === '--component' || arg === '-c') && i + 1 < argv.length) {
      components = components ?? [];
      for (const part of argv[++i].split(',')) {
        const trimmed = part.trim();
        if (trimmed) components.push(trimmed);
      }
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        [
          'Usage: node scripts/set-wasi-version.mjs [<semver> | patch | --list | --check] [options]',
          '',
          'Options:',
          '  -l, --list                  List current versions of all wasi/* crates (default when no args)',
          '  --check                     Verify all wasi/* crates match root package.json x.y track',
          '  patch, --patch              Bump patch z (max current z + 1) on the current x.y track',
          '  -c, --component <a,b>       Limit bump to specific wasi/<name> crate(s)',
          '  --dry-run                   Preview version changes without writing files',
          '  --force                     Allow setting an x.y track different from root package.json',
        ].join('\n')
      );
      process.exit(0);
    } else if (!arg.startsWith('-') && !versionArg) {
      mode = 'version';
      versionArg = arg.replace(/^v/, '');
    } else {
      console.error(`Unknown argument: ${arg}`);
      process.exit(2);
    }
  }

  if (!mode) {
    mode = 'list';
  }

  const root = readRootTrack();
  const crates = listWasiCrates();

  if (mode === 'list') {
    console.log(`Root Nanocell version: ${root.full} (x.y track: ${root.track})`);
    for (const c of crates) {
      console.log(`  ${c.name.padEnd(10)} ${c.version.padEnd(10)} ${c.relPath}`);
    }
    return;
  }

  if (mode === 'check') {
    const mismatches = crates.filter((c) => {
      const m = SEMVER_RE.exec(c.version);
      return !m || `${m[1]}.${m[2]}` !== root.track;
    });
    if (mismatches.length > 0) {
      console.error(
        `[version:wasi] Track mismatch against root ${root.track}.x:\n` +
          mismatches.map((c) => `  - ${c.relPath}: ${c.version}`).join('\n')
      );
      process.exit(1);
    }
    console.log(
      `[version:wasi] OK: all ${crates.length} wasi/* crates are on the ${root.track}.x track.`
    );
    return;
  }

  let targetVersion = versionArg;
  if (mode === 'patch') {
    const selected = components
      ? crates.filter((c) => components.includes(c.name))
      : crates;
    let maxPatch = -1;
    for (const c of selected) {
      const m = SEMVER_RE.exec(c.version);
      if (m && `${m[1]}.${m[2]}` === root.track) {
        maxPatch = Math.max(maxPatch, Number(m[3]));
      }
    }
    targetVersion = `${root.major}.${root.minor}.${maxPatch + 1}`;
  }

  const targetMatch = SEMVER_RE.exec(targetVersion ?? '');
  if (!targetMatch) {
    console.error(`Invalid semver version: ${targetVersion}`);
    process.exit(2);
  }
  const targetTrack = `${targetMatch[1]}.${targetMatch[2]}`;
  if (!force && targetTrack !== root.track) {
    console.error(
      `[version:wasi] Refusing to set wasi/* to ${targetVersion}: x.y track (${targetTrack}) differs from root package.json (${root.track}). ` +
        `Use 'pnpm version:set ${targetVersion}' to bump the minor track together, or pass --force.`
    );
    process.exit(1);
  }

  const changed = syncWasiCrateVersions(targetVersion, { components, dryRun });
  const prefix = dryRun ? '[version:wasi] (dry-run)' : '[version:wasi]';
  if (changed.length === 0) {
    console.log(`${prefix} All selected wasi/* crates are already at ${targetVersion}.`);
    return;
  }
  for (const c of changed) {
    console.log(`${prefix} ${c.relPath}: ${c.from} -> ${c.to}`);
  }
  console.log(`${prefix} Updated ${changed.length} wasi/* crate(s) to ${targetVersion}.`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli();
}
