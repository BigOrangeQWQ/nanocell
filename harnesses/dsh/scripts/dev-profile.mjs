#!/usr/bin/env node
/**
 * Create a development profile by cloning an existing, configured DSH profile.
 *
 * The clone keeps the source's profile-level config (cordis.patch.yml, bundle
 * selection and installed node_modules), points @nanocell/dsh-nanocell at this
 * checkout, and adds the host hmr watch row. The source profile is untouched.
 * Because both profiles live under the same DSH_HOME, home-level data — sessions,
 * storages/workspaces, settings and credentials — stays shared. The clone sees
 * the same session history, but a live session cannot move to another process.
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderHmrRow, resolvePackages, resolveWasmDirs, toPosix } from './dev-hmr.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(scriptDir, '..');

const USAGE = `Usage: node scripts/dev-profile.mjs [options]

Clone an existing DSH profile into a dev profile that inherits its config:
  - copies cordis.patch.yml, bundles, dependencies and node_modules from --from
  - links @nanocell/dsh-nanocell to this checkout
  - adds the hmr row (skip with --no-hmr for client-only hot reload)
  - the hmr row also watches packages/toolbox/wasm for in-place WASI HMR
  - keeps the same DSH_HOME, so sessions, workspaces/storages, settings and
    credentials remain shared with your existing profile

Options:
  --from <profile>  Source profile (default: $DSH_PROFILE, else "web")
  --template        Create from the repository's self-contained DSH profile template
  --name <profile>  New profile name (default: <from>-dev)
  --extra <dir>     Also watch and rebuild another workspace package (repeatable)
  --no-hmr          Do not add the hmr row (client hot reload only; host code
                    applies on the next profile recomposition or restart)
  -h, --help        Show this help.
`;

function fail(message) {
  console.error(`[dev-profile] ${message}`);
  process.exit(2);
}

function expandHome(value) {
  if (value === '~') return os.homedir();
  if (value.startsWith('~/')) return path.join(os.homedir(), value.slice(2));
  return value;
}

const extraDirs = [];
let from;
let name;
let hmr = true;
let template = false;
const argv = process.argv.slice(2);
for (let index = 0; index < argv.length; index += 1) {
  const arg = argv[index];
  if (arg === '--from' || arg === '--name' || arg === '--extra') {
    const value = argv[index + 1];
    if (value === undefined || value.startsWith('-')) fail(`${arg} needs a value`);
    if (arg === '--from') from = value;
    else if (arg === '--name') name = value;
    else extraDirs.push(path.resolve(process.cwd(), value));
    index += 1;
  } else if (arg === '--no-hmr') {
    hmr = false;
  } else if (arg === '--template') {
    template = true;
  } else if (arg === '-h' || arg === '--help') {
    console.log(USAGE);
    process.exit(0);
  } else {
    fail(`unknown argument: ${arg}\n\n${USAGE}`);
  }
}

function validProfileName(value) {
  return /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(value);
}

from = from ?? (process.env.DSH_PROFILE?.trim() || 'web');
name = name ?? `${from}-dev`;
for (const [label, value] of [['--from', from], ['--name', name]]) {
  if (!validProfileName(value)) fail(`${label} is not a valid profile name: ${value}`);
}
if (from === name) fail(`--name must differ from --from (both are "${from}")`);

const homeEnv = process.env.DSH_HOME?.trim();
const dshHome = path.resolve(expandHome(homeEnv || path.join(os.homedir(), '.dsh')));
const sourceDir = template ? path.join(pkgDir, 'profile') : path.join(dshHome, 'profiles', from);
const destDir = path.join(dshHome, 'profiles', name);
if (!fs.existsSync(path.join(sourceDir, 'package.json'))) fail(`source profile does not exist: ${sourceDir}`);
if (fs.existsSync(destDir)) {
  fail(`destination profile already exists: ${destDir}\nremove it first if you want to recreate it`);
}

let packages;
try {
  packages = resolvePackages(pkgDir, extraDirs);
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}

let cloned = false;
try {
  fs.mkdirSync(path.dirname(destDir), { recursive: true });
  fs.cpSync(sourceDir, destDir, { recursive: true, verbatimSymlinks: true });
  cloned = true;

  const manifestPath = path.join(destDir, 'package.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  manifest.dependencies =
    manifest.dependencies && typeof manifest.dependencies === 'object' ? manifest.dependencies : {};
  manifest.dependencies['@nanocell/dsh-nanocell'] = `link:${pkgDir}`;
  manifest.dsh = manifest.dsh && typeof manifest.dsh === 'object' ? manifest.dsh : {};
  manifest.dsh.profile = manifest.dsh.profile && typeof manifest.dsh.profile === 'object' ? manifest.dsh.profile : {};
  const bundles = Array.isArray(manifest.dsh.profile.bundles)
    ? manifest.dsh.profile.bundles
    : (manifest.dsh.profile.bundles = []);
  if (!bundles.includes('@nanocell/dsh-nanocell')) bundles.push('@nanocell/dsh-nanocell');
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');

  const linked = path.join(destDir, 'node_modules', '@nanocell', 'dsh-nanocell');
  fs.rmSync(linked, { recursive: true, force: true });
  fs.mkdirSync(path.dirname(linked), { recursive: true });
  fs.symlinkSync(pkgDir, linked, 'dir');

  if (hmr) {
    const patchPath = path.join(destDir, 'cordis.patch.yml');
    const existing = fs.existsSync(patchPath) ? fs.readFileSync(patchPath, 'utf8') : '';
    const base = existing.replace(/\s+$/, '');
    const wasmDirs = resolveWasmDirs(pkgDir);
    const block = [
      '# dsh-nanocell dev loop: rebuild dist -> hot-reload the linked plugin in this profile.',
      renderHmrRow(packages, {
        header: false,
        extraWatchDirs: wasmDirs,
      }).trimEnd(),
    ].join('\n');
    fs.writeFileSync(patchPath, `${base ? base + '\n\n' : ''}${block}\n`);
  }
} catch (error) {
  if (cloned) fs.rmSync(destDir, { recursive: true, force: true });
  fail(`failed to create ${name}: ${error instanceof Error ? error.message : String(error)}`);
}

const devScript = toPosix(path.relative(process.cwd(), path.join(scriptDir, 'dev.mjs')));
const devArgs = extraDirs.length ? ' ' + extraDirs.map((dir) => `--extra ${dir}`).join(' ') : '';
console.log(`[dev-profile] cloned ${from} -> ${name} at ${destDir}`);
console.log(`[dev-profile] copied profile config (cordis.patch.yml and package.json) from ${from}`);
console.log(`[dev-profile] linked @nanocell/dsh-nanocell -> ${pkgDir}`);
if (hmr) {
  const wasmDirs = resolveWasmDirs(pkgDir);
  console.log(
    `[dev-profile] added the hmr row for: ${[
      ...packages.map((pkg) => pkg.distDir),
      ...wasmDirs,
    ].join(', ')}`
  );
} else {
  console.log('[dev-profile] skipped the hmr row; client rebuilds hot-swap, host rebuilds apply at the next profile recomposition or restart');
}
console.log(`[dev-profile] DSH_HOME stays ${dshHome}; sessions, workspaces/storages, settings and credentials are shared with ${from}`);
console.log('[dev-profile] the source profile was not modified');
console.log('Next:');
console.log(`  node ${devScript}${devArgs}`);
console.log(`  dsh --profile ${name} --port 3081   (same DSH_HOME; do not isolate it with a different DSH_HOME)`);
console.log(`[dev-profile] history is shared, but a live session belongs to one process: avoid using the same session in ${from} and ${name} at the same time.`);
