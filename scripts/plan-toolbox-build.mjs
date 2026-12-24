#!/usr/bin/env node
/**
 * Plan incremental WASI 0.3 toolbox component builds from git diff or workflow inputs.
 *
 * Shared by `.github/workflows/ci.yml` (`--mode ci`) and
 * `.github/workflows/toolbox.yml` (`--mode toolbox`).
 *
 * Usage:
 *   node scripts/plan-toolbox-build.mjs --mode ci --github-output "$GITHUB_OUTPUT"
 *   node scripts/plan-toolbox-build.mjs --mode toolbox --github-output "$GITHUB_OUTPUT"
 *   node scripts/plan-toolbox-build.mjs --mode ci --changed-files wasi/office/src/render.rs
 */

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { repoRoot } from './_lib.mjs';

const ALL_BASE = ['find', 'jaq', 'archive', 'bc', 'strings', 'git', 'curl', 'wget', 'xh'];
const ALL_UPSTREAM = ['coreutils', 'rg', 'sed', 'diffutils', 'awk-rs'];

/**
 * Read canonical office component IDs directly from `packages/toolbox-office/nanocell-toolbox.toml`
 * so newly added components are automatically picked up without hardcoding lists in workflows.
 */
function readAllOfficeComponents() {
  const manifestPath = path.join(repoRoot, 'packages/toolbox-office/nanocell-toolbox.toml');
  if (!fs.existsSync(manifestPath)) {
    return ['excel', 'docx', 'pptx', 'pdf', 'office', 'email', 'ical', 'chart', 'image'];
  }
  const raw = fs.readFileSync(manifestPath, 'utf8');
  const ids = [];
  const blockRe = /\[\[components\]\][\s\S]*?(?=\n\[\[components\]\]|\n\[|$)/g;
  for (const match of raw.matchAll(blockRe)) {
    const idMatch = /^\s*id\s*=\s*"([^"]+)"/m.exec(match[0]);
    if (idMatch) {
      ids.push(idMatch[1]);
    }
  }
  if (ids.length === 0) {
    throw new Error(`No [[components]] entries found in ${manifestPath}`);
  }
  return ids;
}

const argv = process.argv.slice(2);
let mode = 'toolbox';
let githubOutput = '';
let explicitChangedFiles = null;

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--mode' && i + 1 < argv.length) {
    mode = argv[++i];
  } else if (arg === '--github-output' && i + 1 < argv.length) {
    githubOutput = argv[++i];
  } else if (arg === '--changed-files' && i + 1 < argv.length) {
    explicitChangedFiles = argv[++i]
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  } else if (arg === '-h' || arg === '--help') {
    console.log(
      'Usage: node scripts/plan-toolbox-build.mjs [--mode ci|toolbox] [--github-output <path>] [--changed-files <csv>]'
    );
    process.exit(0);
  } else {
    console.error(`Unknown argument: ${arg}`);
    process.exit(2);
  }
}

if (mode !== 'ci' && mode !== 'toolbox') {
  console.error(`Invalid --mode '${mode}': expected 'ci' or 'toolbox'.`);
  process.exit(2);
}

const ALL_OFFICE = readAllOfficeComponents();
const baseSet = new Set();
const officeSet = new Set();
const upstreamSet = new Set();
let buildTypst = false;
let hasRustChanges = false;
let hasFfiChanges = false;
let hasConformanceChanges = false;
const buildBrush =
  mode === 'toolbox' && Boolean((process.env.INPUT_BRUSH_REPO || '').trim());
const toolchain = (process.env.INPUT_TOOLCHAIN || 'nightly').trim() || 'nightly';

function collectChangedFiles() {
  if (explicitChangedFiles !== null) {
    return explicitChangedFiles;
  }
  let range = null;
  if (process.env.EVENT_NAME === 'pull_request' && process.env.BASE_REF) {
    range = `origin/${process.env.BASE_REF}...HEAD`;
  } else if (process.env.BEFORE_SHA && !/^0+$/.test(process.env.BEFORE_SHA)) {
    range = `${process.env.BEFORE_SHA}...${process.env.HEAD_SHA || 'HEAD'}`;
  }
  if (!range) {
    return [];
  }
  try {
    const out = execFileSync('git', ['diff', '--name-only', range], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    return out.split(/\r?\n/).filter(Boolean);
  } catch {
    return [];
  }
}

function planFromChangedFiles(changed) {
  for (const f of changed) {
    if (f.startsWith('wasi/find/')) baseSet.add('find');
    else if (f.startsWith('wasi/jaq/')) baseSet.add('jaq');
    else if (f.startsWith('wasi/archive/')) baseSet.add('archive');
    else if (f.startsWith('wasi/bc/')) baseSet.add('bc');
    else if (f.startsWith('wasi/strings/')) baseSet.add('strings');
    else if (f.startsWith('wasi/git/')) baseSet.add('git');
    else if (f.startsWith('crates/nanocell-curl/')) {
      baseSet.add('curl');
      baseSet.add('wget');
    } else if (f.startsWith('crates/nanocell-xh/')) {
      baseSet.add('xh');
    } else if (f.startsWith('crates/nanocell-wasi-init-cwd/')) {
      ALL_BASE.forEach((c) => baseSet.add(c));
      ALL_OFFICE.forEach((c) => officeSet.add(c));
      buildTypst = true;
    } else if (
      f === 'scripts/build-toolbox-wasm.mjs' ||
      f === 'scripts/optimize-toolbox-wasm.mjs'
    ) {
      ALL_BASE.forEach((c) => baseSet.add(c));
    } else if (
      f.startsWith('wasi/office/') ||
      f === 'packages/toolbox-office/scripts/build-wasm.mjs'
    ) {
      ALL_OFFICE.forEach((c) => officeSet.add(c));
    } else if (
      f.startsWith('wasi/typst/') ||
      f === 'packages/toolbox-typst/scripts/build-wasm.mjs'
    ) {
      buildTypst = true;
    }

    // Track Rust workspace, FFI, and conformance scope for PR CI fast-paths.
    const isCiInfra =
      f === '.github/workflows/ci.yml' ||
      f.startsWith('.github/actions/') ||
      f === 'scripts/plan-toolbox-build.mjs' ||
      f === 'Cargo.toml' ||
      f === 'Cargo.lock';
    if (
      isCiInfra ||
      f.startsWith('crates/') ||
      f.startsWith('wasi/') ||
      f.startsWith('packages/vfs/')
    ) {
      hasRustChanges = true;
    }
    if (
      isCiInfra ||
      f.startsWith('crates/nanocell-ffi/') ||
      f.startsWith('crates/nanocell-core/') ||
      f.startsWith('crates/nanocell-engine/') ||
      f.startsWith('crates/nanocell-vfs/') ||
      f.startsWith('crates/nanocell-curl/') ||
      f.startsWith('crates/nanocell-xh/') ||
      f.startsWith('wasi/') ||
      f === 'scripts/build-ffi.mjs' ||
      f === 'scripts/verify-ffi-header.mjs' ||
      f === 'scripts/test-ffi-smoke.mjs' ||
      f === 'scripts/package-toolbox.mjs'
    ) {
      hasFfiChanges = true;
    }
    if (
      isCiInfra ||
      f.startsWith('crates/nanocell-engine/') ||
      f.startsWith('crates/nanocell-vfs/') ||
      f.startsWith('wasi/')
    ) {
      hasConformanceChanges = true;
    }
  }
}

const isPrCi = mode === 'ci' && process.env.EVENT_NAME === 'pull_request';

if (mode === 'toolbox' && process.env.EVENT_NAME === 'workflow_dispatch') {
  const explicit = (process.env.INPUT_COMPONENTS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (explicit.length > 0) {
    for (const name of explicit) {
      if (ALL_BASE.includes(name)) baseSet.add(name);
      else if (ALL_OFFICE.includes(name)) officeSet.add(name);
      else if (ALL_UPSTREAM.includes(name)) upstreamSet.add(name);
      else if (name === 'typst') buildTypst = true;
      else throw new Error(`Unknown component in inputs.components: '${name}'`);
    }
  } else {
    const scope = process.env.INPUT_SCOPE || 'in-repo';
    if (scope === 'in-repo' || scope === 'all') ALL_BASE.forEach((c) => baseSet.add(c));
    if (scope === 'office' || scope === 'all') ALL_OFFICE.forEach((c) => officeSet.add(c));
    if (scope === 'typst' || scope === 'all') buildTypst = true;
    if (scope === 'upstream') ALL_UPSTREAM.forEach((c) => upstreamSet.add(c));
  }
} else if (mode === 'ci' && process.env.EVENT_NAME === 'workflow_dispatch') {
  // Manual CI dispatch runs full Rust/FFI/conformance suites against the published toolbox baseline.
  hasRustChanges = true;
  hasFfiChanges = true;
  hasConformanceChanges = true;
} else {
  const changed = collectChangedFiles();
  if (changed.length === 0) {
    if (mode === 'toolbox') {
      ALL_BASE.forEach((c) => baseSet.add(c));
    } else {
      // Fail safe: if diff range could not be resolved, run all Rust/FFI/conformance checks.
      hasRustChanges = true;
      hasFfiChanges = true;
      hasConformanceChanges = true;
    }
  } else {
    planFromChangedFiles(changed);
    // Always run full Rust/FFI/conformance suites on main pushes (non-PR CI).
    if (mode === 'ci' && !isPrCi) {
      hasRustChanges = true;
      hasFfiChanges = true;
      hasConformanceChanges = true;
    }
    // In toolbox workflow mode, workflow/packaging-only edits run a fast single-crate smoke check.
    if (mode === 'toolbox' && baseSet.size === 0 && officeSet.size === 0 && !buildTypst) {
      baseSet.add('strings');
    }
  }
}

const hasWasiChanges = baseSet.size > 0 || officeSet.size > 0 || buildTypst;
if (hasWasiChanges) {
  hasRustChanges = true;
  hasFfiChanges = true;
  hasConformanceChanges = true;
}

const out = {
  base_components: [...baseSet].join(','),
  office_components: [...officeSet].join(','),
  build_typst: String(buildTypst),
  upstream_components: [...upstreamSet].join(','),
  build_brush: String(buildBrush),
  has_wasi_changes: String(hasWasiChanges),
  has_rust_changes: String(hasRustChanges),
  has_ffi_changes: String(hasFfiChanges),
  has_conformance_changes: String(hasConformanceChanges),
  toolchain,
};

console.log(`[toolbox-plan:${mode}]`, JSON.stringify(out, null, 2));
if (githubOutput) {
  for (const [k, v] of Object.entries(out)) {
    fs.appendFileSync(githubOutput, `${k}=${v}\n`, 'utf8');
  }
}
