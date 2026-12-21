#!/usr/bin/env node
/**
 * Build and stage `crates/nanocell-napi` as a Node.js `.node` addon for local
 * development (`packages/native/native/`) and multi-platform npm distribution
 * (`packages/native/npm/<platform>/`).
 *
 * Usage:
 *   node scripts/build-native.mjs                          # host target, release
 *   node scripts/build-native.mjs --minify                 # host target, size-optimized (release-min)
 *   node scripts/build-native.mjs --debug                  # host target, debug
 *   node scripts/build-native.mjs --target aarch64-apple-darwin
 *   node scripts/build-native.mjs --target x86_64-unknown-linux-gnu
 *   node scripts/build-native.mjs --target aarch64-unknown-linux-gnu
 *   node scripts/build-native.mjs --target x86_64-pc-windows-msvc
 *   node scripts/build-native.mjs --stage-only             # copy existing binary into npm/<platform>/
 */

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(pkgRoot, '../..');

const TARGET_MAP = {
  'aarch64-apple-darwin': {
    platformTag: 'darwin-arm64',
    artifactName: 'libnanocell_napi.dylib',
  },
  'x86_64-unknown-linux-gnu': {
    platformTag: 'linux-x64-gnu',
    artifactName: 'libnanocell_napi.so',
  },
  'aarch64-unknown-linux-gnu': {
    platformTag: 'linux-arm64-gnu',
    artifactName: 'libnanocell_napi.so',
  },
  'x86_64-pc-windows-msvc': {
    platformTag: 'win32-x64-msvc',
    artifactName: 'nanocell_napi.dll',
  },
};

function detectHostTarget() {
  if (process.platform === 'darwin' && process.arch === 'arm64') {
    return 'aarch64-apple-darwin';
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
  throw new Error(
    `Unsupported host platform ${process.platform}-${process.arch}. Pass --target explicitly.`
  );
}

const argv = process.argv.slice(2);
let rustTarget = null;
let explicitTargetFlag = false;
let isDebug = false;
let isMinify = false;
let stageOnly = false;

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--target' && i + 1 < argv.length) {
    rustTarget = argv[++i];
    explicitTargetFlag = true;
  } else if (arg === '--debug') {
    isDebug = true;
  } else if (arg === '--minify') {
    isMinify = true;
  } else if (arg === '--stage-only') {
    stageOnly = true;
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

if (isDebug && isMinify) {
  throw new Error('Cannot combine --debug and --minify');
}

const hostTarget = detectHostTarget();
const effectiveTarget = rustTarget ?? hostTarget;
const info = TARGET_MAP[effectiveTarget];
if (!info) {
  throw new Error(
    `Unsupported target '${effectiveTarget}'. Supported targets: ${Object.keys(TARGET_MAP).join(', ')}`
  );
}

const profile = isDebug ? 'debug' : isMinify ? 'release-min' : 'release';
const useTargetSubdir = explicitTargetFlag && effectiveTarget !== hostTarget;

if (!stageOnly) {
  const cargoArgs = ['build', '-p', 'nanocell-napi'];
  if (isMinify) {
    cargoArgs.push('--profile', 'release-min');
  } else if (!isDebug) {
    cargoArgs.push('--release');
  }
  if (useTargetSubdir) {
    cargoArgs.push('--target', effectiveTarget);
  }
  console.log(`[nanocell-native] cargo ${cargoArgs.join(' ')}`);
  const res = spawnSync('cargo', cargoArgs, {
    cwd: repoRoot,
    stdio: 'inherit',
  });
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

const builtArtifact = useTargetSubdir
  ? path.join(repoRoot, 'target', effectiveTarget, profile, info.artifactName)
  : path.join(repoRoot, 'target', profile, info.artifactName);

if (!fs.existsSync(builtArtifact)) {
  throw new Error(`Built N-API artifact not found at ${builtArtifact}`);
}

const nodeFilename = `nanocell.${info.platformTag}.node`;
const localNativeDir = path.join(pkgRoot, 'native');
const npmPlatformDir = path.join(pkgRoot, 'npm', info.platformTag);
fs.mkdirSync(localNativeDir, { recursive: true });
fs.mkdirSync(npmPlatformDir, { recursive: true });

const localDest = path.join(localNativeDir, nodeFilename);
const npmDest = path.join(npmPlatformDir, nodeFilename);

// Replace the staged addon atomically. On macOS, a long-lived process may still
// have the previous `.node` mapped and cache its code signature by vnode;
// truncating that file in place makes later dlopen calls die with
// `SIGKILL (Code Signature Invalid)`. A temp file + rename installs a new vnode.
function stageArtifact(source, destination) {
  const pending = `${destination}.${process.pid}.tmp`;
  fs.copyFileSync(source, pending);
  fs.renameSync(pending, destination);
}

stageArtifact(builtArtifact, localDest);
stageArtifact(builtArtifact, npmDest);

const sizeMb = (fs.statSync(localDest).size / (1024 * 1024)).toFixed(2);
console.log(`[nanocell-native] staged ${nodeFilename} (${sizeMb} MB):`);
console.log(`  - ${path.relative(repoRoot, localDest)}`);
console.log(`  - ${path.relative(repoRoot, npmDest)}`);
