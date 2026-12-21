#!/usr/bin/env node
/**
 * Assemble the minified, zero-L3 npm distribution packages:
 *   - `@nanocell/lite-core` (single-file minified ESM bundle + wasm-opt -Oz L2 WASI 0.3 toolbox,
 *     zero L3 runtime/fallback code, zero runtime npm dependencies except optional native binaries)
 *   - `@nanocell/native-min-{darwin-arm64,linux-x64-gnu,linux-arm64-gnu,win32-x64-msvc}`
 *     (prebuilt `release-min` N-API v3 binaries)
 *
 * Usage:
 *   node scripts/build-npm-lite.mjs
 *   node scripts/build-npm-lite.mjs --version 0.3.0 --wasm-dir dist/wasm-min --native-dir dist/native-min
 *   node scripts/build-npm-lite.mjs --optimize-wasm --out-dir dist/npm-lite
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { createRequire } from 'node:module';
import { repoRoot } from './_lib.mjs';
import { findWasmOpt, optimizeWasmFile } from './optimize-l2-wasm.mjs';

const require = createRequire(import.meta.url);

function loadEsbuild() {
  for (const cand of [
    'esbuild',
    path.join(repoRoot, 'harnesses/dsh/node_modules/esbuild'),
    path.join(repoRoot, 'node_modules/esbuild'),
  ]) {
    try {
      return require(cand);
    } catch {
      // try next
    }
  }
  throw new Error('Could not locate esbuild. Run `pnpm install` first.');
}

const NATIVE_PLATFORMS = [
  {
    platformTag: 'darwin-arm64',
    pkgName: '@nanocell/native-min-darwin-arm64',
    description: 'Size-optimized (release-min) macOS arm64 N-API v3 binary for @nanocell/lite-core',
    os: ['darwin'],
    cpu: ['arm64'],
    libc: null,
  },
  {
    platformTag: 'linux-x64-gnu',
    pkgName: '@nanocell/native-min-linux-x64-gnu',
    description: 'Size-optimized (release-min) Linux x64 (glibc) N-API v3 binary for @nanocell/lite-core',
    os: ['linux'],
    cpu: ['x64'],
    libc: ['glibc'],
  },
  {
    platformTag: 'linux-arm64-gnu',
    pkgName: '@nanocell/native-min-linux-arm64-gnu',
    description: 'Size-optimized (release-min) Linux arm64 (glibc) N-API v3 binary for @nanocell/lite-core',
    os: ['linux'],
    cpu: ['arm64'],
    libc: ['glibc'],
  },
  {
    platformTag: 'win32-x64-msvc',
    pkgName: '@nanocell/native-min-win32-x64-msvc',
    description: 'Size-optimized (release-min) Windows x64 N-API v3 binary for @nanocell/lite-core',
    os: ['win32'],
    cpu: ['x64'],
    libc: null,
  },
];

const PREVIEW3_SHIM_STUB = `
export class FSError extends Error {
  constructor(code) {
    super(String(code));
    this.name = 'FSError';
    this.payload = code;
  }
}
export function future() {
  throw new Error('JS preview3-shim WasiHost is disabled in @nanocell/lite-core; use the native engine.');
}
export class StreamReader {
  constructor() {
    throw new Error('JS preview3-shim WasiHost is disabled in @nanocell/lite-core; use the native engine.');
  }
}
`;

const L3_DISABLED_STUB = `
export const DEFAULT_L3_MODULE = '@nanocell/runtime-wasm-os';
export const DEFAULT_L3_BACKEND = 'wasm-os';
export class L3UnavailableError extends Error {
  constructor(message = 'L3 execution is not available in @nanocell/lite-core; install @nanocell/core for L3 fallback.') {
    super(message);
    this.name = 'L3UnavailableError';
  }
}
export function isL3RuntimeInstance() { return false; }
export function isL3Available() { return false; }
export function resolveL3Backend() { return 'wasm-os'; }
export function detectOsSandboxDriver() { return null; }
export async function loadL3Runtime() {
  throw new Error('L3 execution is not available in @nanocell/lite-core; install @nanocell/core for L3 fallback.');
}
export class OsSandboxRuntime {
  constructor() {
    throw new Error('L3 OS sandbox is not available in @nanocell/lite-core; install @nanocell/core for L3 fallback.');
  }
}
export class DockerRuntime {
  constructor() {
    throw new Error('L3 Docker runtime is not available in @nanocell/lite-core; install @nanocell/core for L3 fallback.');
  }
}
`;

const argv = process.argv.slice(2);
let versionOverride = null;
let wasmDir = path.join(repoRoot, 'packages/runtime-brush/wasm');
let nativeDir = null;
let outDir = path.join(repoRoot, 'dist/npm-lite');
let optimizeWasm = false;

for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '--version' && i + 1 < argv.length) {
    versionOverride = argv[++i].replace(/^v/, '');
  } else if (arg === '--wasm-dir' && i + 1 < argv.length) {
    wasmDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--native-dir' && i + 1 < argv.length) {
    nativeDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--out-dir' && i + 1 < argv.length) {
    outDir = path.resolve(repoRoot, argv[++i]);
  } else if (arg === '--optimize-wasm') {
    optimizeWasm = true;
  } else if (arg === '--help' || arg === '-h') {
    console.log(
      'Usage: node scripts/build-npm-lite.mjs [--version <semver>] [--wasm-dir <dir>] [--native-dir <dir>] [--out-dir <dir>] [--optimize-wasm]'
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}

const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
const releaseVersion = versionOverride ?? String(rootPkg.version);

const liteEntryAbs = path.join(repoRoot, 'packages/core/dist/lite.js');
if (!fs.existsSync(liteEntryAbs)) {
  throw new Error(
    `Missing built packages/core/dist/lite.js. Run \`pnpm build\` before building @nanocell/lite-core.`
  );
}

const liteCoreDir = path.join(outDir, 'lite-core');
const liteDistDir = path.join(liteCoreDir, 'dist');
const liteWasmDir = path.join(liteCoreDir, 'wasm');
fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(liteDistDir, { recursive: true });
fs.mkdirSync(liteWasmDir, { recursive: true });

const esbuild = loadEsbuild();

await esbuild.build({
  entryPoints: [liteEntryAbs],
  outfile: path.join(liteDistDir, 'index.js'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node22',
  minify: true,
  treeShaking: true,
  legalComments: 'none',
  external: [
    'node:*',
    '@nanocell/native-darwin-arm64',
    '@nanocell/native-linux-x64-gnu',
    '@nanocell/native-linux-arm64-gnu',
    '@nanocell/native-win32-x64-msvc',
    '@nanocell/native-min-darwin-arm64',
    '@nanocell/native-min-linux-x64-gnu',
    '@nanocell/native-min-linux-arm64-gnu',
    '@nanocell/native-min-win32-x64-msvc',
  ],
  plugins: [
    {
      name: 'nanocell-strip-l3',
      setup(build) {
        build.onResolve(
          { filter: /(?:^|\/)(?:l3-loader|os-sandbox-runtime|docker-runtime)(?:\.js)?$|^@nanocell\/runtime-wasm-os$|^unkernel$/ },
          (args) => ({
            path: args.path,
            namespace: 'nanocell-l3-stub',
          })
        );
        build.onLoad({ filter: /.*/, namespace: 'nanocell-l3-stub' }, () => ({
          contents: L3_DISABLED_STUB,
          loader: 'js',
        }));
        build.onResolve(
          { filter: /^@bytecodealliance\/preview3-shim(?:\/.*)?$/ },
          (args) => ({
            path: args.path,
            namespace: 'nanocell-preview3-stub',
          })
        );
        build.onLoad({ filter: /.*/, namespace: 'nanocell-preview3-stub' }, () => ({
          contents: PREVIEW3_SHIM_STUB,
          loader: 'js',
        }));
      },
    },
  ],
});

// Stage WASI 0.3 `.wasm` components (optionally running wasm-opt -Oz on the fly)
const wasmFiles = fs
  .readdirSync(wasmDir)
  .filter((f) => f.endsWith('.wasm'))
  .sort();
if (wasmFiles.length === 0) {
  throw new Error(`No .wasm files found in ${wasmDir}`);
}
const wasmOptTool = optimizeWasm ? findWasmOpt() : null;
if (optimizeWasm && !wasmOptTool) {
  console.warn('[build-npm-lite] WARN: wasm-opt not found; copying .wasm files as-is.');
}

let totalWasmBytes = 0;
for (const file of wasmFiles) {
  const src = path.join(wasmDir, file);
  const dst = path.join(liteWasmDir, file);
  if (wasmOptTool) {
    const r = await optimizeWasmFile(src, dst, {
      wasmOptBin: wasmOptTool.bin,
      level: 'Oz',
      stripCustom: true,
    });
    totalWasmBytes += r.afterBytes;
  } else {
    fs.copyFileSync(src, dst);
    totalWasmBytes += fs.statSync(dst).size;
  }
}

// Emit minimal self-contained TypeScript declarations for `@nanocell/lite-core`
const dts = `// Type definitions for @nanocell/lite-core ${releaseVersion}
export interface LiteNanocellOptions {
  readonly workDir?: string;
  readonly homeDir?: string;
  readonly dbPath?: string;
  readonly allowNetwork?: boolean;
  readonly registerShellInterpreters?: boolean;
  readonly registerMountCommand?: boolean;
  readonly registerMountPtc?: boolean;
  readonly maxOutputBytes?: number;
  readonly maxOpenHandles?: number;
  readonly policy?: Record<string, unknown>;
  readonly files?: Record<string, string | Uint8Array | { content: string | Uint8Array; mode?: number }>;
  readonly ptcTools?: readonly Record<string, unknown>[];
  readonly mcpServers?: readonly Record<string, unknown>[];
  readonly stdlib?: { jsDir?: string; pyDir?: string; extraDirs?: readonly string[] };
  readonly l3?: false;
  readonly [key: string]: unknown;
}

export interface NanocellExecResult {
  readonly tier: 'l1' | 'l2' | 'js' | 'ts' | 'py';
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly value?: unknown;
  readonly error?: string;
  readonly stdoutTruncated?: boolean;
  readonly stderrTruncated?: boolean;
  readonly durationMs: number;
}

export declare class Nanocell {
  readonly workDir: string;
  readonly homeDir: string;
  readonly ptcToolsDir: string;
  readonly fs: Record<string, any>;
  readonly ptc: Record<string, any>;
  readonly audit: Record<string, any>;
  exec(code: string, opts?: Record<string, unknown>): Promise<NanocellExecResult>;
  execJs(code: string, opts?: Record<string, unknown>): Promise<NanocellExecResult>;
  execPy(code: string, opts?: Record<string, unknown>): Promise<NanocellExecResult>;
  registerTool(name: string, handler: (req: any) => any): this;
  registerWasip3File(cmdName: string, wasmPath: string, opts?: { argvPrefix?: string[]; componentName?: string; aliases?: string[] }): any;
  registerWasip3Bytes(cmdName: string, wasmBytes: Uint8Array, opts?: { argvPrefix?: string[]; componentName?: string; aliases?: string[] }): Promise<any>;
  registerWasmFile(cmdName: string, wasmPath: string, opts?: { argvPrefix?: string[]; componentName?: string; aliases?: string[] }): any;
  registerWasmBytes(cmdName: string, wasmBytes: Uint8Array, opts?: { argvPrefix?: string[]; componentName?: string; aliases?: string[] }): Promise<any>;
  listCommands(): string[];
  snapshot(name?: string): any;
  rollback(snapshotId: string): void;
  diff(fromSnapshotId: string, toSnapshotId?: string): any[];
  withPolicy(policy: Record<string, unknown>): any;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

export declare function createNanocell(options?: LiteNanocellOptions): Nanocell;
export declare const NativeWasmEngine: any;
export declare const NativeVfsAdapter: any;
export declare const NativeDeviceRegistryAdapter: any;
export declare const MemoryVfs: any;
export declare const SqliteVfs: any;
export declare const OverlayVfs: any;
export declare const MountVfs: any;
export declare const PolicyVfs: any;
export declare const PtcToolBus: any;
export declare const HostCommandBus: any;
`;
fs.writeFileSync(path.join(liteDistDir, 'index.d.ts'), dts, 'utf8');

const optionalDependencies = {};
for (const p of NATIVE_PLATFORMS) {
  optionalDependencies[p.pkgName] = releaseVersion;
}

const litePkgJson = {
  name: '@nanocell/lite-core',
  version: releaseVersion,
  type: 'module',
  description:
    'Minified, zero-L3 Nanocell containerless sandbox (L1 QuickJS/Monty + L2 WASI 0.3 Brush/RIIR with size-optimized binaries)',
  exports: {
    '.': {
      types: './dist/index.d.ts',
      import: './dist/index.js',
    },
  },
  files: ['dist', 'wasm', 'README.md', 'LICENSE', 'THIRD_PARTY_NOTICES.md'],
  optionalDependencies,
  engines: {
    node: '>=22.18.0',
  },
  license: 'MIT',
  repository: {
    type: 'git',
    url: 'https://github.com/BigOrangeQWQ/nanocell.git',
  },
  homepage: 'https://github.com/BigOrangeQWQ/nanocell#readme',
  publishConfig: {
    access: 'public',
  },
};
fs.writeFileSync(
  path.join(liteCoreDir, 'package.json'),
  JSON.stringify(litePkgJson, null, 2) + '\n',
  'utf8'
);

const liteReadme = `# @nanocell/lite-core

Size-optimized, zero-L3 distribution of [Nanocell](https://github.com/BigOrangeQWQ/nanocell) containing:

- **L1 (In-Process)**: QuickJS-NG (+ Oxc TS stripping, VFS ESM/CJS loader, P0 stdlib & ROM bytecode cache) and Monty Python 3 (native Rust YAML bridge & P0 stdlib).
- **L2 (WASI 0.3)**: Brush Bash 5 + 14 \`wasm-opt -Oz\` minified WASI 0.3 Rust CLI components + direct in-process Rust L2→L1 bridges for \`python3\`/\`python\` and \`node\`/\`qjs\`/\`js\`/\`ts\`/\`tsx\`.
- **Zero L3 fallback**: No \`unkernel\`, no OS sandbox, no Docker sidecar, and zero extra npm runtime dependencies beyond the single platform-specific \`@nanocell/native-min-*\` binary.

\`\`\`bash
npm install @nanocell/lite-core
\`\`\`

\`\`\`ts
import { createNanocell } from '@nanocell/lite-core';

await using cell = createNanocell();
const res = await cell.exec('python3 -c "import yaml; print(yaml.safe_load(\\'a: 42\\'))"', { tier: 'l2' });
console.log(res.stdout);
\`\`\`

Need L3 Linux fallback (\`unkernel\` / Seatbelt / \`bwrap\`) or \`opt-level=3\` native builds? Install \`@nanocell/core\` instead.
`;
fs.writeFileSync(path.join(liteCoreDir, 'README.md'), liteReadme, 'utf8');
fs.copyFileSync(path.join(repoRoot, 'LICENSE'), path.join(liteCoreDir, 'LICENSE'));
fs.copyFileSync(
  path.join(repoRoot, 'THIRD_PARTY_NOTICES.md'),
  path.join(liteCoreDir, 'THIRD_PARTY_NOTICES.md')
);

// Stage `@nanocell/native-min-<platform>` packages for every binary found in `--native-dir`
const stagedNativePkgs = [];
if (nativeDir && fs.existsSync(nativeDir)) {
  for (const p of NATIVE_PLATFORMS) {
    const candidates = [
      path.join(nativeDir, `nanocell.${p.platformTag}.min.node`),
      path.join(nativeDir, `nanocell.${p.platformTag}.node`),
      path.join(nativeDir, p.platformTag, `nanocell.${p.platformTag}.node`),
    ];
    const found = candidates.find((c) => fs.existsSync(c));
    if (!found) continue;

    const pkgDir = path.join(outDir, `native-min-${p.platformTag}`);
    fs.mkdirSync(pkgDir, { recursive: true });
    const binName = `nanocell.${p.platformTag}.node`;
    fs.copyFileSync(found, path.join(pkgDir, binName));
    fs.copyFileSync(path.join(repoRoot, 'LICENSE'), path.join(pkgDir, 'LICENSE'));

    const nativePkgJson = {
      name: p.pkgName,
      version: releaseVersion,
      description: p.description,
      os: p.os,
      cpu: p.cpu,
      ...(p.libc ? { libc: p.libc } : {}),
      main: binName,
      files: [binName, 'LICENSE'],
      license: 'MIT',
      repository: {
        type: 'git',
        url: 'https://github.com/BigOrangeQWQ/nanocell.git',
      },
      homepage: 'https://github.com/BigOrangeQWQ/nanocell#readme',
      publishConfig: {
        access: 'public',
      },
    };
    fs.writeFileSync(
      path.join(pkgDir, 'package.json'),
      JSON.stringify(nativePkgJson, null, 2) + '\n',
      'utf8'
    );
    stagedNativePkgs.push({
      name: p.pkgName,
      dir: pkgDir,
      sizeMb: (fs.statSync(path.join(pkgDir, binName)).size / (1024 * 1024)).toFixed(2),
    });
  }
}

const bundleKb = (fs.statSync(path.join(liteDistDir, 'index.js')).size / 1024).toFixed(1);
console.log(
  `[build-npm-lite] built @nanocell/lite-core@${releaseVersion} (dist/index.js: ${bundleKb} KB, ${wasmFiles.length} wasm: ${(totalWasmBytes / (1024 * 1024)).toFixed(2)} MB) -> ${path.relative(repoRoot, liteCoreDir)}`
);
for (const np of stagedNativePkgs) {
  console.log(
    `  - ${np.name}@${releaseVersion} (${np.sizeMb} MB) -> ${path.relative(repoRoot, np.dir)}`
  );
}
