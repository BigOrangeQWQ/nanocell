import { spawnSync } from 'node:child_process';
import {
  configToNanocellOptions,
  createNanocell,
  ensureSandboxDir,
  loadSandboxState,
  resolveOsSandboxBackend,
  type Nanocell,
  type NanocellConfigFile,
  type NanocellOsConfig,
  type NanocellMountConfig,
  type OsSandboxBackend,
  type PersistedMount,
} from '../index.js';
import type { ParsedCli } from './args.js';

export function isBrokenPipeError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) return false;
  const code = (err as { code?: unknown }).code;
  return code === 'EPIPE' || code === 'ERR_STREAM_DESTROYED';
}

export async function readAllStdin(): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array | string));
  }
  return chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks);
}

export function writeStreamChunk(stream: NodeJS.WriteStream, chunk: Uint8Array): boolean {
  if (stream.destroyed || !stream.writable) return false;
  try {
    stream.write(chunk);
    return true;
  } catch (err) {
    if (isBrokenPipeError(err)) return false;
    throw err;
  }
}

export function ensureJspiIfNeeded(parsed: ParsedCli): void {
  // JSPI (`WebAssembly.Suspending`) is only required by the optional Wasm-Linux OS Sandbox (`@nanocell/runtime-wasm-os` / `unkernel`, Node 24+).
  // The Core Sandbox (QuickJS/Monty + Brush + WASI toolbox on Rust Wasmtime 51) runs natively without V8 JSPI.
  if (parsed.subcommand !== 'exec') return;
  if (parsed.noOs) return;
  // Only `bash` never escalates to OS Sandbox; `ts`/`js`/`py`/`auto`/`os` may fall back on unsupported features.
  if (parsed.runtime === 'bash') {
    return;
  }
  if (resolveOsSandboxBackend(parsed.osBackend ?? 'wasm-os') !== 'wasm-os') return;
  if ('Suspending' in WebAssembly) return;
  if (process.env.NANOCELL_JSPI_REEXEC === '1') return;

  const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
  if (nodeMajor < 24) return;

  const res = spawnSync(
    process.execPath,
    ['--experimental-wasm-jspi', ...process.argv.slice(1)],
    {
      stdio: 'inherit',
      env: { ...process.env, NANOCELL_JSPI_REEXEC: '1' },
    }
  );
  process.exit(res.status ?? 1);
}

export function openPersistedSandbox(
  sandboxName: string,
  opts: {
    noOs?: boolean;
    memMiB?: number;
    osBackend?: OsSandboxBackend;
    config?: NanocellConfigFile;
  } = {}
): { cell: Nanocell; mounts: PersistedMount[] } {
  const paths = ensureSandboxDir(sandboxName);
  const state = loadSandboxState(sandboxName);

  const mountConfigs: NanocellMountConfig[] = state.mounts.map((m) => ({
    hostDir: m.hostDir,
    guestPath: m.guestPath,
    mode: m.mode,
    upperDbFilename: m.mode === 'cow' ? paths.overlayPath(m.id) : undefined,
  }));

  const baseFromCfg = opts.config ? configToNanocellOptions(opts.config) : {};

  let osConfig: NanocellOsConfig | undefined = baseFromCfg.os;
  if (opts.noOs) {
    osConfig = false;
  } else if (opts.memMiB !== undefined || opts.osBackend !== undefined) {
    const existingOs =
      osConfig && typeof osConfig === 'object' && !('exec' in osConfig) ? osConfig : {};
    osConfig = {
      ...existingOs,
      ...(opts.memMiB !== undefined ? { memoryMiB: opts.memMiB } : {}),
      ...(opts.osBackend !== undefined ? { backend: opts.osBackend } : {}),
    };
  }

  const cell = createNanocell({
    ...baseFromCfg,
    sqliteFilename: paths.vfsPath,
    mounts: mountConfigs.length > 0 ? mountConfigs : undefined,
    ...(osConfig !== undefined ? { os: osConfig } : {}),
  });

  return { cell, mounts: state.mounts };
}
