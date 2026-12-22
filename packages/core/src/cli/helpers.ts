import { spawnSync } from 'node:child_process';
import {
  configToNanocellOptions,
  createNanocell,
  ensureSandboxDir,
  loadSandboxState,
  resolveL3Backend,
  type L3Backend,
  type Nanocell,
  type NanocellConfigFile,
  type NanocellL3Config,
  type NanocellMountConfig,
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
  // JSPI (`WebAssembly.Suspending`) is only required by optional L3 (`@nanocell/runtime-wasm-os` / `unkernel`, Node 24+).
  // L1 (QuickJS/Monty) and L2 (Brush + RIIR on Rust Wasmtime 51) run natively without V8 JSPI.
  if (parsed.subcommand !== 'exec') return;
  if (parsed.noL3) return;
  if (parsed.tier === 'l1' || parsed.tier === 'py' || parsed.tier === 'l2') return;
  if (resolveL3Backend(parsed.l3Backend ?? 'wasm-os') !== 'wasm-os') return;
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
    noL3?: boolean;
    memMiB?: number;
    l3Backend?: L3Backend;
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

  let l3: NanocellL3Config | undefined = baseFromCfg.l3;
  if (opts.noL3) {
    l3 = false;
  } else if (opts.memMiB !== undefined || opts.l3Backend !== undefined) {
    const existingL3 =
      l3 && typeof l3 === 'object' && !('exec' in l3) ? l3 : {};
    l3 = {
      ...existingL3,
      ...(opts.memMiB !== undefined ? { memoryMiB: opts.memMiB } : {}),
      ...(opts.l3Backend !== undefined ? { backend: opts.l3Backend } : {}),
    };
  }

  const cell = createNanocell({
    ...baseFromCfg,
    sqliteFilename: paths.vfsPath,
    mounts: mountConfigs.length > 0 ? mountConfigs : undefined,
    ...(l3 !== undefined ? { l3 } : {}),
  });

  return { cell, mounts: state.mounts };
}
