import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import { SqliteVfs, type VfsQuota } from '@nanocell/vfs';
import { HostAbortedError, HostTimeoutError } from './errors.js';
import { WasiHost, WasmModuleLoader, type JcoInstantiateFn, type WasiRunResult } from './host.js';
import type { PolicyVfsOptions } from './policy.js';

export interface WorkerRunPayload {
  /** Absolute path to the jco-transpiled component JS module. */
  componentModulePath: string;
  /** Directory containing core `.wasm` files for `WasmModuleLoader`. */
  wasmDir: string;
  /** SQLite `.db` path (WAL mode) or `':memory:'`. */
  sqliteFilename: string;
  quota?: VfsQuota;
  policy?: Omit<PolicyVfsOptions, 'onAudit'>;
  componentName?: string;
  args: string[];
  env?: Record<string, string>;
  cwd?: string;
  stdin?: Uint8Array | string;
  maxOutputBytes?: number;
  maxOpenHandles?: number;
  /** Optional absolute path to a JS module exporting `registerHostBinaries(registry)` for child spawning inside the worker. */
  binariesSetupModulePath?: string;
  atomic?: boolean;
  rollbackOnNonZeroExit?: boolean;
}

export interface IsolatedRunOptions extends WorkerRunPayload {
  /** Hard wall-clock timeout in milliseconds; calls `worker.terminate()` to kill CPU infinite loops. */
  timeoutMs?: number;
  signal?: AbortSignal;
}

if (!isMainThread && parentPort && workerData) {
  const payload = workerData as WorkerRunPayload;
  (async () => {
    const vfs = new SqliteVfs({ filename: payload.sqliteFilename, quota: payload.quota });
    try {
      const host = new WasiHost({
        vfs,
        policy: payload.policy,
        maxOpenHandles: payload.maxOpenHandles,
        maxOutputBytes: payload.maxOutputBytes,
      });
      if (payload.binariesSetupModulePath) {
        const setupMod = (await import(payload.binariesSetupModulePath)) as {
          registerHostBinaries?: (registry: typeof host.binaries) => void;
        };
        setupMod.registerHostBinaries?.(host.binaries);
      }
      const loader = new WasmModuleLoader(payload.wasmDir);
      const mod = (await import(payload.componentModulePath)) as { instantiate: JcoInstantiateFn };
      const result = await host.runCliComponent(mod.instantiate, loader.getCoreModule, {
        componentName: payload.componentName,
        args: payload.args,
        env: payload.env,
        cwd: payload.cwd,
        stdin: payload.stdin,
        maxOutputBytes: payload.maxOutputBytes,
        maxOpenHandles: payload.maxOpenHandles,
        atomic: payload.atomic,
        rollbackOnNonZeroExit: payload.rollbackOnNonZeroExit,
      });
      parentPort!.postMessage({ ok: true, result });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const name = err instanceof Error ? err.name : 'Error';
      parentPort!.postMessage({ ok: false, error: { name, message } });
    } finally {
      vfs.close();
    }
  })();
}

/**
 * Execute any WASI 0.3 component inside a dedicated Node.js `worker_threads` Worker.
 * Guarantees hard preemption via `worker.terminate()` even on uncooperative synchronous CPU
 * infinite loops (e.g. `while true; do :; done`) without blocking the host event loop.
 */
export function runCliComponentInWorker(opts: IsolatedRunOptions): Promise<WasiRunResult> {
  if (opts.signal?.aborted) {
    return Promise.reject(new HostAbortedError(opts.signal.reason));
  }

  return new Promise<WasiRunResult>((resolve, reject) => {
    const selfPath = fileURLToPath(import.meta.url);
    // When executed under tsx/vitest from `src/`, point the Node Worker at compiled `dist/worker-runner.js`
    const workerPath = selfPath.endsWith('.ts')
      ? selfPath.replace(/[/\\]src[/\\]worker-runner\.ts$/, '/dist/worker-runner.js')
      : selfPath;
    const worker = new Worker(workerPath, {
      workerData: {
        componentModulePath: opts.componentModulePath,
        wasmDir: opts.wasmDir,
        sqliteFilename: opts.sqliteFilename,
        quota: opts.quota,
        policy: opts.policy,
        componentName: opts.componentName,
        args: opts.args,
        env: opts.env,
        cwd: opts.cwd,
        stdin: opts.stdin,
        maxOutputBytes: opts.maxOutputBytes,
        maxOpenHandles: opts.maxOpenHandles,
        binariesSetupModulePath: opts.binariesSetupModulePath,
        atomic: opts.atomic,
        rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
      } satisfies WorkerRunPayload,
      // Worker threads inherit V8 global flags (including --experimental-wasm-jspi) from parent process
      execArgv: [],
    });

    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const cleanup = () => {
      if (timer !== undefined) clearTimeout(timer);
      opts.signal?.removeEventListener('abort', onAbort);
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      void worker.terminate().finally(() => {
        reject(new HostAbortedError(opts.signal?.reason));
      });
    };

    opts.signal?.addEventListener('abort', onAbort, { once: true });

    if (opts.timeoutMs !== undefined && opts.timeoutMs > 0) {
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        void worker.terminate().finally(() => {
          reject(new HostTimeoutError(opts.timeoutMs!));
        });
      }, opts.timeoutMs);
    }

    worker.on('message', (msg: { ok: boolean; result?: WasiRunResult; error?: { name: string; message: string } }) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (msg.ok && msg.result) {
        resolve(msg.result);
      } else {
        const err = new Error(msg.error?.message ?? 'worker component error');
        if (msg.error?.name) err.name = msg.error.name;
        reject(err);
      }
    });

    worker.on('error', (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    });

    worker.on('exit', (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error(`isolated WASI worker exited unexpectedly with code ${code}`));
    });
  });
}
