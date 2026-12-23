import { spawn } from 'node:child_process';
import * as os from 'node:os';
import { performance } from 'node:perf_hooks';
import type { Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostTimeoutError,
  type AuditSink,
  type WasiHost,
} from '@nanocell/wasi-host';
import type { OsSandboxExecOptions, OsSandboxExecResult } from '../os-sandbox-loader.js';
import type { VfsStageMirror } from './vfs-sync.js';

const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;

export interface OsSandboxSubprocessExecParams {
  componentName: string;
  auditArgs: readonly string[];
  snapshotLabel: string;
  host: WasiHost;
  stageMirror: VfsStageMirror | null;
  vfsOverride?: Vfs;
  onAudit?: AuditSink;
  spawnBin: string;
  spawnArgs: readonly string[];
  spawnCwd?: string;
  spawnEnv?: NodeJS.ProcessEnv;
  detached?: boolean;
  execOpts: OsSandboxExecOptions;
}

/**
 * Shared OS Sandbox subprocess execution harness for host-backed runtimes (`NativeOsSandboxRuntime`
 * and `DockerRuntime`): handles atomic VFS snapshots & stage-mirror rollback/sync, bounded
 * stdout/stderr capture, timeout/abort termination (including detached process groups),
 * and exec audit lifecycle events.
 */
export async function runOsSandboxSubprocess(
  params: OsSandboxSubprocessExecParams
): Promise<OsSandboxExecResult> {
  const {
    componentName,
    auditArgs,
    snapshotLabel,
    host,
    stageMirror,
    vfsOverride,
    onAudit,
    spawnBin,
    spawnArgs,
    spawnCwd,
    spawnEnv,
    detached = false,
    execOpts,
  } = params;

  const startMs = performance.now();
  const atomicSnapshot = execOpts.atomic ? host.rawVfs.snapshot(snapshotLabel) : null;
  if (stageMirror) {
    stageMirror.syncOut(vfsOverride);
  }

  onAudit?.({
    ts: Date.now(),
    kind: 'exec.start',
    component: componentName,
    args: [...auditArgs],
  });

  const maxBytes = execOpts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
  let timedOut = false;
  let aborted = false;
  let runError: unknown = null;
  let exitCode = 0;

  try {
    const result = await new Promise<{
      exitCode: number;
      signal: number | null;
      stdout: string;
      stderr: string;
    }>((resolve, reject) => {
      const child = spawn(spawnBin, spawnArgs, {
        cwd: spawnCwd,
        env: spawnEnv,
        stdio: ['pipe', 'pipe', 'pipe'],
        detached,
      });

      const killChild = () => {
        if (detached && child.pid) {
          try {
            process.kill(-child.pid, 'SIGKILL');
            return;
          } catch {
            // fall through to direct kill
          }
        }
        try {
          child.kill('SIGKILL');
        } catch {
          // already exited
        }
      };

      let timer: ReturnType<typeof setTimeout> | undefined;
      const onAbort = () => {
        aborted = true;
        killChild();
      };

      if (execOpts.signal) {
        execOpts.signal.addEventListener('abort', onAbort, { once: true });
      }
      if (execOpts.timeoutMs !== undefined && execOpts.timeoutMs > 0) {
        timer = setTimeout(() => {
          timedOut = true;
          killChild();
        }, execOpts.timeoutMs);
      }

      const outChunks: Buffer[] = [];
      const errChunks: Buffer[] = [];
      let outLen = 0;
      let errLen = 0;

      child.stdout.on('data', (chunk: Buffer) => {
        execOpts.onStdoutChunk?.(chunk);
        if (outLen < maxBytes) {
          const slice =
            outLen + chunk.byteLength > maxBytes
              ? chunk.subarray(0, maxBytes - outLen)
              : chunk;
          outChunks.push(slice);
          outLen += slice.byteLength;
        }
      });
      child.stderr.on('data', (chunk: Buffer) => {
        execOpts.onStderrChunk?.(chunk);
        if (errLen < maxBytes) {
          const slice =
            errLen + chunk.byteLength > maxBytes
              ? chunk.subarray(0, maxBytes - errLen)
              : chunk;
          errChunks.push(slice);
          errLen += slice.byteLength;
        }
      });

      const cleanupListeners = () => {
        if (timer !== undefined) clearTimeout(timer);
        execOpts.signal?.removeEventListener('abort', onAbort);
      };

      child.once('error', (err) => {
        cleanupListeners();
        reject(err);
      });

      child.once('close', (code, sig) => {
        cleanupListeners();
        const sigNum = sig ? (os.constants.signals[sig] ?? 9) : null;
        resolve({
          exitCode: code ?? (sigNum !== null ? 128 + sigNum : 1),
          signal: sigNum,
          stdout: Buffer.concat(outChunks).toString('utf8'),
          stderr: Buffer.concat(errChunks).toString('utf8'),
        });
      });

      if (execOpts.stdin !== undefined) {
        child.stdin.end(
          typeof execOpts.stdin === 'string'
            ? Buffer.from(execOpts.stdin, 'utf8')
            : execOpts.stdin
        );
      } else {
        child.stdin.end();
      }
    });

    if (timedOut) {
      onAudit?.({
        ts: Date.now(),
        kind: 'exec.timeout',
        component: componentName,
        timeoutMs: execOpts.timeoutMs!,
      });
      throw new HostTimeoutError(execOpts.timeoutMs!);
    }
    if (aborted || execOpts.signal?.aborted) {
      onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: componentName });
      throw new HostAbortedError(execOpts.signal?.reason);
    }

    exitCode = result.exitCode;
    const shouldRollback =
      Boolean(atomicSnapshot) && Boolean(execOpts.rollbackOnNonZeroExit) && exitCode !== 0;

    if (stageMirror && !shouldRollback) {
      stageMirror.syncIn(vfsOverride);
    }

    const durationMs = performance.now() - startMs;
    onAudit?.({
      ts: Date.now(),
      kind: 'exec.end',
      component: componentName,
      exitCode,
      durationMs,
    });

    return {
      exitCode,
      signal: result.signal,
      stdout: result.stdout,
      stderr: result.stderr,
      durationMs,
    };
  } catch (err) {
    runError = err;
    throw err;
  } finally {
    if (atomicSnapshot) {
      const shouldRollback =
        runError !== null ||
        timedOut ||
        aborted ||
        (Boolean(execOpts.rollbackOnNonZeroExit) && exitCode !== 0);
      if (shouldRollback) {
        host.rawVfs.rollback(atomicSnapshot.id);
        if (stageMirror) {
          stageMirror.syncOut(vfsOverride);
        }
      }
      try {
        host.rawVfs.deleteSnapshot(atomicSnapshot.id);
      } catch {
        // ignore
      }
    }
  }
}
