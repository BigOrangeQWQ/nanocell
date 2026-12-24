import { performance } from 'node:perf_hooks';
import { Context } from '@deepseek-ai/cordis';
import {
  DSH_ENV_PREFIX,
  ShellExecutor,
  type ShellExecRequest,
  type ShellExecSpec,
  type ShellExecution,
  type ShellProcessRead,
  type ShellProcessStatus,
  type ShellProgram,
  type ShellRunResult,
  type ShellSandboxInfo,
} from '@deepseek-ai/dsh-shell';
import type { SandboxMode } from '@deepseek-ai/dsh-sandbox';
import { clampTimeout, deadline, timeoutOf } from '@deepseek-ai/dsh-timeout';
import { HostAbortedError, HostTimeoutError } from '@nanocell/core';
import {
  isSubpathOrEqual,
  promoteToGrantDirectory,
  type HostAccessKind,
} from '@nanocell/harness-runtime';
import { BoundedOutputCollector } from './output-buffer.js';
import type { NanocellExecTimingStatus } from './protocol.js';

function previewCommand(raw: string, maxLen = 160): string {
  const singleLine = raw.replace(/\s+/g, ' ').trim();
  return singleLine.length <= maxLen ? singleLine : `${singleLine.slice(0, maxLen - 1)}…`;
}

const MODEL_FRIENDLY_ENV: Record<string, string> = {
  NO_COLOR: '1',
  TERM: 'dumb',
  PAGER: 'cat',
  GIT_PAGER: 'cat',
};

function assertPositiveFinite(name: string, value: number): void {
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`dsh-nanocell: ${name} must be a positive finite number`);
  }
}

/**
 * DeepSeek Harness `ctx.shell` provider backed by Nanocell's Core Sandbox Wasmtime Brush engine
 * (with 90+ pure-Rust WASI CLI tools, optional ToolPacks like Office/Typst, in-process `python3`
 * with `requests`/`urllib3`/`urllib`/`yaml`/`toml`, and `node`/`qjs`/`js`/`ts`/`tsx` with
 * `fetch`/`axios`/`zod`/`dayjs`) plus automatic OS Sandbox fallback (`cell.os`).
 *
 * Shares the exact same {@link HarnessCell} and 3-layer + `/tmp` mount layout with
 * {@link NanocellFileSystem} (`ctx.fs`), and enforces per-call `SandboxExecutionPolicy`
 * deterministically through `PolicyVfs` with zero-overhead audit-backed denial detection.
 */
export class NanocellShellExecutor extends ShellExecutor {
  static readonly inject = ['nanocell'] as const;

  constructor(ctx: Context) {
    super(ctx);
  }

  override get sandboxMode(): SandboxMode | undefined {
    return this.ctx.nanocell.defaultMode;
  }

  override get program(): ShellProgram {
    return {
      dialect: 'bash',
      executable: 'brush',
    };
  }

  resolve(request: ShellExecRequest): ShellExecSpec {
    const cfg = this.ctx.nanocell.config;
    assertPositiveFinite('timeoutMs', cfg.timeoutMs);
    assertPositiveFinite('maxTimeoutMs', cfg.maxTimeoutMs);
    assertPositiveFinite('maxOutputBytes', cfg.maxOutputBytes);

    const timeoutMs = clampTimeout(
      request.timeoutMs,
      cfg.timeoutMs,
      cfg.maxTimeoutMs,
      'dsh-nanocell: request.timeoutMs'
    );
    const stdoutMaxBytes = request.stdoutMaxBytes ?? cfg.maxOutputBytes;
    assertPositiveFinite('request.stdoutMaxBytes', stdoutMaxBytes);

    const sandboxPolicy = this.ctx.nanocell.resolveExecutionPolicy(request.sandboxPolicy);
    const workdir =
      request.workdir && request.workdir.trim().length > 0
        ? request.workdir
        : sandboxPolicy.workspaceRoot;

    return {
      command: request.command,
      workdir,
      timeoutMs,
      onExpiry: request.onExpiry ?? 'kill',
      stdoutMaxBytes,
      ...(request.signal ? { signal: request.signal } : {}),
      ...(request.stdin !== undefined ? { stdin: request.stdin } : {}),
      ...(request.env !== undefined ? { env: request.env } : {}),
      ...(request.dshEnv !== undefined ? { dshEnv: request.dshEnv } : {}),
      sandboxPolicy,
    };
  }

  async execute(spec: ShellExecSpec): Promise<ShellExecution> {
    const svc = this.ctx.nanocell;
    const policy = svc.resolveExecutionPolicy(spec.sandboxPolicy);
    const { cell } = svc.acquireCell(policy);
    const cfg = svc.config;

    const stdoutCollector = new BoundedOutputCollector(spec.stdoutMaxBytes);
    const stderrCollector = new BoundedOutputCollector(cfg.maxOutputBytes);

    let sandboxDenied = false;
    const deniedHostRequests = new Map<
      string,
      { requestedPath: string; access: HostAccessKind }
    >();
    const view = svc.viewForPolicy(cell, policy, (ev) => {
      if (ev.kind !== 'fs.denied') return;
      sandboxDenied = true;
      if (
        cell.layout.hasHostRoot() &&
        isSubpathOrEqual(ev.path, cell.layout.hostPrefix) &&
        ev.reason !== 'deny rule'
      ) {
        const hostPath = cell.paths.toHostPath(ev.path);
        if (hostPath) {
          const isReadOp =
            ev.op === 'readFile' ||
            ev.op === 'readTextFile' ||
            ev.op === 'readAt' ||
            ev.op === 'readInodeAt';
          const required: HostAccessKind = isReadOp ? 'read' : 'write';
          const { grantDir } = promoteToGrantDirectory(hostPath);
          const prev = deniedHostRequests.get(grantDir);
          if (!prev || (prev.access === 'read' && required === 'write')) {
            deniedHostRequests.set(grantDir, {
              requestedPath: hostPath,
              access: required,
            });
          }
        }
      }
    });

    const killController = new AbortController();
    let deadlineHandle: ReturnType<typeof deadline> | undefined;
    let disarmDeadline = () => {};

    if (spec.onExpiry === 'kill') {
      deadlineHandle = deadline(spec.signal, spec.timeoutMs, 'BASH_TIMEOUT');
      disarmDeadline = () => {
        deadlineHandle?.[Symbol.dispose]();
      };
    }

    const baseSignal = deadlineHandle ? deadlineHandle.signal : spec.signal;
    const execSignal = baseSignal
      ? AbortSignal.any([baseSignal, killController.signal])
      : killController.signal;

    const classifyFirstCause = (): { timedOut: boolean; aborted: boolean } => {
      const timedOut =
        deadlineHandle !== undefined &&
        timeoutOf(deadlineHandle.signal, 'BASH_TIMEOUT') !== undefined;
      const aborted = !timedOut && spec.signal?.aborted === true;
      return { timedOut, aborted };
    };

    // Build scrubbed environment: sandbox defaults -> model-friendly overrides -> caller env (minus DSH_*) -> authoritative dshEnv
    const env: Record<string, string> = {
      ...cell.defaultEnv(),
      ...MODEL_FRIENDLY_ENV,
    };
    if (spec.env) {
      for (const [k, v] of Object.entries(spec.env)) {
        if (!k.startsWith(DSH_ENV_PREFIX)) {
          env[k] = v;
        }
      }
    }
    if (spec.dshEnv) {
      for (const [k, v] of Object.entries(spec.dshEnv)) {
        if (v !== undefined) {
          env[k] = v;
        }
      }
    }

    const mappedGuestCwd = cell.paths.toGuestPath(spec.workdir);
    let guestCwd = cell.workspaceGuestPath;
    try {
      const st = cell.cell.fs.privileged.stat(mappedGuestCwd);
      if (st.type === 'dir') {
        guestCwd = mappedGuestCwd;
      }
    } catch {
      // Fall back to workspace when workdir does not exist inside the sandbox VFS
    }
    if (!env.PWD) {
      env.PWD = guestCwd;
    }

    let stdoutOffset = 0;
    let stderrOffset = 0;
    let providerFailure: { error: unknown; note: string } | undefined;
    let providerFailureReported = false;
    let resultPromise: Promise<ShellRunResult> | undefined;

    const consumeProviderFailure = (): string => {
      if (!providerFailure || providerFailureReported) return '';
      providerFailureReported = true;
      return providerFailure.note;
    };

    const observedStderr = {
      readFrom: (fromByte: number) => {
        if (!providerFailure) {
          return stderrCollector.readFrom(fromByte);
        }
        const noteBytes = Buffer.from(providerFailure.note, 'utf8');
        const start = Math.min(Math.max(0, Math.floor(fromByte)), noteBytes.byteLength);
        return {
          text: noteBytes.subarray(start).toString('utf8'),
          nextOffset: noteBytes.byteLength,
          lossy: false,
        };
      },
    };

    let untrack = () => {};
    const startedAt = performance.now();
    const sessionId = svc.sessionKeyOf(policy);
    const commandPreview = previewCommand(spec.command);

    const run = async (): Promise<void> => {
      let execRuntime = 'bash';
      let escalatedFrom: string | undefined;
      let escalateAtMs: number | undefined;
      let syncMs: number | undefined;
      let timingStatus: NanocellExecTimingStatus = 'completed';

      try {
        if (execSignal.aborted) {
          const { timedOut, aborted } = classifyFirstCause();
          timingStatus = timedOut ? 'timeout' : aborted ? 'aborted' : 'killed';
          proc.status = 'killed';
          proc.exitCode = null;
          proc.signal = 'SIGKILL';
          proc.sandbox = buildSandboxInfo(policy.mode, sandboxDenied);
          return;
        }

        let streamedStdout = false;
        let streamedStderr = false;

        const res = await view.exec(spec.command, {
          cwd: guestCwd,
          env,
          stdin: spec.stdin,
          signal: execSignal,
          allowNetwork: cfg.allowNetwork,
          ...(cfg.networkPolicy ? { networkPolicy: cfg.networkPolicy } : {}),
          fallbackToOs: svc.osSandboxEnabled,
          onEscalate: () => {
            escalateAtMs = performance.now() - startedAt;
            if (stdoutOffset === 0 && stderrOffset === 0) {
              stdoutCollector.reset();
              stderrCollector.reset();
              streamedStdout = false;
              streamedStderr = false;
            }
          },
          maxOutputBytes: Math.max(spec.stdoutMaxBytes, cfg.maxOutputBytes),
          onStdoutChunk: (chunk) => {
            streamedStdout = true;
            stdoutCollector.append(chunk);
          },
          onStderrChunk: (chunk) => {
            streamedStderr = true;
            stderrCollector.append(chunk);
          },
        });
        execRuntime = res.runtime;
        escalatedFrom = res.escalatedFrom;

        // In case an execution path did not fire chunk callbacks, ensure final buffers are captured
        if (!streamedStdout && res.stdout.length > 0) {
          stdoutCollector.appendText(res.stdout);
        }
        if (!streamedStderr && res.stderr.length > 0) {
          stderrCollector.appendText(res.stderr);
        }

        // Record Permission Denied hits into the approval queue and append actionable hints
        if (deniedHostRequests.size > 0 && policy.mode !== 'read-only') {
          const hints: string[] = [];
          for (const [grantDir, info] of deniedHostRequests.entries()) {
            svc.recordDeniedHostAccess({
              hostPath: info.requestedPath,
              access: info.access,
              reason: `Shell command attempted to ${info.access} ${info.requestedPath}`,
              source: 'shell',
              policy,
            });
            hints.push(
              `[nanocell: host ${info.access} access required for "${grantDir}" — call nanocell_request_host_access(path="${grantDir}", access="${info.access}", reason="...") or approve in the Host Access panel]`
            );
          }
          const existingStderr = stderrCollector.readFrom(0).text;
          const prefix =
            existingStderr.length > 0 && !existingStderr.endsWith('\n') ? '\n' : '';
          stderrCollector.appendText(`${prefix}${hints.join('\n')}\n`);
        }

        const { timedOut, aborted } = classifyFirstCause();
        if (timedOut || aborted || killController.signal.aborted) {
          timingStatus = timedOut ? 'timeout' : aborted ? 'aborted' : 'killed';
          proc.status = 'killed';
          proc.exitCode = null;
          proc.signal = 'SIGKILL';
        } else {
          timingStatus = 'completed';
          if (proc.status === 'running') {
            proc.status = 'completed';
          }
          proc.exitCode = res.exitCode;
          proc.signal = null;
          if (!cell.isDisposed) {
            const tSync = performance.now();
            cell.syncWritableMountsIfAuto();
            syncMs = performance.now() - tSync;
          }
        }
        proc.sandbox = buildSandboxInfo(policy.mode, sandboxDenied);
      } catch (err) {
        const { timedOut, aborted } = classifyFirstCause();
        if (
          err instanceof HostTimeoutError ||
          err instanceof HostAbortedError ||
          timedOut ||
          aborted ||
          killController.signal.aborted ||
          proc.status === 'killed'
        ) {
          timingStatus =
            err instanceof HostTimeoutError || timedOut
              ? 'timeout'
              : aborted
                ? 'aborted'
                : killController.signal.aborted
                  ? 'killed'
                  : 'aborted';
          proc.status = 'killed';
          proc.exitCode = null;
          proc.signal = 'SIGKILL';
          proc.sandbox = buildSandboxInfo(policy.mode, sandboxDenied);
          return;
        }

        timingStatus = 'error';
        proc.status = 'killed';
        proc.exitCode = null;
        proc.signal = null;
        let detail = 'unprintable provider failure';
        try {
          detail = err instanceof Error ? err.message : String(err);
        } catch {
          // ignore
        }
        providerFailure = {
          error: err,
          note: `nanocell execution failed before reporting an outcome: ${detail}`,
        };
        proc.sandbox = buildSandboxInfo(policy.mode, sandboxDenied, true);
      } finally {
        disarmDeadline();
        untrack();
        svc.recordExecTiming({
          ts: Date.now(),
          kind: 'shell',
          sessionId,
          mode: policy.mode,
          cwd: guestCwd,
          commandPreview,
          runtime: execRuntime,
          ...(escalatedFrom !== undefined ? { escalatedFrom } : {}),
          ...(escalateAtMs !== undefined ? { escalateAtMs } : {}),
          totalMs: performance.now() - startedAt,
          ...(syncMs !== undefined ? { syncMs } : {}),
          exitCode: proc.exitCode,
          status: timingStatus,
          stdoutBytes: stdoutCollector.length,
          stderrBytes: stderrCollector.length,
          sandboxDenied,
        });
      }
    };

    const proc: ShellExecution = {
      status: 'running' as ShellProcessStatus,
      exitCode: null,
      signal: null,
      observed: {
        stdout: stdoutCollector,
        stderr: observedStderr,
      },
      done: Promise.resolve(),
      readOutput: (): ShellProcessRead => {
        const out = stdoutCollector.readFrom(stdoutOffset);
        const err = stderrCollector.readFrom(stderrOffset);
        stdoutOffset = out.nextOffset;
        stderrOffset = err.nextOffset;

        const failureNote = consumeProviderFailure();
        const failureSep = err.text.length > 0 && !err.text.endsWith('\n') ? '\n' : '';
        const errText =
          err.text + (failureNote.length > 0 ? `${failureSep}${failureNote}` : '');
        const sep = out.text.length > 0 && !out.text.endsWith('\n') ? '\n' : '';
        return {
          delta: out.text + (errText.length > 0 ? `${sep}[stderr]\n${errText}` : ''),
          lossy: out.lossy || err.lossy,
        };
      },
      kill: (): boolean => {
        if (proc.status !== 'running') return false;
        proc.status = 'killed';
        killController.abort(new Error('killed by caller'));
        return true;
      },
      result: (): Promise<ShellRunResult> => {
        resultPromise ??= proc.done.then(() => {
          if (providerFailure !== undefined) {
            throw providerFailure.error;
          }
          const { timedOut, aborted } = classifyFirstCause();
          return {
            exitCode: proc.exitCode,
            signal: proc.signal,
            timedOut,
            aborted,
            timeoutMs: spec.timeoutMs,
            stdout: stdoutCollector.toCollectedOutput(),
            stderr: stderrCollector.toCollectedOutput(),
            sandbox: proc.sandbox,
          };
        });
        return resultPromise;
      },
    };

    const donePromise = run();
    (proc as { done: Promise<void> }).done = donePromise;
    untrack = svc.trackExecution(proc);

    return proc;
  }
}

function buildSandboxInfo(
  mode: SandboxMode,
  denied: boolean,
  runnerFailed?: boolean
): ShellSandboxInfo {
  return {
    mode,
    denied,
    enforcement: 'full',
    ...(runnerFailed ? { runnerFailed: true } : {}),
  };
}
