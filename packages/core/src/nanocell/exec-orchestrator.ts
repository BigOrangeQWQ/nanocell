import type {
  NativeDeviceRegistryAdapter,
  NativeVfsAdapter,
  NativeWasmEngine,
} from '@nanocell/native';
import {
  BrushRuntime,
  type BrushExecOptions,
  type MontyExecOptions,
  type QuickJsExecOptions,
} from '../runtimes/index.js';
import type { Vfs } from '@nanocell/vfs';
import {
  PolicyVfs,
  WasiHost,
  type AuditSink,
  type HostCommandBus,
  type PolicyVfsOptions,
  type PtcToolBus,
  type VirtualDeviceRegistry,
} from '@nanocell/wasi-host';
import type { L3ExecOptions } from '../l3-loader.js';
import {
  isCurlUnsupportedError,
  isGitUnsupportedError,
  isMontyUnsupportedError,
  isQuickJsUnsupportedError,
  selectShellTier,
} from '../router.js';
import { buildFsOps } from './fs-facade.js';
import type {
  NanocellExecOptions,
  NanocellExecResult,
  NanocellJsExecResult,
  NanocellPolicyView,
  NanocellPyExecResult,
  NanocellSeedFilesOptions,
  SeedFilesMap,
} from './types.js';
import { PYTHON_SHELL_COMMANDS, QUICKJS_SHELL_COMMANDS } from './virtual-layers.js';

const L3_NATIVE_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

export interface ExecOrchestratorContext {
  readonly vfs: Vfs;
  readonly host: WasiHost;
  readonly commandBus: HostCommandBus;
  readonly ptcBus: PtcToolBus;
  readonly devices: VirtualDeviceRegistry;
  readonly auditSink: AuditSink;
  readonly workDir: string;
  readonly homeDir: string;
  readonly timezone?: string;
  readonly defaultEnv?: Readonly<Record<string, string>>;
  readonly ptcToolsDir: string;
  readonly l3Available: boolean;
  readonly defaultNetwork?: boolean;
  readonly maxOpenHandles?: number;
  readonly maxOutputBytes?: number;
  readonly registerShellInterpreters: boolean;
  readonly userRegisteredTools: ReadonlySet<string>;
  readonly nativeVfs: NativeVfsAdapter | null;
  readonly nativeExecVfs: NativeVfsAdapter | null;
  readonly nativeDevices: NativeDeviceRegistryAdapter | null;
  getNativeEngine(): NativeWasmEngine;
  getL2(): BrushRuntime;
  execJs(code: string, opts?: QuickJsExecOptions): Promise<NanocellJsExecResult>;
  execPy(code: string, opts?: MontyExecOptions): Promise<NanocellPyExecResult>;
  execLinux(
    commandOrArgv: string | readonly [string, ...string[]],
    opts?: L3ExecOptions
  ): Promise<NanocellExecResult>;
  seedFiles(files: SeedFilesMap, opts?: NanocellSeedFilesOptions): void;
}

function l3NativeEnv(extra?: Record<string, string>): Record<string, string> {
  return { PATH: L3_NATIVE_PATH, ...(extra ?? {}) };
}

function isMissingInL3(res: NanocellExecResult): boolean {
  return (
    res.exitCode === 127 ||
    (res.exitCode !== 0 &&
      /(?:not found|No such file or directory)/i.test(res.stderr) &&
      !res.stdout)
  );
}

export function getDisabledNativeCommands(ctx: ExecOrchestratorContext): string[] | undefined {
  const disabled = new Set<string>(ctx.userRegisteredTools);
  if (!ctx.registerShellInterpreters) {
    for (const cmd of PYTHON_SHELL_COMMANDS) disabled.add(cmd);
    for (const cmd of QUICKJS_SHELL_COMMANDS) disabled.add(cmd);
  }
  return disabled.size > 0 ? Array.from(disabled) : undefined;
}

export async function execL2Script(
  ctx: ExecOrchestratorContext,
  script: string,
  opts: BrushExecOptions = {}
): Promise<NanocellExecResult> {
  const mergedEnv = {
    ...(ctx.defaultEnv ?? {}),
    HOME: ctx.homeDir,
    TMPDIR: '/tmp',
    ...(ctx.timezone ? { TZ: ctx.timezone } : {}),
    ...(opts.env ?? {}),
  };
  const effectiveAllowNetwork = opts.allowNetwork ?? ctx.defaultNetwork;

  if (ctx.nativeExecVfs) {
    const res = await ctx.getNativeEngine().execBash(ctx.nativeExecVfs, script, {
      args: opts.args,
      cwd: opts.cwd ?? ctx.workDir,
      env: mergedEnv,
      stdin: opts.stdin,
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxOutputBytes: opts.maxOutputBytes ?? ctx.maxOutputBytes,
      maxOpenHandles: opts.maxOpenHandles ?? ctx.maxOpenHandles,
      atomic: opts.atomic,
      rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
      allowNetwork: effectiveAllowNetwork,
      disabledNativeCommands: getDisabledNativeCommands(ctx),
      onStdoutChunk: opts.onStdoutChunk,
      onStderrChunk: opts.onStderrChunk,
      onAudit: ctx.auditSink,
      commandBus: ctx.commandBus,
      ptcBus: ctx.ptcBus,
      ptcToolsDisplayDir: ctx.ptcToolsDir,
      devices: ctx.nativeDevices ?? undefined,
    });

    return {
      tier: 'l2',
      exitCode: res.exitCode,
      get stdout() {
        return res.stdout;
      },
      get stderr() {
        return res.stderr;
      },
      stdoutBytes: res.stdoutBytes,
      stderrBytes: res.stderrBytes,
      stdoutTruncated: res.stdoutTruncated,
      stderrTruncated: res.stderrTruncated,
      durationMs: res.stats.durationMs,
      ...(res.escalationHint !== undefined ? { escalationHint: res.escalationHint } : {}),
    };
  }

  const res = await ctx.getL2().exec(script, {
    cwd: ctx.workDir,
    allowNetwork: effectiveAllowNetwork,
    ...opts,
    env: mergedEnv,
  });
  return {
    tier: 'l2',
    exitCode: res.exitCode,
    stdout: res.stdout,
    stderr: res.stderr,
    stdoutTruncated: res.stdoutTruncated,
    stderrTruncated: res.stderrTruncated,
    durationMs: res.stats.durationMs,
  };
}

/**
 * Run a primary tier execution inside an optional snapshot checkpoint, rolling back
 * and escalating to L3 Linux when `planEscalation` returns an escalation descriptor.
 */
async function runWithL3Fallback<TPrimary extends NanocellExecResult>(
  vfs: Vfs,
  params: {
    allowFallback: boolean;
    snapshotLabel: string;
    escalatedFrom: 'l1' | 'py' | 'l2';
    runPrimary: () => Promise<TPrimary>;
    planEscalation: (primary: TPrimary) => {
      commandOrArgv: string | readonly [string, ...string[]];
      env?: Record<string, string>;
      fallbackOnMissingInL3: boolean;
      ignoreSpawnNotFoundError: boolean;
    } | null;
    runL3: (
      commandOrArgv: string | readonly [string, ...string[]],
      env?: Record<string, string>
    ) => Promise<NanocellExecResult>;
  }
): Promise<NanocellExecResult> {
  const preSnap = params.allowFallback ? vfs.snapshot(params.snapshotLabel) : null;
  try {
    const primary = await params.runPrimary();
    if (!params.allowFallback) {
      return primary;
    }
    const plan = params.planEscalation(primary);
    if (!plan) {
      return primary;
    }

    if (preSnap) {
      vfs.rollback(preSnap.id);
    }

    try {
      const l3Res = await params.runL3(plan.commandOrArgv, plan.env);
      if (plan.fallbackOnMissingInL3 && isMissingInL3(l3Res)) {
        return primary;
      }
      return {
        ...l3Res,
        escalatedFrom: params.escalatedFrom,
      };
    } catch (err) {
      if (plan.ignoreSpawnNotFoundError) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/ENOENT|not found|No such file/i.test(msg)) {
          return primary;
        }
      }
      throw err;
    }
  } finally {
    if (preSnap) {
      try {
        vfs.deleteSnapshot(preSnap.id);
      } catch {
        // ignore
      }
    }
  }
}

export async function execTiered(
  ctx: ExecOrchestratorContext,
  scriptOrCode: string,
  opts: NanocellExecOptions = {}
): Promise<NanocellExecResult> {
  const requested = opts.tier ?? 'auto';
  const cwd = opts.cwd ?? ctx.workDir;
  const runL3 = (
    commandOrArgv: string | readonly [string, ...string[]],
    env?: Record<string, string>
  ) =>
    ctx.execLinux(commandOrArgv, {
      cwd,
      env,
      stdin: opts.stdin,
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxOutputBytes: opts.maxOutputBytes,
      atomic: opts.atomic,
      rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
    });

  if (requested === 'l1') {
    const allowFallback = opts.fallbackToL3 !== false && ctx.l3Available;
    const usesEsm = /^\s*(?:import|export)\s/m.test(scriptOrCode);
    return runWithL3Fallback(ctx.vfs, {
      allowFallback,
      snapshotLabel: '__nanocell_l1_escalate',
      escalatedFrom: 'l1',
      runPrimary: () =>
        ctx.execJs(scriptOrCode, {
          cwd,
          env: opts.env,
          stdin: opts.stdin,
          timeoutMs: opts.timeoutMs,
          signal: opts.signal,
          maxOutputBytes: opts.maxOutputBytes,
          onStdoutChunk: opts.onStdoutChunk,
          onStderrChunk: opts.onStderrChunk,
          atomic: opts.atomic,
          rollbackOnError: opts.rollbackOnNonZeroExit ?? true,
          allowNetwork: opts.allowNetwork ?? ctx.defaultNetwork,
          ...(opts.quickjs ?? {}),
        }),
      planEscalation: (res) => {
        const shouldEscalate =
          res.escalationHint === 'quickjs-unsupported' ||
          (res.escalationHint === undefined &&
            res.exitCode !== 0 &&
            isQuickJsUnsupportedError(res.error ?? res.stderr));
        if (shouldEscalate) {
          return {
            commandOrArgv: usesEsm
              ? (['node', '--input-type=module', '-e', scriptOrCode] as const)
              : (['node', '-e', scriptOrCode] as const),
            env: l3NativeEnv(opts.env),
            fallbackOnMissingInL3: true,
            ignoreSpawnNotFoundError: true,
          };
        }
        return null;
      },
      runL3,
    });
  }

  if (requested === 'py') {
    const allowFallback = opts.fallbackToL3 !== false && ctx.l3Available;
    return runWithL3Fallback(ctx.vfs, {
      allowFallback,
      snapshotLabel: '__nanocell_py_escalate',
      escalatedFrom: 'py',
      runPrimary: () =>
        ctx.execPy(scriptOrCode, {
          cwd,
          env: opts.env,
          stdin: opts.stdin,
          timeoutMs: opts.timeoutMs,
          signal: opts.signal,
          maxOutputBytes: opts.maxOutputBytes,
          onStdoutChunk: opts.onStdoutChunk,
          onStderrChunk: opts.onStderrChunk,
          atomic: opts.atomic,
          rollbackOnError: opts.rollbackOnNonZeroExit ?? true,
          allowNetwork: opts.allowNetwork ?? ctx.defaultNetwork,
          ...(opts.monty ?? {}),
        }),
      planEscalation: (res) => {
        const shouldEscalate =
          res.escalationHint === 'monty-unsupported' ||
          (res.escalationHint === undefined &&
            res.exitCode !== 0 &&
            isMontyUnsupportedError(res.error ?? res.stderr));
        if (shouldEscalate) {
          return {
            commandOrArgv: ['python3', '-c', scriptOrCode] as const,
            env: l3NativeEnv(opts.env),
            fallbackOnMissingInL3: true,
            ignoreSpawnNotFoundError: true,
          };
        }
        return null;
      },
      runL3,
    });
  }

  const chosen = selectShellTier(scriptOrCode, requested, {
    l3Available: ctx.l3Available,
  });
  if (chosen === 'l3') {
    return runL3(scriptOrCode, opts.env);
  }

  const allowFallback =
    requested === 'auto' && opts.fallbackToL3 !== false && ctx.l3Available;
  return runWithL3Fallback(ctx.vfs, {
    allowFallback,
    snapshotLabel: '__nanocell_l2_escalate',
    escalatedFrom: 'l2',
    runPrimary: () =>
      execL2Script(ctx, scriptOrCode, {
        args: opts.args,
        cwd,
        env: opts.env,
        stdin: opts.stdin,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
        maxOutputBytes: opts.maxOutputBytes,
        onStdoutChunk: opts.onStdoutChunk,
        onStderrChunk: opts.onStderrChunk,
        atomic: opts.atomic,
        rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
        allowNetwork: opts.allowNetwork,
      }),
    planEscalation: (l2Res) => {
      const isCmdNotFound =
        l2Res.escalationHint === 'command-not-found' ||
        (l2Res.escalationHint === undefined &&
          l2Res.exitCode === 127 &&
          /command not found/i.test(l2Res.stderr));
      const isInterpreterUnsupported =
        l2Res.escalationHint === 'interpreter-unsupported' ||
        (l2Res.escalationHint === undefined &&
          l2Res.exitCode !== 0 &&
          (isMontyUnsupportedError(l2Res.stderr) || isQuickJsUnsupportedError(l2Res.stderr)));
      const isL2ToolUnsupported =
        l2Res.escalationHint === 'tool-unsupported' ||
        (l2Res.escalationHint === undefined &&
          l2Res.exitCode !== 0 &&
          (isCurlUnsupportedError(l2Res.stderr) || isGitUnsupportedError(l2Res.stderr)));

      if (!isCmdNotFound && !isInterpreterUnsupported && !isL2ToolUnsupported) {
        return null;
      }
      return {
        commandOrArgv: scriptOrCode,
        env: isInterpreterUnsupported ? l3NativeEnv(opts.env) : opts.env,
        fallbackOnMissingInL3: isInterpreterUnsupported || isL2ToolUnsupported,
        ignoreSpawnNotFoundError: false,
      };
    },
    runL3,
  });
}

export function createPolicyView(
  ctx: ExecOrchestratorContext,
  policy: PolicyVfsOptions
): NanocellPolicyView {
  const combinedAudit: AuditSink = (ev) => {
    ctx.auditSink(ev);
    policy.onAudit?.(ev);
  };

  // Rust `NativeVfs::with_policy` automatically allows all mounted read-only virtual layers
  // (`/usr/bin`, `/usr/lib/nanocell`, `<homeDir>/nanocell/tools`, etc.) unless overridden.
  const scopedNativeVfs = ctx.nativeVfs
    ? ctx.nativeVfs.withPolicy(policy, combinedAudit)
    : null;
  const scopedVfs: Vfs =
    scopedNativeVfs ??
    new PolicyVfs(ctx.vfs, {
      ...policy,
      onAudit: combinedAudit,
    });
  const scopedFs = buildFsOps(
    ctx.workDir,
    (privileged) => (privileged ? ctx.vfs : scopedVfs),
    (files, seedOpts) => ctx.seedFiles(files, seedOpts)
  );

  return {
    vfs: scopedVfs,
    fs: scopedFs,
    exec: async (
      script: string,
      opts: BrushExecOptions = {}
    ): Promise<NanocellExecResult> => {
      const effectiveAllowNetwork = opts.allowNetwork ?? ctx.defaultNetwork;

      if (scopedNativeVfs) {
        const res = await ctx.getNativeEngine().execBash(scopedNativeVfs, script, {
          args: opts.args,
          cwd: opts.cwd ?? ctx.workDir,
          env: opts.env,
          stdin: opts.stdin,
          timeoutMs: opts.timeoutMs,
          signal: opts.signal,
          maxOutputBytes: opts.maxOutputBytes ?? ctx.maxOutputBytes,
          maxOpenHandles: opts.maxOpenHandles ?? ctx.maxOpenHandles,
          atomic: opts.atomic,
          rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
          allowNetwork: effectiveAllowNetwork,
          disabledNativeCommands: getDisabledNativeCommands(ctx),
          onStdoutChunk: opts.onStdoutChunk,
          onStderrChunk: opts.onStderrChunk,
          onAudit: combinedAudit,
          commandBus: ctx.commandBus,
          ptcBus: ctx.ptcBus,
          ptcToolsDisplayDir: ctx.ptcToolsDir,
          devices: ctx.nativeDevices ?? undefined,
        });
        return {
          tier: 'l2',
          exitCode: res.exitCode,
          get stdout() {
            return res.stdout;
          },
          get stderr() {
            return res.stderr;
          },
          stdoutBytes: res.stdoutBytes,
          stderrBytes: res.stderrBytes,
          stdoutTruncated: res.stdoutTruncated,
          stderrTruncated: res.stderrTruncated,
          durationMs: res.stats.durationMs,
          ...(res.escalationHint !== undefined ? { escalationHint: res.escalationHint } : {}),
        };
      }

      const scopedHost = new WasiHost({
        vfs: ctx.vfs,
        policy: { ...policy, onAudit: combinedAudit },
        commandBus: ctx.commandBus,
        devices: ctx.devices,
        onAudit: combinedAudit,
        maxOpenHandles: ctx.maxOpenHandles,
        maxOutputBytes: ctx.maxOutputBytes,
      });
      const brush = new BrushRuntime(scopedHost);
      const res = await brush.exec(script, {
        cwd: ctx.workDir,
        allowNetwork: effectiveAllowNetwork,
        ...opts,
      });
      return {
        tier: 'l2',
        exitCode: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        stdoutTruncated: res.stdoutTruncated,
        stderrTruncated: res.stderrTruncated,
        durationMs: res.stats.durationMs,
      };
    },
  };
}
