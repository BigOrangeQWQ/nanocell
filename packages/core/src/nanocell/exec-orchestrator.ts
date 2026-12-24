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
import type { OsSandboxExecOptions } from '../os-sandbox-loader.js';
import {
  assertValidRequestedRuntime,
  isCurlUnsupportedError,
  isGitUnsupportedError,
  isMontyUnsupportedError,
  isQuickJsUnsupportedError,
  selectShellRuntime,
  type ExecutionRuntime,
} from '../router.js';
import { buildFsOps } from './fs-facade.js';
import type {
  NanocellExecOptions,
  NanocellExecResult,
  NanocellJsExecResult,
  NanocellPolicyExecOptions,
  NanocellPolicyView,
  NanocellPyExecResult,
  NanocellSeedFilesOptions,
  SeedFilesMap,
} from './types.js';
import { PYTHON_SHELL_COMMANDS, QUICKJS_SHELL_COMMANDS } from './virtual-layers.js';

const OS_NATIVE_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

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
  readonly osAvailable: boolean;
  readonly defaultNetwork?: boolean;
  readonly maxOpenHandles?: number;
  readonly maxOutputBytes?: number;
  readonly memoryLimitBytes?: number;
  readonly registerShellInterpreters: boolean;
  readonly userRegisteredTools: ReadonlySet<string>;
  readonly nativeVfs: NativeVfsAdapter | null;
  readonly nativeExecVfs: NativeVfsAdapter | null;
  readonly nativeDevices: NativeDeviceRegistryAdapter | null;
  getNativeEngine(): NativeWasmEngine;
  getBash(): BrushRuntime;
  execJs(code: string, opts?: QuickJsExecOptions): Promise<NanocellJsExecResult>;
  execPy(code: string, opts?: MontyExecOptions): Promise<NanocellPyExecResult>;
  execLinux(
    commandOrArgv: string | readonly [string, ...string[]],
    opts?: OsSandboxExecOptions
  ): Promise<NanocellExecResult>;
  seedFiles(files: SeedFilesMap, opts?: NanocellSeedFilesOptions): void;
}

function osNativeEnv(extra?: Record<string, string>): Record<string, string> {
  return { PATH: OS_NATIVE_PATH, ...(extra ?? {}) };
}

function isMissingInOsSandbox(res: NanocellExecResult): boolean {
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

function clampMemoryLimitBytes(bytes: number | undefined): number | undefined {
  if (bytes === undefined || !Number.isFinite(bytes) || bytes <= 0) return undefined;
  return Math.min(Math.floor(bytes), 0xffff_ffff);
}

export async function execBashScript(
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
  const effectiveMemoryLimitBytes = clampMemoryLimitBytes(
    opts.memoryLimitBytes ?? ctx.memoryLimitBytes
  );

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
      ...(effectiveMemoryLimitBytes !== undefined
        ? { memoryLimitBytes: effectiveMemoryLimitBytes }
        : {}),
      atomic: opts.atomic,
      rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
      allowNetwork: effectiveAllowNetwork,
      networkPolicyJson: opts.networkPolicy ? JSON.stringify(opts.networkPolicy) : undefined,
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
      runtime: 'bash',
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

  const res = await ctx.getBash().exec(script, {
    ...opts,
    cwd: opts.cwd ?? ctx.workDir,
    allowNetwork: effectiveAllowNetwork,
    ...(effectiveMemoryLimitBytes !== undefined
      ? { memoryLimitBytes: effectiveMemoryLimitBytes }
      : {}),
    env: mergedEnv,
  });
  return {
    runtime: 'bash',
    exitCode: res.exitCode,
    stdout: res.stdout,
    stderr: res.stderr,
    stdoutTruncated: res.stdoutTruncated,
    stderrTruncated: res.stderrTruncated,
    durationMs: res.stats.durationMs,
  };
}

/**
 * Run a primary Core Sandbox execution inside an optional snapshot checkpoint, rolling back
 * and escalating to the OS Sandbox when `planEscalation` returns an escalation descriptor.
 */
async function runWithOsFallback<TPrimary extends NanocellExecResult>(
  vfs: Vfs,
  params: {
    allowFallback: boolean;
    snapshotLabel: string;
    escalatedFrom: ExecutionRuntime;
    runPrimary: () => Promise<TPrimary>;
    planEscalation: (primary: TPrimary) => {
      commandOrArgv: string | readonly [string, ...string[]];
      env?: Record<string, string>;
      fallbackOnMissingInOs: boolean;
      ignoreSpawnNotFoundError: boolean;
    } | null;
    runOs: (
      commandOrArgv: string | readonly [string, ...string[]],
      env?: Record<string, string>
    ) => Promise<NanocellExecResult>;
    onEscalate?: () => void;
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
    params.onEscalate?.();

    try {
      const osRes = await params.runOs(plan.commandOrArgv, plan.env);
      if (plan.fallbackOnMissingInOs && isMissingInOsSandbox(osRes)) {
        return primary;
      }
      return {
        ...osRes,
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

function hasNonEmptyList(v: unknown): boolean {
  return Array.isArray(v) && v.length > 0;
}

function hasFineGrainedNetworkRules(
  policy: Record<string, unknown> | undefined
): boolean {
  if (!policy || policy.allowNetwork === false) return false;
  return Boolean(
    policy.defaultDeny === true ||
      (typeof policy.proxyUrl === 'string' && policy.proxyUrl.trim().length > 0) ||
      hasNonEmptyList(policy.allowDomains) ||
      hasNonEmptyList(policy.denyDomains) ||
      hasNonEmptyList(policy.allowCidrs) ||
      hasNonEmptyList(policy.denyCidrs)
  );
}

export async function execRouted(
  ctx: ExecOrchestratorContext,
  scriptOrCode: string,
  opts: NanocellExecOptions = {}
): Promise<NanocellExecResult> {
  const requested = opts.runtime ?? 'auto';
  assertValidRequestedRuntime(requested);
  const cwd = opts.cwd ?? ctx.workDir;
  const effectiveNetworkPolicy =
    requested === 'ts' || requested === 'js'
      ? (opts.quickjs?.networkPolicy ?? opts.networkPolicy)
      : requested === 'py'
        ? (opts.monty?.networkPolicy ?? opts.networkPolicy)
        : opts.networkPolicy;
  const effectiveOsAllowNetwork =
    opts.allowNetwork !== undefined
      ? opts.allowNetwork
      : effectiveNetworkPolicy?.allowNetwork === false
        ? false
        : ctx.defaultNetwork;
  const blocksOsNetworkEscalation =
    effectiveOsAllowNetwork !== false && hasFineGrainedNetworkRules(effectiveNetworkPolicy);
  const runOs = (
    commandOrArgv: string | readonly [string, ...string[]],
    env?: Record<string, string>
  ) => {
    if (blocksOsNetworkEscalation) {
      throw new Error(
        'Cannot execute in OS Sandbox while fine-grained networkPolicy rules are active (OS Sandbox only supports allowNetwork: true/false).'
      );
    }
    return ctx.execLinux(commandOrArgv, {
      cwd,
      env,
      stdin: opts.stdin,
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxOutputBytes: opts.maxOutputBytes,
      atomic: opts.atomic,
      rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
      allowNetwork: effectiveOsAllowNetwork,
    });
  };

  if (requested === 'ts' || requested === 'js') {
    const allowFallback =
      opts.fallbackToOs !== false && ctx.osAvailable && !blocksOsNetworkEscalation;
    const usesEsm = /^\s*(?:import|export)\s/m.test(scriptOrCode);
    const language = opts.quickjs?.language ?? requested;
    return runWithOsFallback(ctx.vfs, {
      allowFallback,
      snapshotLabel: '__nanocell_js_escalate',
      escalatedFrom: language,
      runPrimary: () =>
        ctx.execJs(scriptOrCode, {
          cwd,
          env: opts.env,
          stdin: opts.stdin,
          timeoutMs: opts.timeoutMs,
          signal: opts.signal,
          maxOutputBytes: opts.maxOutputBytes,
          ...(opts.memoryLimitBytes !== undefined
            ? { memoryLimitBytes: opts.memoryLimitBytes }
            : {}),
          onStdoutChunk: opts.onStdoutChunk,
          onStderrChunk: opts.onStderrChunk,
          atomic: opts.atomic,
          rollbackOnError: opts.rollbackOnNonZeroExit ?? true,
          allowNetwork: opts.allowNetwork ?? ctx.defaultNetwork,
          networkPolicy: opts.quickjs?.networkPolicy ?? opts.networkPolicy,
          ...(opts.quickjs ?? {}),
          language,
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
            env: osNativeEnv(opts.env),
            fallbackOnMissingInOs: true,
            ignoreSpawnNotFoundError: true,
          };
        }
        return null;
      },
      runOs,
    });
  }

  if (requested === 'py') {
    const allowFallback =
      opts.fallbackToOs !== false && ctx.osAvailable && !blocksOsNetworkEscalation;
    return runWithOsFallback(ctx.vfs, {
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
          ...(opts.memoryLimitBytes !== undefined
            ? { memoryLimitBytes: opts.memoryLimitBytes }
            : {}),
          onStdoutChunk: opts.onStdoutChunk,
          onStderrChunk: opts.onStderrChunk,
          atomic: opts.atomic,
          rollbackOnError: opts.rollbackOnNonZeroExit ?? true,
          allowNetwork: opts.allowNetwork ?? ctx.defaultNetwork,
          networkPolicy: opts.monty?.networkPolicy ?? opts.networkPolicy,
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
            env: osNativeEnv(opts.env),
            fallbackOnMissingInOs: true,
            ignoreSpawnNotFoundError: true,
          };
        }
        return null;
      },
      runOs,
    });
  }

  const chosen = selectShellRuntime(scriptOrCode, requested, {
    osAvailable: ctx.osAvailable,
  });
  if (chosen === 'os') {
    return runOs(scriptOrCode, opts.env);
  }

  const allowFallback =
    requested === 'auto' &&
    opts.fallbackToOs !== false &&
    ctx.osAvailable &&
    !blocksOsNetworkEscalation;
  return runWithOsFallback(ctx.vfs, {
    allowFallback,
    snapshotLabel: '__nanocell_bash_escalate',
    escalatedFrom: 'bash',
    runPrimary: () =>
      execBashScript(ctx, scriptOrCode, {
        args: opts.args,
        cwd,
        env: opts.env,
        stdin: opts.stdin,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
        maxOutputBytes: opts.maxOutputBytes,
        memoryLimitBytes: opts.memoryLimitBytes,
        onStdoutChunk: opts.onStdoutChunk,
        onStderrChunk: opts.onStderrChunk,
        atomic: opts.atomic,
        rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
        allowNetwork: opts.allowNetwork,
        networkPolicy: opts.networkPolicy,
      }),
    planEscalation: (bashRes) => {
      const isCmdNotFound =
        bashRes.escalationHint === 'command-not-found' ||
        (bashRes.escalationHint === undefined &&
          bashRes.exitCode === 127 &&
          /command not found/i.test(bashRes.stderr));
      const isInterpreterUnsupported =
        bashRes.escalationHint === 'interpreter-unsupported' ||
        (bashRes.escalationHint === undefined &&
          bashRes.exitCode !== 0 &&
          (isMontyUnsupportedError(bashRes.stderr) || isQuickJsUnsupportedError(bashRes.stderr)));
      const isToolUnsupported =
        bashRes.escalationHint === 'tool-unsupported' ||
        (bashRes.escalationHint === undefined &&
          bashRes.exitCode !== 0 &&
          (isCurlUnsupportedError(bashRes.stderr) || isGitUnsupportedError(bashRes.stderr)));

      if (!isCmdNotFound && !isInterpreterUnsupported && !isToolUnsupported) {
        return null;
      }
      return {
        commandOrArgv: scriptOrCode,
        env: isInterpreterUnsupported ? osNativeEnv(opts.env) : opts.env,
        fallbackOnMissingInOs: isInterpreterUnsupported || isToolUnsupported,
        ignoreSpawnNotFoundError: false,
      };
    },
    runOs,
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
      opts: NanocellPolicyExecOptions = {}
    ): Promise<NanocellExecResult> => {
      const effectiveAllowNetwork =
        opts.allowNetwork !== undefined
          ? opts.allowNetwork
          : opts.networkPolicy?.allowNetwork === false
            ? false
            : ctx.defaultNetwork;
      const blocksOsNetworkEscalation =
        effectiveAllowNetwork !== false && hasFineGrainedNetworkRules(opts.networkPolicy);
      const effectiveMemoryLimitBytes = clampMemoryLimitBytes(
        opts.memoryLimitBytes ?? ctx.memoryLimitBytes
      );
      const mergedEnv = {
        ...(ctx.defaultEnv ?? {}),
        ...(ctx.timezone ? { TZ: ctx.timezone } : {}),
        ...(opts.env ?? {}),
      };
      const effectivePolicy: PolicyVfsOptions = { ...policy, onAudit: combinedAudit };

      const buildOsEnv = (baseEnv?: Record<string, string>): Record<string, string> => {
        const sanitized: Record<string, string> = {};
        for (const [k, v] of Object.entries(baseEnv ?? {})) {
          // Strip Core Sandbox guest-only paths so native/Linux OS Sandbox supplies real host paths
          if (k === 'HOME' && v === ctx.homeDir) continue;
          if (k === 'TMPDIR' && v === '/tmp') continue;
          if (k === 'PATH' && v === '/bin:/usr/bin') continue;
          if (k === 'PWD') continue;
          sanitized[k] = v;
        }
        return sanitized;
      };

      const runScopedOs = (
        commandOrArgv: string | readonly [string, ...string[]],
        env?: Record<string, string>
      ) =>
        ctx.execLinux(commandOrArgv, {
          cwd: opts.cwd ?? ctx.workDir,
          env: buildOsEnv(env),
          stdin: opts.stdin,
          timeoutMs: opts.timeoutMs,
          signal: opts.signal,
          maxOutputBytes: opts.maxOutputBytes ?? ctx.maxOutputBytes,
          atomic: opts.atomic,
          rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
          policyOverride: effectivePolicy,
          allowNetwork: effectiveAllowNetwork,
          onStdoutChunk: opts.onStdoutChunk,
          onStderrChunk: opts.onStderrChunk,
        });

      const allowFallback =
        opts.fallbackToOs === true && ctx.osAvailable && !blocksOsNetworkEscalation;
      if (allowFallback) {
        const chosen = selectShellRuntime(script, 'auto', { osAvailable: true });
        if (chosen === 'os') {
          return runScopedOs(script, mergedEnv);
        }
      }

      const runPrimary = async (): Promise<NanocellExecResult> => {
        if (scopedNativeVfs) {
          const res = await ctx.getNativeEngine().execBash(scopedNativeVfs, script, {
            args: opts.args,
            cwd: opts.cwd ?? ctx.workDir,
            env: mergedEnv,
            stdin: opts.stdin,
            timeoutMs: opts.timeoutMs,
            signal: opts.signal,
            maxOutputBytes: opts.maxOutputBytes ?? ctx.maxOutputBytes,
            maxOpenHandles: opts.maxOpenHandles ?? ctx.maxOpenHandles,
            ...(effectiveMemoryLimitBytes !== undefined
              ? { memoryLimitBytes: effectiveMemoryLimitBytes }
              : {}),
            atomic: opts.atomic,
            rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
            allowNetwork: effectiveAllowNetwork,
            networkPolicyJson: opts.networkPolicy ? JSON.stringify(opts.networkPolicy) : undefined,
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
            runtime: 'bash',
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
          policy: effectivePolicy,
          commandBus: ctx.commandBus,
          devices: ctx.devices,
          onAudit: combinedAudit,
          maxOpenHandles: ctx.maxOpenHandles,
          maxOutputBytes: ctx.maxOutputBytes,
        });
        const brush = new BrushRuntime(scopedHost);
        const res = await brush.exec(script, {
          ...opts,
          cwd: opts.cwd ?? ctx.workDir,
          env: mergedEnv,
          allowNetwork: effectiveAllowNetwork,
          networkPolicy: opts.networkPolicy,
          ...(effectiveMemoryLimitBytes !== undefined
            ? { memoryLimitBytes: effectiveMemoryLimitBytes }
            : {}),
        });
        return {
          runtime: 'bash',
          exitCode: res.exitCode,
          stdout: res.stdout,
          stderr: res.stderr,
          stdoutTruncated: res.stdoutTruncated,
          stderrTruncated: res.stderrTruncated,
          durationMs: res.stats.durationMs,
        };
      };

      if (!allowFallback) {
        return runPrimary();
      }

      return runWithOsFallback(ctx.vfs, {
        allowFallback: true,
        snapshotLabel: '__nanocell_policy_bash_escalate',
        escalatedFrom: 'bash',
        onEscalate: opts.onEscalate,
        runPrimary,
        planEscalation: (bashRes) => {
          const isCmdNotFound =
            bashRes.escalationHint === 'command-not-found' ||
            (bashRes.escalationHint === undefined &&
              bashRes.exitCode === 127 &&
              /command not found/i.test(bashRes.stderr));
          const isInterpreterUnsupported =
            bashRes.escalationHint === 'interpreter-unsupported' ||
            (bashRes.escalationHint === undefined &&
              bashRes.exitCode !== 0 &&
              (isMontyUnsupportedError(bashRes.stderr) ||
                isQuickJsUnsupportedError(bashRes.stderr)));
          const isToolUnsupported =
            bashRes.escalationHint === 'tool-unsupported' ||
            (bashRes.escalationHint === undefined &&
              bashRes.exitCode !== 0 &&
              (isCurlUnsupportedError(bashRes.stderr) || isGitUnsupportedError(bashRes.stderr)));

          if (!isCmdNotFound && !isInterpreterUnsupported && !isToolUnsupported) {
            return null;
          }
          return {
            commandOrArgv: script,
            env: isInterpreterUnsupported ? osNativeEnv(mergedEnv) : mergedEnv,
            fallbackOnMissingInOs: isInterpreterUnsupported || isToolUnsupported,
            ignoreSpawnNotFoundError: false,
          };
        },
        runOs: runScopedOs,
      });
    },
  };
}
