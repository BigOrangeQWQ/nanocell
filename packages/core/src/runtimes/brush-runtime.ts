import { joinPath, normalizePath, type Vfs } from '@nanocell/vfs';
import {
  WasiHost,
  type PolicyVfsOptions,
  type WasiHostOptions,
  type WasiRunResult,
} from '@nanocell/wasi-host';
import {
  NativeDeviceRegistryAdapter,
  NativeVfsAdapter,
  getSharedNativeEngine,
  isNativeVfsAdapter,
  type NativeBashExecResult,
} from '@nanocell/native';

export interface BrushExecOptions {
  /** Positional parameters (`$1`, `$2`, `$@`, `$#`) for the script. */
  args?: readonly string[];
  /** Environment variables exposed to the shell. */
  env?: Record<string, string>;
  /** Initial working directory inside the VFS. Default: `'/'`. */
  cwd?: string;
  /** Optional stdin payload fed to the shell. */
  stdin?: Uint8Array | string;
  /** Hard execution timeout in milliseconds. */
  timeoutMs?: number;
  /** External AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** Maximum stdout/stderr bytes captured before truncation. */
  maxOutputBytes?: number;
  /** Maximum open WASI descriptors for this run. */
  maxOpenHandles?: number;
  /** Per-execution memory limit in bytes for WASI components and embedded `node`/`python3` bridges. Default: `256 MiB`. */
  memoryLimitBytes?: number;
  /** Optional live streaming stdout callback. */
  onStdoutChunk?: (chunk: Uint8Array) => void;
  /** Optional live streaming stderr callback. */
  onStderrChunk?: (chunk: Uint8Array) => void;
  /** Automatically snapshot VFS before exec and rollback on timeout/error/non-zero exit. */
  atomic?: boolean;
  /** Rollback VFS on non-zero exit when `atomic: true`. */
  rollbackOnNonZeroExit?: boolean;
  /** Allow outbound HTTP/HTTPS requests from WASI HTTP tools (`curl`/`wget`/`xh`). Default: `true`. */
  allowNetwork?: boolean;
  /** Optional granular `NetworkPolicy` (CIDR/domain allow & deny, private IP blocking, HTTP proxy). */
  networkPolicy?: Record<string, unknown>;
}

export type BrushExecResult = WasiRunResult;

export interface BrushIsolatedExecOptions {
  /** SQLite `.db` path (WAL mode) or `':memory:'`. */
  sqliteFilename: string;
  policy?: Omit<PolicyVfsOptions, 'onAudit'>;
  args?: readonly string[];
  env?: Record<string, string>;
  cwd?: string;
  stdin?: Uint8Array | string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  maxOpenHandles?: number;
  atomic?: boolean;
  rollbackOnNonZeroExit?: boolean;
}

function buildNativeDevices(host: WasiHost): NativeDeviceRegistryAdapter {
  const nativeDevs = new NativeDeviceRegistryAdapter({
    randomSeed: host.deviceOptions?.randomSeed,
  });
  for (const [devPath, spec] of host.devices.entries()) {
    nativeDevs.register(devPath, spec);
  }
  return nativeDevs;
}

function mirrorJsVfsTreeToNative(src: Vfs, dst: NativeVfsAdapter, dirPath = '/'): void {
  let entries;
  try {
    entries = src.readdir(dirPath);
  } catch {
    return;
  }
  for (const entry of entries) {
    const full = joinPath(dirPath, entry.name);
    let st;
    try {
      st = src.lstat(full);
    } catch {
      continue;
    }
    if (st.type === 'dir') {
      dst.mkdir(full, { recursive: true, mode: st.mode });
      mirrorJsVfsTreeToNative(src, dst, full);
    } else if (st.type === 'symlink') {
      const target = src.readlink(full);
      dst.symlink(target, full);
    } else {
      const bytes = src.readFile(full);
      dst.writeFile(full, bytes, { mode: st.mode });
    }
  }
}

function syncNativeToJsVfs(nativeVfs: NativeVfsAdapter, jsVfs: Vfs, baseRev: number): void {
  const changes = nativeVfs.getChangesSince(baseRev);
  if (changes.length === 0) return;

  // Collect all touched paths in chronological order and reconcile against current native state
  const seen = new Set<string>();
  const orderedPaths: string[] = [];
  for (const ch of changes) {
    if (!seen.has(ch.path)) {
      seen.add(ch.path);
      orderedPaths.push(ch.path);
    }
  }

  // First remove deleted entries (deepest paths first so files go before parent dirs)
  const toDelete: string[] = [];
  const toUpsert: string[] = [];
  for (const p of orderedPaths) {
    if (p === '/') continue;
    if (!nativeVfs.exists(p)) {
      let existsLstat = false;
      try {
        nativeVfs.lstat(p);
        existsLstat = true;
      } catch {
        existsLstat = false;
      }
      if (!existsLstat) {
        toDelete.push(p);
      } else {
        toUpsert.push(p);
      }
    } else {
      toUpsert.push(p);
    }
  }

  toDelete.sort((a, b) => b.length - a.length);
  for (const p of toDelete) {
    try {
      const st = jsVfs.lstat(p);
      if (st.type === 'dir') {
        jsVfs.rm(p, { recursive: true, force: true });
      } else {
        jsVfs.unlink(p);
      }
    } catch {
      // already absent in JS VFS
    }
  }

  // Upsert parents before children
  toUpsert.sort((a, b) => a.length - b.length);
  for (const p of toUpsert) {
    let st;
    try {
      st = nativeVfs.lstat(p);
    } catch {
      continue;
    }
    if (st.type === 'dir') {
      if (!jsVfs.exists(p)) {
        jsVfs.mkdir(p, { recursive: true, mode: st.mode });
      } else {
        try {
          jsVfs.chmod(p, st.mode);
        } catch {
          // ignore
        }
      }
    } else if (st.type === 'symlink') {
      try {
        jsVfs.rm(p, { recursive: true, force: true });
      } catch {
        // ignore
      }
      jsVfs.symlink(nativeVfs.readlink(p), p);
    } else {
      const bytes = nativeVfs.readFile(p);
      jsVfs.writeFile(p, bytes, { recursive: true, mode: st.mode });
    }
  }
}

function toBrushResult(res: NativeBashExecResult): BrushExecResult {
  return {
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
    stats: {
      peakOpenHandles: res.stats.peakOpenHandles,
      leakedHandlesAfterTeardown: res.stats.leakedHandlesAfterTeardown,
      leakedTimersAfterTeardown: 0,
      durationMs: res.stats.durationMs,
    },
  };
}

/**
 * Shell runtime powered by Wasmtime 51 (`@nanocell/native`) running our forked Rust
 * `brush-core` + 14 pure-Rust WASI 0.3 toolbox components (`coreutils`, `rg`/`grep`, `sed`,
 * `diffutils`, `awk-rs`, `jaq`, `find`, `tar`, `strings`, `curl`, `wget`, `xh`, `git`) plus
 * direct in-process Rust interpreter bridges for `python3`/`python` and `node`/`qjs`/`js`/`ts`/`tsx`.
 */
export class BrushRuntime {
  readonly host: WasiHost;

  constructor(vfsOrHost: Vfs | WasiHost, hostOpts?: Omit<WasiHostOptions, 'vfs'>) {
    this.host =
      vfsOrHost instanceof WasiHost
        ? vfsOrHost
        : new WasiHost({ vfs: vfsOrHost, ...(hostOpts ?? {}) });
  }

  async exec(script: string, opts: BrushExecOptions = {}): Promise<BrushExecResult> {
    const engine = getSharedNativeEngine();
    const cwd = normalizePath(opts.cwd ?? '/');
    const devices = buildNativeDevices(this.host);

    if (isNativeVfsAdapter(this.host.rawVfs)) {
      const execVfs = this.host.policyOptions
        ? this.host.rawVfs.withPolicy(this.host.policyOptions, this.host.auditSink)
        : this.host.rawVfs;
      const res = await engine.execBash(execVfs, script, {
        args: opts.args,
        cwd,
        env: opts.env,
        stdin: opts.stdin,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
        maxOutputBytes: opts.maxOutputBytes ?? this.host.maxOutputBytes,
        maxOpenHandles: opts.maxOpenHandles ?? this.host.maxOpenHandles,
        memoryLimitBytes: opts.memoryLimitBytes,
        atomic: opts.atomic,
        rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
        allowNetwork: opts.allowNetwork,
        networkPolicyJson: opts.networkPolicy ? JSON.stringify(opts.networkPolicy) : undefined,
        onStdoutChunk: opts.onStdoutChunk,
        onStderrChunk: opts.onStderrChunk,
        onAudit: this.host.auditSink,
        commandBus: this.host.commandBus,
        devices,
      });
      return toBrushResult(res);
    }

    // Compatibility bridge for legacy pure-JS Vfs implementations (SqliteVfs / MemoryVfs / OverlayVfs / MountVfs)
    using mirror = NativeVfsAdapter.memory();
    mirrorJsVfsTreeToNative(this.host.rawVfs, mirror);
    const baseRev = mirror.getRev();
    const execVfs = this.host.policyOptions
      ? mirror.withPolicy(this.host.policyOptions, this.host.auditSink)
      : mirror;

    const res = await engine.execBash(execVfs, script, {
      args: opts.args,
      cwd,
      env: opts.env,
      stdin: opts.stdin,
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      maxOutputBytes: opts.maxOutputBytes ?? this.host.maxOutputBytes,
      maxOpenHandles: opts.maxOpenHandles ?? this.host.maxOpenHandles,
      atomic: opts.atomic,
      rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
      allowNetwork: opts.allowNetwork,
      networkPolicyJson: opts.networkPolicy ? JSON.stringify(opts.networkPolicy) : undefined,
      onStdoutChunk: opts.onStdoutChunk,
      onStderrChunk: opts.onStderrChunk,
      onAudit: this.host.auditSink,
      commandBus: this.host.commandBus,
      devices,
    });

    const rolledBack = Boolean(opts.atomic && opts.rollbackOnNonZeroExit && res.exitCode !== 0);
    if (!rolledBack) {
      syncNativeToJsVfs(mirror, this.host.rawVfs, baseRev);
    }

    return toBrushResult(res);
  }

  /**
   * Execute a bash script directly against a disk-backed SQLite `.db` (WAL) on Wasmtime 51
   * with epoch-based hard preemption (even on uncooperative synchronous CPU infinite loops).
   */
  static async execIsolated(
    script: string,
    opts: BrushIsolatedExecOptions
  ): Promise<BrushExecResult> {
    const engine = getSharedNativeEngine();
    const cwd = normalizePath(opts.cwd ?? '/');
    using vfs = NativeVfsAdapter.sqlite({ filename: opts.sqliteFilename });
    const execVfs = opts.policy ? vfs.withPolicy(opts.policy) : vfs;
    const res = await engine.execBash(execVfs, script, {
      args: opts.args,
      cwd,
      env: opts.env,
      stdin: opts.stdin,
      timeoutMs: opts.timeoutMs,
      maxOutputBytes: opts.maxOutputBytes,
      maxOpenHandles: opts.maxOpenHandles,
      atomic: opts.atomic,
      rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
    });
    return toBrushResult(res);
  }
}
