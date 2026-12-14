import { spawn, spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { performance } from 'node:perf_hooks';
import { normalizePath, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostTimeoutError,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';
import type { L3ExecOptions, L3ExecResult, L3RuntimeLike } from '../l3-loader.js';
import { HostCommandBridge } from './command-bridge.js';
import { VfsStageMirror, deriveHostPolicyPaths } from './vfs-sync.js';

const DEFAULT_DOCKER_IMAGE = 'debian:bookworm-slim';
const DEFAULT_DOCKER_MEMORY = '512m';
const DEFAULT_DOCKER_CPUS = '2';
const DEFAULT_DOCKER_PIDS_LIMIT = 256;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const GUEST_BRIDGE_DIR = '/run/nanocell-bus';

export interface DockerRuntimeOptions extends Omit<WasiHostOptions, 'vfs'> {
  /** Container image to boot (default `'debian:bookworm-slim'`). */
  image?: string;
  /** Guest mount point inside the container (default `'/work'`). */
  mountPath?: string;
  /** VFS subtree prefix exposed at `mountPath` (default `'/work'`). */
  vfsBasePrefix?: string;
  /** Optional direct host directory to bind instead of staging VFS into a temp mirror. */
  hostWorkDir?: string;
  /** Allow container networking (`false` passes `--network=none`). Default: `true`. */
  network?: boolean;
  /** Extra host directories bind-mounted read-only. */
  extraReadOnlyPaths?: readonly string[];
  /** Extra host directories bind-mounted read-write. */
  extraWritablePaths?: readonly string[];
  /** Host paths masked inside the container (`/dev/null` for files, empty `tmpfs` for dirs). */
  denyPaths?: readonly string[];
  /** Override `docker` CLI binary (default `'docker'`). */
  dockerBinary?: string;
  /** Container memory limit (default `'512m'`). */
  memory?: string;
  /** Container CPU limit (default `'2'`). */
  cpus?: string;
  /** Container PID limit (default `256`). */
  pidsLimit?: number;
  /** Optional audit sink. */
  onAudit?: AuditSink;
}

export interface DockerCreateArgsSpec {
  readonly image: string;
  readonly cellId: string;
  readonly hostWorkDir: string;
  readonly mountPath: string;
  readonly workDirReadOnly?: boolean;
  readonly network: boolean;
  readonly memory: string;
  readonly cpus: string;
  readonly pidsLimit: number;
  readonly readOnlyPaths?: readonly string[];
  readonly writablePaths?: readonly string[];
  readonly denyPaths?: readonly string[];
  readonly bridgeHostDir?: string;
}

export interface DockerExecArgsSpec {
  readonly containerId: string;
  readonly cwd: string;
  readonly env?: Record<string, string>;
  readonly commandArgv: readonly string[];
}

/**
 * Build hardened `docker create` arguments for a long-lived per-cell sidecar container.
 */
export function buildDockerCreateArgs(spec: DockerCreateArgsSpec): string[] {
  const args: string[] = [
    'create',
    '--init',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--pids-limit',
    String(spec.pidsLimit),
    '--memory',
    spec.memory,
    '--cpus',
    spec.cpus,
    '--label',
    'nanocell.managed=1',
    '--label',
    `nanocell.pid=${process.pid}`,
    '--label',
    `nanocell.cell=${spec.cellId}`,
    '--tmpfs',
    '/tmp:rw,nosuid,nodev,size=64m',
    '--workdir',
    spec.mountPath,
  ];

  if (!spec.network) {
    args.push('--network=none');
  }

  const wsMode = spec.workDirReadOnly ? 'ro' : 'rw';
  args.push('-v', `${spec.hostWorkDir}:${spec.mountPath}:${wsMode}`);

  for (const p of spec.readOnlyPaths ?? []) {
    args.push('-v', `${p}:${p}:ro`);
  }
  for (const p of spec.writablePaths ?? []) {
    args.push('-v', `${p}:${p}:rw`);
  }

  if (spec.bridgeHostDir) {
    args.push('-v', `${spec.bridgeHostDir}:${GUEST_BRIDGE_DIR}:rw`);
  }

  // Mask denied paths inside the container
  for (const denyPath of spec.denyPaths ?? []) {
    let isDir = false;
    try {
      isDir = fs.statSync(denyPath).isDirectory();
    } catch {
      isDir = false;
    }
    const guestDeny = denyPath.startsWith(spec.hostWorkDir)
      ? normalizePath(
          path
            .posix.join(
              spec.mountPath,
              path.relative(spec.hostWorkDir, denyPath).replace(/\\/g, '/')
            )
        )
      : denyPath;
    if (isDir) {
      args.push('--mount', `type=tmpfs,destination=${guestDeny}`);
    } else {
      args.push('-v', `/dev/null:${guestDeny}:ro`);
    }
  }

  args.push(spec.image, 'sleep', 'infinity');
  return args;
}

/**
 * Build `docker exec` arguments for running a command inside the long-lived sidecar container.
 */
export function buildDockerExecArgs(spec: DockerExecArgsSpec): string[] {
  const args: string[] = ['exec', '-i', '-w', spec.cwd];
  if (spec.env) {
    for (const [k, v] of Object.entries(spec.env)) {
      args.push('-e', `${k}=${v}`);
    }
  }
  args.push(spec.containerId, ...spec.commandArgv);
  return args;
}

/**
 * Check whether the `docker` CLI is installed and the Docker daemon is reachable.
 */
export function isDockerAvailable(dockerBinary = 'docker'): boolean {
  const res = spawnSync(dockerBinary, ['info', '--format', '{{.ServerVersion}}'], {
    stdio: 'ignore',
    timeout: 3000,
  });
  return res.status === 0;
}

function runDockerCommand(
  dockerBinary: string,
  args: readonly string[],
  timeoutMs = 30_000
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(dockerBinary, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
      reject(new Error(`docker ${args[0] ?? ''} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    child.stdout.on('data', (c: Buffer) => out.push(c));
    child.stderr.on('data', (c: Buffer) => err.push(c));
    child.once('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      resolve({
        exitCode: code ?? 1,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

/**
 * Long-lived sidecar Docker container L3 Runtime implementing {@link L3RuntimeLike}.
 *
 * - **Lazy boot**: zero containers created until the first `exec()` or explicit `boot()`.
 * - **Fast exec (~20-40ms)**: creates ONE hardened sleeping container (`--cap-drop=ALL`,
 *   `--security-opt=no-new-privileges`, `--pids-limit`, `--memory`, `--cpus`, optional
 *   `--network=none`) and runs commands via `docker exec`.
 * - **VFS & Policy alignment**: syncs `@nanocell/vfs` via `VfsStageMirror` (or binds a direct
 *   host workspace), masks denied paths, supports atomic VFS rollback, and bridges
 *   `HostCommandBus` over a mounted Unix domain socket.
 */
export class DockerRuntime implements L3RuntimeLike {
  readonly host: WasiHost;
  readonly image: string;
  readonly mountPath: string;
  readonly cellId: string;

  private readonly vfsBasePrefix: string;
  private readonly directHostWorkDir?: string;
  private readonly network: boolean;
  private readonly extraReadOnlyPaths: readonly string[];
  private readonly extraWritablePaths: readonly string[];
  private readonly denyPaths: readonly string[];
  private readonly dockerBinary: string;
  private readonly memory: string;
  private readonly cpus: string;
  private readonly pidsLimit: number;
  private readonly onAudit?: AuditSink;

  private containerId: string | null = null;
  private bootPromise: Promise<string> | null = null;
  private stageMirror: VfsStageMirror | null = null;
  private bridge: HostCommandBridge | null = null;
  private exitHook: (() => void) | null = null;
  private stopped = false;

  constructor(vfsOrHost: Vfs | WasiHost, opts: DockerRuntimeOptions = {}) {
    const {
      image = DEFAULT_DOCKER_IMAGE,
      mountPath = '/work',
      vfsBasePrefix = '/work',
      hostWorkDir,
      network = true,
      extraReadOnlyPaths = [],
      extraWritablePaths = [],
      denyPaths = [],
      dockerBinary = 'docker',
      memory = DEFAULT_DOCKER_MEMORY,
      cpus = DEFAULT_DOCKER_CPUS,
      pidsLimit = DEFAULT_DOCKER_PIDS_LIMIT,
      ...hostOpts
    } = opts;

    this.host =
      vfsOrHost instanceof WasiHost
        ? vfsOrHost
        : new WasiHost({ vfs: vfsOrHost, ...hostOpts });
    this.image = image;
    this.mountPath = normalizePath(mountPath);
    this.vfsBasePrefix = normalizePath(vfsBasePrefix);
    this.directHostWorkDir = hostWorkDir ? fs.realpathSync(path.resolve(hostWorkDir)) : undefined;
    this.network = network;
    this.extraReadOnlyPaths = extraReadOnlyPaths;
    this.extraWritablePaths = extraWritablePaths;
    this.denyPaths = denyPaths;
    this.dockerBinary = dockerBinary;
    this.memory = memory;
    this.cpus = cpus;
    this.pidsLimit = pidsLimit;
    this.onAudit = hostOpts.onAudit;
    this.cellId = crypto.randomBytes(6).toString('hex');
  }

  get booted(): boolean {
    return this.containerId !== null && !this.stopped;
  }

  /** Remove any orphaned `nanocell.managed=1` containers belonging to dead host PIDs. */
  static cleanupOrphans(dockerBinary = 'docker'): number {
    const list = spawnSync(
      dockerBinary,
      [
        'ps',
        '-a',
        '--filter',
        'label=nanocell.managed=1',
        '--format',
        '{{.ID}}\t{{.Label "nanocell.pid"}}',
      ],
      { encoding: 'utf8', timeout: 5000 }
    );
    if (list.status !== 0 || !list.stdout) return 0;
    let removed = 0;
    for (const line of list.stdout.split('\n')) {
      const [cid, pidStr] = line.trim().split('\t');
      if (!cid) continue;
      const pid = Number.parseInt(pidStr ?? '', 10);
      let alive = false;
      if (Number.isFinite(pid) && pid > 0) {
        try {
          process.kill(pid, 0);
          alive = true;
        } catch {
          alive = false;
        }
      }
      if (!alive) {
        const rm = spawnSync(dockerBinary, ['rm', '-f', cid], { stdio: 'ignore', timeout: 5000 });
        if (rm.status === 0) removed++;
      }
    }
    return removed;
  }

  async boot(): Promise<string> {
    if (this.containerId && !this.stopped) return this.containerId;
    if (this.bootPromise) return this.bootPromise;

    this.stopped = false;
    this.bootPromise = (async () => {
      if (!this.directHostWorkDir && !this.stageMirror) {
        this.stageMirror = new VfsStageMirror(this.host, this.vfsBasePrefix);
        this.stageMirror.syncOut();
      }
      const hostWorkDir = this.directHostWorkDir ?? this.stageMirror!.stageDir;

      if (!this.bridge) {
        this.bridge = new HostCommandBridge(this.host.commandBus, {
          guestSocketPath: `${GUEST_BRIDGE_DIR}/bus.sock`,
          nodeExecutable: 'node',
        });
        await this.bridge.start();
      } else {
        this.bridge.syncShims();
      }

      const derived = deriveHostPolicyPaths(this.host, hostWorkDir, this.vfsBasePrefix);
      const createArgs = buildDockerCreateArgs({
        image: this.image,
        cellId: this.cellId,
        hostWorkDir,
        mountPath: this.mountPath,
        workDirReadOnly: derived.workspaceReadOnly,
        network: this.network,
        memory: this.memory,
        cpus: this.cpus,
        pidsLimit: this.pidsLimit,
        readOnlyPaths: [...this.extraReadOnlyPaths, ...derived.readOnlyPaths],
        writablePaths: [...this.extraWritablePaths, ...derived.writablePaths],
        denyPaths: [...this.denyPaths, ...derived.denyPaths],
        bridgeHostDir: this.bridge.baseDir,
      });

      const created = await runDockerCommand(this.dockerBinary, createArgs, 60_000);
      if (created.exitCode !== 0) {
        throw new Error(
          `docker create (${this.image}) failed (exit ${created.exitCode}): ${created.stderr.trim()}`
        );
      }
      const cid = created.stdout.trim();
      const started = await runDockerCommand(this.dockerBinary, ['start', cid], 30_000);
      if (started.exitCode !== 0) {
        await runDockerCommand(this.dockerBinary, ['rm', '-f', cid]).catch(() => {});
        throw new Error(
          `docker start (${cid}) failed (exit ${started.exitCode}): ${started.stderr.trim()}`
        );
      }

      this.containerId = cid;
      this.exitHook = () => {
        if (this.containerId) {
          spawnSync(this.dockerBinary, ['rm', '-f', this.containerId], {
            stdio: 'ignore',
            timeout: 3000,
          });
        }
      };
      process.once('exit', this.exitHook);
      return cid;
    })();

    try {
      return await this.bootPromise;
    } catch (err) {
      this.bootPromise = null;
      throw err;
    }
  }

  async exec(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: L3ExecOptions = {}
  ): Promise<L3ExecResult> {
    if (opts.signal?.aborted) {
      throw new HostAbortedError(opts.signal.reason);
    }

    const startMs = performance.now();
    const cid = await this.boot();
    this.bridge?.syncShims();

    const atomicSnapshot = opts.atomic ? this.host.rawVfs.snapshot('__docker_atomic') : null;
    if (this.stageMirror) {
      this.stageMirror.syncOut();
    }

    const commandArgv: readonly string[] =
      typeof commandOrArgv === 'string' ? ['/bin/sh', '-c', commandOrArgv] : commandOrArgv;

    const basePath =
      opts.env?.PATH ?? '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
    const bridgeGuestBin = `${GUEST_BRIDGE_DIR}/bin`;
    const env: Record<string, string> = {
      ...(opts.env ?? {}),
      PATH: basePath.split(':').includes(bridgeGuestBin)
        ? basePath
        : `${basePath}:${bridgeGuestBin}`,
    };

    const execArgs = buildDockerExecArgs({
      containerId: cid,
      cwd: opts.cwd ? normalizePath(opts.cwd) : this.mountPath,
      env,
      commandArgv,
    });

    this.onAudit?.({
      ts: Date.now(),
      kind: 'exec.start',
      component: 'docker',
      args: [...commandArgv],
    });

    const maxBytes = opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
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
        const child = spawn(this.dockerBinary, execArgs, {
          stdio: ['pipe', 'pipe', 'pipe'],
        });

        let timer: ReturnType<typeof setTimeout> | undefined;
        const killExec = () => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
        };
        const onAbort = () => {
          aborted = true;
          killExec();
        };

        if (opts.signal) {
          opts.signal.addEventListener('abort', onAbort, { once: true });
        }
        if (opts.timeoutMs !== undefined && opts.timeoutMs > 0) {
          timer = setTimeout(() => {
            timedOut = true;
            killExec();
          }, opts.timeoutMs);
        }

        const outChunks: Buffer[] = [];
        const errChunks: Buffer[] = [];
        let outLen = 0;
        let errLen = 0;

        child.stdout.on('data', (chunk: Buffer) => {
          if (outLen < maxBytes) {
            const slice =
              outLen + chunk.byteLength > maxBytes ? chunk.subarray(0, maxBytes - outLen) : chunk;
            outChunks.push(slice);
            outLen += slice.byteLength;
          }
        });
        child.stderr.on('data', (chunk: Buffer) => {
          if (errLen < maxBytes) {
            const slice =
              errLen + chunk.byteLength > maxBytes ? chunk.subarray(0, maxBytes - errLen) : chunk;
            errChunks.push(slice);
            errLen += slice.byteLength;
          }
        });

        child.once('error', (err) => {
          if (timer !== undefined) clearTimeout(timer);
          opts.signal?.removeEventListener('abort', onAbort);
          reject(err);
        });

        child.once('close', (code, sig) => {
          if (timer !== undefined) clearTimeout(timer);
          opts.signal?.removeEventListener('abort', onAbort);
          const sigNum = sig ? (os.constants.signals[sig] ?? 9) : null;
          resolve({
            exitCode: code ?? (sigNum !== null ? 128 + sigNum : 1),
            signal: sigNum,
            stdout: Buffer.concat(outChunks).toString('utf8'),
            stderr: Buffer.concat(errChunks).toString('utf8'),
          });
        });

        if (opts.stdin !== undefined) {
          child.stdin.end(
            typeof opts.stdin === 'string' ? Buffer.from(opts.stdin, 'utf8') : opts.stdin
          );
        } else {
          child.stdin.end();
        }
      });

      if (timedOut) {
        this.onAudit?.({
          ts: Date.now(),
          kind: 'exec.timeout',
          component: 'docker',
          timeoutMs: opts.timeoutMs!,
        });
        throw new HostTimeoutError(opts.timeoutMs!);
      }
      if (aborted || opts.signal?.aborted) {
        this.onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: 'docker' });
        throw new HostAbortedError(opts.signal?.reason);
      }

      exitCode = result.exitCode;
      const shouldRollback =
        Boolean(atomicSnapshot) && Boolean(opts.rollbackOnNonZeroExit) && exitCode !== 0;

      if (this.stageMirror && !shouldRollback) {
        this.stageMirror.syncIn();
      }

      const durationMs = performance.now() - startMs;
      this.onAudit?.({
        ts: Date.now(),
        kind: 'exec.end',
        component: 'docker',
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
          (Boolean(opts.rollbackOnNonZeroExit) && exitCode !== 0);
        if (shouldRollback) {
          this.host.rawVfs.rollback(atomicSnapshot.id);
          if (this.stageMirror) {
            this.stageMirror.syncOut();
          }
        }
        try {
          this.host.rawVfs.deleteSnapshot(atomicSnapshot.id);
        } catch {
          // ignore
        }
      }
    }
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    const cid = this.containerId;
    this.containerId = null;
    this.bootPromise = null;
    if (this.exitHook) {
      process.removeListener('exit', this.exitHook);
      this.exitHook = null;
    }
    if (cid) {
      await runDockerCommand(this.dockerBinary, ['rm', '-f', cid], 10_000).catch(() => {});
    }
    if (this.bridge) {
      await this.bridge.stop();
      this.bridge = null;
    }
    if (this.stageMirror) {
      this.stageMirror.cleanup();
      this.stageMirror = null;
    }
  }
}
