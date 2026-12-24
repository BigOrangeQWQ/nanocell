import { spawn, spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { normalizePath, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';
import type {
  OsSandboxExecOptions,
  OsSandboxExecResult,
  OsSandboxRuntimeLike,
} from '../os-sandbox-loader.js';
import { HostCommandBridge } from './command-bridge.js';
import { runOsSandboxSubprocess } from './subprocess-runner.js';
import { VfsStageMirror, deriveHostPolicyPaths, mapHostPathToGuest } from './vfs-sync.js';

const DEFAULT_DOCKER_IMAGE = 'debian:bookworm-slim';
const DEFAULT_DOCKER_MEMORY = '512m';
const DEFAULT_DOCKER_CPUS = '2';
const DEFAULT_DOCKER_PIDS_LIMIT = 256;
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
  readonly bridgeBinHostDir?: string;
  readonly bridgeSocketHostDir?: string;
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
    const guestPath = mapHostPathToGuest(p, spec.hostWorkDir, spec.mountPath);
    args.push('-v', `${p}:${guestPath}:ro`);
  }
  for (const p of spec.writablePaths ?? []) {
    const guestPath = mapHostPathToGuest(p, spec.hostWorkDir, spec.mountPath);
    args.push('-v', `${p}:${guestPath}:rw`);
  }

  if (spec.bridgeBinHostDir || spec.bridgeSocketHostDir) {
    if (spec.bridgeBinHostDir) {
      args.push('-v', `${spec.bridgeBinHostDir}:${GUEST_BRIDGE_DIR}/bin:ro`);
    }
    if (spec.bridgeSocketHostDir) {
      args.push('-v', `${spec.bridgeSocketHostDir}:${GUEST_BRIDGE_DIR}/sock:rw`);
    }
  } else if (spec.bridgeHostDir) {
    args.push('-v', `${spec.bridgeHostDir}/bin:${GUEST_BRIDGE_DIR}/bin:ro`);
    args.push('-v', `${spec.bridgeHostDir}/sock:${GUEST_BRIDGE_DIR}/sock:rw`);
  }

  // Mask denied paths inside the container
  for (const denyPath of spec.denyPaths ?? []) {
    let isDir = false;
    try {
      isDir = fs.statSync(denyPath).isDirectory();
    } catch {
      isDir = false;
    }
    const guestDeny = mapHostPathToGuest(denyPath, spec.hostWorkDir, spec.mountPath);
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
 * Long-lived sidecar Docker container OS Sandbox runtime implementing {@link OsSandboxRuntimeLike}.
 *
 * - **Lazy boot**: zero containers created until the first `exec()` or explicit `boot()`.
 * - **Fast exec (~20-40ms)**: creates ONE hardened sleeping container (`--cap-drop=ALL`,
 *   `--security-opt=no-new-privileges`, `--pids-limit`, `--memory`, `--cpus`, optional
 *   `--network=none`) and runs commands via `docker exec`.
 * - **VFS & Policy alignment**: syncs `@nanocell/vfs` via `VfsStageMirror` (or binds a direct
 *   host workspace), masks denied paths, supports atomic VFS rollback, and bridges
 *   `HostCommandBus` over a mounted Unix domain socket.
 */
export class DockerRuntime implements OsSandboxRuntimeLike {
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
          guestSocketPath: `${GUEST_BRIDGE_DIR}/sock/bus.sock`,
          nodeExecutable: 'node',
          socketMode: 0o666,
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
        bridgeBinHostDir: this.bridge.binDir,
        bridgeSocketHostDir: this.bridge.socketDir,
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
    opts: OsSandboxExecOptions = {}
  ): Promise<OsSandboxExecResult> {
    if (opts.signal?.aborted) {
      throw new HostAbortedError(opts.signal.reason);
    }
    if (opts.policyOverride) {
      throw new Error(
        'DockerRuntime does not support per-exec policyOverride on a running container; construct a scoped DockerRuntime instead.'
      );
    }
    if (opts.allowNetwork === false && this.network) {
      throw new Error(
        'DockerRuntime cannot disable networking per-exec on an online container; construct DockerRuntime with { network: false }.'
      );
    }

    const cid = await this.boot();
    this.bridge?.syncShims();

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

    return runOsSandboxSubprocess({
      componentName: 'docker',
      auditArgs: commandArgv,
      snapshotLabel: '__docker_atomic',
      host: this.host,
      stageMirror: this.stageMirror,
      onAudit: this.onAudit,
      spawnBin: this.dockerBinary,
      spawnArgs: execArgs,
      execOpts: opts,
    });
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
