import * as fs from 'node:fs';
import * as os from 'node:os';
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

export type OsSandboxDriver = 'bwrap' | 'seatbelt';

export interface NativeOsSandboxRuntimeOptions extends Omit<WasiHostOptions, 'vfs'> {
  /** Select `'bwrap'` (Linux), `'seatbelt'` (macOS), or `'auto'` (detect for current OS). */
  driver?: 'auto' | OsSandboxDriver;
  /** Guest mount point corresponding to `vfsBasePrefix` (default `'/work'`). */
  mountPath?: string;
  /** VFS subtree exposed to the OS sandbox (default `'/work'`). */
  vfsBasePrefix?: string;
  /**
   * Optional direct host directory to bind instead of staging VFS into a temp mirror.
   * When omitted, `VfsStageMirror` syncs `vfsBasePrefix` to/from a private temp dir.
   */
  hostWorkDir?: string;
  /** Allow outbound/inbound network access inside the OS sandbox (default `true`). */
  network?: boolean;
  /** Additional host directories exposed read-only. */
  extraReadOnlyPaths?: readonly string[];
  /** Additional host directories exposed read-write. */
  extraWritablePaths?: readonly string[];
  /** Additional host paths explicitly denied/masked inside the sandbox. */
  denyPaths?: readonly string[];
  /** Override path to `bwrap` binary (default `'bwrap'`). */
  bwrapBinary?: string;
  /** Override path to `sandbox-exec` binary (default `'/usr/bin/sandbox-exec'`). */
  seatbeltBinary?: string;
  /** Optional audit sink. */
  onAudit?: AuditSink;
}

export interface SeatbeltProfileSpec {
  readonly workDir: string;
  readonly tmpDir: string;
  readonly workDirReadOnly?: boolean;
  readonly network: boolean;
  readonly readOnlyPaths?: readonly string[];
  readonly writablePaths?: readonly string[];
  readonly denyPaths?: readonly string[];
  readonly bridgeSocketPath?: string;
  readonly bridgeBinDir?: string;
  readonly nodeExecDir?: string;
}

export interface BwrapArgsSpec {
  readonly hostWorkDir: string;
  readonly mountPath: string;
  readonly guestCwd: string;
  readonly workDirReadOnly?: boolean;
  readonly network: boolean;
  readonly readOnlyPaths?: readonly string[];
  readonly writablePaths?: readonly string[];
  readonly denyPaths?: readonly string[];
  readonly bridgeDir?: string;
  readonly env: Record<string, string>;
  readonly commandArgv: readonly string[];
}

const DEFAULT_MACOS_RO_ROOTS = [
  '/usr',
  '/bin',
  '/sbin',
  '/System',
  '/Library',
  '/private/etc',
  '/private/var/db',
  '/private/var/select',
  '/dev',
  '/opt/homebrew',
  '/usr/local',
  '/Applications/Xcode.app',
] as const;

function sbplEscape(p: string): string {
  return p.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function expandMacPathVariants(p: string): string[] {
  const abs = path.resolve(p);
  const out = new Set<string>([abs]);
  try {
    out.add(fs.realpathSync(abs));
  } catch {
    // Also add /private prefix variant for macOS symlinks like /var -> /private/var, /tmp -> /private/tmp
    if (abs.startsWith('/var/') || abs === '/var' || abs.startsWith('/tmp/') || abs === '/tmp') {
      out.add(`/private${abs}`);
    }
  }
  return Array.from(out);
}

const SEATBELT_BASE_MACH_SERVICES = [
  'com.apple.system.logger',
  'com.apple.system.opendirectoryd.libinfo',
  'com.apple.system.notification_center',
  'com.apple.cfprefsd.daemon',
  'com.apple.cfprefsd.agent',
  'com.apple.CoreServices.coreservicesd',
  'com.apple.FSEvents',
] as const;

const SEATBELT_NETWORK_MACH_SERVICES = [
  'com.apple.dnssd.service',
  'com.apple.SystemConfiguration.DNSConfiguration',
  'com.apple.SystemConfiguration.configd',
  'com.apple.SecurityServer',
  'com.apple.trustd.agent',
  'com.apple.ocspd',
  'com.apple.networkd',
] as const;

/**
 * Build a deny-by-default macOS Seatbelt SBPL (`sandbox-exec`) profile.
 *
 * Rules are ordered so explicit `(deny ...)` rules come LAST (Seatbelt SBPL evaluates
 * matching rules with last-match precedence, guaranteeing denied subpaths cannot be
 * read or written even inside an allowed parent directory).
 */
export function buildSeatbeltProfile(spec: SeatbeltProfileSpec): string {
  const lines: string[] = [
    '(version 1)',
    '(deny default)',
    '(allow process*)',
    '(allow signal (target self))',
    '(allow sysctl-read)',
    '(allow mach-lookup',
    ...SEATBELT_BASE_MACH_SERVICES.map((svc) => `  (global-name "${svc}")`),
    ...(spec.network
      ? SEATBELT_NETWORK_MACH_SERVICES.map((svc) => `  (global-name "${svc}")`)
      : []),
    ')',
    '(allow file-read-metadata)',
    '(allow file-map-executable)',
  ];

  // Read-only system + explicit RO roots + workspace + tmp
  const readPaths = new Set<string>(DEFAULT_MACOS_RO_ROOTS);
  for (const v of expandMacPathVariants(spec.workDir)) readPaths.add(v);
  for (const v of expandMacPathVariants(spec.tmpDir)) readPaths.add(v);
  if (spec.bridgeBinDir) {
    for (const v of expandMacPathVariants(spec.bridgeBinDir)) readPaths.add(v);
  }
  if (spec.nodeExecDir) {
    for (const v of expandMacPathVariants(spec.nodeExecDir)) readPaths.add(v);
  }
  for (const p of spec.readOnlyPaths ?? []) {
    for (const v of expandMacPathVariants(p)) readPaths.add(v);
  }
  for (const p of spec.writablePaths ?? []) {
    for (const v of expandMacPathVariants(p)) readPaths.add(v);
  }

  lines.push('(allow file-read*');
  lines.push('  (literal "/")');
  for (const p of Array.from(readPaths).sort()) {
    lines.push(`  (subpath "${sbplEscape(p)}")`);
  }
  lines.push(')');

  // Writable paths: tmpDir + workspace (unless read-only) + extra writablePaths + safe /dev sinks
  const writePaths = new Set<string>();
  for (const v of expandMacPathVariants(spec.tmpDir)) writePaths.add(v);
  if (!spec.workDirReadOnly) {
    for (const v of expandMacPathVariants(spec.workDir)) writePaths.add(v);
  }
  for (const p of spec.writablePaths ?? []) {
    for (const v of expandMacPathVariants(p)) writePaths.add(v);
  }

  lines.push('(allow file-write*');
  lines.push('  (literal "/dev/null")');
  lines.push('  (literal "/dev/zero")');
  lines.push('  (literal "/dev/tty")');
  lines.push('  (literal "/dev/dtracehelper")');
  for (const p of Array.from(writePaths).sort()) {
    lines.push(`  (subpath "${sbplEscape(p)}")`);
  }
  lines.push(')');

  // Network policy
  if (spec.network) {
    lines.push('(allow network-outbound)');
    lines.push('(allow network-inbound (local ip))');
    lines.push('(allow system-socket)');
  } else {
    lines.push('(deny network*)');
    if (spec.bridgeSocketPath) {
      for (const v of expandMacPathVariants(spec.bridgeSocketPath)) {
        lines.push(`(allow network-outbound (remote unix-socket (path-literal "${sbplEscape(v)}")))`);
      }
    }
  }

  // Explicit read-only overrides inside writable parents (placed after allow file-write*)
  if (spec.readOnlyPaths && spec.readOnlyPaths.length > 0) {
    lines.push('(deny file-write*');
    for (const p of spec.readOnlyPaths) {
      for (const v of expandMacPathVariants(p)) {
        lines.push(`  (subpath "${sbplEscape(v)}")`);
      }
    }
    lines.push(')');
  }

  // Explicit deny paths placed LAST so they always override broader allow rules
  if (spec.denyPaths && spec.denyPaths.length > 0) {
    lines.push('(deny file-read* file-read-metadata file-write*');
    for (const p of spec.denyPaths) {
      for (const v of expandMacPathVariants(p)) {
        lines.push(`  (subpath "${sbplEscape(v)}")`);
      }
    }
    lines.push(')');
  }

  return `${lines.join('\n')}\n`;
}

/**
 * Build Linux `bwrap` (`bubblewrap`) CLI arguments with namespace isolation,
 * read-only system bind mounts, ephemeral `/tmp`, optional `--unshare-net`,
 * and explicit `/dev/null` / `--tmpfs` masking for denied paths.
 */
export function buildBwrapArgs(spec: BwrapArgsSpec): string[] {
  const args: string[] = [
    '--die-with-parent',
    '--new-session',
    '--unshare-pid',
    '--unshare-ipc',
    '--unshare-uts',
  ];

  if (!spec.network) {
    args.push('--unshare-net');
  }

  args.push(
    '--proc',
    '/proc',
    '--dev',
    '/dev',
    '--tmpfs',
    '/tmp',
    '--ro-bind',
    '/usr',
    '/usr',
    '--ro-bind',
    '/bin',
    '/bin',
    '--ro-bind-try',
    '/lib',
    '/lib',
    '--ro-bind-try',
    '/lib64',
    '/lib64',
    '--ro-bind-try',
    '/sbin',
    '/sbin',
    '--ro-bind-try',
    '/etc',
    '/etc',
    '--ro-bind-try',
    '/opt',
    '/opt'
  );

  // Bind workspace at guest mountPath (e.g. `/work`)
  args.push(spec.workDirReadOnly ? '--ro-bind' : '--bind', spec.hostWorkDir, spec.mountPath);

  for (const p of spec.readOnlyPaths ?? []) {
    const guestPath = mapHostPathToGuest(p, spec.hostWorkDir, spec.mountPath);
    args.push('--ro-bind-try', p, guestPath);
  }
  for (const p of spec.writablePaths ?? []) {
    const guestPath = mapHostPathToGuest(p, spec.hostWorkDir, spec.mountPath);
    args.push('--bind-try', p, guestPath);
  }

  if (spec.bridgeDir) {
    args.push('--ro-bind', spec.bridgeDir, spec.bridgeDir);
  }

  // Mask denied paths at their guest mount destination (files -> /dev/null, directories -> empty tmpfs)
  for (const denyPath of spec.denyPaths ?? []) {
    let isDir = false;
    try {
      isDir = fs.statSync(denyPath).isDirectory();
    } catch {
      isDir = false;
    }
    const guestDeny = mapHostPathToGuest(denyPath, spec.hostWorkDir, spec.mountPath);
    if (isDir) {
      args.push('--tmpfs', guestDeny);
    } else {
      args.push('--ro-bind', '/dev/null', guestDeny);
    }
  }

  args.push('--chdir', spec.guestCwd);

  args.push('--clearenv');
  for (const [k, v] of Object.entries(spec.env)) {
    args.push('--setenv', k, v);
  }

  args.push('--', ...spec.commandArgv);
  return args;
}

function isExecutableAvailable(cmd: string): boolean {
  if (!cmd || cmd.includes('\0')) return false;
  if (cmd.includes('/')) {
    try {
      fs.accessSync(cmd, fs.constants.X_OK);
      return true;
    } catch {
      return false;
    }
  }
  const pathEnv = process.env.PATH ?? '';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    try {
      const candidate = path.join(dir, cmd);
      fs.accessSync(candidate, fs.constants.X_OK);
      if (fs.statSync(candidate).isFile()) {
        return true;
      }
    } catch {
      // continue scanning PATH
    }
  }
  return false;
}

/**
 * Detect whether a native OS sandbox driver (`seatbelt` on macOS, `bwrap` on Linux)
 * is installed and executable on the current host.
 */
export function detectOsSandboxDriver(
  requested: 'auto' | OsSandboxDriver = 'auto',
  opts?: { bwrapBinary?: string; seatbeltBinary?: string }
): OsSandboxDriver | null {
  const bwrapBin = opts?.bwrapBinary ?? 'bwrap';
  const seatbeltBin = opts?.seatbeltBinary ?? '/usr/bin/sandbox-exec';

  if (requested === 'seatbelt') {
    return process.platform === 'darwin' && isExecutableAvailable(seatbeltBin) ? 'seatbelt' : null;
  }
  if (requested === 'bwrap') {
    return process.platform === 'linux' && isExecutableAvailable(bwrapBin) ? 'bwrap' : null;
  }
  if (process.platform === 'darwin' && isExecutableAvailable(seatbeltBin)) {
    return 'seatbelt';
  }
  if (process.platform === 'linux' && isExecutableAvailable(bwrapBin)) {
    return 'bwrap';
  }
  return null;
}

/**
 * Native OS Sandbox runtime supporting Linux `bwrap` (`bubblewrap`) and
 * macOS `seatbelt` (`sandbox-exec`).
 *
 * - ~10ms startup, native host CPU speed, direct access to host toolchains (`git`, `curl`, `uv`, `cargo`, `node`, `make`).
 * - Enforces filesystem isolation, `PolicyVfs` read-only/deny masking, network gating, and hard timeout/abort SIGKILL.
 * - Syncs `@nanocell/vfs` transparently via `VfsStageMirror` (or binds a direct host workspace directory) and bridges `HostCommandBus` over a local Unix socket.
 */
export class NativeOsSandboxRuntime implements OsSandboxRuntimeLike {
  readonly host: WasiHost;
  readonly driver: OsSandboxDriver;
  readonly mountPath: string;

  private readonly vfsBasePrefix: string;
  private readonly directHostWorkDir?: string;
  private readonly network: boolean;
  private readonly extraReadOnlyPaths: readonly string[];
  private readonly extraWritablePaths: readonly string[];
  private readonly denyPaths: readonly string[];
  private readonly bwrapBinary: string;
  private readonly seatbeltBinary: string;
  private readonly onAudit?: AuditSink;

  private stageMirror: VfsStageMirror | null = null;
  private sandboxTmpDir: string | null = null;
  private bridge: HostCommandBridge | null = null;
  private initialized = false;
  private stopped = false;

  constructor(vfsOrHost: Vfs | WasiHost, opts: NativeOsSandboxRuntimeOptions = {}) {
    const {
      driver = 'auto',
      mountPath = '/work',
      vfsBasePrefix = '/work',
      hostWorkDir,
      network = true,
      extraReadOnlyPaths = [],
      extraWritablePaths = [],
      denyPaths = [],
      bwrapBinary = 'bwrap',
      seatbeltBinary = '/usr/bin/sandbox-exec',
      ...hostOpts
    } = opts;

    const detected = detectOsSandboxDriver(driver, { bwrapBinary, seatbeltBinary });
    if (!detected) {
      throw new Error(
        `OS sandbox driver '${driver}' is not available on platform '${process.platform}' ` +
          `(requires /usr/bin/sandbox-exec on macOS or bwrap on Linux).`
      );
    }

    this.host =
      vfsOrHost instanceof WasiHost
        ? vfsOrHost
        : new WasiHost({ vfs: vfsOrHost, ...hostOpts });
    this.driver = detected;
    this.mountPath = normalizePath(mountPath);
    this.vfsBasePrefix = normalizePath(vfsBasePrefix);
    this.directHostWorkDir = hostWorkDir ? fs.realpathSync(path.resolve(hostWorkDir)) : undefined;
    this.network = network;
    this.extraReadOnlyPaths = extraReadOnlyPaths;
    this.extraWritablePaths = extraWritablePaths;
    this.denyPaths = denyPaths;
    this.bwrapBinary = bwrapBinary;
    this.seatbeltBinary = seatbeltBinary;
    this.onAudit = hostOpts.onAudit;
  }

  get booted(): boolean {
    return this.initialized && !this.stopped;
  }

  private async ensureInitialized(): Promise<{ hostWorkDir: string; tmpDir: string }> {
    this.stopped = false;
    if (!this.sandboxTmpDir) {
      const raw = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-os-tmp-'));
      this.sandboxTmpDir = fs.realpathSync(raw);
    }
    if (!this.directHostWorkDir && !this.stageMirror) {
      this.stageMirror = new VfsStageMirror(this.host, this.vfsBasePrefix);
    }
    if (!this.bridge) {
      this.bridge = new HostCommandBridge(this.host.commandBus);
      await this.bridge.start();
    } else {
      this.bridge.syncShims();
    }
    this.initialized = true;
    return {
      hostWorkDir: this.directHostWorkDir ?? this.stageMirror!.stageDir,
      tmpDir: this.sandboxTmpDir,
    };
  }

  private resolveExecCwd(requestedCwd: string | undefined, hostWorkDir: string): string {
    const raw = normalizePath(requestedCwd ?? this.mountPath);
    if (this.driver === 'bwrap') {
      // In bwrap, `hostWorkDir` is mounted directly at `this.mountPath`
      return raw;
    }
    // On macOS Seatbelt (no mount namespace), translate `mountPath` prefix to `hostWorkDir`
    if (raw === this.mountPath) {
      return hostWorkDir;
    }
    if (raw.startsWith(`${this.mountPath}/`)) {
      const rel = raw.slice(this.mountPath.length + 1);
      const target = path.join(hostWorkDir, ...rel.split('/'));
      if (fs.existsSync(target)) {
        return target;
      }
    }
    return hostWorkDir;
  }

  async exec(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: OsSandboxExecOptions = {}
  ): Promise<OsSandboxExecResult> {
    if (opts.signal?.aborted) {
      throw new HostAbortedError(opts.signal.reason);
    }

    const { hostWorkDir, tmpDir } = await this.ensureInitialized();

    const commandArgv: readonly string[] =
      typeof commandOrArgv === 'string'
        ? ['/bin/sh', '-c', commandOrArgv]
        : commandOrArgv;

    const effectiveHost = opts.policyOverride
      ? new WasiHost({
          vfs: this.host.rawVfs,
          policy: opts.policyOverride,
          commandBus: this.host.commandBus,
          devices: this.host.devices,
          onAudit: opts.policyOverride.onAudit ?? this.onAudit,
        })
      : this.host;
    const effectiveNetwork = opts.allowNetwork ?? this.network;

    const derived = deriveHostPolicyPaths(effectiveHost, hostWorkDir, this.vfsBasePrefix);
    const readOnlyPaths = [...this.extraReadOnlyPaths, ...derived.readOnlyPaths];
    const writablePaths = [...this.extraWritablePaths, ...derived.writablePaths];
    const denyPaths = [...this.denyPaths, ...derived.denyPaths];

    const defaultPath =
      process.env.PATH ??
      '/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
    const basePath = opts.env?.PATH ?? defaultPath;
    // Append bridge binDir at the end so native host interpreters win over shims while custom HostCommandBus tools work
    const effectivePath =
      this.bridge && !basePath.split(':').includes(this.bridge.binDir)
        ? `${basePath}:${this.bridge.binDir}`
        : basePath;

    const execCwd = this.resolveExecCwd(opts.cwd, hostWorkDir);
    const env: Record<string, string> = {
      HOME: this.driver === 'bwrap' ? this.mountPath : hostWorkDir,
      TMPDIR: this.driver === 'bwrap' ? '/tmp' : tmpDir,
      LANG: process.env.LANG ?? 'C.UTF-8',
      ...(opts.env ?? {}),
      PATH: effectivePath,
    };

    let spawnBin: string;
    let spawnArgs: string[];
    let spawnCwd: string;

    if (this.driver === 'seatbelt') {
      const profile = buildSeatbeltProfile({
        workDir: hostWorkDir,
        tmpDir,
        workDirReadOnly: derived.workspaceReadOnly,
        network: effectiveNetwork,
        readOnlyPaths,
        writablePaths,
        denyPaths,
        bridgeSocketPath: this.bridge?.socketPath,
        bridgeBinDir: this.bridge?.binDir,
        nodeExecDir: path.dirname(process.execPath),
      });
      spawnBin = this.seatbeltBinary;
      spawnArgs = ['-p', profile, ...commandArgv];
      spawnCwd = execCwd;
    } else {
      spawnBin = this.bwrapBinary;
      spawnArgs = buildBwrapArgs({
        hostWorkDir,
        mountPath: this.mountPath,
        guestCwd: execCwd,
        workDirReadOnly: derived.workspaceReadOnly,
        network: effectiveNetwork,
        readOnlyPaths,
        writablePaths,
        denyPaths,
        bridgeDir: this.bridge?.baseDir,
        env,
        commandArgv,
      });
      spawnCwd = hostWorkDir;
    }

    return runOsSandboxSubprocess({
      componentName: `os-sandbox:${this.driver}`,
      auditArgs: commandArgv,
      snapshotLabel: '__os_sandbox_atomic',
      host: effectiveHost,
      stageMirror: this.stageMirror,
      vfsOverride: opts.policyOverride ? effectiveHost.vfs : undefined,
      onAudit: opts.policyOverride?.onAudit ?? this.onAudit,
      spawnBin,
      spawnArgs,
      spawnCwd,
      spawnEnv: this.driver === 'seatbelt' ? env : process.env,
      detached: true,
      execOpts: opts,
    });
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    this.initialized = false;
    if (this.bridge) {
      await this.bridge.stop();
      this.bridge = null;
    }
    if (this.stageMirror) {
      this.stageMirror.cleanup();
      this.stageMirror = null;
    }
    if (this.sandboxTmpDir) {
      try {
        fs.rmSync(this.sandboxTmpDir, { recursive: true, force: true });
      } catch {
        // ignore
      }
      this.sandboxTmpDir = null;
    }
  }
}
