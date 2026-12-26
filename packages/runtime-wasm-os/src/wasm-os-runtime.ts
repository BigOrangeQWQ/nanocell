import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  PtyError,
  bundledBoot,
  bundledKernelUrl,
  createKernel,
  loadKernelModule,
  type BlockDevice,
  type CommandsOption,
  type CreateKernelOptions,
  type FetchDistroProgress,
  type HostCommand,
  type HostCommandContext,
  type KernelHandle,
  type Mount,
  type MountsOption,
  type Subprocess,
} from '@nanocell/unkernel';
import { isSubpathOrEqual, normalizePath, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostTimeoutError,
  PolicyVfs,
  WasiHost,
  type AuditSink,
  type PolicyVfsOptions,
  type WasiHostOptions,
} from '@nanocell/wasi-host';
import { fetchDistroSafe } from './distro-cache.js';
import {
  createHardenedNetworkBackend,
  type HardenedNetBackend,
  type WasmOsNetworkPolicy,
} from './network-backend.js';
import { openCompactDataDisk } from './sqlite-overlay-store.js';
import { NanocellUnkernelFs } from './vfs-adapter.js';

const DEFAULT_MOUNT_PATH = '/work';
const DEFAULT_MEMORY_MIB = 128;
/** Debian's `apt` needs headroom (installing git peaks above the 128 MiB busybox baseline). */
const DISTRO_MEMORY_MIB = 256;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
/** Stay well below unkernel's 65,535-byte vsock TTY OPEN frame payload ceiling. */
const MAX_INLINE_SCRIPT_BYTES = 32 * 1024;
/** Handshake timeout when opening a guest subprocess session. */
const DEFAULT_SPAWN_TIMEOUT_MS = 30_000;
/** Grace period to wait for `proc.close()` after SIGKILL before declaring the VM wedged. */
const KILL_CLOSE_GRACE_MS = 1_000;
/** Grace period for `vm.sync()` before `vm.stop()`. */
const STOP_SYNC_TIMEOUT_MS = 2_000;
const UNKERNEL_CMD_BIN_DIR = '/run/kw/bin';
const UNKERNEL_HELPER_BIN_DIR = '/usr/lib/kw/bin';
const textEncoder = new TextEncoder();

/** Built-in Core Sandbox interpreter names excluded from host-command bridging to avoid escalation loops. */
const OS_INTERPRETER_NAMES = new Set(['node', 'qjs', 'js', 'ts', 'tsx', 'python', 'python3']);

/** Linux kernel/OS root paths that must never be shadowed by 9p mounts. */
const OS_RESERVED_ROOT_PATHS = new Set([
  '/',
  '/bin',
  '/boot',
  '/dev',
  '/etc',
  '/lib',
  '/lib64',
  '/proc',
  '/run',
  '/sbin',
  '/sys',
  '/tmp',
  '/usr',
  '/var',
]);

/** Kernel-owned subtrees where even nested 9p mounts are disallowed. */
const OS_KERNEL_PREFIXES = ['/dev', '/proc', '/run', '/sys', '/tmp'] as const;

/** Standard shell interpreters handled directly by the OS Sandbox shell without shebang wrapping. */
const SHELL_INTERPRETERS = new Set([
  'sh',
  'bash',
  'dash',
  'ash',
  'zsh',
  'ksh',
  'brush',
  'nanocell',
]);

function isAllowedOsBridgeCommand(name: string): boolean {
  return (
    name.length > 0 &&
    name !== '.' &&
    name !== '..' &&
    !OS_INTERPRETER_NAMES.has(name) &&
    !name.includes('/') &&
    !name.includes('\\') &&
    !name.startsWith('host.')
  );
}

function isMountableOsGuestPath(guestPath: string): boolean {
  const norm = normalizePath(guestPath);
  if (OS_RESERVED_ROOT_PATHS.has(norm)) return false;
  for (const prefix of OS_KERNEL_PREFIXES) {
    if (isSubpathOrEqual(norm, prefix)) return false;
  }
  return true;
}

/**
 * Parse a non-shell inline shebang (`#!/usr/bin/env python3`, `#!/usr/bin/node`, etc.),
 * matching Core Sandbox's `parse_inline_shebang` / `wrap_shebang_script` semantics.
 */
function wrapNonShellShebangScript(script: string): string | null {
  if (!script.startsWith('#!')) return null;
  const nlIdx = script.indexOf('\n');
  const firstLine = (nlIdx === -1 ? script.slice(2) : script.slice(2, nlIdx)).trim();
  if (!firstLine || firstLine === 'core' || firstLine === 'os') return null;

  const tokens = firstLine.split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return null;
  let cmd = path.posix.basename(tokens[0]!);
  if (cmd === 'env') {
    let i = 1;
    while (i < tokens.length && (tokens[i] === '-S' || tokens[i]!.startsWith('-'))) {
      i += 1;
    }
    if (i >= tokens.length) return null;
    cmd = path.posix.basename(tokens[i]!);
  }
  if (!cmd || SHELL_INTERPRETERS.has(cmd)) return null;

  let delim = 'NANOCELL_SHEBANG_EOF';
  while (script.includes(delim)) {
    delim += '_X';
  }
  const body = script.endsWith('\n') ? script : `${script}\n`;
  return (
    `__nc_sb=$(mktemp "\${TMPDIR:-/tmp}/nanocell-sb-XXXXXX" </dev/null 2>/dev/null || mktemp "$PWD/.nanocell-sb-XXXXXX" </dev/null) || exit 1\n` +
    `cat > "$__nc_sb" <<'${delim}'\n` +
    `${body}${delim}\n` +
    `chmod +x "$__nc_sb" </dev/null\n` +
    `"$__nc_sb" "$@"\n` +
    `__nc_rc=$?\n` +
    `rm -f "$__nc_sb" </dev/null\n` +
    `exit $__nc_rc\n`
  );
}

function ensureUnkernelPathEntries(rawPath: string): string {
  const segments = rawPath.split(':').filter(Boolean);
  const out = [...segments];
  // Append `/run/kw/bin` at the end so native OS binaries win over shims while custom HostCommandBus tools work.
  if (!out.includes(UNKERNEL_CMD_BIN_DIR)) {
    out.push(UNKERNEL_CMD_BIN_DIR);
  }
  if (!out.includes(UNKERNEL_HELPER_BIN_DIR)) {
    out.push(UNKERNEL_HELPER_BIN_DIR);
  }
  return out.join(':');
}

type WithPolicyCapableVfs = Vfs & {
  withPolicy: (opts: PolicyVfsOptions, auditSink?: AuditSink) => Vfs;
};

function hasNativeWithPolicy(vfs: Vfs): vfs is WithPolicyCapableVfs {
  return typeof (vfs as Partial<WithPolicyCapableVfs>).withPolicy === 'function';
}

/**
 * Guest-side shim for `/usr/local/bin/git`: Debian ships `curl` but not `git`, so install it
 * through the image's own package helper the first time it is invoked, then run the real binary.
 */
const GIT_SHIM = `#!/bin/sh
# nanocell: install git on first use, then run the real binary.
if [ ! -x /usr/bin/git ]; then
  if [ -x /usr/local/sbin/kw-apt-install ]; then
    helper=/usr/local/sbin/kw-apt-install
  elif [ -x /etc/kw-apk-install ]; then
    helper=/etc/kw-apk-install
  else
    echo "git: not installed in this Linux image" >&2
    exit 127
  fi
  $helper git >&2 || {
    echo "git: could not install git; enable OS Sandbox networking (os: { network: true }) and retry" >&2
    exit 127
  }
fi
exec /usr/bin/git "$@"
`;

function resolveHostPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === '~') return os.homedir();
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return path.resolve(path.join(os.homedir(), trimmed.slice(2)));
  }
  return path.resolve(trimmed);
}

function defaultDistroCacheDir(): string | undefined {
  const specific = process.env.NANOCELL_CACHE_DIR?.trim();
  if (specific) return path.join(resolveHostPath(specific), 'os-images');
  return undefined;
}

function defaultDataDiskPath(distro: WasmOsDistroName): string {
  const specific = process.env.NANOCELL_DATA_DIR?.trim();
  if (specific) return path.join(resolveHostPath(specific), 'os', `${distro}-data.img`);
  const overrideHome = process.env.NANOCELL_HOME?.trim();
  if (overrideHome) return path.join(resolveHostPath(overrideHome), 'os', `${distro}-data.img`);
  const xdgData = process.env.XDG_DATA_HOME?.trim();
  if (xdgData) return path.join(resolveHostPath(xdgData), 'nanocell', 'os', `${distro}-data.img`);
  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA?.trim();
    if (localAppData) {
      return path.join(resolveHostPath(localAppData), 'nanocell', 'data', 'os', `${distro}-data.img`);
    }
  }
  return path.join(os.homedir(), '.local', 'share', 'nanocell', 'os', `${distro}-data.img`);
}

function parseBoolEnv(raw: string | undefined): boolean | undefined {
  if (raw === undefined) return undefined;
  const v = raw.trim().toLowerCase();
  if (v === '1' || v === 'true' || v === 'yes') return true;
  if (v === '0' || v === 'false' || v === 'no') return false;
  return undefined;
}

function sleepUnref(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });
}

function concatUint8Arrays(chunks: Uint8Array[], total: number): Uint8Array {
  if (chunks.length === 0 || total === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/**
 * Linux userland behind the Wasm-Linux OS Sandbox:
 * - `'debian'` (default): Debian slim with real `curl`, `wget`, `apt`, bash and friends.
 * - `'alpine'`: Alpine minirootfs with `apk` and a busybox `curl` shim.
 * - `'busybox'`: unkernel's bundled base initramfs, no distro.
 */
export type WasmOsDistroName = 'debian' | 'alpine' | 'busybox';

const DISTRO_NAMES: readonly WasmOsDistroName[] = ['debian', 'alpine', 'busybox'];
const DEFAULT_DISTRO: WasmOsDistroName = 'debian';

function isDistroName(value: unknown): value is WasmOsDistroName {
  return typeof value === 'string' && (DISTRO_NAMES as readonly string[]).includes(value);
}

/** Descriptor for an additional VFS subtree to mount inside the Wasm-Linux guest via 9p. */
export interface WasmOsVfsMount {
  readonly guestPath: string;
  readonly readOnly?: boolean;
}

export interface WasmOsRuntimeOptions extends Omit<WasiHostOptions, 'vfs'> {
  /** Guest mount point inside Linux where `@nanocell/vfs` is mounted via 9p. Default: `'/work'`. */
  mountPath?: string;
  /** VFS subtree prefix exposed at `mountPath`. Default: `'/'` (entire VFS). */
  vfsBasePrefix?: string;
  /** Guest home directory (e.g. `'/root'` or `'/home/agent'`) mirrored via 9p and exported as `$HOME`. */
  homeDir?: string;
  /** Additional VFS subtrees mounted via 9p inside Linux (`guestPath -> vfsPrefix`, e.g. skills directories). */
  extraMounts?: Record<string, string>;
  /** Optional dynamic VFS mount resolver supplied by `Nanocell` (host mounts, memory mounts, aliases, skills, stdlib). */
  resolveVfsMounts?: () => readonly WasmOsVfsMount[];
  /** Optional monotonic mutation counter bumped on Core Sandbox execs / untracked VFS writes for 9p cache invalidation. */
  resolveVfsEpoch?: () => number;
  /** Guest Linux RAM in MiB. Default: `256` for the named distro images, `128` for `'busybox'`. */
  memoryMiB?: number;
  /**
   * Linux userland to boot:
   * - `'debian'` (default): real curl/wget/apt userland (~74 MiB image, downloaded once and cached).
   * - `'alpine'`: ~4 MiB Alpine image with apk.
   * - `'busybox'`: unkernel's bundled base initramfs (no download, no distro tools).
   * - an erofs/ext4 image path or URL is passed to `unkernel` as-is.
   *
   * When omitted, `NANOCELL_OS_DISTRO` overrides the default.
   */
  distro?: WasmOsDistroName | CreateKernelOptions['distro'];
  /**
   * Cache directory for downloaded distro images.
   * Defaults to `$NANOCELL_CACHE_DIR/os-images` when `NANOCELL_CACHE_DIR` is set,
   * otherwise unkernel's default (`UNKERNEL_CACHE_DIR` / `~/.cache/unkernel`).
   */
  distroCacheDir?: string;
  /** Progress callback for the one-time distro image download. */
  onDistroProgress?: (progress: FetchDistroProgress) => void;
  /**
   * Keep userland changes (for example `apt-get install git`) across boots by attaching
   * unkernel's persistent data disk. `true` (default for the named `debian`/`alpine` images)
   * stores the disk at `$XDG_DATA_HOME/nanocell/os/<distro>-data.img` (or `~/.local/share/...`,
   * also respecting `NANOCELL_DATA_DIR` / `NANOCELL_HOME`); a string sets an explicit path;
   * `false` keeps every boot ephemeral.
   */
  persist?: boolean | string;
  /**
   * Give the guest an `eth0` backed by Nanocell's hardened network backend (blocks SSRF to
   * cloud metadata/LAN/loopback, caps TCP connections & upload buffers, and disables arbitrary
   * UDP by default). Default `true`; pass `false` (or an explicit `kernelOptions.net`) for an
   * offline sandbox.
   */
  network?: boolean;
  /** Fine-grained network policy for the hardened Wasm-Linux `NetBackend`. */
  networkPolicy?: WasmOsNetworkPolicy;
  /** Optional diagnostics sink for non-fatal problems (e.g. a locked data disk falling back to ephemeral). */
  onWarning?: (message: string) => void;
  /**
   * Enable kwemu runtime JIT (default `false`, or `NANOCELL_OS_JIT=1`).
   * Defaults to `false` for faster cold boot/CLI latency and to prevent `unkernel`'s
   * `JitHost` GC-nudge allocations (up to 4 GiB) from triggering container OOM-kills.
   */
  jit?: boolean;
  /** Optional extra `unkernel` createKernel options. */
  kernelOptions?: Partial<CreateKernelOptions>;
}

export interface WasmOsExecOptions {
  /** Positional arguments (`$1`, `$2`, ...) forwarded when executing a shell script string. */
  args?: readonly string[];
  /** Working directory inside the Linux guest. Default: `mountPath` (`'/work'`). */
  cwd?: string;
  /** Extra environment variables for the guest process. */
  env?: Record<string, string>;
  /** Optional stdin bytes or UTF-8 string. */
  stdin?: Uint8Array | string;
  /** Wall-clock timeout in milliseconds (sends SIGKILL and forcibly releases streams on expiry). */
  timeoutMs?: number;
  /** External AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** Maximum stdout/stderr bytes captured per stream. Default: 256 KiB. */
  maxOutputBytes?: number;
  /** Snapshot VFS before exec and rollback on timeout, abort, exception, or non-zero exit. */
  atomic?: boolean;
  /** Rollback VFS on non-zero exit when `atomic: true`. */
  rollbackOnNonZeroExit?: boolean;
  /** Optional per-call `PolicyVfsOptions` override (used by `NanocellPolicyView`). */
  policyOverride?: PolicyVfsOptions;
  /** Optional per-call network gate (`false` temporarily disables outbound networking for this exec). */
  allowNetwork?: boolean;
  /** Optional live streaming stdout callback. */
  onStdoutChunk?: (chunk: Uint8Array) => void;
  /** Optional live streaming stderr callback. */
  onStderrChunk?: (chunk: Uint8Array) => void;
}

export interface WasmOsExecResult {
  exitCode: number;
  signal: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
}

async function readReadableStreamToBytes(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }
  return concatUint8Arrays(chunks, total);
}

interface MountedVfsEntry {
  readonly guestPath: string;
  readonly adapter: NanocellUnkernelFs;
  readonly readOnly: boolean;
  mount?: Mount;
}

/**
 * OS Sandbox runtime powered by `unkernel` (real Linux kernel compiled to WebAssembly).
 *
 * - **Lazy boot**: constructing `WasmOsRuntime` consumes 0 ms and 0 MB RAM; the Linux
 *   kernel boots on the first `exec()` or explicit `boot()`.
 * - **Direct VFS mount**: mounts `@nanocell/vfs` (including `PolicyVfs`, `homeDir`, dynamic
 *   host/memory/alias mounts, skills, and virtual layers) directly into Linux via 9p — zero
 *   file copying, full SQLite snapshot & rollback compatibility, and per-call `policyOverride` support.
 * - **Hardened execution**: serialized exec queue, streaming `spawn()` with guaranteed
 *   timeout/abort cancellation, SSRF-hardened networking, cross-process data-disk locking,
 *   and automatic crash recovery on unexpected kernel exit.
 */
export class WasmOsRuntime {
  readonly host: WasiHost;
  readonly mountPath: string;
  private readonly vfsBasePrefix: string;
  private readonly homeDir?: string;
  private readonly extraMounts: Readonly<Record<string, string>>;
  private readonly resolveVfsMounts?: () => readonly WasmOsVfsMount[];
  private readonly resolveVfsEpoch?: () => number;
  private readonly memoryMiB: number;
  private readonly distro: WasmOsDistroName | CreateKernelOptions['distro'];
  private readonly distroCacheDir?: string;
  private readonly onDistroProgress?: (progress: FetchDistroProgress) => void;
  private readonly persist?: boolean | string;
  private readonly network: boolean;
  private readonly networkPolicy?: WasmOsNetworkPolicy;
  private readonly onWarning?: (message: string) => void;
  private readonly jit: boolean;
  private readonly extraKernelOptions?: Partial<CreateKernelOptions>;
  private readonly onAudit?: AuditSink;

  private kernel: KernelHandle | null = null;
  private bootPromise: Promise<KernelHandle> | null = null;
  private distroPromise: Promise<CreateKernelOptions['distro']> | null = null;
  private kernelModule: WebAssembly.Module | null = null;
  private dataDisk: BlockDevice | null = null;
  private netBackend: HardenedNetBackend | null = null;
  private readonly mountedVfs = new Map<string, MountedVfsEntry>();
  private readonly mountDevIds = new Map<string, number>();
  private nextMountDevId = 1;
  private sortedDevPrefixes: Array<{ prefix: string; dev: number }> = [];
  private activeAdapterVfs: Vfs;
  private shellPath = '/bin/sh';
  private syncedCommands = new Set<string>();
  private lastObservedVfsRev: number | null = null;
  private lastObservedVfsEpoch: number | null = null;
  private forceDropCachesBeforeNextExec = false;
  private jitNudgeWarned = false;
  private stopped = false;
  private execTail: Promise<void> = Promise.resolve();

  constructor(vfsOrHost: Vfs | WasiHost, opts: WasmOsRuntimeOptions = {}) {
    const {
      mountPath = DEFAULT_MOUNT_PATH,
      vfsBasePrefix = '/',
      homeDir,
      extraMounts,
      resolveVfsMounts,
      resolveVfsEpoch,
      memoryMiB,
      distro,
      distroCacheDir,
      onDistroProgress,
      persist,
      network = true,
      networkPolicy,
      onWarning,
      jit,
      kernelOptions,
      ...hostOpts
    } = opts;

    this.host =
      vfsOrHost instanceof WasiHost
        ? vfsOrHost
        : new WasiHost({ vfs: vfsOrHost, ...hostOpts });
    this.mountPath = normalizePath(mountPath);
    this.vfsBasePrefix = normalizePath(vfsBasePrefix);
    this.homeDir = homeDir ? normalizePath(homeDir) : undefined;
    this.extraMounts = extraMounts ? { ...extraMounts } : {};
    this.resolveVfsMounts = resolveVfsMounts;
    this.resolveVfsEpoch = resolveVfsEpoch;
    this.activeAdapterVfs = this.host.vfs;
    const envDistro = process.env.NANOCELL_OS_DISTRO?.trim();
    this.distro = distro ?? (envDistro ? envDistro : DEFAULT_DISTRO);
    this.memoryMiB =
      memoryMiB ??
      (isDistroName(this.distro) && this.distro !== 'busybox'
        ? DISTRO_MEMORY_MIB
        : DEFAULT_MEMORY_MIB);
    this.distroCacheDir = distroCacheDir?.trim()
      ? resolveHostPath(distroCacheDir)
      : defaultDistroCacheDir();
    this.onDistroProgress = onDistroProgress;
    this.persist =
      typeof persist === 'string' && persist.trim().length > 0
        ? resolveHostPath(persist)
        : persist;
    this.network = network;
    this.networkPolicy = networkPolicy;
    this.onWarning = onWarning ?? ((message) => console.warn(message));
    this.jit = jit ?? parseBoolEnv(process.env.NANOCELL_OS_JIT) ?? false;
    this.extraKernelOptions = kernelOptions;
    this.onAudit = hostOpts.onAudit;
  }

  get booted(): boolean {
    return this.kernel !== null;
  }

  private get isOneToOneVfsMapping(): boolean {
    return this.mountPath === this.vfsBasePrefix;
  }

  private assignDevId(prefix: string): number {
    const norm = normalizePath(prefix);
    const existing = this.mountDevIds.get(norm);
    if (existing !== undefined) return existing;
    const id = this.nextMountDevId++;
    this.mountDevIds.set(norm, id);
    return id;
  }

  private updateDevPrefixes(prefixes: Iterable<string>): void {
    const seen = new Set<string>(['/']);
    this.assignDevId('/');
    for (const p of prefixes) {
      const norm = normalizePath(p);
      seen.add(norm);
      this.assignDevId(norm);
    }
    this.sortedDevPrefixes = Array.from(seen)
      .map((prefix) => ({ prefix, dev: this.mountDevIds.get(prefix)! }))
      .sort((a, b) => b.prefix.length - a.prefix.length);
  }

  private readonly resolveDev = (fullVfsPath: string): number | undefined => {
    const norm = normalizePath(fullVfsPath);
    for (const entry of this.sortedDevPrefixes) {
      if (isSubpathOrEqual(norm, entry.prefix)) {
        return entry.dev;
      }
    }
    return undefined;
  };

  private computeDesiredMounts(): Map<string, { vfsPrefix: string; readOnly: boolean }> {
    const rawCandidates = new Map<string, { vfsPrefix: string; readOnly: boolean }>();
    const devPrefixes = new Set<string>();

    if (this.mountPath !== '/' && isMountableOsGuestPath(this.mountPath)) {
      rawCandidates.set(this.mountPath, { vfsPrefix: this.vfsBasePrefix, readOnly: false });
      devPrefixes.add(this.vfsBasePrefix);
    }

    for (const [guestPathRaw, vfsPrefixRaw] of Object.entries(this.extraMounts)) {
      const guestPath = normalizePath(guestPathRaw);
      const vfsPrefix = normalizePath(vfsPrefixRaw);
      devPrefixes.add(vfsPrefix);
      if (!isMountableOsGuestPath(guestPath)) continue;
      if (!rawCandidates.has(guestPath)) {
        rawCandidates.set(guestPath, { vfsPrefix, readOnly: false });
      }
    }

    const explicitMounts = this.resolveVfsMounts ? this.resolveVfsMounts() : [];
    for (const m of explicitMounts) {
      const norm = normalizePath(m.guestPath);
      devPrefixes.add(norm);
      if (!isMountableOsGuestPath(norm)) continue;
      if (!rawCandidates.has(norm)) {
        rawCandidates.set(norm, { vfsPrefix: norm, readOnly: Boolean(m.readOnly) });
      }
    }

    if (this.isOneToOneVfsMapping) {
      if (this.homeDir && isMountableOsGuestPath(this.homeDir)) {
        devPrefixes.add(this.homeDir);
        if (!rawCandidates.has(this.homeDir) && this.host.rawVfs.exists(this.homeDir)) {
          rawCandidates.set(this.homeDir, { vfsPrefix: this.homeDir, readOnly: false });
        }
      }

      if (this.host.rawVfs.exists('/usr/lib/nanocell') && !rawCandidates.has('/usr/lib/nanocell')) {
        devPrefixes.add('/usr/lib/nanocell');
        rawCandidates.set('/usr/lib/nanocell', { vfsPrefix: '/usr/lib/nanocell', readOnly: true });
      }

      try {
        const rootEntries = this.host.rawVfs.readdir('/');
        for (const entry of rootEntries) {
          if (entry.type !== 'dir') continue;
          const topPath = `/${entry.name}`;
          if (!isMountableOsGuestPath(topPath)) continue;
          if (topPath === '/home') {
            try {
              for (const sub of this.host.rawVfs.readdir('/home')) {
                if (sub.type !== 'dir' || sub.name === 'user') continue;
                const subPath = `/home/${sub.name}`;
                devPrefixes.add(subPath);
                if (!rawCandidates.has(subPath)) {
                  rawCandidates.set(subPath, { vfsPrefix: subPath, readOnly: false });
                }
              }
            } catch {
              // ignore unreadable /home
            }
            continue;
          }
          if (topPath === '/data' && this.dataDisk !== null && !rawCandidates.has('/data')) {
            continue;
          }
          if (
            (topPath === '/mnt' || topPath === '/media' || topPath === '/opt' || topPath === '/srv') &&
            !rawCandidates.has(topPath)
          ) {
            try {
              if (this.host.rawVfs.readdir(topPath).length === 0) continue;
            } catch {
              continue;
            }
          }
          devPrefixes.add(topPath);
          if (!rawCandidates.has(topPath)) {
            rawCandidates.set(topPath, { vfsPrefix: topPath, readOnly: false });
          }
        }
      } catch {
        // ignore if root VFS cannot be listed
      }
    }

    this.updateDevPrefixes(devPrefixes);

    const sortedPaths = Array.from(rawCandidates.keys()).sort((a, b) => a.length - b.length);
    const desired = new Map<string, { vfsPrefix: string; readOnly: boolean }>();
    for (const guestPath of sortedPaths) {
      let coveredByAncestor = false;
      for (const existing of desired.keys()) {
        if (guestPath !== existing && isSubpathOrEqual(guestPath, existing)) {
          const ancestorSpec = desired.get(existing)!;
          if (ancestorSpec.vfsPrefix === existing) {
            coveredByAncestor = true;
            break;
          }
        }
      }
      if (!coveredByAncestor) {
        desired.set(guestPath, rawCandidates.get(guestPath)!);
      }
    }

    return desired;
  }

  private createVfsAdapter(vfsPrefix: string): NanocellUnkernelFs {
    return new NanocellUnkernelFs(this.activeAdapterVfs, vfsPrefix, {
      resolveDev: this.resolveDev,
    });
  }

  private async syncVfsMounts(vm: KernelHandle): Promise<boolean> {
    const desired = this.computeDesiredMounts();
    let changed = false;

    const toRemove = Array.from(this.mountedVfs.keys())
      .filter((p) => !desired.has(p))
      .sort((a, b) => b.length - a.length);
    for (const guestPath of toRemove) {
      const entry = this.mountedVfs.get(guestPath);
      this.mountedVfs.delete(guestPath);
      const handle = entry?.mount ?? vm.mounts.get(guestPath);
      if (handle?.mounted) {
        try {
          await handle.unmount();
        } catch (err) {
          this.onWarning?.(
            `OS Sandbox could not unmount ${guestPath}: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
        }
      }
      changed = true;
    }

    const toAdd = Array.from(desired.entries())
      .filter(([p]) => !this.mountedVfs.has(p))
      .sort(([a], [b]) => a.length - b.length);
    for (const [guestPath, spec] of toAdd) {
      const adapter = this.createVfsAdapter(spec.vfsPrefix);
      try {
        const mount = await vm.mount(guestPath, adapter, { readOnly: spec.readOnly });
        this.mountedVfs.set(guestPath, {
          guestPath,
          adapter,
          readOnly: spec.readOnly,
          mount,
        });
        changed = true;
      } catch (err) {
        this.onWarning?.(
          `OS Sandbox could not mount ${guestPath} over 9p (${
            err instanceof Error ? err.message : String(err)
          }); continuing without this mount.`
        );
      }
    }

    return changed;
  }

  /**
   * Resolve the configured `distro` option into what `unkernel.createKernel()` expects,
   * downloading a named image (Debian/Alpine) once per process and caching it on disk via
   * the hardened `fetchDistroSafe()` fetcher.
   */
  private async resolveDistro(): Promise<CreateKernelOptions['distro']> {
    if (this.distroPromise) return this.distroPromise;
    const promise = (async () => {
      const setting = this.distro;
      if (setting === 'busybox') {
        return undefined;
      }
      if (isDistroName(setting)) {
        try {
          return await fetchDistroSafe(setting, {
            ...(this.distroCacheDir ? { cacheDir: this.distroCacheDir } : {}),
            ...(this.onDistroProgress ? { onProgress: this.onDistroProgress } : {}),
          });
        } catch (err) {
          throw new Error(
            `OS Sandbox ${setting} image is not available: ${err instanceof Error ? err.message : String(err)}. ` +
              `Pre-populate the unkernel cache (\`UNKERNEL_CACHE_DIR\`) or pass \`distro: 'busybox'\` ` +
              `to use unkernel's bundled base shell instead.`,
            { cause: err }
          );
        }
      }
      return setting;
    })();
    this.distroPromise = promise;
    try {
      return await promise;
    } catch (err) {
      // Allow retry on transient download failures instead of permanently caching a rejection.
      if (this.distroPromise === promise) {
        this.distroPromise = null;
      }
      throw err;
    }
  }

  /**
   * Attach unkernel's persistent data disk (labelled `kwdata`) so distro changes — such as a
   * lazy `apt-get install git` — survive the next boot. Acquires an exclusive cross-process
   * lock and falls back to an ephemeral overlay if the disk is locked or unavailable.
   */
  private async prepareDataDisk(
    distroName: WasmOsDistroName | undefined
  ): Promise<{ kernel?: WebAssembly.Module; disk?: BlockDevice; diskPath?: string }> {
    if (!distroName || this.persist === false) return {};
    let diskPath =
      typeof this.persist === 'string' && this.persist.length > 0
        ? this.persist
        : defaultDataDiskPath(distroName);
    try {
      try {
        await fs.mkdir(path.dirname(diskPath), { recursive: true });
      } catch (err) {
        // Sandboxes (and read-only homes) may not allow `~/.local/share`; fall back to a temp dir
        // unless the caller pinned an explicit path.
        if (typeof this.persist === 'string' && this.persist.length > 0) throw err;
        diskPath = path.join(
          os.tmpdir(),
          `nanocell-os-${process.getuid?.() ?? 'user'}`,
          path.basename(diskPath)
        );
        await fs.mkdir(path.dirname(diskPath), { recursive: true });
      }
      let loadedKernel: WebAssembly.Module | undefined;
      const disk = await openCompactDataDisk(
        diskPath,
        async () => {
          if (!this.kernelModule) {
            this.kernelModule = await loadKernelModule(bundledKernelUrl);
          }
          loadedKernel = this.kernelModule;
          return bundledBoot(loadedKernel).datadisk;
        },
        {
          log: (message) => this.onWarning?.(message),
        }
      );
      return { kernel: loadedKernel ?? this.kernelModule ?? undefined, disk, diskPath };
    } catch (err) {
      this.onWarning?.(
        `OS Sandbox persistent disk ${diskPath} is unavailable (${
          err instanceof Error ? err.message : String(err)
        }); booting with an ephemeral root overlay.`
      );
      return {};
    }
  }

  /**
   * Detect whether `/bin/bash` is installed in the guest, install the lazy `git` shim on
   * distro images, and inspect `/run/kw-overlay.msg` when a persistent disk was attached.
   */
  private async finalizeGuestBoot(
    vm: KernelHandle,
    isDistro: boolean,
    attachedDiskPath?: string
  ): Promise<void> {
    const lines: string[] = [];
    if (isDistro) {
      lines.push(
        'if [ -d /usr/local/bin ] && [ ! -x /usr/bin/git ] && [ ! -e /usr/local/bin/git ]; then',
        '  cat > /usr/local/bin/git && chmod 0755 /usr/local/bin/git',
        'fi',
        'if [ -r /run/kw-overlay.msg ]; then',
        '  printf "__KW_OVERLAY_MSG__=%s\\n" "$(cat /run/kw-overlay.msg 2>/dev/null)"',
        'fi'
      );
    }
    lines.push(
      'if [ -x /bin/bash ]; then printf "__NC_SHELL__=/bin/bash\\n"',
      'elif [ -x /usr/bin/bash ]; then printf "__NC_SHELL__=/usr/bin/bash\\n"',
      'else printf "__NC_SHELL__=/bin/sh\\n"; fi',
      'true'
    );
    try {
      // `/usr/local/bin` belongs to root on the distro images, so write the shim as root.
      const res = await vm.exec('/bin/sh', ['-c', lines.join('\n')], {
        cwd: '/',
        input: isDistro ? GIT_SHIM : undefined,
        user: 'root',
        timeout: 15_000,
      });
      const shellMatch = res.stdout.match(/^__NC_SHELL__=(.+)$/m);
      const detected = shellMatch?.[1]?.trim();
      this.shellPath =
        detected === '/bin/bash' || detected === '/usr/bin/bash' ? detected : '/bin/sh';

      if (attachedDiskPath) {
        const match = res.stdout.match(/^__KW_OVERLAY_MSG__=(.*)$/m);
        const msg = match?.[1]?.trim();
        if (msg && /no data disk|ephemeral|failed|corrupt/i.test(msg)) {
          this.onWarning?.(
            `OS Sandbox persistent disk ${attachedDiskPath} failed guest ext4 mount (${msg}); running on ephemeral overlay. Remove or recreate ${attachedDiskPath} to restore persistence.`
          );
        }
      }
    } catch {
      this.shellPath = '/bin/sh';
    }
  }

  private async dropGuestCaches(vm: KernelHandle): Promise<void> {
    try {
      await vm.exec('/bin/sh', ['-c', 'echo 3 > /proc/sys/vm/drop_caches'], {
        cwd: '/',
        user: 'root',
        timeout: 5_000,
      });
    } catch {
      // Best effort: kernel may be shutting down or lack /proc/sys/vm/drop_caches.
    }
  }

  private buildHostCommandBridge(name: string): HostCommand {
    return async (ctx: HostCommandContext) => {
      const stdin = await readReadableStreamToBytes(ctx.stdin);
      const revBefore = this.host.rawVfs.getRev();
      const res = await this.host.commandBus.dispatch({
        command: name,
        args: [...ctx.args],
        cwd: ctx.cwd,
        env: { ...ctx.env },
        stdin,
      });
      // If the host command mounted new VFS dirs (e.g. `nanocell-mount`) or mutated the shared VFS
      // while the guest is mid-exec, sync 9p mounts and flush guest caches immediately so subsequent
      // commands in the same shell see fresh files and mounts.
      if (this.kernel) {
        const mountsChanged = await this.syncVfsMounts(this.kernel);
        if (mountsChanged || this.host.rawVfs.getRev() !== revBefore) {
          await this.dropGuestCaches(this.kernel);
          this.lastObservedVfsRev = this.host.rawVfs.getRev();
        }
      }
      if (!res) {
        const w = ctx.stderr.getWriter();
        await w.write(textEncoder.encode(`${name}: command not found\n`));
        await w.close();
        return 127;
      }
      if (res.stdout) {
        const w = ctx.stdout.getWriter();
        await w.write(typeof res.stdout === 'string' ? textEncoder.encode(res.stdout) : res.stdout);
        await w.close();
      }
      if (res.stderr) {
        const w = ctx.stderr.getWriter();
        await w.write(typeof res.stderr === 'string' ? textEncoder.encode(res.stderr) : res.stderr);
        await w.close();
      }
      return res.exitCode;
    };
  }

  private async releaseKernelResources(
    vm: KernelHandle | null,
    disk: BlockDevice | null,
    netBackend: HardenedNetBackend | null,
    stopVm: boolean
  ): Promise<void> {
    try {
      if (stopVm && vm) {
        if (disk) {
          // Gracefully flush ext4 journal & buffered writes before power-off.
          await Promise.race([
            vm.sync({ timeout: STOP_SYNC_TIMEOUT_MS }).catch(() => false),
            sleepUnref(STOP_SYNC_TIMEOUT_MS + 500),
          ]);
        }
        await vm.stop({ code: 0, reason: 'nanocell shutdown' }).catch(() => {});
      }
    } finally {
      try {
        netBackend?.close();
      } catch {
        // ignore
      }
      try {
        await (disk as { close?: () => void | Promise<void> } | null)?.close?.();
      } catch {
        // unkernel may already have closed the disk with the VM.
      }
    }
  }

  private handleUnexpectedKernelExit(vm: KernelHandle, reason: string): void {
    if (this.kernel !== vm) return;
    const disk = this.dataDisk;
    const netBackend = this.netBackend;
    this.kernel = null;
    this.bootPromise = null;
    this.dataDisk = null;
    this.netBackend = null;
    this.mountedVfs.clear();
    this.activeAdapterVfs = this.host.vfs;
    this.shellPath = '/bin/sh';
    this.syncedCommands.clear();
    this.lastObservedVfsRev = null;
    this.lastObservedVfsEpoch = null;
    this.forceDropCachesBeforeNextExec = false;
    this.onWarning?.(
      `OS Sandbox kernel exited unexpectedly (${reason}); state has been reset and will cold-reboot on the next exec().`
    );
    void this.releaseKernelResources(null, disk, netBackend, false);
  }

  /** Lazily boot the Wasm-Linux kernel, mount `@nanocell/vfs` over 9p, and register HostCommandBus tools. */
  async boot(): Promise<KernelHandle> {
    if (this.kernel) return this.kernel;
    if (this.bootPromise) return this.bootPromise;

    this.stopped = false;
    this.bootPromise = (async () => {
      const distro = await this.resolveDistro();
      const distroName =
        isDistroName(this.distro) && this.distro !== 'busybox' ? this.distro : undefined;
      const persisted = await this.prepareDataDisk(distroName);

      const bootEntries: MountedVfsEntry[] = [];
      const mounts: MountsOption = {};
      if (this.mountPath !== '/' && isMountableOsGuestPath(this.mountPath)) {
        this.updateDevPrefixes([this.vfsBasePrefix]);
        const primaryAdapter = this.createVfsAdapter(this.vfsBasePrefix);
        mounts[this.mountPath] = primaryAdapter;
        bootEntries.push({
          guestPath: this.mountPath,
          adapter: primaryAdapter,
          readOnly: false,
        });
      }

      const initialCommands: CommandsOption = {};
      for (const name of this.host.commandBus.list()) {
        if (!isAllowedOsBridgeCommand(name)) continue;
        initialCommands[name] = this.buildHostCommandBridge(name);
        this.syncedCommands.add(name);
      }

      const kernelOptions: Partial<CreateKernelOptions> = { ...(this.extraKernelOptions ?? {}) };
      let netBackend: HardenedNetBackend | null = null;
      if (this.network && kernelOptions.net === undefined) {
        netBackend = createHardenedNetworkBackend(this.networkPolicy);
        kernelOptions.net = netBackend;
      }

      let vm: KernelHandle;
      try {
        vm = await createKernel({
          ...(persisted.kernel ? { kernel: persisted.kernel } : {}),
          ...(persisted.disk ? { disks: [persisted.disk] } : {}),
          memoryMiB: this.memoryMiB,
          cpus: 1,
          distro,
          jit: this.jit,
          display: false,
          sound: false,
          soundIn: false,
          camera: false,
          mounts,
          commands: initialCommands,
          ...kernelOptions,
        });
      } catch (err) {
        this.syncedCommands.clear();
        await this.releaseKernelResources(null, persisted.disk ?? null, netBackend, false);
        throw err;
      }

      this.dataDisk = persisted.disk ?? null;
      this.netBackend = netBackend;
      this.mountedVfs.clear();
      for (const entry of bootEntries) {
        entry.mount = vm.mounts.get(entry.guestPath);
        this.mountedVfs.set(entry.guestPath, entry);
      }
      this.kernel = vm;

      // Auto-recover if the Linux kernel panics, traps, or exits unexpectedly.
      void vm.exited.then(
        (exit) => {
          if (!this.stopped && this.kernel === vm) {
            this.handleUnexpectedKernelExit(
              vm,
              `code=${exit.code}${exit.reason ? ` reason=${exit.reason}` : ''}`
            );
          }
        },
        (err) => {
          if (!this.stopped && this.kernel === vm) {
            this.handleUnexpectedKernelExit(
              vm,
              err instanceof Error ? err.message : String(err)
            );
          }
        }
      );

      await this.finalizeGuestBoot(vm, Boolean(distroName), persisted.diskPath);
      await this.syncVfsMounts(vm);

      this.lastObservedVfsRev = this.host.rawVfs.getRev();
      this.lastObservedVfsEpoch = this.resolveVfsEpoch ? this.resolveVfsEpoch() : null;
      return vm;
    })();

    try {
      return await this.bootPromise;
    } catch (err) {
      this.bootPromise = null;
      throw err;
    }
  }

  private async syncCommands(vm: KernelHandle): Promise<void> {
    const activeNames = new Set(this.host.commandBus.list().filter(isAllowedOsBridgeCommand));
    for (const name of activeNames) {
      if (!this.syncedCommands.has(name)) {
        this.syncedCommands.add(name);
        try {
          await vm.addCommand(name, this.buildHostCommandBridge(name));
        } catch (err) {
          this.syncedCommands.delete(name);
          throw err;
        }
      }
    }
    for (const name of Array.from(this.syncedCommands)) {
      if (!activeNames.has(name)) {
        await vm.removeCommand(name).catch(() => {});
        this.syncedCommands.delete(name);
      }
    }
  }

  private setAdaptersVfs(vfs: Vfs): void {
    this.activeAdapterVfs = vfs;
    for (const entry of this.mountedVfs.values()) {
      entry.adapter.setActiveVfs(vfs);
    }
  }

  private resolveExecCwd(requestedCwd?: string): string {
    if (!requestedCwd) {
      return this.mountPath;
    }
    if (requestedCwd.startsWith('/')) {
      return normalizePath(requestedCwd);
    }
    return this.mountPath === '/'
      ? normalizePath(`/${requestedCwd}`)
      : normalizePath(`${this.mountPath}/${requestedCwd}`);
  }

  private buildExecEnv(extraEnv?: Record<string, string>): Record<string, string> | undefined {
    const out: Record<string, string> = {};
    if (
      this.homeDir &&
      (this.mountedVfs.has(this.homeDir) ||
        Array.from(this.mountedVfs.keys()).some((m) => isSubpathOrEqual(this.homeDir!, m)))
    ) {
      out.HOME = this.homeDir;
    }
    out.TMPDIR = '/tmp';

    if (extraEnv) {
      for (const [k, v] of Object.entries(extraEnv)) {
        out[k] = k === 'PATH' ? ensureUnkernelPathEntries(v) : v;
      }
    }

    return Object.keys(out).length > 0 ? out : undefined;
  }

  private async writeGuestTempScript(
    vm: KernelHandle,
    script: string,
    signal?: AbortSignal
  ): Promise<string> {
    const tmpPath = `/tmp/.nanocell-script-${process.pid}-${crypto.randomBytes(6).toString('hex')}.sh`;
    const proc = await vm.spawn('/bin/sh', ['-c', 'umask 077 && cat > "$1"', '--', tmpPath], {
      pty: false,
      cwd: '/',
      timeout: DEFAULT_SPAWN_TIMEOUT_MS,
    });
    const writer = proc.stdin.getWriter();
    const outCancel = proc.stdout.cancel().catch(() => {});
    const errCancel = proc.stderr.cancel().catch(() => {});
    try {
      if (signal?.aborted) {
        throw new HostAbortedError(signal.reason);
      }
      await writer.write(textEncoder.encode(script));
      await writer.close();
      await Promise.all([outCancel, errCancel, proc.ended]);
      return tmpPath;
    } catch (err) {
      proc.kill('KILL');
      await Promise.race([proc.close().catch(() => {}), sleepUnref(KILL_CLOSE_GRACE_MS)]);
      throw err;
    }
  }

  private async runSpawnedCommand(
    vm: KernelHandle,
    file: string,
    args: readonly string[],
    stdinData: Uint8Array | string | undefined,
    opts: WasmOsExecOptions
  ): Promise<{ exitCode: number; signal: number | null; stdout: string; stderr: string }> {
    const maxOutputBytes = opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    const spawnTimeoutMs =
      opts.timeoutMs !== undefined && opts.timeoutMs > 0
        ? Math.min(opts.timeoutMs, DEFAULT_SPAWN_TIMEOUT_MS)
        : DEFAULT_SPAWN_TIMEOUT_MS;

    let timedOut = false;
    let externallyAborted = false;
    let overflowError: Error | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let settledForce!: () => void;
    const forceAbortPromise = new Promise<void>((resolve) => {
      settledForce = resolve;
    });

    let proc: Subprocess | null = null;
    let stdoutReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let stderrReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let stdinWriter: WritableStreamDefaultWriter<Uint8Array | string> | null = null;
    let cancelled = false;

    const triggerCancellation = () => {
      if (cancelled) return;
      cancelled = true;
      try {
        proc?.kill('KILL');
      } catch {
        // ignore
      }
      void stdoutReader?.cancel().catch(() => {});
      void stderrReader?.cancel().catch(() => {});
      void stdinWriter?.abort().catch(() => {});
      settledForce();
    };

    const onExternalAbort = () => {
      externallyAborted = true;
      triggerCancellation();
    };
    if (opts.signal) {
      opts.signal.addEventListener('abort', onExternalAbort, { once: true });
    }
    if (opts.timeoutMs !== undefined && opts.timeoutMs > 0) {
      timer = setTimeout(() => {
        timedOut = true;
        triggerCancellation();
      }, opts.timeoutMs);
      timer.unref?.();
    }

    try {
      const spawnPromise = vm.spawn(file, [...args], {
        pty: false,
        cwd: this.resolveExecCwd(opts.cwd),
        env: this.buildExecEnv(opts.env),
        timeout: spawnTimeoutMs,
      });

      const spawned = await Promise.race([
        spawnPromise.then((p) => ({ kind: 'proc' as const, proc: p })),
        forceAbortPromise.then(() => ({ kind: 'aborted' as const })),
      ]);

      if (spawned.kind === 'aborted') {
        // Ensure a late-resolving spawn gets killed & closed cleanly.
        void spawnPromise
          .then((late) => {
            late.kill('KILL');
            return late.close();
          })
          .catch(() => {});
        if (timedOut) throw new HostTimeoutError(opts.timeoutMs!);
        throw new HostAbortedError(opts.signal?.reason);
      }

      proc = spawned.proc;
      stdoutReader = proc.stdout.getReader();
      stderrReader = proc.stderr.getReader();
      stdinWriter = proc.stdin.getWriter();

      const stdoutChunks: Uint8Array[] = [];
      let stdoutTotal = 0;
      const stderrChunks: Uint8Array[] = [];
      let stderrTotal = 0;

      const drainStream = async (
        reader: ReadableStreamDefaultReader<Uint8Array>,
        chunks: Uint8Array[],
        onChunk: ((chunk: Uint8Array) => void) | undefined,
        streamName: 'stdout' | 'stderr'
      ) => {
        try {
          while (!cancelled) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;
            const currentTotal = streamName === 'stdout' ? stdoutTotal : stderrTotal;
            if (currentTotal + value.byteLength > maxOutputBytes) {
              overflowError = new PtyError(
                'ENOBUFS',
                `${streamName} exceeded maxOutputBytes (${maxOutputBytes} bytes)`
              );
              triggerCancellation();
              return;
            }
            const copy = value.slice();
            chunks.push(copy);
            if (streamName === 'stdout') {
              stdoutTotal += copy.byteLength;
            } else {
              stderrTotal += copy.byteLength;
            }
            if (onChunk) {
              try {
                onChunk(copy);
              } catch {
                // Never let a user stream callback crash the runtime.
              }
            }
          }
        } catch {
          // Expected when reader is cancelled on timeout/abort/close.
        } finally {
          reader.releaseLock();
        }
      };

      const feedStdin = async () => {
        try {
          if (stdinData !== undefined && !cancelled) {
            const bytes = typeof stdinData === 'string' ? textEncoder.encode(stdinData) : stdinData;
            if (bytes.byteLength > 0) {
              await stdinWriter!.write(bytes);
            }
          }
          if (!cancelled) {
            await stdinWriter!.close();
          }
        } catch {
          // Guest may exit before reading all stdin (EPIPE) or execution was aborted.
        } finally {
          try {
            stdinWriter!.releaseLock();
          } catch {
            // ignore
          }
        }
      };

      const normalRun = Promise.all([
        drainStream(stdoutReader, stdoutChunks, opts.onStdoutChunk, 'stdout'),
        drainStream(stderrReader, stderrChunks, opts.onStderrChunk, 'stderr'),
        feedStdin(),
        proc.ended,
      ]).then(([, , , end]) => ({ kind: 'done' as const, end }));

      const raceResult = await Promise.race([
        normalRun,
        forceAbortPromise.then(() => ({ kind: 'cancelled' as const })),
      ]);

      if (raceResult.kind === 'cancelled') {
        // Bound proc.close() so a wedged guest or grandchild holding stdout open can NEVER hang us.
        const closeDone = await Promise.race([
          proc
            .close()
            .then(() => true)
            .catch(() => true),
          sleepUnref(KILL_CLOSE_GRACE_MS).then(() => false),
        ]);
        if (!closeDone) {
          this.handleUnexpectedKernelExit(vm, 'subprocess unresponsive after SIGKILL');
        }
        if (timedOut) throw new HostTimeoutError(opts.timeoutMs!);
        if (externallyAborted || opts.signal?.aborted) {
          throw new HostAbortedError(opts.signal?.reason);
        }
        if (overflowError) throw overflowError;
        throw new HostAbortedError();
      }

      if (overflowError) throw overflowError;

      const end = raceResult.end;
      let exitCode = 0;
      let exitSignal: number | null = null;
      if (end.type === 'exit') {
        exitCode = end.code;
      } else if (end.type === 'signal') {
        exitSignal = end.signal;
        exitCode = 128 + end.signal;
      } else {
        exitCode = 1;
      }

      const decoder = new TextDecoder();
      return {
        exitCode,
        signal: exitSignal,
        stdout: decoder.decode(concatUint8Arrays(stdoutChunks, stdoutTotal)),
        stderr: decoder.decode(concatUint8Arrays(stderrChunks, stderrTotal)),
      };
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      opts.signal?.removeEventListener('abort', onExternalAbort);
    }
  }

  /**
   * Execute either a shell command string (via `/bin/sh -c`, automatically switching to
   * stdin/temp-file delivery for scripts > 32 KiB) or an explicit `[file, ...args]` argv
   * inside the Wasm-Linux VM.
   */
  async exec(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: WasmOsExecOptions = {}
  ): Promise<WasmOsExecResult> {
    if (opts.signal?.aborted) {
      throw new HostAbortedError(opts.signal.reason);
    }

    // Serialize exec() calls on this VM instance so dynamic policyOverride, allowNetwork,
    // 9p cache invalidation, command syncing, and atomic VFS snapshots never race.
    let releaseQueue!: () => void;
    const prevQueue = this.execTail;
    this.execTail = new Promise<void>((resolve) => {
      releaseQueue = resolve;
    });

    try {
      if (opts.signal) {
        let onAbortWait: (() => void) | undefined;
        try {
          await Promise.race([
            prevQueue,
            new Promise<never>((_, reject) => {
              if (opts.signal!.aborted) {
                reject(new HostAbortedError(opts.signal!.reason));
                return;
              }
              onAbortWait = () => reject(new HostAbortedError(opts.signal!.reason));
              opts.signal!.addEventListener('abort', onAbortWait, { once: true });
            }),
          ]);
        } finally {
          if (onAbortWait) opts.signal.removeEventListener('abort', onAbortWait);
        }
      } else {
        await prevQueue;
      }

      return await this.execSerialized(commandOrArgv, opts);
    } finally {
      releaseQueue();
    }
  }

  private async execSerialized(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: WasmOsExecOptions
  ): Promise<WasmOsExecResult> {
    if (opts.signal?.aborted) {
      throw new HostAbortedError(opts.signal.reason);
    }

    const startMs = performance.now();
    const vm = await this.boot();
    await this.syncCommands(vm);
    const mountsChanged = await this.syncVfsMounts(vm);

    const hasPolicyOverride = Boolean(opts.policyOverride);
    const currentEpoch = this.resolveVfsEpoch ? this.resolveVfsEpoch() : null;
    const epochChanged =
      this.lastObservedVfsEpoch !== null &&
      currentEpoch !== null &&
      currentEpoch !== this.lastObservedVfsEpoch;
    const needCacheDrop =
      this.forceDropCachesBeforeNextExec ||
      hasPolicyOverride ||
      mountsChanged ||
      epochChanged ||
      (this.lastObservedVfsRev !== null && this.host.rawVfs.getRev() !== this.lastObservedVfsRev);

    if (needCacheDrop) {
      await this.dropGuestCaches(vm);
      this.forceDropCachesBeforeNextExec = false;
    }

    // Apply per-call PolicyVfs override onto all 9p adapters without restarting the kernel.
    if (opts.policyOverride) {
      const auditSink = opts.policyOverride.onAudit ?? this.onAudit;
      const scopedVfs: Vfs = hasNativeWithPolicy(this.host.rawVfs)
        ? this.host.rawVfs.withPolicy(opts.policyOverride, auditSink)
        : new PolicyVfs(this.host.rawVfs, {
            ...opts.policyOverride,
            onAudit: auditSink,
          });
      this.setAdaptersVfs(scopedVfs);
    }

    // Apply per-call allowNetwork gate onto the hardened network backend.
    const disableNetForCall = opts.allowNetwork === false && this.netBackend !== null;
    if (disableNetForCall) {
      this.netBackend!.setEnabled(false);
    }

    // Prepare invocation argv & stdin, bypassing unkernel's 64 KiB OPEN frame ceiling for large scripts.
    let file: string;
    let args: string[];
    let effectiveStdin = opts.stdin;
    let tempScriptPath: string | null = null;

    if (typeof commandOrArgv === 'string') {
      const effectiveScript = wrapNonShellShebangScript(commandOrArgv) ?? commandOrArgv;
      const scriptBytes = Buffer.byteLength(effectiveScript, 'utf8');
      const positionalArgs = opts.args && opts.args.length > 0 ? [...opts.args] : [];
      file = this.shellPath;
      if (scriptBytes > MAX_INLINE_SCRIPT_BYTES) {
        if (opts.stdin === undefined) {
          args = positionalArgs.length > 0 ? ['-s', '--', ...positionalArgs] : ['-s'];
          effectiveStdin = effectiveScript;
        } else {
          tempScriptPath = await this.writeGuestTempScript(vm, effectiveScript, opts.signal);
          args = [tempScriptPath, ...positionalArgs];
        }
      } else {
        args =
          positionalArgs.length > 0
            ? ['-c', effectiveScript, path.posix.basename(this.shellPath), ...positionalArgs]
            : ['-c', effectiveScript];
      }
    } else {
      file = commandOrArgv[0];
      args = commandOrArgv.slice(1);
    }

    const atomicSnapshot = opts.atomic ? this.host.rawVfs.snapshot('__wasm_os_atomic') : null;
    this.onAudit?.({ ts: Date.now(), kind: 'exec.start', component: 'unkernel', args: [file, ...args] });

    let runError: unknown = null;
    let exitCode = 0;
    try {
      const res = await this.runSpawnedCommand(vm, file, args, effectiveStdin, opts);
      exitCode = res.exitCode;
      const durationMs = performance.now() - startMs;
      this.onAudit?.({
        ts: Date.now(),
        kind: 'exec.end',
        component: 'unkernel',
        exitCode,
        durationMs,
      });

      if (this.jit && !this.jitNudgeWarned && this.kernel === vm) {
        try {
          const jitStats = vm.stats().jit;
          if (jitStats && (jitStats.gcNudges > 0 || jitStats.refused > 0)) {
            this.jitNudgeWarned = true;
            this.onWarning?.(
              `OS Sandbox JIT experienced GC pressure (gcNudges=${jitStats.gcNudges}, refused=${jitStats.refused}); consider setting jit: false to avoid large off-heap GC-nudge spikes.`
            );
          }
        } catch {
          // ignore stats errors
        }
      }

      return {
        exitCode: res.exitCode,
        signal: res.signal,
        stdout: res.stdout,
        stderr: res.stderr,
        durationMs,
      };
    } catch (err) {
      runError = err;
      if (err instanceof HostTimeoutError) {
        this.onAudit?.({
          ts: Date.now(),
          kind: 'exec.timeout',
          component: 'unkernel',
          timeoutMs: opts.timeoutMs!,
        });
      } else if (err instanceof HostAbortedError) {
        this.onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: 'unkernel' });
      }
      throw err;
    } finally {
      if (tempScriptPath && this.kernel === vm) {
        await vm
          .exec('/bin/rm', ['-f', tempScriptPath], { cwd: '/', timeout: 3_000 })
          .catch(() => {});
      }
      if (disableNetForCall && this.netBackend) {
        this.netBackend.setEnabled(true);
      }
      if (hasPolicyOverride) {
        this.setAdaptersVfs(this.host.vfs);
        this.forceDropCachesBeforeNextExec = true;
      }

      if (atomicSnapshot) {
        const shouldRollback =
          runError !== null || (Boolean(opts.rollbackOnNonZeroExit) && exitCode !== 0);
        if (shouldRollback) {
          this.host.rawVfs.rollback(atomicSnapshot.id);
          this.lastObservedVfsRev = -1;
        } else {
          this.lastObservedVfsRev = this.host.rawVfs.getRev();
        }
        try {
          this.host.rawVfs.deleteSnapshot(atomicSnapshot.id);
        } catch {
          // ignore
        }
      } else {
        this.lastObservedVfsRev = this.host.rawVfs.getRev();
      }
      if (this.resolveVfsEpoch) {
        this.lastObservedVfsEpoch = this.resolveVfsEpoch();
      }
    }
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    const vm = this.kernel;
    const disk = this.dataDisk;
    const netBackend = this.netBackend;
    this.kernel = null;
    this.bootPromise = null;
    this.dataDisk = null;
    this.netBackend = null;
    this.mountedVfs.clear();
    this.activeAdapterVfs = this.host.vfs;
    this.shellPath = '/bin/sh';
    this.syncedCommands.clear();
    this.lastObservedVfsRev = null;
    this.lastObservedVfsEpoch = null;
    this.forceDropCachesBeforeNextExec = false;

    await this.releaseKernelResources(vm, disk, netBackend, true);
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.stop();
  }

  [Symbol.dispose](): void {
    void this.stop();
  }
}
