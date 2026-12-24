import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  bundledBoot,
  bundledKernelUrl,
  createKernel,
  directBackend,
  fetchDistro,
  loadKernelModule,
  type BlockDevice,
  type CommandsOption,
  type CreateKernelOptions,
  type FetchDistroProgress,
  type HostCommand,
  type HostCommandContext,
  type KernelHandle,
} from 'unkernel';
import { normalizePath, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostTimeoutError,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';
import { openCompactDataDisk } from './sqlite-overlay-store.js';
import { NanocellUnkernelFs } from './vfs-adapter.js';

const DEFAULT_MOUNT_PATH = '/work';
const DEFAULT_MEMORY_MIB = 128;
/** Debian's `apt` needs headroom (installing git peaks above the 128 MiB busybox baseline). */
const DISTRO_MEMORY_MIB = 256;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
/** unkernel bounds a session by this handshake/runtime timeout; nanocell owns cancellation. */
const DEFAULT_SESSION_TIMEOUT_MS = 60 * 60 * 1000;
const textEncoder = new TextEncoder();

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

function defaultDataDiskPath(distro: WasmOsDistroName): string {
  const cacheRoot = process.env.XDG_CACHE_HOME?.trim() || path.join(os.homedir(), '.cache');
  return path.join(cacheRoot, 'nanocell', 'os', `${distro}-data.img`);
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

export interface WasmOsRuntimeOptions extends Omit<WasiHostOptions, 'vfs'> {
  /** Guest mount point inside Linux where `@nanocell/vfs` is mounted via 9p. Default: `'/work'`. */
  mountPath?: string;
  /** VFS subtree prefix exposed at `mountPath`. Default: `'/'` (entire VFS). */
  vfsBasePrefix?: string;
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
  /** Cache directory for downloaded distro images. Default: unkernel's (`~/.cache/unkernel`). */
  distroCacheDir?: string;
  /** Progress callback for the one-time distro image download. */
  onDistroProgress?: (progress: FetchDistroProgress) => void;
  /**
   * Keep userland changes (for example `apt-get install git`) across boots by attaching
   * unkernel's persistent data disk. `true` (default for the named `debian`/`alpine` images)
   * stores the disk at `$XDG_CACHE_HOME/nanocell/os/<distro>-data.img` (or `~/.cache/...`);
   * a string sets an explicit path; `false` keeps every boot ephemeral.
   */
  persist?: boolean | string;
  /**
   * Give the guest an `eth0` over the host's sockets (unkernel `directBackend()`), so `curl`,
   * `apt-get` and `git` can reach the network. Default `true`; pass `false` (or an explicit
   * `kernelOptions.net`) for an offline sandbox.
   */
  network?: boolean;
  /** Optional diagnostics sink for non-fatal problems (e.g. a locked data disk falling back to ephemeral). */
  onWarning?: (message: string) => void;
  /** Enable kwemu runtime JIT (default `true`). */
  jit?: boolean;
  /** Optional extra `unkernel` createKernel options. */
  kernelOptions?: Partial<CreateKernelOptions>;
}

export interface WasmOsExecOptions {
  /** Working directory inside the Linux guest. Default: `mountPath` (`'/work'`). */
  cwd?: string;
  /** Extra environment variables for the guest process. */
  env?: Record<string, string>;
  /** Optional stdin bytes or UTF-8 string. */
  stdin?: Uint8Array | string;
  /** Wall-clock timeout in milliseconds (sends SIGKILL via AbortSignal on expiry). */
  timeoutMs?: number;
  /** External AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** Maximum stdout/stderr bytes captured. Default: 256 KiB. */
  maxOutputBytes?: number;
  /** Snapshot VFS before exec and rollback on timeout, abort, exception, or non-zero exit. */
  atomic?: boolean;
  /** Rollback VFS on non-zero exit when `atomic: true`. */
  rollbackOnNonZeroExit?: boolean;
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
  if (chunks.length === 0) return new Uint8Array(0);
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
 * OS Sandbox runtime powered by `unkernel` (real Linux kernel compiled to WebAssembly).
 *
 * - **Lazy boot**: constructing `WasmOsRuntime` consumes 0 ms and 0 MB RAM; the Linux
 *   kernel boots on the first `exec()` or explicit `boot()`.
 * - **Direct VFS mount**: mounts `@nanocell/vfs` (including `PolicyVfs`) directly into
 *   Linux at `mountPath` (default `/work`) via 9p — zero file copying, full SQLite
 *   snapshot & rollback compatibility.
 * - **Unified `HostCommandBus`**: bridges TS host commands directly into Linux guest `$PATH`.
 */
export class WasmOsRuntime {
  readonly host: WasiHost;
  readonly mountPath: string;
  private readonly vfsBasePrefix: string;
  private readonly memoryMiB: number;
  private readonly distro: WasmOsDistroName | CreateKernelOptions['distro'];
  private readonly distroCacheDir?: string;
  private readonly onDistroProgress?: (progress: FetchDistroProgress) => void;
  private readonly persist?: boolean | string;
  private readonly network: boolean;
  private readonly onWarning?: (message: string) => void;
  private readonly jit: boolean;
  private readonly extraKernelOptions?: Partial<CreateKernelOptions>;
  private readonly onAudit?: AuditSink;

  private kernel: KernelHandle | null = null;
  private bootPromise: Promise<KernelHandle> | null = null;
  private distroPromise: Promise<CreateKernelOptions['distro']> | null = null;
  private kernelModule: WebAssembly.Module | null = null;
  private dataDisk: BlockDevice | null = null;
  private syncedCommands = new Set<string>();
  private lastObservedVfsRev: number | null = null;
  private stopped = false;

  constructor(vfsOrHost: Vfs | WasiHost, opts: WasmOsRuntimeOptions = {}) {
    const {
      mountPath = DEFAULT_MOUNT_PATH,
      vfsBasePrefix = '/',
      memoryMiB,
      distro,
      distroCacheDir,
      onDistroProgress,
      persist,
      network = true,
      onWarning,
      jit = true,
      kernelOptions,
      ...hostOpts
    } = opts;

    this.host =
      vfsOrHost instanceof WasiHost
        ? vfsOrHost
        : new WasiHost({ vfs: vfsOrHost, ...hostOpts });
    this.mountPath = normalizePath(mountPath);
    this.vfsBasePrefix = normalizePath(vfsBasePrefix);
    const envDistro = process.env.NANOCELL_OS_DISTRO?.trim();
    this.distro = distro ?? (envDistro ? envDistro : DEFAULT_DISTRO);
    this.memoryMiB =
      memoryMiB ??
      (isDistroName(this.distro) && this.distro !== 'busybox'
        ? DISTRO_MEMORY_MIB
        : DEFAULT_MEMORY_MIB);
    this.distroCacheDir = distroCacheDir;
    this.onDistroProgress = onDistroProgress;
    this.persist = persist;
    this.network = network;
    this.onWarning = onWarning ?? ((message) => console.warn(message));
    this.jit = jit;
    this.extraKernelOptions = kernelOptions;
    this.onAudit = hostOpts.onAudit;
  }

  get booted(): boolean {
    return this.kernel !== null;
  }

  /**
   * Resolve the configured `distro` option into what `unkernel.createKernel()` expects,
   * downloading a named image (Debian/Alpine) once per process and caching it on disk.
   */
  private async resolveDistro(): Promise<CreateKernelOptions['distro']> {
    if (this.distroPromise) return this.distroPromise;
    this.distroPromise = (async () => {
      const setting = this.distro;
      if (setting === 'busybox') {
        return undefined;
      }
      if (isDistroName(setting)) {
        try {
          return await fetchDistro(setting, {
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
    return this.distroPromise;
  }

  /**
   * Attach unkernel's persistent data disk (labelled `kwdata`) so distro changes — such as a
   * lazy `apt-get install git` — survive the next boot. Falls back to an ephemeral overlay.
   */
  private async prepareDataDisk(
    distroName: WasmOsDistroName | undefined
  ): Promise<{ kernel?: WebAssembly.Module; disk?: BlockDevice }> {
    if (!distroName || this.persist === false) return {};
    let diskPath =
      typeof this.persist === 'string' && this.persist.length > 0
        ? this.persist
        : defaultDataDiskPath(distroName);
    try {
      try {
        await fs.mkdir(path.dirname(diskPath), { recursive: true });
      } catch (err) {
        // Sandboxes (and read-only homes) may not allow `~/.cache`; fall back to a temp dir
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
      return { kernel: loadedKernel ?? this.kernelModule ?? undefined, disk };
    } catch (err) {
      this.onWarning?.(
        `OS Sandbox persistent disk ${diskPath} is unavailable (${
          err instanceof Error ? err.message : String(err)
        }); booting with an ephemeral root overlay.`
      );
      return {};
    }
  }

  /** Install the lazy `git` shim so Debian/Alpine can fetch git on first use (and keep it when persisted). */
  private async installToolShims(vm: KernelHandle): Promise<void> {
    const script = [
      'if [ -d /usr/local/bin ] && [ ! -x /usr/bin/git ] && [ ! -e /usr/local/bin/git ]; then',
      '  cat > /usr/local/bin/git && chmod 0755 /usr/local/bin/git',
      'fi',
      'true',
    ].join('\n');
    try {
      // `/usr/local/bin` belongs to root on the distro images, so write the shim as root.
      await vm.exec('/bin/sh', ['-c', script], { cwd: '/', input: GIT_SHIM, user: 'root' });
    } catch {
      // A shim is a convenience; never fail the boot because of it.
    }
  }

  private buildHostCommandBridge(name: string): HostCommand {
    return async (ctx: HostCommandContext) => {
      const stdin = await readReadableStreamToBytes(ctx.stdin);
      const res = await this.host.commandBus.dispatch({
        command: name,
        args: [...ctx.args],
        cwd: ctx.cwd,
        env: { ...ctx.env },
        stdin,
      });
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
      const vfsAdapter = new NanocellUnkernelFs(this.host.vfs, this.vfsBasePrefix);
      const initialCommands: CommandsOption = {};
      for (const name of this.host.commandBus.list()) {
        initialCommands[name] = this.buildHostCommandBridge(name);
        this.syncedCommands.add(name);
      }

      const kernelOptions: Partial<CreateKernelOptions> = { ...(this.extraKernelOptions ?? {}) };
      if (this.network && kernelOptions.net === undefined) {
        kernelOptions.net = directBackend();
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
          mounts: {
            [this.mountPath]: vfsAdapter,
          },
          commands: initialCommands,
          ...kernelOptions,
        });
      } catch (err) {
        try {
          await (persisted.disk as { close?: () => void | Promise<void> } | undefined)?.close?.();
        } catch {
          // ignore cleanup failure during failed boot
        }
        throw err;
      }

      this.dataDisk = persisted.disk ?? null;
      if (distroName) {
        await this.installToolShims(vm);
      }

      this.kernel = vm;
      this.lastObservedVfsRev = this.host.rawVfs.getRev();
      return vm;
    })();

    try {
      return await this.bootPromise;
    } catch (err) {
      this.bootPromise = null;
      throw err;
    }
  }

  private async syncNewCommands(vm: KernelHandle): Promise<void> {
    for (const name of this.host.commandBus.list()) {
      if (!this.syncedCommands.has(name)) {
        await vm.addCommand(name, this.buildHostCommandBridge(name));
        this.syncedCommands.add(name);
      }
    }
  }

  /**
   * Execute either a shell command string (via `/bin/sh -c`) or an explicit `[file, ...args]`
   * argv inside the Wasm-Linux VM.
   */
  async exec(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: WasmOsExecOptions = {}
  ): Promise<WasmOsExecResult> {
    if (opts.signal?.aborted) {
      throw new HostAbortedError(opts.signal.reason);
    }

    const startMs = performance.now();
    const file = typeof commandOrArgv === 'string' ? '/bin/sh' : commandOrArgv[0];
    const args =
      typeof commandOrArgv === 'string' ? ['-c', commandOrArgv] : commandOrArgv.slice(1);

    const vm = await this.boot();
    await this.syncNewCommands(vm);

    if (
      this.lastObservedVfsRev !== null &&
      this.host.rawVfs.getRev() !== this.lastObservedVfsRev
    ) {
      // Core Sandbox, host, or VFS rollback mutated the shared VFS outside Wasm-Linux; flush
      // Linux's 9p dentry/inode/page caches so it never hits stale `metatimeout=1000` entries.
      await vm.exec('/bin/sh', ['-c', 'echo 3 > /proc/sys/vm/drop_caches'], { cwd: '/' });
    }

    const atomicSnapshot = opts.atomic ? this.host.rawVfs.snapshot('__wasm_os_atomic') : null;
    this.onAudit?.({ ts: Date.now(), kind: 'exec.start', component: 'unkernel', args: [file, ...args] });

    const abortController = new AbortController();
    let timedOut = false;
    let externallyAborted = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const onExternalAbort = () => {
      externallyAborted = true;
      abortController.abort(opts.signal?.reason);
    };
    if (opts.signal) {
      opts.signal.addEventListener('abort', onExternalAbort, { once: true });
    }
    if (opts.timeoutMs !== undefined && opts.timeoutMs > 0) {
      timer = setTimeout(() => {
        timedOut = true;
        abortController.abort(new HostTimeoutError(opts.timeoutMs!));
      }, opts.timeoutMs);
    }

    let runError: unknown = null;
    let exitCode = 0;
    try {
      const res = await vm.exec(file, args, {
        cwd: opts.cwd ?? this.mountPath,
        env: opts.env,
        input: opts.stdin,
        maxBuffer: opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
        signal: abortController.signal,
        timeout: opts.timeoutMs ?? DEFAULT_SESSION_TIMEOUT_MS,
      });

      exitCode = res.exitCode ?? (res.signal !== null ? 128 + res.signal : 1);
      const durationMs = performance.now() - startMs;
      this.onAudit?.({
        ts: Date.now(),
        kind: 'exec.end',
        component: 'unkernel',
        exitCode,
        durationMs,
      });

      return {
        exitCode,
        signal: res.signal,
        stdout: res.stdout,
        stderr: res.stderr,
        durationMs,
      };
    } catch (err) {
      runError = err;
      if (timedOut) {
        this.onAudit?.({
          ts: Date.now(),
          kind: 'exec.timeout',
          component: 'unkernel',
          timeoutMs: opts.timeoutMs!,
        });
        throw new HostTimeoutError(opts.timeoutMs!);
      }
      if (externallyAborted || opts.signal?.aborted) {
        this.onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: 'unkernel' });
        throw new HostAbortedError(opts.signal?.reason);
      }
      throw err;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      opts.signal?.removeEventListener('abort', onExternalAbort);

      if (atomicSnapshot) {
        const shouldRollback =
          runError !== null ||
          timedOut ||
          externallyAborted ||
          (Boolean(opts.rollbackOnNonZeroExit) && exitCode !== 0);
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
    }
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    const vm = this.kernel;
    this.kernel = null;
    this.bootPromise = null;
    this.syncedCommands.clear();
    this.lastObservedVfsRev = null;
    const disk = this.dataDisk;
    this.dataDisk = null;
    try {
      if (vm) {
        await vm.stop({ code: 0, reason: 'nanocell shutdown' });
      }
    } finally {
      try {
        await (disk as { close?: () => void | Promise<void> } | null)?.close?.();
      } catch {
        // unkernel may already have closed the disk with the VM.
      }
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.stop();
  }

  [Symbol.dispose](): void {
    void this.stop();
  }
}
