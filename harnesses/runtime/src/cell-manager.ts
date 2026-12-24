import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  DEFAULT_MEMORY_POOL_BYTES,
  NanocellPluginRegistry,
  createNanocell,
  createPluginsFacade,
  joinPath,
  normalizePath,
  resolveNanocellStorage,
  skills as createSkillsPlugin,
  type CommitResult,
  type DiffEntry,
  type HostMountMode,
  type LoadToolboxOptions,
  type LoadedToolboxResult,
  type Nanocell,
  type NanocellLimitsOptions,
  type NanocellMountConfig,
  type NanocellOs,
  type NanocellOsConfig,
  type NanocellPlugin,
  type NanocellPluginInput,
  type NanocellPlugins,
  type NanocellPolicyView,
  type NanocellStorageInput,
  type NanocellStoragePaths,
  type SkillsMountOptions,
  type SkillsSourceInput,
  type ToolPackManifest,
  type VfsQuota,
} from '@nanocell/core';
import {
  DEFAULT_AGENT_HOME,
  DEFAULT_HOST_MOUNT_PREFIX,
  DEFAULT_TMP_MOUNT,
  MountLayout,
  isSubpathOrEqual,
  resolveExistingHostDir,
  toPosixHostPath,
  type ManagedMountEntry,
} from './mount-layout.js';
import { PathMapper } from './path-mapper.js';
import {
  buildMirroredPolicy,
  type MirroredPolicySpec,
} from './policy-mirror.js';

export type WorkspaceSyncMode = 'auto-commit' | 'staged-cow';

export const DEFAULT_TMP_QUOTA: VfsQuota = {
  maxTotalSize: 64 * 1024 * 1024,
  maxNodes: 4096,
};

export const DEFAULT_DSH_DENY_SUBPATHS: readonly string[] = [
  '.credentials.yaml',
  'credentials.yaml',
  '.env',
];

function canonicalizePathWithMissingTail(targetPath: string): string {
  let cursor = path.resolve(targetPath);
  const tail: string[] = [];
  while (true) {
    try {
      const real = fs.realpathSync(cursor);
      return tail.length > 0 ? path.join(real, ...tail.reverse()) : real;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return path.resolve(targetPath);
      }
      tail.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

/**
 * Compute relative POSIX subpaths of internal Nanocell storage directories (`configDir`,
 * `dataDir`, `stateDir`, `cacheDir`) that reside strictly inside `mountedHostDir`.
 *
 * Used to automatically deny guest sandbox access to Nanocell's own AOT caches, OS disks,
 * state files, and configs when a host harness home (e.g. `~/.dsh` or `~/.pi`) is mounted.
 */
export function computeInternalStorageDenySubpaths(
  mountedHostDir: string,
  storage: NanocellStoragePaths
): string[] {
  const base = canonicalizePathWithMissingTail(mountedHostDir);
  const dirs = [storage.configDir, storage.dataDir, storage.stateDir, storage.cacheDir];
  const out = new Set<string>();
  for (const dir of dirs) {
    const resolved = canonicalizePathWithMissingTail(dir);
    const rel = path.relative(base, resolved);
    if (!rel || rel === '.' || rel.startsWith('..') || path.isAbsolute(rel)) {
      continue;
    }
    out.add(rel.replace(/\\/g, '/'));
  }
  return Array.from(out).sort();
}

function mergeDenySubpaths(
  explicit: readonly string[] | undefined,
  extra: readonly string[]
): string[] | undefined {
  if (extra.length === 0) {
    return explicit ? [...explicit] : undefined;
  }
  const merged = new Set<string>(explicit ?? []);
  for (const rel of extra) {
    merged.add(rel);
  }
  return Array.from(merged);
}

export interface ExtraHostMountSpec {
  hostDir: string;
  mode?: HostMountMode;
  guestPath?: string;
  denySubpaths?: readonly string[];
}

/** Plugin loaded onto a {@link HarnessCell} via `plugins: [...]` or `cell.load(...)` (descriptor object, `plugin()` builder, or bare function). */
export type HarnessCellPlugin = NanocellPlugin<HarnessCell>;

/** Accepted plugin entry; falsy values are skipped for ergonomic conditional composition. */
export type HarnessCellPluginInput = NanocellPluginInput<HarnessCell>;

export interface HarnessCellOptions {
  /** Host workspace root directory mounted at `~/workspace` (Layer 2). */
  workspaceDir: string;
  /** Optional host DSH home directory (`~/.dsh`) mounted at `/home/agent/.dsh` (Layer 1). */
  dshHomeDir?: string;
  /** Mount mode for `~/.dsh`. Default: `'ro'`. */
  dshHomeMode?: HostMountMode;
  /** Relative subpaths under `~/.dsh` always denied by `PolicyVfs`. */
  dshHomeDenySubpaths?: readonly string[];
  /** Optional additional host directories mounted at `/host/<path>` (Layer 3). */
  extraMounts?: readonly ExtraHostMountSpec[];
  /**
   * Functional plugins loaded onto this cell at startup (e.g. `office({ preset: 'data' })`,
   * `typst()`, `toolbox('./packs/acme')`, `skills('~/.agents/skills', '~/.claude/skills')`,
   * or custom `(cell) => void` extensions). Falsy entries (`false | null | undefined`) are ignored.
   */
  plugins?: readonly HarnessCellPluginInput[];
  /**
   * Optional OS Sandbox fallback configuration (`false` disables OS Sandbox; pass
   * `{ backend: 'auto' | 'native' | 'wasm-os', ... }` to enable fallback). Default: `false`.
   */
  os?: NanocellOsConfig;
  /** Default IANA timezone (e.g. `'Asia/Shanghai'`, `'UTC'`) propagated as `TZ`. */
  timezone?: string;
  /** Default environment variables merged into Core Sandbox and OS Sandbox executions. */
  env?: Record<string, string>;
  /**
   * How mutations in `~/workspace` synchronize to the host directory:
   * - `'auto-commit'` (default): immediately commits CoW upper back to host after each successful write/exec.
   * - `'staged-cow'`: retains changes in the CoW overlay until explicitly committed via `commitWorkspace()`.
   */
  workspaceSync?: WorkspaceSyncMode;
  /** Agent home directory inside sandbox. Default: `'/home/agent'`. */
  agentHome?: string;
  /** Prefix for extra host directory mounts. Default: `'/host'`. */
  hostPrefix?: string;
  /** Ephemeral memory-backed temp mount path. Default: `'/tmp'`. */
  tmpPath?: string;
  /** Quota applied to `/tmp` memory mount. Default: 64 MiB / 4096 nodes. */
  tmpQuota?: VfsQuota;
  /** Mount the host filesystem root at `/host` for browse-only directory discovery (`'list'` policy). Default: `false`. */
  mountHostRoot?: boolean;
  /** Host root path used when `mountHostRoot` is `true`. Default: OS root (`'/'`). */
  hostRootDir?: string;
  /** Whether to create VFS symlink mirrors (`<hostPath>` and `/host/<hostPath>`). Default: `true`. */
  mirrorSymlinks?: boolean;
  /** Optional upper SQLite file path for the workspace CoW overlay. Default: `':memory:'`. */
  workspaceUpperDbFilename?: string;
  /** Resource & output capture limits forwarded to `createNanocell({ limits })`. */
  limits?: NanocellLimitsOptions;
  /** Shared elastic memory pool ceiling in bytes for Core Sandbox runtimes (merged into `limits.memoryBytes`). Default: 512 MiB. */
  memoryLimitBytes?: number;
  /** Default max stdout/stderr capture bytes (merged into `limits.maxOutputBytes`). */
  maxOutputBytes?: number;
  /**
   * Optional host filesystem storage layout (`configDir`, `dataDir`, `stateDir`, `cacheDir`, or
   * `{ rootDir }`) forwarded to `createNanocell({ storage })`. Any storage directory residing
   * inside a mounted host home (e.g. `dshHomeDir` or `extraMounts`) is automatically added to
   * that mount's `denySubpaths`.
   */
  storage?: NanocellStorageInput;
}

/**
 * A managed Nanocell sandbox instance pre-wired with the 3-layer + `/tmp` mount layout,
 * bidirectional symlink mirroring, path mapping, policy views, and deterministic disposal.
 */
export class HarnessCell {
  readonly cell: Nanocell;
  readonly layout: MountLayout;
  readonly paths: PathMapper;
  readonly agentHome: string;
  readonly workspaceGuestPath: string;
  readonly workspaceHostDir: string;
  readonly dshHomeGuestPath: string | undefined;
  readonly tmpGuestPath: string;
  readonly workspaceSync: WorkspaceSyncMode;
  readonly timezone?: string;
  /** Resolved host storage directories used by this cell. */
  readonly storagePaths: NanocellStoragePaths;
  /** Style-1 plugin inspection & loading namespace (`list()`, `get()`, `has()`, `load()`). */
  readonly plugins: NanocellPlugins<HarnessCell>;

  private readonly defaultEnvOverrides?: Readonly<Record<string, string>>;
  private readonly mirrorSymlinks: boolean;
  private readonly pluginRegistry = new NanocellPluginRegistry<HarnessCell>();
  private readonly disposers: Array<() => void> = [];
  private disposed = false;

  constructor(opts: HarnessCellOptions) {
    this.agentHome = normalizePath(opts.agentHome ?? DEFAULT_AGENT_HOME);
    this.workspaceGuestPath = joinPath(this.agentHome, 'workspace');
    this.tmpGuestPath = normalizePath(opts.tmpPath ?? DEFAULT_TMP_MOUNT);
    this.workspaceSync = opts.workspaceSync ?? 'auto-commit';
    this.timezone = opts.timezone;
    this.defaultEnvOverrides = opts.env ? { ...opts.env } : undefined;
    this.mirrorSymlinks = opts.mirrorSymlinks !== false;

    const { canonical: canonicalWorkspace } = resolveExistingHostDir(opts.workspaceDir);
    this.workspaceHostDir = canonicalWorkspace;

    const resolvedMemoryBytes =
      opts.limits?.memoryBytes ?? opts.memoryLimitBytes ?? DEFAULT_MEMORY_POOL_BYTES;
    const mergedLimits: NanocellLimitsOptions = {
      ...(opts.limits ?? {}),
      memoryBytes: resolvedMemoryBytes,
      ...(opts.maxOutputBytes !== undefined ? { maxOutputBytes: opts.maxOutputBytes } : {}),
    };

    this.cell = createNanocell({
      workDir: this.workspaceGuestPath,
      homeDir: this.agentHome,
      os: opts.os ?? false,
      ...(opts.timezone !== undefined ? { timezone: opts.timezone } : {}),
      ...(opts.env !== undefined ? { env: opts.env } : {}),
      limits: mergedLimits,
      ...(opts.storage !== undefined ? { storage: opts.storage } : {}),
    });
    this.storagePaths = this.cell.storagePaths;
    const explicitStorage = opts.storage !== undefined ? this.storagePaths : undefined;

    this.layout = new MountLayout(this.cell, {
      agentHome: this.agentHome,
      hostPrefix: opts.hostPrefix ?? DEFAULT_HOST_MOUNT_PREFIX,
      tmpPath: this.tmpGuestPath,
    });

    try {
      // Layer 4: Ephemeral `/tmp` (independent MemoryVfs / bounded in-memory VFS)
      const disposeTmp = this.layout.mountTmp(opts.tmpQuota ?? DEFAULT_TMP_QUOTA);
      this.disposers.push(disposeTmp);

      // Optional Layer 0: Host filesystem root at `/host` (lazy ro mount for browse-only discovery)
      if (opts.mountHostRoot) {
        const hostRoot = this.layout.mountHostRoot(opts.hostRootDir);
        this.disposers.push(hostRoot.dispose);
      }

      // Layer 2: Workspace root mounted at `~/workspace` (CoW)
      const wsMount = this.layout.mountHostLayer({
        kind: 'workspace',
        hostDir: canonicalWorkspace,
        canonicalGuestPath: this.workspaceGuestPath,
        mode: 'cow',
        upperDbFilename: opts.workspaceUpperDbFilename,
        mirrorSymlinks: this.mirrorSymlinks,
      });
      this.disposers.push(wsMount.dispose);

      // Layer 1: Optional `~/.dsh` mounted at `/home/agent/.dsh` (only if directory exists on host)
      if (opts.dshHomeDir && fs.existsSync(opts.dshHomeDir) && fs.statSync(opts.dshHomeDir).isDirectory()) {
        const dshGuest = joinPath(this.agentHome, '.dsh');
        const autoStorageDenies = explicitStorage
          ? computeInternalStorageDenySubpaths(opts.dshHomeDir, explicitStorage)
          : [];
        const dshMount = this.layout.mountHostLayer({
          kind: 'dsh-home',
          hostDir: opts.dshHomeDir,
          canonicalGuestPath: dshGuest,
          mode: opts.dshHomeMode ?? 'ro',
          denySubpaths: mergeDenySubpaths(
            opts.dshHomeDenySubpaths ?? DEFAULT_DSH_DENY_SUBPATHS,
            autoStorageDenies
          ),
          mirrorSymlinks: this.mirrorSymlinks,
        });
        this.disposers.push(dshMount.dispose);
        this.dshHomeGuestPath = dshGuest;
      }

      // Layer 3: Optional extra host directories mounted at `/host/<path>`
      if (opts.extraMounts) {
        for (const extra of opts.extraMounts) {
          if (!fs.existsSync(extra.hostDir) || !fs.statSync(extra.hostDir).isDirectory()) {
            continue;
          }
          const autoExtraDenies = explicitStorage
            ? computeInternalStorageDenySubpaths(extra.hostDir, explicitStorage)
            : [];
          const mounted = this.layout.mountHostLayer({
            kind: 'extra-host',
            hostDir: extra.hostDir,
            canonicalGuestPath: extra.guestPath,
            mode: extra.mode ?? 'ro',
            denySubpaths: mergeDenySubpaths(extra.denySubpaths, autoExtraDenies),
            mirrorSymlinks: this.mirrorSymlinks,
          });
          this.disposers.push(mounted.dispose);
        }
      }
    } catch (err) {
      this.layout.disposeAll();
      void this.cell.close();
      throw err;
    }

    this.paths = new PathMapper(this.layout, this.workspaceGuestPath);
    this.plugins = createPluginsFacade(this, this.pluginRegistry, () => this.assertActive());

    if (opts.plugins && opts.plugins.length > 0) {
      try {
        this.load(...opts.plugins);
      } catch (err) {
        this.layout.disposeAll();
        void this.cell.close();
        throw err;
      }
    }
  }

  /**
   * Load one or more plugin descriptors, `plugin(...)` builders, or bare functions onto this cell.
   * Falsy entries (`false | null | undefined`) are safely ignored for conditional chaining.
   */
  load(...plugins: readonly HarnessCellPluginInput[]): this {
    this.plugins.load(...plugins);
    return this;
  }

  /**
   * Mount one or more host skills directories onto this cell's managed {@link MountLayout}
   * (defaults to `~/.agents/skills` read-only at `<agentHome>/.agents/skills`).
   * `~/`-prefixed paths automatically mirror to the matching `~/` path inside the sandbox.
   */
  skills(): this;
  skills(sources: readonly SkillsSourceInput[], sharedOpts?: SkillsMountOptions): this;
  skills(...sources: readonly SkillsSourceInput[]): this;
  skills(...args: readonly (SkillsSourceInput | readonly SkillsSourceInput[])[]): this {
    this.assertActive();
    const plugin =
      args.length === 0
        ? createSkillsPlugin()
        : Array.isArray(args[0])
          ? createSkillsPlugin(
              args[0] as readonly SkillsSourceInput[],
              args[1] as SkillsMountOptions | undefined
            )
          : createSkillsPlugin(...(args as readonly SkillsSourceInput[]));
    this.load(plugin);
    return this;
  }

  /**
   * Mount a skills directory layer onto this cell's managed {@link MountLayout} with
   * bidirectional symlink mirrors and automatic deduplication against existing/ancestor mounts.
   * Invoked automatically when composing `@nanocell/core`'s `skills(...)` plugin.
   */
  mountSkillsLayer(cfg: NanocellMountConfig): void {
    this.assertActive();
    const { canonical: canonicalSkillsHost } = resolveExistingHostDir(cfg.hostDir);
    const skillsHostPosix = toPosixHostPath(canonicalSkillsHost);
    const normGuest = normalizePath(cfg.guestPath);
    const alreadyCovered = this.layout.list().some((entry) => {
      if (entry.kind === 'host-root' || entry.kind === 'tmp') return false;
      if (isSubpathOrEqual(normGuest, entry.canonicalGuestPath)) return true;
      return entry.hostDir !== undefined && toPosixHostPath(entry.hostDir) === skillsHostPosix;
    });
    if (alreadyCovered) return;

    const mounted = this.layout.mountHostLayer({
      kind: 'extra-host',
      hostDir: cfg.hostDir,
      canonicalGuestPath: normGuest,
      mode: cfg.mode ?? 'ro',
      mirrorSymlinks: this.mirrorSymlinks,
    });
    this.disposers.push(mounted.dispose);
  }

  get isDisposed(): boolean {
    return this.disposed;
  }

  /**
   * Ensure a host directory is mounted inside this cell (idempotent).
   * If already mounted read-only and `mode === 'cow'` is requested, upgrades the mount
   * cleanly so subsequent writes succeed.
   */
  ensureHostMount(
    hostDir: string,
    mode: HostMountMode = 'ro',
    opts?: { guestPath?: string; denySubpaths?: readonly string[] }
  ): ManagedMountEntry {
    this.assertActive();
    const existing = this.layout.findByHostDir(hostDir);
    if (existing) {
      if (existing.mountMode === 'cow' || mode === 'ro') {
        return existing;
      }
      // Upgrade ro extra-host mount to cow cleanly
      if (existing.kind === 'extra-host') {
        const { canonical } = resolveExistingHostDir(hostDir);
        const guestPath = existing.canonicalGuestPath;
        for (const aliasPath of existing.mountAliases) {
          try {
            this.cell.unmount(aliasPath);
          } catch {
            // ignore
          }
        }
        this.cell.unmount(guestPath);
        // Re-mounting at the exact same `guestPath` preserves symlink mirrors and re-binds mountAliases.
        this.cell.mount({
          hostDir: canonical,
          guestPath,
          mode: 'cow',
        });
        for (const aliasPath of existing.mountAliases) {
          try {
            this.cell.mountAlias(aliasPath, guestPath);
          } catch {
            // ignore
          }
        }
        (existing as { mountMode: HostMountMode | 'memory' }).mountMode = 'cow';
        return existing;
      }
      return existing;
    }

    const mounted = this.layout.mountHostLayer({
      kind: 'extra-host',
      hostDir,
      canonicalGuestPath: opts?.guestPath,
      mode,
      denySubpaths: opts?.denySubpaths,
      mirrorSymlinks: this.mirrorSymlinks,
    });
    this.disposers.push(mounted.dispose);
    return mounted.entry;
  }

  /**
   * Ensure all host-backed mounts (`dsh-home`, `host-root`, `extra-host`) are mounted
   * in CoW mode so `'danger-full-access'` can write anywhere on the host and inside
   * `~/.dsh` without hitting `EROFS`, while `PolicyVfs` still enforces read-only or
   * workspace-write restrictions whenever a narrower mode is active. Idempotent.
   */
  ensureWritableForFullAccess(): void {
    this.assertActive();
    for (const entry of this.layout.list()) {
      if (entry.mountMode !== 'ro' || !entry.hostDir) continue;
      if (
        entry.kind !== 'dsh-home' &&
        entry.kind !== 'host-root' &&
        entry.kind !== 'extra-host'
      ) {
        continue;
      }
      const guestPath = entry.canonicalGuestPath;
      const hostDir = entry.hostDir;
      for (const aliasPath of entry.mountAliases) {
        try {
          this.cell.unmount(aliasPath);
        } catch {
          // ignore
        }
      }
      this.cell.unmount(guestPath);
      this.cell.mount({
        hostDir,
        guestPath,
        mode: 'cow',
      });
      for (const aliasPath of entry.mountAliases) {
        try {
          this.cell.mountAlias(aliasPath, guestPath);
        } catch {
          // ignore
        }
      }
      (entry as { mountMode: HostMountMode | 'memory' }).mountMode = 'cow';
    }
  }

  /**
   * Unmount a previously mounted extra host directory (used when revoking a dynamic grant).
   * Never unmounts `workspace`, `dsh-home`, `host-root`, or `/tmp`.
   */
  unmountExtraHostDir(hostDir: string): boolean {
    if (this.disposed) return false;
    const existing = this.layout.findByHostDir(hostDir);
    if (!existing || existing.kind !== 'extra-host') {
      return false;
    }
    this.layout.unmountByGuestPath(existing.canonicalGuestPath);
    return true;
  }

  /**
   * Create a zero-copy policy-scoped view over this cell's live VFS and mount table,
   * automatically mirroring every mount's rules across canonical paths and symlink aliases.
   */
  scopedView(spec: MirroredPolicySpec): NanocellPolicyView {
    this.assertActive();
    const policy = buildMirroredPolicy(this.layout, spec);
    return this.cell.withPolicy(policy);
  }

  /**
   * Commit staged CoW changes on writable host mounts back to disk when
   * `workspaceSync === 'auto-commit'`. No-op in `'staged-cow'` mode.
   */
  syncWritableMountsIfAuto(): CommitResult | undefined {
    if (this.disposed || this.workspaceSync !== 'auto-commit') {
      return undefined;
    }
    let totalAdded = 0;
    let totalModified = 0;
    let totalDeleted = 0;
    for (const entry of this.layout.list()) {
      if (entry.mountMode !== 'cow') continue;
      // commitToHost exits in O(1) when upper has no staged mutations/whiteouts and
      // applies changes directly without redundant diffFromHost() SHA-256 hashing.
      const res = this.cell.commitToHost({ guestPath: entry.canonicalGuestPath });
      totalAdded += res.added;
      totalModified += res.modified;
      totalDeleted += res.deleted;
    }
    return { added: totalAdded, modified: totalModified, deleted: totalDeleted };
  }

  diffWorkspace(): DiffEntry[] {
    this.assertActive();
    return this.cell.diffFromHost(this.workspaceGuestPath);
  }

  commitWorkspace(opts?: { checkCaseConflicts?: boolean }): CommitResult {
    this.assertActive();
    return this.cell.commitToHost({
      guestPath: this.workspaceGuestPath,
      checkCaseConflicts: opts?.checkCaseConflicts,
    });
  }

  discardWorkspace(): void {
    this.assertActive();
    this.cell.discardOverlay(this.workspaceGuestPath);
  }

  /** Style-1 OS Sandbox namespace (`available`, `booted`, `runtime()`, `exec()`). */
  get os(): NanocellOs {
    return this.cell.os;
  }

  /**
   * Dynamically register a WASI 0.3 (`wasm32-wasip3`) CLI component file onto this cell's
   * isolated Wasmtime engine (enables loading `office()`, `typst()`, `toolbox(...)` directly on `HarnessCell`).
   */
  registerWasip3File(
    cmdName: string,
    wasmPath: string,
    opts?: Parameters<Nanocell['registerWasip3File']>[2]
  ): ReturnType<Nanocell['registerWasip3File']> {
    this.assertActive();
    return this.cell.registerWasip3File(cmdName, wasmPath, opts);
  }

  /**
   * Dynamically compile & register a WASI 0.3 (`wasm32-wasip3`) CLI component from bytes onto
   * this cell's isolated Wasmtime engine.
   */
  registerWasip3Bytes(
    cmdName: string,
    wasmBytes: Uint8Array,
    opts?: Parameters<Nanocell['registerWasip3Bytes']>[2]
  ): ReturnType<Nanocell['registerWasip3Bytes']> {
    this.assertActive();
    return this.cell.registerWasip3Bytes(cmdName, wasmBytes, opts);
  }

  /** Load an official or third-party WASI 0.3 ToolPack (`nanocell-toolbox.toml` / `.json`). */
  loadToolbox(
    source: string | ToolPackManifest,
    opts?: LoadToolboxOptions
  ): LoadedToolboxResult {
    this.assertActive();
    return this.cell.loadToolbox(source, opts);
  }

  /** Drop and recreate this cell's isolated Wasmtime engine (if any) and re-register all `.wasm` files from disk. */
  reloadWasmEngine(): boolean {
    if (this.disposed) return false;
    return this.cell.reloadWasmEngine();
  }

  /**
   * Atomically replace all loaded WASI 0.3 toolbox plugins on this live cell without
   * disposing mounts, `/tmp` VFS files, or session state.
   */
  reconfigureToolboxes(toolboxPlugins: readonly HarnessCellPluginInput[]): void {
    this.assertActive();
    this.cell.resetWasip3();
    this.pluginRegistry.removeByKind('toolbox');
    if (toolboxPlugins.length > 0) {
      this.load(...toolboxPlugins);
    }
  }

  /** Sorted list of all CLI commands currently available inside this cell (matching `/usr/bin`). */
  listCommands(): string[] {
    this.assertActive();
    return this.cell.listCommands();
  }

  /** Default POSIX environment variables for commands executed inside this cell. */
  defaultEnv(): Record<string, string> {
    return {
      ...(this.defaultEnvOverrides ?? {}),
      HOME: this.agentHome,
      TMPDIR: this.tmpGuestPath,
      PATH: '/bin:/usr/bin',
      ...(this.timezone ? { TZ: this.timezone } : {}),
    };
  }

  async dispose(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;

    await this.pluginRegistry.disposeAll();

    for (let i = this.disposers.length - 1; i >= 0; i--) {
      try {
        this.disposers[i]!();
      } catch {
        // best-effort teardown
      }
    }
    this.disposers.length = 0;
    this.layout.disposeAll();
    await this.cell.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.dispose();
  }

  private assertActive(): void {
    if (this.disposed) {
      throw new Error('HarnessCell has already been disposed');
    }
  }
}

export interface AcquireCellRequest {
  workspaceDir: string;
  sessionId?: string;
  additionalWritableRoots?: readonly string[];
}

export interface HarnessCellManagerOptions {
  dshHomeDir?: string;
  dshHomeMode?: HostMountMode;
  dshHomeDenySubpaths?: readonly string[];
  extraMounts?: readonly ExtraHostMountSpec[];
  plugins?: readonly HarnessCellPluginInput[];
  os?: NanocellOsConfig;
  timezone?: string;
  env?: Record<string, string>;
  workspaceSync?: WorkspaceSyncMode;
  /**
   * Whether concurrent sessions on the same workspace get isolated cells:
   * - `'workspace'` (default for `auto-commit`): sessions on the same workspace share one cell.
   * - `'session'` (default for `staged-cow`): each `(sessionId, workspaceDir)` pair gets its own cell.
   */
  isolation?: 'workspace' | 'session';
  agentHome?: string;
  hostPrefix?: string;
  tmpPath?: string;
  tmpQuota?: VfsQuota;
  mountHostRoot?: boolean;
  hostRootDir?: string;
  mirrorSymlinks?: boolean;
  limits?: NanocellLimitsOptions;
  memoryLimitBytes?: number;
  maxOutputBytes?: number;
  /** Optional host filesystem storage layout forwarded to every materialized {@link HarnessCell}. */
  storage?: NanocellStorageInput;
}

/**
 * Manages a pool of {@link HarnessCell} instances keyed by workspace/session scope,
 * providing deterministic teardown (`disposeAll`) aligned with Cordis plugin disposal.
 */
export class HarnessCellManager {
  readonly storagePaths: NanocellStoragePaths;
  private readonly opts: HarnessCellManagerOptions;
  private readonly cells = new Map<string, HarnessCell>();
  private disposed = false;

  constructor(opts: HarnessCellManagerOptions = {}) {
    this.opts = opts;
    this.storagePaths = resolveNanocellStorage(opts.storage);
  }

  get size(): number {
    return this.cells.size;
  }

  get workspaceSync(): WorkspaceSyncMode {
    return this.opts.workspaceSync ?? 'auto-commit';
  }

  get isolation(): 'workspace' | 'session' {
    return this.opts.isolation ?? (this.workspaceSync === 'staged-cow' ? 'session' : 'workspace');
  }

  /** Update the startup plugin list used when lazily materializing future cells. */
  setPlugins(plugins: readonly HarnessCellPluginInput[]): void {
    this.opts.plugins = [...plugins];
  }

  private keyFor(workspaceDir: string, sessionId?: string): string {
    const resolved = path.resolve(workspaceDir);
    let canonical = resolved;
    try {
      canonical = fs.realpathSync(resolved);
    } catch {
      // fall back to lexical
    }
    if (this.isolation === 'session') {
      return `${sessionId ?? '__default__'}::${canonical}`;
    }
    return canonical;
  }

  /**
   * Get or lazily create the {@link HarnessCell} for the given workspace/session scope,
   * ensuring any requested additional writable roots are mounted.
   */
  getOrCreate(req: AcquireCellRequest): HarnessCell {
    if (this.disposed) {
      throw new Error('HarnessCellManager has been disposed');
    }

    const key = this.keyFor(req.workspaceDir, req.sessionId);
    let cell = this.cells.get(key);
    if (!cell || cell.isDisposed) {
      cell = new HarnessCell({
        workspaceDir: req.workspaceDir,
        dshHomeDir: this.opts.dshHomeDir,
        dshHomeMode: this.opts.dshHomeMode,
        dshHomeDenySubpaths: this.opts.dshHomeDenySubpaths,
        extraMounts: this.opts.extraMounts,
        plugins: this.opts.plugins,
        os: this.opts.os,
        timezone: this.opts.timezone,
        env: this.opts.env,
        workspaceSync: this.opts.workspaceSync,
        agentHome: this.opts.agentHome,
        hostPrefix: this.opts.hostPrefix,
        tmpPath: this.opts.tmpPath,
        tmpQuota: this.opts.tmpQuota,
        mountHostRoot: this.opts.mountHostRoot,
        hostRootDir: this.opts.hostRootDir,
        mirrorSymlinks: this.opts.mirrorSymlinks,
        limits: this.opts.limits,
        memoryLimitBytes: this.opts.memoryLimitBytes,
        maxOutputBytes: this.opts.maxOutputBytes,
        storage: this.opts.storage,
      });
      this.cells.set(key, cell);
    }

    if (req.additionalWritableRoots) {
      for (const extraRoot of req.additionalWritableRoots) {
        if (fs.existsSync(extraRoot) && fs.statSync(extraRoot).isDirectory()) {
          cell.ensureHostMount(extraRoot, 'cow');
        }
      }
    }

    return cell;
  }

  /** Dispose and evict a single workspace/session cell. */
  async disposeCell(workspaceDir: string, sessionId?: string): Promise<boolean> {
    const key = this.keyFor(workspaceDir, sessionId);
    const cell = this.cells.get(key);
    if (!cell) return false;
    this.cells.delete(key);
    await cell.dispose();
    return true;
  }

  /** Dispose all managed cells in reverse insertion order. */
  async disposeAll(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;
    const entries = Array.from(this.cells.values()).reverse();
    this.cells.clear();
    for (const cell of entries) {
      await cell.dispose();
    }
  }
}
