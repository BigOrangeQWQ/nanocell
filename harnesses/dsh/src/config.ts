import z from '@deepseek-ai/schemastery';
import { dshPath, resolveDshHome } from '@deepseek-ai/dsh-home-paths';
import type { SandboxMode } from '@deepseek-ai/dsh-sandbox';
import {
  resolveNanocellStorage,
  type NanocellOsConfig,
  type NanocellStorageInput,
  type NanocellStoragePaths,
  type OsSandboxBackend,
} from '@nanocell/core';
import type { AccessRequestHandler, WorkspaceSyncMode } from '@nanocell/harness-runtime';
import {
  DEFAULT_AGENT_HOME,
  DEFAULT_DSH_DENY_SUBPATHS,
  DEFAULT_HOST_MOUNT_PREFIX,
  DEFAULT_TMP_MOUNT,
  DEFAULT_TMP_QUOTA,
} from '@nanocell/harness-runtime';

export const DEFAULT_TIMEOUT_MS = 120_000;
export const DEFAULT_MAX_TIMEOUT_MS = 600_000;
export const DEFAULT_MAX_OUTPUT_BYTES = 64_000;
export const DEFAULT_DIFF_BASIS_MAX_BYTES = 10 * 1024 * 1024;

export interface NanocellExtraMountConfig {
  hostDir: string;
  mode?: 'ro' | 'cow';
  guestPath?: string;
  denySubpaths?: string[];
}

export interface NanocellSkillMountConfig {
  /** Host skills directory (supports `~`). Default: `$NANOCELL_SKILLS_DIR` or `~/.agents/skills`. */
  hostDir?: string;
  /** Guest mount path (supports `~`). Defaults to mirrored `~` path or `<agentHome>/.agents/skills`. */
  guestPath?: string;
  /** Mount mode: `'ro'` (default) or `'cow'`. */
  mode?: 'ro' | 'cow';
  /** Throw if the skills directory does not exist on host. Default: `false`. */
  strict?: boolean;
}

export interface NanocellToolboxPluginConfig {
  /** Explicit enablement gate. Default: `true` when passed as an object entry. */
  enabled?: boolean;
  /** Package name, directory path, or `nanocell-toolbox.toml`/`.json` path. Default: `@nanocell/toolbox-<key>`. */
  source?: string;
  /** Optional named preset declared in the ToolPack manifest (e.g. `'docs'`, `'data'`, `'media'`, `'all'`). */
  preset?: string;
  /** Explicit component IDs to include (overrides `preset`). */
  include?: string[];
  /** Explicit command/alias/component names to select (e.g. `['pdf', 'xlsx']`). */
  commands?: string[];
  /** Component IDs to exclude. */
  exclude?: string[];
  /** Register classic CLI aliases declared by each component. Default: `true`. */
  aliases?: boolean;
  /** Verify SHA-256 digests when declared in the manifest. Default: `true`. */
  verifySha256?: boolean;
  /** Allow overriding protected core shell commands. Default: `false`. */
  allowOverride?: boolean;
}

export interface NanocellOsPluginConfig {
  /** Set `false` to disable OS Sandbox fallback (Core Sandbox only). Default: `true`. */
  enabled?: boolean;
  /** OS Sandbox backend (`'auto'` prefers macOS Seatbelt / Linux bwrap and falls back to `'wasm-os'`). Default: `'auto'`. */
  backend?: OsSandboxBackend;
  /** Linux userland for Wasm-Linux (`'debian'`, `'alpine'`, `'busybox'`, or custom image path/URL). */
  distro?: string;
  /** Optional cache directory for downloaded Wasm-Linux distro images (defaults to `<storage.cacheDir>/os-images`). */
  distroCacheDir?: string;
  /** Give the OS Sandbox guest network access. Defaults to `allowNetwork`. */
  network?: boolean;
  /** Persist Wasm-Linux userland changes across boots (`true` stores under `<storage.dataDir>/os/<distro>-data.img`, or pass an explicit path or `false`). */
  persist?: boolean | string;
  /** Guest Linux RAM in MiB for Wasm-Linux. */
  memoryMiB?: number;
}

export interface NanocellPluginConfig {
  /** Fallback workspace root when no `ctx.sandboxPolicy` or session cwd is supplied. */
  cwd?: string;
  /** Fallback default sandbox mode when `ctx.sandboxPolicy` is absent. Default: `'workspace-write'`. */
  mode?: SandboxMode;
  /** Explicit host path for `~/.dsh`. Omitted uses `resolveDshHome()` (`$DSH_HOME` then `~/.dsh`). */
  dshHome?: string;
  /**
   * Optional override for Nanocell's host storage directories (`configDir`, `dataDir`, `stateDir`,
   * `cacheDir`, or `{ rootDir }`). Defaults to DSH's categorized plugin paths under `$DSH_HOME`:
   * `$DSH_HOME/{config,data,state,cache}/nanocell`.
   */
  storage?: NanocellStorageInput;
  /** Mount host `~/.dsh` at `/home/agent/.dsh` (Layer 1), including its real `~/.dsh/skills` user-skill root (created if missing) as a read-only mount. Default: `true`. */
  mountDshHome?: boolean;
  /** Mount mode for `~/.dsh`. Default: `'ro'`. */
  dshHomeMode?: 'ro' | 'cow';
  /** Relative subpaths under `~/.dsh` denied by `PolicyVfs`. */
  dshHomeDenySubpaths?: string[];
  /** Additional host directories mounted at `/host/<path>` (Layer 3). */
  extraMounts?: NanocellExtraMountConfig[];
  /**
   * Mount the shared host agents home (`$DSH_AGENTS_HOME` or `~/.agents`) read-only at
   * `<agentHome>/.agents`. This is where DSH discovers user skills, so mounting it avoids
   * per-skill host-access approvals. Default: `true`.
   */
  mountAgentsHome?: boolean;
  /** Explicit host agents home override. Default: `resolveAgentsHome()` (`$DSH_AGENTS_HOME` then `~/.agents`). */
  agentsHome?: string;
  /** Mount mode for the shared agents home. Default: `'ro'`. */
  agentsHomeMode?: 'ro' | 'cow';
  /** Sandbox mount path for the shared agents home. Default: `<agentHome>/.agents`. */
  agentsHomeGuestPath?: string;
  /**
   * Mount DSH's built-in skills directory (`@deepseek-ai/dsh-agent-preset/skills`) read-only
   * at `<agentHome>/.dsh/preset-skills` (or `dshSkillsGuestPath`). Kept separate from the
   * `~/.dsh/skills` user-dsh root so the two never shadow each other. Default: `true`.
   */
  mountDshSkills?: boolean;
  /** Explicit host DSH built-in skills directory. Default: resolved from the running DSH installation. */
  dshSkillsDir?: string;
  /** Mount mode for DSH's built-in skills directory. Default: `'ro'`. */
  dshSkillsMode?: 'ro' | 'cow';
  /** Sandbox mount path for DSH's built-in skills directory. Default: `<agentHome>/.dsh/preset-skills`. */
  dshSkillsGuestPath?: string;
  /** Workspace synchronization strategy (`'auto-commit'` or `'staged-cow'`). Default: `'auto-commit'`. */
  workspaceSync?: WorkspaceSyncMode;
  /** Cell isolation granularity (`'workspace'` or `'session'`). */
  isolation?: 'workspace' | 'session';
  /** Sandbox `$HOME` directory. Default: `'/home/agent'`. */
  agentHome?: string;
  /** Prefix for extra host directory mounts. Default: `'/host'`. */
  hostPrefix?: string;
  /** Ephemeral memory-backed temp mount path. Default: `'/tmp'`. */
  tmpPath?: string;
  /** Byte quota for `/tmp`. Default: 64 MiB. */
  tmpMaxBytes?: number;
  /** Inode/node quota for `/tmp`. Default: 4096. */
  tmpMaxNodes?: number;
  /** Create bidirectional VFS symlink mirrors (`<hostPath>` and `/host/<hostPath>`). Default: `true`. */
  mirrorSymlinks?: boolean;
  /**
   * Mount host root (`/`) at `/host` under browse-only (`'list'`) policy so the LLM can
   * explore host directories (`ls`/`stat`) while `read` and `write` require session approval.
   * Default: `true`.
   */
  browseHostRoot?: boolean;
  /** Optional host root directory override when `browseHostRoot` is `true`. Default: OS root (`'/'`). */
  hostRootDir?: string;
  /**
   * When `false` (default), `ctx.fs` immediately throws `FS_SANDBOX_DENIED` (preserving DSH's
   * native one-shot tool approval flow) while non-blockingly enqueuing the folder in the Host
   * Access panel's Permission Denied Queue and hinting `nanocell_request_host_access`.
   * When `true`, `ctx.fs` pauses on unapproved host paths until the folder request is decided.
   */
  autoPromptOnAccess?: boolean;
  /** Host path prefixes that can never be granted even via approval. */
  hardDenyHostPaths?: string[];
  /** Register the model-facing `nanocell_request_host_access` tool when `ctx.tools` is present. Default: `true`. */
  provideAccessTool?: boolean;
  /** Optional programmatic approval handler (for headless/CLI/test environments without a UI panel). */
  onAccessRequest?: AccessRequestHandler;
  /** Default bash execution timeout in milliseconds. Default: `120000`. */
  timeoutMs?: number;
  /** Maximum bash execution timeout cap in milliseconds. Default: `600000`. */
  maxTimeoutMs?: number;
  /** Default stdout/stderr output retention cap in bytes. Default: `64000`. */
  maxOutputBytes?: number;
  /** Maximum byte size for contextual diff basis (`before`/`after`). Default: 10 MiB. */
  diffBasisMaxBytes?: number;
  /**
   * Toggle bundled WASI `.wasm` components by name (`archive`, `bc`, `rg`, `sed`, `diffutils`,
   * `awk-rs`/`awk`, `jaq`, `find`, `strings`, `curl`, `wget`, `xh`, `git`, `coreutils`).
   * `false` disables the component and unregisters its commands; omitted keys stay enabled.
   * `brush` (the shell) cannot be disabled. Applies process-wide to the shared native engine
   * and any isolated per-cell engines.
   */
  wasm?: Record<string, boolean>;
  /**
   * Optional WASI 0.3 ToolPacks to load into every cell (disabled unless explicitly configured).
   * Keys map to `@nanocell/toolbox-<key>` by default (e.g. `{ office: true }`,
   * `{ office: { preset: 'docs' }, typst: true }`, or `{ acme: { source: './packs/acme' } }`).
   */
  toolboxes?: Record<string, boolean | NanocellToolboxPluginConfig>;
  /** Additional host directories to auto-scan for WASI 0.3 ToolPacks (`nanocell-toolbox.toml`/`.json`). */
  toolboxScanDirs?: string[];
  /** Explicit YAML/JSON path for persisting Settings UI ToolPack toggles (defaults to `<storage.configDir>/toolboxes.yaml`, i.e. `$DSH_HOME/config/nanocell/toolboxes.yaml`). */
  toolboxesStatePath?: string;
  /** Persist Settings UI ToolPack toggle changes to disk. Defaults to `true` when `mountDshHome`, `dshHome`, `storage`, or `toolboxesStatePath` is set. */
  persistToolboxesState?: boolean;
  /**
   * Optional `nanocell.toml` / `~/.config/nanocell/config.toml` discovery:
   * - `false` (default): do not read external config files.
   * - `true`: discover `./nanocell.toml` or `$XDG_CONFIG_HOME/nanocell/config.toml`.
   * - `string`: load from an explicit TOML path (explicit Cordis config fields still take precedence).
   */
  configFile?: boolean | string;
  /** Additional host skills directories mounted via `HarnessCell.skills(...)` (e.g. `['~/.claude/skills']`). */
  skills?: Array<string | NanocellSkillMountConfig>;
  /**
   * OS Sandbox fallback configuration for commands unsupported by the Core Sandbox.
   * Defaults to `{ backend: 'auto' }` (prefers native macOS Seatbelt / Linux bwrap, falling
   * back to `@nanocell/runtime-wasm-os` when available). Pass `false` or `{ enabled: false }`
   * for Core Sandbox only mode.
   */
  os?: false | NanocellOsPluginConfig;
  /** Default IANA timezone (e.g. `'Asia/Shanghai'`, `'UTC'`) propagated as `TZ` to shell & PTC executions. */
  timezone?: string;
  /** Default environment variables merged into Core Sandbox & OS Sandbox executions. */
  env?: Record<string, string>;
  /** Allow outbound HTTP/HTTPS requests in Core Sandbox shell (`curl`/`wget`/`xh`/`python3`/`node`/`js`/`ts`/`tsx`), PTC (`fetch`/`axios`), and OS Sandbox. Default: `true`. */
  allowNetwork?: boolean;
  /** Optional granular `NetworkPolicy` (domain/CIDR allow & deny, private IP blocking, HTTP proxy) applied to Core Sandbox shell & PTC HTTP clients. */
  networkPolicy?: Record<string, unknown>;
  /** Register `NanocellFileSystem` as `ctx.fs`. Default: `true`. */
  provideFs?: boolean;
  /** Register `NanocellShellExecutor` as `ctx.shell`. Default: `true`. */
  provideShell?: boolean;
  /** Register `NanocellPtcRuntime` as `ctx.ptcRuntime`. Default: `true`. */
  providePtc?: boolean;
  /**
   * Automatically mount DSH's `ctx.spillStore.root` directory read-only inside the sandbox so
   * DSH's own spilled tool outputs can be read and grepped without triggering Host Access prompts.
   * Default: `true`.
   */
  mountSpillStore?: boolean;
}

export interface ResolvedNanocellPluginConfig {
  cwd: string;
  mode: SandboxMode;
  dshHome?: string;
  storage?: NanocellStorageInput;
  mountDshHome: boolean;
  dshHomeMode: 'ro' | 'cow';
  dshHomeDenySubpaths: string[];
  extraMounts: NanocellExtraMountConfig[];
  mountAgentsHome: boolean;
  agentsHome?: string;
  agentsHomeMode: 'ro' | 'cow';
  agentsHomeGuestPath?: string;
  mountDshSkills: boolean;
  dshSkillsDir?: string;
  dshSkillsMode: 'ro' | 'cow';
  dshSkillsGuestPath?: string;
  workspaceSync: WorkspaceSyncMode;
  isolation?: 'workspace' | 'session';
  agentHome: string;
  hostPrefix: string;
  tmpPath: string;
  tmpMaxBytes: number;
  tmpMaxNodes: number;
  mirrorSymlinks: boolean;
  browseHostRoot: boolean;
  hostRootDir?: string;
  autoPromptOnAccess: boolean;
  hardDenyHostPaths: string[];
  provideAccessTool: boolean;
  onAccessRequest?: AccessRequestHandler;
  timeoutMs: number;
  maxTimeoutMs: number;
  maxOutputBytes: number;
  diffBasisMaxBytes: number;
  wasm: Record<string, boolean>;
  toolboxes: Record<string, boolean | NanocellToolboxPluginConfig>;
  toolboxScanDirs: string[];
  toolboxesStatePath?: string;
  persistToolboxesState?: boolean;
  configFile: boolean | string;
  skills: Array<string | NanocellSkillMountConfig>;
  os: false | NanocellOsPluginConfig;
  timezone?: string;
  env?: Record<string, string>;
  allowNetwork: boolean;
  networkPolicy?: Record<string, unknown>;
  provideFs: boolean;
  provideShell: boolean;
  providePtc: boolean;
  /** Whether to auto-mount `ctx.spillStore.root` read-only into sandbox cells. */
  mountSpillStore: boolean;
}

const ExtraMountSchema = z.object({
  hostDir: z.string().required(),
  mode: z.union(['ro', 'cow']).default('ro'),
  guestPath: z.string(),
  denySubpaths: z.array(z.string()),
});

const SkillMountSchema = z.union([
  z.string(),
  z.object({
    hostDir: z.string(),
    guestPath: z.string(),
    mode: z.union(['ro', 'cow']),
    strict: z.boolean(),
  }),
]);

const ToolboxEntrySchema = z.union([
  z.boolean(),
  z.object({
    enabled: z.boolean(),
    source: z.string(),
    preset: z.string(),
    include: z.array(z.string()),
    commands: z.array(z.string()),
    exclude: z.array(z.string()),
    aliases: z.boolean(),
    verifySha256: z.boolean(),
    allowOverride: z.boolean(),
  }),
]);

const StorageConfigSchema = z.object({
  rootDir: z
    .string()
    .description('Single root directory deriving {config,data,state,cache} subdirectories (supports ~/ expansion)'),
  configDir: z.string().description('Custom user config directory override (overrides NANOCELL_CONFIG_DIR)'),
  dataDir: z.string().description('Custom durable data directory override (overrides NANOCELL_DATA_DIR)'),
  stateDir: z.string().description('Custom runtime state directory override (overrides NANOCELL_STATE_DIR)'),
  cacheDir: z.string().description('Custom cache directory override for AOT & OS images (overrides NANOCELL_CACHE_DIR)'),
});

const OsConfigSchema = z.union([
  z.const(false),
  z.object({
    enabled: z.boolean(),
    backend: z.union(['auto', 'native', 'wasm-os']).default('auto'),
    distro: z.union(['debian', 'alpine', 'busybox']),
    distroCacheDir: z.string(),
    network: z.boolean(),
    persist: z.union([z.boolean(), z.string()]),
    memoryMiB: z.number(),
  }),
]);

export const NanocellPluginConfigSchema: z<NanocellPluginConfig> = z.object({
  cwd: z.string(),
  mode: z.union(['read-only', 'workspace-write', 'danger-full-access']).default('workspace-write'),
  dshHome: z.string(),
  storage: StorageConfigSchema,
  mountDshHome: z.boolean().default(true),
  dshHomeMode: z.union(['ro', 'cow']).default('ro'),
  dshHomeDenySubpaths: z.array(z.string()).default([...DEFAULT_DSH_DENY_SUBPATHS]),
  extraMounts: z.array(ExtraMountSchema).default([]),
  mountAgentsHome: z.boolean().default(true),
  agentsHome: z.string(),
  agentsHomeMode: z.union(['ro', 'cow']).default('ro'),
  agentsHomeGuestPath: z.string(),
  mountDshSkills: z.boolean().default(true),
  dshSkillsDir: z.string(),
  dshSkillsMode: z.union(['ro', 'cow']).default('ro'),
  dshSkillsGuestPath: z.string(),
  workspaceSync: z.union(['auto-commit', 'staged-cow']).default('auto-commit'),
  isolation: z.union(['workspace', 'session']),
  agentHome: z.string().default(DEFAULT_AGENT_HOME),
  hostPrefix: z.string().default(DEFAULT_HOST_MOUNT_PREFIX),
  tmpPath: z.string().default(DEFAULT_TMP_MOUNT),
  tmpMaxBytes: z.number().default(DEFAULT_TMP_QUOTA.maxTotalSize ?? 64 * 1024 * 1024),
  tmpMaxNodes: z.number().default(DEFAULT_TMP_QUOTA.maxNodes ?? 4096),
  mirrorSymlinks: z.boolean().default(true),
  browseHostRoot: z.boolean().default(true),
  hostRootDir: z.string(),
  autoPromptOnAccess: z.boolean().default(false),
  hardDenyHostPaths: z.array(z.string()).default([]),
  provideAccessTool: z.boolean().default(true),
  timeoutMs: z.number().default(DEFAULT_TIMEOUT_MS),
  maxTimeoutMs: z.number().default(DEFAULT_MAX_TIMEOUT_MS),
  maxOutputBytes: z.number().default(DEFAULT_MAX_OUTPUT_BYTES),
  diffBasisMaxBytes: z.number().default(DEFAULT_DIFF_BASIS_MAX_BYTES),
  wasm: z.dict(z.boolean()).default({}),
  toolboxes: z.dict(ToolboxEntrySchema).default({}),
  toolboxScanDirs: z.array(z.string()).default([]),
  toolboxesStatePath: z.string(),
  persistToolboxesState: z.boolean(),
  configFile: z.union([z.boolean(), z.string()]).default(false),
  skills: z.array(SkillMountSchema).default([]),
  os: OsConfigSchema,
  timezone: z.string(),
  env: z.dict(z.string()),
  allowNetwork: z.boolean().default(true),
  networkPolicy: z.any(),
  provideFs: z.boolean().default(true),
  provideShell: z.boolean().default(true),
  providePtc: z.boolean().default(true),
  mountSpillStore: z.boolean().default(true),
}) as unknown as z<NanocellPluginConfig>;

/** Component names whose `wasm` toggle is `false` (normalized, `brush` excluded). */
export function disabledWasmFromConfig(wasm: Record<string, boolean>): string[] {
  return Object.entries(wasm)
    .filter(([name, on]) => on === false && name.replace(/\.wasm$/i, '').toLowerCase() !== 'brush')
    .map(([name]) => name);
}

/** Whether `storage` specifies at least one explicit directory (guards against Schemastery materializing empty `{}`). */
export function hasExplicitStorageConfig(storage?: NanocellStorageInput): boolean {
  if (!storage || typeof storage !== 'object') return false;
  const s = storage as Partial<NanocellStoragePaths> & { rootDir?: string };
  return Boolean(
    s.rootDir?.trim() ||
      s.configDir?.trim() ||
      s.dataDir?.trim() ||
      s.stateDir?.trim() ||
      s.cacheDir?.trim()
  );
}

/**
 * Resolve Nanocell's host storage layout under DeepSeek Harness using `@deepseek-ai/dsh-home-paths`:
 * explicit `storage` overrides > `NANOCELL_{CONFIG,DATA,STATE,CACHE}_DIR` env vars >
 * `$DSH_HOME/{config,data,state,cache}/nanocell`.
 */
export function resolveDshStoragePaths(
  dshHome?: string,
  storage?: NanocellStorageInput
): NanocellStoragePaths {
  const resolvedHome = resolveDshHome(dshHome);
  return resolveNanocellStorage(hasExplicitStorageConfig(storage) ? storage : undefined, {
    configDir: dshPath({ category: 'config', dshHome: resolvedHome }, 'nanocell'),
    dataDir: dshPath({ category: 'data', dshHome: resolvedHome }, 'nanocell'),
    stateDir: dshPath({ category: 'state', dshHome: resolvedHome }, 'nanocell'),
    cacheDir: dshPath({ category: 'cache', dshHome: resolvedHome }, 'nanocell'),
  });
}

/** Convert DSH plugin `os` + `allowNetwork` config into `@nanocell/core`'s `NanocellOsConfig`. */
export function resolveEffectiveOsConfig(
  osCfg: false | NanocellOsPluginConfig,
  allowNetwork: boolean
): NanocellOsConfig {
  if (osCfg === false || osCfg.enabled === false) {
    return false;
  }
  return {
    backend: osCfg.backend ?? 'auto',
    ...(osCfg.distro !== undefined ? { distro: osCfg.distro } : {}),
    ...(osCfg.distroCacheDir !== undefined ? { distroCacheDir: osCfg.distroCacheDir } : {}),
    network: osCfg.network ?? allowNetwork,
    ...(osCfg.persist !== undefined ? { persist: osCfg.persist } : {}),
    ...(osCfg.memoryMiB !== undefined ? { memoryMiB: osCfg.memoryMiB } : {}),
  };
}

export function resolvePluginConfig(
  raw: NanocellPluginConfig | undefined
): ResolvedNanocellPluginConfig {
  const cfg = raw ?? {};
  return {
    cwd: cfg.cwd ?? process.cwd(),
    mode: cfg.mode ?? 'workspace-write',
    dshHome: cfg.dshHome,
    storage: hasExplicitStorageConfig(cfg.storage) ? cfg.storage : undefined,
    mountDshHome: cfg.mountDshHome ?? true,
    dshHomeMode: cfg.dshHomeMode ?? 'ro',
    dshHomeDenySubpaths: cfg.dshHomeDenySubpaths ?? [...DEFAULT_DSH_DENY_SUBPATHS],
    extraMounts: cfg.extraMounts ?? [],
    mountAgentsHome: cfg.mountAgentsHome ?? true,
    agentsHome: cfg.agentsHome,
    agentsHomeMode: cfg.agentsHomeMode ?? 'ro',
    agentsHomeGuestPath: cfg.agentsHomeGuestPath,
    mountDshSkills: cfg.mountDshSkills ?? true,
    dshSkillsDir: cfg.dshSkillsDir,
    dshSkillsMode: cfg.dshSkillsMode ?? 'ro',
    dshSkillsGuestPath: cfg.dshSkillsGuestPath,
    workspaceSync: cfg.workspaceSync ?? 'auto-commit',
    isolation: cfg.isolation,
    agentHome: cfg.agentHome ?? DEFAULT_AGENT_HOME,
    hostPrefix: cfg.hostPrefix ?? DEFAULT_HOST_MOUNT_PREFIX,
    tmpPath: cfg.tmpPath ?? DEFAULT_TMP_MOUNT,
    tmpMaxBytes: cfg.tmpMaxBytes ?? DEFAULT_TMP_QUOTA.maxTotalSize ?? 64 * 1024 * 1024,
    tmpMaxNodes: cfg.tmpMaxNodes ?? DEFAULT_TMP_QUOTA.maxNodes ?? 4096,
    mirrorSymlinks: cfg.mirrorSymlinks ?? true,
    browseHostRoot: cfg.browseHostRoot ?? true,
    hostRootDir: cfg.hostRootDir,
    autoPromptOnAccess: cfg.autoPromptOnAccess ?? false,
    hardDenyHostPaths: cfg.hardDenyHostPaths ?? [],
    provideAccessTool: cfg.provideAccessTool ?? true,
    onAccessRequest: cfg.onAccessRequest,
    timeoutMs: cfg.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    maxTimeoutMs: cfg.maxTimeoutMs ?? DEFAULT_MAX_TIMEOUT_MS,
    maxOutputBytes: cfg.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
    diffBasisMaxBytes: cfg.diffBasisMaxBytes ?? DEFAULT_DIFF_BASIS_MAX_BYTES,
    wasm: cfg.wasm ?? {},
    toolboxes: cfg.toolboxes ?? {},
    toolboxScanDirs: cfg.toolboxScanDirs ?? [],
    toolboxesStatePath: cfg.toolboxesStatePath,
    persistToolboxesState: cfg.persistToolboxesState,
    configFile: cfg.configFile ?? false,
    skills: cfg.skills ?? [],
    os: cfg.os === undefined ? { backend: 'auto' } : cfg.os,
    timezone: cfg.timezone,
    env: cfg.env,
    allowNetwork: cfg.allowNetwork ?? true,
    networkPolicy: cfg.networkPolicy,
    provideFs: cfg.provideFs ?? true,
    provideShell: cfg.provideShell ?? true,
    providePtc: cfg.providePtc ?? true,
    mountSpillStore: cfg.mountSpillStore ?? true,
  };
}
