import z from '@deepseek-ai/schemastery';
import type { SandboxMode } from '@deepseek-ai/dsh-sandbox';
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

export interface NanocellPluginConfig {
  /** Fallback workspace root when no `ctx.sandboxPolicy` or session cwd is supplied. */
  cwd?: string;
  /** Fallback default sandbox mode when `ctx.sandboxPolicy` is absent. Default: `'workspace-write'`. */
  mode?: SandboxMode;
  /** Explicit host path for `~/.dsh`. Omitted uses `resolveDshHome()` (`$DSH_HOME` then `~/.dsh`). */
  dshHome?: string;
  /** Mount host `~/.dsh` at `/home/agent/.dsh` (Layer 1). Default: `true`. */
  mountDshHome?: boolean;
  /** Mount mode for `~/.dsh`. Default: `'ro'`. */
  dshHomeMode?: 'ro' | 'cow';
  /** Relative subpaths under `~/.dsh` denied by `PolicyVfs`. */
  dshHomeDenySubpaths?: string[];
  /** Additional host directories mounted at `/host/<path>` (Layer 3). */
  extraMounts?: NanocellExtraMountConfig[];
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
  /** Use native Rust Wasmtime + NativeVfs engine. Default: `true`. */
  useNative?: boolean;
  /** Register `NanocellFileSystem` as `ctx.fs`. Default: `true`. */
  provideFs?: boolean;
  /** Register `NanocellShellExecutor` as `ctx.shell`. Default: `true`. */
  provideShell?: boolean;
}

export interface ResolvedNanocellPluginConfig {
  cwd: string;
  mode: SandboxMode;
  dshHome?: string;
  mountDshHome: boolean;
  dshHomeMode: 'ro' | 'cow';
  dshHomeDenySubpaths: string[];
  extraMounts: NanocellExtraMountConfig[];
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
  useNative: boolean;
  provideFs: boolean;
  provideShell: boolean;
}

const ExtraMountSchema = z.object({
  hostDir: z.string().required(),
  mode: z.union(['ro', 'cow']).default('ro'),
  guestPath: z.string(),
  denySubpaths: z.array(z.string()),
});

export const NanocellPluginConfigSchema: z<NanocellPluginConfig> = z.object({
  cwd: z.string(),
  mode: z.union(['read-only', 'workspace-write', 'danger-full-access']).default('workspace-write'),
  dshHome: z.string(),
  mountDshHome: z.boolean().default(true),
  dshHomeMode: z.union(['ro', 'cow']).default('ro'),
  dshHomeDenySubpaths: z.array(z.string()).default([...DEFAULT_DSH_DENY_SUBPATHS]),
  extraMounts: z.array(ExtraMountSchema).default([]),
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
  useNative: z.boolean().default(true),
  provideFs: z.boolean().default(true),
  provideShell: z.boolean().default(true),
}) as unknown as z<NanocellPluginConfig>;

export function resolvePluginConfig(
  raw: NanocellPluginConfig | undefined
): ResolvedNanocellPluginConfig {
  const cfg = raw ?? {};
  return {
    cwd: cfg.cwd ?? process.cwd(),
    mode: cfg.mode ?? 'workspace-write',
    dshHome: cfg.dshHome,
    mountDshHome: cfg.mountDshHome ?? true,
    dshHomeMode: cfg.dshHomeMode ?? 'ro',
    dshHomeDenySubpaths: cfg.dshHomeDenySubpaths ?? [...DEFAULT_DSH_DENY_SUBPATHS],
    extraMounts: cfg.extraMounts ?? [],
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
    useNative: cfg.useNative ?? true,
    provideFs: cfg.provideFs ?? true,
    provideShell: cfg.provideShell ?? true,
  };
}
