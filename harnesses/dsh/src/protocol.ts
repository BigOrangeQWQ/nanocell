import type {
  AccessGrantSnapshot,
  HostAccessDecision,
  HostAccessGrant,
  HostAccessKind,
  HostAccessRequest,
  MountLayerKind,
} from '@nanocell/harness-runtime';

/** Authenticated DSH RPC channel for the Nanocell Host Access approval panel. */
export const NANOCELL_ACCESS_CHANNEL = '/nanocell-access';

/** RPC method: list pending requests, decision history, active session grants, and base mounts. */
export const NANOCELL_ACCESS_LIST = 'list';

/** RPC method: approve (`allow-read` / `allow-write`) or deny a pending request. */
export const NANOCELL_ACCESS_DECIDE = 'decide';

/** RPC method: switch an active directory grant between `'read'` (RO) and `'write'` (RW). */
export const NANOCELL_ACCESS_SET_GRANT = 'set-grant';

/** RPC method: revoke an active session directory grant. */
export const NANOCELL_ACCESS_REVOKE = 'revoke';

/** RPC method: list direct host subdirectories for interactive folder-tree browsing. */
export const NANOCELL_ACCESS_LIST_DIRS = 'list-dirs';

/** Cordis / client notification topic emitted whenever host access state changes. */
export const NANOCELL_ACCESS_CHANGED_EVENT = 'nanocell/access-changed';

export type AccessSandboxMode = 'read-only' | 'workspace-write' | 'danger-full-access';

export interface AccessibleMountInfo {
  readonly kind: MountLayerKind;
  readonly hostDir?: string;
  readonly guestPath: string;
  /**
   * Optional display-only path used by the Host Access panel (for example `~/.dsh/preset-skills`
   * for an extra mount placed inside the sandbox home). Never used for authorization or
   * host-path resolution; `hostDir` remains the authoritative host source.
   */
  readonly displayPath?: string;
  readonly access: 'rw' | 'ro' | 'list';
  readonly editable: boolean;
}

export interface AccessListPayload extends AccessGrantSnapshot {
  readonly mounts?: readonly AccessibleMountInfo[];
  readonly mode?: AccessSandboxMode;
}

export interface AccessListParams {
  sessionId?: string;
}

export interface AccessDecideParams {
  requestId: string;
  decision: HostAccessDecision;
}

export interface AccessSetGrantParams {
  sessionId: string;
  grantDir: string;
  access: HostAccessKind;
}

export interface AccessRevokeParams {
  sessionId: string;
  grantDir: string;
}

export interface AccessListDirsParams {
  /** Absolute host directory path (or `~`) whose direct subdirectories should be listed. */
  dir: string;
  /** Whether dot-prefixed hidden directories should be included. Default: `false`. */
  includeHidden?: boolean;
}

export interface HostSubdirEntry {
  /** Directory basename. */
  readonly name: string;
  /** Absolute host path of this subdirectory. */
  readonly path: string;
  /** Best-effort hint indicating whether this subdirectory contains child subdirectories. */
  readonly hasChildren: boolean;
  /** True when this directory is blocked by sandbox hard-deny policy. */
  readonly denied?: boolean;
}

export interface AccessListDirsPayload {
  /** Canonical host path of the listed parent directory. */
  readonly dir: string;
  readonly entries: readonly HostSubdirEntry[];
  /** True when the host directory contained more subdirectories than the per-request cap. */
  readonly truncated: boolean;
}

export type AccessRpcResult<T = unknown> =
  | { ok: true; value: T }
  | {
      ok: false;
      error: {
        code: string;
        message: string;
        details: Record<string, unknown>;
      };
    };

export type AccessListResponse = AccessRpcResult<AccessListPayload>;

export type AccessDecideResponse = AccessRpcResult<{
  request?: HostAccessRequest;
  grant?: HostAccessGrant;
}>;

export type AccessSetGrantResponse = AccessRpcResult<{
  grant: HostAccessGrant;
}>;

export type AccessRevokeResponse = AccessRpcResult<{
  revoked: boolean;
}>;

export type AccessListDirsResponse = AccessRpcResult<AccessListDirsPayload>;

export function isHostAccessDecision(v: unknown): v is HostAccessDecision {
  return v === 'allow-read' || v === 'allow-write' || v === 'deny';
}

export function isHostAccessKind(v: unknown): v is HostAccessKind {
  return v === 'read' || v === 'write';
}

// ---------------------------------------------------------------------------
// WASI ToolPacks Settings RPC Channel (`/nanocell-toolboxes`)
// ---------------------------------------------------------------------------

/** Authenticated DSH owner RPC channel for discovering & toggling WASI 0.3 ToolPacks. */
export const NANOCELL_TOOLBOXES_CHANNEL = '/nanocell-toolboxes';

/** RPC method: list discovered WASI 0.3 ToolPacks and their enablement state. */
export const NANOCELL_TOOLBOXES_LIST = 'list';

/** RPC method: force re-scan of installed packages & user ToolPack directories. */
export const NANOCELL_TOOLBOXES_RESCAN = 'rescan';

/** RPC method: toggle a discovered ToolPack on/off (and optionally switch its preset) live. */
export const NANOCELL_TOOLBOXES_SET_ENABLED = 'set-enabled';

/** Cordis notification topic emitted whenever discovered/enabled ToolPacks change. */
export const NANOCELL_TOOLBOXES_CHANGED_EVENT = 'nanocell/toolboxes-changed';

export type ToolboxOrigin = 'builtin-optional' | 'installed-package' | 'user-dir' | 'configured';

export interface ToolboxBilingualText {
  readonly en: string;
  readonly zh: string;
}

export interface ToolboxComponentSummary {
  readonly id: string;
  readonly commands: readonly string[];
  readonly aliases: readonly string[];
  readonly ptcNamespace?: string;
  readonly present: boolean;
  readonly bytes: number;
}

export interface ScannedToolboxInfo {
  readonly id: string;
  readonly key: string;
  readonly name: string;
  readonly version: string;
  readonly source: string;
  readonly manifestPath: string;
  readonly origin: ToolboxOrigin;
  readonly enabled: boolean;
  readonly available: boolean;
  readonly missingWasm: readonly string[];
  readonly totalBytes: number;
  readonly title: ToolboxBilingualText;
  readonly description: ToolboxBilingualText;
  readonly presets: readonly string[];
  readonly activePreset?: string;
  readonly commands: readonly string[];
  readonly components: readonly ToolboxComponentSummary[];
}

export interface ToolboxesListPayload {
  readonly toolboxes: readonly ScannedToolboxInfo[];
  readonly scannedAt: number;
  readonly persistedPath?: string;
}

export interface ToolboxSetEnabledParams {
  id: string;
  enabled: boolean;
  preset?: string;
}

export type ToolboxesListResponse = AccessRpcResult<ToolboxesListPayload>;

export type ToolboxSetEnabledResponse = AccessRpcResult<{
  toolbox: ScannedToolboxInfo;
  toolboxes: readonly ScannedToolboxInfo[];
}>;

// ---------------------------------------------------------------------------
// Execution Timing Telemetry Event (`nanocell/exec-timing`)
// ---------------------------------------------------------------------------

/** Cordis event emitted after every `ctx.shell` and `ctx.ptcRuntime` execution with timing metrics. */
export const NANOCELL_EXEC_TIMING_EVENT = 'nanocell/exec-timing';

export type NanocellExecTimingStatus = 'completed' | 'timeout' | 'aborted' | 'killed' | 'error';

export interface NanocellExecTimingEvent {
  readonly ts: number;
  readonly kind: 'shell' | 'ptc';
  readonly sessionId: string;
  readonly mode: AccessSandboxMode;
  readonly cwd: string;
  readonly commandPreview: string;
  readonly runtime: string;
  readonly escalatedFrom?: string;
  readonly escalateAtMs?: number;
  readonly totalMs: number;
  readonly syncMs?: number;
  readonly exitCode: number | null;
  readonly status: NanocellExecTimingStatus;
  readonly stdoutBytes: number;
  readonly stderrBytes: number;
  readonly sandboxDenied: boolean;
}
