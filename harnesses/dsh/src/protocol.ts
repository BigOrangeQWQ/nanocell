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

export function isHostAccessDecision(v: unknown): v is HostAccessDecision {
  return v === 'allow-read' || v === 'allow-write' || v === 'deny';
}

export function isHostAccessKind(v: unknown): v is HostAccessKind {
  return v === 'read' || v === 'write';
}
