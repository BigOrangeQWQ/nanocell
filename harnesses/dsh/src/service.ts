import * as fs from 'node:fs';
import * as path from 'node:path';
import { Context, Service } from '@deepseek-ai/cordis';
import type z from '@deepseek-ai/schemastery';
import { resolveDshHome } from '@deepseek-ai/dsh-home-paths';
import type { SandboxExecutionPolicy, SandboxMode } from '@deepseek-ai/dsh-sandbox';
import type SandboxPolicyService from '@deepseek-ai/dsh-sandbox-policy';
import {
  joinPath,
  type AuditSink,
  type HostMountMode,
  type NanocellPolicyView,
  type PolicyVfsOptions,
} from '@nanocell/core';
import {
  AccessGrantStore,
  HarnessCell,
  HarnessCellManager,
  buildMirroredPolicy,
  isSubpathOrEqual,
  resolvePolicyAccess,
  toPosixHostPath,
  type AccessGrantSnapshot,
  type HostAccessDecision,
  type HostAccessGrant,
  type HostAccessKind,
  type HostAccessRequestSource,
  type ManagedMountEntry,
  type MountAccessLevel,
  type RequestHostAccessResult,
} from '@nanocell/harness-runtime';
import {
  NanocellPluginConfigSchema,
  resolvePluginConfig,
  type NanocellPluginConfig,
  type ResolvedNanocellPluginConfig,
} from './config.js';
import {
  NANOCELL_ACCESS_CHANGED_EVENT,
  NANOCELL_ACCESS_CHANNEL,
  NANOCELL_ACCESS_DECIDE,
  NANOCELL_ACCESS_LIST,
  NANOCELL_ACCESS_REVOKE,
  NANOCELL_ACCESS_SET_GRANT,
  isHostAccessDecision,
  isHostAccessKind,
  type AccessDecideParams,
  type AccessListParams,
  type AccessRevokeParams,
  type AccessRpcResult,
  type AccessSetGrantParams,
  type AccessibleMountInfo,
} from './protocol.js';

export const DEFAULT_SESSION_KEY = '__default__';

declare module '@deepseek-ai/cordis' {
  interface Context {
    nanocell: NanocellService;
  }
  interface Events {
    [NANOCELL_ACCESS_CHANGED_EVENT](snapshot: AccessGrantSnapshot): void;
  }
}

export interface TrackedExecution {
  kill(): boolean;
  readonly done: Promise<void>;
}

interface RpcPeerLike {
  readonly principal?: {
    readonly kind?: string;
  };
}

interface ConnectionLike {
  readonly rpc?: {
    handle(
      channel: string,
      handler: (
        method: string,
        payload: unknown,
        signal: AbortSignal,
        peer: RpcPeerLike
      ) => Promise<unknown>
    ): (() => void) | void;
  };
}

interface SessionsLike {
  get?(sessionId: string): unknown;
}

/**
 * Core Cordis service (`ctx.nanocell`) owning all Nanocell cells, mount layouts,
 * symlink mirrors, session host-access grants, RPC approval channel, and live execution tracking.
 *
 * Strictly adheres to Cordis's effect/disposal lifecycle: unloading or reloading
 * the plugin stops all in-flight executions, cancels pending access prompts, revokes
 * session grants, unmounts all host and `/tmp` mounts, removes all mirror symlinks,
 * and closes every underlying SQLite/VFS handle.
 */
export class NanocellService extends Service {
  static readonly Config: z<NanocellPluginConfig> = NanocellPluginConfigSchema;

  readonly config: ResolvedNanocellPluginConfig;
  readonly manager: HarnessCellManager;
  readonly accessGrants: AccessGrantStore;

  private readonly cellsById = new Map<string, HarnessCell>();
  private readonly idsByCell = new WeakMap<HarnessCell, string>();
  private readonly sessionIdByCell = new WeakMap<HarnessCell, string>();
  private readonly activeExecutions = new Set<TrackedExecution>();
  private readonly writableRootDisposers = new Map<string, () => void>();
  private nextCellId = 1;
  private disposed = false;

  constructor(ctx: Context, rawConfig: NanocellPluginConfig = {}) {
    super(ctx, 'nanocell');
    this.config = resolvePluginConfig(rawConfig);

    const dshHomeDir = this.config.mountDshHome
      ? resolveDshHome(this.config.dshHome)
      : undefined;

    const hardDenyPaths: string[] = [...this.config.hardDenyHostPaths];
    if (dshHomeDir) {
      for (const rel of this.config.dshHomeDenySubpaths) {
        hardDenyPaths.push(path.join(dshHomeDir, rel));
      }
    }

    this.accessGrants = new AccessGrantStore({
      hardDenyPaths,
      onRequest: this.config.onAccessRequest,
      onGrantChanged: (grant) => {
        this.applyGrantToActiveCells(grant);
      },
      onGrantRevoked: (sessionId, grantDir) => {
        this.revokeGrantFromActiveCells(sessionId, grantDir);
      },
    });

    this.manager = new HarnessCellManager({
      dshHomeDir,
      dshHomeMode: this.config.dshHomeMode,
      dshHomeDenySubpaths: this.config.dshHomeDenySubpaths,
      extraMounts: this.config.extraMounts,
      workspaceSync: this.config.workspaceSync,
      isolation: this.config.isolation,
      agentHome: this.config.agentHome,
      hostPrefix: this.config.hostPrefix,
      tmpPath: this.config.tmpPath,
      tmpQuota: {
        maxTotalSize: this.config.tmpMaxBytes,
        maxNodes: this.config.tmpMaxNodes,
      },
      mountHostRoot: this.config.browseHostRoot,
      hostRootDir: this.config.hostRootDir,
      mirrorSymlinks: this.config.mirrorSymlinks,
      useNative: this.config.useNative,
      maxOutputBytes: this.config.maxOutputBytes,
    });

    // Forward access-grant updates onto the Cordis event bus
    this.ctx.effect(
      () =>
        this.accessGrants.subscribe((snap) => {
          this.ctx.emit(NANOCELL_ACCESS_CHANGED_EVENT, snap);
        }),
      'nanocell:access-events'
    );

    // Register authenticated owner-only RPC channel whenever BOTH DSH `connection`
    // and `webServer` services are active (`connection.rpc.handle` registers a route
    // on `owner.get('webServer')`, matching `@deepseek-ai/dsh-timeline`).
    this.ctx.inject(['connection', 'webServer'], (scope) => {
      const conn =
        (scope as unknown as { connection?: ConnectionLike }).connection ??
        (scope.get('connection') as ConnectionLike | undefined);
      if (!conn?.rpc?.handle) return;
      const disposer = conn.rpc.handle(
        NANOCELL_ACCESS_CHANNEL,
        async (method, payload, _signal, peer) => this.handleAccessRpc(method, payload, peer)
      );
      if (typeof disposer === 'function') {
        scope.effect(() => disposer, 'nanocell:access-rpc');
      }
    });

    // Bind full resource reclamation to this Cordis fiber's lifecycle.
    this.ctx.effect(
      () => async () => {
        await this.dispose();
      },
      'nanocell:lifecycle'
    );
  }

  /** Optional `ctx.sandboxPolicy` service if loaded in the Cordis app. */
  get sandboxPolicyService(): SandboxPolicyService | undefined {
    return this.ctx.get('sandboxPolicy') as SandboxPolicyService | undefined;
  }

  /** Deployment default sandbox mode (delegates to `ctx.sandboxPolicy` when present). */
  get defaultMode(): SandboxMode {
    return this.sandboxPolicyService?.defaultMode ?? this.config.mode;
  }

  /** Fallback host workspace root for agentless/default calls. */
  get defaultWorkspaceRoot(): string {
    return this.sandboxPolicyService?.workspaceRoot ?? this.config.cwd;
  }

  /**
   * Resolve the effective `SandboxExecutionPolicy` for a capability call.
   * Priority: explicit per-call policy -> `ctx.sandboxPolicy.resolve()` -> plugin config fallback.
   */
  resolveExecutionPolicy(explicit?: SandboxExecutionPolicy): SandboxExecutionPolicy {
    if (explicit) {
      return explicit;
    }
    const policySvc = this.sandboxPolicyService;
    if (policySvc) {
      return policySvc.resolve();
    }
    return {
      mode: this.config.mode,
      workspaceRoot: this.config.cwd,
    };
  }

  /**
   * Resolve the live {@link SandboxExecutionPolicy} for a specific DSH session ID
   * by consulting `ctx.sessions` + `ctx.sandboxPolicy.resolve({ session })`.
   * Reflects real-time changes from the DSH composer mode selector
   * (`read-only` / `workspace-write` / `danger-full-access`).
   */
  resolvePolicyForSession(sessionId?: string): SandboxExecutionPolicy {
    const policySvc = this.sandboxPolicyService;
    if (policySvc) {
      if (sessionId && sessionId !== DEFAULT_SESSION_KEY) {
        const sessions = this.ctx.get('sessions') as SessionsLike | undefined;
        const session = sessions?.get?.(sessionId);
        if (session !== undefined) {
          return policySvc.resolve({ session: session as never });
        }
      }
      return policySvc.resolve();
    }
    return this.resolveExecutionPolicy();
  }

  /** Resolve the live policy associated with an active cell's owning session. */
  resolvePolicyForCell(cell: HarnessCell): SandboxExecutionPolicy {
    return this.resolvePolicyForSession(this.getSessionKeyForCell(cell));
  }

  /** Canonical session key used for session-scoped host access grants. */
  sessionKeyOf(policy?: SandboxExecutionPolicy): string {
    return policy?.sessionId ? String(policy.sessionId) : DEFAULT_SESSION_KEY;
  }

  /**
   * Acquire or reuse the {@link HarnessCell} for a resolved execution policy,
   * assigning it a stable opaque `cellId` for `FsTargetKey` routing and ensuring
   * any already-approved session write grants are mounted.
   */
  acquireCell(policy?: SandboxExecutionPolicy): { id: string; cell: HarnessCell } {
    this.assertActive();
    const resolved = this.resolveExecutionPolicy(policy);
    const sessionKey = this.sessionKeyOf(resolved);
    const cell = this.manager.getOrCreate({
      workspaceDir: resolved.workspaceRoot,
      sessionId: resolved.sessionId ? String(resolved.sessionId) : undefined,
      additionalWritableRoots: resolved.additionalWritableRoots,
    });
    this.sessionIdByCell.set(cell, sessionKey);

    // Ensure any active session write grants are mounted as CoW overlays on this cell
    for (const grant of this.accessGrants.listGrants(sessionKey)) {
      if (grant.access === 'write' && fs.existsSync(grant.grantDir)) {
        try {
          cell.ensureHostMount(grant.grantDir, 'cow');
        } catch {
          // ignore if host dir disappeared
        }
      }
    }

    return { id: this.ensureCellId(cell), cell };
  }

  /** Look up a previously acquired {@link HarnessCell} by its opaque `cellId`. */
  getCellById(cellId: string): HarnessCell | undefined {
    const cell = this.cellsById.get(cellId);
    if (!cell || cell.isDisposed) {
      this.cellsById.delete(cellId);
      return undefined;
    }
    return cell;
  }

  getSessionKeyForCell(cell: HarnessCell): string {
    return this.sessionIdByCell.get(cell) ?? DEFAULT_SESSION_KEY;
  }

  /** List all currently active cells (for path lookup across workspaces). */
  listCells(): Array<{ id: string; cell: HarnessCell }> {
    const out: Array<{ id: string; cell: HarnessCell }> = [];
    for (const [id, cell] of this.cellsById.entries()) {
      if (cell.isDisposed) {
        this.cellsById.delete(id);
        continue;
      }
      out.push({ id, cell });
    }
    return out;
  }

  /**
   * Request session-scoped `read` or `write` access to a host path outside the workspace.
   *
   * - Paths inside the active workspace or `/tmp` are immediately granted without prompting.
   * - File paths automatically promote to their parent directory.
   * - Creates a pending request visible in the DSH Access Panel and awaits human decision.
   */
  async requestHostAccess(input: {
    hostPath: string;
    access: HostAccessKind;
    reason: string;
    source: HostAccessRequestSource;
    policy?: SandboxExecutionPolicy;
    sessionId?: string;
    signal?: AbortSignal;
  }): Promise<RequestHostAccessResult> {
    this.assertActive();
    const policy = this.resolveExecutionPolicy(input.policy);
    const sessionId = input.sessionId ?? this.sessionKeyOf(policy);

    // Workspace root is always exempt from host-access approval (governed by DSH SandboxMode)
    const canonicalWs = this.canonicalizeHostPath(policy.workspaceRoot);
    const canonicalReq = this.canonicalizeHostPath(input.hostPath);
    if (isSubpathOrEqual(toPosixHostPath(canonicalReq), toPosixHostPath(canonicalWs))) {
      return {
        granted: true,
        grantedAccess: 'write',
        grantDir: canonicalWs,
      };
    }

    return this.accessGrants.requestAccess({
      sessionId,
      hostPath: input.hostPath,
      access: input.access,
      reason: input.reason,
      source: input.source,
      signal: input.signal,
    });
  }

  /**
   * Non-blocking record of a Permission Denied event (e.g. from L2 Bash `EACCES`)
   * so the directory appears in the Access Panel's Permission Denied Queue immediately.
   */
  recordDeniedHostAccess(input: {
    hostPath: string;
    access: HostAccessKind;
    reason: string;
    source: HostAccessRequestSource;
    policy?: SandboxExecutionPolicy;
    sessionId?: string;
  }): void {
    if (this.disposed) return;
    const policy = this.resolveExecutionPolicy(input.policy);
    const sessionId = input.sessionId ?? this.sessionKeyOf(policy);
    const canonicalWs = this.canonicalizeHostPath(policy.workspaceRoot);
    const canonicalReq = this.canonicalizeHostPath(input.hostPath);
    if (isSubpathOrEqual(toPosixHostPath(canonicalReq), toPosixHostPath(canonicalWs))) {
      return;
    }
    this.accessGrants.enqueueDenied({
      sessionId,
      hostPath: input.hostPath,
      access: input.access,
      reason: input.reason,
      source: input.source,
    });
  }

  /** List non-grant base accessible mounts for display in the Access Panel. */
  listAccessibleMounts(sessionId?: string): AccessibleMountInfo[] {
    const out: AccessibleMountInfo[] = [];
    const seen = new Set<string>();
    const activeCells = this.listCells();
    const matchedCell =
      (sessionId
        ? activeCells.find(({ cell }) => this.getSessionKeyForCell(cell) === sessionId)?.cell
        : undefined) ?? activeCells[0]?.cell;

    const policy = this.resolvePolicyForSession(sessionId);
    const grantedDirs = new Set(
      this.accessGrants.listGrants(sessionId).map((g) => toPosixHostPath(g.grantDir))
    );

    if (matchedCell) {
      for (const entry of matchedCell.layout.list()) {
        if (
          entry.kind === 'extra-host' &&
          entry.hostDir &&
          grantedDirs.has(toPosixHostPath(entry.hostDir))
        ) {
          // Shown as an interactive session grant row instead of a static mount
          continue;
        }
        const key = `${entry.kind}:${entry.hostDir ?? entry.canonicalGuestPath}`;
        if (seen.has(key)) continue;
        seen.add(key);

        let access: 'rw' | 'ro' | 'list';
        if (policy.mode === 'danger-full-access') {
          access = 'rw';
        } else if (entry.kind === 'host-root') {
          access = 'list';
        } else if (policy.mode === 'read-only') {
          access = 'ro';
        } else if (entry.kind === 'workspace' || entry.kind === 'tmp') {
          access = 'rw';
        } else if (entry.kind === 'dsh-home') {
          access = this.config.dshHomeMode === 'cow' ? 'rw' : 'ro';
        } else {
          access = this.isConfiguredCowExtraMount(entry.hostDir) ? 'rw' : 'ro';
        }
        out.push({
          kind: entry.kind,
          hostDir: entry.hostDir,
          guestPath: entry.canonicalGuestPath,
          access,
          editable: false,
        });
      }
      return out;
    }

    // Fallback before first cell is lazily materialized
    out.push({
      kind: 'workspace',
      hostDir: this.canonicalizeHostPath(policy.workspaceRoot),
      guestPath: joinPath(this.config.agentHome, 'workspace'),
      access: policy.mode === 'read-only' ? 'ro' : 'rw',
      editable: false,
    });
    if (this.config.mountDshHome) {
      const dshHome = resolveDshHome(this.config.dshHome);
      if (fs.existsSync(dshHome)) {
        out.push({
          kind: 'dsh-home',
          hostDir: this.canonicalizeHostPath(dshHome),
          guestPath: joinPath(this.config.agentHome, '.dsh'),
          access:
            policy.mode === 'danger-full-access'
              ? 'rw'
              : policy.mode === 'read-only'
                ? 'ro'
                : this.config.dshHomeMode === 'cow'
                  ? 'rw'
                  : 'ro',
          editable: false,
        });
      }
    }
    out.push({
      kind: 'tmp',
      guestPath: this.config.tmpPath,
      access: policy.mode === 'read-only' ? 'ro' : 'rw',
      editable: false,
    });
    if (this.config.browseHostRoot) {
      out.push({
        kind: 'host-root',
        guestPath: this.config.hostPrefix,
        access: policy.mode === 'danger-full-access' ? 'rw' : 'list',
        editable: false,
      });
    }
    return out;
  }

  /**
   * Handle authenticated owner RPC requests for `/nanocell-access` (list / decide / set-grant / revoke).
   */
  async handleAccessRpc(
    method: string,
    payload: unknown,
    peer?: RpcPeerLike
  ): Promise<AccessRpcResult> {
    if (peer?.principal?.kind !== undefined && peer.principal.kind !== 'owner') {
      return {
        ok: false,
        error: {
          code: 'nanocell/forbidden',
          message: 'Host access approval actions require owner access.',
          details: {},
        },
      };
    }

    if (method === NANOCELL_ACCESS_LIST) {
      const params = (payload ?? {}) as AccessListParams;
      const policy = this.resolvePolicyForSession(params.sessionId);
      return {
        ok: true,
        value: {
          ...this.accessGrants.snapshot(params.sessionId),
          mounts: this.listAccessibleMounts(params.sessionId),
          mode: policy.mode,
        },
      };
    }

    if (method === NANOCELL_ACCESS_SET_GRANT) {
      const params = payload as Partial<AccessSetGrantParams> | undefined;
      if (
        !params ||
        typeof params.sessionId !== 'string' ||
        typeof params.grantDir !== 'string' ||
        !isHostAccessKind(params.access)
      ) {
        return {
          ok: false,
          error: {
            code: 'nanocell/invalid-params',
            message:
              'set-grant requires { sessionId: string, grantDir: string, access: "read" | "write" }',
            details: {},
          },
        };
      }
      if (this.accessGrants.isHardDenied(params.grantDir)) {
        return {
          ok: false,
          error: {
            code: 'nanocell/hard-denied',
            message: `Path '${params.grantDir}' is hard-denied by sandbox policy`,
            details: {},
          },
        };
      }
      const grant = this.accessGrants.setGrant(params.sessionId, params.grantDir, params.access);
      return {
        ok: true,
        value: { grant },
      };
    }

    if (method === NANOCELL_ACCESS_DECIDE) {
      const params = payload as Partial<AccessDecideParams> | undefined;
      if (
        !params ||
        typeof params.requestId !== 'string' ||
        !isHostAccessDecision(params.decision)
      ) {
        return {
          ok: false,
          error: {
            code: 'nanocell/invalid-params',
            message: 'decide requires { requestId: string, decision: "allow-read" | "allow-write" | "deny" }',
            details: {},
          },
        };
      }
      const res = this.accessGrants.decide(params.requestId, params.decision);
      if (!res.ok) {
        return {
          ok: false,
          error: {
            code: 'nanocell/not-found',
            message: `No pending host access request '${params.requestId}'`,
            details: {},
          },
        };
      }
      return {
        ok: true,
        value: {
          request: res.request,
          grant: res.grant,
        },
      };
    }

    if (method === NANOCELL_ACCESS_REVOKE) {
      const params = payload as Partial<AccessRevokeParams> | undefined;
      if (
        !params ||
        typeof params.sessionId !== 'string' ||
        typeof params.grantDir !== 'string'
      ) {
        return {
          ok: false,
          error: {
            code: 'nanocell/invalid-params',
            message: 'revoke requires { sessionId: string, grantDir: string }',
            details: {},
          },
        };
      }
      const revoked = this.accessGrants.revoke(params.sessionId, params.grantDir);
      return {
        ok: true,
        value: { revoked },
      };
    }

    return {
      ok: false,
      error: {
        code: 'nanocell/unknown-method',
        message: `Unknown access RPC method '${method}'`,
        details: {},
      },
    };
  }

  /**
   * Build the mirrored `PolicyVfsOptions` for a cell and DSH {@link SandboxExecutionPolicy},
   * combining the 3-layer + `/tmp` mounts, browse-only `/host` (`'list'`), and active session grants.
   */
  buildPolicyForCell(
    cell: HarnessCell,
    policy: SandboxExecutionPolicy,
    onAudit?: AuditSink
  ): PolicyVfsOptions {
    this.assertActive();
    if (policy.mode === 'danger-full-access') {
      // Upgrade ro mounts (`.dsh`, `/host` root, static extra mounts) to lazy CoW so
      // full-access mode permits host RW and `.dsh` RW without EROFS.
      cell.ensureWritableForFullAccess();
    }

    const mountAccess = new Map<string, MountAccessLevel>();
    const sessionKey = this.sessionKeyOf(policy);
    const activeGrants = this.accessGrants.listGrants(sessionKey);

    // Ensure any additional writable roots exist on host before granting rw
    const extraWritableGuests = new Set<string>();
    if (policy.mode === 'workspace-write' && policy.additionalWritableRoots) {
      for (const extraRoot of policy.additionalWritableRoots) {
        if (fs.existsSync(extraRoot) && fs.statSync(extraRoot).isDirectory()) {
          const entry = cell.ensureHostMount(extraRoot, 'cow');
          extraWritableGuests.add(entry.canonicalGuestPath);
        }
      }
    }

    // Track session-granted write directories so their CoW extra mounts receive `'rw'`
    const grantedWriteHostDirs = new Set<string>();
    for (const grant of activeGrants) {
      if (grant.access === 'write') {
        grantedWriteHostDirs.add(toPosixHostPath(grant.grantDir));
      }
    }

    for (const entry of cell.layout.list()) {
      mountAccess.set(
        entry.canonicalGuestPath,
        this.resolveMountAccess(entry, policy.mode, extraWritableGuests, grantedWriteHostDirs)
      );
    }

    // Apply session grants & hard-deny rules when not in danger-full-access mode
    const extraRules: Array<{ prefix: string; access: MountAccessLevel }> = [
      // Virtual CLI catalog is always readable and never writable in any sandbox mode
      { prefix: '/usr/bin', access: 'ro' },
    ];
    if (policy.mode !== 'danger-full-access') {
      for (const grant of activeGrants) {
        const grantedLevel: MountAccessLevel =
          grant.access === 'write' && policy.mode !== 'read-only' ? 'rw' : 'ro';
        for (const posixDir of this.expandHostPathVariants(grant.grantDir)) {
          extraRules.push({
            prefix: joinPath(cell.layout.hostPrefix, posixDir),
            access: grantedLevel,
          });
          extraRules.push({
            prefix: posixDir,
            access: grantedLevel,
          });
        }
      }

      // Ensure hard-denied host paths stay `'deny'` even if an ancestor directory is granted
      for (const denyPath of this.config.hardDenyHostPaths) {
        for (const posixDeny of this.expandHostPathVariants(denyPath)) {
          extraRules.push({ prefix: joinPath(cell.layout.hostPrefix, posixDeny), access: 'deny' });
          extraRules.push({ prefix: posixDeny, access: 'deny' });
        }
      }
    }

    return buildMirroredPolicy(cell.layout, {
      defaultAccess: policy.mode === 'danger-full-access' ? 'rw' : 'ro',
      mountAccess,
      extraRules,
      skipDenySubpaths: policy.mode === 'danger-full-access',
      onAudit,
    });
  }

  /**
   * Pure (zero-I/O) check for the effective `MountAccessLevel` of `guestPath` under `policy`.
   */
  resolvePathAccess(
    cell: HarnessCell,
    policy: SandboxExecutionPolicy,
    guestPath: string
  ): MountAccessLevel {
    const vfsPolicy = this.buildPolicyForCell(cell, policy);
    return resolvePolicyAccess(vfsPolicy, guestPath);
  }

  /**
   * Pure (zero-I/O) check for whether `guestPath` is writable under `policy` in `cell`.
   */
  canWritePath(cell: HarnessCell, policy: SandboxExecutionPolicy, guestPath: string): boolean {
    if (policy.mode === 'read-only') return false;
    return this.resolvePathAccess(cell, policy, guestPath) === 'rw';
  }

  /**
   * Build a zero-copy `NanocellPolicyView` enforcing the exact DSH {@link SandboxExecutionPolicy}
   * across every mount's canonical path AND all symlink mirror aliases.
   */
  viewForPolicy(
    cell: HarnessCell,
    policy: SandboxExecutionPolicy,
    onAudit?: AuditSink
  ): NanocellPolicyView {
    const vfsPolicy = this.buildPolicyForCell(cell, policy, onAudit);
    return cell.cell.withPolicy(vfsPolicy);
  }

  /**
   * Dynamically mount an extra host directory into a cell, returning a Cordis-style
   * disposer that unmounts it and removes its symlink mirrors.
   */
  mountExtraHostDir(
    cell: HarnessCell,
    hostDir: string,
    mode: HostMountMode = 'ro',
    opts?: { guestPath?: string; denySubpaths?: readonly string[] }
  ): { entry: ManagedMountEntry; dispose: () => void } {
    this.assertActive();
    return cell.layout.mountHostLayer({
      kind: 'extra-host',
      hostDir,
      mode,
      canonicalGuestPath: opts?.guestPath,
      denySubpaths: opts?.denySubpaths,
      mirrorSymlinks: this.config.mirrorSymlinks,
    });
  }

  /** Track a running shell execution so plugin teardown stops and awaits it cleanly. */
  trackExecution(exec: TrackedExecution): () => void {
    this.activeExecutions.add(exec);
    return () => {
      this.activeExecutions.delete(exec);
    };
  }

  /** Kill all active executions, revoke/cancel access requests, unmount every layer, and close every cell. */
  async dispose(): Promise<void> {
    if (this.disposed) return;
    this.disposed = true;

    for (const disposeRoot of this.writableRootDisposers.values()) {
      try {
        disposeRoot();
      } catch {
        // ignore
      }
    }
    this.writableRootDisposers.clear();

    this.accessGrants.dispose();

    const running = Array.from(this.activeExecutions);
    this.activeExecutions.clear();
    for (const exec of running) {
      try {
        exec.kill();
      } catch {
        // ignore
      }
    }
    if (running.length > 0) {
      await Promise.allSettled(running.map((exec) => exec.done));
    }

    this.cellsById.clear();
    await this.manager.disposeAll();
  }

  private syncDshWritableRoot(sessionId: string, grantDir: string, writable: boolean): void {
    const key = `${sessionId}:${grantDir}`;
    if (!writable) {
      const prev = this.writableRootDisposers.get(key);
      if (prev) {
        this.writableRootDisposers.delete(key);
        try {
          prev();
        } catch {
          // ignore
        }
      }
      return;
    }
    if (this.writableRootDisposers.has(key)) return;
    if (!sessionId || sessionId === DEFAULT_SESSION_KEY) return;
    const policySvc = this.sandboxPolicyService;
    const sessions = this.ctx.get('sessions') as SessionsLike | undefined;
    const session = sessions?.get?.(sessionId);
    if (!policySvc || typeof policySvc.registerWritableRoot !== 'function' || !session) {
      return;
    }
    try {
      const disposeRoot = policySvc.registerWritableRoot(session as never, grantDir);
      if (typeof disposeRoot === 'function') {
        this.writableRootDisposers.set(key, disposeRoot);
      }
    } catch {
      // ignore if DSH rejects non-physical or already-disposed session root
    }
  }

  private applyGrantToActiveCells(grant: HostAccessGrant): void {
    if (grant.access !== 'write') {
      // Downgrading RW -> RO unmounts any dynamic CoW overlay and removes DSH writable root
      this.revokeGrantFromActiveCells(grant.sessionId, grant.grantDir);
      return;
    }
    if (!fs.existsSync(grant.grantDir) || !fs.statSync(grant.grantDir).isDirectory()) return;

    // Register folder with DSH's `ctx.sandboxPolicy` so built-in file tools skip per-file approval
    this.syncDshWritableRoot(grant.sessionId, grant.grantDir, true);

    for (const { cell } of this.listCells()) {
      const cellSid = this.getSessionKeyForCell(cell);
      if (cellSid !== grant.sessionId && grant.sessionId !== DEFAULT_SESSION_KEY) {
        continue;
      }
      try {
        cell.ensureHostMount(grant.grantDir, 'cow');
      } catch {
        // ignore mount failures on disposed cells
      }
    }
  }

  private revokeGrantFromActiveCells(sessionId: string, grantDir: string): void {
    this.syncDshWritableRoot(sessionId, grantDir, false);
    for (const { cell } of this.listCells()) {
      const cellSid = this.getSessionKeyForCell(cell);
      if (cellSid !== sessionId && sessionId !== DEFAULT_SESSION_KEY) {
        continue;
      }
      try {
        cell.unmountExtraHostDir(grantDir);
      } catch {
        // ignore
      }
    }
  }

  private isConfiguredCowExtraMount(hostDir?: string): boolean {
    if (!hostDir) return false;
    const target = toPosixHostPath(this.canonicalizeHostPath(hostDir));
    return this.config.extraMounts.some(
      (m) => m.mode === 'cow' && toPosixHostPath(this.canonicalizeHostPath(m.hostDir)) === target
    );
  }

  private resolveMountAccess(
    entry: ManagedMountEntry,
    mode: SandboxMode,
    extraWritableGuests: ReadonlySet<string>,
    grantedWriteHostDirs: ReadonlySet<string>
  ): MountAccessLevel {
    if (mode === 'danger-full-access') {
      // Full Access: workspace RW, host RW, `.dsh` RW, `/tmp` RW
      return 'rw';
    }
    if (entry.kind === 'host-root') {
      // Under read-only & workspace-write, host root stays browse-only (`'list'`)
      return 'list';
    }
    if (mode === 'read-only') {
      // Read Only: workspace RO, `.dsh` RO, extra mounts RO, `/tmp` RO
      return 'ro';
    }
    // `workspace-write`:
    // - Layer 2 (`~/workspace`) and `/tmp` are writable (exempt from approval)
    // - Additional explicitly granted writable roots and session write grants are writable
    // - Layer 1 (`~/.dsh`) honors `config.dshHomeMode` (default `'ro'`, even if upgraded to CoW in a prior full-access turn)
    // - Static extra mounts stay read-only unless explicitly configured `'cow'` or granted
    switch (entry.kind) {
      case 'workspace':
      case 'tmp':
        return 'rw';
      case 'dsh-home':
        return this.config.dshHomeMode === 'cow' ? 'rw' : 'ro';
      case 'extra-host': {
        const hostPosix = entry.hostDir ? toPosixHostPath(entry.hostDir) : undefined;
        const isSessionWritable =
          hostPosix !== undefined &&
          Array.from(grantedWriteHostDirs).some((g) => isSubpathOrEqual(hostPosix, g));
        return (extraWritableGuests.has(entry.canonicalGuestPath) ||
          isSessionWritable ||
          this.isConfiguredCowExtraMount(entry.hostDir)) &&
          entry.mountMode === 'cow'
          ? 'rw'
          : 'ro';
      }
    }
  }

  private ensureCellId(cell: HarnessCell): string {
    let id = this.idsByCell.get(cell);
    if (!id) {
      id = `nc-${this.nextCellId++}`;
      this.idsByCell.set(cell, id);
      this.cellsById.set(id, cell);
    }
    return id;
  }

  private canonicalizeHostPath(rawPath: string): string {
    const resolved = path.resolve(rawPath);
    try {
      return fs.realpathSync(resolved);
    } catch {
      return resolved;
    }
  }

  private expandHostPathVariants(rawPath: string): string[] {
    const out = new Set<string>();
    const lexical = path.resolve(rawPath);
    const canonical = this.canonicalizeHostPath(lexical);
    out.add(toPosixHostPath(lexical));
    out.add(toPosixHostPath(canonical));
    // On macOS, `/var`, `/tmp`, `/etc` are symlinks to `/private/...`; mirror stripped alias if it resolves identically
    const canonPosix = toPosixHostPath(canonical);
    if (canonPosix.startsWith('/private/')) {
      const stripped = canonPosix.slice('/private'.length);
      try {
        if (fs.existsSync(stripped) && toPosixHostPath(fs.realpathSync(stripped)) === canonPosix) {
          out.add(stripped);
        }
      } catch {
        // ignore
      }
    }
    return Array.from(out);
  }

  private assertActive(): void {
    if (this.disposed) {
      throw new Error('NanocellService has been disposed');
    }
  }
}
