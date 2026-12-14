import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { isSubpathOrEqual, toPosixHostPath } from './mount-layout.js';

export type HostAccessKind = 'read' | 'write';
export type HostAccessDecision = 'allow-read' | 'allow-write' | 'deny';
export type HostAccessRequestStatus = 'pending' | 'approved' | 'denied' | 'cancelled';
export type HostAccessRequestSource = 'fs' | 'shell' | 'tool';

export interface HostAccessRequest {
  readonly id: string;
  readonly sessionId: string;
  /** Canonicalized host path that triggered the request. */
  readonly requestedPath: string;
  /** Auto-promoted directory receiving the session grant. */
  readonly grantDir: string;
  /** Minimum permission requested (`'read'` or `'write'`). */
  readonly access: HostAccessKind;
  /** Human-readable justification shown in the approval panel. */
  readonly reason: string;
  /** Origin subsystem (`'fs' | 'shell' | 'tool'`). */
  readonly source: HostAccessRequestSource;
  readonly createdAt: number;
  status: HostAccessRequestStatus;
  decidedAt?: number;
  grantedAccess?: HostAccessKind;
}

export interface HostAccessGrant {
  readonly sessionId: string;
  readonly grantDir: string;
  readonly access: HostAccessKind;
  readonly grantedAt: number;
}

export interface AccessGrantSnapshot {
  pending: HostAccessRequest[];
  history: HostAccessRequest[];
  grants: HostAccessGrant[];
}

export interface RequestHostAccessInput {
  sessionId: string;
  /** Absolute host path (file or directory). */
  hostPath: string;
  access: HostAccessKind;
  reason: string;
  source: HostAccessRequestSource;
  signal?: AbortSignal;
}

export interface RequestHostAccessResult {
  granted: boolean;
  grantedAccess?: HostAccessKind;
  grantDir: string;
  request?: HostAccessRequest;
}

export type AccessChangeListener = (snapshot: AccessGrantSnapshot) => void;

export type AccessRequestHandler = (
  request: HostAccessRequest
) => HostAccessDecision | undefined | Promise<HostAccessDecision | undefined>;

export interface AccessGrantStoreOptions {
  /** Maximum history entries retained in memory. Default: `200`. */
  maxHistory?: number;
  /** Optional host path prefixes that can NEVER be granted (hard deny). */
  hardDenyPaths?: readonly string[];
  /**
   * Optional programmatic/fallback decision handler (e.g. `ctx.approval` or headless test hook).
   * If it returns a {@link HostAccessDecision}, the request settles immediately; if it returns
   * `undefined`, the request remains pending for interactive UI panel approval via `decide()`.
   */
  onRequest?: AccessRequestHandler;
  /** Callback invoked when a grant is added or upgraded (e.g. to mount a CoW overlay). */
  onGrantChanged?: (grant: HostAccessGrant) => void;
  /** Callback invoked when a grant is revoked (e.g. to unmount a CoW overlay). */
  onGrantRevoked?: (sessionId: string, grantDir: string) => void;
}

function canonicalizeDeepestHostPath(absPath: string): string {
  let cursor = path.resolve(absPath);
  const tail: string[] = [];
  while (true) {
    try {
      const real = fs.realpathSync(cursor);
      return tail.length > 0 ? path.join(real, ...tail.reverse()) : real;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) return path.resolve(absPath);
      tail.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

/**
 * Normalize a requested host path into the directory that will receive the session grant:
 * - If `hostPath` exists and is a directory, returns its canonical path.
 * - If `hostPath` is a file (or does not yet exist), automatically promotes to its parent directory.
 */
export function promoteToGrantDirectory(rawHostPath: string): {
  requestedPath: string;
  grantDir: string;
} {
  const requestedPath = canonicalizeDeepestHostPath(rawHostPath);
  try {
    const st = fs.statSync(requestedPath);
    if (st.isDirectory()) {
      return { requestedPath, grantDir: requestedPath };
    }
  } catch {
    // Missing path (e.g. creating a new file) -> promote to parent directory
  }
  const parent = path.dirname(requestedPath);
  return {
    requestedPath,
    grantDir: canonicalizeDeepestHostPath(parent),
  };
}

interface PendingEntry {
  request: HostAccessRequest;
  promise: Promise<RequestHostAccessResult>;
  resolve: (result: RequestHostAccessResult) => void;
}

/**
 * Session-scoped host access grant & pending-approval state machine.
 *
 * - Automatically promotes file requests to their parent directory.
 * - Grants are scoped to a `sessionId` (`read` or `write`, where `write` implies `read`).
 * - Deduplicates concurrent identical pending requests.
 * - Notifies subscribers in real time so UI panels (e.g. DSH right-sidebar panel) stay live.
 */
export class AccessGrantStore {
  private readonly maxHistory: number;
  private readonly hardDenyPosix: string[];
  private readonly onRequest?: AccessRequestHandler;
  private readonly onGrantChanged?: (grant: HostAccessGrant) => void;
  private readonly onGrantRevoked?: (sessionId: string, grantDir: string) => void;

  private readonly grantsBySession = new Map<string, Map<string, HostAccessGrant>>();
  private readonly pendingById = new Map<string, PendingEntry>();
  private readonly history: HostAccessRequest[] = [];
  private readonly listeners = new Set<AccessChangeListener>();
  private disposed = false;

  constructor(opts: AccessGrantStoreOptions = {}) {
    this.maxHistory = opts.maxHistory ?? 200;
    this.hardDenyPosix = (opts.hardDenyPaths ?? []).map((p) =>
      toPosixHostPath(canonicalizeDeepestHostPath(p))
    );
    this.onRequest = opts.onRequest;
    this.onGrantChanged = opts.onGrantChanged;
    this.onGrantRevoked = opts.onGrantRevoked;
  }

  isHardDenied(hostPath: string): boolean {
    if (this.hardDenyPosix.length === 0) return false;
    const candidate = toPosixHostPath(canonicalizeDeepestHostPath(hostPath));
    return this.hardDenyPosix.some((deny) => isSubpathOrEqual(candidate, deny));
  }

  /**
   * Look up the strongest grant covering `hostPath` in `sessionId`.
   */
  getGrant(sessionId: string, hostPath: string): HostAccessGrant | undefined {
    const sessionGrants = this.grantsBySession.get(sessionId);
    if (!sessionGrants || sessionGrants.size === 0) return undefined;

    const candidatePosix = toPosixHostPath(canonicalizeDeepestHostPath(hostPath));
    let best: HostAccessGrant | undefined;
    let bestLen = -1;

    for (const grant of sessionGrants.values()) {
      const grantPosix = toPosixHostPath(grant.grantDir);
      if (isSubpathOrEqual(candidatePosix, grantPosix)) {
        // Prefer 'write' over 'read' if multiple ancestors cover it; tie-break by longest prefix
        if (
          !best ||
          (grant.access === 'write' && best.access !== 'write') ||
          (grant.access === best.access && grantPosix.length > bestLen)
        ) {
          best = grant;
          bestLen = grantPosix.length;
        }
      }
    }
    return best;
  }

  hasAccess(sessionId: string, hostPath: string, required: HostAccessKind): boolean {
    if (this.isHardDenied(hostPath)) return false;
    const grant = this.getGrant(sessionId, hostPath);
    if (!grant) return false;
    if (required === 'read') return true;
    return grant.access === 'write';
  }

  /** List all active grants for a session (or across all sessions when omitted). */
  listGrants(sessionId?: string): HostAccessGrant[] {
    const out: HostAccessGrant[] = [];
    if (sessionId !== undefined) {
      const m = this.grantsBySession.get(sessionId);
      if (m) out.push(...m.values());
    } else {
      for (const m of this.grantsBySession.values()) {
        out.push(...m.values());
      }
    }
    return out.sort((a, b) => a.grantDir.localeCompare(b.grantDir));
  }

  /** Return a full serializable snapshot for UI panels and RPC endpoints. */
  snapshot(sessionId?: string): AccessGrantSnapshot {
    const filter = (sid: string) => sessionId === undefined || sid === sessionId;
    return {
      pending: Array.from(this.pendingById.values())
        .map((e) => ({ ...e.request }))
        .filter((r) => filter(r.sessionId)),
      history: this.history
        .filter((r) => filter(r.sessionId))
        .map((r) => ({ ...r })),
      grants: this.listGrants(sessionId).map((g) => ({ ...g })),
    };
  }

  /** Programmatically grant (or upgrade) session access to `grantDir`. */
  grant(sessionId: string, rawDir: string, access: HostAccessKind): HostAccessGrant {
    const { grantDir } = promoteToGrantDirectory(rawDir);
    const existing = this.grantsBySession.get(sessionId)?.get(grantDir);
    const effectiveAccess: HostAccessKind =
      existing?.access === 'write' || access === 'write' ? 'write' : 'read';
    return this.setGrant(sessionId, grantDir, effectiveAccess);
  }

  /**
   * Explicitly set session access for `grantDir` to `'read'` or `'write'`
   * (supports both upgrading RO -> RW and downgrading RW -> RO).
   */
  setGrant(sessionId: string, rawDir: string, access: HostAccessKind): HostAccessGrant {
    const { grantDir } = promoteToGrantDirectory(rawDir);
    let sessionMap = this.grantsBySession.get(sessionId);
    if (!sessionMap) {
      sessionMap = new Map();
      this.grantsBySession.set(sessionId, sessionMap);
    }

    const record: HostAccessGrant = {
      sessionId,
      grantDir,
      access,
      grantedAt: Date.now(),
    };
    sessionMap.set(grantDir, record);
    this.onGrantChanged?.(record);
    this.emitChange();
    return record;
  }

  /**
   * Non-blocking enqueue for a Permission Denied event (e.g. from L2 Bash `EACCES`).
   * Appears in the pending approval queue so the user can approve RO/RW or dismiss
   * without blocking an already-finished command. Deduplicates per `(sessionId, grantDir)`.
   */
  enqueueDenied(input: Omit<RequestHostAccessInput, 'signal'>): HostAccessRequest | undefined {
    if (this.disposed) return undefined;
    const { requestedPath, grantDir } = promoteToGrantDirectory(input.hostPath);
    if (this.isHardDenied(requestedPath)) return undefined;
    if (this.hasAccess(input.sessionId, requestedPath, input.access)) return undefined;

    for (const entry of this.pendingById.values()) {
      if (
        entry.request.sessionId === input.sessionId &&
        entry.request.grantDir === grantDir
      ) {
        if (input.access === 'write' && entry.request.access === 'read') {
          (entry.request as { access: HostAccessKind }).access = 'write';
          this.emitChange();
        }
        return entry.request;
      }
    }

    const request: HostAccessRequest = {
      id: `har_${crypto.randomBytes(6).toString('hex')}`,
      sessionId: input.sessionId,
      requestedPath,
      grantDir,
      access: input.access,
      reason: input.reason.trim() || `Permission denied (${input.access}) on ${requestedPath}`,
      source: input.source,
      createdAt: Date.now(),
      status: 'pending',
    };

    let resolveFn!: (result: RequestHostAccessResult) => void;
    const promise = new Promise<RequestHostAccessResult>((resolve) => {
      resolveFn = resolve;
    });

    const pendingEntry: PendingEntry = {
      request,
      promise,
      resolve: resolveFn,
    };
    this.pendingById.set(request.id, pendingEntry);
    this.emitChange();
    return request;
  }

  /** Revoke an active session grant on `grantDir`. */
  revoke(sessionId: string, rawDir: string): boolean {
    const { grantDir } = promoteToGrantDirectory(rawDir);
    const sessionMap = this.grantsBySession.get(sessionId);
    if (!sessionMap) return false;
    const removed = sessionMap.delete(grantDir);
    if (!removed) return false;
    if (sessionMap.size === 0) {
      this.grantsBySession.delete(sessionId);
    }
    this.onGrantRevoked?.(sessionId, grantDir);
    this.emitChange();
    return true;
  }

  /**
   * Request host access for a path. Auto-promotes file paths to their parent directory.
   * Immediately returns granted if the session already holds sufficient permission;
   * otherwise publishes a pending request and waits for `decide()` or `onRequest`.
   */
  async requestAccess(input: RequestHostAccessInput): Promise<RequestHostAccessResult> {
    if (this.disposed) {
      return { granted: false, grantDir: path.resolve(input.hostPath) };
    }

    const { requestedPath, grantDir } = promoteToGrantDirectory(input.hostPath);

    if (this.isHardDenied(requestedPath)) {
      return { granted: false, grantDir };
    }

    if (this.hasAccess(input.sessionId, requestedPath, input.access)) {
      const existing = this.getGrant(input.sessionId, requestedPath)!;
      return {
        granted: true,
        grantedAccess: existing.access,
        grantDir: existing.grantDir,
      };
    }

    if (input.signal?.aborted) {
      return { granted: false, grantDir };
    }

    // Deduplicate pending requests per (sessionId, grantDir); upgrade read -> write in place
    for (const entry of this.pendingById.values()) {
      if (
        entry.request.sessionId === input.sessionId &&
        entry.request.grantDir === grantDir
      ) {
        let changed = false;
        if (input.access === 'write' && entry.request.access === 'read') {
          (entry.request as { access: HostAccessKind }).access = 'write';
          changed = true;
        }
        if (input.source === 'tool' && entry.request.source !== 'tool') {
          (entry.request as { source: HostAccessRequestSource }).source = 'tool';
          if (input.reason.trim()) {
            (entry.request as { reason: string }).reason = input.reason.trim();
          }
          changed = true;
        }
        if (changed) {
          this.emitChange();
        }
        return entry.promise;
      }
    }

    const request: HostAccessRequest = {
      id: `har_${crypto.randomBytes(6).toString('hex')}`,
      sessionId: input.sessionId,
      requestedPath,
      grantDir,
      access: input.access,
      reason: input.reason.trim() || `Request ${input.access} access to ${grantDir}`,
      source: input.source,
      createdAt: Date.now(),
      status: 'pending',
    };

    let resolveFn!: (result: RequestHostAccessResult) => void;
    const promise = new Promise<RequestHostAccessResult>((resolve) => {
      resolveFn = resolve;
    });

    const pendingEntry: PendingEntry = {
      request,
      promise,
      resolve: resolveFn,
    };
    this.pendingById.set(request.id, pendingEntry);

    const onAbort = () => {
      this.cancelRequest(request.id);
    };
    input.signal?.addEventListener('abort', onAbort, { once: true });

    this.emitChange();

    if (this.onRequest) {
      Promise.resolve()
        .then(() => this.onRequest!(request))
        .then((decision) => {
          if (decision !== undefined && this.pendingById.has(request.id)) {
            this.decide(request.id, decision);
          }
        })
        .catch(() => {
          if (this.pendingById.has(request.id)) {
            this.decide(request.id, 'deny');
          }
        });
    }

    try {
      return await promise;
    } finally {
      input.signal?.removeEventListener('abort', onAbort);
    }
  }

  /**
   * Apply a human decision (`'allow-read' | 'allow-write' | 'deny'`) to a pending request.
   */
  decide(
    requestId: string,
    decision: HostAccessDecision
  ): { ok: boolean; request?: HostAccessRequest; grant?: HostAccessGrant } {
    const entry = this.pendingById.get(requestId);
    if (!entry) {
      return { ok: false };
    }
    this.pendingById.delete(requestId);

    const now = Date.now();
    entry.request.decidedAt = now;

    if (decision === 'deny') {
      entry.request.status = 'denied';
      this.recordHistory(entry.request);
      this.emitChange();
      entry.resolve({
        granted: false,
        grantDir: entry.request.grantDir,
        request: { ...entry.request },
      });
      return { ok: true, request: { ...entry.request } };
    }

    const grantedAccess: HostAccessKind = decision === 'allow-write' ? 'write' : 'read';
    const satisfiesRequested =
      entry.request.access === 'read' || grantedAccess === 'write';

    const grant = this.grant(entry.request.sessionId, entry.request.grantDir, grantedAccess);
    entry.request.status = satisfiesRequested ? 'approved' : 'denied';
    entry.request.grantedAccess = grantedAccess;
    this.recordHistory(entry.request);
    this.emitChange();

    entry.resolve({
      granted: satisfiesRequested,
      grantedAccess,
      grantDir: grant.grantDir,
      request: { ...entry.request },
    });
    return { ok: true, request: { ...entry.request }, grant };
  }

  cancelRequest(requestId: string): boolean {
    const entry = this.pendingById.get(requestId);
    if (!entry) return false;
    this.pendingById.delete(requestId);
    entry.request.status = 'cancelled';
    entry.request.decidedAt = Date.now();
    this.recordHistory(entry.request);
    this.emitChange();
    entry.resolve({
      granted: false,
      grantDir: entry.request.grantDir,
      request: { ...entry.request },
    });
    return true;
  }

  subscribe(listener: AccessChangeListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  clearSession(sessionId: string): void {
    for (const [id, entry] of this.pendingById.entries()) {
      if (entry.request.sessionId === sessionId) {
        this.cancelRequest(id);
      }
    }
    const grants = this.grantsBySession.get(sessionId);
    if (grants) {
      const dirs = Array.from(grants.keys());
      this.grantsBySession.delete(sessionId);
      for (const dir of dirs) {
        this.onGrantRevoked?.(sessionId, dir);
      }
      this.emitChange();
    }
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    for (const id of Array.from(this.pendingById.keys())) {
      this.cancelRequest(id);
    }
    for (const [sid, grants] of this.grantsBySession.entries()) {
      for (const dir of grants.keys()) {
        this.onGrantRevoked?.(sid, dir);
      }
    }
    this.grantsBySession.clear();
    this.listeners.clear();
  }

  private recordHistory(req: HostAccessRequest): void {
    this.history.unshift({ ...req });
    if (this.history.length > this.maxHistory) {
      this.history.length = this.maxHistory;
    }
  }

  private emitChange(): void {
    if (this.listeners.size === 0) return;
    const snap = this.snapshot();
    for (const listener of this.listeners) {
      try {
        listener(snap);
      } catch {
        // isolate subscriber errors
      }
    }
  }
}
