import type {
  AccessGrantSnapshot,
  HostAccessDecision,
  HostAccessKind,
} from '@nanocell/harness-runtime';
import {
  NANOCELL_ACCESS_CHANNEL,
  NANOCELL_ACCESS_DECIDE,
  NANOCELL_ACCESS_LIST,
  NANOCELL_ACCESS_LIST_DIRS,
  NANOCELL_ACCESS_REVOKE,
  NANOCELL_ACCESS_SET_GRANT,
  type AccessDecideResponse,
  type AccessListDirsResponse,
  type AccessListResponse,
  type AccessRevokeResponse,
  type AccessSandboxMode,
  type AccessSetGrantResponse,
  type AccessibleMountInfo,
  type HostSubdirEntry,
} from '../protocol.js';
import { normalizePathSlashes } from './folder-tree.js';

export interface ClientRpcConnection {
  readonly state: {
    getSnapshot(): string;
    subscribe(listener: () => void): () => void;
  };
  readonly rpc: {
    call<T = unknown>(
      channel: string,
      method: string,
      payload?: unknown,
      signal?: AbortSignal
    ): Promise<T>;
  };
}

export interface SubdirBrowseState {
  readonly status: 'loading' | 'ready' | 'error';
  readonly entries: readonly HostSubdirEntry[];
  readonly truncated: boolean;
  readonly error?: string;
  readonly includeHidden?: boolean;
}

export interface AccessClientState {
  readonly snapshot: AccessGrantSnapshot;
  readonly mounts: readonly AccessibleMountInfo[];
  readonly mode: AccessSandboxMode | undefined;
  /** Lazily loaded host subdirectories keyed by normalized host directory path. */
  readonly subdirs: Readonly<Record<string, SubdirBrowseState>>;
  readonly loading: boolean;
  readonly error: string | null;
  readonly busyIds: ReadonlySet<string>;
  /** Monotonic counter incremented whenever a brand-new pending request arrives. */
  readonly pendingPulse: number;
  /** Session ID of the most recent newly arrived pending request. */
  readonly lastPendingSessionId: string | undefined;
}

const EMPTY_SNAPSHOT: AccessGrantSnapshot = {
  pending: [],
  history: [],
  grants: [],
};

/** Filter a combined snapshot down to a specific session (when a sessionId is provided). */
export function filterSnapshotForSession(
  snapshot: AccessGrantSnapshot,
  sessionId?: string
): AccessGrantSnapshot {
  if (!sessionId) return snapshot;
  return {
    pending: snapshot.pending.filter((r) => r.sessionId === sessionId),
    grants: snapshot.grants.filter((g) => g.sessionId === sessionId),
    history: snapshot.history.filter((h) => h.sessionId === sessionId),
  };
}

/**
 * External store bridging the DSH Web client panel, inline tool card, and composer dock
 * to the server's `/nanocell-access` RPC channel. Compatible with React's `useSyncExternalStore`.
 */
export class AccessClientStore {
  private readonly connection: ClientRpcConnection;
  private readonly pollIntervalMs: number;
  private readonly onNewPending?: (sessionId: string, count: number) => void;

  private state: AccessClientState = {
    snapshot: EMPTY_SNAPSHOT,
    mounts: [],
    mode: undefined,
    subdirs: {},
    loading: false,
    error: null,
    busyIds: new Set(),
    pendingPulse: 0,
    lastPendingSessionId: undefined,
  };

  private readonly listeners = new Set<() => void>();
  private readonly seenPendingIds = new Set<string>();
  private readonly inFlightSubdirs = new Map<string, Promise<readonly HostSubdirEntry[]>>();
  private pollTimer: ReturnType<typeof setInterval> | undefined;
  private stopConnSub: (() => void) | undefined;
  private activeSessionId: string | undefined;
  private abortController = new AbortController();
  private inFlightRefresh: Promise<void> | undefined;
  private disposed = false;

  constructor(
    connection: ClientRpcConnection,
    opts: {
      pollIntervalMs?: number;
      onNewPending?: (sessionId: string, count: number) => void;
    } = {}
  ) {
    this.connection = connection;
    this.pollIntervalMs = opts.pollIntervalMs ?? 1200;
    this.onNewPending = opts.onNewPending;
  }

  getSnapshot = (): AccessClientState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  setActiveSession(sessionId: string | undefined): void {
    if (this.activeSessionId === sessionId) return;
    this.activeSessionId = sessionId;
    void this.refresh();
  }

  start(): () => void {
    const sync = () => {
      if (this.disposed) return;
      if (this.connection.state.getSnapshot() === 'connected') {
        void this.refresh();
      }
    };
    this.stopConnSub = this.connection.state.subscribe(sync);
    this.pollTimer = setInterval(sync, this.pollIntervalMs);
    sync();

    return () => {
      this.dispose();
    };
  }

  async refresh(sessionId?: string): Promise<void> {
    if (this.disposed) return;
    if (this.connection.state.getSnapshot() !== 'connected') return;
    if (this.inFlightRefresh) return this.inFlightRefresh;

    const targetSession = sessionId ?? this.activeSessionId;
    const task = (async () => {
      try {
        const res = await this.connection.rpc.call<AccessListResponse>(
          NANOCELL_ACCESS_CHANNEL,
          NANOCELL_ACCESS_LIST,
          targetSession ? { sessionId: targetSession } : {},
          this.abortController.signal
        );
        if (this.disposed) return;

        if (!res || !res.ok) {
          this.updateState({
            loading: false,
            error: res && !res.ok ? res.error.message : 'Failed to load host access state',
          });
          return;
        }

        const nextSnapshot: AccessGrantSnapshot = {
          pending: res.value.pending,
          grants: res.value.grants,
          history: res.value.history,
        };
        const pulseSession = this.detectNewPending(nextSnapshot);
        this.updateState({
          snapshot: nextSnapshot,
          mounts: res.value.mounts ?? this.state.mounts,
          mode: res.value.mode ?? this.state.mode,
          loading: false,
          error: null,
          ...(pulseSession !== undefined
            ? {
                pendingPulse: this.state.pendingPulse + 1,
                lastPendingSessionId: pulseSession,
              }
            : {}),
        });
      } catch (err) {
        if (this.disposed || this.abortController.signal.aborted) return;
        this.updateState({
          loading: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    })();

    const done = task.finally(() => {
      if (this.inFlightRefresh === done) {
        this.inFlightRefresh = undefined;
      }
    });
    this.inFlightRefresh = done;
    return done;
  }

  async decide(requestId: string, decision: HostAccessDecision): Promise<boolean> {
    if (this.disposed) return false;
    this.setBusy(requestId, true);
    try {
      const res = await this.connection.rpc.call<AccessDecideResponse>(
        NANOCELL_ACCESS_CHANNEL,
        NANOCELL_ACCESS_DECIDE,
        { requestId, decision },
        this.abortController.signal
      );
      if (!res || !res.ok) {
        this.updateState({
          error: res && !res.ok ? res.error.message : 'Decision failed',
        });
        return false;
      }
      await this.refresh();
      return true;
    } catch (err) {
      if (!this.disposed) {
        this.updateState({
          error: err instanceof Error ? err.message : String(err),
        });
      }
      return false;
    } finally {
      this.setBusy(requestId, false);
    }
  }

  /**
   * Lazily fetch direct host subdirectories of `dir` for interactive folder-tree expansion.
   * Deduplicates concurrent requests and caches results keyed by normalized host path.
   */
  async listSubdirs(
    dir: string,
    opts: { force?: boolean; includeHidden?: boolean } = {}
  ): Promise<readonly HostSubdirEntry[]> {
    if (this.disposed) return [];
    const key = normalizePathSlashes(dir);
    const includeHidden = opts.includeHidden === true;
    const existing = this.state.subdirs[key];
    if (
      !opts.force &&
      existing &&
      existing.status === 'ready' &&
      Boolean(existing.includeHidden) === includeHidden
    ) {
      return existing.entries;
    }

    const inFlightKey = `${key}:${includeHidden ? '1' : '0'}`;
    const inflight = this.inFlightSubdirs.get(inFlightKey);
    if (inflight) return inflight;

    this.updateSubdirState(key, {
      status: 'loading',
      entries: existing?.entries ?? [],
      truncated: existing?.truncated ?? false,
      includeHidden,
    });

    const task = (async (): Promise<readonly HostSubdirEntry[]> => {
      try {
        const res = await this.connection.rpc.call<AccessListDirsResponse>(
          NANOCELL_ACCESS_CHANNEL,
          NANOCELL_ACCESS_LIST_DIRS,
          { dir, includeHidden },
          this.abortController.signal
        );
        if (this.disposed) return [];
        if (!res || !res.ok) {
          this.updateSubdirState(key, {
            status: 'error',
            entries: existing?.entries ?? [],
            truncated: false,
            error: res && !res.ok ? res.error.message : 'Failed to list subdirectories',
            includeHidden,
          });
          return existing?.entries ?? [];
        }
        const canonicalKey = normalizePathSlashes(res.value.dir);
        const readyState: SubdirBrowseState = {
          status: 'ready',
          entries: res.value.entries,
          truncated: res.value.truncated,
          includeHidden,
        };
        this.updateSubdirState(key, readyState);
        if (canonicalKey !== key) {
          this.updateSubdirState(canonicalKey, readyState);
        }
        return res.value.entries;
      } catch (err) {
        if (this.disposed || this.abortController.signal.aborted) return [];
        this.updateSubdirState(key, {
          status: 'error',
          entries: existing?.entries ?? [],
          truncated: false,
          error: err instanceof Error ? err.message : String(err),
          includeHidden,
        });
        return existing?.entries ?? [];
      }
    })();

    const done = task.finally(() => {
      if (this.inFlightSubdirs.get(inFlightKey) === done) {
        this.inFlightSubdirs.delete(inFlightKey);
      }
    });
    this.inFlightSubdirs.set(inFlightKey, done);
    return done;
  }

  /** Optimistically grant or glide a folder's session grant between `'read'` (RO) and `'write'` (RW). */
  async setGrant(
    sessionId: string,
    grantDir: string,
    access: HostAccessKind
  ): Promise<boolean> {
    if (this.disposed) return false;
    const busyKey = `${sessionId}:${grantDir}`;
    const prevSnapshot = this.state.snapshot;

    // Optimistic update for instant sliding-pill response (updates existing OR inserts new grant)
    const normGrantDir = normalizePathSlashes(grantDir);
    let updatedExisting = false;
    const mappedGrants = prevSnapshot.grants.map((g) => {
      if (g.sessionId === sessionId && normalizePathSlashes(g.grantDir) === normGrantDir) {
        updatedExisting = true;
        return { ...g, access };
      }
      return g;
    });
    const nextGrants = updatedExisting
      ? mappedGrants
      : [
          ...mappedGrants,
          {
            sessionId,
            grantDir,
            access,
            grantedAt: Date.now(),
          },
        ];
    this.updateState({
      snapshot: { ...prevSnapshot, grants: nextGrants },
      error: null,
    });
    this.setBusy(busyKey, true);

    try {
      const res = await this.connection.rpc.call<AccessSetGrantResponse>(
        NANOCELL_ACCESS_CHANNEL,
        NANOCELL_ACCESS_SET_GRANT,
        { sessionId, grantDir, access },
        this.abortController.signal
      );
      if (!res || !res.ok) {
        this.updateState({
          snapshot: prevSnapshot,
          error: res && !res.ok ? res.error.message : 'Failed to update folder permission',
        });
        return false;
      }
      await this.refresh(sessionId);
      return true;
    } catch (err) {
      if (!this.disposed) {
        this.updateState({
          snapshot: prevSnapshot,
          error: err instanceof Error ? err.message : String(err),
        });
      }
      return false;
    } finally {
      this.setBusy(busyKey, false);
    }
  }

  async revoke(sessionId: string, grantDir: string): Promise<boolean> {
    if (this.disposed) return false;
    const busyKey = `${sessionId}:${grantDir}`;
    const prevSnapshot = this.state.snapshot;

    // Optimistic removal
    this.updateState({
      snapshot: {
        ...prevSnapshot,
        grants: prevSnapshot.grants.filter(
          (g) => !(g.sessionId === sessionId && g.grantDir === grantDir)
        ),
      },
      error: null,
    });
    this.setBusy(busyKey, true);

    try {
      const res = await this.connection.rpc.call<AccessRevokeResponse>(
        NANOCELL_ACCESS_CHANNEL,
        NANOCELL_ACCESS_REVOKE,
        { sessionId, grantDir },
        this.abortController.signal
      );
      if (!res || !res.ok) {
        this.updateState({
          snapshot: prevSnapshot,
          error: res && !res.ok ? res.error.message : 'Revoke failed',
        });
        return false;
      }
      await this.refresh(sessionId);
      return res.value.revoked;
    } catch (err) {
      if (!this.disposed) {
        this.updateState({
          snapshot: prevSnapshot,
          error: err instanceof Error ? err.message : String(err),
        });
      }
      return false;
    } finally {
      this.setBusy(busyKey, false);
    }
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    if (this.pollTimer !== undefined) {
      clearInterval(this.pollTimer);
      this.pollTimer = undefined;
    }
    this.stopConnSub?.();
    this.stopConnSub = undefined;
    this.abortController.abort();
    this.inFlightRefresh = undefined;
    this.inFlightSubdirs.clear();
    this.seenPendingIds.clear();
    this.listeners.clear();
  }

  private updateSubdirState(key: string, next: SubdirBrowseState): void {
    this.updateState({
      subdirs: {
        ...this.state.subdirs,
        [key]: next,
      },
    });
  }

  private detectNewPending(snapshot: AccessGrantSnapshot): string | undefined {
    const newBySession = new Map<string, number>();
    const currentIds = new Set<string>();
    for (const req of snapshot.pending) {
      currentIds.add(req.id);
      if (!this.seenPendingIds.has(req.id)) {
        this.seenPendingIds.add(req.id);
        newBySession.set(req.sessionId, (newBySession.get(req.sessionId) ?? 0) + 1);
      }
    }
    for (const id of Array.from(this.seenPendingIds)) {
      if (!currentIds.has(id)) {
        this.seenPendingIds.delete(id);
      }
    }
    let firstSession: string | undefined;
    for (const [sid, count] of newBySession.entries()) {
      if (firstSession === undefined) firstSession = sid;
      this.onNewPending?.(sid, count);
    }
    return firstSession;
  }

  private setBusy(id: string, busy: boolean): void {
    const next = new Set(this.state.busyIds);
    if (busy) next.add(id);
    else next.delete(id);
    this.updateState({ busyIds: next });
  }

  private updateState(patch: Partial<AccessClientState>): void {
    this.state = { ...this.state, ...patch };
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // isolate subscriber errors
      }
    }
  }
}
