import {
  NANOCELL_TOOLBOXES_CHANNEL,
  NANOCELL_TOOLBOXES_LIST,
  NANOCELL_TOOLBOXES_RESCAN,
  NANOCELL_TOOLBOXES_SET_ENABLED,
  type ScannedToolboxInfo,
  type ToolboxSetEnabledResponse,
  type ToolboxesListResponse,
} from '../protocol.js';
import type { ClientRpcConnection } from './store.js';

export interface ToolboxesClientState {
  readonly toolboxes: readonly ScannedToolboxInfo[];
  readonly scannedAt: number;
  readonly persistedPath?: string;
  readonly loading: boolean;
  readonly scanning: boolean;
  readonly error: string | null;
  readonly busyIds: ReadonlySet<string>;
}

/**
 * External store bridging DSH's Settings UI to the server's `/nanocell-toolboxes` RPC channel.
 * Compatible with React's `useSyncExternalStore`.
 */
export class ToolboxesClientStore {
  private readonly connection: ClientRpcConnection;
  private state: ToolboxesClientState = {
    toolboxes: [],
    scannedAt: 0,
    loading: false,
    scanning: false,
    error: null,
    busyIds: new Set(),
  };

  private readonly listeners = new Set<() => void>();
  private stopConnSub: (() => void) | undefined;
  private abortController = new AbortController();
  private inFlight: Promise<void> | undefined;
  private disposed = false;

  constructor(connection: ClientRpcConnection) {
    this.connection = connection;
  }

  getSnapshot = (): ToolboxesClientState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  start(): () => void {
    this.disposed = false;
    this.abortController = new AbortController();
    this.stopConnSub = this.connection.state.subscribe(() => {
      if (this.connection.state.getSnapshot() === 'connected') {
        void this.refresh();
      }
    });
    if (this.connection.state.getSnapshot() === 'connected') {
      void this.refresh();
    }
    return () => {
      this.dispose();
    };
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.stopConnSub?.();
    this.stopConnSub = undefined;
    this.abortController.abort();
    this.listeners.clear();
  }

  async refresh(): Promise<void> {
    if (this.disposed) return;
    if (this.inFlight) return this.inFlight;
    this.setState({ loading: this.state.toolboxes.length === 0, error: null });

    const task = (async () => {
      try {
        const res = await this.connection.rpc.call<ToolboxesListResponse>(
          NANOCELL_TOOLBOXES_CHANNEL,
          NANOCELL_TOOLBOXES_LIST,
          {},
          this.abortController.signal
        );
        if (this.disposed) return;
        if (!res || !res.ok) {
          this.setState({
            loading: false,
            error: res && !res.ok ? res.error.message : 'Failed to load WASI ToolPacks',
          });
          return;
        }
        this.setState({
          toolboxes: res.value.toolboxes,
          scannedAt: res.value.scannedAt,
          persistedPath: res.value.persistedPath,
          loading: false,
          error: null,
        });
      } catch (err) {
        if (this.disposed) return;
        this.setState({
          loading: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    })();

    this.inFlight = task.finally(() => {
      if (this.inFlight === task) this.inFlight = undefined;
    });
    return this.inFlight;
  }

  async rescan(): Promise<void> {
    if (this.disposed) return;
    this.setState({ scanning: true, error: null });
    try {
      const res = await this.connection.rpc.call<ToolboxesListResponse>(
        NANOCELL_TOOLBOXES_CHANNEL,
        NANOCELL_TOOLBOXES_RESCAN,
        {},
        this.abortController.signal
      );
      if (this.disposed) return;
      if (!res || !res.ok) {
        this.setState({
          scanning: false,
          error: res && !res.ok ? res.error.message : 'Failed to rescan WASI ToolPacks',
        });
        return;
      }
      this.setState({
        toolboxes: res.value.toolboxes,
        scannedAt: res.value.scannedAt,
        persistedPath: res.value.persistedPath,
        scanning: false,
        loading: false,
        error: null,
      });
    } catch (err) {
      if (this.disposed) return;
      this.setState({
        scanning: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  async setEnabled(id: string, enabled: boolean, preset?: string): Promise<boolean> {
    if (this.disposed) return false;
    const nextBusy = new Set(this.state.busyIds);
    nextBusy.add(id);
    this.setState({ busyIds: nextBusy, error: null });

    try {
      const res = await this.connection.rpc.call<ToolboxSetEnabledResponse>(
        NANOCELL_TOOLBOXES_CHANNEL,
        NANOCELL_TOOLBOXES_SET_ENABLED,
        { id, enabled, ...(preset !== undefined ? { preset } : {}) },
        this.abortController.signal
      );
      if (this.disposed) return false;
      if (!res || !res.ok) {
        this.setState({
          error: res && !res.ok ? res.error.message : 'Failed to update ToolPack state',
        });
        return false;
      }
      this.setState({
        toolboxes: res.value.toolboxes,
        error: null,
      });
      return true;
    } catch (err) {
      if (this.disposed) return false;
      this.setState({
        error: err instanceof Error ? err.message : String(err),
      });
      return false;
    } finally {
      if (!this.disposed) {
        const doneBusy = new Set(this.state.busyIds);
        doneBusy.delete(id);
        this.setState({ busyIds: doneBusy });
      }
    }
  }

  private setState(patch: Partial<ToolboxesClientState>): void {
    this.state = { ...this.state, ...patch };
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // ignore listener failure
      }
    }
  }
}
