import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Context, Service } from '@deepseek-ai/cordis';
import type z from '@deepseek-ai/schemastery';
import { resolveAgentsHome, resolveDshHome } from '@deepseek-ai/dsh-home-paths';
import type { SandboxExecutionPolicy, SandboxMode } from '@deepseek-ai/dsh-sandbox';
import type SandboxPolicyService from '@deepseek-ai/dsh-sandbox-policy';
import {
  configureSharedNativeEngine,
  getNanocellAotCacheDir,
  getSharedNativeEngineOptions,
  joinPath,
  loadNanocellConfig,
  mergeNanocellStorageInputs,
  normalizePath,
  resolveNanocellConfigPath,
  resolveOsSandboxBackend,
  resolveToolboxManifestPath,
  skills as createSkillsPlugin,
  toolbox as createToolboxPlugin,
  type AuditSink,
  type HostMountMode,
  type LoadedPluginInfo,
  type NanocellConfigFile,
  type NanocellOsConfig,
  type NanocellPolicyView,
  type NanocellStoragePaths,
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
  type HarnessCellPluginInput,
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
  disabledWasmFromConfig,
  resolveDshStoragePaths,
  resolveEffectiveOsConfig,
  resolvePluginConfig,
  type NanocellExtraMountConfig,
  type NanocellPluginConfig,
  type NanocellSkillMountConfig,
  type NanocellToolboxPluginConfig,
  type ResolvedNanocellPluginConfig,
} from './config.js';
import {
  NANOCELL_ACCESS_CHANGED_EVENT,
  NANOCELL_ACCESS_CHANNEL,
  NANOCELL_ACCESS_DECIDE,
  NANOCELL_ACCESS_LIST,
  NANOCELL_ACCESS_LIST_DIRS,
  NANOCELL_ACCESS_REVOKE,
  NANOCELL_ACCESS_SET_GRANT,
  NANOCELL_EXEC_TIMING_EVENT,
  NANOCELL_TOOLBOXES_CHANGED_EVENT,
  NANOCELL_TOOLBOXES_CHANNEL,
  NANOCELL_TOOLBOXES_LIST,
  NANOCELL_TOOLBOXES_RESCAN,
  NANOCELL_TOOLBOXES_SET_ENABLED,
  isHostAccessDecision,
  isHostAccessKind,
  type AccessDecideParams,
  type AccessListDirsParams,
  type AccessListDirsPayload,
  type AccessListParams,
  type AccessRevokeParams,
  type AccessRpcResult,
  type AccessSetGrantParams,
  type AccessibleMountInfo,
  type HostSubdirEntry,
  type NanocellExecTimingEvent,
  type ScannedToolboxInfo,
  type ToolboxSetEnabledParams,
  type ToolboxesListPayload,
} from './protocol.js';
import { resolveDshSkillsDir } from './skill-mounts.js';
import {
  loadPersistedToolboxStates,
  resolveToolboxesStatePath,
  savePersistedToolboxStates,
  scanWasiToolboxes,
  type DiscoveredToolboxRecord,
  type PersistedToolboxEntry,
} from './toolbox-scanner.js';
import { applyWasmHmrChange } from './wasm-hmr.js';

export const DEFAULT_SESSION_KEY = '__default__';

declare module '@deepseek-ai/cordis' {
  interface Context {
    nanocell: NanocellService;
  }
  interface Events {
    [NANOCELL_ACCESS_CHANGED_EVENT](snapshot: AccessGrantSnapshot): void;
    [NANOCELL_TOOLBOXES_CHANGED_EVENT](payload: ToolboxesListPayload): void;
    [NANOCELL_EXEC_TIMING_EVENT](event: NanocellExecTimingEvent): void;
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

interface SessionLike {
  readonly id?: string;
  readonly header?: { readonly cwd?: string };
  readonly meta?: { readonly cwd?: string };
}

interface SessionsLike {
  get?(sessionId: string): unknown;
  list?(): Iterable<unknown>;
}

interface WorkingDirectoryLike {
  get?(session: unknown): string | undefined;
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
  /** Resolved DSH-categorized host storage directories (`$DSH_HOME/{config,data,state,cache}/nanocell` unless overridden). */
  readonly storage: NanocellStoragePaths;
  readonly manager: HarnessCellManager;
  readonly accessGrants: AccessGrantStore;
  readonly effectiveOsConfig: NanocellOsConfig;
  configuredToolboxes: readonly string[];

  private readonly hostDshHome: string;
  private readonly dshHomeDir?: string;
  private readonly configFileDir?: string;
  private readonly toolboxesStatePath?: string;
  private readonly skillPlugins: HarnessCellPluginInput[];
  private readonly persistedToolboxOverrides: Record<string, PersistedToolboxEntry>;
  private discoveredToolboxes: DiscoveredToolboxRecord[] = [];
  private toolboxesScannedAt = 0;

  private readonly prevSharedEngineOpts?: ReturnType<typeof getSharedNativeEngineOptions>;
  private readonly appliedSharedEngineOpts?: NonNullable<
    ReturnType<typeof getSharedNativeEngineOptions>
  >;

  private readonly cellsById = new Map<string, HarnessCell>();
  private readonly idsByCell = new WeakMap<HarnessCell, string>();
  private readonly sessionIdByCell = new WeakMap<HarnessCell, string>();
  private readonly policyExtraRootsByCell = new WeakMap<HarnessCell, Set<string>>();
  private readonly activeExecutions = new Set<TrackedExecution>();
  private readonly recentTimings: NanocellExecTimingEvent[] = [];
  private readonly writableRootDisposers = new Map<string, () => void>();
  private accessGrantsRevision = 0;
  private readonly policyCacheByCell = new WeakMap<
    HarnessCell,
    { key: string; policy: PolicyVfsOptions }
  >();
  private readonly hostPathVariantsCache = new Map<string, readonly string[]>();
  private nextCellId = 1;
  private disposed = false;

  constructor(ctx: Context, rawConfig: NanocellPluginConfig = {}) {
    super(ctx, 'nanocell');
    const baseConfig = resolvePluginConfig(rawConfig);
    this.hostDshHome = resolveDshHome(baseConfig.dshHome);
    const initialStorage = resolveDshStoragePaths(baseConfig.dshHome, baseConfig.storage);
    const fileConfig = loadOptionalNanocellConfig(baseConfig, initialStorage);
    this.configFileDir = fileConfig?.configDir;
    const effectiveStorageInput = mergeNanocellStorageInputs(
      fileConfig?.storage,
      baseConfig.storage
    );
    this.storage = effectiveStorageInput
      ? resolveDshStoragePaths(baseConfig.dshHome, effectiveStorageInput)
      : initialStorage;
    const mergedConfig = mergeConfigWithFile(baseConfig, rawConfig, fileConfig);
    const profileContext = this.ctx.get('profileContext') as
      | { readonly installAnchor?: string }
      | undefined;
    this.config = {
      ...mergedConfig,
      extraMounts: buildEffectiveExtraMounts(mergedConfig, profileContext?.installAnchor),
    };

    this.effectiveOsConfig = resolveEffectiveOsConfig(this.config.os, this.config.allowNetwork);

    const dshHomeDir = this.config.mountDshHome ? this.hostDshHome : undefined;
    this.dshHomeDir = dshHomeDir;

    const hasExplicitDshContext = Boolean(
      this.config.mountDshHome || this.config.dshHome || this.config.storage
    );
    const shouldPersistToolboxes =
      this.config.persistToolboxesState ??
      Boolean(hasExplicitDshContext || this.config.toolboxesStatePath);
    this.toolboxesStatePath = shouldPersistToolboxes
      ? resolveToolboxesStatePath({
          explicitPath: this.config.toolboxesStatePath,
          storage: this.storage,
        })
      : undefined;
    const legacyToolboxesStatePaths = !this.config.toolboxesStatePath
      ? [
          path.join(this.storage.stateDir, 'toolboxes.json'),
          path.join(this.hostDshHome, 'nanocell-toolboxes.json'),
        ]
      : undefined;
    this.persistedToolboxOverrides = this.toolboxesStatePath
      ? loadPersistedToolboxStates(this.toolboxesStatePath, legacyToolboxesStatePaths)
      : {};

    this.skillPlugins =
      this.config.skills.length > 0
        ? [createSkillsPlugin(this.config.skills, { baseDir: this.configFileDir ?? this.config.cwd })]
        : [];

    this.discoveredToolboxes = this.runToolboxScan();
    const { toolboxPlugins, toolboxNames } = buildActiveToolboxPlugins(
      this.config,
      this.discoveredToolboxes,
      this.configFileDir
    );
    this.configuredToolboxes = Object.freeze(toolboxNames);
    const plugins: HarnessCellPluginInput[] = [...this.skillPlugins, ...toolboxPlugins];

    const hardDenyPaths: string[] = [
      ...this.config.hardDenyHostPaths,
      this.storage.configDir,
      this.storage.dataDir,
      this.storage.stateDir,
      this.storage.cacheDir,
    ];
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

    const disabledWasm = disabledWasmFromConfig(this.config.wasm);
    const nextEngineOpts = {
      aotCacheDir: getNanocellAotCacheDir(this.storage),
      ...(disabledWasm.length > 0 ? { disabledWasm } : {}),
    };
    const prevEngineOpts = getSharedNativeEngineOptions();
    if (JSON.stringify(prevEngineOpts) !== JSON.stringify(nextEngineOpts)) {
      this.prevSharedEngineOpts = prevEngineOpts;
      this.appliedSharedEngineOpts = nextEngineOpts;
      configureSharedNativeEngine(nextEngineOpts);
    }

    this.manager = new HarnessCellManager({
      dshHomeDir,
      dshHomeMode: this.config.dshHomeMode,
      dshHomeDenySubpaths: this.config.dshHomeDenySubpaths,
      extraMounts: this.config.extraMounts,
      plugins,
      os: this.effectiveOsConfig,
      storage: this.storage,
      timezone: this.config.timezone,
      env: this.config.env,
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
      maxOutputBytes: this.config.maxOutputBytes,
    });

    // Forward access-grant updates onto the Cordis event bus
    this.ctx.effect(
      () =>
        this.accessGrants.subscribe((snap) => {
          this.accessGrantsRevision += 1;
          this.ctx.emit(NANOCELL_ACCESS_CHANGED_EVENT, snap);
        }),
      'nanocell:access-events'
    );

    // WASI component hot reload: DSH HMR emits `hmr/change` for watched non-module
    // files (the dev hmr row watches `packages/toolbox*/wasm`). Reset the process-wide
    // shared engine and reload isolated per-cell engines so the next command re-reads
    // the rebuilt component without disposing cells or interrupting in-flight runs.
    this.ctx.on('hmr/change', (url) => {
      void applyWasmHmrChange(
        url,
        this.listCells().map(({ cell }) => cell)
      ).catch((error) => {
        this.ctx.logger.warn('nanocell: failed to reload rebuilt WASM component: %s', error);
      });
    });

    // Register authenticated owner-only RPC channels whenever BOTH DSH `connection`
    // and `webServer` services are active (`connection.rpc.handle` registers a route
    // on `owner.get('webServer')`, matching `@deepseek-ai/dsh-timeline`).
    this.ctx.inject(['connection', 'webServer'], (scope) => {
      const conn =
        (scope as unknown as { connection?: ConnectionLike }).connection ??
        (scope.get('connection') as ConnectionLike | undefined);
      if (!conn?.rpc?.handle) return;
      const accessDisposer = conn.rpc.handle(
        NANOCELL_ACCESS_CHANNEL,
        async (method, payload, _signal, peer) => this.handleAccessRpc(method, payload, peer)
      );
      if (typeof accessDisposer === 'function') {
        scope.effect(() => accessDisposer, 'nanocell:access-rpc');
      }
      const toolboxesDisposer = conn.rpc.handle(
        NANOCELL_TOOLBOXES_CHANNEL,
        async (method, payload, _signal, peer) => this.handleToolboxesRpc(method, payload, peer)
      );
      if (typeof toolboxesDisposer === 'function') {
        scope.effect(() => toolboxesDisposer, 'nanocell:toolboxes-rpc');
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

  /** Whether OS Sandbox fallback is enabled by config. */
  get osSandboxEnabled(): boolean {
    return this.effectiveOsConfig !== false;
  }

  /** Whether OS Sandbox fallback is both enabled and backed by an available driver/package on this host. */
  get osSandboxAvailable(): boolean {
    if (this.effectiveOsConfig === false) return false;
    const backend =
      typeof this.effectiveOsConfig === 'object' && 'backend' in this.effectiveOsConfig
        ? (this.effectiveOsConfig.backend ?? 'auto')
        : 'auto';
    return resolveOsSandboxBackend(backend) !== null;
  }

  /** Return loaded plugin snapshots from the first active cell (if materialized). */
  listLoadedPlugins(): LoadedPluginInfo[] {
    const first = this.listCells()[0]?.cell;
    return first ? first.plugins.list() : [];
  }

  /** Return currently discovered WASI 0.3 ToolPacks with bilingual metadata & toggle states. */
  listScannedToolboxes(): ScannedToolboxInfo[] {
    return this.discoveredToolboxes.map((r) => r.info);
  }

  /** Build the RPC/event snapshot payload for discovered WASI 0.3 ToolPacks. */
  getToolboxesSnapshot(): ToolboxesListPayload {
    return {
      toolboxes: this.listScannedToolboxes(),
      scannedAt: this.toolboxesScannedAt,
      ...(this.toolboxesStatePath ? { persistedPath: this.toolboxesStatePath } : {}),
    };
  }

  /** Force a fresh scan of installed packages and local ToolPack directories. */
  rescanToolboxes(): ToolboxesListPayload {
    this.assertActive();
    this.discoveredToolboxes = this.runToolboxScan();
    const { toolboxPlugins, toolboxNames } = buildActiveToolboxPlugins(
      this.config,
      this.discoveredToolboxes,
      this.configFileDir
    );
    this.configuredToolboxes = Object.freeze(toolboxNames);
    this.manager.setPlugins([...this.skillPlugins, ...toolboxPlugins]);
    const payload = this.getToolboxesSnapshot();
    this.ctx.emit(NANOCELL_TOOLBOXES_CHANGED_EVENT, payload);
    return payload;
  }

  /**
   * Toggle a discovered WASI 0.3 ToolPack on or off (and optionally switch its preset),
   * persisting the choice and reconfiguring all active cells live without restarting DSH.
   */
  setToolboxEnabled(
    idOrKey: string,
    enabled: boolean,
    preset?: string
  ): { toolbox: ScannedToolboxInfo; toolboxes: readonly ScannedToolboxInfo[] } {
    this.assertActive();
    const findRecord = () =>
      this.discoveredToolboxes.find(
        (r) => r.info.id === idOrKey || r.info.key === idOrKey || r.info.name === idOrKey
      );
    let record = findRecord();
    if (!record) {
      this.discoveredToolboxes = this.runToolboxScan();
      record = findRecord();
    }
    if (!record) {
      throw new Error(`WASI ToolPack '${idOrKey}' not found`);
    }

    const normalizedPreset =
      typeof preset === 'string' && preset.trim().length > 0 ? preset.trim() : undefined;
    if (normalizedPreset && !record.manifest.presets[normalizedPreset]) {
      throw new Error(
        `Unknown preset '${normalizedPreset}' for ToolPack '${record.info.id}' (available: ${record.info.presets.join(', ') || 'none'})`
      );
    }

    const effectivePreset = normalizedPreset ?? record.info.activePreset;
    if (enabled) {
      const requiredIds = effectivePreset ? new Set(record.manifest.presets[effectivePreset]) : null;
      const missingForSelection = record.info.components
        .filter((c) => (!requiredIds || requiredIds.has(c.id)) && !c.present)
        .map((c) => c.id);
      if (missingForSelection.length > 0) {
        throw new Error(
          `ToolPack '${record.info.id}' is missing WASM binaries for components: ${missingForSelection.join(', ')}`
        );
      }
    }

    const prevOverride = this.persistedToolboxOverrides[record.info.id];
    const nextOverride: PersistedToolboxEntry = {
      enabled,
      ...(effectivePreset !== undefined ? { preset: effectivePreset } : {}),
      source: record.info.source,
    };
    this.persistedToolboxOverrides[record.info.id] = nextOverride;

    try {
      const rescanned = this.runToolboxScan();
      const { toolboxPlugins, toolboxNames } = buildActiveToolboxPlugins(
        this.config,
        rescanned,
        this.configFileDir
      );

      // Apply live to all active cells BEFORE committing persisted state so failures roll back cleanly
      for (const { cell } of this.listCells()) {
        cell.reconfigureToolboxes(toolboxPlugins);
      }

      this.discoveredToolboxes = rescanned;
      this.configuredToolboxes = Object.freeze(toolboxNames);
      this.manager.setPlugins([...this.skillPlugins, ...toolboxPlugins]);

      if (this.toolboxesStatePath) {
        savePersistedToolboxStates(this.toolboxesStatePath, this.persistedToolboxOverrides);
      }
    } catch (err) {
      if (prevOverride === undefined) {
        delete this.persistedToolboxOverrides[record.info.id];
      } else {
        this.persistedToolboxOverrides[record.info.id] = prevOverride;
      }
      throw err;
    }

    const payload = this.getToolboxesSnapshot();
    this.ctx.emit(NANOCELL_TOOLBOXES_CHANGED_EVENT, payload);
    const updated =
      payload.toolboxes.find((t) => t.id === record!.info.id) ?? record.info;
    return {
      toolbox: updated,
      toolboxes: payload.toolboxes,
    };
  }

  /**
   * Handle authenticated owner RPC requests for `/nanocell-toolboxes` (`list` / `rescan` / `set-enabled`).
   */
  async handleToolboxesRpc(
    method: string,
    payload: unknown,
    peer?: RpcPeerLike
  ): Promise<AccessRpcResult> {
    if (peer?.principal?.kind !== undefined && peer.principal.kind !== 'owner') {
      return {
        ok: false,
        error: {
          code: 'nanocell/forbidden',
          message: 'ToolPack management requires owner access.',
          details: {},
        },
      };
    }

    if (method === NANOCELL_TOOLBOXES_LIST) {
      return {
        ok: true,
        value: this.getToolboxesSnapshot(),
      };
    }

    if (method === NANOCELL_TOOLBOXES_RESCAN) {
      return {
        ok: true,
        value: this.rescanToolboxes(),
      };
    }

    if (method === NANOCELL_TOOLBOXES_SET_ENABLED) {
      const params = payload as Partial<ToolboxSetEnabledParams> | undefined;
      if (
        !params ||
        typeof params.id !== 'string' ||
        !params.id.trim() ||
        typeof params.enabled !== 'boolean'
      ) {
        return {
          ok: false,
          error: {
            code: 'nanocell/invalid-params',
            message: 'set-enabled requires { id: string, enabled: boolean, preset?: string }',
            details: {},
          },
        };
      }
      try {
        const res = this.setToolboxEnabled(params.id, params.enabled, params.preset);
        return { ok: true, value: res };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        const code = message.includes('not found')
          ? 'nanocell/not-found'
          : message.includes('missing WASM')
            ? 'nanocell/toolbox-unavailable'
            : 'nanocell/toolbox-error';
        return {
          ok: false,
          error: { code, message, details: {} },
        };
      }
    }

    return {
      ok: false,
      error: {
        code: 'nanocell/unknown-method',
        message: `Unknown toolboxes RPC method '${method}'`,
        details: {},
      },
    };
  }

  private runToolboxScan(): DiscoveredToolboxRecord[] {
    this.toolboxesScannedAt = Date.now();
    return scanWasiToolboxes({
      dshPackageDir: DSH_PLUGIN_PKG_DIR,
      cwd: this.config.cwd,
      storage: this.storage,
      dshHomeDir: this.hostDshHome,
      configDir: this.configFileDir,
      configuredToolboxes: this.config.toolboxes,
      persistedOverrides: this.persistedToolboxOverrides,
      extraScanDirs: this.config.toolboxScanDirs,
    });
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
   * Look up the live DSH session whose workspace root is the most specific (longest-prefix)
   * ancestor of `hostPath`, consulting `ctx.sessions`, `ctx.workingDirectory`, and `ctx.sandboxPolicy`.
   *
   * Returns `undefined` when `ctx.sessions` is absent/empty or no live session's workspace
   * covers `hostPath`.
   */
  resolveSessionPolicyForPath(
    hostPath: string
  ): { policy: SandboxExecutionPolicy; workspacePosix: string } | undefined {
    const sessions = this.ctx.get('sessions') as SessionsLike | undefined;
    if (!sessions || typeof sessions.list !== 'function') {
      return undefined;
    }

    const lookupPosix = toPosixHostPath(this.canonicalizeHostPath(hostPath));
    const policySvc = this.sandboxPolicyService;
    const workingDirSvc = this.ctx.get('workingDirectory') as WorkingDirectoryLike | undefined;

    let best: { policy: SandboxExecutionPolicy; workspacePosix: string } | undefined;

    for (const raw of sessions.list()) {
      const session = raw as SessionLike | undefined;
      if (!session || typeof session !== 'object') continue;

      let policy: SandboxExecutionPolicy | undefined;
      if (policySvc) {
        try {
          policy = policySvc.resolve({ session: session as never });
        } catch {
          continue;
        }
      }

      const explicitCwd =
        workingDirSvc?.get?.(session) ?? session.header?.cwd ?? session.meta?.cwd;

      const workspaceRoot = policy?.workspaceRoot ?? explicitCwd;
      if (!workspaceRoot || !path.isAbsolute(workspaceRoot)) continue;

      const canonicalWs = this.canonicalizeHostPath(workspaceRoot);
      const wsPosix = toPosixHostPath(canonicalWs);
      const candidateRoots: Array<{ dir: string; posix: string; isPrimary: boolean }> = [
        { dir: canonicalWs, posix: wsPosix, isPrimary: true },
      ];
      if (policy?.additionalWritableRoots) {
        for (const extraRoot of policy.additionalWritableRoots) {
          if (!extraRoot || !path.isAbsolute(extraRoot)) continue;
          const canonicalExtra = this.canonicalizeHostPath(extraRoot);
          candidateRoots.push({
            dir: canonicalExtra,
            posix: toPosixHostPath(canonicalExtra),
            isPrimary: false,
          });
        }
      }

      const effectivePolicy: SandboxExecutionPolicy = policy ?? {
        mode: this.config.mode,
        workspaceRoot: canonicalWs,
        ...(session.id ? { sessionId: session.id as never } : {}),
      };

      for (const candidate of candidateRoots) {
        if (!isSubpathOrEqual(lookupPosix, candidate.posix)) continue;
        if (!fs.existsSync(candidate.dir)) continue;
        try {
          if (!fs.statSync(candidate.dir).isDirectory()) continue;
        } catch {
          continue;
        }
        if (
          !best ||
          candidate.posix.length > best.workspacePosix.length ||
          (candidate.posix.length === best.workspacePosix.length && candidate.isPrimary)
        ) {
          best = { policy: effectivePolicy, workspacePosix: candidate.posix };
        }
      }
    }

    return best;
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
    });
    if (sessionKey !== DEFAULT_SESSION_KEY || !this.sessionIdByCell.has(cell)) {
      this.sessionIdByCell.set(cell, sessionKey);
    }

    // Synchronize workspace additional directories (e.g. DSH multi-directory workspace environments)
    this.syncPolicyAdditionalRoots(cell, resolved);

    // Mount DSH's spillStore root read-only (when present) so DSH's own spilled tool outputs
    // can be read and grepped inside the sandbox without triggering host-access prompts.
    this.ensureSpillStoreMounted(cell);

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

  /**
   * Resolve DSH's `ctx.spillStore.root` directory when `mountSpillStore` is enabled.
   * Returns the lexical absolute path (preserving OS symlink spelling such as macOS
   * `/var/folders/...` so `MountLayout` mirrors both raw and canonical `/private/var/...` paths).
   */
  getSpillStoreRoot(): string | undefined {
    if (!this.config.mountSpillStore) return undefined;
    const spillStore = this.ctx.get('spillStore') as { readonly root?: unknown } | undefined;
    const rawRoot = spillStore?.root;
    if (typeof rawRoot !== 'string' || !path.isAbsolute(rawRoot)) return undefined;
    return path.resolve(rawRoot);
  }

  /** Whether `hostPath` resides inside DSH's read-only `ctx.spillStore.root` directory. */
  isSpillStorePath(hostPath: string): boolean {
    const spillRoot = this.getSpillStoreRoot();
    if (!spillRoot) return false;
    return isSubpathOrEqual(
      toPosixHostPath(this.canonicalizeHostPath(hostPath)),
      toPosixHostPath(this.canonicalizeHostPath(spillRoot))
    );
  }

  /**
   * Ensure DSH's `ctx.spillStore.root` directory is mounted read-only on `cell`
   * so spilled tool & `run_code` outputs are directly readable/searchable inside the sandbox.
   */
  ensureSpillStoreMounted(cell: HarnessCell): string | undefined {
    const spillRoot = this.getSpillStoreRoot();
    if (!spillRoot || !directoryExists(spillRoot)) return undefined;
    try {
      const entry = cell.ensureHostMount(spillRoot, 'ro');
      return entry.canonicalGuestPath;
    } catch {
      return undefined;
    }
  }

  /** Mount `ctx.spillStore.root` read-only on all currently active cells (e.g. after first spill). */
  ensureSpillStoreMountedOnActiveCells(): void {
    const spillRoot = this.getSpillStoreRoot();
    if (!spillRoot || !directoryExists(spillRoot)) return;
    for (const { cell } of this.listCells()) {
      try {
        cell.ensureHostMount(spillRoot, 'ro');
      } catch {
        // ignore disposed cell
      }
    }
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
   * Non-blocking record of a Permission Denied event (e.g. from Bash `EACCES`)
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

  /**
   * Display-only sandbox alias for extras mounted inside the guest filesystem
   * (e.g. `/home/agent/.dsh/preset-skills` -> `~/.dsh/preset-skills`), analogous to the
   * `~/workspace` alias. `hostDir` remains the real mount source for access control.
   */
  private mountDisplayPath(entry: ManagedMountEntry): string | undefined {
    if (entry.kind !== 'extra-host') return undefined;
    const guestPath = entry.canonicalGuestPath;
    if (isSubpathOrEqual(guestPath, this.config.hostPrefix)) return undefined;
    if (guestPath === this.config.agentHome) return '~';
    if (isSubpathOrEqual(guestPath, this.config.agentHome)) {
      return `~/${guestPath.slice(this.config.agentHome.length + 1)}`;
    }
    return guestPath;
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
      const policyAdditionalGuests = this.syncPolicyAdditionalRoots(matchedCell, policy);
      const spillRoot = this.getSpillStoreRoot();
      const spillRootPosix = spillRoot
        ? toPosixHostPath(this.canonicalizeHostPath(spillRoot))
        : undefined;
      for (const entry of matchedCell.layout.list()) {
        if (
          entry.kind === 'extra-host' &&
          entry.hostDir &&
          (grantedDirs.has(toPosixHostPath(entry.hostDir)) ||
            (spillRootPosix !== undefined && toPosixHostPath(entry.hostDir) === spillRootPosix))
        ) {
          // Session grants render as interactive rows; internal spillStore stays out of the user folder tree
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
        } else if (policyAdditionalGuests.has(entry.canonicalGuestPath)) {
          access = 'rw';
        } else {
          access = this.isConfiguredCowExtraMount(entry.hostDir) ? 'rw' : 'ro';
        }
        const displayPath = this.mountDisplayPath(entry);
        out.push({
          kind: entry.kind,
          hostDir: entry.hostDir,
          guestPath: entry.canonicalGuestPath,
          ...(displayPath ? { displayPath } : {}),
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
    if (policy.additionalWritableRoots) {
      const wsPosix = toPosixHostPath(this.canonicalizeHostPath(policy.workspaceRoot));
      for (const extraRoot of policy.additionalWritableRoots) {
        if (!directoryExists(extraRoot)) continue;
        const canonicalExtra = this.canonicalizeHostPath(extraRoot);
        const extraPosix = toPosixHostPath(canonicalExtra);
        if (isSubpathOrEqual(extraPosix, wsPosix)) continue;
        const key = `extra-host:${canonicalExtra}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({
          kind: 'extra-host',
          hostDir: canonicalExtra,
          guestPath: joinPath(this.config.hostPrefix, extraPosix),
          access: policy.mode === 'read-only' ? 'ro' : 'rw',
          editable: false,
        });
      }
    }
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

    if (method === NANOCELL_ACCESS_LIST_DIRS) {
      const params = payload as Partial<AccessListDirsParams> | undefined;
      if (!params || typeof params.dir !== 'string' || params.dir.trim().length === 0) {
        return {
          ok: false,
          error: {
            code: 'nanocell/invalid-params',
            message: 'list-dirs requires { dir: string, includeHidden?: boolean }',
            details: {},
          },
        };
      }
      return this.listHostSubdirs(params.dir, {
        includeHidden: params.includeHidden === true,
      });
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
   * Enumerate direct host subdirectories for interactive folder-tree expansion in the
   * Host Access panel. Rejects hard-denied paths and marks hard-denied child directories.
   */
  listHostSubdirs(
    rawDir: string,
    opts?: { includeHidden?: boolean; maxEntries?: number }
  ): AccessRpcResult<AccessListDirsPayload> {
    const trimmed = rawDir.trim();
    const expanded =
      trimmed === '~'
        ? os.homedir()
        : trimmed.startsWith('~/') || trimmed.startsWith('~\\')
          ? path.join(os.homedir(), trimmed.slice(2))
          : trimmed;

    if (!path.isAbsolute(expanded)) {
      return {
        ok: false,
        error: {
          code: 'nanocell/invalid-params',
          message: `Directory path must be absolute: '${rawDir}'`,
          details: {},
        },
      };
    }

    const canonical = this.canonicalizeHostPath(expanded);
    if (this.accessGrants.isHardDenied(canonical)) {
      return {
        ok: false,
        error: {
          code: 'nanocell/hard-denied',
          message: `Path '${canonical}' is hard-denied by sandbox policy`,
          details: {},
        },
      };
    }

    let st: fs.Stats;
    try {
      st = fs.statSync(canonical);
    } catch {
      return {
        ok: false,
        error: {
          code: 'nanocell/not-found',
          message: `Directory not found: '${canonical}'`,
          details: {},
        },
      };
    }
    if (!st.isDirectory()) {
      return {
        ok: false,
        error: {
          code: 'nanocell/not-directory',
          message: `Path is not a directory: '${canonical}'`,
          details: {},
        },
      };
    }

    const includeHidden = opts?.includeHidden === true;
    const maxEntries = Math.max(1, opts?.maxEntries ?? 200);
    let dirents: fs.Dirent[];
    try {
      dirents = fs.readdirSync(canonical, { withFileTypes: true });
    } catch (err) {
      return {
        ok: false,
        error: {
          code: 'nanocell/io-error',
          message: err instanceof Error ? err.message : String(err),
          details: {},
        },
      };
    }

    const subdirNames: string[] = [];
    for (const dirent of dirents) {
      if (!includeHidden && dirent.name.startsWith('.')) continue;
      const childPath = path.join(canonical, dirent.name);
      if (dirent.isDirectory()) {
        subdirNames.push(dirent.name);
      } else if (dirent.isSymbolicLink()) {
        try {
          if (fs.statSync(childPath).isDirectory()) {
            subdirNames.push(dirent.name);
          }
        } catch {
          // Ignore broken symlink
        }
      }
    }

    subdirNames.sort((a, b) =>
      a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true })
    );
    const truncated = subdirNames.length > maxEntries;
    const visibleNames = truncated ? subdirNames.slice(0, maxEntries) : subdirNames;

    const entries: HostSubdirEntry[] = visibleNames.map((name) => {
      const childPath = path.join(canonical, name);
      const denied = this.accessGrants.isHardDenied(childPath);
      const hasChildren = denied ? false : hasVisibleSubdirectory(childPath, includeHidden);
      return {
        name,
        path: childPath,
        hasChildren,
        ...(denied ? { denied: true } : {}),
      };
    });

    return {
      ok: true,
      value: {
        dir: canonical,
        entries,
        truncated,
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

    const sessionKey = this.sessionKeyOf(policy);

    // Synchronize workspace additional directories (e.g. DSH multi-directory workspace environments):
    // readable under read-only, writable (CoW) under workspace-write / danger-full-access,
    // and cleanly unmounted if removed from the workspace's environment mid-session.
    const extraPolicyGuests = this.syncPolicyAdditionalRoots(cell, policy);
    this.ensureSpillStoreMounted(cell);
    const extraPolicyKey =
      extraPolicyGuests.size > 0 ? Array.from(extraPolicyGuests).sort().join('\0') : '';
    const cacheKey = `${policy.mode}|${sessionKey}|${cell.layout.revision}|${this.accessGrantsRevision}|${extraPolicyKey}`;
    const cached = this.policyCacheByCell.get(cell);
    if (cached && cached.key === cacheKey) {
      return onAudit ? { ...cached.policy, onAudit } : cached.policy;
    }

    const mountAccess = new Map<string, MountAccessLevel>();
    const activeGrants = this.accessGrants.listGrants(sessionKey);
    const extraWritableGuests =
      policy.mode === 'workspace-write' ? extraPolicyGuests : new Set<string>();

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
        const canonicalGuest = cell.paths.fromHostPath(grant.grantDir);
        if (canonicalGuest) {
          extraRules.push({
            prefix: canonicalGuest,
            access: grantedLevel,
          });
        }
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

    const builtBase = buildMirroredPolicy(cell.layout, {
      defaultAccess: policy.mode === 'danger-full-access' ? 'rw' : 'ro',
      mountAccess,
      extraRules,
      skipDenySubpaths: policy.mode === 'danger-full-access',
    });
    this.policyCacheByCell.set(cell, { key: cacheKey, policy: builtBase });
    return onAudit ? { ...builtBase, onAudit } : builtBase;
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

  /**
   * Record structured execution timing metrics into a bounded in-memory ring buffer,
   * emit `nanocell/exec-timing` on the Cordis event bus, and log a concise diagnostic line.
   */
  recordExecTiming(event: NanocellExecTimingEvent): void {
    const MAX_RECENT_TIMINGS = 100;
    this.recentTimings.push(event);
    if (this.recentTimings.length > MAX_RECENT_TIMINGS) {
      this.recentTimings.splice(0, this.recentTimings.length - MAX_RECENT_TIMINGS);
    }

    const runtimeLabel = event.escalatedFrom
      ? `${event.runtime}(from=${event.escalatedFrom}${event.escalateAtMs !== undefined ? `@${Math.round(event.escalateAtMs)}ms` : ''})`
      : event.runtime;
    const syncPart = event.syncMs !== undefined ? ` sync=${Math.round(event.syncMs)}ms` : '';
    const exitPart = event.exitCode !== null ? ` exit=${event.exitCode}` : '';
    const line =
      `nanocell[${event.kind}] status=${event.status} runtime=${runtimeLabel} ` +
      `total=${Math.round(event.totalMs)}ms${syncPart}${exitPart} ` +
      `out=${event.stdoutBytes}B err=${event.stderrBytes}B cwd=${event.cwd} ` +
      `cmd=${JSON.stringify(event.commandPreview)}`;

    if (event.totalMs >= 2000 || event.status === 'timeout' || event.status === 'error') {
      this.ctx.logger.warn(line);
    } else {
      this.ctx.logger.info(line);
    }

    if (!this.disposed) {
      this.ctx.emit(NANOCELL_EXEC_TIMING_EVENT, event);
    }
  }

  /** Return recent shell & PTC execution timing records (oldest first, up to 100 entries). */
  listRecentTimings(): readonly NanocellExecTimingEvent[] {
    return [...this.recentTimings];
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

    if (
      this.appliedSharedEngineOpts &&
      JSON.stringify(getSharedNativeEngineOptions()) ===
        JSON.stringify(this.appliedSharedEngineOpts)
    ) {
      configureSharedNativeEngine(this.prevSharedEngineOpts ?? {});
    }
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

  /**
   * Whether `hostPath` falls under any directory listed in `policy.additionalWritableRoots`
   * (e.g. secondary directories of a DSH multi-directory workspace environment).
   */
  isPolicyAdditionalRoot(
    policy: SandboxExecutionPolicy | undefined,
    hostPath: string
  ): boolean {
    const roots = policy?.additionalWritableRoots;
    if (!roots || roots.length === 0) return false;
    const targetPosix = toPosixHostPath(this.canonicalizeHostPath(hostPath));
    for (const root of roots) {
      if (!root) continue;
      const rootPosix = toPosixHostPath(this.canonicalizeHostPath(root));
      if (isSubpathOrEqual(targetPosix, rootPosix)) {
        return true;
      }
    }
    return false;
  }

  private isConfiguredExtraMount(hostDir?: string): boolean {
    if (!hostDir) return false;
    const target = toPosixHostPath(this.canonicalizeHostPath(hostDir));
    return this.config.extraMounts.some(
      (m) => toPosixHostPath(this.canonicalizeHostPath(m.hostDir)) === target
    );
  }

  /**
   * Synchronize `policy.additionalWritableRoots` (including DSH v0.4 multi-directory workspace
   * environments registered through `sandboxPolicy.registerWritableRoot`) onto `cell`:
   * - Mounts each existing extra directory (`'ro'` under `read-only`, `'cow'` otherwise)
   * - Unmounts previously mounted dynamic policy directories when they are removed from the
   *   workspace environment, unless kept alive by a static `extraMounts` entry or session grant.
   */
  private syncPolicyAdditionalRoots(
    cell: HarnessCell,
    policy: SandboxExecutionPolicy
  ): Set<string> {
    const activeGuests = new Set<string>();
    const desiredDirs = new Set<string>();
    const wsPosix = toPosixHostPath(this.canonicalizeHostPath(cell.workspaceHostDir));
    const dshHomeHostDir = cell.layout.getByKind('dsh-home')[0]?.hostDir;
    const dshPosix = dshHomeHostDir
      ? toPosixHostPath(this.canonicalizeHostPath(dshHomeHostDir))
      : undefined;
    const mountMode: HostMountMode = policy.mode === 'read-only' ? 'ro' : 'cow';

    if (policy.additionalWritableRoots) {
      for (const extraRoot of policy.additionalWritableRoots) {
        if (!extraRoot || !directoryExists(extraRoot)) continue;
        const canonicalExtra = this.canonicalizeHostPath(extraRoot);
        const extraPosix = toPosixHostPath(canonicalExtra);
        if (isSubpathOrEqual(extraPosix, wsPosix)) continue;
        if (dshPosix && isSubpathOrEqual(extraPosix, dshPosix)) continue;
        const entry = cell.ensureHostMount(extraRoot, mountMode);
        activeGuests.add(entry.canonicalGuestPath);
        desiredDirs.add(canonicalExtra);
      }
    }

    const prevDirs = this.policyExtraRootsByCell.get(cell);
    if (prevDirs && prevDirs.size > 0) {
      const sessionKey = this.sessionKeyOf(policy);
      const grantedWriteDirs = new Set(
        this.accessGrants
          .listGrants(sessionKey)
          .filter((g) => g.access === 'write')
          .map((g) => toPosixHostPath(this.canonicalizeHostPath(g.grantDir)))
      );
      for (const oldDir of prevDirs) {
        if (desiredDirs.has(oldDir)) continue;
        if (this.isConfiguredExtraMount(oldDir)) continue;
        const oldPosix = toPosixHostPath(oldDir);
        if (grantedWriteDirs.has(oldPosix)) continue;
        try {
          cell.unmountExtraHostDir(oldDir);
        } catch {
          // ignore if already unmounted
        }
      }
    }

    this.policyExtraRootsByCell.set(cell, desiredDirs);
    return activeGuests;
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
      // Walk up to the deepest existing ancestor so non-existent files under symlinked
      // roots (e.g. macOS `/var/...` -> `/private/var/...`) still match canonical mounts.
      let cursor = resolved;
      const tail: string[] = [];
      while (true) {
        const parent = path.dirname(cursor);
        if (parent === cursor) return resolved;
        tail.push(path.basename(cursor));
        cursor = parent;
        try {
          const real = fs.realpathSync(cursor);
          return path.join(real, ...tail.reverse());
        } catch {
          // continue walking up
        }
      }
    }
  }

  private expandHostPathVariants(rawPath: string): readonly string[] {
    const cached = this.hostPathVariantsCache.get(rawPath);
    if (cached) return cached;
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
    const result = Array.from(out);
    if (this.hostPathVariantsCache.size >= 512) {
      this.hostPathVariantsCache.clear();
    }
    this.hostPathVariantsCache.set(rawPath, result);
    return result;
  }

  private assertActive(): void {
    if (this.disposed) {
      throw new Error('NanocellService has been disposed');
    }
  }
}

function directoryExists(dir: string): boolean {
  try {
    return fs.statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

/** O(1)-best-case check whether `dir` contains at least one direct visible subdirectory. */
function hasVisibleSubdirectory(dir: string, includeHidden: boolean): boolean {
  let handle: fs.Dir | undefined;
  try {
    handle = fs.opendirSync(dir);
    let entry: fs.Dirent | null;
    while ((entry = handle.readSync()) !== null) {
      if (!includeHidden && entry.name.startsWith('.')) continue;
      if (entry.isDirectory()) return true;
      if (entry.isSymbolicLink()) {
        try {
          if (fs.statSync(path.join(dir, entry.name)).isDirectory()) return true;
        } catch {
          // Ignore broken symlink
        }
      }
    }
    return false;
  } catch {
    return false;
  } finally {
    try {
      handle?.closeSync();
    } catch {
      // Ignore close error
    }
  }
}

function hostPathKey(dir: string): string {
  let resolved = path.resolve(dir);
  try {
    resolved = fs.realpathSync(resolved);
  } catch {
    // Missing path: fall back to the lexical spelling.
  }
  const posix = toPosixHostPath(resolved);
  return process.platform === 'win32' ? posix.toLowerCase() : posix;
}

/**
 * Merge the configured `extraMounts` with the default read-only skill roots:
 * the shared agents home (`$DSH_AGENTS_HOME` / `~/.agents`), the real `~/.dsh/skills`
 * user-dsh root, and DSH's built-in `@deepseek-ai/dsh-agent-preset/skills` directory.
 * The built-in skills live at `.dsh/preset-skills` so they cannot shadow the user root.
 * Explicit mounts win on duplicate host directories or guest paths.
 */
function buildEffectiveExtraMounts(
  config: ResolvedNanocellPluginConfig,
  installAnchor?: string
): NanocellExtraMountConfig[] {
  const mounts: NanocellExtraMountConfig[] = [...config.extraMounts];

  const hasHost = (hostDir: string): boolean => {
    const key = hostPathKey(hostDir);
    return mounts.some((mount) => hostPathKey(mount.hostDir) === key);
  };
  const hasGuest = (guestPath: string): boolean => {
    const normalized = normalizePath(guestPath);
    return mounts.some(
      (mount) => mount.guestPath !== undefined && normalizePath(mount.guestPath) === normalized
    );
  };
  const add = (hostDir: string, mode: 'ro' | 'cow', guestPath: string): void => {
    if (!directoryExists(hostDir) || hasHost(hostDir) || hasGuest(guestPath)) return;
    mounts.push({ hostDir, mode, guestPath });
  };

  if (config.mountAgentsHome) {
    add(
      resolveAgentsHome(config.agentsHome),
      config.agentsHomeMode,
      config.agentsHomeGuestPath ?? joinPath(config.agentHome, '.agents')
    );
  }

  if (config.mountDshHome) {
    // DSH's user-dsh skill root: create the real host `~/.dsh/skills` when missing so the
    // default read-only mount always has a place to attach, then mount it at its canonical
    // guest path separately from the built-in preset-skills mount.
    const dshHomeDir = resolveDshHome(config.dshHome);
    if (directoryExists(dshHomeDir)) {
      const userSkillsDir = path.join(dshHomeDir, 'skills');
      if (!directoryExists(userSkillsDir)) {
        try {
          fs.mkdirSync(userSkillsDir, { recursive: true });
        } catch {
          // Leave the default mount disabled when the host directory cannot be created.
        }
      }
      add(userSkillsDir, 'ro', joinPath(config.agentHome, '.dsh', 'skills'));
    }
  }

  if (config.mountDshSkills) {
    const skillsDir = resolveDshSkillsDir({
      configured: config.dshSkillsDir,
      installAnchor,
      env: process.env,
      anchors: [process.argv[1], import.meta.url],
    });
    if (skillsDir) {
      add(
        skillsDir,
        config.dshSkillsMode,
        config.dshSkillsGuestPath ?? joinPath(config.agentHome, '.dsh', 'preset-skills')
      );
    }
  }

  return mounts;
}

const DSH_PLUGIN_PKG_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function loadOptionalNanocellConfig(
  config: ResolvedNanocellPluginConfig,
  storage: NanocellStoragePaths
): NanocellConfigFile | undefined {
  if (!config.configFile) return undefined;
  const explicit = typeof config.configFile === 'string' ? config.configFile : undefined;
  const configPath = resolveNanocellConfigPath(explicit, config.cwd, { storage });
  if (!configPath) return undefined;
  return loadNanocellConfig(configPath);
}

function mergeConfigWithFile(
  resolved: ResolvedNanocellPluginConfig,
  raw: NanocellPluginConfig,
  fileCfg: NanocellConfigFile | undefined
): ResolvedNanocellPluginConfig {
  if (!fileCfg) return resolved;

  const mergedToolboxes: Record<string, boolean | NanocellToolboxPluginConfig> = {};
  for (const [key, entry] of Object.entries(fileCfg.toolboxes)) {
    mergedToolboxes[key] = {
      enabled: entry.enabled,
      source: entry.source,
      ...(entry.preset !== undefined ? { preset: entry.preset } : {}),
      ...(entry.include !== undefined ? { include: entry.include } : {}),
      ...(entry.exclude !== undefined ? { exclude: entry.exclude } : {}),
      ...(entry.aliases !== undefined ? { aliases: entry.aliases } : {}),
      ...(entry.verifySha256 !== undefined ? { verifySha256: entry.verifySha256 } : {}),
      ...(entry.allowOverride !== undefined ? { allowOverride: entry.allowOverride } : {}),
    };
  }
  for (const [key, entry] of Object.entries(resolved.toolboxes)) {
    mergedToolboxes[key] = entry;
  }

  const fileSkills: Array<string | NanocellSkillMountConfig> = fileCfg.skills.map((s) => ({
    ...(s.hostDir !== undefined ? { hostDir: s.hostDir } : {}),
    ...(s.guestPath !== undefined ? { guestPath: s.guestPath } : {}),
    ...(s.mode !== undefined ? { mode: s.mode } : {}),
    ...(s.strict !== undefined ? { strict: s.strict } : {}),
  }));

  const mergedOs =
    raw.os !== undefined
      ? resolved.os
      : fileCfg.os !== undefined
        ? fileCfg.os.enabled === false
          ? false
          : {
              ...(fileCfg.os.enabled !== undefined ? { enabled: fileCfg.os.enabled } : {}),
              ...(fileCfg.os.backend !== undefined ? { backend: fileCfg.os.backend } : {}),
              ...(fileCfg.os.distro !== undefined ? { distro: fileCfg.os.distro } : {}),
              ...(fileCfg.os.distroCacheDir !== undefined
                ? { distroCacheDir: fileCfg.os.distroCacheDir }
                : {}),
              ...(fileCfg.os.network !== undefined ? { network: fileCfg.os.network } : {}),
              ...(fileCfg.os.persist !== undefined ? { persist: fileCfg.os.persist } : {}),
              ...(fileCfg.os.memoryMiB !== undefined ? { memoryMiB: fileCfg.os.memoryMiB } : {}),
            }
        : resolved.os;

  const mergedEnv =
    fileCfg.env || resolved.env ? { ...(fileCfg.env ?? {}), ...(resolved.env ?? {}) } : undefined;

  const mergedStorage = mergeNanocellStorageInputs(fileCfg.storage, resolved.storage);

  return {
    ...resolved,
    ...(mergedStorage !== undefined ? { storage: mergedStorage } : {}),
    timezone: raw.timezone ?? fileCfg.timezone ?? resolved.timezone,
    env: mergedEnv,
    os: mergedOs,
    skills: [...fileSkills, ...resolved.skills],
    toolboxes: mergedToolboxes,
  };
}

function isLikelyPathSource(source: string): boolean {
  return (
    source.startsWith('.') ||
    source.startsWith('/') ||
    source.startsWith('~') ||
    path.isAbsolute(source)
  );
}

function pickToolboxResolveDir(source: string, fallbackBaseDir: string): string {
  if (isLikelyPathSource(source)) {
    return fallbackBaseDir;
  }
  // Prefer resolving installed optionalDependencies (e.g. `@nanocell/toolbox-office`) from
  // `@nanocell/dsh-nanocell`'s own package directory first, falling back to `fallbackBaseDir`.
  try {
    resolveToolboxManifestPath(source, DSH_PLUGIN_PKG_DIR);
    return DSH_PLUGIN_PKG_DIR;
  } catch {
    return fallbackBaseDir;
  }
}

function buildActiveToolboxPlugins(
  config: ResolvedNanocellPluginConfig,
  discovered: readonly DiscoveredToolboxRecord[],
  configDir?: string
): { toolboxPlugins: HarnessCellPluginInput[]; toolboxNames: string[] } {
  const toolboxPlugins: HarnessCellPluginInput[] = [];
  const toolboxNames: string[] = [];
  const handledKeys = new Set<string>();
  const baseDir = configDir ?? config.cwd;

  for (const record of discovered) {
    handledKeys.add(record.info.key);
    handledKeys.add(record.info.id);
    if (!record.info.enabled) continue;
    const cfg = record.configOptions;
    toolboxPlugins.push(
      createToolboxPlugin(record.manifest, {
        ...(record.info.activePreset !== undefined ? { preset: record.info.activePreset } : {}),
        ...(cfg?.include !== undefined ? { include: cfg.include } : {}),
        ...(cfg?.commands !== undefined ? { commands: cfg.commands } : {}),
        ...(cfg?.exclude !== undefined ? { exclude: cfg.exclude } : {}),
        ...(cfg?.aliases !== undefined ? { aliases: cfg.aliases } : {}),
        ...(cfg?.verifySha256 !== undefined ? { verifySha256: cfg.verifySha256 } : {}),
        ...(cfg?.allowOverride !== undefined ? { allowOverride: cfg.allowOverride } : {}),
        resolveFromDir: record.resolveFromDir,
      })
    );
    toolboxNames.push(record.info.key);
  }

  // Fallback for any explicitly configured toolbox entry whose manifest couldn't be pre-scanned
  // (preserves clear load-time error diagnostics on misconfigured explicit entries).
  for (const [key, entry] of Object.entries(config.toolboxes)) {
    if (handledKeys.has(key) || entry === false) continue;
    const cfg: NanocellToolboxPluginConfig = entry === true ? { enabled: true } : entry;
    if (cfg.enabled === false) continue;
    const source = cfg.source?.trim() || `@nanocell/toolbox-${key}`;
    const resolveFromDir = pickToolboxResolveDir(source, baseDir);
    toolboxPlugins.push(
      createToolboxPlugin(source, {
        ...(cfg.preset !== undefined ? { preset: cfg.preset } : {}),
        ...(cfg.include !== undefined ? { include: cfg.include } : {}),
        ...(cfg.commands !== undefined ? { commands: cfg.commands } : {}),
        ...(cfg.exclude !== undefined ? { exclude: cfg.exclude } : {}),
        ...(cfg.aliases !== undefined ? { aliases: cfg.aliases } : {}),
        ...(cfg.verifySha256 !== undefined ? { verifySha256: cfg.verifySha256 } : {}),
        ...(cfg.allowOverride !== undefined ? { allowOverride: cfg.allowOverride } : {}),
        resolveFromDir,
      })
    );
    toolboxNames.push(key);
  }

  return { toolboxPlugins, toolboxNames };
}
