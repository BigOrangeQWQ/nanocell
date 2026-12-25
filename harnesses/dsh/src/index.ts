import type { Context, Plugin } from '@deepseek-ai/cordis';
import { registerHostAccessTool } from './access-tool.js';
import {
  NanocellPluginConfigSchema,
  resolvePluginConfig,
  type NanocellPluginConfig,
} from './config.js';
import { NanocellFileSystem } from './fs-provider.js';
import { NanocellPtcRuntime } from './ptc-runtime.js';
import { NanocellService } from './service.js';
import { NanocellShellExecutor } from './shell-provider.js';
import { registerNanocellSystemPrompt } from './system-prompt.js';

export { registerHostAccessTool } from './access-tool.js';
export {
  NANOCELL_PROMPT_CONTEXT_NAME,
  NANOCELL_PROMPT_SECTION_NAME,
  buildNanocellPromptSection,
  buildNanocellRuntimeContext,
  registerNanocellSystemPrompt,
} from './system-prompt.js';
export {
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
  type AccessDecideResponse,
  type AccessListDirsParams,
  type AccessListDirsPayload,
  type AccessListDirsResponse,
  type AccessListParams,
  type AccessListPayload,
  type AccessListResponse,
  type AccessRevokeParams,
  type AccessRevokeResponse,
  type AccessRpcResult,
  type AccessSandboxMode,
  type AccessSetGrantParams,
  type AccessSetGrantResponse,
  type AccessibleMountInfo,
  type HostSubdirEntry,
  type NanocellExecTimingEvent,
  type NanocellExecTimingStatus,
  type ScannedToolboxInfo,
  type ToolboxBilingualText,
  type ToolboxComponentSummary,
  type ToolboxOrigin,
  type ToolboxSetEnabledParams,
  type ToolboxesListPayload,
  type ToolboxesListResponse,
  type ToolboxSetEnabledResponse,
} from './protocol.js';
export {
  loadPersistedToolboxStates,
  resolveToolboxesStatePath,
  savePersistedToolboxStates,
  scanWasiToolboxes,
  type DiscoveredToolboxRecord,
  type PersistedToolboxEntry,
  type PersistedToolboxesState,
  type ScanToolboxesOptions,
} from './toolbox-scanner.js';
export {
  DEFAULT_DIFF_BASIS_MAX_BYTES,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_MAX_TIMEOUT_MS,
  DEFAULT_TIMEOUT_MS,
  NanocellPluginConfigSchema,
  disabledWasmFromConfig,
  resolveDshStoragePaths,
  resolveEffectiveOsConfig,
  resolvePluginConfig,
  type NanocellExtraMountConfig,
  type NanocellOsPluginConfig,
  type NanocellPluginConfig,
  type NanocellSkillMountConfig,
  type NanocellToolboxPluginConfig,
  type ResolvedNanocellPluginConfig,
} from './config.js';
export { BoundedOutputCollector } from './output-buffer.js';
export { DEFAULT_SESSION_KEY, NanocellService, type TrackedExecution } from './service.js';
export { NanocellFileSystem } from './fs-provider.js';
export { NanocellPtcRuntime, NANOCELL_PTC_EXECUTION_INSTRUCTIONS } from './ptc-runtime.js';
export { NanocellShellExecutor } from './shell-provider.js';
export {
  AccessGrantStore,
  DEFAULT_AGENT_HOME,
  DEFAULT_DSH_DENY_SUBPATHS,
  DEFAULT_DSH_MOUNT,
  DEFAULT_HOST_MOUNT_PREFIX,
  DEFAULT_TMP_MOUNT,
  DEFAULT_TMP_QUOTA,
  DEFAULT_WORKSPACE_MOUNT,
  HarnessCell,
  HarnessCellManager,
  MountLayout,
  PathMapper,
  buildMirroredPolicy,
  computeInternalStorageDenySubpaths,
  isSubpathOrEqual,
  promoteToGrantDirectory,
  resolvePolicyAccess,
  toPosixHostPath,
  type AccessChangeListener,
  type AccessGrantSnapshot,
  type AccessGrantStoreOptions,
  type AccessRequestHandler,
  type ExtraHostMountSpec,
  type HostAccessDecision,
  type HostAccessGrant,
  type HostAccessKind,
  type HostAccessRequest,
  type HostAccessRequestSource,
  type HostAccessRequestStatus,
  type ManagedMountEntry,
  type MirroredPolicySpec,
  type MountAccessLevel,
  type MountLayerKind,
  type RequestHostAccessInput,
  type RequestHostAccessResult,
  type WorkspaceSyncMode,
} from '@nanocell/harness-runtime';

function isServiceSlotOccupied(ctx: Context, serviceName: string): boolean {
  const rawGet = ctx.get as unknown as (name: string, strict?: boolean) => unknown;
  return rawGet.call(ctx, serviceName, false) !== undefined;
}

/**
 * Mount a Cordis service provider (`NanocellFileSystem`, `NanocellShellExecutor`, or
 * `NanocellPtcRuntime`) once the target service slot (`'fs'`, `'shell'`, or `'ptcRuntime'`) is free.
 *
 * During a live hot-swap (`cordis.patch.yml` disabling `fs-sandbox` / `bash-sandbox` / `ptc-runtime`
 * and inserting `dsh-nanocell` without restarting DSH), the outgoing provider's fiber may still
 * be in `FiberState.UNLOADING` running async disposers when `dshNanocell.apply()` runs.
 * Calling `ctx.plugin(provider)` immediately would throw `service "<name>" has been registered`
 * and leave `dsh-nanocell` permanently FAILED once the old provider finishes unloading.
 * Waiting for `internal/service` to clear the slot makes live hot-swapping seamless.
 */
function mountProviderWhenSlotFree(
  ctx: Context,
  serviceName: 'fs' | 'shell' | 'ptcRuntime',
  plugin: Plugin
): void {
  if (!isServiceSlotOccupied(ctx, serviceName)) {
    ctx.plugin(plugin);
    return;
  }

  let mounted = false;
  let disposed = false;
  let stopListener: (() => void) | undefined;

  const tryMount = (): void => {
    if (mounted || disposed) return;
    if (isServiceSlotOccupied(ctx, serviceName)) return;
    mounted = true;
    stopListener?.();
    stopListener = undefined;
    ctx.plugin(plugin);
  };

  ctx.effect(
    () => () => {
      disposed = true;
      stopListener?.();
      stopListener = undefined;
    },
    `nanocell:await-${serviceName}-slot`
  );

  stopListener = ctx.on('internal/service', (name, value) => {
    if (name !== serviceName || value !== undefined) return;
    queueMicrotask(tryMount);
  });

  // Catch the edge case where the slot cleared right before the listener attached
  queueMicrotask(tryMount);
}

/**
 * DeepSeek Harness (Cordis) umbrella plugin for Nanocell.
 *
 * Registers:
 * - `ctx.nanocell` ({@link NanocellService}): manages the 3-layer + `/tmp` + browse-only `/host`
 *   mount layout, bidirectional VFS symlink mirrors, session host-access grants, `/nanocell-access`
 *   owner RPC channel, and Cordis lifecycle reclamation.
 * - `ctx.fs` ({@link NanocellFileSystem}): sandboxed filesystem provider (unless `provideFs: false`).
 * - `ctx.shell` ({@link NanocellShellExecutor}): Core Sandbox Brush shell provider (unless `provideShell: false`).
 * - `nanocell_request_host_access` tool on `ctx.tools` (when `ctx.tools` is present and `provideAccessTool !== false`).
 *
 * Every resource (mounts, symlinks, `/tmp` memory VFS, pending access requests, active executions,
 * SQLite handles) is bound to Cordis fiber effects and automatically reclaimed on unload or reload.
 */
export const dshNanocell: Plugin.Object<NanocellPluginConfig> = {
  name: 'dsh-nanocell',
  Config: NanocellPluginConfigSchema as unknown as Plugin.Base<NanocellPluginConfig>['Config'],
  apply(ctx: Context, rawConfig: NanocellPluginConfig = {}) {
    const resolved = resolvePluginConfig(rawConfig);
    ctx.plugin(NanocellService, rawConfig);
    // The bundle disables the shipped host-Node PTC runtime; provide the
    // Nanocell-backed QuickJS implementation instead (waiting for slot release
    // during live hot-swaps or hot-reloads).
    if (resolved.providePtc) {
      mountProviderWhenSlotFree(ctx, 'ptcRuntime', NanocellPtcRuntime);
    }
    if (resolved.provideFs) {
      mountProviderWhenSlotFree(ctx, 'fs', NanocellFileSystem);
    }
    if (resolved.provideShell) {
      mountProviderWhenSlotFree(ctx, 'shell', NanocellShellExecutor);
    }
    if (resolved.provideAccessTool) {
      registerHostAccessTool(ctx);
    }
    registerNanocellSystemPrompt(ctx);
  },
};

export default dshNanocell;
