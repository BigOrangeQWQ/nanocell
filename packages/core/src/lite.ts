/**
 * `@nanocell/lite-core` entry point — pure L1 (QuickJS/Monty) + L2 (WASI 0.3 Brush/RIIR)
 * containerless sandbox with zero L3 fallback dependencies and size-optimized binaries.
 */

import {
  Nanocell,
  createNanocell as createFullNanocell,
  type NanocellOptions,
} from './nanocell.js';

export type LiteNanocellOptions = Omit<NanocellOptions, 'l3'>;

/**
 * Create a pure L1 + L2 Nanocell sandbox (`l3: false`, no L3 fallback).
 *
 * Pass `l3` only as `false` / `undefined`; if you need L3 Wasm-Linux or OS sandbox fallback,
 * install `@nanocell/core` instead.
 */
export function createNanocell(options: LiteNanocellOptions = {}): Nanocell {
  const raw = options as NanocellOptions;
  if (raw.l3 !== undefined && raw.l3 !== false) {
    throw new Error(
      'L3 execution is not available in @nanocell/lite-core; install @nanocell/core for L3 fallback.'
    );
  }
  return createFullNanocell({
    ...raw,
    l3: false,
  });
}

export {
  Nanocell,
  type MountDecision,
  type MountDecisionResult,
  type MountRequest,
  type MountRequestHandler,
  type MountRequestOptions,
  type MountRequestOutcome,
  type NanocellAtomicOptions,
  type NanocellExecOptions,
  type NanocellExecResult,
  type NanocellFs,
  type NanocellFsOps,
  type NanocellFsOptions,
  type NanocellJsExecResult,
  type NanocellMountConfig,
  type NanocellOptions,
  type NanocellPolicyView,
  type NanocellPtc,
  type NanocellPyExecResult,
  type NanocellSeedFilesOptions,
  type NanocellStdlibOptions,
  type SeedFileValue,
  type SeedFilesMap,
} from './nanocell.js';
export * from './router.js';
export * from './shell-shims.js';
export {
  MemoryVfs,
  MountVfs,
  OverlayVfs,
  SqliteVfs,
  VfsError,
  isHostNamespacePath,
  joinPath,
  normalizePath,
  toHostGuestPath,
  validateWindowsPath,
  type CommitResult,
  type DiffEntry,
  type MkdirOptions,
  type RmOptions,
  type SnapshotInfo,
  type Vfs,
  type VfsDirent,
  type VfsQuota,
  type VfsStat,
  type WriteFileOptions,
} from '@nanocell/vfs';
export {
  DEFAULT_PTC_NAMESPACE,
  HostAbortedError,
  HostCommandBus,
  HostTimeoutError,
  MemoryAuditLog,
  PRESET_PTC_NAMESPACE,
  PTC_ALL_MAX_TOOLS,
  PTC_ALL_MAX_TOOLS_PER_NAMESPACE,
  PTC_PROGRESSIVE_THRESHOLD,
  PTC_RECENCY_DECAY,
  PolicyVfs,
  PtcReply,
  PtcToolBus,
  VirtualDeviceRegistry,
  WasiBinaryRegistry,
  WasiHost,
  createDefaultDeviceRegistry,
  createPipeDeviceSpec,
  isPtcToolResponse,
  parsePtcToolsInput,
  registerDefaultDevices,
  resolveEffectivePtcNamespace,
  sanitizePtcNamespaceAlias,
  type AuditEvent,
  type AuditSink,
  type DefaultDevicesOptions,
  type HostCommandHandler,
  type PolicyVfsOptions,
  type PtcJsonParseOptions,
  type PtcJsonSchema,
  type PtcMcpServerDefinition,
  type PtcMcpToolDefinition,
  type PtcToolBusOptions,
  type PtcToolDefinition,
  type PtcToolHandler,
  type PtcToolRequest,
  type PtcToolResponse,
  type PtcToolSpec,
  type PtcToolUsageEntry,
  type PtcUsageSnapshot,
  type VirtualDeviceInstance,
  type VirtualDeviceIoContext,
  type VirtualDeviceSpec,
} from '@nanocell/wasi-host';
export { QuickJsRuntime, type QuickJsExecOptions, type QuickJsExecResult } from '@nanocell/runtime-quickjs';
export { MontyRuntime, type MontyExecOptions, type MontyExecResult } from '@nanocell/runtime-monty';
export {
  BrushRuntime,
  L2_DEFAULT_TOOLBOX_COMMANDS,
  L2_NATIVE_BUILTIN_COMMANDS,
  L2_WASM_TOOLBOX_COMMANDS,
  registerDefaultToolbox,
  UUTILS_COREUTILS_COMMANDS,
} from '@nanocell/runtime-brush';
export {
  NativeDeviceRegistryAdapter,
  NativeVfsAdapter,
  NativeWasmEngine,
  getSharedNativeEngine,
  configureSharedNativeEngine,
  resetSharedNativeEngine,
  isNativeVfsAdapter,
  type HostMountInfo,
  type HostMountMode,
  type MountHostDirOptions,
  type NativeBashExecOptions,
  type NativeBashExecResult,
} from '@nanocell/native';
