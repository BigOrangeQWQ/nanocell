import {
  toNativePtcSpecs,
  type NativePtcRegistryHandle,
  type NativeWasmEngine,
} from '@nanocell/native';
import { normalizePath } from '@nanocell/vfs';
import type { HostCommandBus, PtcToolBus } from '@nanocell/wasi-host';
import type { NanocellStdlibOptions } from './types.js';
import type { NanocellVfsStorage } from './vfs-storage.js';

export const QUICKJS_SHELL_COMMANDS = ['node', 'qjs', 'js', 'ts', 'tsx'] as const;
export const PYTHON_SHELL_COMMANDS = ['python', 'python3'] as const;

export interface CliCatalogContext {
  commandBus: HostCommandBus;
  registerShellInterpreters: boolean;
  userRegisteredTools: ReadonlySet<string>;
  osAvailable: boolean;
  osDistro?: string;
  hasNativeEngine: boolean;
  getNativeEngine: () => NativeWasmEngine;
}

/**
 * Build and mount (or refresh) the read-only virtual `/usr/bin` directory directly in Rust
 * (`nanocell_core::mount_virtual_bin`), returning the sorted list of available CLI commands.
 */
export function syncVirtualBin(
  storage: NanocellVfsStorage,
  ctx: CliCatalogContext
): string[] {
  const rawDistro =
    typeof ctx.osDistro === 'string'
      ? ctx.osDistro
      : process.env.NANOCELL_OS_DISTRO?.trim() || 'debian';

  return storage.syncVirtualBinFromEngine(
    ctx.hasNativeEngine ? ctx.getNativeEngine().native : undefined,
    {
      hostCommands: ctx.commandBus.list(),
      userRegisteredTools: Array.from(ctx.userRegisteredTools),
      registerShellInterpreters: ctx.registerShellInterpreters,
      osAvailable: ctx.osAvailable,
      osDistro: rawDistro,
    }
  );
}

/**
 * Generate and mount (or atomically refresh) the read-only virtual `<homeDir>/nanocell/tools`
 * directory directly in Rust from `PtcToolBus`'s `NativePtcRegistry` (zero spec marshaling).
 */
export function syncVirtualPtcTools(
  storage: NanocellVfsStorage,
  ptcBus: PtcToolBus,
  ptcToolsDir: string
): void {
  const nativeHandle = ptcBus.nativeRegistry?.nativeHandle as
    | NativePtcRegistryHandle
    | undefined;
  if (nativeHandle) {
    storage.syncPtcRegistry(ptcToolsDir, nativeHandle);
    return;
  }
  storage.syncPtcTools(ptcToolsDir, toNativePtcSpecs(ptcBus.listSpecs()));
}

/**
 * Dynamically mount an external read-only host directory as a virtual stdlib layer.
 */
export function mountStdlibLayer(
  storage: NanocellVfsStorage,
  target: 'js' | 'py' | string,
  hostDir: string
): void {
  const guestPath =
    target === 'js'
      ? '/usr/lib/nanocell/ext/js'
      : target === 'py'
        ? '/usr/lib/nanocell/ext/py'
        : normalizePath(target);
  storage.mountVirtualHostDir(guestPath, hostDir);
}

/**
 * Mount the built-in read-only virtual `/usr/lib/nanocell` stdlib directly inside Rust
 * (zero JS string marshaling), plus any configured external stdlib host directories.
 */
export function syncVirtualStdlib(
  storage: NanocellVfsStorage,
  stdlib?: NanocellStdlibOptions
): void {
  storage.mountBuiltinStdlib();

  if (stdlib?.jsDir) {
    mountStdlibLayer(storage, 'js', stdlib.jsDir);
  }
  if (stdlib?.pyDir) {
    mountStdlibLayer(storage, 'py', stdlib.pyDir);
  }
  if (stdlib?.extraDirs) {
    for (const [guestPath, hostDir] of Object.entries(stdlib.extraDirs)) {
      mountStdlibLayer(storage, guestPath, hostDir);
    }
  }
}
