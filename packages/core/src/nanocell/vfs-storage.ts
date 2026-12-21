import * as path from 'node:path';
import {
  NativeVfsAdapter,
  isNativeVfsAdapter,
  type HostMountInfo,
  type HostMountMode,
  type JsPtcToolSpec,
  type JsVirtualBinOptions,
  type NativeEngineHandle,
  type NativePtcRegistryHandle,
} from '@nanocell/native';
import {
  normalizePath,
  type CommitResult,
  type DiffEntry,
  type Vfs,
  type VfsQuota,
} from '@nanocell/vfs';
import type { AuditSink } from '@nanocell/wasi-host';
import {
  resolveMountMode,
  type NanocellMountConfig,
  type NanocellOptions,
} from './types.js';

function isReservedMountPath(normGuest: string): boolean {
  return normGuest === '/' || normGuest === '/dev' || normGuest.startsWith('/dev/');
}

/**
 * Encapsulates Rust-backed `NativeVfsAdapter` initialization, dynamic host/memory/alias mounts,
 * read-only virtual layers (`/usr/bin`, `/usr/lib/nanocell`, `<homeDir>/nanocell/tools`),
 * and CoW overlay operations.
 */
export class NanocellVfsStorage {
  readonly vfs: Vfs;
  readonly nativeVfs: NativeVfsAdapter | null;
  readonly ownsVfs: boolean;

  private readonly quota?: VfsQuota;
  private readonly auditSink: AuditSink;

  constructor(
    opts: NanocellOptions,
    workDir: string,
    homeDir: string,
    auditSink: AuditSink
  ) {
    this.quota = opts.quota;
    this.auditSink = auditSink;
    const hostDirMode = resolveMountMode(
      { mode: opts.hostDirMode, ro: opts.hostDirRo },
      'cow'
    );

    if (opts.vfs) {
      this.vfs = opts.vfs;
      this.nativeVfs = isNativeVfsAdapter(opts.vfs) ? opts.vfs : null;
      this.ownsVfs = false;
    } else if (opts.hostDir) {
      if (hostDirMode === 'ro' && workDir !== '/') {
        const nativeSqlite = NativeVfsAdapter.sqlite({
          filename: ':memory:',
          quota: opts.quota,
        });
        this.vfs = nativeSqlite;
        this.nativeVfs = nativeSqlite;
        this.mount({
          hostDir: opts.hostDir,
          guestPath: workDir,
          mode: 'ro',
          upperDbFilename: opts.overlayDbFilename,
        });
      } else {
        const nativeOverlay = NativeVfsAdapter.overlay({
          lowerDir: opts.hostDir,
          upperFilename: opts.overlayDbFilename ?? ':memory:',
          quota: opts.quota,
          mountPoint: workDir,
        });
        const effectiveNative =
          hostDirMode === 'ro'
            ? nativeOverlay.withPolicy({ rules: [], defaultAccess: 'ro' })
            : nativeOverlay;
        this.vfs = effectiveNative;
        this.nativeVfs = effectiveNative;
      }
      this.ownsVfs = true;
    } else {
      const nativeSqlite = NativeVfsAdapter.sqlite({
        filename: opts.sqliteFilename ?? ':memory:',
        quota: opts.quota,
      });
      this.vfs = nativeSqlite;
      this.nativeVfs = nativeSqlite;
      this.ownsVfs = true;
    }

    if (opts.mounts && opts.mounts.length > 0) {
      for (const m of opts.mounts) {
        this.mount(m);
      }
    }

    if (workDir !== '/' && !this.vfs.exists(workDir)) {
      this.vfs.mkdir(workDir, { recursive: true });
    }
    const isReadOnlyRoot = Boolean(opts.hostDir && hostDirMode === 'ro' && workDir === '/');
    if (homeDir !== '/' && !isReadOnlyRoot && !this.vfs.exists(homeDir)) {
      try {
        this.vfs.mkdir(homeDir, { recursive: true });
      } catch {
        // Ignore if custom caller-supplied VFS is read-only
      }
    }
    const hasExplicitTmpMount =
      workDir === '/tmp' ||
      homeDir === '/tmp' ||
      Boolean(opts.mounts?.some((m) => normalizePath(m.guestPath) === '/tmp'));
    if (!isReadOnlyRoot && !hasExplicitTmpMount) {
      if (this.nativeVfs) {
        this.nativeVfs.mountTmpfs('/tmp');
      } else if (!this.vfs.exists('/tmp')) {
        try {
          this.vfs.mkdir('/tmp', { recursive: true, mode: 0o777 });
        } catch {
          // Ignore if custom caller-supplied VFS is read-only
        }
      }
    }
  }

  private requireNative(opName: string): NativeVfsAdapter {
    if (!this.nativeVfs) {
      throw new Error(`${opName}() requires a native VFS backend`);
    }
    return this.nativeVfs;
  }

  mountBuiltinStdlib(): void {
    this.nativeVfs?.mountBuiltinStdlib();
  }

  syncPtcTools(ptcToolsDir: string, specs: JsPtcToolSpec[]): void {
    this.nativeVfs?.syncPtcTools(ptcToolsDir, specs);
  }

  syncPtcRegistry(ptcToolsDir: string, registry: NativePtcRegistryHandle): void {
    this.nativeVfs?.syncPtcRegistry(ptcToolsDir, registry);
  }

  syncVirtualBin(catalog: Record<string, string[]>): void {
    this.nativeVfs?.syncVirtualBin(catalog);
  }

  syncVirtualBinFromEngine(
    engine?: NativeEngineHandle,
    opts?: JsVirtualBinOptions
  ): string[] {
    return this.nativeVfs ? this.nativeVfs.syncVirtualBinFromEngine(engine, opts) : [];
  }

  mountVirtualHostDir(guestPath: string, hostDir: string): void {
    this.nativeVfs?.mountVirtualHostDir(guestPath, path.resolve(hostDir));
  }

  diffFromHost(guestPath?: string): DiffEntry[] {
    const native = this.requireNative('diffFromHost');
    if (!native.hasOverlay() && !guestPath) {
      throw new Error('diffFromHost() requires at least one CoW host mount');
    }
    return native.diffFromLower(guestPath);
  }

  commitToHost(opts?: { checkCaseConflicts?: boolean; guestPath?: string }): CommitResult {
    const native = this.requireNative('commitToHost');
    if (!native.hasOverlay() && !opts?.guestPath) {
      throw new Error('commitToHost() requires at least one CoW host mount');
    }
    return native.commitToHost(opts);
  }

  discardOverlay(guestPath?: string): void {
    const native = this.requireNative('discardOverlay');
    if (!native.hasOverlay() && !guestPath) {
      throw new Error('discardOverlay() requires at least one CoW host mount');
    }
    native.discardOverlay(guestPath);
  }

  mountMemory(guestPath: string, opts?: { quota?: VfsQuota }): void {
    const normGuest = normalizePath(guestPath);
    if (isReservedMountPath(normGuest)) {
      throw new Error(`Cannot mount memory VFS at reserved path '${normGuest}'`);
    }
    this.requireNative('mountMemory').mountMemory(normGuest, opts?.quota);
  }

  mountAlias(aliasGuestPath: string, existingGuestPath: string): void {
    const normAlias = normalizePath(aliasGuestPath);
    const normExisting = normalizePath(existingGuestPath);
    if (isReservedMountPath(normAlias)) {
      throw new Error(`Cannot mount alias at reserved path '${normAlias}'`);
    }
    this.requireNative('mountAlias').mountAlias(normAlias, normExisting);
  }

  mount(cfg: NanocellMountConfig): HostMountInfo {
    const absHost = path.resolve(cfg.hostDir);
    const normGuest = normalizePath(cfg.guestPath);
    const mode: HostMountMode = resolveMountMode(cfg, 'cow');

    this.requireNative('mount').mountHostDir({
      guestPath: normGuest,
      hostDir: absHost,
      mode,
      upperFilename: cfg.upperDbFilename,
      quota: this.quota,
      validateWindowsFilenames: cfg.validateWindowsFilenames,
    });
    return { guestPath: normGuest, hostDir: absHost, mode };
  }

  unmount(guestPath: string): void {
    const normGuest = normalizePath(guestPath);
    this.requireNative('unmount').unmount(normGuest);
    this.auditSink({
      ts: Date.now(),
      kind: 'mount.unmounted',
      guestPath: normGuest,
    });
  }

  listMounts(): HostMountInfo[] {
    return this.nativeVfs ? this.nativeVfs.listMounts() : [];
  }

  close(): void {
    if (this.ownsVfs) {
      this.vfs.close();
    }
  }
}
