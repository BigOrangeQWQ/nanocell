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
  private readonly extraVfsMounts = new Map<string, { readOnly: boolean }>();
  private _vfsEpoch = 0;

  get vfsEpoch(): number {
    return this._vfsEpoch;
  }

  bumpVfsEpoch(): void {
    this._vfsEpoch += 1;
  }

  constructor(
    opts: NanocellOptions,
    workDir: string,
    homeDir: string,
    auditSink: AuditSink
  ) {
    this.quota = opts.limits?.quota;
    this.auditSink = auditSink;
    const hostDirSpec =
      typeof opts.hostDir === 'string' ? { dir: opts.hostDir } : opts.hostDir;
    const hostDirMode = hostDirSpec
      ? resolveMountMode({ mode: hostDirSpec.mode, ro: hostDirSpec.ro }, 'cow')
      : 'cow';

    if (opts.runtime?.vfs) {
      this.vfs = opts.runtime.vfs;
      this.nativeVfs = isNativeVfsAdapter(opts.runtime.vfs) ? opts.runtime.vfs : null;
      this.ownsVfs = false;
    } else if (hostDirSpec) {
      if (hostDirMode === 'ro' && workDir !== '/') {
        const nativeSqlite = NativeVfsAdapter.sqlite({
          filename: ':memory:',
          quota: this.quota,
        });
        this.vfs = nativeSqlite;
        this.nativeVfs = nativeSqlite;
        this.mount({
          hostDir: hostDirSpec.dir,
          guestPath: workDir,
          mode: 'ro',
          upperDbFilename: hostDirSpec.upperDb,
        });
      } else {
        const nativeOverlay = NativeVfsAdapter.overlay({
          lowerDir: hostDirSpec.dir,
          upperFilename: hostDirSpec.upperDb ?? ':memory:',
          quota: this.quota,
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
        filename: opts.sqlite ?? ':memory:',
        quota: this.quota,
      });
      this.vfs = nativeSqlite;
      this.nativeVfs = nativeSqlite;
      this.ownsVfs = true;
    }

    if (workDir !== '/' && !this.vfs.exists(workDir)) {
      this.vfs.mkdir(workDir, { recursive: true });
    }
    const isReadOnlyRoot = Boolean(hostDirSpec && hostDirMode === 'ro' && workDir === '/');
    if (homeDir !== '/' && !isReadOnlyRoot && !this.vfs.exists(homeDir)) {
      try {
        this.vfs.mkdir(homeDir, { recursive: true });
      } catch {
        // Ignore if custom caller-supplied VFS is read-only
      }
    }
    const hasExplicitTmpMount = workDir === '/tmp' || homeDir === '/tmp';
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

  syncVirtualBinFromEngine(
    engine?: NativeEngineHandle,
    opts?: JsVirtualBinOptions
  ): string[] {
    return this.nativeVfs ? this.nativeVfs.syncVirtualBinFromEngine(engine, opts) : [];
  }

  mountVirtualHostDir(guestPath: string, hostDir: string): void {
    const norm = normalizePath(guestPath);
    this.nativeVfs?.mountVirtualHostDir(norm, path.resolve(hostDir));
    this.extraVfsMounts.set(norm, { readOnly: true });
    this._vfsEpoch += 1;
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
    const res = native.commitToHost(opts);
    this._vfsEpoch += 1;
    return res;
  }

  discardOverlay(guestPath?: string): void {
    const native = this.requireNative('discardOverlay');
    if (!native.hasOverlay() && !guestPath) {
      throw new Error('discardOverlay() requires at least one CoW host mount');
    }
    native.discardOverlay(guestPath);
    this._vfsEpoch += 1;
  }

  mountMemory(guestPath: string, opts?: { quota?: VfsQuota }): void {
    const normGuest = normalizePath(guestPath);
    if (isReservedMountPath(normGuest)) {
      throw new Error(`Cannot mount memory VFS at reserved path '${normGuest}'`);
    }
    this.requireNative('mountMemory').mountMemory(normGuest, opts?.quota);
    this.extraVfsMounts.set(normGuest, { readOnly: false });
    this._vfsEpoch += 1;
  }

  mountAlias(aliasGuestPath: string, existingGuestPath: string): void {
    const normAlias = normalizePath(aliasGuestPath);
    const normExisting = normalizePath(existingGuestPath);
    if (isReservedMountPath(normAlias)) {
      throw new Error(`Cannot mount alias at reserved path '${normAlias}'`);
    }
    this.requireNative('mountAlias').mountAlias(normAlias, normExisting);
    const targetMount = this.listMounts().find((m) => normalizePath(m.guestPath) === normExisting);
    this.extraVfsMounts.set(normAlias, { readOnly: targetMount?.mode === 'ro' });
    this._vfsEpoch += 1;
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
    this._vfsEpoch += 1;
    return { guestPath: normGuest, hostDir: absHost, mode };
  }

  unmount(guestPath: string): void {
    const normGuest = normalizePath(guestPath);
    this.requireNative('unmount').unmount(normGuest);
    this.extraVfsMounts.delete(normGuest);
    this._vfsEpoch += 1;
    this.auditSink({
      ts: Date.now(),
      kind: 'mount.unmounted',
      guestPath: normGuest,
    });
  }

  listMounts(): HostMountInfo[] {
    return this.nativeVfs ? this.nativeVfs.listMounts() : [];
  }

  /**
   * Return all active VFS mount descriptors (host mounts, memory mounts, alias mounts, and
   * virtual host directories) so OS Sandbox backends can mirror them consistently over 9p.
   */
  listAllVfsMounts(): Array<{ guestPath: string; readOnly: boolean }> {
    const byPath = new Map<string, boolean>();
    for (const m of this.listMounts()) {
      byPath.set(normalizePath(m.guestPath), m.mode === 'ro');
    }
    for (const [guestPath, meta] of this.extraVfsMounts.entries()) {
      if (!byPath.has(guestPath)) {
        byPath.set(guestPath, meta.readOnly);
      }
    }
    return Array.from(byPath.entries()).map(([guestPath, readOnly]) => ({
      guestPath,
      readOnly,
    }));
  }

  close(): void {
    if (this.ownsVfs) {
      this.vfs.close();
    }
  }
}
