import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  joinPath,
  normalizePath,
  type HostMountMode,
  type Nanocell,
  type VfsQuota,
} from '@nanocell/core';

export const DEFAULT_AGENT_HOME = '/home/agent';
export const DEFAULT_WORKSPACE_MOUNT = '/home/agent/workspace';
export const DEFAULT_DSH_MOUNT = '/home/agent/.dsh';
export const DEFAULT_SKILLS_MOUNT = '/home/agent/.agents/skills';
export const DEFAULT_HOST_MOUNT_PREFIX = '/host';
export const DEFAULT_TMP_MOUNT = '/tmp';

/**
 * Guest prefixes reserved for sandbox internals that must never be clobbered by
 * root-level host-path mirror symlinks.
 */
const RESERVED_MIRROR_PREFIXES = [
  '/bin',
  '/dev',
  '/etc',
  '/home',
  '/host',
  '/mnt',
  '/proc',
  '/root',
  '/run',
  '/sbin',
  '/sys',
  '/tmp',
  '/usr',
] as const;

export type MountLayerKind = 'host-root' | 'dsh-home' | 'workspace' | 'extra-host' | 'tmp';

export interface ManagedMountEntry {
  readonly id: string;
  readonly kind: MountLayerKind;
  /** Canonical absolute guest mount path inside the sandbox VFS. */
  readonly canonicalGuestPath: string;
  /** Canonical realpath on the host OS (undefined for `/tmp`). */
  readonly hostDir?: string;
  /** Original un-realpathed absolute host directory when different from `hostDir` (e.g. macOS `/var` -> `/private/var`). */
  readonly rawHostDir?: string;
  /** Underlying mount mode (`'cow'`, `'ro'`, or `'memory'`). */
  readonly mountMode: HostMountMode | 'memory';
  /** VFS symlink alias paths pointing to `canonicalGuestPath`. */
  readonly aliases: readonly string[];
  /** Additional mount-point aliases sharing the exact same overlay via `cell.mountAlias`. */
  readonly mountAliases: readonly string[];
  /** Relative subpaths under this mount that must always be denied by policy. */
  readonly denySubpaths: readonly string[];
}

export interface HostMountLayerRequest {
  kind: Exclude<MountLayerKind, 'tmp' | 'host-root'>;
  hostDir: string;
  canonicalGuestPath?: string;
  mode: HostMountMode;
  upperDbFilename?: string;
  /** Relative subpaths under this mount to deny (e.g. `['.credentials.yaml']`). */
  denySubpaths?: readonly string[];
  /** Create VFS symlink mirrors (`<hostDir>` and `/host/<hostDir>`). Default: `true`. */
  mirrorSymlinks?: boolean;
}

/**
 * Convert an absolute host OS path into a normalized POSIX-style path suitable for
 * VFS symlink mirroring and `/host/<path>` mounting.
 * - POSIX paths stay `/foo/bar`
 * - Windows drive paths `C:\` become `/mnt/c` and `C:\Users\foo` become `/mnt/c/Users/foo`
 *   (so under `/host`, `C:\` mounts at `/host/mnt/c`).
 */
export function toPosixHostPath(absHostPath: string): string {
  const forward = absHostPath.replace(/\\/g, '/');
  const winDrive = /^([a-zA-Z]):(\/.*)?$/.exec(forward);
  if (winDrive) {
    const drive = winDrive[1]!.toLowerCase();
    const rest = winDrive[2] ?? '';
    return rest && rest !== '/' ? normalizePath(`/mnt/${drive}${rest}`) : `/mnt/${drive}`;
  }
  return normalizePath(forward.startsWith('/') ? forward : `/${forward}`);
}

/**
 * Canonicalize an existing host directory path via `realpathSync`, while also returning
 * the resolved lexical spelling so callers on macOS (`/var` vs `/private/var`) match both.
 */
export function resolveExistingHostDir(hostDir: string): {
  canonical: string;
  lexical: string;
} {
  const lexical = path.resolve(hostDir);
  if (!fs.existsSync(lexical)) {
    throw new Error(`Host directory does not exist: ${lexical}`);
  }
  const st = fs.statSync(lexical);
  if (!st.isDirectory()) {
    throw new Error(`Host path is not a directory: ${lexical}`);
  }
  const canonical = fs.realpathSync(lexical);
  return { canonical, lexical };
}

export function isSubpathOrEqual(candidate: string, prefix: string): boolean {
  const normCand = normalizePath(candidate);
  const normPrefix = normalizePath(prefix);
  if (normPrefix === '/') return true;
  return normCand === normPrefix || normCand.startsWith(`${normPrefix}/`);
}

function isReservedMirrorPath(posixPath: string): boolean {
  const norm = normalizePath(posixPath);
  if (norm === '/') return true;
  // Only the reserved roots themselves are off-limits. A descendant such as
  // `/tmp/ci/repo`, `/home/runner/work/repo`, or `/mnt/c/Users/alice/repo` is an
  // ordinary host path and must still receive a host-path mirror symlink — notably
  // on Linux, where `os.tmpdir()` and CI workspaces live under `/tmp` and `/home`.
  // Creating a mirror *inside* a reserved root never clobbers that root, and
  // `tryCreateMirrorSymlink` already refuses to overwrite any existing sandbox path.
  for (const prefix of RESERVED_MIRROR_PREFIXES) {
    if (norm === prefix) {
      return true;
    }
  }
  return false;
}

function dirnamePosix(p: string): string {
  const norm = normalizePath(p);
  if (norm === '/') return '/';
  const idx = norm.lastIndexOf('/');
  return idx <= 0 ? '/' : norm.slice(0, idx);
}

/**
 * Manages the 3-layer + `/tmp` mount layout on a {@link Nanocell} instance along with
 * bidirectional VFS symlink mirrors and deterministic reverse-order teardown disposers.
 */
export class MountLayout {
  readonly agentHome: string;
  readonly hostPrefix: string;
  readonly tmpPath: string;

  private readonly cell: Nanocell;
  private readonly entries = new Map<string, ManagedMountEntry>();
  private readonly createdSymlinks = new Map<string, string>(); // linkPath -> target
  private readonly createdMirrorDirs: string[] = [];
  private nextId = 1;
  private _revision = 0;

  /** Monotonically increasing revision bumped on every mount/unmount mutation. */
  get revision(): number {
    return this._revision;
  }

  constructor(
    cell: Nanocell,
    opts: {
      agentHome?: string;
      hostPrefix?: string;
      tmpPath?: string;
    } = {}
  ) {
    this.cell = cell;
    this.agentHome = normalizePath(opts.agentHome ?? DEFAULT_AGENT_HOME);
    this.hostPrefix = normalizePath(opts.hostPrefix ?? DEFAULT_HOST_MOUNT_PREFIX);
    this.tmpPath = normalizePath(opts.tmpPath ?? DEFAULT_TMP_MOUNT);

    // Ensure `$HOME` exists in the root VFS so `~` expansion works immediately in Bash.
    if (!this.cell.fs.privileged.exists(this.agentHome)) {
      this.cell.fs.privileged.mkdir(this.agentHome, { recursive: true, mode: 0o755 });
    }
  }

  /** All active mounts in deterministic guest-path order. */
  list(): ManagedMountEntry[] {
    return Array.from(this.entries.values()).sort((a, b) =>
      a.canonicalGuestPath.localeCompare(b.canonicalGuestPath)
    );
  }

  getByGuestPath(guestPath: string): ManagedMountEntry | undefined {
    return this.entries.get(normalizePath(guestPath));
  }

  getByKind(kind: MountLayerKind): ManagedMountEntry[] {
    return this.list().filter((e) => e.kind === kind);
  }

  /** Check whether a path already exists inside the sandbox VFS (privileged, bypassing policy). */
  guestPathExists(guestPath: string): boolean {
    const norm = normalizePath(guestPath);
    try {
      this.cell.fs.privileged.lstat(norm);
      return true;
    } catch {
      return false;
    }
  }

  findByHostDir(hostDir: string): ManagedMountEntry | undefined {
    const resolved = path.resolve(hostDir);
    let canonical = resolved;
    try {
      canonical = fs.realpathSync(resolved);
    } catch {
      // path may not exist yet; match lexical
    }
    const normCanonical = toPosixHostPath(canonical);
    const normLexical = toPosixHostPath(resolved);
    for (const entry of this.entries.values()) {
      if (!entry.hostDir) continue;
      const entryCanonical = toPosixHostPath(entry.hostDir);
      const entryRaw = entry.rawHostDir ? toPosixHostPath(entry.rawHostDir) : undefined;
      if (
        entryCanonical === normCanonical ||
        entryCanonical === normLexical ||
        entryRaw === normCanonical ||
        entryRaw === normLexical
      ) {
        return entry;
      }
    }
    return undefined;
  }

  /**
   * Mount a host filesystem root read-only under `this.hostPrefix` so agents can lazily
   * browse the host directory tree under `'list'` policy without exposing file contents
   * until explicit approval:
   * - Unix `'/'` -> `'/host'`
   * - Windows `'C:\\'` -> `'/host/mnt/c'`
   */
  mountHostRoot(hostRootDir = path.parse(process.cwd()).root): {
    entry: ManagedMountEntry;
    dispose: () => void;
  } {
    const { canonical, lexical } = resolveExistingHostDir(hostRootDir);
    const posixRoot = toPosixHostPath(canonical);
    const guestPath =
      posixRoot === '/' ? this.hostPrefix : joinPath(this.hostPrefix, posixRoot);
    if (this.entries.has(guestPath)) {
      throw new Error(`Host root mount already active at '${guestPath}'`);
    }

    const parentDir = dirnamePosix(guestPath);
    if (parentDir !== '/' && !this.cell.fs.privileged.exists(parentDir)) {
      this.cell.fs.privileged.mkdir(parentDir, { recursive: true, mode: 0o755 });
    }

    this.cell.mount({
      hostDir: canonical,
      guestPath,
      mode: 'ro',
    });

    const entry: ManagedMountEntry = {
      id: `mount-${this.nextId++}`,
      kind: 'host-root',
      canonicalGuestPath: guestPath,
      hostDir: canonical,
      rawHostDir: lexical !== canonical ? lexical : undefined,
      mountMode: 'ro',
      aliases: [],
      mountAliases: [],
      denySubpaths: [],
    };
    this.entries.set(guestPath, entry);
    this._revision += 1;

    let disposed = false;
    return {
      entry,
      dispose: () => {
        if (disposed) return;
        disposed = true;
        this.unmountEntry(guestPath);
      },
    };
  }

  hasHostRoot(): boolean {
    return this.getByKind('host-root').length > 0;
  }

  private isUnderHostRoot(guestPath: string): boolean {
    const norm = normalizePath(guestPath);
    for (const entry of this.entries.values()) {
      if (
        entry.kind === 'host-root' &&
        norm !== entry.canonicalGuestPath &&
        isSubpathOrEqual(norm, entry.canonicalGuestPath)
      ) {
        return true;
      }
    }
    return false;
  }

  /**
   * Mount an ephemeral in-memory `/tmp` VFS (with optional quota) and return a disposer
   * that unmounts and reclaims it.
   */
  mountTmp(quota?: VfsQuota): () => void {
    const guestPath = this.tmpPath;
    if (this.entries.has(guestPath)) {
      throw new Error(`Temporary mount already active at '${guestPath}'`);
    }
    this.cell.mountMemory(guestPath, { quota });
    try {
      this.cell.fs.privileged.chmod(guestPath, 0o1777);
    } catch {
      // Root of memory mount may ignore chmod; harmless
    }

    const entry: ManagedMountEntry = {
      id: `mount-${this.nextId++}`,
      kind: 'tmp',
      canonicalGuestPath: guestPath,
      mountMode: 'memory',
      aliases: [],
      mountAliases: [],
      denySubpaths: [],
    };
    this.entries.set(guestPath, entry);
    this._revision += 1;

    let disposed = false;
    return () => {
      if (disposed) return;
      disposed = true;
      this.unmountEntry(guestPath);
    };
  }

  /**
   * Mount a host directory layer (`dsh-home`, `workspace`, or `extra-host`) with
   * automatic bidirectional VFS symlink mirrors and return both the entry and a disposer.
   */
  mountHostLayer(req: HostMountLayerRequest): {
    entry: ManagedMountEntry;
    dispose: () => void;
  } {
    const { canonical, lexical } = resolveExistingHostDir(req.hostDir);
    const posixCanonical = toPosixHostPath(canonical);
    const posixLexical = toPosixHostPath(lexical);

    const canonicalGuestPath = normalizePath(
      req.canonicalGuestPath ??
        (req.kind === 'workspace'
          ? joinPath(this.agentHome, 'workspace')
          : req.kind === 'dsh-home'
            ? joinPath(this.agentHome, '.dsh')
            : joinPath(this.hostPrefix, posixCanonical))
    );

    if (this.entries.has(canonicalGuestPath)) {
      throw new Error(`Mount already exists at canonical guest path '${canonicalGuestPath}'`);
    }

    // Ensure parent directories exist in root VFS before mounting (skip when mounting nested under a host-root)
    const parentDir = dirnamePosix(canonicalGuestPath);
    const nestedUnderHostRoot = this.isUnderHostRoot(canonicalGuestPath);
    if (!nestedUnderHostRoot && parentDir !== '/' && !this.cell.fs.privileged.exists(parentDir)) {
      this.cell.fs.privileged.mkdir(parentDir, { recursive: true, mode: 0o755 });
    }

    this.cell.mount({
      hostDir: canonical,
      guestPath: canonicalGuestPath,
      mode: req.mode,
      upperDbFilename: req.upperDbFilename,
    });

    const aliases: string[] = [];
    const mountAliases: string[] = [];
    if (req.mirrorSymlinks !== false) {
      const candidates = this.computeMirrorCandidates(
        canonicalGuestPath,
        posixCanonical,
        posixLexical
      );
      for (const linkPath of candidates) {
        const underHostRoot = this.isUnderHostRoot(linkPath);
        if (underHostRoot) {
          // `/host` is a read-only mount of host `/`, so mount a live overlay alias instead of a symlink!
          try {
            this.cell.mountAlias(linkPath, canonicalGuestPath);
            mountAliases.push(linkPath);
          } catch {
            // ignore if mount alias cannot be attached
          }
        } else if (this.tryCreateMirrorSymlink(linkPath, canonicalGuestPath)) {
          aliases.push(linkPath);
        }
      }
    }

    const entry: ManagedMountEntry = {
      id: `mount-${this.nextId++}`,
      kind: req.kind,
      canonicalGuestPath,
      hostDir: canonical,
      rawHostDir: lexical !== canonical ? lexical : undefined,
      mountMode: req.mode,
      aliases,
      mountAliases,
      denySubpaths: [...(req.denySubpaths ?? [])],
    };
    this.entries.set(canonicalGuestPath, entry);
    this._revision += 1;

    let disposed = false;
    const dispose = () => {
      if (disposed) return;
      disposed = true;
      this.unmountEntry(canonicalGuestPath);
    };

    return { entry, dispose };
  }

  /** Unmount a specific managed mount by its canonical guest path (cleans up all aliases). */
  unmountByGuestPath(canonicalGuestPath: string): void {
    this.unmountEntry(normalizePath(canonicalGuestPath));
  }

  /**
   * Unmount every managed mount and remove all created symlink mirrors in reverse order.
   */
  disposeAll(): void {
    const guestPaths = Array.from(this.entries.keys()).reverse();
    for (const gp of guestPaths) {
      this.unmountEntry(gp);
    }
    this.pruneEmptyMirrorDirs();
  }

  private computeMirrorCandidates(
    canonicalGuestPath: string,
    posixCanonical: string,
    posixLexical: string
  ): string[] {
    const out: string[] = [];
    const seen = new Set<string>([canonicalGuestPath]);

    const addIfValid = (candidate: string, allowUnderHostPrefix: boolean) => {
      const norm = normalizePath(candidate);
      if (seen.has(norm)) return;
      if (!allowUnderHostPrefix && isReservedMirrorPath(norm)) return;
      if (this.conflictsWithExistingMountsOrSymlinks(norm)) return;
      seen.add(norm);
      out.push(norm);
    };

    // 1. Direct host path mirror: e.g. `/Users/alice/repo -> /home/agent/workspace`
    //    or `/opt/data -> /host/opt/data`
    addIfValid(posixCanonical, false);
    if (posixLexical !== posixCanonical) {
      addIfValid(posixLexical, false);
    }

    // 2. `/host/<hostPath>` mirror for mounts whose canonical path is NOT already under `/host/...`
    //    (i.e. `~/.dsh` and `~/workspace` also accessible under `/host/<hostPath>`)
    if (!isSubpathOrEqual(canonicalGuestPath, this.hostPrefix)) {
      addIfValid(joinPath(this.hostPrefix, posixCanonical), true);
      if (posixLexical !== posixCanonical) {
        addIfValid(joinPath(this.hostPrefix, posixLexical), true);
      }
    }

    return out;
  }

  private conflictsWithExistingMountsOrSymlinks(candidate: string): boolean {
    const norm = normalizePath(candidate);
    for (const entry of this.entries.values()) {
      // Allow nested mount aliases under `/host` host-root (MountVfs longest-prefix shadows `/host`)
      if (entry.kind === 'host-root' && isSubpathOrEqual(norm, entry.canonicalGuestPath)) {
        continue;
      }
      // Allow host-path mirrors inside the ephemeral `/tmp` mount. On Linux the OS
      // temp directory is `/tmp`, so a temp workspace's own host path (e.g.
      // `/tmp/ci/repo`) lands under this guest mount. Such a symlink is stored in the
      // memory mount and resolves across mounts (see MountVfs `resolve_across_mounts`),
      // so it never shadows sandbox internals or the reserved `/tmp` root itself.
      if (entry.kind === 'tmp' && isSubpathOrEqual(norm, entry.canonicalGuestPath)) {
        continue;
      }
      if (
        isSubpathOrEqual(norm, entry.canonicalGuestPath) ||
        isSubpathOrEqual(entry.canonicalGuestPath, norm)
      ) {
        return true;
      }
      for (const existingAlias of [...entry.aliases, ...entry.mountAliases]) {
        if (isSubpathOrEqual(norm, existingAlias) || isSubpathOrEqual(existingAlias, norm)) {
          return true;
        }
      }
    }
    return false;
  }

  private tryCreateMirrorSymlink(linkPath: string, target: string): boolean {
    const normLink = normalizePath(linkPath);
    if (this.cell.fs.privileged.exists(normLink)) {
      return false;
    }

    // Check if linkPath already exists as a dangling symlink
    try {
      this.cell.fs.privileged.lstat(normLink);
      return false;
    } catch {
      // ENOENT: safe to create
    }

    const parent = dirnamePosix(normLink);
    this.ensureMirrorParentDirs(parent);

    try {
      this.cell.fs.privileged.symlink(target, normLink);
      this.createdSymlinks.set(normLink, target);
      return true;
    } catch {
      return false;
    }
  }

  private ensureMirrorParentDirs(dirPath: string): void {
    const norm = normalizePath(dirPath);
    if (norm === '/' || this.cell.fs.privileged.exists(norm)) {
      return;
    }
    const parts = norm.split('/').filter(Boolean);
    let acc = '';
    for (const part of parts) {
      acc += `/${part}`;
      if (!this.cell.fs.privileged.exists(acc)) {
        this.cell.fs.privileged.mkdir(acc, { recursive: false, mode: 0o755 });
        this.createdMirrorDirs.push(acc);
      }
    }
  }

  private unmountEntry(canonicalGuestPath: string): void {
    const entry = this.entries.get(canonicalGuestPath);
    if (!entry) return;
    this.entries.delete(canonicalGuestPath);
    this._revision += 1;

    // 1. Remove symlink aliases and mount aliases first
    for (const alias of entry.aliases) {
      if (this.createdSymlinks.has(alias)) {
        try {
          this.cell.fs.privileged.rm(alias, { force: true });
        } catch {
          // ignore cleanup failure on already-closed VFS
        }
        this.createdSymlinks.delete(alias);
      }
    }
    for (const mountAlias of entry.mountAliases) {
      try {
        this.cell.unmount(mountAlias);
      } catch {
        // ignore if already unmounted
      }
    }

    // 2. Unmount the underlying VFS mount point
    try {
      this.cell.unmount(canonicalGuestPath);
    } catch {
      // ignore if already unmounted or VFS closed
    }

    // 3. Prune any mirror directories we created that are now empty
    this.pruneEmptyMirrorDirs();
  }

  private pruneEmptyMirrorDirs(): void {
    for (let i = this.createdMirrorDirs.length - 1; i >= 0; i--) {
      const dir = this.createdMirrorDirs[i]!;
      try {
        const entries = this.cell.fs.privileged.listDir(dir);
        if (entries.length === 0) {
          this.cell.fs.privileged.rm(dir, { recursive: false, force: true });
          this.createdMirrorDirs.splice(i, 1);
        }
      } catch {
        this.createdMirrorDirs.splice(i, 1);
      }
    }
  }
}
