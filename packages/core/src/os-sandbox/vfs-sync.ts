import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { joinPath, normalizePath, type Vfs } from '@nanocell/vfs';
import type { WasiHost } from '@nanocell/wasi-host';

interface EntrySnapshot {
  type: 'file' | 'dir' | 'symlink';
  hash?: string;
  target?: string;
  mode: number;
}

function hashBytes(buf: Uint8Array): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function isSubpathOrEqual(candidate: string, prefix: string): boolean {
  const normCand = normalizePath(candidate);
  const normPrefix = normalizePath(prefix);
  if (normPrefix === '/') return true;
  return normCand === normPrefix || normCand.startsWith(`${normPrefix}/`);
}

function toRelFromPrefix(guestPath: string, prefix: string): string | null {
  const norm = normalizePath(guestPath);
  const normPrefix = normalizePath(prefix);
  if (!isSubpathOrEqual(norm, normPrefix)) return null;
  if (norm === normPrefix) return '';
  return normPrefix === '/' ? norm.slice(1) : norm.slice(normPrefix.length + 1);
}

/**
 * Translate a host path that resides inside `hostWorkDir` into its corresponding
 * guest mount path under `mountPath`. Paths outside `hostWorkDir` are returned unchanged.
 * Uses `path.relative` to avoid prefix-collision bugs (e.g. `/tmp/ws` vs `/tmp/ws-other`).
 */
export function mapHostPathToGuest(
  hostPath: string,
  hostWorkDir: string,
  mountPath: string
): string {
  const absHost = path.resolve(hostPath);
  const absWork = path.resolve(hostWorkDir);
  const rel = path.relative(absWork, absHost);
  if (rel === '') {
    return normalizePath(mountPath);
  }
  if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
    const posixRel = rel.replace(/\\/g, '/');
    return normalizePath(path.posix.join(mountPath, posixRel));
  }
  return hostPath;
}

/**
 * Derive host-side allow/deny path sets from a `WasiHost`'s `PolicyVfs` rules
 * mapped relative to `hostWorkDir` (corresponding to `vfsBasePrefix`).
 */
export interface DerivedHostPolicyPaths {
  readonly readOnlyPaths: string[];
  readonly writablePaths: string[];
  readonly denyPaths: string[];
  readonly workspaceReadOnly: boolean;
}

export function deriveHostPolicyPaths(
  host: WasiHost,
  hostWorkDir: string,
  vfsBasePrefix: string
): DerivedHostPolicyPaths {
  const readOnlyPaths = new Set<string>();
  const writablePaths = new Set<string>();
  const denyPaths = new Set<string>();
  let workspaceReadOnly = false;

  const policy = host.policyOptions;
  if (!policy) {
    return {
      readOnlyPaths: [],
      writablePaths: [],
      denyPaths: [],
      workspaceReadOnly: false,
    };
  }

  const normBase = normalizePath(vfsBasePrefix);
  const defaultAccess = policy.defaultAccess ?? 'rw';
  if (defaultAccess === 'ro' || defaultAccess === 'list' || defaultAccess === 'deny') {
    workspaceReadOnly = true;
  }

  for (const rule of policy.rules) {
    const normRule = normalizePath(rule.prefix);
    if (normRule === normBase || isSubpathOrEqual(normBase, normRule)) {
      if (rule.access === 'rw') {
        workspaceReadOnly = false;
      } else if (rule.access === 'ro' || rule.access === 'list' || rule.access === 'deny') {
        workspaceReadOnly = true;
      }
    }
    const rel = toRelFromPrefix(normRule, normBase);
    if (rel === null || rel === '') continue;
    const hostTarget = path.join(hostWorkDir, ...rel.split('/'));
    if (rule.access === 'deny' || rule.access === 'list') {
      denyPaths.add(hostTarget);
    } else if (rule.access === 'ro') {
      readOnlyPaths.add(hostTarget);
    } else if (rule.access === 'rw') {
      writablePaths.add(hostTarget);
    }
  }

  return {
    readOnlyPaths: Array.from(readOnlyPaths).sort(),
    writablePaths: Array.from(writablePaths).sort(),
    denyPaths: Array.from(denyPaths).sort(),
    workspaceReadOnly,
  };
}

/**
 * Bidirectional incremental staging directory mirror between a Nanocell `Vfs` subtree
 * (`vfsBasePrefix`, e.g. `'/work'`) and a real host directory (`stageDir`) used by
 * host-process OS Sandbox runtimes (`bwrap`, `seatbelt`, `docker`) when no direct host workspace
 * is bound or when pure-VFS / CoW edits must be reflected seamlessly.
 */
export class VfsStageMirror {
  readonly stageDir: string;
  private readonly host: WasiHost;
  private readonly vfsBasePrefix: string;
  private lastStageSnapshot = new Map<string, EntrySnapshot>();
  private disposed = false;

  constructor(host: WasiHost, vfsBasePrefix = '/work', stageDir?: string) {
    this.host = host;
    this.vfsBasePrefix = normalizePath(vfsBasePrefix);
    if (stageDir) {
      fs.mkdirSync(stageDir, { recursive: true });
      this.stageDir = fs.realpathSync(stageDir);
    } else {
      const created = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-os-stage-'));
      this.stageDir = fs.realpathSync(created);
    }
  }

  private guestPathFor(rel: string): string {
    return rel ? joinPath(this.vfsBasePrefix, rel) : this.vfsBasePrefix;
  }

  /**
   * Sync the current `host.vfs` subtree (`vfsBasePrefix`) into `this.stageDir`,
   * updating only changed entries and pruning deleted ones.
   */
  syncOut(vfsOverride?: Vfs): void {
    const vfs = vfsOverride ?? this.host.vfs;
    const desired = new Map<string, EntrySnapshot & { content?: Uint8Array }>();

    const walkVfs = (relDir: string) => {
      const guestDir = this.guestPathFor(relDir);
      let entries;
      try {
        entries = vfs.readdir(guestDir);
      } catch {
        return;
      }
      for (const entry of entries) {
        const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
        const guest = this.guestPathFor(rel);
        let st;
        try {
          st = vfs.lstat(guest);
        } catch {
          continue;
        }
        if (st.type === 'dir') {
          desired.set(rel, { type: 'dir', mode: st.mode & 0o7777 });
          walkVfs(rel);
        } else if (st.type === 'symlink') {
          try {
            const target = vfs.readlink(guest);
            desired.set(rel, { type: 'symlink', target, mode: 0o777 });
          } catch {
            // denied or unreadable symlink
          }
        } else {
          try {
            const bytes = vfs.readFile(guest);
            desired.set(rel, {
              type: 'file',
              hash: hashBytes(bytes),
              mode: st.mode & 0o7777,
              content: bytes,
            });
          } catch {
            // denied file under PolicyVfs — intentionally omit from stageDir
          }
        }
      }
    };

    if (vfs.exists(this.vfsBasePrefix)) {
      walkVfs('');
    }

    // 1. Remove entries present on disk that no longer exist in VFS (deepest first)
    const onDisk = this.scanStageDir();
    const toRemove = Array.from(onDisk.keys())
      .filter((rel) => !desired.has(rel))
      .sort((a, b) => b.length - a.length);
    for (const rel of toRemove) {
      const full = path.join(this.stageDir, ...rel.split('/'));
      try {
        fs.rmSync(full, { recursive: true, force: true });
      } catch {
        // ignore
      }
    }

    // 2. Materialize directories (shallowest first)
    const desiredDirs = Array.from(desired.entries())
      .filter(([, meta]) => meta.type === 'dir')
      .sort(([a], [b]) => a.length - b.length);
    for (const [rel, meta] of desiredDirs) {
      const full = path.join(this.stageDir, ...rel.split('/'));
      const existing = onDisk.get(rel);
      if (existing && existing.type !== 'dir') {
        fs.rmSync(full, { recursive: true, force: true });
      }
      fs.mkdirSync(full, { recursive: true });
      try {
        fs.chmodSync(full, meta.mode || 0o755);
      } catch {
        // ignore
      }
    }

    // 3. Materialize files & symlinks
    for (const [rel, meta] of desired.entries()) {
      if (meta.type === 'dir') continue;
      const full = path.join(this.stageDir, ...rel.split('/'));
      const existing = onDisk.get(rel);
      if (meta.type === 'symlink') {
        if (existing?.type === 'symlink' && existing.target === meta.target) {
          continue;
        }
        try {
          fs.rmSync(full, { recursive: true, force: true });
        } catch {
          // ignore
        }
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.symlinkSync(meta.target!, full);
      } else {
        if (
          existing?.type === 'file' &&
          existing.hash === meta.hash &&
          (existing.mode & 0o777) === (meta.mode & 0o777)
        ) {
          continue;
        }
        if (existing && existing.type !== 'file') {
          fs.rmSync(full, { recursive: true, force: true });
        }
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, meta.content!);
        try {
          fs.chmodSync(full, meta.mode || 0o644);
        } catch {
          // ignore
        }
      }
    }

    this.lastStageSnapshot = this.scanStageDir();
  }

  /**
   * Diff `this.stageDir` against the pre-exec snapshot and apply all additions,
   * modifications, and deletions back into `host.vfs` (respecting `PolicyVfs`).
   */
  syncIn(vfsOverride?: Vfs): void {
    const after = this.scanStageDir();
    const before = this.lastStageSnapshot;
    const vfs: Vfs = vfsOverride ?? this.host.vfs;

    // 1. Delete entries removed during OS Sandbox execution (deepest first)
    const deleted = Array.from(before.keys())
      .filter((rel) => !after.has(rel))
      .sort((a, b) => b.length - a.length);
    for (const rel of deleted) {
      const guest = this.guestPathFor(rel);
      try {
        vfs.rm(guest, { recursive: true, force: true });
      } catch {
        // PolicyVfs may block deleting read-only/denied files
      }
    }

    // 2. Ensure new directories exist (shallowest first)
    const dirs = Array.from(after.entries())
      .filter(([, meta]) => meta.type === 'dir')
      .sort(([a], [b]) => a.length - b.length);
    for (const [rel, meta] of dirs) {
      const prev = before.get(rel);
      const guest = this.guestPathFor(rel);
      if (prev && prev.type === 'dir') {
        if ((prev.mode & 0o777) !== (meta.mode & 0o777)) {
          try {
            vfs.chmod(guest, meta.mode & 0o7777);
          } catch {
            // ignore
          }
        }
        continue;
      }
      if (prev && prev.type !== 'dir') {
        try {
          vfs.rm(guest, { recursive: true, force: true });
        } catch {
          // ignore
        }
      }
      try {
        vfs.mkdir(guest, { recursive: true, mode: meta.mode & 0o7777 });
      } catch {
        // ignore if already exists or read-only
      }
    }

    // 3. Upsert added or modified files & symlinks
    for (const [rel, meta] of after.entries()) {
      if (meta.type === 'dir') continue;
      const prev = before.get(rel);
      const guest = this.guestPathFor(rel);
      if (meta.type === 'symlink') {
        if (prev?.type === 'symlink' && prev.target === meta.target) continue;
        try {
          vfs.rm(guest, { recursive: true, force: true });
        } catch {
          // ignore
        }
        try {
          vfs.symlink(meta.target!, guest);
        } catch {
          // ignore policy errors
        }
      } else {
        if (
          prev?.type === 'file' &&
          prev.hash === meta.hash &&
          (prev.mode & 0o777) === (meta.mode & 0o777)
        ) {
          continue;
        }
        if (prev && prev.type !== 'file') {
          try {
            vfs.rm(guest, { recursive: true, force: true });
          } catch {
            // ignore
          }
        }
        const full = path.join(this.stageDir, ...rel.split('/'));
        try {
          const bytes = fs.readFileSync(full);
          vfs.writeFile(guest, bytes, { recursive: true, mode: meta.mode & 0o7777 });
        } catch {
          // ignore policy or transient read errors
        }
      }
    }

    this.lastStageSnapshot = after;
  }

  private scanStageDir(): Map<string, EntrySnapshot> {
    const out = new Map<string, EntrySnapshot>();
    const walk = (absDir: string, relDir: string) => {
      let names: string[];
      try {
        names = fs.readdirSync(absDir);
      } catch {
        return;
      }
      for (const name of names) {
        const abs = path.join(absDir, name);
        const rel = relDir ? `${relDir}/${name}` : name;
        let st: fs.Stats;
        try {
          st = fs.lstatSync(abs);
        } catch {
          continue;
        }
        if (st.isSymbolicLink()) {
          try {
            out.set(rel, {
              type: 'symlink',
              target: fs.readlinkSync(abs),
              mode: 0o777,
            });
          } catch {
            // ignore
          }
        } else if (st.isDirectory()) {
          out.set(rel, { type: 'dir', mode: st.mode & 0o7777 });
          walk(abs, rel);
        } else if (st.isFile()) {
          try {
            const bytes = fs.readFileSync(abs);
            out.set(rel, {
              type: 'file',
              hash: hashBytes(bytes),
              mode: st.mode & 0o7777,
            });
          } catch {
            // ignore
          }
        }
      }
    };
    walk(this.stageDir, '');
    return out;
  }

  cleanup(): void {
    if (this.disposed) return;
    this.disposed = true;
    try {
      fs.rmSync(this.stageDir, { recursive: true, force: true });
    } catch {
      // best-effort cleanup
    }
  }
}
