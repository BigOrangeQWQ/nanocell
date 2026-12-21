import * as fs from 'node:fs';
import * as path from 'node:path';
import { joinPath, normalizePath } from '@nanocell/core';
import {
  isSubpathOrEqual,
  toPosixHostPath,
  type ManagedMountEntry,
  type MountLayout,
} from './mount-layout.js';

/**
 * Bidirectional path translator between host OS paths and canonical Nanocell guest paths.
 *
 * Ensures that whether a tool, prompt, or user provides:
 * - `~/workspace/src/app.ts`
 * - `/home/agent/workspace/src/app.ts`
 * - `/Users/alice/repo/src/app.ts` (host absolute path)
 * - `/host/Users/alice/repo/src/app.ts`
 * - `src/app.ts` (relative to cwd)
 * they all resolve to the exact same canonical guest path inside the VFS.
 */
export class PathMapper {
  private readonly layout: MountLayout;
  private readonly defaultGuestCwd: string;

  constructor(layout: MountLayout, defaultGuestCwd?: string) {
    this.layout = layout;
    this.defaultGuestCwd = normalizePath(
      defaultGuestCwd ?? joinPath(layout.agentHome, 'workspace')
    );
  }

  /** Expand leading `~` or `~/` to the sandbox `$HOME` (e.g. `/home/agent`). */
  expandTilde(inputPath: string): string {
    if (inputPath === '~') return this.layout.agentHome;
    if (inputPath.startsWith('~/') || inputPath.startsWith('~\\')) {
      return joinPath(this.layout.agentHome, inputPath.slice(2).replace(/\\/g, '/'));
    }
    return inputPath;
  }

  /**
   * Map a host OS absolute path into the canonical guest path if it lies inside
   * any mounted host directory. Returns `undefined` if no mount covers it.
   *
   * When `opts.followLast` is `false` (used by `lstat`), only the parent directory
   * is realpathed so a symlink in the final path component is preserved.
   */
  fromHostPath(hostPath: string, opts?: { followLast?: boolean }): string | undefined {
    if (!path.isAbsolute(hostPath)) {
      return undefined;
    }

    const followLast = opts?.followLast !== false;
    const lexicalAbs = path.resolve(hostPath);
    const lexicalPosix = toPosixHostPath(lexicalAbs);
    let canonicalPosix = lexicalPosix;
    if (followLast) {
      try {
        canonicalPosix = toPosixHostPath(fs.realpathSync(lexicalAbs));
      } catch {
        const anc = canonicalizeDeepestHostAncestor(lexicalAbs);
        if (anc) {
          canonicalPosix = toPosixHostPath(anc);
        }
      }
    } else {
      const parent = path.dirname(lexicalAbs);
      const base = path.basename(lexicalAbs);
      if (parent !== lexicalAbs) {
        const anc = canonicalizeDeepestHostAncestor(parent);
        if (anc) {
          canonicalPosix = toPosixHostPath(path.join(anc, base));
        }
      }
    }

    const candidates = this.sortedHostMounts();
    for (const entry of candidates) {
      if (!entry.hostDir) continue;
      const mountCanonical = toPosixHostPath(entry.hostDir);
      const mountRaw = entry.rawHostDir ? toPosixHostPath(entry.rawHostDir) : undefined;

      const matched =
        matchUnderPrefix(canonicalPosix, mountCanonical, entry.canonicalGuestPath) ??
        matchUnderPrefix(lexicalPosix, mountCanonical, entry.canonicalGuestPath) ??
        (mountRaw
          ? matchUnderPrefix(lexicalPosix, mountRaw, entry.canonicalGuestPath) ??
            matchUnderPrefix(canonicalPosix, mountRaw, entry.canonicalGuestPath)
          : undefined);
      if (matched !== undefined) {
        return matched;
      }
    }

    return undefined;
  }

  /**
   * Map a canonical guest path back to its host OS path if it lies inside a host mount.
   * Returns `undefined` for ephemeral paths such as `/tmp/...` or root VFS files.
   */
  toHostPath(guestPath: string): string | undefined {
    const norm = this.canonicalizeGuestPath(guestPath);
    const mounts = this.layout
      .list()
      .filter((e) => e.hostDir !== undefined)
      .sort((a, b) => b.canonicalGuestPath.length - a.canonicalGuestPath.length);

    for (const entry of mounts) {
      if (!entry.hostDir) continue;
      if (isSubpathOrEqual(norm, entry.canonicalGuestPath)) {
        const rel =
          norm === entry.canonicalGuestPath
            ? ''
            : norm.slice(entry.canonicalGuestPath.length + 1);
        return rel ? path.join(entry.hostDir, ...rel.split('/')) : entry.hostDir;
      }
    }
    return undefined;
  }

  /**
   * Resolve any caller-supplied path (relative, `~/...`, guest absolute, `/host/...`,
   * or host absolute path) into a canonical guest path.
   */
  toGuestPath(rawPath: string, cwd?: string, opts?: { followLast?: boolean }): string {
    const expanded = this.expandTilde(rawPath);

    // 1. Relative path -> resolve against cwd (which itself may be a host or guest path)
    if (!expanded.startsWith('/') && !isWindowsDrivePath(expanded)) {
      const baseGuest = cwd ? this.toGuestPath(cwd) : this.defaultGuestCwd;
      return this.canonicalizeGuestPath(joinPath(baseGuest, expanded.replace(/\\/g, '/')));
    }

    // 2. Check if this path is already under a known guest canonical mount or alias
    const posix = toPosixHostPath(expanded);
    const byAlias = this.rewriteGuestAliasWithKind(posix);
    if (byAlias !== undefined) {
      // On Linux (where `os.tmpdir()` is `/tmp`), real host paths such as
      // `/tmp/project/file.txt` share the `/tmp` prefix with the sandbox's
      // ephemeral memory `/tmp` mount. When host-root browsing is active and
      // the path does not exist inside sandbox `/tmp`, let real host paths
      // fall through to `fromHostPath` (`/host/tmp/...`) instead of returning
      // ENOENT from empty sandbox `/tmp`.
      if (
        byAlias.kind === 'tmp' &&
        posix !== this.layout.tmpPath &&
        this.layout.getByKind('host-root').length > 0 &&
        !this.layout.guestPathExists(posix) &&
        isExistingHostTmpPath(expanded, this.layout)
      ) {
        const fromHost = this.fromHostPath(expanded, opts);
        if (fromHost !== undefined) {
          return fromHost;
        }
      }
      return byAlias.target;
    }

    // 2b. Reserved sandbox virtual directories (`/usr/bin`, `/dev`, `<agentHome>/nanocell/tools`)
    // always stay inside the sandbox VFS and must never be redirected into `/host/...` when host-root browsing is active.
    const virtualPtcToolsDir = joinPath(this.layout.agentHome, 'nanocell/tools');
    if (
      isSubpathOrEqual(posix, '/usr/bin') ||
      isSubpathOrEqual(posix, '/dev') ||
      isSubpathOrEqual(posix, virtualPtcToolsDir)
    ) {
      return posix;
    }

    // 3. Check if it is a host path covered by a host mount (handles macOS `/var` -> `/private/var`)
    const fromHost = this.fromHostPath(expanded, opts);
    if (fromHost !== undefined) {
      return fromHost;
    }

    return posix;
  }

  /**
   * Normalize any guest path so alias prefixes (`<hostCwd>/foo`, `/host/<hostCwd>/foo`)
   * rewrite to the canonical mount path (`/home/agent/workspace/foo`).
   */
  canonicalizeGuestPath(guestPath: string): string {
    const norm = normalizePath(guestPath);
    return this.rewriteGuestAlias(norm) ?? norm;
  }

  private rewriteGuestAlias(normPath: string): string | undefined {
    return this.rewriteGuestAliasWithKind(normPath)?.target;
  }

  private rewriteGuestAliasWithKind(
    normPath: string
  ): { target: string; kind: ManagedMountEntry['kind'] } | undefined {
    // Check canonical guest paths and aliases, longest prefix first
    const pairs: Array<{
      prefix: string;
      target: string;
      kind: ManagedMountEntry['kind'];
    }> = [];
    for (const entry of this.layout.list()) {
      pairs.push({
        prefix: entry.canonicalGuestPath,
        target: entry.canonicalGuestPath,
        kind: entry.kind,
      });
      for (const alias of entry.aliases) {
        pairs.push({ prefix: alias, target: entry.canonicalGuestPath, kind: entry.kind });
      }
      for (const mountAlias of entry.mountAliases) {
        pairs.push({ prefix: mountAlias, target: entry.canonicalGuestPath, kind: entry.kind });
      }
    }
    pairs.sort((a, b) => b.prefix.length - a.prefix.length);

    for (const { prefix, target, kind } of pairs) {
      const matched = matchUnderPrefix(normPath, prefix, target);
      if (matched !== undefined) {
        return { target: matched, kind };
      }
    }
    return undefined;
  }

  private sortedHostMounts(): ManagedMountEntry[] {
    return this.layout
      .list()
      .filter((e) => e.hostDir !== undefined)
      .sort((a, b) => (b.hostDir?.length ?? 0) - (a.hostDir?.length ?? 0));
  }
}

function hostPathExists(p: string): boolean {
  try {
    fs.lstatSync(p);
    return true;
  } catch {
    return false;
  }
}

function isExistingHostTmpPath(hostPath: string, layout: MountLayout): boolean {
  if (hostPathExists(hostPath)) {
    return true;
  }
  const parentHost = path.dirname(hostPath);
  const parentPosix = toPosixHostPath(parentHost);
  if (
    parentHost !== hostPath &&
    parentPosix !== layout.tmpPath &&
    isSubpathOrEqual(parentPosix, layout.tmpPath) &&
    hostPathExists(parentHost) &&
    !layout.guestPathExists(parentPosix)
  ) {
    return true;
  }
  return false;
}

function isWindowsDrivePath(p: string): boolean {
  return /^[a-zA-Z]:[\\/]/.test(p);
}

function matchUnderPrefix(
  candidate: string,
  prefix: string,
  targetPrefix: string
): string | undefined {
  if (!isSubpathOrEqual(candidate, prefix)) {
    return undefined;
  }
  if (candidate === prefix) {
    return targetPrefix;
  }
  const rel = prefix === '/' ? candidate.slice(1) : candidate.slice(prefix.length + 1);
  return joinPath(targetPrefix, rel);
}

function canonicalizeDeepestHostAncestor(hostPath: string): string | undefined {
  let cursor = path.resolve(hostPath);
  const tail: string[] = [];
  while (true) {
    try {
      const real = fs.realpathSync(cursor);
      return tail.length > 0 ? path.join(real, ...tail.reverse()) : real;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) return undefined;
      tail.push(path.basename(cursor));
      cursor = parent;
    }
  }
}
