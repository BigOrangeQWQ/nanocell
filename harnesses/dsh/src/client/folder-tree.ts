import type { HostAccessGrant } from '@nanocell/harness-runtime';
import type { AccessibleMountInfo } from '../protocol.js';

export interface CompactFolderNode {
  /** Stable key for React rendering & expand/collapse state (normalized full path). */
  readonly id: string;
  /** Full path used for tooltips/copy; honors a mount's display-only `displayPath` alias. */
  readonly fullPath: string;
  /** Compressed path segments (e.g. `['zz', 'a', 'b', 'target']` or `['~', 'projects', 'xx']`). */
  readonly segments: readonly string[];
  /** Dynamic session grant attached to this exact folder, if any. */
  readonly grant?: HostAccessGrant;
  /** Built-in host mount attached to this exact folder (workspace / .dsh / extra), if any. */
  readonly mount?: AccessibleMountInfo;
  /** Number of permission-bearing folders (grants or mounts) in this subtree, including self. */
  readonly activeCount: number;
  /** Child folder nodes (only folders, never files). */
  readonly children: readonly CompactFolderNode[];
}

export interface CompactFolderTreeResult {
  /** Unified host folder tree roots combining dynamic grants and default host mounts. */
  readonly roots: readonly CompactFolderNode[];
  /** Purely virtual sandbox scopes without a host directory (e.g. `/tmp`, `/host` browse root). */
  readonly virtualMounts: readonly AccessibleMountInfo[];
}

export interface CompactPathDisplay {
  /** Leading segments shown before the collapsed `…` pill. */
  readonly head: readonly string[];
  /** Collapsed middle segments (non-empty only when `collapsed === true`). */
  readonly hidden: readonly string[];
  /** Trailing segments shown after the collapsed `…` pill (empty when not collapsed). */
  readonly tail: readonly string[];
  /** Whether intermediate segments are currently folded into `…`. */
  readonly collapsed: boolean;
}

interface TrieNode {
  segment: string;
  fullPath: string;
  grant?: HostAccessGrant;
  mount?: AccessibleMountInfo;
  children: Map<string, TrieNode>;
}

/** Normalize separators (`\` -> `/`) and strip trailing slashes (preserving `/` and `C:/`). */
export function normalizePathSlashes(rawPath: string): string {
  const replaced = rawPath.replace(/\\/g, '/').replace(/\/+/g, '/');
  if (replaced === '/' || /^[A-Za-z]:\/$/.test(replaced)) {
    return replaced;
  }
  return replaced.endsWith('/') ? replaced.slice(0, -1) : replaced;
}

/**
 * Detect a consistent user home prefix across host paths (e.g. `/Users/alice`,
 * `/home/alice`, or `C:/Users/alice`) so top-level home noise folds into `~`.
 * Deliberately excludes `/home/agent` (sandbox guest home) and only abbreviates
 * when a single home user prefix is unambiguously dominant.
 */
function detectHomePrefix(paths: readonly string[]): string | undefined {
  const candidates = new Set<string>();
  for (const raw of paths) {
    const p = normalizePathSlashes(raw);
    const mac = /^(\/Users\/[^/]+)(?:\/|$)/.exec(p);
    if (mac) {
      candidates.add(mac[1]!);
      continue;
    }
    const linux = /^(\/home\/[^/]+)(?:\/|$)/.exec(p);
    if (linux && linux[1] !== '/home/agent') {
      candidates.add(linux[1]!);
      continue;
    }
    const win = /^([A-Za-z]:\/Users\/[^/]+)(?:\/|$)/i.exec(p);
    if (win) {
      candidates.add(win[1]!);
    }
  }
  return candidates.size === 1 ? [...candidates][0] : undefined;
}

/** Split a normalized host path into root-aware folder segments, optionally folding `homePrefix` to `~`. */
function splitFolderSegments(
  rawPath: string,
  homePrefix?: string
): { segments: string[]; fullPaths: string[] } {
  const normalized = normalizePathSlashes(rawPath);

  if (
    homePrefix &&
    (normalized === homePrefix || normalized.startsWith(`${homePrefix}/`))
  ) {
    const rest = normalized.slice(homePrefix.length).replace(/^\/+/, '');
    const restParts = rest ? rest.split('/').filter(Boolean) : [];
    const segments = ['~', ...restParts];
    const fullPaths: string[] = [homePrefix];
    let acc = homePrefix;
    for (const part of restParts) {
      acc = `${acc}/${part}`;
      fullPaths.push(acc);
    }
    return { segments, fullPaths };
  }

  // Windows drive root: `C:/Users/foo` -> ['C:', 'Users', 'foo']
  const winDrive = /^([A-Za-z]:)(?:\/(.*))?$/.exec(normalized);
  if (winDrive) {
    const drive = winDrive[1]!.toUpperCase();
    const rest = winDrive[2] ? winDrive[2].split('/').filter(Boolean) : [];
    const segments = [drive, ...rest];
    const fullPaths: string[] = [`${drive}/`];
    let acc = drive;
    for (const part of rest) {
      acc = `${acc}/${part}`;
      fullPaths.push(acc);
    }
    return { segments, fullPaths };
  }

  // POSIX absolute path: `/opt/data/docs` -> ['/opt', 'data', 'docs'] (or ['/'] for root)
  if (normalized === '/') {
    return { segments: ['/'], fullPaths: ['/'] };
  }
  if (normalized.startsWith('/')) {
    const parts = normalized.slice(1).split('/').filter(Boolean);
    const segments = parts.map((part, idx) => (idx === 0 ? `/${part}` : part));
    const fullPaths: string[] = [];
    let acc = '';
    for (const part of parts) {
      acc = `${acc}/${part}`;
      fullPaths.push(acc);
    }
    return { segments, fullPaths };
  }

  const parts = normalized.split('/').filter(Boolean);
  const fullPaths: string[] = [];
  let acc = '';
  for (const part of parts) {
    acc = acc ? `${acc}/${part}` : part;
    fullPaths.push(acc);
  }
  return { segments: parts, fullPaths };
}

function compareNodes(a: CompactFolderNode, b: CompactFolderNode): number {
  // Prioritize workspace at the top among siblings, then dynamic grants, then other mounts, then pure groups
  const rank = (n: CompactFolderNode): number => {
    if (n.mount?.kind === 'workspace') return 0;
    if (n.grant) return 1;
    if (n.mount) return 2;
    return 3;
  };
  const ra = rank(a);
  const rb = rank(b);
  if (ra !== rb) return ra - rb;
  return (a.segments[0] ?? '').localeCompare(b.segments[0] ?? '');
}

/**
 * Post-order VS Code Compact Folders (Radix single-chain) compression:
 * - Any intermediate folder without its own grant/mount that has exactly 1 child
 *   merges into that child, accumulating `segments` into a single compact chain.
 * - Any folder that carries a grant or mount, or branches into >=2 child folders,
 *   is preserved as a distinct tree node.
 */
function compressTrieNode(node: TrieNode): CompactFolderNode {
  const compressedChildren: CompactFolderNode[] = [];
  for (const child of node.children.values()) {
    compressedChildren.push(compressTrieNode(child));
  }
  compressedChildren.sort(compareNodes);

  const hasPermission = node.grant !== undefined || node.mount !== undefined;

  if (!hasPermission && compressedChildren.length === 1) {
    const only = compressedChildren[0]!;
    return {
      ...only,
      segments: [node.segment, ...only.segments],
    };
  }

  const childActive = compressedChildren.reduce((sum, c) => sum + c.activeCount, 0);
  return {
    id: node.fullPath,
    fullPath: node.fullPath,
    segments: [node.segment],
    ...(node.grant ? { grant: node.grant } : {}),
    ...(node.mount ? { mount: node.mount } : {}),
    activeCount: childActive + (hasPermission ? 1 : 0),
    children: compressedChildren,
  };
}

/**
 * Build a unified, folder-only compact tree combining dynamic session grants
 * and default host-backed mounts (workspace, `.dsh`, `extraMounts`).
 * Purely virtual sandbox paths (`/tmp`, `/host`) are returned in `virtualMounts`.
 */
export function buildCompactFolderTree(
  grants: readonly HostAccessGrant[],
  mounts: readonly AccessibleMountInfo[]
): CompactFolderTreeResult {
  const hostMounts: AccessibleMountInfo[] = [];
  const virtualMounts: AccessibleMountInfo[] = [];

  for (const mount of mounts) {
    if (mount.hostDir) {
      hostMounts.push(mount);
    } else {
      virtualMounts.push(mount);
    }
  }

  const allHostPaths = [
    ...hostMounts.map((m) => m.hostDir!),
    ...grants.map((g) => g.grantDir),
  ];

  if (allHostPaths.length === 0) {
    return { roots: [], virtualMounts };
  }

  const homePrefix = detectHomePrefix(allHostPaths);
  const rootMap = new Map<string, TrieNode>();

  const insertPath = (
    rawPath: string,
    attach: (leaf: TrieNode) => void
  ): void => {
    const { segments, fullPaths } = splitFolderSegments(rawPath, homePrefix);
    if (segments.length === 0) return;

    let currentMap = rootMap;
    let currentNode: TrieNode | undefined;

    for (let i = 0; i < segments.length; i += 1) {
      const seg = segments[i]!;
      const full = fullPaths[i]!;
      let existing = currentMap.get(seg);
      if (!existing) {
        existing = {
          segment: seg,
          fullPath: full,
          children: new Map(),
        };
        currentMap.set(seg, existing);
      }
      currentNode = existing;
      currentMap = existing.children;
    }

    if (currentNode) {
      attach(currentNode);
    }
  };

  for (const mount of hostMounts) {
    // Prefer the sandbox display alias (e.g. `~/.dsh/preset-skills`) when the server supplies one;
    // hostDir stays the authoritative mount source and is never replaced.
    insertPath(mount.displayPath ?? mount.hostDir!, (leaf) => {
      // Keep the most specific/important mount if duplicate hostDirs appear
      if (!leaf.mount || mount.kind === 'workspace') {
        leaf.mount = mount;
      }
    });
  }

  for (const grant of grants) {
    insertPath(grant.grantDir, (leaf) => {
      leaf.grant = grant;
    });
  }

  const roots: CompactFolderNode[] = [];
  for (const top of rootMap.values()) {
    roots.push(compressTrieNode(top));
  }
  roots.sort(compareNodes);

  return { roots, virtualMounts };
}

/**
 * Middle-ellipsis for overly long single folder names (preserves both prefix and suffix,
 * e.g. `enterprise-monorepo-billing-service` -> `enterprise-…-service`).
 */
export function compactSegmentName(name: string, maxLen = 20): string {
  if (maxLen < 6 || name.length <= maxLen) return name;
  const budget = maxLen - 1; // reserve 1 char for '…'
  const headLen = Math.ceil(budget * 0.56);
  const tailLen = budget - headLen;
  return `${name.slice(0, headLen)}…${name.slice(name.length - tailLen)}`;
}

/**
 * Format a compressed segment chain (e.g. `['zz', 'a', 'b', 'c', 'target']`) for narrow sidebars:
 * - Short chains (<= 2 segments, or 3 short segments) render in full with per-segment middle-ellipsis.
 * - Deep chains (>= 4 segments, or 3 long segments) collapse intermediate folders into an
 *   expandable `…` pill (`zz / … / target`), unless `expanded` is true.
 */
export function formatCompactSegments(
  segments: readonly string[],
  options: {
    expanded?: boolean;
    maxSegmentLen?: number;
    maxInlineChars?: number;
  } = {}
): CompactPathDisplay {
  const maxSegmentLen = options.maxSegmentLen ?? 20;
  const maxInlineChars = options.maxInlineChars ?? 28;
  const expanded = options.expanded === true;

  if (segments.length === 0) {
    return { head: [], hidden: [], tail: [], collapsed: false };
  }

  const totalChars = segments.reduce((sum, s) => sum + s.length, 0) + (segments.length - 1) * 3;
  const shouldCollapse =
    !expanded &&
    (segments.length >= 4 || (segments.length === 3 && totalChars > maxInlineChars));

  if (!shouldCollapse) {
    return {
      head: segments.map((s) => compactSegmentName(s, maxSegmentLen)),
      hidden: [],
      tail: [],
      collapsed: false,
    };
  }

  const first = segments[0]!;
  const last = segments[segments.length - 1]!;
  const hidden = segments.slice(1, -1);

  return {
    head: [compactSegmentName(first, Math.min(maxSegmentLen, 16))],
    hidden,
    tail: [compactSegmentName(last, maxSegmentLen)],
    collapsed: true,
  };
}
