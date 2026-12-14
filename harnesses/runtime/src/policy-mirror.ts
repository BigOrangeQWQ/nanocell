import {
  joinPath,
  normalizePath,
  type AuditSink,
  type PolicyVfsOptions,
} from '@nanocell/core';
import {
  isSubpathOrEqual,
  type ManagedMountEntry,
  type MountLayout,
} from './mount-layout.js';

export type MountAccessLevel = 'rw' | 'ro' | 'list' | 'deny';

export interface MirroredPolicySpec {
  /**
   * Default access level for paths not covered by an explicit mount rule.
   * Typically `'ro'` (allows traversing root dirs & reading mounts while blocking
   * stray writes outside allowed roots).
   */
  defaultAccess?: MountAccessLevel;
  /**
   * Access level override per mount canonical guest path (e.g. `'/home/agent/workspace': 'rw'`).
   */
  mountAccess: ReadonlyMap<string, MountAccessLevel> | Record<string, MountAccessLevel>;
  /**
   * Additional explicit guest prefix rules (not tied to a single mount).
   */
  extraRules?: ReadonlyArray<{ prefix: string; access: MountAccessLevel }>;
  /** Optional audit callback attached to the derived `PolicyVfs`. */
  onAudit?: AuditSink;
  /** Skip per-mount `denySubpaths` (used only in `danger-full-access` mode). */
  skipDenySubpaths?: boolean;
}

function lookupAccess(
  map: MirroredPolicySpec['mountAccess'],
  key: string
): MountAccessLevel | undefined {
  if (map instanceof Map) {
    return map.get(key);
  }
  return (map as Record<string, MountAccessLevel | undefined>)[key];
}

/**
 * Build `PolicyVfsOptions` that mirrors every mount's access level AND explicit deny
 * subpaths across BOTH its canonical guest path AND all of its VFS symlink aliases.
 *
 * This is required because Nanocell's `PolicyVfs` checks BOTH the lexical input path
 * and the resolved symlink target path on every read/write operation.
 */
export function buildMirroredPolicy(
  layout: MountLayout,
  spec: MirroredPolicySpec
): PolicyVfsOptions {
  const dedup = new Map<string, MountAccessLevel>();

  const setRule = (rawPrefix: string, access: MountAccessLevel) => {
    const prefix = normalizePath(rawPrefix);
    const existing = dedup.get(prefix);
    // If two rules target the exact same prefix, keep the stricter one (deny > ro > rw)
    if (!existing || strictnessRank(access) > strictnessRank(existing)) {
      dedup.set(prefix, access);
    }
  };

  const applyMountRules = (entry: ManagedMountEntry) => {
    const requested = lookupAccess(spec.mountAccess, entry.canonicalGuestPath);
    const effectiveAccess: MountAccessLevel =
      requested ?? (entry.mountMode === 'ro' ? 'ro' : 'rw');

    const roots = [entry.canonicalGuestPath, ...entry.aliases, ...entry.mountAliases];
    for (const root of roots) {
      setRule(root, effectiveAccess);
      if (!spec.skipDenySubpaths) {
        for (const relDeny of entry.denySubpaths) {
          const cleanRel = relDeny.replace(/^\/+/, '');
          if (!cleanRel) continue;
          setRule(joinPath(root, cleanRel), 'deny');
        }
      }
    }
  };

  for (const entry of layout.list()) {
    applyMountRules(entry);
  }

  if (spec.extraRules) {
    for (const r of spec.extraRules) {
      setRule(r.prefix, r.access);
    }
  }

  // Sort longest-prefix first so PolicyVfs matches the most specific rule first
  const rules = Array.from(dedup.entries())
    .map(([prefix, access]) => ({ prefix, access }))
    .sort((a, b) => b.prefix.length - a.prefix.length || a.prefix.localeCompare(b.prefix));

  return {
    rules,
    defaultAccess: spec.defaultAccess ?? 'ro',
    onAudit: spec.onAudit,
  };
}

function strictnessRank(level: MountAccessLevel): number {
  switch (level) {
    case 'rw':
      return 0;
    case 'ro':
      return 1;
    case 'list':
      return 2;
    case 'deny':
      return 3;
  }
}

/**
 * Evaluate the effective access level for `guestPath` under `policy` using the same
 * longest-prefix rule matching as Nanocell's `PolicyVfs`, without performing any VFS I/O.
 */
export function resolvePolicyAccess(
  policy: PolicyVfsOptions,
  guestPath: string
): MountAccessLevel {
  const norm = normalizePath(guestPath);
  let bestLen = -1;
  let bestAccess: MountAccessLevel | undefined;

  for (const rule of policy.rules) {
    const normPrefix = normalizePath(rule.prefix);
    if (isSubpathOrEqual(norm, normPrefix) && normPrefix.length > bestLen) {
      bestLen = normPrefix.length;
      bestAccess = rule.access;
    }
  }

  return bestAccess ?? policy.defaultAccess ?? 'rw';
}
