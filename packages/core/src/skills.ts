import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { HostMountMode } from '@nanocell/native';
import { joinPath, normalizePath } from '@nanocell/vfs';
import { resolveMountMode, type NanocellMountConfig } from './nanocell/types.js';
import type { NanocellPluginObject, NanocellPluginSetupResult } from './plugin.js';

/** Standard cross-agent skills directory relative to `$HOME` (`~/.agents/skills`). */
export const DEFAULT_SKILLS_SUBPATH = '.agents/skills';

/** Shared mount options for the {@link skills} functional plugin. */
export interface SkillsMountOptions {
  /** Mount mode: `'ro'` (default, read-only) or `'cow'` (Copy-on-Write). */
  mode?: HostMountMode;
  /**
   * Shorthand for read-only mount (`true` => `'ro'`, `false` => `'cow'`).
   * Coexists with `mode`; throws if both are specified with conflicting values.
   */
  ro?: boolean;
  /**
   * Throw if a resolved host skills directory does not exist or is not a directory.
   * Default: `false` (silently skips mounting when a directory is absent on the host).
   */
  strict?: boolean;
  /** Base directory for resolving relative `hostDir` paths (default: `process.cwd()`). */
  baseDir?: string;
}

/** Configuration entry for a single skills directory in {@link skills}. */
export interface SkillsPluginOptions extends SkillsMountOptions {
  /**
   * Host directory containing skills (supports leading `~`).
   * Default: `$NANOCELL_SKILLS_DIR` if set, otherwise `~/.agents/skills`.
   */
  hostDir?: string;
  /**
   * Sandbox guest mount path (supports leading `~` expanded against sandbox `homeDir`).
   * When omitted:
   * - `~`-prefixed `hostDir` values mirror automatically to the matching `~` path inside the sandbox
   *   (e.g. `'~/.claude/skills'` -> `<homeDir>/.claude/skills`).
   * - Other paths (and the default `~/.agents/skills`) mount at `<homeDir>/.agents/skills`.
   */
  guestPath?: string;
}

/** Single entry accepted by {@link skills} (falsy entries are skipped for conditional composition). */
export type SkillsSourceInput = string | SkillsPluginOptions | false | null | undefined;

/** Structural target accepted by {@link skills} (both `Nanocell` and `HarnessCell`). */
export type SkillsMountTarget =
  | {
      readonly homeDir: string;
      mount(cfg: NanocellMountConfig): unknown;
      listMounts(): ReadonlyArray<{ readonly guestPath: string }>;
    }
  | {
      readonly agentHome: string;
      mountSkillsLayer(cfg: NanocellMountConfig): void;
    };

/** Functional plugin descriptor returned by {@link skills}, composable via `.load(skills(...))` or `plugins: [skills(...)]`. */
export type SkillsPlugin = NanocellPluginObject<SkillsMountTarget>;

export interface ResolveSkillsMountOptions {
  /** Base directory for resolving relative `hostDir` paths (default: `process.cwd()`). */
  baseDir?: string;
  /** Environment variables map for `NANOCELL_SKILLS_DIR` (default: `process.env`). */
  env?: Record<string, string | undefined>;
  /** Override host OS home directory used for `~` expansion (default: `os.homedir()`). */
  hostHomeDir?: string;
}

/** Expand a leading `~` or `~/` (or `~\`) against the host home directory. */
export function expandHomePath(inputPath: string, hostHomeDir = os.homedir()): string {
  if (inputPath === '~') {
    return hostHomeDir;
  }
  if (inputPath.startsWith('~/') || inputPath.startsWith('~\\')) {
    return path.join(hostHomeDir, inputPath.slice(2));
  }
  return inputPath;
}

/** Expand a leading `~` or `~/` (or `~\`) in a sandbox guest path against `sandboxHomeDir`. */
function resolveGuestSkillsPath(guestPath: string, sandboxHomeDir: string): string {
  const normHome = normalizePath(sandboxHomeDir);
  if (guestPath === '~') {
    return normHome;
  }
  if (guestPath.startsWith('~/') || guestPath.startsWith('~\\')) {
    return joinPath(normHome, guestPath.slice(2).replace(/\\/g, '/'));
  }
  return normalizePath(guestPath);
}

function isHomeRelativePath(p: string): boolean {
  return p === '~' || p.startsWith('~/') || p.startsWith('~\\');
}

/**
 * Resolve the default host directory for cross-agent skills:
 * `$NANOCELL_SKILLS_DIR` if set, otherwise `~/.agents/skills`.
 */
export function resolveDefaultSkillsDir(
  opts: Pick<ResolveSkillsMountOptions, 'env' | 'hostHomeDir'> = {}
): string {
  const env = opts.env ?? process.env;
  const hostHomeDir = opts.hostHomeDir ?? os.homedir();
  const fromEnv = env.NANOCELL_SKILLS_DIR?.trim();
  if (fromEnv) {
    return path.resolve(expandHomePath(fromEnv, hostHomeDir));
  }
  return path.join(hostHomeDir, '.agents', 'skills');
}

function isExistingDirectory(dir: string): boolean {
  try {
    return fs.statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Resolve {@link SkillsPluginOptions} into a concrete {@link NanocellMountConfig}, or `null`
 * when the host directory does not exist (and `strict` is `false`).
 */
export function resolveSkillsMount(
  options: SkillsPluginOptions | undefined,
  sandboxHomeDir: string,
  envOpts: ResolveSkillsMountOptions = {}
): NanocellMountConfig | null {
  const hostHomeDir = envOpts.hostHomeDir ?? os.homedir();
  const baseDir = options?.baseDir ?? envOpts.baseDir ?? process.cwd();
  const normSandboxHome = normalizePath(sandboxHomeDir);

  const rawHostDir = options?.hostDir?.trim() || undefined;
  const rawGuestPath = options?.guestPath?.trim() || undefined;
  const guestPath = rawGuestPath
    ? resolveGuestSkillsPath(rawGuestPath, normSandboxHome)
    : rawHostDir && isHomeRelativePath(rawHostDir)
      ? resolveGuestSkillsPath(rawHostDir, normSandboxHome)
      : joinPath(normSandboxHome, DEFAULT_SKILLS_SUBPATH);
  const mode: HostMountMode = resolveMountMode(
    { mode: options?.mode, ro: options?.ro },
    'ro'
  );
  const strict = options?.strict === true;

  const hostDir = rawHostDir
    ? path.resolve(baseDir, expandHomePath(rawHostDir, hostHomeDir))
    : resolveDefaultSkillsDir({ env: envOpts.env, hostHomeDir });

  if (!isExistingDirectory(hostDir)) {
    if (strict) {
      throw new Error(`Skills directory does not exist or is not a directory: '${hostDir}'`);
    }
    return null;
  }

  return {
    hostDir,
    guestPath,
    mode,
  };
}

function isSharedOptionsOnly(val: SkillsPluginOptions): boolean {
  return val.hostDir === undefined && val.guestPath === undefined;
}

function normalizeSkillEntries(args: readonly (SkillsSourceInput | readonly SkillsSourceInput[])[]): SkillsPluginOptions[] {
  if (args.length === 0) {
    return [{}];
  }

  // Support `skills(['~/.agents/skills', '~/.claude/skills'], sharedOpts?)`
  if (Array.isArray(args[0])) {
    const rawList = args[0] as readonly SkillsSourceInput[];
    const shared =
      args[1] && typeof args[1] === 'object' && !Array.isArray(args[1])
        ? (args[1] as SkillsMountOptions)
        : undefined;
    if (shared) {
      resolveMountMode({ mode: shared.mode, ro: shared.ro }, 'ro');
    }
    const entries: SkillsPluginOptions[] = [];
    for (const item of rawList) {
      if (!item) continue;
      const entry: SkillsPluginOptions =
        typeof item === 'string'
          ? { ...shared, hostDir: item }
          : { ...shared, ...item };
      resolveMountMode({ mode: entry.mode, ro: entry.ro }, 'ro');
      entries.push(entry);
    }
    return entries;
  }

  const flat = (args as readonly SkillsSourceInput[]).filter(
    (item): item is string | SkillsPluginOptions => Boolean(item)
  );
  if (flat.length === 0) {
    return [];
  }

  // If the last argument is an options-only object (no `hostDir`/`guestPath`) following one or more
  // entries, apply it as shared defaults across all preceding entries (e.g. `skills('~/.agents/skills', '~/.claude/skills', { mode: 'cow' })`).
  let sharedDefaults: SkillsMountOptions | undefined;
  const last = flat[flat.length - 1];
  if (flat.length > 1 && typeof last === 'object' && isSharedOptionsOnly(last)) {
    sharedDefaults = last;
    resolveMountMode({ mode: sharedDefaults.mode, ro: sharedDefaults.ro }, 'ro');
    flat.pop();
  }

  const entries: SkillsPluginOptions[] = [];
  for (const item of flat) {
    const entry: SkillsPluginOptions =
      typeof item === 'string'
        ? { ...sharedDefaults, hostDir: item }
        : { ...sharedDefaults, ...item };
    resolveMountMode({ mode: entry.mode, ro: entry.ro }, 'ro');
    entries.push(entry);
  }
  return entries;
}

/**
 * Functional plugin factory that mounts one or more host skills directories into a `Nanocell`
 * or `HarnessCell` sandbox, designed for `.load(...)` chaining or `plugins: [...]` composition
 * (for direct fluent chaining on an instance, call `cell.skills(...)`).
 *
 * - `skills()` mounts host `~/.agents/skills` (or `$NANOCELL_SKILLS_DIR`) read-only at `<homeDir>/.agents/skills`.
 * - `skills('~/.agents/skills', '~/.claude/skills')` mounts each `~/` directory read-only to its
 *   matching `~/` path inside the sandbox (`<homeDir>/.agents/skills`, `<homeDir>/.claude/skills`).
 * - Falsy arguments are ignored for conditional composition (`skills('~/.agents/skills', hasClaude && '~/.claude/skills')`).
 * - A trailing options object without `hostDir`/`guestPath` applies shared options (`mode`, `ro`, `strict`, `baseDir`) to all sources.
 *
 * @example
 * ```ts
 * await using cell = createNanocell()
 *   .skills('~/.agents/skills', '~/.claude/skills')
 *   .load(office({ preset: 'data' }));
 * ```
 */
export function skills(): SkillsPlugin;
export function skills(
  sources: readonly SkillsSourceInput[],
  sharedOpts?: SkillsMountOptions
): SkillsPlugin;
export function skills(...sources: readonly SkillsSourceInput[]): SkillsPlugin;
export function skills(
  ...args: readonly (SkillsSourceInput | readonly SkillsSourceInput[])[]
): SkillsPlugin {
  const entries = normalizeSkillEntries(args);

  return {
    name: 'skills',
    id: 'skills',
    kind: 'skills',
    ...(entries.length > 0
      ? { config: Object.freeze({ sources: entries.map((e) => ({ ...e })) }) }
      : {}),
    setup(target: SkillsMountTarget): NanocellPluginSetupResult {
      const mounted: string[] = [];
      if ('mountSkillsLayer' in target) {
        for (const entry of entries) {
          const mountCfg = resolveSkillsMount(entry, target.agentHome);
          if (!mountCfg) continue;
          target.mountSkillsLayer(mountCfg);
          mounted.push(mountCfg.guestPath);
        }
        return { mounts: mounted };
      }

      for (const entry of entries) {
        const mountCfg = resolveSkillsMount(entry, target.homeDir);
        if (!mountCfg) continue;
        const alreadyMounted = target
          .listMounts()
          .some((m) => normalizePath(m.guestPath) === mountCfg.guestPath);
        if (!alreadyMounted) {
          target.mount(mountCfg);
        }
        mounted.push(mountCfg.guestPath);
      }
      return { mounts: mounted };
    },
  };
}
