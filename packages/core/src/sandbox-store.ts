import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { HostMountMode } from '@nanocell/native';
import { normalizePath, toHostGuestPath } from '@nanocell/vfs';

export const DEFAULT_SANDBOX_NAME = 'default';

const SANDBOX_NAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;

export interface PersistedMount {
  id: string;
  hostDir: string;
  guestPath: string;
  mode: HostMountMode;
}

export interface SandboxState {
  version: 1;
  mounts: PersistedMount[];
}

export interface SandboxPaths {
  name: string;
  dir: string;
  vfsPath: string;
  statePath: string;
  overlaysDir: string;
  overlayPath(id: string): string;
}

export interface SandboxSummary {
  name: string;
  active: boolean;
  dir: string;
  mountCount: number;
  hasVfs: boolean;
}

function expandStorageHome(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === '~') return os.homedir();
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return path.join(os.homedir(), trimmed.slice(2));
  }
  return trimmed;
}

function resolveStoragePath(raw: string): string {
  return path.resolve(expandStorageHome(raw));
}

function resolveWindowsDefaultDir(
  slot: 'config' | 'data' | 'state' | 'cache'
): string | undefined {
  if (process.platform !== 'win32') return undefined;
  if (slot === 'config') {
    const appData = process.env.APPDATA?.trim();
    if (appData) return path.join(resolveStoragePath(appData), 'nanocell', 'config');
  }
  const localAppData = process.env.LOCALAPPDATA?.trim();
  if (localAppData) return path.join(resolveStoragePath(localAppData), 'nanocell', slot);
  return undefined;
}

function resolveXdgSubdir(
  slot: 'config' | 'data' | 'state',
  specificEnv: string | undefined,
  xdgEnv: string | undefined,
  fallbackRelativeSegments: readonly string[]
): string {
  const specific = specificEnv?.trim();
  if (specific) return resolveStoragePath(specific);
  const overrideHome = process.env.NANOCELL_HOME?.trim();
  if (overrideHome) return resolveStoragePath(overrideHome);
  const xdg = xdgEnv?.trim();
  if (xdg) return path.join(resolveStoragePath(xdg), 'nanocell');
  const winDefault = resolveWindowsDefaultDir(slot);
  if (winDefault) return winDefault;
  return path.join(os.homedir(), ...fallbackRelativeSegments, 'nanocell');
}

/**
 * User configuration directory:
 * - `$NANOCELL_CONFIG_DIR` -> `$NANOCELL_HOME` -> `$XDG_CONFIG_HOME/nanocell`
 * - On Windows: `%APPDATA%\nanocell\config` (fallback: `%LOCALAPPDATA%\nanocell\config`, then `~/.config/nanocell`)
 * - On Unix: `~/.config/nanocell`
 */
export function getNanocellConfigDir(): string {
  return resolveXdgSubdir(
    'config',
    process.env.NANOCELL_CONFIG_DIR,
    process.env.XDG_CONFIG_HOME,
    ['.config']
  );
}

/**
 * Persistent sandbox data directory:
 * - `$NANOCELL_DATA_DIR` -> `$NANOCELL_HOME` -> `$XDG_DATA_HOME/nanocell`
 * - On Windows: `%LOCALAPPDATA%\nanocell\data` (fallback: `~/.local/share/nanocell`)
 * - On Unix: `~/.local/share/nanocell`
 */
export function getNanocellDataDir(): string {
  return resolveXdgSubdir(
    'data',
    process.env.NANOCELL_DATA_DIR,
    process.env.XDG_DATA_HOME,
    ['.local', 'share']
  );
}

/**
 * Runtime state directory:
 * - `$NANOCELL_STATE_DIR` -> `$NANOCELL_HOME` -> `$XDG_STATE_HOME/nanocell`
 * - On Windows: `%LOCALAPPDATA%\nanocell\state` (fallback: `~/.local/state/nanocell`)
 * - On Unix: `~/.local/state/nanocell`
 */
export function getNanocellStateDir(): string {
  return resolveXdgSubdir(
    'state',
    process.env.NANOCELL_STATE_DIR,
    process.env.XDG_STATE_HOME,
    ['.local', 'state']
  );
}

/**
 * Recomputable cache directory:
 * - `$NANOCELL_CACHE_DIR`
 * - `$XDG_CACHE_HOME/nanocell`
 * - On Windows: `%LOCALAPPDATA%\nanocell\cache` (fallback: `%USERPROFILE%\.cache\nanocell`)
 * - On Unix: `~/.cache/nanocell`
 */
export function getNanocellCacheDir(): string {
  const specific = process.env.NANOCELL_CACHE_DIR?.trim();
  if (specific) return resolveStoragePath(specific);
  const xdg = process.env.XDG_CACHE_HOME?.trim();
  if (xdg) return path.join(resolveStoragePath(xdg), 'nanocell');
  const winDefault = resolveWindowsDefaultDir('cache');
  if (winDefault) return winDefault;
  return path.join(os.homedir(), '.cache', 'nanocell');
}

/**
 * Backward-compatible alias for {@link getNanocellDataDir}.
 * Resolves `$NANOCELL_DATA_DIR` -> `$NANOCELL_HOME` -> `$XDG_DATA_HOME/nanocell` -> `~/.local/share/nanocell`.
 */
export function getNanocellHomeDir(): string {
  return getNanocellDataDir();
}

/**
 * Host filesystem storage directories used by Nanocell.
 *
 * Defaults follow the XDG Base Directory Specification for standalone CLI/SDK usage,
 * while host harnesses (such as DeepSeek Harness, Pi, or embedded apps) can inject
 * their own directory layout (either all 4 slots or a single `{ rootDir }`).
 */
export interface NanocellStoragePaths {
  /** User-editable configuration files (e.g. `config.toml`). */
  readonly configDir: string;
  /** Durable data whose loss loses user work or installed software (e.g. `sandboxes/`, `toolboxes/`, `os/`). */
  readonly dataDir: string;
  /** Runtime state across restarts (e.g. `active-sandbox`, UI state JSON). */
  readonly stateDir: string;
  /** Recomputable or re-downloadable caches (e.g. Wasmtime AOT `aot/`, OS images `os-images/`). */
  readonly cacheDir: string;
}

/**
 * Injectable host storage layout override accepted by `createNanocell`, `HarnessCellManager`,
 * and host harness adapters. Pass either individual directory overrides or `{ rootDir }`
 * (which derives `<rootDir>/{config,data,state,cache}`).
 */
export type NanocellStorageInput =
  | Partial<NanocellStoragePaths>
  | {
      /** Single root directory deriving `<rootDir>/{config,data,state,cache}`. */
      rootDir: string;
      configDir?: string;
      dataDir?: string;
      stateDir?: string;
      cacheDir?: string;
    };

function nonEmptyTrimmed(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed && trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Merge a lower-priority storage config (e.g. `config.toml`) with a higher-priority override
 * (e.g. programmatic SDK or plugin config). An override specifying `rootDir` replaces `base`
 * completely; slot-only overrides layer onto `base`.
 */
export function mergeNanocellStorageInputs(
  base?: NanocellStorageInput,
  override?: NanocellStorageInput
): NanocellStorageInput | undefined {
  if (!base) return override;
  if (!override) return base;
  if ('rootDir' in override && nonEmptyTrimmed(override.rootDir)) {
    return override;
  }
  return { ...base, ...override };
}

/**
 * Resolve host storage directories with precedence:
 * 1. Explicit per-slot override (`input.{configDir,dataDir,stateDir,cacheDir}`)
 * 2. Explicit single-root override (`input.rootDir/{config,data,state,cache}`)
 * 3. Per-slot environment variable (`NANOCELL_{CONFIG,DATA,STATE,CACHE}_DIR`)
 * 4. Optional harness `fallback` directories (e.g. `$DSH_HOME/{config,data,state,cache}/nanocell`)
 * 5. XDG / platform defaults (`NANOCELL_HOME`, `XDG_*_HOME`, `%LOCALAPPDATA%\nanocell\cache` on Windows, `~/.{config,local,cache}/nanocell`)
 */
export function resolveNanocellStorage(
  input?: NanocellStorageInput,
  fallback?: Partial<NanocellStoragePaths>
): NanocellStoragePaths {
  const rootDir =
    input && 'rootDir' in input ? nonEmptyTrimmed(input.rootDir) : undefined;
  const resolvedRoot = rootDir ? resolveStoragePath(rootDir) : undefined;

  const pick = (
    explicit: string | undefined,
    subName: 'config' | 'data' | 'state' | 'cache',
    specificEnv: string | undefined,
    fallbackDir: string | undefined,
    xdgFn: () => string
  ): string => {
    const cleanExplicit = nonEmptyTrimmed(explicit);
    if (cleanExplicit) return resolveStoragePath(cleanExplicit);
    if (resolvedRoot) return path.join(resolvedRoot, subName);
    const cleanSpecificEnv = nonEmptyTrimmed(specificEnv);
    if (cleanSpecificEnv) return resolveStoragePath(cleanSpecificEnv);
    const cleanFallback = nonEmptyTrimmed(fallbackDir);
    if (cleanFallback) return resolveStoragePath(cleanFallback);
    return xdgFn();
  };

  return {
    configDir: pick(
      input?.configDir,
      'config',
      process.env.NANOCELL_CONFIG_DIR,
      fallback?.configDir,
      getNanocellConfigDir
    ),
    dataDir: pick(
      input?.dataDir,
      'data',
      process.env.NANOCELL_DATA_DIR,
      fallback?.dataDir,
      getNanocellDataDir
    ),
    stateDir: pick(
      input?.stateDir,
      'state',
      process.env.NANOCELL_STATE_DIR,
      fallback?.stateDir,
      getNanocellStateDir
    ),
    cacheDir: pick(
      input?.cacheDir,
      'cache',
      process.env.NANOCELL_CACHE_DIR,
      fallback?.cacheDir,
      getNanocellCacheDir
    ),
  };
}

/** Wasmtime AOT compiled component cache directory (`<cacheDir>/aot`). */
export function getNanocellAotCacheDir(storage?: NanocellStorageInput): string {
  return path.join(resolveNanocellStorage(storage).cacheDir, 'aot');
}

/** Durable OS Sandbox data directory holding persistent root/data disks (`<dataDir>/os`). */
export function getNanocellOsDataDir(storage?: NanocellStorageInput): string {
  return path.join(resolveNanocellStorage(storage).dataDir, 'os');
}

/** Re-downloadable OS Sandbox distro image cache directory (`<cacheDir>/os-images`). */
export function getNanocellOsImageCacheDir(storage?: NanocellStorageInput): string {
  return path.join(resolveNanocellStorage(storage).cacheDir, 'os-images');
}

/** User/harness local WASI 0.3 ToolPacks directory (`<dataDir>/toolboxes`). */
export function getNanocellToolboxesDir(storage?: NanocellStorageInput): string {
  return path.join(resolveNanocellStorage(storage).dataDir, 'toolboxes');
}

export function validateSandboxName(name: string): string {
  const trimmed = name.trim();
  if (!trimmed || trimmed === '.' || trimmed === '..' || !SANDBOX_NAME_RE.test(trimmed)) {
    throw new Error(
      `Invalid sandbox name '${name}' (use 1-64 characters from a-z, A-Z, 0-9, '.', '_', '-')`
    );
  }
  return trimmed;
}

export function getActiveSandboxPath(): string {
  return path.join(getNanocellStateDir(), 'active-sandbox');
}

export function getSandboxesRootDir(): string {
  return path.join(getNanocellDataDir(), 'sandboxes');
}

export function getActiveSandboxName(): string {
  const filePath = getActiveSandboxPath();
  if (!fs.existsSync(filePath)) {
    return DEFAULT_SANDBOX_NAME;
  }
  try {
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    if (!raw) return DEFAULT_SANDBOX_NAME;
    return validateSandboxName(raw);
  } catch {
    return DEFAULT_SANDBOX_NAME;
  }
}

export function setActiveSandboxName(name: string): string {
  const valid = validateSandboxName(name);
  const filePath = getActiveSandboxPath();
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, `${valid}\n`, { mode: 0o600 });
  fs.renameSync(tmpPath, filePath);
  return valid;
}

export function resolveSandboxName(override?: string): string {
  if (override !== undefined) {
    return validateSandboxName(override);
  }
  if (process.env.NANOCELL_SANDBOX) {
    return validateSandboxName(process.env.NANOCELL_SANDBOX);
  }
  return getActiveSandboxName();
}

export function getSandboxPaths(name: string): SandboxPaths {
  const valid = validateSandboxName(name);
  const dir = path.join(getSandboxesRootDir(), valid);
  const overlaysDir = path.join(dir, 'overlays');
  return {
    name: valid,
    dir,
    vfsPath: path.join(dir, 'vfs.sqlite'),
    statePath: path.join(dir, 'state.json'),
    overlaysDir,
    overlayPath: (id: string) => path.join(overlaysDir, `${id}.sqlite`),
  };
}

export function ensureSandboxDir(name: string): SandboxPaths {
  const paths = getSandboxPaths(name);
  fs.mkdirSync(paths.overlaysDir, { recursive: true });
  return paths;
}

export function loadSandboxState(name: string): SandboxState {
  const paths = getSandboxPaths(name);
  if (!fs.existsSync(paths.statePath)) {
    return { version: 1, mounts: [] };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(paths.statePath, 'utf8')) as Partial<SandboxState>;
    const mounts: PersistedMount[] = [];
    if (raw && Array.isArray(raw.mounts)) {
      for (const m of raw.mounts) {
        if (
          m &&
          typeof m === 'object' &&
          typeof m.id === 'string' &&
          typeof m.hostDir === 'string' &&
          typeof m.guestPath === 'string' &&
          (m.mode === 'cow' || m.mode === 'ro')
        ) {
          mounts.push({
            id: m.id,
            hostDir: m.hostDir,
            guestPath: normalizePath(m.guestPath),
            mode: m.mode,
          });
        }
      }
    }
    mounts.sort((a, b) => a.guestPath.localeCompare(b.guestPath));
    return { version: 1, mounts };
  } catch {
    return { version: 1, mounts: [] };
  }
}

export function saveSandboxState(name: string, state: SandboxState): void {
  const paths = ensureSandboxDir(name);
  const sorted: SandboxState = {
    version: 1,
    mounts: [...state.mounts].sort((a, b) => a.guestPath.localeCompare(b.guestPath)),
  };
  const tmpPath = `${paths.statePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(sorted, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmpPath, paths.statePath);
}

function removeSqliteFiles(dbPath: string): void {
  for (const suffix of ['', '-wal', '-shm']) {
    try {
      fs.rmSync(`${dbPath}${suffix}`, { force: true });
    } catch {
      // ignore
    }
  }
}

function canonicalizeExistingHostDir(hostDir: string): string {
  const abs = path.resolve(hostDir);
  if (!fs.existsSync(abs)) {
    throw new Error(`Host directory does not exist: ${abs}`);
  }
  const st = fs.statSync(abs);
  if (!st.isDirectory()) {
    throw new Error(`Host path is not a directory: ${abs}`);
  }
  return fs.realpathSync(abs);
}

const WINDOWS_DRIVE_ROOT_RE = /^[a-zA-Z]:[\\/]?$/;

function pickDefaultGuestPath(absHost: string, existingMounts: PersistedMount[]): string {
  // Windows drive roots (`C:\`, `D:\`) default to `/host/mnt/<drive>`; Unix root `/` defaults to `/host`.
  if (WINDOWS_DRIVE_ROOT_RE.test(absHost) || absHost === '/') {
    return toHostGuestPath(absHost);
  }
  const occupied = new Set(existingMounts.map((m) => m.guestPath));
  if (!occupied.has('/work')) {
    return '/work';
  }
  const baseName = path.basename(absHost).replace(/[^a-zA-Z0-9._-]/g, '_') || 'host';
  const candidate = normalizePath(`/mnt/${baseName}`);
  const existing = existingMounts.find((m) => m.guestPath === candidate);
  if (!existing || existing.hostDir === absHost) {
    return candidate;
  }
  for (let i = 2; i < 1000; i++) {
    const next = normalizePath(`/mnt/${baseName}-${i}`);
    if (!occupied.has(next)) {
      return next;
    }
  }
  return normalizePath(`/mnt/${baseName}-${crypto.randomBytes(3).toString('hex')}`);
}

export function upsertSandboxMount(
  name: string,
  cfg: { hostDir: string; guestPath?: string; mode: HostMountMode }
): { mount: PersistedMount; replaced: boolean } {
  const absHost = canonicalizeExistingHostDir(cfg.hostDir);
  const paths = ensureSandboxDir(name);
  const state = loadSandboxState(name);

  let guestPath: string;
  if (cfg.guestPath !== undefined) {
    if (!cfg.guestPath.startsWith('/')) {
      throw new Error(`Guest mount path must be absolute (start with '/'): '${cfg.guestPath}'`);
    }
    guestPath = normalizePath(cfg.guestPath);
  } else {
    guestPath = pickDefaultGuestPath(absHost, state.mounts);
  }

  if (guestPath === '/' || guestPath === '/dev' || guestPath.startsWith('/dev/')) {
    throw new Error(`Cannot mount host directory at reserved guest path '${guestPath}'`);
  }

  const existingIdx = state.mounts.findIndex((m) => m.guestPath === guestPath);
  let replaced = false;
  let id: string;

  if (existingIdx >= 0) {
    const prev = state.mounts[existingIdx]!;
    replaced = true;
    if (prev.hostDir === absHost && prev.mode === 'cow' && cfg.mode === 'cow') {
      id = prev.id;
    } else {
      removeSqliteFiles(paths.overlayPath(prev.id));
      id = crypto.randomBytes(8).toString('hex');
    }
    state.mounts.splice(existingIdx, 1);
  } else {
    id = crypto.randomBytes(8).toString('hex');
  }

  const mount: PersistedMount = {
    id,
    hostDir: absHost,
    guestPath,
    mode: cfg.mode,
  };
  state.mounts.push(mount);
  saveSandboxState(name, state);
  return { mount, replaced };
}

export function removeSandboxMount(
  name: string,
  guestPath: string
): { removed: boolean; mount?: PersistedMount } {
  const normGuest = normalizePath(guestPath);
  const paths = getSandboxPaths(name);
  const state = loadSandboxState(name);
  const idx = state.mounts.findIndex((m) => m.guestPath === normGuest);
  if (idx < 0) {
    return { removed: false };
  }
  const [removedMount] = state.mounts.splice(idx, 1);
  if (removedMount) {
    removeSqliteFiles(paths.overlayPath(removedMount.id));
  }
  saveSandboxState(name, state);
  return { removed: true, mount: removedMount };
}

export function removeAllSandboxMounts(name: string): PersistedMount[] {
  const paths = getSandboxPaths(name);
  const state = loadSandboxState(name);
  const removed = [...state.mounts];
  for (const m of removed) {
    removeSqliteFiles(paths.overlayPath(m.id));
  }
  state.mounts = [];
  saveSandboxState(name, state);
  return removed;
}

export function resetSandbox(name: string): SandboxPaths {
  const paths = getSandboxPaths(name);
  fs.rmSync(paths.dir, { recursive: true, force: true });
  ensureSandboxDir(paths.name);
  saveSandboxState(paths.name, { version: 1, mounts: [] });
  return paths;
}

export function swapSandbox(
  targetName: string | undefined,
  opts: { fresh?: boolean } = {}
): { name: string; previous: string; fresh: boolean; paths: SandboxPaths } {
  const previous = getActiveSandboxName();
  const target = targetName ? validateSandboxName(targetName) : previous;
  const paths = opts.fresh ? resetSandbox(target) : ensureSandboxDir(target);
  setActiveSandboxName(target);
  return {
    name: target,
    previous,
    fresh: Boolean(opts.fresh),
    paths,
  };
}

export function deleteSandbox(name: string): {
  name: string;
  deleted: boolean;
  active: string;
} {
  const valid = validateSandboxName(name);
  const paths = getSandboxPaths(valid);
  const existed = fs.existsSync(paths.dir);
  if (existed) {
    fs.rmSync(paths.dir, { recursive: true, force: true });
  }
  let active = getActiveSandboxName();
  if (active === valid) {
    active = setActiveSandboxName(DEFAULT_SANDBOX_NAME);
  }
  return { name: valid, deleted: existed, active };
}

export function listSandboxes(): SandboxSummary[] {
  const active = getActiveSandboxName();
  const root = getSandboxesRootDir();
  const names = new Set<string>([active]);
  if (fs.existsSync(root)) {
    for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
      if (entry.isDirectory() && SANDBOX_NAME_RE.test(entry.name)) {
        names.add(entry.name);
      }
    }
  }
  return Array.from(names)
    .sort((a, b) => a.localeCompare(b))
    .map((name) => {
      const paths = getSandboxPaths(name);
      const state = loadSandboxState(name);
      return {
        name,
        active: name === active,
        dir: paths.dir,
        mountCount: state.mounts.length,
        hasVfs: fs.existsSync(paths.vfsPath),
      };
    });
}
