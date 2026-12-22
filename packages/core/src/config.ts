import * as fs from 'node:fs';
import * as path from 'node:path';
import type { OsSandboxBackend, OsSandboxRuntimeOptions } from './os-sandbox-loader.js';
import type { NanocellOptions, NanocellPluginInput } from './nanocell/types.js';
import type { RequestedRuntime } from './router.js';
import { getNanocellConfigDir } from './sandbox-store.js';
import { parseToml, type TomlTable } from './toml-parser.js';
import { toolbox } from './toolbox-loader.js';

export type NanocellConfigOsDistro = NonNullable<OsSandboxRuntimeOptions['distro']>;

export interface ToolboxConfigEntry {
  /** Explicit enablement gate: installed toolboxes are NEVER loaded unless `enabled: true`. */
  enabled: boolean;
  /** npm package name, directory path, or path to `nanocell-toolbox.toml` / `.json`. */
  source: string;
  /** Optional preset name declared in the toolbox manifest. */
  preset?: string;
  /** Optional explicit component allowlist (overrides `preset`). */
  include?: string[];
  /** Optional component denylist. */
  exclude?: string[];
  /** Include classic CLI aliases (default: `true`). */
  aliases?: boolean;
  /** Verify SHA-256 digests declared in manifest (default: `true`). */
  verifySha256?: boolean;
  /** Allow overriding protected core shell commands (default: `false`). */
  allowOverride?: boolean;
}

export interface NanocellConfigPolicyRule {
  prefix: string;
  access: 'rw' | 'ro' | 'deny';
}

export interface NanocellConfigFile {
  /** Absolute path to the loaded config file (if loaded from disk). */
  configPath?: string;
  /** Directory containing the config file, used to resolve relative toolbox/mount paths. */
  configDir: string;
  sandbox?: string;
  workDir?: string;
  homeDir?: string;
  timezone?: string;
  runtime?: RequestedRuntime;
  timeoutMs?: number;
  memMiB?: number;
  os?: {
    enabled?: boolean;
    backend?: OsSandboxBackend;
    distro?: NanocellConfigOsDistro;
    network?: boolean;
    persist?: boolean;
    memoryMiB?: number;
  };
  policy?: {
    defaultAccess?: 'rw' | 'ro' | 'deny';
    rules: NanocellConfigPolicyRule[];
  };
  env?: Record<string, string>;
  toolboxes: Record<string, ToolboxConfigEntry>;
}

/**
 * Resolve the effective `nanocell.toml` / `config.toml` path:
 *   1. Explicit `--config <path>` (throws if missing)
 *   2. `NANOCELL_CONFIG` env var (throws if missing)
 *   3. `./nanocell.toml` in current working directory (optional)
 *   4. `$XDG_CONFIG_HOME/nanocell/config.toml` (default `~/.config/nanocell/config.toml`,
 *      also respecting `NANOCELL_CONFIG_DIR` / `NANOCELL_HOME`, optional)
 */
export function resolveNanocellConfigPath(
  explicitPath?: string,
  cwd = process.cwd()
): string | null {
  if (explicitPath) {
    const resolved = path.resolve(cwd, explicitPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Nanocell config file not found: '${resolved}'`);
    }
    return resolved;
  }

  const envPath = process.env.NANOCELL_CONFIG?.trim();
  if (envPath) {
    const resolved = path.resolve(cwd, envPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`NANOCELL_CONFIG file not found: '${resolved}'`);
    }
    return resolved;
  }

  const localToml = path.join(cwd, 'nanocell.toml');
  if (fs.existsSync(localToml) && fs.statSync(localToml).isFile()) {
    return localToml;
  }

  const userToml = path.join(getNanocellConfigDir(), 'config.toml');
  if (fs.existsSync(userToml) && fs.statSync(userToml).isFile()) {
    return userToml;
  }

  return null;
}

function optStr(v: unknown): string | undefined {
  return typeof v === 'string' && v.trim() ? v.trim() : undefined;
}

function optBool(v: unknown): boolean | undefined {
  return typeof v === 'boolean' ? v : undefined;
}

function optNum(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined;
}

function optStrArr(v: unknown): string[] | undefined {
  if (!Array.isArray(v)) return undefined;
  return v.filter((x): x is string => typeof x === 'string' && x.trim().length > 0);
}

/** Parse a `config.toml` / `nanocell.toml` string into a typed {@link NanocellConfigFile}. */
export function parseNanocellConfigToml(
  tomlText: string,
  opts: { configPath?: string; configDir?: string } = {}
): NanocellConfigFile {
  const raw = parseToml(tomlText);
  const configDir =
    opts.configDir ?? (opts.configPath ? path.dirname(opts.configPath) : process.cwd());

  if (raw.tier !== undefined) {
    throw new Error("Legacy 'tier' in config.toml is no longer supported; use 'runtime' instead");
  }
  if (raw.l3 !== undefined) {
    throw new Error(
      "Legacy 'l3' in config.toml is no longer supported; use '[os]' (or 'os = false') instead"
    );
  }

  const runtimeRaw = optStr(raw.runtime);
  let runtime: RequestedRuntime | undefined;
  if (runtimeRaw) {
    if (
      runtimeRaw !== 'auto' &&
      runtimeRaw !== 'ts' &&
      runtimeRaw !== 'js' &&
      runtimeRaw !== 'py' &&
      runtimeRaw !== 'bash' &&
      runtimeRaw !== 'os'
    ) {
      throw new Error(`Invalid runtime '${runtimeRaw}' in config.toml`);
    }
    runtime = runtimeRaw;
  }

  let os: NanocellConfigFile['os'];
  if (typeof raw.os === 'boolean') {
    os = { enabled: raw.os };
  } else if (raw.os && typeof raw.os === 'object' && !Array.isArray(raw.os)) {
    const t = raw.os as TomlTable;
    const backendRaw = optStr(t.backend);
    if (backendRaw && backendRaw !== 'wasm-os' && backendRaw !== 'native' && backendRaw !== 'auto') {
      throw new Error(`Invalid os.backend '${backendRaw}' in config.toml`);
    }
    const distroRaw = optStr(t.distro);
    if (distroRaw && distroRaw !== 'debian' && distroRaw !== 'alpine' && distroRaw !== 'busybox') {
      throw new Error(`Invalid os.distro '${distroRaw}' in config.toml`);
    }
    os = {
      enabled: optBool(t.enabled),
      backend: backendRaw as OsSandboxBackend | undefined,
      distro: distroRaw as NanocellConfigOsDistro | undefined,
      network: optBool(t.network),
      persist: optBool(t.persist),
      memoryMiB: optNum(t.memory_mib ?? t.memoryMiB),
    };
  }

  let policy: NanocellConfigFile['policy'];
  if (raw.policy && typeof raw.policy === 'object' && !Array.isArray(raw.policy)) {
    const p = raw.policy as TomlTable;
    const defAcc = optStr(p.default_access ?? p.defaultAccess);
    if (defAcc && defAcc !== 'rw' && defAcc !== 'ro' && defAcc !== 'deny') {
      throw new Error(`Invalid policy.default_access '${defAcc}' in config.toml`);
    }
    let rules: NanocellConfigPolicyRule[] | undefined;
    if (Array.isArray(p.rules)) {
      rules = p.rules.map((r, idx) => {
        if (!r || typeof r !== 'object' || Array.isArray(r)) {
          throw new Error(`policy.rules[${idx}] must be a table`);
        }
        const rt = r as TomlTable;
        const prefix = optStr(rt.prefix);
        const access = optStr(rt.access);
        if (!prefix || (access !== 'rw' && access !== 'ro' && access !== 'deny')) {
          throw new Error(`policy.rules[${idx}] requires valid prefix and access (rw|ro|deny)`);
        }
        return { prefix, access };
      });
    }
    policy = {
      defaultAccess: defAcc as 'rw' | 'ro' | 'deny' | undefined,
      rules: rules ?? [],
    };
  }

  let env: Record<string, string> | undefined;
  if (raw.env && typeof raw.env === 'object' && !Array.isArray(raw.env)) {
    env = {};
    for (const [k, v] of Object.entries(raw.env as TomlTable)) {
      if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
        env[k] = String(v);
      }
    }
  }

  const toolboxes: Record<string, ToolboxConfigEntry> = {};
  if (raw.toolboxes && typeof raw.toolboxes === 'object' && !Array.isArray(raw.toolboxes)) {
    for (const [key, entryVal] of Object.entries(raw.toolboxes as TomlTable)) {
      if (!entryVal || typeof entryVal !== 'object' || Array.isArray(entryVal)) {
        throw new Error(`toolboxes.${key} in config.toml must be a table`);
      }
      const et = entryVal as TomlTable;
      const enabled = et.enabled === true;
      const source = optStr(et.source) ?? `@nanocell/toolbox-${key}`;
      toolboxes[key] = {
        enabled,
        source,
        preset: optStr(et.preset),
        include: optStrArr(et.include),
        exclude: optStrArr(et.exclude),
        aliases: optBool(et.aliases),
        verifySha256: optBool(et.verify_sha256 ?? et.verifySha256),
        allowOverride: optBool(et.allow_override ?? et.allowOverride),
      };
    }
  }

  return {
    configPath: opts.configPath,
    configDir,
    sandbox: optStr(raw.sandbox),
    workDir: optStr(raw.work_dir ?? raw.workDir),
    homeDir: optStr(raw.home_dir ?? raw.homeDir),
    timezone: optStr(raw.timezone),
    runtime,
    timeoutMs: optNum(raw.timeout_ms ?? raw.timeoutMs),
    memMiB: optNum(raw.mem_mib ?? raw.memMiB),
    os,
    policy,
    env,
    toolboxes,
  };
}

/** Load a `config.toml` / `nanocell.toml` from disk. */
export function loadNanocellConfig(filePath: string): NanocellConfigFile {
  const abs = path.resolve(filePath);
  const content = fs.readFileSync(abs, 'utf8');
  return parseNanocellConfigToml(content, {
    configPath: abs,
    configDir: path.dirname(abs),
  });
}

/** Convert a parsed {@link NanocellConfigFile} into {@link NanocellOptions}, with optional overrides. */
export function configToNanocellOptions(
  cfg: NanocellConfigFile,
  overrides: Partial<NanocellOptions> = {}
): NanocellOptions {
  const osCfg =
    overrides.os !== undefined
      ? overrides.os
      : cfg.os
        ? cfg.os.enabled === false
          ? false
          : {
              ...(cfg.os.enabled !== undefined ? { enabled: cfg.os.enabled } : {}),
              ...(cfg.os.backend !== undefined ? { backend: cfg.os.backend } : {}),
              ...(cfg.os.distro !== undefined ? { distro: cfg.os.distro } : {}),
              ...(cfg.os.network !== undefined ? { network: cfg.os.network } : {}),
              ...(cfg.os.persist !== undefined ? { persist: cfg.os.persist } : {}),
              ...(cfg.os.memoryMiB !== undefined ? { memoryMiB: cfg.os.memoryMiB } : {}),
            }
        : undefined;

  const toolboxPlugins: NanocellPluginInput[] = Object.values(cfg.toolboxes)
    .filter((entry) => entry.enabled)
    .map((entry) =>
      toolbox(entry.source, {
        preset: entry.preset,
        include: entry.include,
        exclude: entry.exclude,
        aliases: entry.aliases,
        verifySha256: entry.verifySha256,
        allowOverride: entry.allowOverride,
        resolveFromDir: cfg.configDir,
      })
    );

  const mergedUse: NanocellPluginInput[] | undefined =
    toolboxPlugins.length > 0 || (overrides.use && overrides.use.length > 0)
      ? [...toolboxPlugins, ...(overrides.use ?? [])]
      : undefined;

  const mergedEnv =
    cfg.env || overrides.env ? { ...(cfg.env ?? {}), ...(overrides.env ?? {}) } : undefined;

  return {
    ...(cfg.workDir !== undefined ? { workDir: cfg.workDir } : {}),
    ...(cfg.homeDir !== undefined ? { homeDir: cfg.homeDir } : {}),
    ...(cfg.timezone !== undefined ? { timezone: cfg.timezone } : {}),
    ...(cfg.policy !== undefined ? { policy: cfg.policy } : {}),
    ...overrides,
    ...(osCfg !== undefined ? { os: osCfg } : {}),
    ...(mergedEnv !== undefined ? { env: mergedEnv } : {}),
    ...(mergedUse !== undefined ? { use: mergedUse } : {}),
  };
}
