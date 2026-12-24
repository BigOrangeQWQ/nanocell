import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import { parseToml, type TomlTable } from './toml-parser.js';
import type { NanocellPluginObject } from './plugin.js';

const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);

/** Core shell/POSIX commands protected from accidental override by third-party toolboxes. */
const PROTECTED_CORE_COMMANDS = new Set([
  'sh',
  'bash',
  'brush',
  'env',
  'which',
  'xargs',
  'rm',
  'mv',
  'cp',
  'chmod',
  'cat',
  'ls',
  'pwd',
]);

export interface ToolPackComponentPtcSpec {
  readonly enabled: boolean;
  readonly namespace?: string;
}

export interface ToolPackComponentCapabilities {
  readonly network?: boolean;
}

export interface ToolPackComponentManifest {
  readonly id: string;
  readonly wasm: string;
  readonly componentName?: string;
  readonly sha256?: string;
  readonly commands: readonly string[];
  readonly aliases: readonly string[];
  readonly ptc?: ToolPackComponentPtcSpec;
  readonly capabilities?: ToolPackComponentCapabilities;
}

export interface ToolPackManifest {
  readonly schemaVersion: number;
  readonly id: string;
  readonly name: string;
  readonly version: string;
  readonly abi: 'wasip3';
  readonly title?: string;
  readonly titleZh?: string;
  readonly description?: string;
  readonly descriptionZh?: string;
  readonly baseDir: string;
  readonly manifestPath: string;
  readonly presets: Readonly<Record<string, readonly string[]>>;
  readonly components: readonly ToolPackComponentManifest[];
}

export interface LoadToolboxOptions {
  /** Role-oriented preset name declared in the ToolPack manifest (e.g. `'docs'`, `'data'`). */
  preset?: string;
  /** Explicit component IDs to include (overrides `preset`). */
  include?: readonly string[];
  /**
   * Explicit command, alias, or component names to select (e.g. `['pdf', 'xlsx']`).
   * Selects every component providing any listed command, alias, or component ID.
   */
  commands?: readonly string[];
  /** Component IDs to exclude. */
  exclude?: readonly string[];
  /** Register classic CLI aliases declared by each component. Default: `true`. */
  aliases?: boolean;
  /** Verify SHA-256 digests when declared in the manifest. Default: `true`. */
  verifySha256?: boolean;
  /** Allow overriding protected core shell commands. Default: `false`. */
  allowOverride?: boolean;
  /** Base directory used to resolve relative filesystem paths or package specifiers. */
  resolveFromDir?: string;
}

export interface ToolboxRegisterTarget {
  registerWasip3File(
    cmdName: string,
    wasmPath: string,
    opts?: {
      argvPrefix?: string[];
      componentName?: string;
      aliases?: string[];
      allowNetwork?: boolean;
    }
  ): unknown;
}

export interface LoadedToolboxComponent {
  readonly id: string;
  readonly primaryCommand: string;
  readonly commands: readonly string[];
  readonly wasmPath: string;
  readonly sha256: string;
  readonly stats: unknown;
}

export interface LoadedToolboxResult {
  readonly manifest: ToolPackManifest;
  readonly components: readonly LoadedToolboxComponent[];
  readonly commands: readonly string[];
}

function asString(v: unknown, label: string): string {
  if (typeof v !== 'string' || !v.trim()) {
    throw new Error(`Invalid toolbox manifest: '${label}' must be a non-empty string`);
  }
  return v.trim();
}

function asOptionalString(v: unknown): string | undefined {
  return typeof v === 'string' && v.trim() ? v.trim() : undefined;
}

function asStringArray(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is string => typeof x === 'string' && x.trim().length > 0);
}

function normalizeManifestObject(raw: TomlTable, manifestPath: string): ToolPackManifest {
  const schemaVersion = Number(raw.schema_version ?? raw.schemaVersion ?? 1);
  if (schemaVersion !== 1) {
    throw new Error(
      `Unsupported toolbox manifest schemaVersion=${schemaVersion} in '${manifestPath}' (expected 1)`
    );
  }
  const id = asString(raw.id, 'id');
  const name = asOptionalString(raw.name) ?? id;
  const version = asOptionalString(raw.version) ?? '0.0.0';
  const title = asOptionalString(raw.title);
  const titleZh = asOptionalString(raw.title_zh ?? raw.titleZh);
  const description = asOptionalString(raw.description);
  const descriptionZh = asOptionalString(raw.description_zh ?? raw.descriptionZh);
  const abiRaw = asOptionalString(raw.abi) ?? 'wasip3';
  if (abiRaw !== 'wasip3') {
    throw new Error(`Unsupported toolbox ABI '${abiRaw}' in '${manifestPath}' (expected 'wasip3')`);
  }

  const presets: Record<string, readonly string[]> = {};
  if (raw.presets && typeof raw.presets === 'object' && !Array.isArray(raw.presets)) {
    for (const [k, v] of Object.entries(raw.presets as TomlTable)) {
      presets[k] = Object.freeze(asStringArray(v));
    }
  }

  const rawComponents = raw.components;
  if (!Array.isArray(rawComponents) || rawComponents.length === 0) {
    throw new Error(`Toolbox manifest '${manifestPath}' must declare at least one [[components]] entry`);
  }

  const components: ToolPackComponentManifest[] = rawComponents.map((entry, idx) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`Toolbox manifest '${manifestPath}': components[${idx}] must be a table`);
    }
    const c = entry as TomlTable;
    const cid = asString(c.id, `components[${idx}].id`);
    const wasm = asString(c.wasm, `components[${idx}].wasm`);
    const commands = asStringArray(c.commands);
    if (commands.length === 0) {
      throw new Error(
        `Toolbox manifest '${manifestPath}': components[${idx}] ('${cid}') must declare at least one command`
      );
    }
    const aliases = asStringArray(c.aliases);
    const componentName =
      asOptionalString(c.component_name ?? c.componentName) ?? `nanocell-toolbox-${id}-${cid}`;
    const sha256 = asOptionalString(c.sha256);

    let ptc: ToolPackComponentPtcSpec | undefined;
    if (c.ptc && typeof c.ptc === 'object' && !Array.isArray(c.ptc)) {
      const p = c.ptc as TomlTable;
      ptc = {
        enabled: p.enabled !== false,
        namespace: asOptionalString(p.namespace),
      };
    }

    let capabilities: ToolPackComponentCapabilities | undefined;
    if (c.capabilities && typeof c.capabilities === 'object' && !Array.isArray(c.capabilities)) {
      const cap = c.capabilities as TomlTable;
      capabilities = {
        network: cap.network === true,
      };
    }

    return Object.freeze({
      id: cid,
      wasm,
      componentName,
      sha256,
      commands: Object.freeze(commands),
      aliases: Object.freeze(aliases),
      ptc,
      capabilities,
    });
  });

  return Object.freeze({
    schemaVersion,
    id,
    name,
    version,
    abi: 'wasip3',
    ...(title !== undefined ? { title } : {}),
    ...(titleZh !== undefined ? { titleZh } : {}),
    ...(description !== undefined ? { description } : {}),
    ...(descriptionZh !== undefined ? { descriptionZh } : {}),
    baseDir: path.dirname(manifestPath),
    manifestPath,
    presets: Object.freeze(presets),
    components: Object.freeze(components),
  });
}

function assertPathInsideRoot(targetPath: string, rootDir: string, errorLabel: string): void {
  const absRoot = path.resolve(rootDir);
  const absTarget = path.resolve(targetPath);
  const lexicalRel = path.relative(absRoot, absTarget);
  if (lexicalRel.startsWith('..') || path.isAbsolute(lexicalRel)) {
    throw new Error(`${errorLabel} escapes package root`);
  }
  if (fs.existsSync(absTarget) || (() => { try { fs.lstatSync(absTarget); return true; } catch { return false; } })()) {
    const realRoot = fs.realpathSync(absRoot);
    let realTarget: string;
    try {
      realTarget = fs.realpathSync(absTarget);
    } catch {
      throw new Error(`${errorLabel} escapes package root (dangling symlink)`);
    }
    const realRel = path.relative(realRoot, realTarget);
    if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
      throw new Error(`${errorLabel} escapes package root via symlink`);
    }
  }
}

/**
 * Resolve a toolbox source specifier (manifest file path, directory containing
 * `nanocell-toolbox.toml` or `nanocell-toolbox.json`, or an installed npm package name)
 * into an absolute manifest path without executing any third-party host JS.
 */
export function resolveToolboxManifestPath(source: string, resolveFromDir = process.cwd()): string {
  const candidates: string[] = [];

  // 1. Direct filesystem path (absolute or relative to `resolveFromDir`)
  const asFsPath = path.isAbsolute(source) ? source : path.resolve(resolveFromDir, source);
  if (fs.existsSync(asFsPath)) {
    const st = fs.statSync(asFsPath);
    if (st.isFile()) {
      return asFsPath;
    }
    if (st.isDirectory()) {
      for (const fname of ['nanocell-toolbox.toml', 'nanocell-toolbox.json']) {
        const p = path.join(asFsPath, fname);
        if (fs.existsSync(p)) return p;
      }
      candidates.push(path.join(asFsPath, 'nanocell-toolbox.toml'));
    }
  }

  // 2. Installed npm package name (purely reads package.json metadata; never executes JS)
  const req = createRequire(path.join(resolveFromDir, '__nanocell_toolbox_resolve__.cjs'));
  let pkgJsonPath: string | null = null;
  try {
    pkgJsonPath = req.resolve(`${source}/package.json`);
  } catch {
    // Walk up node_modules/<source>/package.json for packages whose `exports` omit `./package.json`
    const pkgParts = source.split('/');
    let cursor = path.resolve(resolveFromDir);
    while (true) {
      const candidate = path.join(cursor, 'node_modules', ...pkgParts, 'package.json');
      if (fs.existsSync(candidate)) {
        pkgJsonPath = candidate;
        break;
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) break;
      cursor = parent;
    }
    // Also check workspace sibling `packages/<shortName>` for monorepo convenience
    if (!pkgJsonPath) {
      const short = source.startsWith('@nanocell/') ? source.slice('@nanocell/'.length) : source;
      const monoPkg = path.resolve(resolveFromDir, 'packages', short, 'package.json');
      if (fs.existsSync(monoPkg)) {
        pkgJsonPath = monoPkg;
      }
    }
  }

  if (pkgJsonPath && fs.existsSync(pkgJsonPath)) {
    const pkgDir = path.dirname(pkgJsonPath);
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as {
        nanocell?: { toolbox?: string };
      };
      if (pkg.nanocell?.toolbox) {
        const declared = path.resolve(pkgDir, pkg.nanocell.toolbox);
        assertPathInsideRoot(
          declared,
          pkgDir,
          `Toolbox package '${source}' manifest path '${pkg.nanocell.toolbox}'`
        );
        if (fs.existsSync(declared)) return declared;
        candidates.push(declared);
      }
    } catch {
      // Fall through to default manifest filenames inside package directory
    }
    for (const fname of ['nanocell-toolbox.toml', 'nanocell-toolbox.json']) {
      const p = path.join(pkgDir, fname);
      if (fs.existsSync(p)) return p;
      candidates.push(p);
    }
  }

  throw new Error(
    `Could not locate 'nanocell-toolbox.toml' (or .json) for toolbox source '${source}'` +
      (candidates.length > 0 ? ` (checked: ${candidates.join(', ')})` : '')
  );
}

/** Read and validate a `nanocell-toolbox.toml` (preferred) or `nanocell-toolbox.json` manifest. */
export function loadToolboxManifest(source: string, resolveFromDir = process.cwd()): ToolPackManifest {
  const manifestPath = resolveToolboxManifestPath(source, resolveFromDir);
  const rawText = fs.readFileSync(manifestPath, 'utf8');
  const parsed: TomlTable = manifestPath.toLowerCase().endsWith('.json')
    ? (JSON.parse(rawText) as TomlTable)
    : parseToml(rawText);
  return normalizeManifestObject(parsed, manifestPath);
}

function validateAndHashWasiComponent(wasmPath: string, expectedSha256?: string, verifySha256 = true): string {
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`Toolbox WASI component not found at '${wasmPath}'`);
  }
  const bytes = fs.readFileSync(wasmPath);
  if (bytes.byteLength < 8 || !bytes.subarray(0, 4).equals(WASM_MAGIC)) {
    throw new Error(`Invalid WebAssembly binary header in '${wasmPath}'`);
  }
  const layer = bytes.readUInt16LE(6);
  if (layer !== 1) {
    throw new Error(
      `Expected WASI 0.3 Component (layer 1) in '${wasmPath}', got core module (layer ${layer})`
    );
  }
  const actualSha = crypto.createHash('sha256').update(bytes).digest('hex');
  if (verifySha256 && expectedSha256) {
    if (actualSha.toLowerCase() !== expectedSha256.toLowerCase()) {
      throw new Error(
        `SHA-256 mismatch for '${wasmPath}': expected ${expectedSha256}, got ${actualSha}`
      );
    }
  }
  return actualSha;
}

/**
 * Load and register a third-party or official WASI 0.3 ToolPack (`nanocell-toolbox.toml` / `.json`)
 * onto a `Nanocell` or `NativeWasmEngine` target without executing any third-party host JS.
 */
export function loadToolbox(
  target: ToolboxRegisterTarget,
  source: string | ToolPackManifest,
  opts: LoadToolboxOptions = {}
): LoadedToolboxResult {
  const manifest =
    typeof source === 'string'
      ? loadToolboxManifest(source, opts.resolveFromDir ?? process.cwd())
      : source;

  const byId = new Map(manifest.components.map((c) => [c.id, c]));
  let selectedIds: string[];
  if (opts.include && opts.include.length > 0) {
    selectedIds = [...new Set(opts.include)];
  } else if (opts.commands && opts.commands.length > 0) {
    const matchedIds = new Set<string>();
    for (const reqCmd of opts.commands) {
      const matched = manifest.components.filter(
        (c) => c.id === reqCmd || c.commands.includes(reqCmd) || c.aliases.includes(reqCmd)
      );
      if (matched.length === 0) {
        const available = manifest.components
          .flatMap((c) => [c.id, ...c.commands, ...c.aliases])
          .filter((v, idx, arr) => arr.indexOf(v) === idx)
          .sort();
        throw new Error(
          `Unknown command '${reqCmd}' in toolbox '${manifest.id}' (available: ${available.join(', ') || 'none'})`
        );
      }
      for (const comp of matched) {
        matchedIds.add(comp.id);
      }
    }
    selectedIds = Array.from(matchedIds);
  } else if (opts.preset) {
    const presetList = manifest.presets[opts.preset];
    if (!presetList) {
      throw new Error(
        `Unknown preset '${opts.preset}' in toolbox '${manifest.id}' (available: ${Object.keys(manifest.presets).join(', ') || 'none'})`
      );
    }
    selectedIds = [...presetList];
  } else {
    selectedIds = manifest.components.map((c) => c.id);
  }

  const excluded = new Set(opts.exclude ?? []);
  const selected: ToolPackComponentManifest[] = [];
  for (const id of selectedIds) {
    if (excluded.has(id)) continue;
    const comp = byId.get(id);
    if (!comp) {
      throw new Error(
        `Unknown component '${id}' in toolbox '${manifest.id}' (available: ${manifest.components.map((c) => c.id).join(', ')})`
      );
    }
    selected.push(comp);
  }

  if (selected.length === 0) {
    throw new Error(`loadToolbox('${manifest.id}'): no components selected`);
  }

  const includeAliases = opts.aliases ?? true;
  const verifySha256 = opts.verifySha256 ?? true;
  const allowOverride = opts.allowOverride ?? false;

  const loaded: LoadedToolboxComponent[] = [];
  const allCommands: string[] = [];

  for (const comp of selected) {
    const wasmPath = path.resolve(manifest.baseDir, comp.wasm);
    // Prevent manifest path traversal (both lexical and via symlinks) outside the package directory
    assertPathInsideRoot(
      wasmPath,
      manifest.baseDir,
      `Toolbox '${manifest.id}' component '${comp.id}' wasm path '${comp.wasm}'`
    );

    const sha256 = validateAndHashWasiComponent(wasmPath, comp.sha256, verifySha256);
    const cmds = includeAliases ? [...comp.commands, ...comp.aliases] : [...comp.commands];

    if (!allowOverride) {
      for (const cmd of cmds) {
        if (PROTECTED_CORE_COMMANDS.has(cmd)) {
          throw new Error(
            `Toolbox '${manifest.id}' attempted to override protected core command '${cmd}' (pass allowOverride: true to allow)`
          );
        }
      }
    }

    const [primaryCommand, ...aliases] = cmds;
    const stats = target.registerWasip3File(primaryCommand!, wasmPath, {
      componentName: comp.componentName,
      aliases,
      allowNetwork: comp.capabilities?.network === true,
    });

    loaded.push({
      id: comp.id,
      primaryCommand: primaryCommand!,
      commands: cmds,
      wasmPath,
      sha256,
      stats,
    });
    allCommands.push(...cmds);
  }

  allCommands.sort();
  return {
    manifest,
    components: loaded,
    commands: allCommands,
  };
}

/**
 * Functional plugin factory for loading an official or third-party WASI 0.3 ToolPack
 * (`nanocell-toolbox.toml` / `.json`) via `cell.load(...)` or `createNanocell({ plugins: [...] })`.
 *
 * ```ts
 * const cell = createNanocell().load(
 *   toolbox('@nanocell/toolbox-office', { preset: 'data' }),
 *   toolbox('./packs/acme-finance'),
 * );
 * ```
 */
export function toolbox(
  source: string | ToolPackManifest,
  opts: LoadToolboxOptions = {}
): NanocellPluginObject<ToolboxRegisterTarget> {
  const name = typeof source === 'string' ? source : source.name || source.id;
  const id = typeof source === 'string' ? undefined : source.id;
  const config: Record<string, unknown> = {};
  if (opts.preset !== undefined) config.preset = opts.preset;
  if (opts.include?.length) config.include = [...opts.include];
  if (opts.commands?.length) config.commands = [...opts.commands];
  if (opts.exclude?.length) config.exclude = [...opts.exclude];
  if (opts.aliases !== undefined) config.aliases = opts.aliases;
  if (opts.verifySha256 !== undefined) config.verifySha256 = opts.verifySha256;
  if (opts.allowOverride !== undefined) config.allowOverride = opts.allowOverride;

  return {
    name,
    ...(id !== undefined ? { id } : {}),
    kind: 'toolbox',
    ...(typeof source === 'object' ? { version: source.version } : {}),
    ...(Object.keys(config).length > 0 ? { config: Object.freeze(config) } : {}),
    setup(target) {
      const res = loadToolbox(target, source, opts);
      return {
        commands: res.commands,
        version: res.manifest.version,
      };
    },
  };
}
