import * as fs from 'node:fs';
import * as path from 'node:path';
import * as YAML from 'yaml';
import {
  getNanocellConfigDir,
  getNanocellDataDir,
  loadToolboxManifest,
  resolveToolboxManifestPath,
  type NanocellStoragePaths,
  type ToolPackManifest,
} from '@nanocell/core';
import type { NanocellToolboxPluginConfig } from './config.js';
import type {
  ScannedToolboxInfo,
  ToolboxBilingualText,
  ToolboxComponentSummary,
  ToolboxOrigin,
} from './protocol.js';

export interface PersistedToolboxEntry {
  enabled: boolean;
  preset?: string;
  source?: string;
}

export interface PersistedToolboxesState {
  version: 1;
  entries: Record<string, PersistedToolboxEntry>;
}

export interface DiscoveredToolboxRecord {
  readonly info: ScannedToolboxInfo;
  readonly manifest: ToolPackManifest;
  readonly resolveFromDir: string;
  readonly configOptions?: NanocellToolboxPluginConfig;
}

export interface ScanToolboxesOptions {
  /** Directory of `@nanocell/dsh-nanocell` package (for resolving optionalDependencies & workspace siblings). */
  dshPackageDir: string;
  /** Workspace / plugin cwd. */
  cwd: string;
  /** Resolved host storage directories (`<dataDir>/toolboxes` and `<configDir>/toolboxes` are scanned). */
  storage?: NanocellStoragePaths;
  /** Optional legacy host `~/.dsh` directory (also scans legacy `<dshHome>/nanocell-toolboxes`). */
  dshHomeDir?: string;
  /** Directory of loaded `nanocell.toml`, if any. */
  configDir?: string;
  /** Explicit configured `toolboxes` entries (merged Cordis + `nanocell.toml`). */
  configuredToolboxes: Readonly<Record<string, boolean | NanocellToolboxPluginConfig>>;
  /** Persisted user toggle overrides (highest precedence for enabled/preset toggles). */
  persistedOverrides?: Readonly<Record<string, PersistedToolboxEntry>>;
  /** Additional directories to scan for subdirectories containing `nanocell-toolbox.toml`/`.json`. */
  extraScanDirs?: readonly string[];
}

const KNOWN_TOOLBOX_CATALOG: Readonly<
  Record<
    string,
    {
      readonly title: ToolboxBilingualText;
      readonly description: ToolboxBilingualText;
    }
  >
> = {
  office: {
    title: {
      en: 'Office, PDF, Diagram & Image Suite',
      zh: '办公文档、PDF、图表与图像处理套件',
    },
    description: {
      en: '11 pure-Rust WASI components for Excel/Word/PowerPoint/PDF editing, email/calendar parsing, SVG charts, Mermaid/Graphviz diagrams, PDF/SVG rasterization, image processing, and QR/barcode scanning.',
      zh: '11 个纯 Rust WASI 组件，覆盖 Excel/Word/PPT/PDF 处理、邮件与日历解析、SVG 图表、Mermaid/Graphviz 架构图渲染、PDF/SVG 转图、图像编辑与二维码/条码识别。',
    },
  },
  typst: {
    title: {
      en: 'Typst Typesetting Engine',
      zh: 'Typst 专业排版引擎',
    },
    description: {
      en: 'Pure-Rust Typst 0.15 typesetting compiler for generating publication-grade PDF and SVG documents with bundled fonts and custom VFS font paths.',
      zh: '纯 Rust Typst 0.15 排版编译器，内置字体并支持自定义 VFS 字体路径，可将 .typ 源码编译为出版级 PDF 与 SVG 文档。',
    },
  },
};

const BUILTIN_OPTIONAL_PACKAGES: readonly { readonly key: string; readonly pkg: string }[] = [
  { key: 'office', pkg: '@nanocell/toolbox-office' },
  { key: 'typst', pkg: '@nanocell/toolbox-typst' },
];

function safeStat(p: string): fs.Stats | null {
  try {
    return fs.statSync(p);
  } catch {
    return null;
  }
}

function safeRealpath(p: string): string {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

interface PackageMeta {
  description?: string;
  title?: string;
  titleZh?: string;
  descriptionZh?: string;
}

function readPackageMetaNearManifest(manifestDir: string): PackageMeta {
  const pkgPath = path.join(manifestDir, 'package.json');
  if (!safeStat(pkgPath)?.isFile()) return {};
  try {
    const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      description?: unknown;
      nanocell?: {
        title?: unknown;
        title_zh?: unknown;
        titleZh?: unknown;
        description?: unknown;
        description_zh?: unknown;
        descriptionZh?: unknown;
      };
    };
    const nc = raw.nanocell;
    return {
      title: typeof nc?.title === 'string' && nc.title.trim() ? nc.title.trim() : undefined,
      titleZh:
        typeof nc?.title_zh === 'string' && nc.title_zh.trim()
          ? nc.title_zh.trim()
          : typeof nc?.titleZh === 'string' && nc.titleZh.trim()
            ? nc.titleZh.trim()
            : undefined,
      description:
        typeof nc?.description === 'string' && nc.description.trim()
          ? nc.description.trim()
          : typeof raw.description === 'string' && raw.description.trim()
            ? raw.description.trim()
            : undefined,
      descriptionZh:
        typeof nc?.description_zh === 'string' && nc.description_zh.trim()
          ? nc.description_zh.trim()
          : typeof nc?.descriptionZh === 'string' && nc.descriptionZh.trim()
            ? nc.descriptionZh.trim()
            : undefined,
    };
  } catch {
    return {};
  }
}

function formatFallbackTitle(manifest: ToolPackManifest): ToolboxBilingualText {
  const label = manifest.name || manifest.id;
  return { en: label, zh: label };
}

function formatFallbackDescription(
  manifest: ToolPackManifest,
  commands: readonly string[]
): ToolboxBilingualText {
  const preview = commands.slice(0, 8);
  const moreEn = commands.length > preview.length ? ` (+${commands.length - preview.length} more)` : '';
  const moreZh = commands.length > preview.length ? ` 等 ${commands.length} 个命令` : '';
  return {
    en: `WASI 0.3 ToolPack (${manifest.components.length} components) providing: ${preview.join(', ')}${moreEn}.`,
    zh: `WASI 0.3 工具包（${manifest.components.length} 个组件），提供命令：${preview.join('、')}${moreZh}。`,
  };
}

function buildBilingualMeta(
  manifest: ToolPackManifest,
  commands: readonly string[]
): { title: ToolboxBilingualText; description: ToolboxBilingualText } {
  const known = KNOWN_TOOLBOX_CATALOG[manifest.id];
  const pkgMeta = readPackageMetaNearManifest(manifest.baseDir);
  const fallbackTitle = formatFallbackTitle(manifest);
  const fallbackDesc = formatFallbackDescription(manifest, commands);

  const titleEn = manifest.title ?? pkgMeta.title ?? known?.title.en ?? fallbackTitle.en;
  const titleZh = manifest.titleZh ?? pkgMeta.titleZh ?? known?.title.zh ?? titleEn;

  const descEn = manifest.description ?? pkgMeta.description ?? known?.description.en ?? fallbackDesc.en;
  const descZh = manifest.descriptionZh ?? pkgMeta.descriptionZh ?? known?.description.zh ?? descEn;

  return {
    title: { en: titleEn, zh: titleZh },
    description: { en: descEn, zh: descZh },
  };
}

function inspectManifestCandidate(params: {
  manifestPath: string;
  source: string;
  keyHint?: string;
  origin: ToolboxOrigin;
  resolveFromDir: string;
  configuredEntry?: boolean | NanocellToolboxPluginConfig;
  persistedEntry?: PersistedToolboxEntry;
}): DiscoveredToolboxRecord | null {
  let manifest: ToolPackManifest;
  try {
    manifest = loadToolboxManifest(params.manifestPath);
  } catch {
    return null;
  }

  const key = params.keyHint ?? manifest.id;
  const cfgObj: NanocellToolboxPluginConfig | undefined =
    typeof params.configuredEntry === 'object' ? params.configuredEntry : undefined;

  const defaultEnabled =
    params.configuredEntry === true
      ? true
      : params.configuredEntry === false
        ? false
        : typeof params.configuredEntry === 'object'
          ? params.configuredEntry.enabled !== false
          : false;

  const enabled =
    params.persistedEntry !== undefined ? params.persistedEntry.enabled : defaultEnabled;

  const presets = Object.keys(manifest.presets);
  const rawActivePreset = params.persistedEntry?.preset ?? cfgObj?.preset;
  const activePreset =
    rawActivePreset && manifest.presets[rawActivePreset] ? rawActivePreset : undefined;

  const includeAliases = cfgObj?.aliases ?? true;
  const components: ToolboxComponentSummary[] = [];
  const allCommands = new Set<string>();
  const missingWasm: string[] = [];
  let totalBytes = 0;

  for (const comp of manifest.components) {
    const wasmPath = path.resolve(manifest.baseDir, comp.wasm);
    const rel = path.relative(manifest.baseDir, wasmPath);
    const escapes = rel.startsWith('..') || path.isAbsolute(rel);
    const st = escapes ? null : safeStat(wasmPath);
    const present = Boolean(st?.isFile() && st.size >= 8);
    const bytes = present && st ? st.size : 0;
    totalBytes += bytes;
    if (!present) {
      missingWasm.push(comp.wasm);
    }

    for (const cmd of comp.commands) allCommands.add(cmd);
    if (includeAliases) {
      for (const alias of comp.aliases) allCommands.add(alias);
    }

    components.push({
      id: comp.id,
      commands: comp.commands,
      aliases: comp.aliases,
      ...(comp.ptc?.namespace ? { ptcNamespace: comp.ptc.namespace } : {}),
      present,
      bytes,
    });
  }

  const sortedCommands = Array.from(allCommands).sort();
  const { title, description } = buildBilingualMeta(manifest, sortedCommands);

  // If a preset is active, availability only requires that preset's components to be present.
  const requiredIds = activePreset ? new Set(manifest.presets[activePreset]) : null;
  const available = components.some(() => true) &&
    components.every((c) => (requiredIds && !requiredIds.has(c.id) ? true : c.present));

  const info: ScannedToolboxInfo = {
    id: manifest.id,
    key,
    name: manifest.name,
    version: manifest.version,
    source: params.source,
    manifestPath: manifest.manifestPath,
    origin: params.origin,
    enabled,
    available,
    missingWasm,
    totalBytes,
    title,
    description,
    presets,
    ...(activePreset !== undefined ? { activePreset } : {}),
    commands: sortedCommands,
    components,
  };

  return {
    info,
    manifest,
    resolveFromDir: params.resolveFromDir,
    configOptions: cfgObj,
  };
}

function findManifestInPackageDir(pkgDir: string): string | null {
  const pkgJsonPath = path.join(pkgDir, 'package.json');
  if (safeStat(pkgJsonPath)?.isFile()) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as {
        nanocell?: { toolbox?: string };
      };
      if (typeof pkg.nanocell?.toolbox === 'string' && pkg.nanocell.toolbox.trim()) {
        const declared = path.resolve(pkgDir, pkg.nanocell.toolbox.trim());
        if (safeStat(declared)?.isFile()) return declared;
      }
    } catch {
      // fall through to default filenames
    }
  }
  for (const fname of ['nanocell-toolbox.toml', 'nanocell-toolbox.json']) {
    const candidate = path.join(pkgDir, fname);
    if (safeStat(candidate)?.isFile()) return candidate;
  }
  return null;
}

function collectNodeModulesToolboxDirs(startDir: string): Array<{ pkgName: string; dir: string }> {
  const out: Array<{ pkgName: string; dir: string }> = [];
  const visitedNm = new Set<string>();
  let cursor = path.resolve(startDir);

  for (let depth = 0; depth < 6; depth++) {
    const nmDir = path.join(cursor, 'node_modules');
    const nmSt = safeStat(nmDir);
    if (nmSt?.isDirectory()) {
      const realNm = safeRealpath(nmDir);
      if (!visitedNm.has(realNm)) {
        visitedNm.add(realNm);
        let entries: fs.Dirent[];
        try {
          entries = fs.readdirSync(nmDir, { withFileTypes: true });
        } catch {
          entries = [];
        }
        for (const entry of entries) {
          if (entry.name.startsWith('.')) continue;
          const full = path.join(nmDir, entry.name);
          if (entry.name.startsWith('@')) {
            let scoped: fs.Dirent[];
            try {
              scoped = fs.readdirSync(full, { withFileTypes: true });
            } catch {
              scoped = [];
            }
            for (const sub of scoped) {
              if (sub.name.startsWith('.')) continue;
              // Fast filter: check @nanocell/toolbox-* or any package containing "toolbox" / "nanocell"
              if (
                entry.name === '@nanocell' ||
                sub.name.includes('toolbox') ||
                sub.name.includes('nanocell')
              ) {
                out.push({ pkgName: `${entry.name}/${sub.name}`, dir: path.join(full, sub.name) });
              }
            }
          } else if (entry.name.includes('toolbox') || entry.name.includes('nanocell')) {
            out.push({ pkgName: entry.name, dir: full });
          }
        }
      }
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  return out;
}

function collectUserDirManifests(dir: string): Array<{ source: string; manifestPath: string }> {
  const st = safeStat(dir);
  if (!st?.isDirectory()) return [];
  const out: Array<{ source: string; manifestPath: string }> = [];

  // Direct manifest inside `dir`
  const direct = findManifestInPackageDir(dir);
  if (direct) {
    out.push({ source: dir, manifestPath: direct });
    return out;
  }

  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (entry.name.startsWith('.')) continue;
    const subDir = path.join(dir, entry.name);
    if (!safeStat(subDir)?.isDirectory()) continue;
    const manifestPath = findManifestInPackageDir(subDir);
    if (manifestPath) {
      out.push({ source: subDir, manifestPath });
    }
  }
  return out;
}

/**
 * Auto-discover installed and local WASI 0.3 ToolPacks (`nanocell-toolbox.toml` / `.json`)
 * without executing any third-party JavaScript.
 */
export function scanWasiToolboxes(opts: ScanToolboxesOptions): DiscoveredToolboxRecord[] {
  const baseDir = opts.configDir ?? opts.cwd;
  const byManifest = new Set<string>();
  const byId = new Map<string, DiscoveredToolboxRecord>();

  const configuredByKey = opts.configuredToolboxes;
  const persisted = opts.persistedOverrides ?? {};

  const lookupConfigured = (
    id: string,
    keyHint?: string
  ): boolean | NanocellToolboxPluginConfig | undefined => {
    if (keyHint && keyHint in configuredByKey) return configuredByKey[keyHint];
    if (id in configuredByKey) return configuredByKey[id];
    return undefined;
  };

  const lookupPersisted = (id: string, keyHint?: string): PersistedToolboxEntry | undefined => {
    if (id in persisted) return persisted[id];
    if (keyHint && keyHint in persisted) return persisted[keyHint];
    return undefined;
  };

  const addCandidate = (candidate: {
    manifestPath: string;
    source: string;
    keyHint?: string;
    origin: ToolboxOrigin;
    resolveFromDir: string;
  }): void => {
    const canon = safeRealpath(candidate.manifestPath);
    if (byManifest.has(canon)) return;

    // Peek id via manifest load so we can bind matching configured/persisted state accurately
    let peekId: string | undefined;
    try {
      peekId = loadToolboxManifest(canon).id;
    } catch {
      return;
    }
    if (byId.has(peekId)) return;

    const record = inspectManifestCandidate({
      manifestPath: canon,
      source: candidate.source,
      keyHint: candidate.keyHint ?? peekId,
      origin: candidate.origin,
      resolveFromDir: candidate.resolveFromDir,
      configuredEntry: lookupConfigured(peekId, candidate.keyHint),
      persistedEntry: lookupPersisted(peekId, candidate.keyHint),
    });
    if (!record) return;

    byManifest.add(canon);
    byId.set(record.info.id, record);
  };

  // 1. Explicitly configured toolboxes (Cordis config + optional nanocell.toml)
  for (const [key, entry] of Object.entries(configuredByKey)) {
    const source =
      (typeof entry === 'object' && entry.source?.trim()) || `@nanocell/toolbox-${key}`;
    const tryDirs = [opts.dshPackageDir, baseDir, opts.cwd];
    for (const dir of tryDirs) {
      try {
        const manifestPath = resolveToolboxManifestPath(source, dir);
        addCandidate({
          manifestPath,
          source,
          keyHint: key,
          origin: 'configured',
          resolveFromDir: dir,
        });
        break;
      } catch {
        // try next resolution root
      }
    }
  }

  // 2. Built-in optional official ToolPacks (`@nanocell/toolbox-office`, `@nanocell/toolbox-typst`)
  for (const { key, pkg } of BUILTIN_OPTIONAL_PACKAGES) {
    const tryDirs = [opts.dshPackageDir, opts.cwd];
    let resolved = false;
    for (const dir of tryDirs) {
      try {
        const manifestPath = resolveToolboxManifestPath(pkg, dir);
        addCandidate({
          manifestPath,
          source: pkg,
          keyHint: key,
          origin: 'builtin-optional',
          resolveFromDir: dir,
        });
        resolved = true;
        break;
      } catch {
        // try next
      }
    }
    // Monorepo convenience fallback (`../../packages/toolbox-<key>`)
    if (!resolved) {
      const monoDir = path.resolve(opts.dshPackageDir, '../../packages', `toolbox-${key}`);
      const manifestPath = findManifestInPackageDir(monoDir);
      if (manifestPath) {
        addCandidate({
          manifestPath,
          source: pkg,
          keyHint: key,
          origin: 'builtin-optional',
          resolveFromDir: opts.dshPackageDir,
        });
      }
    }
  }

  // 3. Installed npm packages in `node_modules` (optionalDependencies, profile installs, workspace links)
  for (const searchRoot of [opts.dshPackageDir, opts.cwd]) {
    for (const { pkgName, dir } of collectNodeModulesToolboxDirs(searchRoot)) {
      const manifestPath = findManifestInPackageDir(dir);
      if (manifestPath) {
        addCandidate({
          manifestPath,
          source: pkgName,
          origin: 'installed-package',
          resolveFromDir: searchRoot,
        });
      }
    }
  }

  // 4. Harness & user local ToolPack directories:
  //    primary harness storage (`<dataDir>/toolboxes`, `<configDir>/toolboxes`),
  //    legacy DSH top-level (`<dshHome>/nanocell-toolboxes`),
  //    standalone XDG (`~/.local/share/nanocell/toolboxes`, `~/.config/nanocell/toolboxes`),
  //    and explicit `extraScanDirs`.
  const userDirs: string[] = [
    ...(opts.storage
      ? [
          path.join(opts.storage.dataDir, 'toolboxes'),
          path.join(opts.storage.configDir, 'toolboxes'),
        ]
      : []),
    ...(opts.dshHomeDir ? [path.join(opts.dshHomeDir, 'nanocell-toolboxes')] : []),
    path.join(getNanocellDataDir(), 'toolboxes'),
    path.join(getNanocellConfigDir(), 'toolboxes'),
    ...(opts.extraScanDirs ?? []),
  ];
  for (const dir of userDirs) {
    for (const found of collectUserDirManifests(dir)) {
      addCandidate({
        manifestPath: found.manifestPath,
        source: found.source,
        origin: 'user-dir',
        resolveFromDir: path.dirname(found.manifestPath),
      });
    }
  }

  // Deterministic ordering: official packs (`office`, `typst`) first, then alphabetical by id
  const priority = (id: string): number => {
    if (id === 'office') return 0;
    if (id === 'typst') return 1;
    return 10;
  };
  return Array.from(byId.values()).sort((a, b) => {
    const pa = priority(a.info.id);
    const pb = priority(b.info.id);
    if (pa !== pb) return pa - pb;
    return a.info.id.localeCompare(b.info.id);
  });
}

/** Resolve the default persistence path for user-toggled ToolPack settings (`<configDir>/toolboxes.yaml`). */
export function resolveToolboxesStatePath(opts: {
  explicitPath?: string;
  storage?: NanocellStoragePaths;
  dshHomeDir?: string;
}): string {
  if (opts.explicitPath) {
    return path.resolve(opts.explicitPath);
  }
  if (opts.storage) {
    return path.join(opts.storage.configDir, 'toolboxes.yaml');
  }
  if (opts.dshHomeDir) {
    return path.join(opts.dshHomeDir, 'config', 'nanocell', 'toolboxes.yaml');
  }
  return path.join(getNanocellConfigDir(), 'dsh-toolboxes.yaml');
}

/**
 * Load persisted ToolPack toggle states from disk (YAML or JSON; returns empty map if absent or corrupt).
 * When `filePath` does not exist yet and one or more `legacyPaths` (e.g. `<dshHome>/nanocell-toolboxes.json`)
 * are present, reads the first existing legacy file so existing settings migrate transparently on next save.
 */
export function loadPersistedToolboxStates(
  filePath: string,
  legacyPaths?: string | readonly string[]
): Record<string, PersistedToolboxEntry> {
  const candidates = [
    filePath,
    ...(typeof legacyPaths === 'string' ? [legacyPaths] : (legacyPaths ?? [])),
  ];
  const sourcePath = candidates.find((candidate) => Boolean(safeStat(candidate)?.isFile()));
  if (!sourcePath) return {};
  try {
    const raw = YAML.parse(fs.readFileSync(sourcePath, 'utf8')) as Partial<PersistedToolboxesState>;
    if (!raw || typeof raw !== 'object' || !raw.entries || typeof raw.entries !== 'object') {
      return {};
    }
    const out: Record<string, PersistedToolboxEntry> = {};
    for (const [id, entry] of Object.entries(raw.entries)) {
      if (!entry || typeof entry !== 'object' || typeof entry.enabled !== 'boolean') continue;
      out[id] = {
        enabled: entry.enabled,
        ...(typeof entry.preset === 'string' && entry.preset.trim()
          ? { preset: entry.preset.trim() }
          : {}),
        ...(typeof entry.source === 'string' && entry.source.trim()
          ? { source: entry.source.trim() }
          : {}),
      };
    }
    return out;
  } catch {
    return {};
  }
}

/** Persist ToolPack toggle states atomically to disk (YAML by default, JSON when path ends with `.json`). */
export function savePersistedToolboxStates(
  filePath: string,
  entries: Readonly<Record<string, PersistedToolboxEntry>>
): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const payload: PersistedToolboxesState = {
    version: 1,
    entries: { ...entries },
  };
  const serialized = filePath.toLowerCase().endsWith('.json')
    ? JSON.stringify(payload, null, 2) + '\n'
    : YAML.stringify(payload);
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, serialized, 'utf8');
  fs.renameSync(tmpPath, filePath);
}
