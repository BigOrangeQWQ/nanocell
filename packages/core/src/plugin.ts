import {
  loadToolbox,
  type LoadToolboxOptions,
  type ToolPackManifest,
  type ToolboxRegisterTarget,
} from './toolbox-loader.js';
import type { Nanocell } from './nanocell/nanocell.js';

/** High-level category of a loaded Nanocell plugin. */
export type NanocellPluginKind = 'toolbox' | 'skills' | 'custom';

/** Optional runtime metadata and teardown hook returned from a plugin's `setup()`. */
export interface NanocellPluginSetupResult {
  /** CLI commands registered by this plugin during setup. */
  readonly commands?: readonly string[];
  /** Guest mount paths attached by this plugin during setup. */
  readonly mounts?: readonly string[];
  /** Resolved version (e.g. read from a ToolPack manifest). */
  readonly version?: string;
  /** Resolved description (e.g. read from a ToolPack manifest). */
  readonly description?: string;
  /** Optional teardown hook invoked on `cell.close()` / `cell.dispose()`. */
  readonly dispose?: () => void | Promise<void>;
}

/**
 * Declarative plugin descriptor object with introspectable metadata, accepted directly
 * by `cell.load(...)` and `createNanocell({ plugins: [...] })`.
 */
export interface NanocellPluginObject<TTarget = Nanocell> {
  /** Canonical plugin or package name (e.g. `'@nanocell/toolbox-office'`, `'skills'`, `'my-plugin'`). */
  readonly name: string;
  /** Optional unique instance ID (defaults to `name`). */
  readonly id?: string;
  /** Plugin category (`'toolbox'`, `'skills'`, or `'custom'`). Default: `'custom'`. */
  readonly kind?: NanocellPluginKind;
  /** Optional semver version string. */
  readonly version?: string;
  /** Optional human-readable description. */
  readonly description?: string;
  /** Optional configuration snapshot captured when creating the plugin. */
  readonly config?: Readonly<Record<string, unknown>>;
  /** Static list of commands provided (merged with any commands returned by `setup()`). */
  readonly commands?: readonly string[];
  /** Static list of guest mount paths provided (merged with any mounts returned by `setup()`). */
  readonly mounts?: readonly string[];
  /** Lifecycle setup hook invoked by `cell.load(...)`. */
  setup(target: TTarget): void | NanocellPluginSetupResult;
  /** Optional teardown hook invoked on `cell.close()` / `cell.dispose()`. */
  dispose?(): void | Promise<void>;
}

/** Bare functional plugin `(target) => void | NanocellPluginSetupResult`. */
export type NanocellPluginFn<TTarget = Nanocell> = (
  target: TTarget
) => void | NanocellPluginSetupResult;

const NANOCELL_PLUGIN_BUILDER = Symbol.for('nanocell.pluginBuilder');

/**
 * Immutable fluent FP builder for constructing a {@link NanocellPluginObject}.
 * Pass directly to `cell.load(...)` or `plugins: [...]` (or call `.toPlugin()` to materialize).
 */
export interface NanocellPluginBuilder<TTarget = Nanocell> {
  readonly [NANOCELL_PLUGIN_BUILDER]: true;
  /** Set a custom instance ID (allows loading multiple distinct instances of the same plugin). */
  id(id: string): NanocellPluginBuilder<TTarget>;
  /** Set the plugin category (`'toolbox' | 'skills' | 'custom'`). */
  kind(kind: NanocellPluginKind): NanocellPluginBuilder<TTarget>;
  /** Set the plugin semver version. */
  version(version: string): NanocellPluginBuilder<TTarget>;
  /** Set a human-readable description. */
  description(description: string): NanocellPluginBuilder<TTarget>;
  /** Merge configuration metadata onto this plugin. */
  config(cfg: Readonly<Record<string, unknown>>): NanocellPluginBuilder<TTarget>;
  /** Select a named preset declared in a WASI ToolPack manifest (e.g. `'docs'`, `'data'`). */
  preset(name: string): NanocellPluginBuilder<TTarget>;
  /** Select specific component IDs from a WASI ToolPack manifest. */
  include(...componentIds: readonly (string | readonly string[])[]): NanocellPluginBuilder<TTarget>;
  /** Exclude specific component IDs from a WASI ToolPack manifest. */
  exclude(...componentIds: readonly (string | readonly string[])[]): NanocellPluginBuilder<TTarget>;
  /**
   * Filter WASI ToolPack components by command/alias/component name (e.g. `.commands('pdf', 'xlsx')`),
   * or declare static command metadata for a custom plugin.
   */
  commands(...cmds: readonly (string | readonly string[])[]): NanocellPluginBuilder<TTarget>;
  /** Declare static guest mount path metadata for a custom plugin. */
  mounts(...guestPaths: readonly (string | readonly string[])[]): NanocellPluginBuilder<TTarget>;
  /** Toggle classic CLI aliases when loading a WASI ToolPack (default: `true`). */
  aliases(enabled: boolean): NanocellPluginBuilder<TTarget>;
  /** Toggle SHA-256 verification when loading a WASI ToolPack (default: `true`). */
  verifySha256(enabled: boolean): NanocellPluginBuilder<TTarget>;
  /** Allow overriding protected core shell commands when loading a WASI ToolPack (default: `false`). */
  allowOverride(enabled: boolean): NanocellPluginBuilder<TTarget>;
  /** Base directory used to resolve relative WASI ToolPack paths. */
  resolveFrom(dir: string): NanocellPluginBuilder<TTarget>;
  /** Attach a custom lifecycle setup hook (switches the plugin from ToolPack loader to custom plugin). */
  setup<TNextTarget = TTarget>(
    fn: (target: TNextTarget) => void | NanocellPluginSetupResult
  ): NanocellPluginBuilder<TNextTarget>;
  /** Attach an optional teardown hook invoked when the sandbox closes. */
  dispose(fn: () => void | Promise<void>): NanocellPluginBuilder<TTarget>;
  /** Materialize the immutable {@link NanocellPluginObject} descriptor. */
  toPlugin(): NanocellPluginObject<TTarget>;
}

/** Plugin accepted by `cell.load(...)` or `plugins: [...]` (descriptor object, FP builder, or bare function). */
export type NanocellPlugin<TTarget = Nanocell> =
  | NanocellPluginObject<TTarget>
  | NanocellPluginBuilder<TTarget>
  | NanocellPluginFn<TTarget>;

/** Accepted plugin input entry; falsy values are skipped for ergonomic conditional composition. */
export type NanocellPluginInput<TTarget = Nanocell> =
  | NanocellPlugin<TTarget>
  | false
  | null
  | undefined;

/** Immutable snapshot describing a plugin currently loaded on a sandbox instance. */
export interface LoadedPluginInfo {
  readonly id: string;
  readonly name: string;
  readonly kind: NanocellPluginKind;
  readonly version?: string;
  readonly description?: string;
  readonly config?: Readonly<Record<string, unknown>>;
  readonly commands: readonly string[];
  readonly mounts: readonly string[];
  readonly loadedAt: number;
}

/**
 * Style-1 ergonomic plugin namespace exposed at `cell.plugins` (parallel to `cell.fs` and `cell.ptc`).
 */
export interface NanocellPlugins<TTarget = Nanocell> {
  /** Load one or more plugin descriptors, `plugin()` FP builders, or bare functions. */
  load(...plugins: readonly NanocellPluginInput<TTarget>[]): NanocellPlugins<TTarget>;
  /** Return metadata snapshots for all plugins currently loaded on this sandbox. */
  list(): LoadedPluginInfo[];
  /** Look up a loaded plugin by its `id` (preferred) or `name`. */
  get(idOrName: string): LoadedPluginInfo | undefined;
  /** Return `true` if a plugin with the given `id` or `name` has been loaded. */
  has(idOrName: string): boolean;
}

/** Type guard for {@link NanocellPluginBuilder}. */
export function isNanocellPluginBuilder<TTarget>(
  value: unknown
): value is NanocellPluginBuilder<TTarget> {
  return (
    typeof value === 'object' &&
    value !== null &&
    (value as Record<PropertyKey, unknown>)[NANOCELL_PLUGIN_BUILDER] === true &&
    typeof (value as { toPlugin?: unknown }).toPlugin === 'function'
  );
}

/** Type guard for {@link NanocellPluginObject}. */
export function isNanocellPluginObject<TTarget>(
  value: unknown
): value is NanocellPluginObject<TTarget> {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { name?: unknown }).name === 'string' &&
    typeof (value as { setup?: unknown }).setup === 'function'
  );
}

/** Normalize any {@link NanocellPlugin} (object, builder, or bare function) into a {@link NanocellPluginObject}. */
export function normalizeNanocellPlugin<TTarget>(
  input: NanocellPlugin<TTarget>
): NanocellPluginObject<TTarget> {
  if (isNanocellPluginBuilder<TTarget>(input)) {
    return input.toPlugin();
  }
  if (isNanocellPluginObject<TTarget>(input)) {
    return input;
  }
  if (typeof input === 'function') {
    const fnName = input.name?.trim() || 'anonymous';
    return {
      name: fnName,
      kind: 'custom',
      setup: input,
    };
  }
  throw new Error('Invalid Nanocell plugin (expected plugin descriptor object, plugin() builder, or function)');
}

function mergeUniqueStrings(
  a: readonly string[] | undefined,
  b: readonly string[] | undefined
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const list of [a, b]) {
    if (!list) continue;
    for (const item of list) {
      if (item && !seen.has(item)) {
        seen.add(item);
        out.push(item);
      }
    }
  }
  return out;
}

/**
 * Tracks loaded plugins, their introspectable metadata (`cell.plugins.list()` / `.get()` / `.has()`),
 * and reverse-order teardown hooks (`disposeAll()`).
 */
export class NanocellPluginRegistry<TTarget> {
  private readonly records = new Map<string, LoadedPluginInfo>();
  private readonly disposers: Array<() => void | Promise<void>> = [];

  load(target: TTarget, input: NanocellPluginInput<TTarget>): LoadedPluginInfo | null {
    if (!input) return null;
    const descriptor = normalizeNanocellPlugin(input);
    const setupRes = descriptor.setup(target) ?? undefined;

    const id = descriptor.id?.trim() || descriptor.name;
    const existing = this.records.get(id);
    const kind: NanocellPluginKind = descriptor.kind ?? existing?.kind ?? 'custom';
    const version = setupRes?.version ?? descriptor.version ?? existing?.version;
    const description = setupRes?.description ?? descriptor.description ?? existing?.description;
    const commands = mergeUniqueStrings(
      existing?.commands,
      mergeUniqueStrings(descriptor.commands, setupRes?.commands)
    );
    const mounts = mergeUniqueStrings(
      existing?.mounts,
      mergeUniqueStrings(descriptor.mounts, setupRes?.mounts)
    );
    const mergedConfig =
      descriptor.config || existing?.config
        ? Object.freeze({ ...(existing?.config ?? {}), ...(descriptor.config ?? {}) })
        : undefined;

    const info: LoadedPluginInfo = Object.freeze({
      id,
      name: descriptor.name,
      kind,
      ...(version !== undefined ? { version } : {}),
      ...(description !== undefined ? { description } : {}),
      ...(mergedConfig !== undefined ? { config: mergedConfig } : {}),
      commands: Object.freeze(commands),
      mounts: Object.freeze(mounts),
      loadedAt: Date.now(),
    });

    this.records.set(id, info);

    if (descriptor.dispose) {
      this.disposers.push(() => descriptor.dispose!());
    }
    if (setupRes?.dispose) {
      this.disposers.push(setupRes.dispose);
    }

    return info;
  }

  list(): LoadedPluginInfo[] {
    return Array.from(this.records.values());
  }

  get(idOrName: string): LoadedPluginInfo | undefined {
    const byId = this.records.get(idOrName);
    if (byId) return byId;
    for (const info of this.records.values()) {
      if (info.name === idOrName) return info;
    }
    return undefined;
  }

  has(idOrName: string): boolean {
    return this.get(idOrName) !== undefined;
  }

  /** Remove tracked records matching `kind` (used when dynamically reconfiguring toolbox plugins). */
  removeByKind(kind: NanocellPluginKind): number {
    let removed = 0;
    for (const [id, info] of this.records.entries()) {
      if (info.kind === kind) {
        this.records.delete(id);
        removed += 1;
      }
    }
    return removed;
  }

  async disposeAll(): Promise<void> {
    const hooks = this.disposers.splice(0).reverse();
    for (const hook of hooks) {
      try {
        await hook();
      } catch {
        // best-effort teardown
      }
    }
  }
}

/** Create the Style-1 `cell.plugins` facade bound to a target and its {@link NanocellPluginRegistry}. */
export function createPluginsFacade<TTarget>(
  target: TTarget,
  registry: NanocellPluginRegistry<TTarget>,
  onBeforeLoad?: () => void
): NanocellPlugins<TTarget> {
  const facade: NanocellPlugins<TTarget> = {
    load(...plugins) {
      onBeforeLoad?.();
      for (const p of plugins) {
        registry.load(target, p);
      }
      return facade;
    },
    list() {
      return registry.list();
    },
    get(idOrName) {
      return registry.get(idOrName);
    },
    has(idOrName) {
      return registry.has(idOrName);
    },
  };
  return facade;
}

interface PluginBuilderState<TTarget> {
  readonly source: string | ToolPackManifest;
  readonly name: string;
  readonly id?: string;
  readonly kind?: NanocellPluginKind;
  readonly version?: string;
  readonly description?: string;
  readonly config?: Readonly<Record<string, unknown>>;
  readonly commands?: readonly string[];
  readonly mounts?: readonly string[];
  readonly toolboxOpts: LoadToolboxOptions;
  readonly setupFn?: (target: TTarget) => void | NanocellPluginSetupResult;
  readonly disposeFn?: () => void | Promise<void>;
}

function flattenStrings(items: readonly (string | readonly string[])[]): string[] {
  const out: string[] = [];
  for (const item of items) {
    if (Array.isArray(item)) {
      for (const s of item) {
        const trimmed = s.trim();
        if (trimmed) out.push(trimmed);
      }
    } else if (typeof item === 'string') {
      const trimmed = item.trim();
      if (trimmed) out.push(trimmed);
    }
  }
  return out;
}

function createPluginBuilder<TTarget>(
  state: PluginBuilderState<TTarget>
): NanocellPluginBuilder<TTarget> {
  const toPlugin = (): NanocellPluginObject<TTarget> => {
    const effectiveKind: NanocellPluginKind =
      state.kind ?? (state.setupFn ? 'custom' : 'toolbox');

    const configObj: Record<string, unknown> = { ...(state.config ?? {}) };
    if (!state.setupFn) {
      if (state.toolboxOpts.preset !== undefined) configObj.preset = state.toolboxOpts.preset;
      if (state.toolboxOpts.include?.length) configObj.include = [...state.toolboxOpts.include];
      if (state.toolboxOpts.exclude?.length) configObj.exclude = [...state.toolboxOpts.exclude];
      if (state.toolboxOpts.commands?.length) configObj.commands = [...state.toolboxOpts.commands];
      if (state.toolboxOpts.aliases !== undefined) configObj.aliases = state.toolboxOpts.aliases;
      if (state.toolboxOpts.verifySha256 !== undefined)
        configObj.verifySha256 = state.toolboxOpts.verifySha256;
      if (state.toolboxOpts.allowOverride !== undefined)
        configObj.allowOverride = state.toolboxOpts.allowOverride;
    }
    const mergedConfig =
      Object.keys(configObj).length > 0 ? Object.freeze(configObj) : undefined;

    return {
      name: state.name,
      ...(state.id !== undefined ? { id: state.id } : {}),
      kind: effectiveKind,
      ...(state.version !== undefined ? { version: state.version } : {}),
      ...(state.description !== undefined ? { description: state.description } : {}),
      ...(mergedConfig !== undefined ? { config: mergedConfig } : {}),
      ...(state.setupFn && state.commands?.length
        ? { commands: Object.freeze([...state.commands]) }
        : {}),
      ...(state.mounts?.length ? { mounts: Object.freeze([...state.mounts]) } : {}),
      setup(target: TTarget): void | NanocellPluginSetupResult {
        if (state.setupFn) {
          return state.setupFn(target);
        }
        const res = loadToolbox(
          target as unknown as ToolboxRegisterTarget,
          state.source,
          state.toolboxOpts
        );
        return {
          commands: res.commands,
          version: res.manifest.version,
        };
      },
      ...(state.disposeFn ? { dispose: state.disposeFn } : {}),
    };
  };

  return Object.freeze({
    [NANOCELL_PLUGIN_BUILDER]: true as const,
    id(id: string) {
      return createPluginBuilder({ ...state, id });
    },
    kind(kind: NanocellPluginKind) {
      return createPluginBuilder({ ...state, kind });
    },
    version(version: string) {
      return createPluginBuilder({ ...state, version });
    },
    description(description: string) {
      return createPluginBuilder({ ...state, description });
    },
    config(cfg: Readonly<Record<string, unknown>>) {
      return createPluginBuilder({
        ...state,
        config: { ...(state.config ?? {}), ...cfg },
      });
    },
    preset(name: string) {
      return createPluginBuilder({
        ...state,
        toolboxOpts: { ...state.toolboxOpts, preset: name },
      });
    },
    include(...componentIds: readonly (string | readonly string[])[]) {
      const next = [...(state.toolboxOpts.include ?? []), ...flattenStrings(componentIds)];
      return createPluginBuilder({
        ...state,
        toolboxOpts: { ...state.toolboxOpts, include: next },
      });
    },
    exclude(...componentIds: readonly (string | readonly string[])[]) {
      const next = [...(state.toolboxOpts.exclude ?? []), ...flattenStrings(componentIds)];
      return createPluginBuilder({
        ...state,
        toolboxOpts: { ...state.toolboxOpts, exclude: next },
      });
    },
    commands(...cmds: readonly (string | readonly string[])[]) {
      const list = flattenStrings(cmds);
      const nextStatic = [...(state.commands ?? []), ...list];
      const nextToolboxCmds = [...(state.toolboxOpts.commands ?? []), ...list];
      return createPluginBuilder({
        ...state,
        commands: nextStatic,
        toolboxOpts: { ...state.toolboxOpts, commands: nextToolboxCmds },
      });
    },
    mounts(...guestPaths: readonly (string | readonly string[])[]) {
      const next = [...(state.mounts ?? []), ...flattenStrings(guestPaths)];
      return createPluginBuilder({ ...state, mounts: next });
    },
    aliases(enabled: boolean) {
      return createPluginBuilder({
        ...state,
        toolboxOpts: { ...state.toolboxOpts, aliases: enabled },
      });
    },
    verifySha256(enabled: boolean) {
      return createPluginBuilder({
        ...state,
        toolboxOpts: { ...state.toolboxOpts, verifySha256: enabled },
      });
    },
    allowOverride(enabled: boolean) {
      return createPluginBuilder({
        ...state,
        toolboxOpts: { ...state.toolboxOpts, allowOverride: enabled },
      });
    },
    resolveFrom(dir: string) {
      return createPluginBuilder({
        ...state,
        toolboxOpts: { ...state.toolboxOpts, resolveFromDir: dir },
      });
    },
    setup<TNextTarget = TTarget>(
      fn: (target: TNextTarget) => void | NanocellPluginSetupResult
    ): NanocellPluginBuilder<TNextTarget> {
      return createPluginBuilder<TNextTarget>({
        ...(state as unknown as PluginBuilderState<TNextTarget>),
        setupFn: fn,
      });
    },
    dispose(fn: () => void | Promise<void>) {
      return createPluginBuilder({ ...state, disposeFn: fn });
    },
    toPlugin,
  });
}

/**
 * Immutable fluent FP plugin builder for loading WASI 0.3 ToolPacks or defining custom plugins.
 *
 * @example
 * ```ts
 * // Load a WASI ToolPack by package/path and filter by commands or preset:
 * cell.load(
 *   plugin('@nanocell/toolbox-office').id('office').commands('pdf', 'xlsx')
 * );
 *
 * // Define a custom named plugin with metadata + lifecycle hooks:
 * cell.load(
 *   plugin('audit-cli')
 *     .version('1.0.0')
 *     .commands('audit-check')
 *     .setup((c) => {
 *       c.registerTool('audit-check', () => ({ exitCode: 0, stdout: 'ok\n' }));
 *     })
 * );
 * ```
 */
export function plugin<TTarget = Nanocell>(
  nameOrSource: string | ToolPackManifest
): NanocellPluginBuilder<TTarget> {
  const name = typeof nameOrSource === 'string' ? nameOrSource : nameOrSource.id;
  return createPluginBuilder<TTarget>({
    source: nameOrSource,
    name,
    toolboxOpts: {},
  });
}
