import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Directory containing the independent Office, PDF, Email, Calendar, Chart & Image WASI 0.3 `.wasm` components. */
export const WASM_DIR = path.resolve(__dirname, '../wasm');

/** Logical component / command groups provided by `@nanocell/toolbox-office`. */
export type OfficeCommandGroup =
  | 'excel'
  | 'docx'
  | 'pptx'
  | 'pdf'
  | 'office'
  | 'email'
  | 'ical'
  | 'chart'
  | 'image'
  | 'render'
  | 'diagram';

/** Role-oriented preset bundles for one-line selective registration. */
export type OfficeToolboxPreset = 'docs' | 'data' | 'comms' | 'media' | 'all';

export interface OfficeComponentSpec {
  readonly id: OfficeCommandGroup;
  readonly wasmFile: string;
  readonly componentName: string;
  readonly commands: readonly string[];
  readonly aliases: readonly string[];
  /** WIT PTC namespace exported by this dual-export `.wasm` component (e.g. `nanocell:office/pdf@0.1.0`). */
  readonly witInterface: string;
}

export interface OfficeToolboxManifest {
  readonly id: 'office';
  readonly packageName: '@nanocell/toolbox-office';
  readonly components: Readonly<Record<OfficeCommandGroup, OfficeComponentSpec>>;
}

export const OFFICE_TOOLBOX_PRESETS: Readonly<
  Record<OfficeToolboxPreset, readonly OfficeCommandGroup[]>
> = Object.freeze({
  docs: Object.freeze(['docx', 'pptx', 'pdf', 'office', 'render'] as const),
  data: Object.freeze(['excel', 'chart', 'pdf', 'office'] as const),
  comms: Object.freeze(['email', 'ical', 'pdf', 'office'] as const),
  media: Object.freeze(['chart', 'image', 'pdf', 'render', 'diagram'] as const),
  all: Object.freeze([
    'excel',
    'docx',
    'pptx',
    'pdf',
    'office',
    'email',
    'ical',
    'chart',
    'image',
    'render',
    'diagram',
  ] as const),
});

/**
 * Declarative manifest describing each independent dual-export (Bash CLI + WIT PTC)
 * WASI 0.3 `.wasm` component and its commands / classic CLI aliases.
 */
export const OFFICE_TOOLBOX_MANIFEST: OfficeToolboxManifest = Object.freeze({
  id: 'office',
  packageName: '@nanocell/toolbox-office',
  components: Object.freeze({
    excel: Object.freeze({
      id: 'excel',
      wasmFile: 'excel.wasm',
      componentName: 'nanocell-office-excel',
      commands: Object.freeze(['xlsx']),
      aliases: Object.freeze(['xlsx2csv', 'xls2csv']),
      witInterface: 'nanocell:office/excel@0.1.0',
    }),
    docx: Object.freeze({
      id: 'docx',
      wasmFile: 'docx.wasm',
      componentName: 'nanocell-office-docx',
      commands: Object.freeze(['docx']),
      aliases: Object.freeze(['docx2txt', 'doc2txt']),
      witInterface: 'nanocell:office/docx@0.1.0',
    }),
    pptx: Object.freeze({
      id: 'pptx',
      wasmFile: 'pptx.wasm',
      componentName: 'nanocell-office-pptx',
      commands: Object.freeze(['pptx']),
      aliases: Object.freeze(['pptx2txt', 'ppt2txt']),
      witInterface: 'nanocell:office/pptx@0.1.0',
    }),
    pdf: Object.freeze({
      id: 'pdf',
      wasmFile: 'pdf.wasm',
      componentName: 'nanocell-office-pdf',
      commands: Object.freeze(['pdf']),
      aliases: Object.freeze(['pdftotext', 'pdfinfo', 'pdfmerge', 'pdfsplit']),
      witInterface: 'nanocell:office/pdf@0.1.0',
    }),
    office: Object.freeze({
      id: 'office',
      wasmFile: 'office.wasm',
      componentName: 'nanocell-office',
      commands: Object.freeze(['office', 'office2md']),
      aliases: Object.freeze([]),
      witInterface: 'nanocell:office/office@0.1.0',
    }),
    email: Object.freeze({
      id: 'email',
      wasmFile: 'email.wasm',
      componentName: 'nanocell-office-email',
      commands: Object.freeze(['email']),
      aliases: Object.freeze(['eml2md', 'msg2md']),
      witInterface: 'nanocell:office/email@0.1.0',
    }),
    ical: Object.freeze({
      id: 'ical',
      wasmFile: 'ical.wasm',
      componentName: 'nanocell-office-ical',
      commands: Object.freeze(['ical', 'vcf']),
      aliases: Object.freeze(['vcard']),
      witInterface: 'nanocell:office/ical@0.1.0',
    }),
    chart: Object.freeze({
      id: 'chart',
      wasmFile: 'chart.wasm',
      componentName: 'nanocell-office-chart',
      commands: Object.freeze(['chart']),
      aliases: Object.freeze([]),
      witInterface: 'nanocell:office/chart@0.1.0',
    }),
    image: Object.freeze({
      id: 'image',
      wasmFile: 'image.wasm',
      componentName: 'nanocell-office-image',
      commands: Object.freeze(['img']),
      aliases: Object.freeze(['img2pdf', 'qr', 'qrcode', 'qrencode', 'zbarimg']),
      witInterface: 'nanocell:office/image@0.1.0',
    }),
    render: Object.freeze({
      id: 'render',
      wasmFile: 'render.wasm',
      componentName: 'nanocell-office-render',
      commands: Object.freeze(['pdftoppm', 'rsvg-convert', 'resvg']),
      aliases: Object.freeze([]),
      witInterface: 'nanocell:office/render@0.1.0',
    }),
    diagram: Object.freeze({
      id: 'diagram',
      wasmFile: 'diagram.wasm',
      componentName: 'nanocell-office-diagram',
      commands: Object.freeze(['mmdc', 'dot']),
      aliases: Object.freeze(['mmdr', 'mermaid', 'neato', 'fdp', 'sfdp', 'twopi', 'circo']),
      witInterface: 'nanocell:office/diagram@0.1.0',
    }),
  }),
});

export const ALL_OFFICE_COMMAND_GROUPS: readonly OfficeCommandGroup[] = OFFICE_TOOLBOX_PRESETS.all;

/** Minimal options subset accepted by `Nanocell.registerWasip3File` and `NativeWasmEngine.registerWasip3File`. */
export interface RegisterWasip3OptionsLike {
  argvPrefix?: string[];
  componentName?: string;
  aliases?: string[];
}

/**
 * Structural target interface satisfied by both `Nanocell` (`@nanocell/core`)
 * and `NativeWasmEngine` (`@nanocell/native`) without introducing a hard package dependency.
 */
export interface OfficeToolboxTarget {
  registerWasip3File(
    cmdName: string,
    wasmPath: string,
    opts?: RegisterWasip3OptionsLike
  ): unknown;
}

export interface OfficeCommandFilterOptions {
  /** Select a role-oriented preset (`docs`, `data`, `comms`, `media`, `all`). */
  preset?: OfficeToolboxPreset;
  /** Only include the specified `.wasm` components (overrides `preset`). */
  include?: readonly OfficeCommandGroup[];
  /** Exclude the specified `.wasm` components. */
  exclude?: readonly OfficeCommandGroup[];
  /** Whether to include classic CLI aliases (`pdftotext`, `xlsx2csv`, `img2pdf`, `qr`, etc.). Default: `true`. */
  aliases?: boolean;
}

export interface RegisterOfficeToolboxOptions extends OfficeCommandFilterOptions {
  /** Override the directory containing the office `.wasm` components. */
  wasmDir?: string;
}

export interface RegisteredOfficeComponent {
  readonly id: OfficeCommandGroup;
  readonly primaryCommand: string;
  readonly commands: readonly string[];
  readonly wasmPath: string;
  readonly witInterface: string;
  readonly stats: unknown;
}

export interface RegisterOfficeToolboxResult {
  /** Per-component registration details (one entry per loaded `.wasm` file). */
  readonly components: readonly RegisteredOfficeComponent[];
  /** Full sorted list of all commands registered on the target. */
  readonly commands: readonly string[];
}

/** Resolve the absolute path of a `.wasm` component inside {@link WASM_DIR} (or a custom `wasmDir`). */
export function resolveOfficeWasmPath(filename: string, wasmDir = WASM_DIR): string {
  return path.join(wasmDir, filename);
}

/** Compute the ordered list of selected {@link OfficeComponentSpec} entries. */
export function selectOfficeComponents(
  opts: Pick<OfficeCommandFilterOptions, 'preset' | 'include' | 'exclude'> = {}
): OfficeComponentSpec[] {
  const baseGroups: readonly OfficeCommandGroup[] =
    opts.include && opts.include.length > 0
      ? opts.include
      : opts.preset
        ? OFFICE_TOOLBOX_PRESETS[opts.preset]
        : ALL_OFFICE_COMMAND_GROUPS;
  if (!baseGroups) {
    throw new Error(`Unknown office toolbox preset: '${String(opts.preset)}'`);
  }
  const activeGroups: OfficeCommandGroup[] = [...new Set(baseGroups)];
  const excluded = new Set(opts.exclude ?? []);

  const specs: OfficeComponentSpec[] = [];
  for (const group of activeGroups) {
    if (excluded.has(group)) continue;
    const spec = OFFICE_TOOLBOX_MANIFEST.components[group];
    if (!spec) {
      throw new Error(`Unknown office component group: '${String(group)}'`);
    }
    specs.push(spec);
  }
  return specs;
}

/** Compute the ordered list of CLI commands selected by `opts`. */
export function listOfficeCommands(opts: OfficeCommandFilterOptions = {}): string[] {
  const includeAliases = opts.aliases ?? true;
  const specs = selectOfficeComponents(opts);

  const commands: string[] = [];
  const seen = new Set<string>();
  for (const spec of specs) {
    for (const cmd of spec.commands) {
      if (!seen.has(cmd)) {
        seen.add(cmd);
        commands.push(cmd);
      }
    }
    if (includeAliases) {
      for (const alias of spec.aliases) {
        if (!seen.has(alias)) {
          seen.add(alias);
          commands.push(alias);
        }
      }
    }
  }
  return commands;
}

/**
 * Register the selected independent Office, PDF, Email, Calendar, Chart & Image
 * WASI 0.3 `.wasm` components onto a `Nanocell` or `NativeWasmEngine` instance.
 */
export function registerOfficeToolbox(
  target: OfficeToolboxTarget,
  opts: RegisterOfficeToolboxOptions = {}
): RegisterOfficeToolboxResult {
  const includeAliases = opts.aliases ?? true;
  const specs = selectOfficeComponents(opts);
  if (specs.length === 0) {
    throw new Error('registerOfficeToolbox: no components selected (check include/exclude options)');
  }

  const wasmDir = opts.wasmDir ?? WASM_DIR;
  const registeredComponents: RegisteredOfficeComponent[] = [];
  const allCommands: string[] = [];

  for (const spec of specs) {
    const wasmPath = resolveOfficeWasmPath(spec.wasmFile, wasmDir);
    if (!fs.existsSync(wasmPath)) {
      throw new Error(
        `Office toolbox wasm binary not found at '${wasmPath}'. Run 'pnpm --filter @nanocell/toolbox-office build:wasm' first.`
      );
    }

    const cmds = includeAliases ? [...spec.commands, ...spec.aliases] : [...spec.commands];
    const [primaryCommand, ...aliases] = cmds;
    const stats = target.registerWasip3File(primaryCommand!, wasmPath, {
      componentName: spec.componentName,
      aliases,
    });

    registeredComponents.push({
      id: spec.id,
      primaryCommand: primaryCommand!,
      commands: cmds,
      wasmPath,
      witInterface: spec.witInterface,
      stats,
    });
    allCommands.push(...cmds);
  }

  allCommands.sort();

  return {
    components: registeredComponents,
    commands: allCommands,
  };
}

export interface OfficePluginDescriptor {
  readonly name: '@nanocell/toolbox-office';
  readonly id: 'office';
  readonly kind: 'toolbox';
  readonly config?: Readonly<Record<string, unknown>>;
  setup(target: OfficeToolboxTarget): { readonly commands: readonly string[] };
}

/**
 * Plugin descriptor factory for loading `@nanocell/toolbox-office` into a `Nanocell` sandbox:
 *
 * ```ts
 * import { createNanocell } from '@nanocell/core';
 * import { office } from '@nanocell/toolbox-office';
 *
 * const cell = createNanocell().load(office({ preset: 'data' }));
 * // Inspect loaded plugins: cell.plugins.list()
 * ```
 */
export function office(opts: RegisterOfficeToolboxOptions = {}): OfficePluginDescriptor {
  const cfg: Record<string, unknown> = {};
  if (opts.preset !== undefined) cfg.preset = opts.preset;
  if (opts.include?.length) cfg.include = [...opts.include];
  if (opts.exclude?.length) cfg.exclude = [...opts.exclude];
  if (opts.aliases !== undefined) cfg.aliases = opts.aliases;
  return {
    name: OFFICE_TOOLBOX_MANIFEST.packageName,
    id: OFFICE_TOOLBOX_MANIFEST.id,
    kind: 'toolbox',
    ...(Object.keys(cfg).length > 0 ? { config: Object.freeze(cfg) } : {}),
    setup(target) {
      const res = registerOfficeToolbox(target, opts);
      return { commands: res.commands };
    },
  };
}
