import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Directory containing the independent Office & PDF WASI 0.3 `.wasm` components loaded by Wasmtime 51. */
export const WASM_DIR = path.resolve(__dirname, '../wasm');

/** Logical component / command groups provided by `@nanocell/toolbox-office`. */
export type OfficeCommandGroup = 'excel' | 'docx' | 'pptx' | 'pdf' | 'office';

export interface OfficeComponentSpec {
  readonly id: OfficeCommandGroup;
  readonly wasmFile: string;
  readonly componentName: string;
  readonly commands: readonly string[];
  readonly aliases: readonly string[];
}

export interface OfficeToolboxManifest {
  readonly id: 'office';
  readonly packageName: '@nanocell/toolbox-office';
  readonly components: Readonly<Record<OfficeCommandGroup, OfficeComponentSpec>>;
}

/**
 * Declarative manifest describing each independent WASI 0.3 `.wasm` component and its
 * commands / classic CLI aliases. Structured to map cleanly onto a future `ToolPack` protocol.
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
    }),
    docx: Object.freeze({
      id: 'docx',
      wasmFile: 'docx.wasm',
      componentName: 'nanocell-office-docx',
      commands: Object.freeze(['docx']),
      aliases: Object.freeze(['docx2txt', 'doc2txt']),
    }),
    pptx: Object.freeze({
      id: 'pptx',
      wasmFile: 'pptx.wasm',
      componentName: 'nanocell-office-pptx',
      commands: Object.freeze(['pptx']),
      aliases: Object.freeze(['pptx2txt', 'ppt2txt']),
    }),
    pdf: Object.freeze({
      id: 'pdf',
      wasmFile: 'pdf.wasm',
      componentName: 'nanocell-office-pdf',
      commands: Object.freeze(['pdf']),
      aliases: Object.freeze(['pdftotext', 'pdfinfo', 'pdfmerge', 'pdfsplit']),
    }),
    office: Object.freeze({
      id: 'office',
      wasmFile: 'office.wasm',
      componentName: 'nanocell-office',
      commands: Object.freeze(['office', 'office2md']),
      aliases: Object.freeze([]),
    }),
  }),
});

export const ALL_OFFICE_COMMAND_GROUPS: readonly OfficeCommandGroup[] = Object.freeze([
  'excel',
  'docx',
  'pptx',
  'pdf',
  'office',
]);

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
  /** Only include the specified `.wasm` components (defaults to all components). */
  include?: readonly OfficeCommandGroup[];
  /** Exclude the specified `.wasm` components. */
  exclude?: readonly OfficeCommandGroup[];
  /** Whether to include classic CLI aliases (`pdftotext`, `pdfinfo`, `xlsx2csv`, `docx2txt`, etc.). Default: `true`. */
  aliases?: boolean;
}

export interface RegisterOfficeToolboxOptions extends OfficeCommandFilterOptions {
  /** Override the directory containing `excel.wasm`, `docx.wasm`, `pptx.wasm`, `pdf.wasm`, `office.wasm`. */
  wasmDir?: string;
}

export interface RegisteredOfficeComponent {
  readonly id: OfficeCommandGroup;
  readonly primaryCommand: string;
  readonly commands: readonly string[];
  readonly wasmPath: string;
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
  opts: Pick<OfficeCommandFilterOptions, 'include' | 'exclude'> = {}
): OfficeComponentSpec[] {
  const activeGroups: OfficeCommandGroup[] =
    opts.include && opts.include.length > 0
      ? [...new Set(opts.include)]
      : [...ALL_OFFICE_COMMAND_GROUPS];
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
 * Register the selected independent Office & PDF WASI 0.3 `.wasm` components onto a
 * `Nanocell` or `NativeWasmEngine` instance.
 *
 * Each selected group (`excel`, `docx`, `pptx`, `pdf`, `office`) registers its own
 * standalone `.wasm` file (`excel.wasm`, `docx.wasm`, `pptx.wasm`, `pdf.wasm`, `office.wasm`)
 * with its commands and optional classic aliases.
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
