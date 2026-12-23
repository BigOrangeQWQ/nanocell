import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Directory containing `typst.wasm` loaded by Wasmtime 51. */
export const WASM_DIR = path.resolve(__dirname, '../wasm');

export interface TypstComponentSpec {
  readonly id: 'typst';
  readonly wasmFile: 'typst.wasm';
  readonly componentName: 'nanocell-typst';
  readonly commands: readonly ['typst'];
  readonly aliases: readonly [];
  readonly witInterface: 'nanocell:typst/typst@0.1.0';
}

export interface TypstToolboxManifest {
  readonly id: 'typst';
  readonly packageName: '@nanocell/toolbox-typst';
  readonly components: Readonly<{ typst: TypstComponentSpec }>;
}

export const TYPST_TOOLBOX_MANIFEST: TypstToolboxManifest = Object.freeze({
  id: 'typst',
  packageName: '@nanocell/toolbox-typst',
  components: Object.freeze({
    typst: Object.freeze({
      id: 'typst',
      wasmFile: 'typst.wasm',
      componentName: 'nanocell-typst',
      commands: Object.freeze(['typst'] as const),
      aliases: Object.freeze([] as const),
      witInterface: 'nanocell:typst/typst@0.1.0',
    }),
  }),
});

export interface RegisterWasip3OptionsLike {
  argvPrefix?: string[];
  componentName?: string;
  aliases?: string[];
}

export interface TypstToolboxTarget {
  registerWasip3File(
    cmdName: string,
    wasmPath: string,
    opts?: RegisterWasip3OptionsLike
  ): unknown;
}

export interface RegisterTypstToolboxOptions {
  /** Override the directory containing `typst.wasm`. */
  wasmDir?: string;
}

export interface RegisterTypstToolboxResult {
  readonly wasmPath: string;
  readonly commands: readonly string[];
  readonly witInterface: string;
  readonly stats: unknown;
}

/** Resolve the absolute path to `typst.wasm`. */
export function resolveTypstWasmPath(wasmDir = WASM_DIR): string {
  return path.join(wasmDir, 'typst.wasm');
}

/** Register `typst.wasm` onto a `Nanocell` or `NativeWasmEngine` instance. */
export function registerTypstToolbox(
  target: TypstToolboxTarget,
  opts: RegisterTypstToolboxOptions = {}
): RegisterTypstToolboxResult {
  const wasmPath = resolveTypstWasmPath(opts.wasmDir ?? WASM_DIR);
  if (!fs.existsSync(wasmPath)) {
    throw new Error(
      `Typst toolbox wasm binary not found at '${wasmPath}'. Run 'pnpm --filter @nanocell/toolbox-typst build:wasm' first.`
    );
  }
  const spec = TYPST_TOOLBOX_MANIFEST.components.typst;
  const stats = target.registerWasip3File('typst', wasmPath, {
    componentName: spec.componentName,
    aliases: [...spec.aliases],
  });
  return {
    wasmPath,
    commands: [...spec.commands],
    witInterface: spec.witInterface,
    stats,
  };
}

export interface TypstPluginDescriptor {
  readonly name: '@nanocell/toolbox-typst';
  readonly id: 'typst';
  readonly kind: 'toolbox';
  setup(target: TypstToolboxTarget): { readonly commands: readonly string[] };
}

/**
 * Plugin descriptor factory for loading `@nanocell/toolbox-typst` into a `Nanocell` sandbox:
 *
 * ```ts
 * import { createNanocell } from '@nanocell/core';
 * import { typst } from '@nanocell/toolbox-typst';
 *
 * const cell = createNanocell().load(typst());
 * // Inspect loaded plugins: cell.plugins.list()
 * ```
 */
export function typst(opts: RegisterTypstToolboxOptions = {}): TypstPluginDescriptor {
  return {
    name: TYPST_TOOLBOX_MANIFEST.packageName,
    id: TYPST_TOOLBOX_MANIFEST.id,
    kind: 'toolbox',
    setup(target) {
      const res = registerTypstToolbox(target, opts);
      return { commands: res.commands };
    },
  };
}
