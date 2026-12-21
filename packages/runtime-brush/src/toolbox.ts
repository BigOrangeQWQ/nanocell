import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadNativeBinding, type JsL2ToolboxMetadata } from '@nanocell/native';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Directory containing the raw WASI 0.3 `.wasm` components loaded natively by Wasmtime 51. */
export const WASM_DIR = path.resolve(__dirname, '../wasm');

export type L2ToolboxMetadata = Readonly<{
  wasmFiles: readonly string[];
  coreutilsCommands: readonly string[];
  nativeBuiltinCommands: readonly string[];
  wasmToolboxCommands: readonly string[];
  defaultCommands: readonly string[];
}>;

let cachedMetadata: L2ToolboxMetadata | null = null;

/**
 * Return the authoritative L2 WASI 0.3 toolbox component filenames and command lists
 * directly from Rust `nanocell-engine` (cached after first lookup, zero static TS duplication).
 */
export function getL2ToolboxMetadata(): L2ToolboxMetadata {
  if (!cachedMetadata) {
    const raw: JsL2ToolboxMetadata = loadNativeBinding().getL2ToolboxMetadata();
    cachedMetadata = Object.freeze({
      wasmFiles: Object.freeze([...raw.wasmFiles]),
      coreutilsCommands: Object.freeze([...raw.coreutilsCommands]),
      nativeBuiltinCommands: Object.freeze([...raw.nativeBuiltinCommands]),
      wasmToolboxCommands: Object.freeze([...raw.wasmToolboxCommands]),
      defaultCommands: Object.freeze([...raw.defaultCommands]),
    });
  }
  return cachedMetadata;
}
