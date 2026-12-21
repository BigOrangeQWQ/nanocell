import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Directory containing the base WASI 0.3 `.wasm` sandbox tools loaded by Wasmtime 51. */
export const WASM_DIR = path.resolve(__dirname, '../wasm');

/** Resolve the absolute path of a base WASI 0.3 component inside {@link WASM_DIR}. */
export function resolveToolboxWasmPath(filename: string): string {
  return path.join(WASM_DIR, filename);
}
