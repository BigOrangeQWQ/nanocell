import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { WasiBinaryRegistry } from '@nanocell/wasi-host';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Directory containing the raw WASI 0.3 `.wasm` components loaded natively by Wasmtime 51. */
export const WASM_DIR = path.resolve(__dirname, '../wasm');

/** Default WASI 0.3 component filenames bundled in `wasm/` and loaded by `NativeWasmEngine`. */
export const DEFAULT_TOOLBOX_WASM_FILES = [
  'brush.wasm',
  'coreutils.wasm',
  'rg.wasm',
  'sed.wasm',
  'diffutils.wasm',
  'awk-rs.wasm',
  'jaq.wasm',
  'find.wasm',
  'tar.wasm',
  'strings.wasm',
  'monty.wasm',
] as const;

/** All 78 GNU coreutils bundled in `uutils/coreutils` (`feat_wasm`). */
export const UUTILS_COREUTILS_COMMANDS = [
  'arch',
  'base32',
  'base64',
  'basename',
  'basenc',
  'cat',
  'cksum',
  'b2sum',
  'md5sum',
  'sha1sum',
  'sha224sum',
  'sha256sum',
  'sha384sum',
  'sha512sum',
  'comm',
  'cp',
  'csplit',
  'cut',
  'date',
  'dd',
  'dir',
  'dircolors',
  'dirname',
  'echo',
  'expand',
  'expr',
  'factor',
  'false',
  'fmt',
  'fold',
  'head',
  'hostid',
  'join',
  'link',
  'ln',
  'ls',
  'mkdir',
  'mktemp',
  'mv',
  'nl',
  'nproc',
  'numfmt',
  'od',
  'paste',
  'pathchk',
  'pr',
  'printenv',
  'printf',
  'ptx',
  'pwd',
  'readlink',
  'realpath',
  'rm',
  'rmdir',
  'seq',
  'shred',
  'shuf',
  'sleep',
  'sort',
  'split',
  'sum',
  'tac',
  'tail',
  'tee',
  'test',
  'touch',
  'tr',
  'true',
  'truncate',
  'tsort',
  'tty',
  'uname',
  'unexpand',
  'uniq',
  'unlink',
  'vdir',
  'wc',
  'yes',
] as const;

/**
 * Legacy compatibility no-op: the pure-Rust RIIR WASI 0.3 toolbox (`coreutils`, `rg` + GNU `grep`,
 * `sed`, `diffutils`, `awk-rs`, `jaq`, `find`, `tar`, `strings`, `monty` `python3`/`python`) is
 * now loaded natively by `@nanocell/native` (`NativeWasmEngine`) directly from `wasm/*.wasm`
 * without `jco` transpilation.
 */
export function registerDefaultToolbox(registry: WasiBinaryRegistry): WasiBinaryRegistry {
  return registry;
}

/** @deprecated Use `registerDefaultToolbox` (native Wasmtime 51 loads `wasm/*.wasm` automatically). */
export const registerHostBinaries = registerDefaultToolbox;
