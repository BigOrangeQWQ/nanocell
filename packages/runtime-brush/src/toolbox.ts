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
  'curl.wasm',
  'git.wasm',
  'wget.wasm',
  'xh.wasm',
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

/** Engine-native Rust builtins (0 Wasm instantiation overhead, exact GNU/POSIX parity). */
export const L2_NATIVE_BUILTIN_COMMANDS = [
  'bash',
  'brush',
  'chmod',
  'column',
  'df',
  'du',
  'env',
  'file',
  'gunzip',
  'gzip',
  'mktemp',
  'nl',
  'rev',
  'sh',
  'stat',
  'tree',
  'unzip',
  'wc',
  'which',
  'xargs',
  'xxd',
  'zcat',
  'zip',
] as const;

/** Standalone WASI 0.3 RIIR CLI tools bundled in `wasm/`. */
export const L2_WASM_TOOLBOX_COMMANDS = [
  'awk',
  'cmp',
  'curl',
  'diff',
  'find',
  'git',
  'grep',
  'jaq',
  'jq',
  'python',
  'python3',
  'rg',
  'sed',
  'strings',
  'tar',
  'wget',
  'xh',
  'http',
  'https',
] as const;

/** Complete sorted list of default L2 CLI commands available in the Nanocell toolbox. */
export const L2_DEFAULT_TOOLBOX_COMMANDS: readonly string[] = Array.from(
  new Set<string>([
    ...UUTILS_COREUTILS_COMMANDS,
    ...L2_NATIVE_BUILTIN_COMMANDS,
    ...L2_WASM_TOOLBOX_COMMANDS,
  ])
).sort();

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
