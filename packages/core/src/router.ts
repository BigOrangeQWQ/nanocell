export type ExecutionTier = 'l1' | 'l2' | 'l3';
export type RequestedTier = 'auto' | 'py' | ExecutionTier;

/**
 * Commands & Linux kernel interfaces that are not provided by L2's pure-WASI RIIR toolbox
 * and should route straight to L3 (`unkernel` Wasm-Linux) when `tier: 'auto'`.
 */
const L3_COMMAND_PATTERNS: readonly RegExp[] = [
  /(?:^|[;&|(\s])(?:bzip2|xz|unzip|zip|patch|ps|free|dmesg|mount|umount|ip|ifconfig|ping|wget|curl|vi|ash|git|apk|apt|apt-get|make|gcc|cc)(?:$|\s)/,
  /\/proc\/|\/sys\/|\/dev\/(?!null\b|zero\b|full\b|urandom\b|random\b|tty\b|stdin\b|stdout\b|stderr\b|fd\/)/,
  /(?:^|[;&|(\s])uname\b/,
];

export interface SelectShellTierOptions {
  /** Whether optional L3 (`@nanocell/runtime-wasm-os`) is enabled and available. Default: `true`. */
  l3Available?: boolean;
}

const MONTY_UNSUPPORTED_PATTERNS: readonly RegExp[] = [
  /\bModuleNotFoundError\b/,
  /\bNoModule\b/,
  /\bNo module named\b/i,
  /\bNotImplementedError\b/,
  /\bNotImpl\b/,
];

const QUICKJS_UNSUPPORTED_PATTERNS: readonly RegExp[] = [
  /['"]import['"],?\s+and\s+['"]export['"]\s+cannot be used outside of module code/i,
  /\b(?:import|export)\b.*(?:top level|module|outside)/i,
  /\bcould not load module\b/i,
  /ReferenceError:\s*['"]?(?:require|process|Buffer|fetch|__dirname|__filename|module|exports|URL|ReadableStream|WebAssembly)['"]?\s+is not defined/i,
];

/**
 * Returns `true` when a Monty (L1/L2 Python) error indicates a missing module (`ModuleNotFoundError` /
 * `NoModule`) or an unimplemented Python feature (`NotImplementedError` / `NotImpl`) that can
 * escalate to full CPython on L3.
 */
export function isMontyUnsupportedError(text: string): boolean {
  if (!text) return false;
  return MONTY_UNSUPPORTED_PATTERNS.some((re) => re.test(text));
}

/**
 * Returns `true` when a QuickJS (L1 JS/TS) error indicates ESM module syntax or a Node.js
 * runtime global (`require`, `process`, `Buffer`, `fetch`, etc.) not provided by L1 QuickJS
 * that can escalate to full Node.js on L3.
 */
export function isQuickJsUnsupportedError(text: string): boolean {
  if (!text) return false;
  return QUICKJS_UNSUPPORTED_PATTERNS.some((re) => re.test(text));
}

/**
 * Decide whether a shell script should start on L2 (`brush` + RIIR) or jump directly
 * to L3 (`unkernel` Wasm-Linux).
 *
 * When `l3Available` is `false` (minimal deployment without L3), heuristic `auto` routing
 * always stays on L2, while explicit `requested === 'l3'` or `#!l3` directives still return
 * `'l3'` so callers get a clear `L3UnavailableError` instead of silent misrouting.
 */
export function selectShellTier(
  script: string,
  requested: RequestedTier = 'auto',
  opts: SelectShellTierOptions = {}
): 'l2' | 'l3' {
  if (requested === 'l2' || requested === 'l3') {
    return requested;
  }
  const trimmed = script.trim();
  if (trimmed.startsWith('#!l3') || trimmed.startsWith('# @tier l3')) {
    return 'l3';
  }
  if (trimmed.startsWith('#!l2') || trimmed.startsWith('# @tier l2')) {
    return 'l2';
  }
  if (opts.l3Available === false) {
    return 'l2';
  }
  for (const pattern of L3_COMMAND_PATTERNS) {
    if (pattern.test(trimmed)) {
      return 'l3';
    }
  }
  return 'l2';
}
