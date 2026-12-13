export type ExecutionTier = 'l1' | 'l2' | 'l3';
export type RequestedTier = 'auto' | 'py' | ExecutionTier;

/**
 * Commands & Linux kernel interfaces that are not provided by L2's pure-WASI RIIR toolbox
 * and should route straight to L3 (`unkernel` Wasm-Linux) when `tier: 'auto'`.
 */
const L3_COMMAND_PATTERNS: readonly RegExp[] = [
  /(?:^|[;&|(\s])(?:gzip|gunzip|zcat|bzip2|xz|unzip|zip|patch|xargs|ps|free|dmesg|mount|umount|ip|ifconfig|ping|wget|curl|vi|ash|git|apk|apt|apt-get|make|gcc|cc)(?:$|\s)/,
  /\/proc\/|\/sys\/|\/dev\/(?!null\b|zero\b|full\b|urandom\b|random\b|tty\b|stdin\b|stdout\b|stderr\b|fd\/)/,
  /(?:^|[;&|(\s])uname\b/,
];

export interface SelectShellTierOptions {
  /** Whether optional L3 (`@nanocell/runtime-wasm-os`) is enabled and available. Default: `true`. */
  l3Available?: boolean;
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
