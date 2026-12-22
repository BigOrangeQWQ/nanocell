export type ExecutionRuntime = 'ts' | 'js' | 'py' | 'bash' | 'os';
export type RequestedRuntime = 'auto' | ExecutionRuntime;

const VALID_REQUESTED_RUNTIMES = new Set<string>(['auto', 'ts', 'js', 'py', 'bash', 'os']);
const OS_DIRECTIVE_RE = /^(?:#!os|#\s*@runtime\s+os)(?:\s|$)/;
const CORE_DIRECTIVE_RE = /^(?:#!core|#\s*@runtime\s+core)(?:\s|$)/;

/**
 * Validate a caller-supplied `runtime` selector at runtime (rejecting typos and retired tier names).
 */
export function assertValidRequestedRuntime(
  requested: unknown
): asserts requested is RequestedRuntime {
  if (typeof requested !== 'string' || !VALID_REQUESTED_RUNTIMES.has(requested)) {
    throw new Error(
      `Invalid runtime: ${JSON.stringify(requested)} (expected 'auto' | 'ts' | 'js' | 'py' | 'bash' | 'os')`
    );
  }
}

/**
 * Commands & Linux kernel interfaces that are not provided by the Core Sandbox WASI toolbox
 * and should route straight to the OS Sandbox when `runtime: 'auto'`.
 */
const OS_SANDBOX_COMMAND_PATTERNS: readonly RegExp[] = [
  /(?:^|[;&|(\s])(?:bzip2|xz|patch|ps|free|dmesg|mount|umount|ip|ifconfig|ping|vi|ash|apk|apt|apt-get|make|gcc|cc)(?:$|\s)/,
  /(?:^|[;&|(\s])git\s+(?:(?:-C|-c|--git-dir|--work-tree)\s+\S+\s+|(?:--git-dir|--work-tree|--no-pager|--bare)\S*\s+)*(?:add|am|apply|archive|bisect|checkout|cherry-pick|clean|clone|commit|daemon|fetch|gc|init|merge|mv|notes|pull|push|rebase|reflog|remote\s+(?:add|remove|rm|rename|set-url|prune|update)|reset|restore|revert|rm|sparse-checkout|stash|submodule|switch|worktree)(?=$|[\s;&|)])/,
  /\/proc\/|\/sys\/|\/dev\/(?!null\b|zero\b|full\b|urandom\b|random\b|tty\b|stdin\b|stdout\b|stderr\b|fd\/)/,
  /(?:^|[;&|(\s])uname\b/,
];

export interface SelectShellRuntimeOptions {
  /** Whether the optional OS Sandbox (`@nanocell/runtime-wasm-os` or native OS driver) is enabled and available. Default: `true`. */
  osAvailable?: boolean;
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
  /\bCannot find module ['"](?![./])[^'"]+['"]/i,
  /\berror resolving module\b.*Cannot find module ['"](?![./])[^'"]+['"]/i,
  /ReferenceError:\s*['"]?(?:require|process|Buffer|__dirname|__filename|module|exports|ReadableStream|WebAssembly)['"]?\s+is not defined/i,
];

const CURL_UNSUPPORTED_PATTERNS: readonly RegExp[] = [
  /curl:\s*\(1\)\s*Protocol\s+"[^"]+"\s+not supported/i,
  /curl:\s*\(2\)\s*.*\b(?:is|are)\s+not supported\b/i,
  /curl:\s*\(2\)\s*option\s+-[-\w]+:\s*is unknown\b/i,
];

const GIT_UNSUPPORTED_PATTERNS: readonly RegExp[] = [
  /nanocell-git:\s*unsupported in read-only mode \(requires OS Sandbox\):/i,
];

/**
 * Returns `true` when a WASI `nanocell-curl` error indicates an unsupported protocol or CLI option
 * that should automatically escalate to full `curl` in the OS Sandbox.
 */
export function isCurlUnsupportedError(text: string): boolean {
  if (!text) return false;
  return CURL_UNSUPPORTED_PATTERNS.some((re) => re.test(text));
}

/**
 * Returns `true` when a WASI `gitoxide` (`nanocell-git`) error indicates a write, network,
 * or unsupported read-only subcommand/flag that should automatically escalate to full `git` in the OS Sandbox.
 */
export function isGitUnsupportedError(text: string): boolean {
  if (!text) return false;
  return GIT_UNSUPPORTED_PATTERNS.some((re) => re.test(text));
}

/**
 * Returns `true` when a Monty (Python) error indicates a missing module (`ModuleNotFoundError` /
 * `NoModule`) or an unimplemented Python feature (`NotImplementedError` / `NotImpl`) that can
 * escalate to full CPython in the OS Sandbox.
 */
export function isMontyUnsupportedError(text: string): boolean {
  if (!text) return false;
  return MONTY_UNSUPPORTED_PATTERNS.some((re) => re.test(text));
}

/**
 * Returns `true` when a QuickJS (JS/TS) error indicates ESM module syntax or a Node.js
 * runtime global (`require`, `process`, `Buffer`, etc.) not provided by QuickJS
 * that can escalate to full Node.js in the OS Sandbox.
 */
export function isQuickJsUnsupportedError(text: string): boolean {
  if (!text) return false;
  return QUICKJS_UNSUPPORTED_PATTERNS.some((re) => re.test(text));
}

/**
 * Decide whether a shell script should start in the Core Sandbox (`'bash'`) or jump directly
 * to the OS Sandbox (`'os'`).
 *
 * When `osAvailable` is `false` (Core Sandbox only), heuristic `auto` routing always stays
 * on `'bash'`, while explicit `requested === 'os'` or `#!os` directives still return `'os'`
 * so callers get a clear `OsSandboxUnavailableError` instead of silent misrouting.
 */
export function selectShellRuntime(
  script: string,
  requested: RequestedRuntime = 'auto',
  opts: SelectShellRuntimeOptions = {}
): 'bash' | 'os' {
  assertValidRequestedRuntime(requested);
  if (requested === 'bash' || requested === 'os') {
    return requested;
  }
  const trimmed = script.trim();
  if (OS_DIRECTIVE_RE.test(trimmed)) {
    return 'os';
  }
  if (CORE_DIRECTIVE_RE.test(trimmed)) {
    return 'bash';
  }
  if (opts.osAvailable === false) {
    return 'bash';
  }
  for (const pattern of OS_SANDBOX_COMMAND_PATTERNS) {
    if (pattern.test(trimmed)) {
      return 'os';
    }
  }
  return 'bash';
}
