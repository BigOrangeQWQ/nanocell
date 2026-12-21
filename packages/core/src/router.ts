export type ExecutionTier = 'l1' | 'l2' | 'l3';
export type RequestedTier = 'auto' | 'py' | ExecutionTier;

/**
 * Commands & Linux kernel interfaces that are not provided by L2's pure-WASI RIIR toolbox
 * and should route straight to L3 (`unkernel` Wasm-Linux) when `tier: 'auto'`.
 */
const L3_COMMAND_PATTERNS: readonly RegExp[] = [
  /(?:^|[;&|(\s])(?:bzip2|xz|patch|ps|free|dmesg|mount|umount|ip|ifconfig|ping|vi|ash|apk|apt|apt-get|make|gcc|cc)(?:$|\s)/,
  /(?:^|[;&|(\s])git\s+(?:(?:-C|-c|--git-dir|--work-tree)\s+\S+\s+|(?:--git-dir|--work-tree|--no-pager|--bare)\S*\s+)*(?:add|am|apply|archive|bisect|checkout|cherry-pick|clean|clone|commit|daemon|fetch|gc|init|merge|mv|notes|pull|push|rebase|reflog|remote\s+(?:add|remove|rm|rename|set-url|prune|update)|reset|restore|revert|rm|sparse-checkout|stash|submodule|switch|worktree)(?=$|[\s;&|)])/,
  /\/proc\/|\/sys\/|\/dev\/(?!null\b|zero\b|full\b|urandom\b|random\b|tty\b|stdin\b|stdout\b|stderr\b|fd\/)/,
  /(?:^|[;&|(\s])uname\b/,
];

/**
 * Known L3 Wasm-Linux CLI tools advertised in the virtual `/usr/bin` catalog when L3 is enabled
 * (populated lazily without booting the Linux VM).
 */
const L3_COMMON_COMMANDS = [
  'ash',
  'bunzip2',
  'bzcat',
  'bzip2',
  'chgrp',
  'chown',
  'dmesg',
  'free',
  'hostname',
  'id',
  'ip',
  'kill',
  'mount',
  'patch',
  'ping',
  'ps',
  'top',
  'umount',
  'unxz',
  'uptime',
  'vi',
  'watch',
  'wget',
  'whoami',
  'xz',
  'xzcat',
] as const;

export const L3_DISTRO_COMMANDS: Readonly<Record<'debian' | 'alpine' | 'busybox', readonly string[]>> = {
  debian: Array.from(
    new Set([
      ...L3_COMMON_COMMANDS,
      'apt',
      'apt-cache',
      'apt-get',
      'curl',
      'dash',
      'dpkg',
      'git',
      'gpg',
      'lsblk',
      'lscpu',
      'su',
    ])
  ).sort(),
  alpine: Array.from(
    new Set([...L3_COMMON_COMMANDS, 'apk', 'busybox', 'curl', 'git', 'ifconfig'])
  ).sort(),
  busybox: Array.from(new Set([...L3_COMMON_COMMANDS, 'busybox', 'ifconfig'])).sort(),
};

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
  /nanocell-git:\s*unsupported in L2 read-only mode \(requires L3\):/i,
];

/**
 * Returns `true` when an L2 `nanocell-curl` error indicates an unsupported protocol or CLI option
 * that should automatically escalate to full `curl` on L3.
 */
export function isCurlUnsupportedError(text: string): boolean {
  if (!text) return false;
  return CURL_UNSUPPORTED_PATTERNS.some((re) => re.test(text));
}

/**
 * Returns `true` when an L2 `gitoxide` (`nanocell-git`) error indicates a write, network,
 * or unsupported read-only subcommand/flag that should automatically escalate to full `git` on L3.
 */
export function isGitUnsupportedError(text: string): boolean {
  if (!text) return false;
  return GIT_UNSUPPORTED_PATTERNS.some((re) => re.test(text));
}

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

const SHELL_INTERPRETERS = new Set(['sh', 'bash', 'dash', 'ash', 'zsh', 'ksh', 'brush', 'nanocell']);

/**
 * Parse the first-line `#!` interpreter of an inline script (resolving `/usr/bin/env [-S] cmd`).
 * Returns `undefined` when there is no shebang, or for Nanocell's tier directives (`#!l2`, `#!l3`).
 */
export function parseInlineShebang(script: string): { command: string; args: string[] } | undefined {
  if (!script.startsWith('#!')) return undefined;
  const firstLine = script.slice(2, script.indexOf('\n') === -1 ? undefined : script.indexOf('\n'));
  const tokens = firstLine.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return undefined;
  const base = (t: string): string => t.slice(t.lastIndexOf('/') + 1);
  let command = base(tokens[0]!);
  let rest = tokens.slice(1);
  if (command === 'env') {
    const i = rest.findIndex((t) => !t.startsWith('-') && !t.includes('='));
    if (i === -1) return undefined;
    command = base(rest[i]!);
    rest = rest.slice(i + 1);
  }
  if (command === 'l2' || command === 'l3') return undefined;
  return { command, args: rest };
}

/**
 * If `script` starts with a shebang for a non-shell interpreter (e.g. `#!/usr/bin/env python3`),
 * return a Bash wrapper that writes the script to a temp file and executes it, so the engine's
 * `#!` resolution launches the right interpreter. Returns `undefined` for plain shell scripts.
 */
export function wrapShebangScript(script: string): string | undefined {
  const sb = parseInlineShebang(script);
  if (!sb || SHELL_INTERPRETERS.has(sb.command)) return undefined;
  let delim = 'NANOCELL_SHEBANG_EOF';
  while (script.includes(delim)) delim += '_X';
  const body = script.endsWith('\n') ? script : `${script}\n`;
  return [
    'mkdir -p "${TMPDIR:-/tmp}" 2>/dev/null',
    '__nc_sb=$(mktemp "${TMPDIR:-/tmp}/nanocell-sb-XXXXXX" 2>/dev/null || mktemp "$PWD/.nanocell-sb-XXXXXX") || exit 1',
    `cat > "$__nc_sb" <<'${delim}'`,
    `${body}${delim}`,
    'chmod +x "$__nc_sb"',
    '"$__nc_sb" "$@"',
    '__nc_rc=$?',
    'rm -f "$__nc_sb"',
    'exit $__nc_rc',
    '',
  ].join('\n');
}
