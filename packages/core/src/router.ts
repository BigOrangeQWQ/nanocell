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
 * Commands not provided by the Core Sandbox WASI toolbox that should route straight
 * to the OS Sandbox when invoked in command position under `runtime: 'auto'`.
 */
const OS_SANDBOX_COMMANDS = new Set([
  'ps',
  'free',
  'dmesg',
  'mount',
  'umount',
  'ip',
  'ifconfig',
  'ping',
  'vi',
  'ash',
  'apk',
  'apt',
  'apt-get',
  'make',
  'gcc',
  'cc',
  'uname',
]);

/** Git write/network subcommands unsupported by Core Sandbox's read-only `gitoxide` WASI binary. */
const OS_GIT_WRITE_SUBCOMMANDS = new Set([
  'add',
  'am',
  'apply',
  'archive',
  'bisect',
  'checkout',
  'cherry-pick',
  'clean',
  'commit',
  'daemon',
  'fetch',
  'gc',
  'init',
  'merge',
  'mv',
  'notes',
  'pull',
  'push',
  'rebase',
  'reflog',
  'reset',
  'restore',
  'revert',
  'rm',
  'sparse-checkout',
  'stash',
  'submodule',
  'switch',
  'worktree',
]);

const OS_GIT_REMOTE_WRITE_SUBCOMMANDS = new Set([
  'add',
  'remove',
  'rm',
  'rename',
  'set-url',
  'prune',
  'update',
]);

/** Git global flags that consume the following argument before the subcommand. */
const GIT_FLAGS_WITH_ARG = new Set([
  '-C',
  '-c',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--super-prefix',
  '--config-env',
]);

/** Shell prefix keywords / wrapper commands after which the next token is still in command position. */
const SHELL_COMMAND_PREFIX_KEYWORDS = new Set([
  'if',
  'then',
  'elif',
  'else',
  'do',
  'while',
  'until',
  '!',
  'time',
  'exec',
  'command',
  'builtin',
  'nohup',
]);

const CORE_DEVFS_NAMES = new Set([
  'null',
  'zero',
  'full',
  'urandom',
  'random',
  'tty',
  'stdin',
  'stdout',
  'stderr',
]);

const ENV_ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;

function commandBasename(token: string): string {
  const slash = token.lastIndexOf('/');
  return slash === -1 ? token : token.slice(slash + 1);
}

function referencesOsKernelPath(
  text: string,
  customDevicePaths?: ReadonlySet<string>
): boolean {
  if (/\/(?:proc|sys)\//.test(text)) {
    return true;
  }
  const devRe = /\/dev\/([A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*)/g;
  let m: RegExpExecArray | null;
  while ((m = devRe.exec(text)) !== null) {
    const devPath = `/dev/${m[1]}`;
    const firstSeg = m[1]!.split('/')[0]!;
    if (firstSeg === 'fd' || CORE_DEVFS_NAMES.has(m[1]!)) {
      continue;
    }
    if (customDevicePaths?.has(devPath)) {
      continue;
    }
    return true;
  }
  return false;
}

interface ShellToken {
  readonly kind: 'sep' | 'word';
  readonly value: string;
  readonly quoted: boolean;
}

/**
 * Lightweight single-pass shell tokenizer that skips comments (`#...`), heredoc bodies,
 * and distinguishes quoted strings from unquoted tokens while still inspecting command
 * substitutions (`$(...)` and `` `...` ``) inside double quotes.
 */
function tokenizeShellForRouting(
  script: string,
  customDevicePaths?: ReadonlySet<string>
): { tokens: ShellToken[]; hasKernelPath: boolean } {
  const tokens: ShellToken[] = [];
  let hasKernelPath = false;
  const len = script.length;
  let i = 0;
  let pendingHeredocs: Array<{ delim: string; stripTabs: boolean }> = [];

  const skipPendingHeredocs = () => {
    while (pendingHeredocs.length > 0 && i < len) {
      const hd = pendingHeredocs.shift()!;
      while (i < len) {
        const lineEnd = script.indexOf('\n', i);
        const end = lineEnd === -1 ? len : lineEnd;
        let line = script.slice(i, end);
        if (line.endsWith('\r')) line = line.slice(0, -1);
        const compare = hd.stripTabs ? line.replace(/^\t+/, '') : line;
        i = lineEnd === -1 ? len : lineEnd + 1;
        if (compare === hd.delim) {
          break;
        }
      }
    }
  };

  while (i < len) {
    const ch = script[i]!;

    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i += 1;
      continue;
    }

    if (ch === '\n') {
      tokens.push({ kind: 'sep', value: '\n', quoted: false });
      i += 1;
      if (pendingHeredocs.length > 0) {
        skipPendingHeredocs();
      }
      continue;
    }

    if (ch === '#') {
      while (i < len && script[i] !== '\n') i += 1;
      continue;
    }

    // Heredoc `<<` / `<<-` (not `<<<` here-string)
    if (ch === '<' && script[i + 1] === '<' && script[i + 2] !== '<') {
      i += 2;
      let stripTabs = false;
      if (script[i] === '-') {
        stripTabs = true;
        i += 1;
      }
      while (i < len && (script[i] === ' ' || script[i] === '\t')) i += 1;
      let delim = '';
      while (i < len && !/[\s;&|()<>]/.test(script[i]!)) {
        const c = script[i]!;
        if (c === "'" || c === '"') {
          const q = c;
          i += 1;
          while (i < len && script[i] !== q) {
            delim += script[i];
            i += 1;
          }
          if (i < len) i += 1;
        } else if (c === '\\' && i + 1 < len) {
          delim += script[i + 1];
          i += 2;
        } else {
          delim += c;
          i += 1;
        }
      }
      if (delim.length > 0) {
        pendingHeredocs.push({ delim, stripTabs });
      }
      continue;
    }

    if (ch === ';' || ch === '&' || ch === '|' || ch === '(' || ch === ')' || ch === '{' || ch === '}') {
      if ((ch === '&' || ch === '|' || ch === ';') && script[i + 1] === ch) {
        tokens.push({ kind: 'sep', value: ch + ch, quoted: false });
        i += 2;
      } else {
        tokens.push({ kind: 'sep', value: ch, quoted: false });
        i += 1;
      }
      continue;
    }

    if (ch === '`') {
      tokens.push({ kind: 'sep', value: '`', quoted: false });
      i += 1;
      continue;
    }

    if (ch === '$' && script[i + 1] === '(' && script[i + 2] !== '(') {
      tokens.push({ kind: 'sep', value: '$(', quoted: false });
      i += 2;
      continue;
    }

    if (ch === '<' || ch === '>') {
      if (script[i + 1] === ch || script[i + 1] === '&') {
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }

    let word = '';
    let hadQuote = false;
    let onlyQuoted = true;
    while (i < len) {
      const c = script[i]!;
      if (
        c === ' ' ||
        c === '\t' ||
        c === '\r' ||
        c === '\n' ||
        c === ';' ||
        c === '&' ||
        c === '|' ||
        c === '(' ||
        c === ')' ||
        c === '<' ||
        c === '>' ||
        c === '`'
      ) {
        break;
      }
      if (c === '$' && script[i + 1] === '(' && script[i + 2] !== '(') {
        break;
      }
      if (c === "'") {
        hadQuote = true;
        i += 1;
        const start = i;
        while (i < len && script[i] !== "'") i += 1;
        word += script.slice(start, i);
        if (i < len) i += 1;
        continue;
      }
      if (c === '"') {
        hadQuote = true;
        i += 1;
        let seg = '';
        while (i < len && script[i] !== '"') {
          if (script[i] === '\\' && i + 1 < len) {
            seg += script[i + 1];
            i += 2;
            continue;
          }
          if (script[i] === '$' && script[i + 1] === '(' && script[i + 2] !== '(') {
            let depth = 1;
            const subStart = i + 2;
            i += 2;
            while (i < len && depth > 0) {
              if (script[i] === '\\' && i + 1 < len) {
                i += 2;
                continue;
              }
              if (script[i] === '(') depth += 1;
              else if (script[i] === ')') depth -= 1;
              i += 1;
            }
            const subSrc = script.slice(subStart, Math.max(subStart, i - 1));
            const sub = tokenizeShellForRouting(subSrc, customDevicePaths);
            if (sub.hasKernelPath) hasKernelPath = true;
            tokens.push({ kind: 'sep', value: '$(', quoted: false });
            tokens.push(...sub.tokens);
            tokens.push({ kind: 'sep', value: ')', quoted: false });
            continue;
          }
          if (script[i] === '`') {
            const subStart = i + 1;
            i += 1;
            while (i < len && script[i] !== '`') {
              if (script[i] === '\\' && i + 1 < len) {
                i += 2;
                continue;
              }
              i += 1;
            }
            const subSrc = script.slice(subStart, i);
            if (i < len) i += 1;
            const sub = tokenizeShellForRouting(subSrc, customDevicePaths);
            if (sub.hasKernelPath) hasKernelPath = true;
            tokens.push({ kind: 'sep', value: '`', quoted: false });
            tokens.push(...sub.tokens);
            tokens.push({ kind: 'sep', value: '`', quoted: false });
            continue;
          }
          seg += script[i];
          i += 1;
        }
        word += seg;
        if (i < len) i += 1;
        continue;
      }
      if (c === '\\' && i + 1 < len) {
        if (script[i + 1] === '\n') {
          i += 2;
          continue;
        }
        onlyQuoted = false;
        word += script[i + 1];
        i += 2;
        continue;
      }
      onlyQuoted = false;
      word += c;
      i += 1;
    }

    if (word.length > 0) {
      if (!onlyQuoted && referencesOsKernelPath(word, customDevicePaths)) {
        hasKernelPath = true;
      } else if (onlyQuoted && hadQuote && referencesOsKernelPath(word, customDevicePaths)) {
        if (/^\/(?:proc|sys|dev)\//.test(word)) {
          hasKernelPath = true;
        }
      }
      tokens.push({ kind: 'word', value: word, quoted: hadQuote });
    }
  }

  return { tokens, hasKernelPath };
}

function isOsGitInvocation(tokens: readonly ShellToken[], gitIdx: number): boolean {
  let i = gitIdx + 1;
  while (i < tokens.length) {
    const tok = tokens[i]!;
    if (tok.kind === 'sep') return false;
    const val = tok.value;
    if (GIT_FLAGS_WITH_ARG.has(val)) {
      i += 2;
      continue;
    }
    if (val.startsWith('-')) {
      i += 1;
      continue;
    }
    if (OS_GIT_WRITE_SUBCOMMANDS.has(val)) {
      return true;
    }
    if (val === 'remote') {
      const next = tokens[i + 1];
      if (next && next.kind === 'word' && OS_GIT_REMOTE_WRITE_SUBCOMMANDS.has(next.value)) {
        return true;
      }
    }
    return false;
  }
  return false;
}

function scriptRequiresOsSandbox(
  script: string,
  customDevicePaths?: readonly string[]
): boolean {
  const customDevSet =
    customDevicePaths && customDevicePaths.length > 0 ? new Set(customDevicePaths) : undefined;
  const { tokens, hasKernelPath } = tokenizeShellForRouting(script, customDevSet);
  if (hasKernelPath) return true;

  let atCommandStart = true;
  let inEnvWrapper = false;

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (tok.kind === 'sep') {
      atCommandStart = true;
      inEnvWrapper = false;
      continue;
    }

    if (!atCommandStart) {
      continue;
    }

    const val = tok.value;

    if (!tok.quoted && ENV_ASSIGNMENT_RE.test(val)) {
      continue;
    }

    if (inEnvWrapper) {
      if (val === '-u' || val === '-C' || val === '--chdir') {
        i += 1;
        continue;
      }
      if (val.startsWith('-')) {
        continue;
      }
      inEnvWrapper = false;
    }

    const base = commandBasename(val);
    if (!tok.quoted && SHELL_COMMAND_PREFIX_KEYWORDS.has(base)) {
      continue;
    }
    if (!tok.quoted && base === 'env') {
      inEnvWrapper = true;
      continue;
    }

    if (OS_SANDBOX_COMMANDS.has(base)) {
      return true;
    }
    if (base === 'git' && isOsGitInvocation(tokens, i)) {
      return true;
    }

    atCommandStart = false;
  }

  return false;
}

export interface SelectShellRuntimeOptions {
  /** Whether the optional OS Sandbox (`@nanocell/runtime-wasm-os` or native OS driver) is enabled and available. Default: `true`. */
  osAvailable?: boolean;
  /** Custom virtual `/dev/*` device paths registered in the Core Sandbox (kept on `'bash'`). */
  customDevicePaths?: readonly string[];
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
  if (scriptRequiresOsSandbox(trimmed, opts.customDevicePaths)) {
    return 'os';
  }
  return 'bash';
}
