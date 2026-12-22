import type { HostMountMode, OsSandboxBackend, RequestedRuntime } from '../index.js';

export interface ParsedCli {
  subcommand: string;
  sandbox?: string;
  configPath?: string;
  noConfig: boolean;
  file?: string;
  runtime: RequestedRuntime;
  runtimeExplicit: boolean;
  mountMode?: HostMountMode;
  all: boolean;
  diff: boolean;
  commit: boolean;
  fresh: boolean;
  list: boolean;
  rmName?: string;
  cwd?: string;
  timeoutMs?: number;
  memMiB?: number;
  atomic: boolean;
  json: boolean;
  noOs: boolean;
  osBackend?: OsSandboxBackend;
  positional: string[];
  payload: string;
}

export function printHelp(version: string): void {
  console.log(`nanocell v${version} — lightweight sandbox CLI (Core Sandbox: QuickJS+Monty+Brush+WASI / OS Sandbox: unkernel or native)

Usage:
  nanocell exec [options] [script|-]       Run script/code in the active sandbox (pipes stdin as data, or script if omitted/'-')
  nanocell mount [options] <host> [guest]  Mount host directory into the active sandbox (default: CoW)
  nanocell mount                           List active mounts in the current sandbox
  nanocell unmount [options] <guest>       Unmount a guest path (or --all)
  nanocell pull [options] <guest> [dest|-] Copy file/dir from sandbox to host (use '-' to stream file to stdout)
  nanocell pull --diff [guest]             Preview staged CoW changes against host mount(s)
  nanocell pull --commit [guest]           Commit staged CoW changes back to host mount(s)
  nanocell swap [name] [--fresh]           Switch active sandbox, or wipe & recreate (--fresh)

Exec Options:
  -f, --file <path>                        Read script/code from a host file (auto-infers runtime for .ts/.tsx/.js/.py)
  --runtime <auto|ts|js|py|bash|os>        Execution runtime (default: auto)
  --no-os                                  Disable optional OS Sandbox fallback (also NANOCELL_NO_OS=1)
  --os-backend <wasm-os|native|auto>       OS Sandbox backend (default: wasm-os; auto prefers native)
  --cwd <path>                             Working directory inside sandbox (default: /work)
  --timeout <ms>                           Execution timeout in milliseconds
  --mem <mb>                               Memory limit in MiB (QuickJS/Monty or OS Sandbox guest RAM)
  --atomic                                 Snapshot VFS before execution and rollback on timeout/error

Mount / Pull / Swap Options:
  --ro / --cow                             Mount mode for \`mount\` (default: cow)
  --all                                    Unmount all mounts (\`unmount --all\`)
  --diff                                   Preview staged CoW changes (\`pull --diff [guest]\`)
  --commit                                 Commit staged CoW changes back to host (\`pull --commit [guest]\`)
  --fresh                                  Wipe & recreate target sandbox (\`swap [name] --fresh\`)
  --list                                   List mounts (\`mount --list\`) or sandboxes (\`swap --list\`)
  --rm <name>                              Delete a named sandbox (\`swap --rm <name>\`)

Global Options:
  -c, --config <path>                      Load config TOML (default: ./nanocell.toml or ~/.config/nanocell/config.toml)
  --no-config                              Ignore auto-discovered config files
  --sandbox <name>                         Use a specific sandbox for this command (default: active)
  --json                                   Print structured JSON output
  -h, --help                               Show this help
  -v, --version                            Show version

Pipe Examples:
  cat data.json | nanocell exec 'jq -r .items[]' | sort
  cat data.json | nanocell exec -f transform.ts
  cat script.sh | nanocell exec
  nanocell pull /work/out.json - | jq .
`);
}

export function parseArgs(argv: string[], version: string): ParsedCli {
  const args = argv.slice(2);
  if (args.length === 0) {
    printHelp(version);
    process.exit(0);
  }

  let sandbox: string | undefined;
  let configPath: string | undefined;
  let noConfig = false;
  let json = false;

  // Support leading global flags before the subcommand (e.g. `nanocell -c my.toml exec ...`)
  let subIdx = 0;
  while (subIdx < args.length) {
    const a = args[subIdx]!;
    if (a === '-h' || a === '--help') {
      printHelp(version);
      process.exit(0);
    }
    if (a === '-v' || a === '--version') {
      console.log(version);
      process.exit(0);
    }
    if (a === '-c' || a === '--config') {
      const v = args[++subIdx];
      if (!v) throw new Error(`Missing path for ${a}`);
      configPath = v;
      subIdx++;
      continue;
    }
    if (a === '--no-config') {
      noConfig = true;
      subIdx++;
      continue;
    }
    if (a === '--sandbox') {
      const v = args[++subIdx];
      if (!v) throw new Error('Missing value for --sandbox');
      sandbox = v;
      subIdx++;
      continue;
    }
    if (a === '--json') {
      json = true;
      subIdx++;
      continue;
    }
    break;
  }

  if (subIdx >= args.length) {
    printHelp(version);
    process.exit(0);
  }

  const subcommand = args[subIdx]!;
  let file: string | undefined;
  let runtime: RequestedRuntime = 'auto';
  let runtimeExplicit = false;
  let mountMode: HostMountMode | undefined;
  let sawRo = false;
  let sawCow = false;
  let all = false;
  let diff = false;
  let commit = false;
  let fresh = false;
  let list = false;
  let rmName: string | undefined;
  let cwd: string | undefined;
  let timeoutMs: number | undefined;
  let memMiB: number | undefined;
  let atomic = false;
  let noOs = process.env.NANOCELL_NO_OS === '1';
  let osBackend: OsSandboxBackend | undefined;
  const positional: string[] = [];

  for (let i = subIdx + 1; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (a === '-c' || a === '--config') {
      const v = args[++i];
      if (!v) throw new Error(`Missing path for ${a}`);
      configPath = v;
    } else if (a === '--no-config') {
      noConfig = true;
    } else if (a === '--sandbox') {
      const v = args[++i];
      if (!v) throw new Error('Missing value for --sandbox');
      sandbox = v;
    } else if (a === '-f' || a === '--file') {
      const v = args[++i];
      if (!v) throw new Error(`Missing path for ${a}`);
      file = v;
    } else if (a === '--runtime') {
      const v = args[++i];
      if (
        v !== 'auto' &&
        v !== 'ts' &&
        v !== 'js' &&
        v !== 'py' &&
        v !== 'bash' &&
        v !== 'os'
      ) {
        throw new Error(`Invalid --runtime: ${v}`);
      }
      runtime = v;
      runtimeExplicit = true;
    } else if (a === '--ro') {
      sawRo = true;
      mountMode = 'ro';
    } else if (a === '--cow') {
      sawCow = true;
      mountMode = 'cow';
    } else if (a === '--all') {
      all = true;
    } else if (a === '--diff') {
      diff = true;
    } else if (a === '--commit') {
      commit = true;
    } else if (a === '--fresh') {
      fresh = true;
    } else if (a === '--list') {
      list = true;
    } else if (a === '--rm' || a === '--delete') {
      const v = args[++i];
      if (!v) throw new Error(`Missing sandbox name for ${a}`);
      rmName = v;
    } else if (a === '--cwd') {
      const v = args[++i];
      if (!v) throw new Error('Missing path for --cwd');
      cwd = v;
    } else if (a === '--timeout') {
      const v = args[++i];
      const n = Number(v);
      if (!v || v.trim() === '' || !Number.isFinite(n) || n < 0) {
        throw new Error(`Invalid --timeout value: ${v ?? '(missing)'}`);
      }
      timeoutMs = n;
    } else if (a === '--mem') {
      const v = args[++i];
      const n = Number(v);
      if (!v || v.trim() === '' || !Number.isFinite(n) || n <= 0) {
        throw new Error(`Invalid --mem value: ${v ?? '(missing)'}`);
      }
      memMiB = n;
    } else if (a === '--atomic') {
      atomic = true;
    } else if (a === '--json') {
      json = true;
    } else if (a === '--no-os') {
      noOs = true;
    } else if (a === '--os-backend') {
      const v = args[++i];
      if (v !== 'auto' && v !== 'native' && v !== 'wasm-os') {
        throw new Error(`Invalid --os-backend: ${v}`);
      }
      osBackend = v;
    } else if (a === '-h' || a === '--help') {
      printHelp(version);
      process.exit(0);
    } else if (a.startsWith('-') && a !== '-') {
      throw new Error(`Unknown option: ${a}`);
    } else {
      positional.push(a);
    }
  }

  if (sawRo && sawCow) {
    throw new Error('Conflicting flags: cannot pass both --ro and --cow');
  }

  return {
    subcommand,
    sandbox,
    configPath,
    noConfig,
    file,
    runtime,
    runtimeExplicit,
    mountMode,
    all,
    diff,
    commit,
    fresh,
    list,
    rmName,
    cwd,
    timeoutMs,
    memMiB,
    atomic,
    json,
    noOs,
    osBackend,
    positional,
    payload: positional.join(' '),
  };
}
