import type { HostMountMode, L3Backend, RequestedTier } from '../index.js';

export interface ParsedCli {
  subcommand: string;
  sandbox?: string;
  configPath?: string;
  noConfig: boolean;
  file?: string;
  tier: RequestedTier;
  tierExplicit: boolean;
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
  noL3: boolean;
  l3Backend?: L3Backend;
  positional: string[];
  payload: string;
}

export function printHelp(version: string): void {
  console.log(`nanocell v${version} — lightweight tiered sandbox CLI (L1 QuickJS+Monty / L2 Brush+RIIR / L3 unkernel)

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
  -f, --file <path>                        Read script/code from a host file (auto-infers tier for .ts/.js/.py)
  --tier <auto|l1|py|l2|l3>                Execution tier (default: auto)
  --no-l3                                  Disable optional L3 fallback (also NANOCELL_NO_L3=1)
  --l3-backend <wasm-os|native|auto>       L3 backend (default: wasm-os; auto prefers native)
  --cwd <path>                             Working directory inside sandbox (default: /work)
  --timeout <ms>                           Execution timeout in milliseconds
  --mem <mb>                               Memory limit in MiB (L1 QuickJS/Monty or L3 guest RAM)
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
  let tier: RequestedTier = 'auto';
  let tierExplicit = false;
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
  let noL3 = process.env.NANOCELL_NO_L3 === '1';
  let l3Backend: L3Backend | undefined;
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
    } else if (a === '--tier') {
      const v = args[++i];
      if (v !== 'auto' && v !== 'l1' && v !== 'py' && v !== 'l2' && v !== 'l3') {
        throw new Error(`Invalid --tier: ${v}`);
      }
      tier = v;
      tierExplicit = true;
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
      cwd = args[++i];
    } else if (a === '--timeout') {
      timeoutMs = Number(args[++i]);
    } else if (a === '--mem') {
      memMiB = Number(args[++i]);
    } else if (a === '--atomic') {
      atomic = true;
    } else if (a === '--json') {
      json = true;
    } else if (a === '--no-l3') {
      noL3 = true;
    } else if (a === '--l3-backend') {
      const v = args[++i];
      if (v !== 'auto' && v !== 'native' && v !== 'wasm-os') {
        throw new Error(`Invalid --l3-backend: ${v}`);
      }
      l3Backend = v;
    } else if (a === '-h' || a === '--help') {
      printHelp(version);
      process.exit(0);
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
    tier,
    tierExplicit,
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
    noL3,
    l3Backend,
    positional,
    payload: positional.join(' '),
  };
}
