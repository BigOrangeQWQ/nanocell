#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import * as path from 'node:path';
import {
  createNanocell,
  isL3PackageAvailable,
  UUTILS_COREUTILS_COMMANDS,
  type RequestedTier,
} from './index.js';

const VERSION = '0.0.1';

function printHelp(): void {
  console.log(`nanocell v${VERSION} — lightweight tiered TypeScript sandbox (L1 QuickJS+Monty / L2 Brush+RIIR / L3 unkernel)

Usage:
  nanocell exec [options] <script>     Run shell script (auto-routes L2 <-> L3, with \`node\`/\`qjs\`/\`python3\`)
  nanocell js [options] <code>         Run TypeScript/JavaScript on L1 (QuickJS-WASM)
  nanocell py [options] <code>         Run Python on L1 (@pydantic/monty)
  nanocell linux [options] <cmd>       Run command directly on L3 (optional unkernel Wasm-Linux)
  nanocell info                        Show runtime environment and available tiers

Options:
  --tier <auto|l1|py|l2|l3> Execution tier for \`exec\` (default: auto)
  --no-l3                   Disable optional L3 fallback (strict minimal L1+L2 mode; also NANOCELL_NO_L3=1)
  --dir <path>              Mount host directory via CoW OverlayVfs at /work (safe until --commit)
  --db <path>               SQLite VFS backing file path (WAL mode; default :memory:)
  --cwd <path>              Initial working directory (default: /work)
  --timeout <ms>            Execution timeout in milliseconds
  --mem <mb>                Memory limit in MiB (L1 QuickJS/Monty limit or L3 guest RAM)
  --atomic                  Snapshot VFS before execution and rollback on timeout/error
  --commit                  With --dir: commit CoW changes back to host directory on exit 0
  --json                    Print structured JSON result
  -h, --help                Show this help
  -v, --version             Show version
`);
}

function ensureJspiIfNeeded(parsed: ParsedCli): void {
  // JSPI (`WebAssembly.Suspending`) is only required by optional L3 (`@nanocell/runtime-wasm-os` / `unkernel`, Node 24+).
  // L1 (QuickJS/Monty) and L2 (Brush + RIIR on Rust Wasmtime 51) run natively without V8 JSPI.
  if (parsed.noL3) return;
  if (parsed.tier === 'l1' || parsed.tier === 'py' || parsed.tier === 'l2') return;
  if (parsed.subcommand !== 'linux' && parsed.subcommand !== 'exec') return;
  if (!isL3PackageAvailable()) return;
  if ('Suspending' in WebAssembly) return;
  if (process.env.NANOCELL_JSPI_REEXEC === '1') return;

  const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
  if (nodeMajor < 24) return;

  const res = spawnSync(
    process.execPath,
    ['--experimental-wasm-jspi', ...process.argv.slice(1)],
    {
      stdio: 'inherit',
      env: { ...process.env, NANOCELL_JSPI_REEXEC: '1' },
    }
  );
  process.exit(res.status ?? 1);
}

interface ParsedCli {
  subcommand: string;
  tier: RequestedTier;
  hostDir?: string;
  db?: string;
  cwd?: string;
  timeoutMs?: number;
  memMiB?: number;
  atomic: boolean;
  commit: boolean;
  json: boolean;
  noL3: boolean;
  payload: string;
}

function parseArgs(argv: string[]): ParsedCli {
  const args = argv.slice(2);
  if (args.length === 0 || args[0] === '-h' || args[0] === '--help') {
    printHelp();
    process.exit(0);
  }
  if (args[0] === '-v' || args[0] === '--version') {
    console.log(VERSION);
    process.exit(0);
  }

  const subcommand = args[0]!;
  let tier: RequestedTier =
    subcommand === 'js'
      ? 'l1'
      : subcommand === 'py'
        ? 'py'
        : subcommand === 'linux'
          ? 'l3'
          : 'auto';
  let hostDir: string | undefined;
  let db: string | undefined;
  let cwd: string | undefined;
  let timeoutMs: number | undefined;
  let memMiB: number | undefined;
  let atomic = false;
  let commit = false;
  let json = false;
  let noL3 = process.env.NANOCELL_NO_L3 === '1';
  const positional: string[] = [];

  for (let i = 1; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (a === '--tier') {
      const v = args[++i];
      if (v !== 'auto' && v !== 'l1' && v !== 'py' && v !== 'l2' && v !== 'l3') {
        throw new Error(`Invalid --tier: ${v}`);
      }
      tier = v;
    } else if (a === '--dir') {
      hostDir = path.resolve(args[++i] ?? '');
    } else if (a === '--db') {
      db = path.resolve(args[++i] ?? '');
    } else if (a === '--cwd') {
      cwd = args[++i];
    } else if (a === '--timeout') {
      timeoutMs = Number(args[++i]);
    } else if (a === '--mem') {
      memMiB = Number(args[++i]);
    } else if (a === '--atomic') {
      atomic = true;
    } else if (a === '--commit') {
      commit = true;
    } else if (a === '--json') {
      json = true;
    } else if (a === '--no-l3') {
      noL3 = true;
    } else if (a === '-h' || a === '--help') {
      printHelp();
      process.exit(0);
    } else {
      positional.push(a);
    }
  }

  return {
    subcommand,
    tier,
    hostDir,
    db,
    cwd,
    timeoutMs,
    memMiB,
    atomic,
    commit,
    json,
    noL3,
    payload: positional.join(' '),
  };
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv);

  if (parsed.subcommand === 'info') {
    const l3Installed = isL3PackageAvailable();
    const l3Available = !parsed.noL3 && l3Installed;
    const info = {
      version: VERSION,
      node: process.version,
      jspiEnabled: 'Suspending' in WebAssembly,
      l3Available,
      tiers: {
        l1: '@nanocell/runtime-quickjs (QuickJS-WASM + Node.js native stripTypeScriptTypes)',
        py: '@nanocell/runtime-monty (@pydantic/monty minimal Rust Python sandbox)',
        l2: `@nanocell/runtime-brush (brush WASI 0.3 + ${UUTILS_COREUTILS_COMMANDS.length + 10} RIIR tools + node/qjs/python3)`,
        l3: parsed.noL3
          ? 'disabled (--no-l3 / minimal L1+L2 mode)'
          : l3Installed
            ? '@nanocell/runtime-wasm-os (optional, installed — minimal 128 MiB unkernel Wasm-Linux)'
            : 'not installed (minimal L1+L2 mode; install @nanocell/runtime-wasm-os to enable)',
      },
    };
    console.log(JSON.stringify(info, null, 2));
    return;
  }

  if (
    parsed.subcommand !== 'exec' &&
    parsed.subcommand !== 'js' &&
    parsed.subcommand !== 'py' &&
    parsed.subcommand !== 'linux'
  ) {
    console.error(`Unknown subcommand: ${parsed.subcommand}`);
    printHelp();
    process.exit(2);
  }

  if (!parsed.payload) {
    console.error(`Missing script/code argument for \`nanocell ${parsed.subcommand}\``);
    process.exit(2);
  }

  ensureJspiIfNeeded(parsed);

  const cell = createNanocell({
    hostDir: parsed.hostDir,
    sqliteFilename: parsed.hostDir ? undefined : parsed.db,
    overlayDbFilename: parsed.hostDir ? parsed.db : undefined,
    l3: parsed.noL3 ? false : parsed.memMiB ? { memoryMiB: parsed.memMiB } : undefined,
  });

  try {
    const res = await cell.exec(parsed.payload, {
      tier: parsed.tier,
      cwd: parsed.cwd,
      timeoutMs: parsed.timeoutMs,
      atomic: parsed.atomic,
      rollbackOnNonZeroExit: parsed.atomic,
      quickjs: parsed.memMiB ? { memoryLimitBytes: parsed.memMiB * 1024 * 1024 } : undefined,
      monty: parsed.memMiB ? { memoryLimitBytes: parsed.memMiB * 1024 * 1024 } : undefined,
    });

    let committed = false;
    if (parsed.commit && parsed.hostDir && res.exitCode === 0) {
      cell.commitToHost();
      committed = true;
    }

    if (parsed.json) {
      console.log(JSON.stringify({ ...res, committed }, null, 2));
    } else {
      if (res.stdout) process.stdout.write(res.stdout);
      if (res.stderr) process.stderr.write(res.stderr);
    }
    process.exitCode = res.exitCode;
  } finally {
    await cell.close();
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
