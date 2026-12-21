#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { isHostNamespacePath, joinPath, normalizePath } from '@nanocell/vfs';
import {
  HostAbortedError,
  createNanocell,
  deleteSandbox,
  ensureSandboxDir,
  listSandboxes,
  loadSandboxState,
  removeAllSandboxMounts,
  removeSandboxMount,
  resolveL3Backend,
  resolveSandboxName,
  swapSandbox,
  upsertSandboxMount,
  type HostMountMode,
  type L3Backend,
  type Nanocell,
  type NanocellMountConfig,
  type PersistedMount,
  type RequestedTier,
} from './index.js';

const VERSION = '0.3.0';

function printHelp(): void {
  console.log(`nanocell v${VERSION} — lightweight tiered sandbox CLI (L1 QuickJS+Monty / L2 Brush+RIIR / L3 unkernel)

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

function isBrokenPipeError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) return false;
  const code = (err as { code?: unknown }).code;
  return code === 'EPIPE' || code === 'ERR_STREAM_DESTROYED';
}

async function readAllStdin(): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array | string));
  }
  return chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks);
}

function writeStreamChunk(stream: NodeJS.WriteStream, chunk: Uint8Array): boolean {
  if (stream.destroyed || !stream.writable) return false;
  try {
    stream.write(chunk);
    return true;
  } catch (err) {
    if (isBrokenPipeError(err)) return false;
    throw err;
  }
}

function ensureJspiIfNeeded(parsed: ParsedCli): void {
  // JSPI (`WebAssembly.Suspending`) is only required by optional L3 (`@nanocell/runtime-wasm-os` / `unkernel`, Node 24+).
  // L1 (QuickJS/Monty) and L2 (Brush + RIIR on Rust Wasmtime 51) run natively without V8 JSPI.
  if (parsed.subcommand !== 'exec') return;
  if (parsed.noL3) return;
  if (parsed.tier === 'l1' || parsed.tier === 'py' || parsed.tier === 'l2') return;
  if (resolveL3Backend(parsed.l3Backend ?? 'wasm-os') !== 'wasm-os') return;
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
  sandbox?: string;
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
  let sandbox: string | undefined;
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
  let json = false;
  let noL3 = process.env.NANOCELL_NO_L3 === '1';
  let l3Backend: L3Backend | undefined;
  const positional: string[] = [];

  for (let i = 1; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (a === '--sandbox') {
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
      printHelp();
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

function openPersistedSandbox(
  sandboxName: string,
  opts: { noL3?: boolean; memMiB?: number; l3Backend?: L3Backend } = {}
): { cell: Nanocell; mounts: PersistedMount[] } {
  const paths = ensureSandboxDir(sandboxName);
  const state = loadSandboxState(sandboxName);

  const mountConfigs: NanocellMountConfig[] = state.mounts.map((m) => ({
    hostDir: m.hostDir,
    guestPath: m.guestPath,
    mode: m.mode,
    upperDbFilename: m.mode === 'cow' ? paths.overlayPath(m.id) : undefined,
  }));

  const cell = createNanocell({
    sqliteFilename: paths.vfsPath,
    mounts: mountConfigs.length > 0 ? mountConfigs : undefined,
    l3: opts.noL3
      ? false
      : opts.memMiB !== undefined || opts.l3Backend !== undefined
        ? {
            ...(opts.memMiB !== undefined ? { memoryMiB: opts.memMiB } : {}),
            ...(opts.l3Backend !== undefined ? { backend: opts.l3Backend } : {}),
          }
        : undefined,
  });

  return { cell, mounts: state.mounts };
}

function handleMountSubcommand(parsed: ParsedCli, sandboxName: string): void {
  if (parsed.list || parsed.positional.length === 0) {
    const state = loadSandboxState(sandboxName);
    if (parsed.json) {
      console.log(
        JSON.stringify(
          {
            sandbox: sandboxName,
            mounts: state.mounts.map((m) => ({
              guestPath: m.guestPath,
              hostDir: m.hostDir,
              mode: m.mode,
            })),
          },
          null,
          2
        )
      );
      return;
    }
    if (state.mounts.length === 0) {
      console.log(`(no mounts in sandbox '${sandboxName}')`);
      return;
    }
    for (const m of state.mounts) {
      console.log(`${m.guestPath}\t${m.mode}\t${m.hostDir}`);
    }
    return;
  }

  const hostDir = parsed.positional[0]!;
  const guestPath = parsed.positional[1];
  const mode: HostMountMode = parsed.mountMode ?? 'cow';

  const { mount, replaced } = upsertSandboxMount(sandboxName, {
    hostDir,
    guestPath,
    mode,
  });

  if (parsed.json) {
    console.log(
      JSON.stringify(
        {
          sandbox: sandboxName,
          guestPath: mount.guestPath,
          hostDir: mount.hostDir,
          mode: mount.mode,
          replaced,
        },
        null,
        2
      )
    );
  } else {
    const verb = replaced ? 'Remounted' : 'Mounted';
    console.log(`${verb} ${mount.hostDir} at ${mount.guestPath} (${mount.mode}) in '${sandboxName}'`);
  }
}

function handleUnmountSubcommand(parsed: ParsedCli, sandboxName: string): void {
  if (parsed.all) {
    const removed = removeAllSandboxMounts(sandboxName);
    if (parsed.json) {
      console.log(
        JSON.stringify(
          {
            sandbox: sandboxName,
            unmounted: removed.map((m) => ({
              guestPath: m.guestPath,
              hostDir: m.hostDir,
              mode: m.mode,
            })),
          },
          null,
          2
        )
      );
    } else if (removed.length === 0) {
      console.log(`(no mounts to unmount in sandbox '${sandboxName}')`);
    } else {
      console.log(`Unmounted ${removed.length} mount(s) from '${sandboxName}'`);
    }
    return;
  }

  const guestPath = parsed.positional[0];
  if (!guestPath) {
    console.error('Missing <guestPath> argument for `nanocell unmount` (or pass --all)');
    process.exit(2);
  }

  const res = removeSandboxMount(sandboxName, guestPath);
  if (!res.removed) {
    if (parsed.json) {
      console.log(
        JSON.stringify({ sandbox: sandboxName, guestPath: normalizePath(guestPath), removed: false }, null, 2)
      );
    } else {
      console.error(`No mount found at '${normalizePath(guestPath)}' in sandbox '${sandboxName}'`);
    }
    process.exit(1);
  }

  if (parsed.json) {
    console.log(
      JSON.stringify(
        {
          sandbox: sandboxName,
          guestPath: res.mount!.guestPath,
          hostDir: res.mount!.hostDir,
          removed: true,
        },
        null,
        2
      )
    );
  } else {
    console.log(`Unmounted ${res.mount!.guestPath} from '${sandboxName}'`);
  }
}

function extractGuestPath(
  cell: Nanocell,
  rawGuestPath: string,
  rawHostDest: string | undefined,
  privileged: boolean
): { guestPath: string; hostDest: string; files: number; dirs: number; bytes: number } {
  const normGuest = rawGuestPath.startsWith('/')
    ? normalizePath(rawGuestPath)
    : joinPath(cell.workDir, rawGuestPath);
  const rootStat = cell.fs.stat(normGuest, { privileged });

  let files = 0;
  let dirs = 0;
  let bytes = 0;

  const copyFileOut = (vfsFilePath: string, hostFilePath: string, mode: number): void => {
    fs.mkdirSync(path.dirname(hostFilePath), { recursive: true });
    const data = cell.fs.readFile(vfsFilePath, { privileged });
    fs.writeFileSync(hostFilePath, data);
    if (process.platform !== 'win32' && (mode & 0o777) !== 0) {
      try {
        fs.chmodSync(hostFilePath, mode & 0o777);
      } catch {
        // ignore chmod errors on host FS
      }
    }
    files += 1;
    bytes += data.byteLength;
  };

  if (rootStat.type === 'file') {
    const baseName = path.basename(normGuest);
    let destFile: string;
    if (!rawHostDest) {
      destFile = path.resolve(baseName);
    } else {
      const resolved = path.resolve(rawHostDest);
      destFile =
        fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()
          ? path.join(resolved, baseName)
          : resolved;
    }
    copyFileOut(normGuest, destFile, rootStat.mode);
    return { guestPath: normGuest, hostDest: destFile, files, dirs, bytes };
  }

  if (rootStat.type === 'dir') {
    const defaultDirName = normGuest === '/' ? 'sandbox-root' : path.basename(normGuest);
    const destRoot = path.resolve(rawHostDest ?? defaultDirName);
    fs.mkdirSync(destRoot, { recursive: true });
    dirs += 1;

    const walk = (vfsDir: string, hostDir: string): void => {
      for (const entry of cell.fs.listDir(vfsDir, { privileged })) {
        const childVfs = joinPath(vfsDir, entry.name);
        const childHost = path.join(hostDir, entry.name);
        const lst = cell.fs.lstat(childVfs, { privileged });
        if (lst.type === 'dir') {
          fs.mkdirSync(childHost, { recursive: true });
          dirs += 1;
          walk(childVfs, childHost);
        } else if (lst.type === 'file') {
          copyFileOut(childVfs, childHost, lst.mode);
        } else if (lst.type === 'symlink') {
          try {
            const targetStat = cell.fs.stat(childVfs, { privileged });
            if (targetStat.type === 'file') {
              copyFileOut(childVfs, childHost, targetStat.mode);
            }
          } catch {
            // Skip dangling or policy-denied symlinks
          }
        }
      }
    };

    walk(normGuest, destRoot);
    return { guestPath: normGuest, hostDest: destRoot, files, dirs, bytes };
  }

  throw new Error(`Unsupported file type '${rootStat.type}' at '${normGuest}'`);
}

function selectCowMounts(
  mounts: PersistedMount[],
  guestPathArg: string | undefined,
  sandboxName: string
): PersistedMount[] {
  if (guestPathArg) {
    const norm = normalizePath(guestPathArg);
    const match = mounts.find((m) => m.guestPath === norm);
    if (!match) {
      throw new Error(`No mount found at '${norm}' in sandbox '${sandboxName}'`);
    }
    if (match.mode !== 'cow') {
      throw new Error(`Mount '${norm}' is read-only (mode: ro); no CoW changes to diff or commit`);
    }
    return [match];
  }

  const cowMounts = mounts.filter((m) => m.mode === 'cow' && !isHostNamespacePath(m.guestPath));
  if (cowMounts.length === 0) {
    throw new Error(`No workspace CoW mounts active in sandbox '${sandboxName}'`);
  }
  return cowMounts;
}

async function handlePullSubcommand(parsed: ParsedCli, sandboxName: string): Promise<void> {
  if (parsed.diff && parsed.commit) {
    throw new Error('Conflicting flags: cannot pass both --diff and --commit');
  }

  const { cell, mounts } = openPersistedSandbox(sandboxName, {
    noL3: true,
  });

  try {
    if (parsed.diff) {
      const targets = selectCowMounts(mounts, parsed.positional[0], sandboxName);
      const results = targets.map((m) => ({
        guestPath: m.guestPath,
        hostDir: m.hostDir,
        changes: cell.diffFromHost(m.guestPath),
      }));

      if (parsed.json) {
        console.log(JSON.stringify({ sandbox: sandboxName, mounts: results }, null, 2));
      } else {
        for (const r of results) {
          console.log(`${r.guestPath} -> ${r.hostDir}`);
          if (r.changes.length === 0) {
            console.log('  (no changes)');
            continue;
          }
          for (const d of r.changes) {
            const tag = d.kind === 'added' ? 'A' : d.kind === 'modified' ? 'M' : 'D';
            console.log(`  [${tag}] ${d.path}`);
          }
        }
      }
      return;
    }

    if (parsed.commit) {
      const targets = selectCowMounts(mounts, parsed.positional[0], sandboxName);
      const committed = targets.map((m) => ({
        guestPath: m.guestPath,
        hostDir: m.hostDir,
        ...cell.commitToHost({ guestPath: m.guestPath }),
      }));

      if (parsed.json) {
        console.log(JSON.stringify({ sandbox: sandboxName, committed }, null, 2));
      } else {
        for (const c of committed) {
          console.log(
            `Committed ${c.guestPath} -> ${c.hostDir} (+${c.added} ~${c.modified} -${c.deleted})`
          );
        }
      }
      return;
    }

    const guestPath = parsed.positional[0];
    if (!guestPath) {
      console.error(
        'Missing <guestPath> argument for `nanocell pull` (or pass --diff / --commit)'
      );
      process.exit(2);
    }

    const hostDestArg = parsed.positional[1];
    if (hostDestArg === '-') {
      const normGuest = guestPath.startsWith('/')
        ? normalizePath(guestPath)
        : joinPath(cell.workDir, guestPath);
      const st = cell.fs.stat(normGuest, { privileged: true });
      if (st.type !== 'file') {
        throw new Error(`Cannot stream non-file '${normGuest}' (type: ${st.type}) to stdout`);
      }
      const bytes = cell.fs.readFile(normGuest, { privileged: true });
      process.stdout.on('error', (err) => {
        if (isBrokenPipeError(err)) {
          process.exit(0);
        }
        throw err;
      });
      await new Promise<void>((resolve, reject) => {
        process.stdout.write(bytes, (err) => {
          if (err && !isBrokenPipeError(err)) reject(err);
          else resolve();
        });
      });
      return;
    }

    const res = extractGuestPath(cell, guestPath, hostDestArg, true);

    if (parsed.json) {
      console.log(JSON.stringify({ sandbox: sandboxName, ...res }, null, 2));
    } else {
      console.log(
        `Pulled ${res.guestPath} -> ${res.hostDest} (${res.files} file(s), ${res.bytes} bytes)`
      );
    }
  } finally {
    await cell.close();
  }
}

function handleSwapSubcommand(parsed: ParsedCli): void {
  if (parsed.rmName) {
    const res = deleteSandbox(parsed.rmName);
    if (parsed.json) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.deleted) {
      console.log(`Deleted sandbox '${res.name}' (active: '${res.active}')`);
    } else {
      console.log(`Sandbox '${res.name}' does not exist (active: '${res.active}')`);
    }
    return;
  }

  if (parsed.list || (!parsed.fresh && parsed.positional.length === 0)) {
    const sandboxes = listSandboxes();
    if (parsed.json) {
      console.log(JSON.stringify(sandboxes, null, 2));
      return;
    }
    for (const s of sandboxes) {
      const marker = s.active ? '*' : ' ';
      console.log(`${marker} ${s.name}\tmounts=${s.mountCount}\t${s.dir}`);
    }
    return;
  }

  const targetName = parsed.positional[0];
  const res = swapSandbox(targetName, { fresh: parsed.fresh });
  if (parsed.json) {
    console.log(
      JSON.stringify(
        {
          sandbox: res.name,
          previous: res.previous,
          fresh: res.fresh,
          dir: res.paths.dir,
        },
        null,
        2
      )
    );
  } else if (res.fresh) {
    console.log(`Swapped to fresh sandbox '${res.name}'`);
  } else {
    console.log(`Switched active sandbox to '${res.name}'`);
  }
}

function inferFileExecutionHints(filePath: string): {
  tier?: RequestedTier;
  jsLanguage?: 'ts' | 'js';
  filename: string;
} {
  const ext = path.extname(filePath).toLowerCase();
  const filename = path.basename(filePath);
  if (ext === '.ts' || ext === '.mts' || ext === '.cts') {
    return { tier: 'l1', jsLanguage: 'ts', filename };
  }
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    return { tier: 'l1', jsLanguage: 'js', filename };
  }
  if (ext === '.py') {
    return { tier: 'py', filename };
  }
  return { filename };
}

async function handleExecSubcommand(parsed: ParsedCli, sandboxName: string): Promise<void> {
  if (parsed.file && parsed.payload) {
    throw new Error('Cannot specify both -f/--file and an inline <script> argument');
  }

  let effectiveTier = parsed.tier;
  let jsLanguage: 'ts' | 'js' | undefined;
  let scriptFilename: string | undefined;
  let resolvedFilePath: string | undefined;

  if (parsed.file) {
    resolvedFilePath = path.resolve(parsed.file);
    if (!fs.existsSync(resolvedFilePath)) {
      throw new Error(`Script file does not exist: ${resolvedFilePath}`);
    }
    if (!fs.statSync(resolvedFilePath).isFile()) {
      throw new Error(`Script path is not a regular file: ${resolvedFilePath}`);
    }
    const hints = inferFileExecutionHints(resolvedFilePath);
    scriptFilename = hints.filename;
    jsLanguage = hints.jsLanguage;
    if (!parsed.tierExplicit && hints.tier) {
      effectiveTier = hints.tier;
    }
  }

  // Re-exec with JSPI (if needed for L3) BEFORE reading process.stdin so piped stdin is preserved!
  ensureJspiIfNeeded({ ...parsed, tier: effectiveTier });

  const stdinIsPiped = !process.stdin.isTTY;
  let script = resolvedFilePath ? fs.readFileSync(resolvedFilePath, 'utf8') : parsed.payload;
  let stdinData: Buffer | undefined;

  if (!resolvedFilePath && (!script || script === '-')) {
    if (!stdinIsPiped) {
      console.error(
        'Missing <script> argument for `nanocell exec` (pass -f <file> or pipe a script via stdin)'
      );
      process.exit(2);
    }
    const rawScript = await readAllStdin();
    script = rawScript.toString('utf8');
    if (!script.trim()) {
      return;
    }
  } else if (stdinIsPiped) {
    const buf = await readAllStdin();
    if (buf.byteLength > 0) {
      stdinData = buf;
    }
  }

  const { cell } = openPersistedSandbox(sandboxName, {
    noL3: parsed.noL3,
    memMiB: parsed.memMiB,
    l3Backend: parsed.l3Backend,
  });

  const ac = new AbortController();
  let stdoutBroken = false;
  let streamedStdout = false;
  let streamedStderr = false;

  const onStdoutError = (err: Error) => {
    if (isBrokenPipeError(err)) {
      stdoutBroken = true;
      ac.abort();
      return;
    }
    throw err;
  };
  const onStderrError = (err: Error) => {
    if (isBrokenPipeError(err)) return;
    throw err;
  };

  if (!parsed.json) {
    process.stdout.on('error', onStdoutError);
    process.stderr.on('error', onStderrError);
  }

  try {
    const res = await cell.exec(script, {
      tier: effectiveTier,
      cwd: parsed.cwd,
      stdin: stdinData,
      timeoutMs: parsed.timeoutMs,
      signal: ac.signal,
      atomic: parsed.atomic,
      rollbackOnNonZeroExit: parsed.atomic,
      onStdoutChunk: parsed.json
        ? undefined
        : (chunk) => {
            streamedStdout = true;
            if (!stdoutBroken && !writeStreamChunk(process.stdout, chunk)) {
              stdoutBroken = true;
              ac.abort();
            }
          },
      onStderrChunk: parsed.json
        ? undefined
        : (chunk) => {
            streamedStderr = true;
            writeStreamChunk(process.stderr, chunk);
          },
      quickjs:
        parsed.memMiB || jsLanguage || scriptFilename
          ? {
              memoryLimitBytes: parsed.memMiB ? parsed.memMiB * 1024 * 1024 : undefined,
              language: jsLanguage,
              filename: scriptFilename,
            }
          : undefined,
      monty:
        parsed.memMiB || scriptFilename
          ? {
              memoryLimitBytes: parsed.memMiB ? parsed.memMiB * 1024 * 1024 : undefined,
              scriptName: scriptFilename,
            }
          : undefined,
    });

    if (parsed.json) {
      console.log(JSON.stringify({ sandbox: sandboxName, ...res }, null, 2));
    } else {
      if (!streamedStdout && res.stdout && !stdoutBroken) {
        writeStreamChunk(process.stdout, Buffer.from(res.stdout, 'utf8'));
      }
      if (!streamedStderr && res.stderr) {
        writeStreamChunk(process.stderr, Buffer.from(res.stderr, 'utf8'));
      }
    }
    process.exitCode = stdoutBroken ? 0 : res.exitCode;
  } catch (err) {
    if (stdoutBroken && (err instanceof HostAbortedError || isBrokenPipeError(err))) {
      process.exitCode = 0;
      return;
    }
    throw err;
  } finally {
    if (!parsed.json) {
      process.stdout.off('error', onStdoutError);
      process.stderr.off('error', onStderrError);
    }
    await cell.close();
  }
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv);
  const sandboxName = resolveSandboxName(parsed.sandbox);

  switch (parsed.subcommand) {
    case 'exec':
      await handleExecSubcommand(parsed, sandboxName);
      return;
    case 'mount':
      handleMountSubcommand(parsed, sandboxName);
      return;
    case 'unmount':
      handleUnmountSubcommand(parsed, sandboxName);
      return;
    case 'pull':
      await handlePullSubcommand(parsed, sandboxName);
      return;
    case 'swap':
      handleSwapSubcommand(parsed);
      return;
    default:
      console.error(`Unknown subcommand: ${parsed.subcommand}`);
      printHelp();
      process.exit(2);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
