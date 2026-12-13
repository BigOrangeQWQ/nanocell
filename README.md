# nanocell

Lightweight, zero-Linux-kernel / zero-Docker TypeScript sandbox monorepo for AI Agent tools and shell scripts (Node.js 24+).

## Architecture

- **Authority State — `@nanocell/vfs`**: Synchronous POSIX VFS backed by Node 24 native `node:sqlite` (zero `node-gyp`), with 64 KiB SHA-256 CAS chunking, $O(1)$ sparse files, open-unlink inode handles, monotonic `rev` change tracking, millisecond CoW snapshots/diff/rollback, host read-only `OverlayVfs`, `MemoryVfs`, and unified `MountVfs`.
- **Userspace Microkernel — `@nanocell/wasi-host`**: WASI 0.3 host layer providing `HandleTable` (`open -> closing -> closed` state machine, deadlock-free Read-Your-Own-Writes barrier, FD quotas), pluggable userspace `devfs` (`VirtualDeviceRegistry`: `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/dev/random`, `/dev/tty`, `/dev/stdin`/`stdout`/`stderr`, streaming `/dev/fd/<n>` pipes for `<(...)`/`>(...)`, and custom host devices), `PolicyVfs` (`rw`/`ro`/`deny` + symlink jail), `ManagedMonotonicClock` (`Symbol.dispose`), bounded UTF-8-safe `HostByteSink`, `AsyncByteQueue` streaming child-process spawner (`nanocell:host/process`), `HostCommandBus`, `worker_threads` hard preemption, and structured `AuditEvent` logging.
- **L1 Runtime (JS/TS) — `@nanocell/runtime-quickjs`**: QuickJS-WASM (`release-sync`) + Node 24 native `stripTypeScriptTypes` for ~2 ms TypeScript/JavaScript agent tools with hard memory limits (`setMemoryLimit`), main-thread CPU interruption (`setInterruptHandler`), `PolicyVfs`-scoped `fs`, and async `HostCommandBus` (`await tools.call()`). Also exposed inside shells as `node` / `qjs`.
- **L1 Runtime (Python) — `@nanocell/runtime-monty`**: `@pydantic/monty` minimal Rust Python sandbox with crash-isolated worker pool, `PolicyVfs`-mediated `Path`/`open()`/`os.getenv`, hard duration & memory limits, and async `call_tool()`. Also exposed inside shells as `python3` / `python`.
- **L2 Runtime — `@nanocell/runtime-brush`**: Forked Rust `brush-core` compiled to `wasm32-wasip3`, paired with an 89+ command pure-Rust RIIR WASI 0.3 toolbox (`uutils/coreutils` 78-in-1, `ripgrep`, `uutils/sed`, `uutils/diffutils`, `awk-rs`, `jaq-all`, `walkdir`+`globset` `find`, `tar`+`flate2` `tar`, pure-Rust `strings`) spawned over streaming `nanocell:host/process` pipes.
- **L3 Runtime (Optional Fallback) — `@nanocell/runtime-wasm-os`**: Optional peer dependency (`peerDependenciesMeta.optional = true`). When installed, provides a lazy-booted minimal 128 MiB `unkernel` (real Linux kernel compiled to WebAssembly) mounting `@nanocell/vfs` + `PolicyVfs` directly over 9p and bridging `HostCommandBus` into the Linux guest `$PATH`. Omit it (or pass `l3: false` / `--no-l3`) for a minimal L1+L2-only deployment with zero Linux VM overhead.
- **Unified Orchestrator & CLI — `@nanocell/core`**: `createNanocell()` SDK with shared `/work/*` paths across L1/L2/L3, smart `auto` routing with L2→L3 escalation, host `OverlayVfs` staging/commit, and the `nanocell` CLI (with automatic transparent JSPI bootstrap on Node 24).

## Deployment Modes

- **Minimal (L1 + L2 only, no Linux VM)**: Install only `@nanocell/core` (does **not** pull `@nanocell/runtime-wasm-os` / `unkernel`). All L1 JS/TS (`QuickJS`), L1 Python (`Monty`), and L2 Bash + 84+ RIIR tools work out of the box; `tier: 'auto'` stays strictly on L2. You can also enforce minimal mode at runtime via `createNanocell({ l3: false })` or `nanocell --no-l3` / `NANOCELL_NO_L3=1`.
- **Full (+ optional L3 Wasm-Linux fallback)**: Also install `@nanocell/runtime-wasm-os`. `@nanocell/core` auto-detects and dynamically imports it **only** when an L3 command is actually routed or escalated.

## Quickstart (SDK)

```ts
import { createNanocell } from '@nanocell/core';

await using cell = createNanocell({
  policy: {
    rules: [
      { prefix: '/work/secrets', access: 'deny' },
      { prefix: '/work/ro', access: 'ro' },
    ],
  },
});

// Register one host tool callable from L1, L2, and L3
cell.registerTool('sign', (req) => ({ exitCode: 0, stdout: `SIG:${req.args.join('-')}\n` }));

// L1 (QuickJS TS, ~2ms): compute and write to /work/data.json
await cell.runJs(`
  const sig = await tools.call('sign', ['v1']);
  fs.writeFile('/work/data.json', JSON.stringify({ sig: sig.stdout.trim(), items: [3, 1, 2] }));
`);

// L2 (Brush + RIIR toolbox): stays fast on L2 without booting Linux
const l2 = await cell.exec(`jq -r '.items[]' /work/data.json | sort -n`);

// L3 (unkernel Wasm-Linux): auto-routed for archive/Linux workloads
const l3 = await cell.exec(`tar -czf /work/out.tar.gz -C /work data.json && uname -s`);
```

## Quickstart (CLI)

```bash
# L1 TypeScript/JavaScript & Python
nanocell js 'const x: number = 21 * 2; console.log(x); return x;'
nanocell py 'sum(x * x for x in range(5))'

# L2 Bash + RIIR toolbox + shell-triggered node/qjs/python3 (auto-enables JSPI transparently on Node 24)
nanocell exec 'printf "b\na\nb\n" | sort | uniq -c; node -p "6*7"; python3 -c "print(6*7)"'

# Minimal L1+L2 mode (never loads or boots L3)
nanocell exec --no-l3 'echo "minimal deployment"'

# L3 minimal Wasm-Linux (requires optional @nanocell/runtime-wasm-os)
nanocell linux 'uname -a'

# Safe Copy-on-Write host directory editing (host stays untouched until --commit)
nanocell exec --dir ./my-repo --atomic --commit 'sed -i "s/foo/bar/g" /work/README.md'
```

## Docs

- [WASI Host Architecture](./docs/architecture-wasi-host.md)
- [Performance & Memory Optimization Plan](./docs/performance-optimization-plan.md)
- [Shell & Command Conformance Report](./docs/conformance-report.md)
- [Rust + Wasmtime Dynamic Assembler Migration Plan](./docs/wasmtime-migration-plan.md)

## Development

Requires **Node.js 24+** and **pnpm 10+**.

```bash
pnpm install
pnpm build
pnpm typecheck
pnpm test
```
