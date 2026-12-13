# nanocell

**A lightweight, local-first, containerless sandbox for AI Agents — sub-millisecond shell pipelines, in-process JS/TS & Python execution, and optional on-demand Linux over a single transactional SQLite filesystem.**

> Inspired by [Cloudflare Computer](https://github.com/cloudflare/computer), Nanocell brings a similar tiered, zero-Docker agent execution model to local Node.js environments.

## Architecture

Nanocell executes agent workloads across **three tiers**, all sharing the exact same virtual filesystem, path-level security policy, virtual devices, and host tool bus:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                       @nanocell/core (SDK & CLI)                        │
│        Auto Router  ·  Host Tool Bus  ·  Policy Guard  ·  Audit         │
├──────────────────────┬───────────────────────────┬──────────────────────┤
│   L1: Micro-VMs      │   L2: WASI 0.3 Shell      │  L3: Wasm-Linux      │
│   (~ms in-process)   │   (sub-ms, Wasmtime 51)   │  (optional, lazy)    │
│                      │                           │                      │
│ • QuickJS (TS / JS)  │ • Brush (Bash 5)          │ • unkernel           │
│ • Monty (Python 3)   │ • 88+ Rust CLI tools      │   (Linux in Wasm)    │
│                      │   (coreutils, rg, jq,     │ • 9p VFS mount       │
│                      │    sed, awk, find, tar…)  │ • Auto-escalated     │
├──────────────────────┴───────────────────────────┴──────────────────────┤
│          SQLite POSIX VFS (CAS · Snapshots · CoW Host Overlay)          │
└─────────────────────────────────────────────────────────────────────────┘
```

- **L1 — In-Process Sandboxes**: Runs TypeScript/JavaScript via [QuickJS](https://bellard.org/quickjs/) (with Node.js native type stripping) and Python 3 via [Monty](https://github.com/pydantic/monty) with hard memory limits and CPU preemption. Also exposed inside shell scripts as `node`/`qjs` and `python3`.
- **L2 — Native WASI 0.3 Shell & Rust Toolbox**: Runs a forked [Brush](https://github.com/reubeno/brush) Bash 5 shell and 10 pure-Rust WASI 0.3 CLI components (88+ commands: `uutils/coreutils`, `ripgrep`/`grep`, `sed`, `awk`, `diffutils`, `jaq`/`jq`, `find`, `tar`, `strings`, and in-WASI `monty`) on **[Wasmtime](https://github.com/bytecodealliance/wasmtime)** via zero-copy N-API bindings (`@nanocell/native`) with Cranelift AOT caching and epoch preemption — achieving sub-millisecond multi-stage pipelines without containers or VM boot.
- **L3 — Optional Wasm-Linux Fallback**: Powered by [unkernel](https://github.com/pithings/unkernel) (`@nanocell/runtime-wasm-os`, optional peer dependency). Boots a real Linux kernel in WebAssembly lazily only when a command requires Linux (or escalates on `exit 127`), mounting the same VFS at `/work` over 9p. Omit the package or pass `l3: false` / `--no-l3` for a strict L1+L2 deployment with zero Linux VM overhead.
- **Transactional SQLite VFS & Security Layer**: Embedded [SQLite](https://www.sqlite.org/) POSIX filesystem with content-addressed (CAS) deduplication, instant snapshots and rollback (`--atomic`), storage quotas, and Copy-on-Write host directory overlays (`--dir` / `--commit`) so host files stay untouched until committed. All tiers enforce uniform `rw` / `ro` / `deny` path policies, support custom `/dev/*` devices, and share a single `registerTool()` host bridge.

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

// L2 (Brush + Rust CLI toolbox): stays fast on L2 without booting Linux
const l2 = await cell.exec(`jq -r '.items[]' /work/data.json | sort -n`);

// L3 (unkernel Wasm-Linux): auto-routed for Linux kernel workloads
const l3 = await cell.exec(`tar -czf /work/out.tar.gz -C /work data.json && uname -s`);
```

## Quickstart (CLI)

```bash
# L1 TypeScript/JavaScript & Python
nanocell js 'const x: number = 21 * 2; console.log(x); return x;'
nanocell py 'sum(x * x for x in range(5))'

# L2 Bash + Rust CLI toolbox + shell-triggered node/qjs/python3
nanocell exec 'printf "b\na\nb\n" | sort | uniq -c; node -p "6*7"; python3 -c "print(6*7)"'

# Minimal L1+L2 mode (never loads or boots L3)
nanocell exec --no-l3 'echo "minimal deployment"'

# L3 minimal Wasm-Linux (requires optional @nanocell/runtime-wasm-os)
nanocell linux 'uname -a'

# Safe Copy-on-Write host directory editing (host stays untouched until --commit)
nanocell exec --dir ./my-repo --atomic --commit 'sed -i "s/foo/bar/g" /work/README.md'
```

## Benchmarks

Measured locally via `pnpm bench` on Apple M5 (`darwin-arm64`, Node.js v24.15.0, warm AOT cache).

### Execution Speed

| Workload | Tier | Avg | p50 | p95 | Notes |
| --- | --- | ---: | ---: | ---: | --- |
| TypeScript compute (`QuickJS`) | L1 | **0.25 ms** | 0.22 ms | 0.37 ms | Native type stripping + sandboxed eval |
| Python 3 compute (`Monty`) | L1 | **0.12 ms** | 0.09 ms | 0.19 ms | Rust Python micro-VM |
| `echo hello` (`Brush`) | L2 | **0.14 ms** | 0.14 ms | 0.21 ms | Wasmtime 51 via N-API v3 |
| 4-stage pipeline (`cat \| sort \| uniq -c \| awk`) | L2 | **0.44 ms** | 0.43 ms | 0.50 ms | Pure-Rust WASI 0.3 components |
| `jq` + `rg` search pipeline | L2 | **0.75 ms** | 0.74 ms | 0.84 ms | 50-item JSON filter + regex match |
| 2 MiB stdin → `wc -c` | L2 | **2.66 ms** | — | — | Zero-copy pinned `Buffer` (~752 MiB/s) |
| Native SQLite VFS (`500 × 1 KiB` files) | VFS | **7.56 ms** | — | — | Read `3.44 ms` · Snapshot `0.69 ms` · Rollback `1.93 ms` |
| `uname -s` (`unkernel` Wasm-Linux) | L3 | **0.80 ms** | 0.80 ms | — | Lazy cold boot `120.6 ms` (only if L3 invoked) |

### Memory Footprint

Measured in isolated Node.js processes (`Physical Footprint` = private dirty RAM via `vmmap`; `RSS` also includes clean, OS-evictable read-only `.cwasm`/`.node` `mmap` pages):

| Configuration | Physical Footprint | Total RSS | V8 Heap Used | Notes |
| --- | ---: | ---: | ---: | --- |
| Node.js baseline | 13.4 MiB | 46.8 MiB | 4.7 MiB | Empty Node.js process |
| L2 Shell only (after 50 pipelines) | **25.8 MiB** | 87.0 MiB | 7.3 MiB | Only **+12.4 MiB** private RAM over empty Node |
| L1 + L2 (`QuickJS` + `Monty` + `Brush`) | **51.2 MiB** | 118.5 MiB | 14.2 MiB | Full minimal deployment (`--no-l3`) |
| Full L1 + L2 + L3 (`unkernel` 128 MiB guest) | **180.2 MiB** | 209.4 MiB | 12.1 MiB | Only allocated after first L3 command |

### Shell Conformance (L2 Only — Zero Linux VM)

Continuously verified in CI against real GNU Bash 5 reference suites:

| Corpus | Passed / Total | Pass Rate | 100% Suites | Runtime |
| --- | ---: | ---: | ---: | ---: |
| [`vercel-labs/just-bash`](https://github.com/vercel-labs/just-bash) | **981 / 981** | **100.0%** | 57 / 57 | 0.54 s |
| [`oils-for-unix/oils/spec`](https://github.com/oils-for-unix/oils) (29 Bash 5 specs) | **570 / 601** | **94.8%** | 15 / 28 | 0.67 s |

Reproduce speed & memory numbers on your own hardware:

```bash
pnpm build && pnpm bench
```

## Development
Requires **Node.js 22.18+** (Node.js 24+ for optional L3 `@nanocell/runtime-wasm-os`) and **pnpm 10+**.

```bash
pnpm install
pnpm build
pnpm test
```

## References & Credits

- **Inspired by**: [Cloudflare Computer](https://github.com/cloudflare/computer) — for pioneering the lightweight, fast-boot sandbox model for AI agents.
- **Built on**:
  - [Wasmtime](https://github.com/bytecodealliance/wasmtime) & [napi-rs](https://github.com/napi-rs/napi-rs) — WASI 0.3 execution engine and zero-copy Node.js native bindings.
  - [Brush](https://github.com/reubeno/brush), [uutils](https://github.com/uutils/coreutils), [ripgrep](https://github.com/BurntSushi/ripgrep), and [jaq](https://github.com/01mf02/jaq) — pure-Rust Bash 5 shell and CLI toolchain.
  - [QuickJS](https://bellard.org/quickjs/) ([quickjs-emscripten](https://github.com/justjake/quickjs-emscripten)) & [Pydantic Monty](https://github.com/pydantic/monty) — in-process JS/TS and Python sandboxes.
  - [SQLite](https://www.sqlite.org/) & [unkernel](https://github.com/pithings/unkernel) — transactional VFS backing store and optional Wasm-Linux L3 runtime.
- *See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for the complete list of bundled components, upstream licenses, and copyright notices.*
