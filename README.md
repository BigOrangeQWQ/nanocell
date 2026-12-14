# nanocell

**A lightweight, local-first, containerless sandbox for AI Agents — sub-millisecond shell pipelines, in-process JS/TS & Python execution, and optional on-demand Linux over a single transactional SQLite filesystem.**

> Inspired by [Cloudflare Computer](https://github.com/cloudflare/computer), Nanocell brings a similar tiered, zero-Docker agent execution model to local Node.js environments.

## Architecture

Nanocell executes agent workloads across **three tiers**, all sharing the exact same virtual filesystem, path-level security policy, virtual devices, and host tool bus:

![Nanocell Architecture](./assets/architecture.jpg)

- **L1 — In-Process Sandboxes**: Runs TypeScript/JavaScript natively via [QuickJS-NG](https://quickjs-ng.github.io/quickjs/) (`rquickjs`) + [Oxc](https://oxc.rs/) type stripping and Python 3 in-process via [Monty](https://github.com/pydantic/monty) inside `@nanocell/native`, with hard memory limits, CPU preemption, and zero child processes. Also exposed inside shell scripts as `node`/`qjs` and `python3`.
- **L2 — Native WASI 0.3 Shell & Rust Toolbox**: Runs a forked [Brush](https://github.com/reubeno/brush) Bash 5 shell and 10 pure-Rust WASI 0.3 CLI components (90+ commands: `uutils/coreutils`, `ripgrep`/`grep`, `sed`, `awk`, `diffutils`, `jaq`/`jq`, `find`, `tar`, `strings`, `xargs`, `gzip`/`gunzip`/`zcat`, and in-WASI `monty`) on **[Wasmtime](https://github.com/bytecodealliance/wasmtime)** via zero-copy N-API bindings (`@nanocell/native`) with Cranelift AOT caching and epoch preemption — achieving sub-millisecond multi-stage pipelines without containers or VM boot.
- **L3 — Optional Wasm-Linux Fallback**: Powered by [unkernel](https://github.com/pithings/unkernel) (`@nanocell/runtime-wasm-os`, optional peer dependency). Boots a real Linux kernel in WebAssembly lazily only when a command requires Linux (or escalates on `exit 127`), mounting the same VFS at `/work` over 9p. The default userland is **Debian slim** (downloaded once, ~74 MiB, then cached), so `curl`, `wget`, `apt`, `bash`, `vim-tiny`, `htop` and friends work out of the box. Guest networking is **on by default** over the host's sockets (`l3: { network: false }` for an offline guest), and a preinstalled `git` shim installs git through the image's own `apt` on first use — changes persist across boots through unkernel's data disk (`l3: { persist: false }` to keep every boot ephemeral). Use `l3: { distro: 'alpine' | 'busybox' }` for a ~4 MiB Alpine image or unkernel's bundled base shell, `l3: { distro: '<path-or-url>' }` for a custom erofs/ext4 image, and `NANOCELL_L3_DISTRO` to override the default per process. Omit the package or pass `l3: false` / `--no-l3` for a strict L1+L2 deployment with zero Linux VM overhead.
- **Transactional SQLite VFS & Security Layer**: Embedded [SQLite](https://www.sqlite.org/) POSIX filesystem with content-addressed (CAS) deduplication, instant snapshots and rollback (`--atomic`), storage quotas, and Copy-on-Write host directory overlays (`--dir` / `--commit`) so host files stay untouched until committed. All tiers enforce uniform `rw` / `ro` / `deny` path policies, support custom `/dev/*` devices, and share a single `registerTool()` host bridge.

## Agent Harnesses & Integrations

Nanocell ships first-party adapters for popular AI agent frameworks and harnesses:

- **Vercel AI SDK & `bash-tool` ([`@nanocell/ai-sdk`](./harnesses/ai-sdk))** — Drop-in local, containerless upgrade to `just-bash` (981/981 `just-bash` conformance + 90+ Rust WASI CLI tools, QuickJS/Monty L1, SQLite CoW snapshots, and optional L3 Linux). Supports both **`bash-tool`** (AI SDK v6 & v7) and **`@ai-sdk/tool-bash` / `@ai-sdk/harness`** (AI SDK v7 `Experimental_SandboxSession` / `HarnessV1NetworkSandboxSession`):
  ```ts
  // With `bash-tool` (AI SDK v6 & v7)
  import { createBashTool } from 'bash-tool';
  import { createBashToolSandbox } from '@nanocell/ai-sdk';

  await using sandbox = createBashToolSandbox({ l3: false });
  const { tools } = await createBashTool({ sandbox, files: { 'data.json': '{"items":[3,1,2]}\n' } });

  // With `@ai-sdk/tool-bash` & `@ai-sdk/harness` (AI SDK v7)
  import { createBashTool as createAiSdkBashTool } from '@ai-sdk/tool-bash';
  import { createNanocellSandboxSession } from '@nanocell/ai-sdk';

  await using session = await createNanocellSandboxSession({ l3: false });
  const bash = createAiSdkBashTool(); // pass `experimental_sandbox: session.restricted()`
  ```
- **DeepSeek Harness / DSH ([`@nanocell/dsh-nanocell`](./harnesses/dsh))** — Cordis plugin providing a consistent cross-platform Linux Bash environment (macOS, Linux, and Windows) and policy-guarded sandboxed filesystem for DeepSeek Harness, with 3-layer CoW/RO mount isolation, browse-only `/host` discovery, interactive session host-access grants, and live plugin hot-swap (built on [`@nanocell/harness-runtime`](./harnesses/runtime)).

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
  // Pre-seed initial files into the sandbox VFS (privileged bootstrap; works for ro paths)
  files: {
    'ro/config.json': '{"env":"prod"}\n',
  },
});

// Register one host tool callable from L1, L2, and L3
cell.registerTool('sign', (req) => ({ exitCode: 0, stdout: `SIG:${req.args.join('-')}\n` }));

// L1 (QuickJS-NG TS, ~0.12ms): compute and write to /work/data.json
await cell.execJs(`
  const sig = await tools.call('sign', ['v1']);
  fs.writeFile('/work/data.json', JSON.stringify({ sig: sig.stdout.trim(), items: [3, 1, 2] }));
`);

// L2 (Brush + Rust CLI toolbox): stays fast on L2 without booting Linux
const l2 = await cell.exec(`jq -r '.items[]' /work/data.json | sort -n`);

// L3 (unkernel Wasm-Linux): auto-routed for Linux kernel workloads
const l3 = await cell.exec(`tar -czf /work/out.tar.gz -C /work data.json && uname -s`);

// Policy-aware filesystem facade (`cell.fs.privileged.*` or `{ privileged: true }` bypasses PolicyVfs)
const config = cell.fs.readTextFile('ro/config.json');
```

## Quickstart (CLI)

The CLI operates on a persistent sandbox (stored in `~/.nanocell/sandboxes/<name>/`) with just **5 commands**: `exec`, `mount`, `unmount`, `pull`, and `swap`.

```bash
# Execute Bash + Rust CLI toolbox (L2), TypeScript/JS (L1), Python (L1), or Wasm-Linux (L3)
nanocell exec 'printf "b\na\nb\n" | sort | uniq -c; node -p "6*7"; python3 -c "print(6*7)"'
nanocell exec --tier l1 'const x: number = 21 * 2; console.log(x); return x;'
nanocell exec --tier py 'sum(x * x for x in range(5))'
nanocell exec --tier l3 'uname -a'
nanocell exec --no-l3 'echo "minimal L1+L2 deployment"'

# Explicitly mount host directories (CoW by default, or --ro) & manage mounts
nanocell mount ./my-repo /work
nanocell mount ./docs /mnt/docs --ro
nanocell mount                           # list active mounts
nanocell unmount /mnt/docs

# Edit safely in CoW isolation, inspect diffs, extract files, or commit back to host
nanocell exec 'sed -i "s/foo/bar/g" /work/README.md && echo done > /work/out.txt'
nanocell pull /work/out.txt ./out.txt    # copy file or directory out of sandbox
nanocell pull --diff                     # preview staged CoW changes
nanocell pull --commit                   # apply staged CoW changes to host

# Pipe host stdin/stdout directly into and out of the sandbox (or run a host script file via -f)
cat data.json | nanocell exec 'jq -r .items[]' | sort
cat data.json | nanocell exec -f transform.ts
cat script.sh | nanocell exec            # pipe script via stdin (or `nanocell exec -`)
nanocell pull /work/out.txt - | tr a-z A-Z

# Switch sandboxes or wipe & start fresh so state never accumulates
nanocell swap task-2                     # switch active sandbox
nanocell swap --fresh                    # wipe & recreate current sandbox
```

## Benchmarks

Measured locally via `pnpm bench` on Apple M5 (`darwin-arm64`, Node.js v24.15.0, warm AOT cache).

### Execution Speed

| Workload | Tier | Avg | p50 | p95 | Notes |
| --- | --- | ---: | ---: | ---: | --- |
| TypeScript compute (`QuickJS-NG` + `Oxc`) | L1 | **0.12 ms** | 0.11 ms | 0.17 ms | Native Oxc type stripping + in-process eval |
| Python 3 compute (`Monty`) | L1 | **0.04 ms** | 0.03 ms | 0.06 ms | In-process Rust Python micro-VM (zero child procs) |
| `echo hello` (`Brush`) | L2 | **0.14 ms** | 0.14 ms | 0.18 ms | Wasmtime 51 via N-API v3 |
| 4-stage pipeline (`cat \| sort \| uniq -c \| awk`) | L2 | **0.51 ms** | 0.50 ms | 0.56 ms | Pure-Rust WASI 0.3 components |
| `jq` + `rg` search pipeline | L2 | **0.91 ms** | 0.90 ms | 0.98 ms | 50-item JSON filter + regex match |
| 2 MiB stdin → `wc -c` | L2 | **2.70 ms** | — | — | Zero-copy pinned `Buffer` (~741 MiB/s) |
| Native SQLite VFS (`500 × 1 KiB` files) | VFS | **10.25 ms** | — | — | Read `6.90 ms` · Snapshot `0.74 ms` · Rollback `2.10 ms` |
| `uname -s` (`unkernel` Wasm-Linux, default Debian userland) | L3 | **3.24 ms** | 2.14 ms | — | Lazy cold boot `226.7 ms` from the cached image (only if L3 invoked); `NANOCELL_L3_DISTRO=busybox` benchmarks the minimal base shell instead |

### Memory Footprint

Measured in isolated Node.js processes (`Physical Footprint` = private dirty RAM via `vmmap`; `RSS` also includes clean, OS-evictable read-only `.cwasm`/`.node` `mmap` pages):

| Configuration | Physical Footprint | Total RSS | V8 Heap Used | Notes |
| --- | ---: | ---: | ---: | --- |
| Node.js baseline | 13.4 MiB | 46.8 MiB | 4.7 MiB | Empty Node.js process |
| L2 Shell only (after 50 pipelines) | **26.3 MiB** | 89.2 MiB | 7.3 MiB | Only **+12.9 MiB** private RAM over empty Node |
| L1 + L2 (`QuickJS-NG` + `Oxc` + `Monty` + `Brush`) | **26.5 MiB** | 93.6 MiB | 7.4 MiB | Full minimal deployment (`--no-l3`), **+0.2 MiB** over L2 |
| Full L1 + L2 + L3 (`unkernel` 256 MiB guest, Debian userland) | **210.6 MiB** | 254.0 MiB | 13.4 MiB | Only allocated after first L3 command |

### Conformance & Test Suites

Continuously verified in CI against external GNU Bash 5 reference suites and Nanocell's own Rust + TypeScript test suites:

#### Shell Conformance (GNU Bash 5 Reference Suites)

| Corpus | Passed / Total | Pass Rate | 100% Suites | Runtime |
| --- | ---: | ---: | ---: | ---: |
| [`vercel-labs/just-bash`](https://github.com/vercel-labs/just-bash) | **981 / 981** | **100.0%** | 57 / 57 | 0.54 s |
| [`oils-for-unix/oils/spec`](https://github.com/oils-for-unix/oils) (29 Bash 5 specs, `$TMP`/`$SH` harness env) | **677 / 735** | **92.1%** | 8 / 29 | 0.77 s |

#### Nanocell Unit, Fuzzing & End-to-End Suites

| Suite | Layer | Passed | Coverage |
| --- | --- | ---: | --- |
| `nanocell-vfs` (Rust) | VFS & Policy | **27 / 27** | POSIX contracts, SQLite CAS/snapshots, CoW overlay, Windows filename guards, `/host` diff exclusion, 500-step differential fuzzer, `/dev/*` & Rust–TS `.db` interop |
| `nanocell-engine` (Rust) | L2 Wasmtime 51 | **9 / 9** | 90+ WASI 0.3 toolbox commands, multi-stage pipes, `coproc`, process substitution, `xargs`/`gzip`, `SIGPIPE`, epoch timeout & atomic rollback, in-WASI `monty` |
| `@nanocell/vfs` & `@nanocell/wasi-host` | TS VFS & Host | **45 / 45** | TS VFS contracts, 500-step differential fuzzer, Windows `/host/mnt/<drive>` mapping, WASI handle state machine, policy guard, devices & clocks |
| `@nanocell/runtime-quickjs` & `runtime-monty` | L1 In-Process | **12 / 12** | Native QuickJS-NG + Oxc TS/JS and Monty Python 3, VFS/tool bridge, memory & CPU limits, atomic rollback |
| `@nanocell/runtime-brush` & `runtime-wasm-os` | L2 & L3 Runtimes | **20 / 20** | L2 Bash + RIIR pipelines, adversarial isolation & corpus tests, L3 lazy `unkernel` Wasm-Linux 9p mount & timeout rollback |
| `@nanocell/core` | SDK, N-API & CLI | **42 / 43** (1 skipped) | L1/L2/L3 auto-routing & fallback, zero-copy N-API v3 & `AbortSignal`, persistent 5-command CLI & host pipes, dynamic mounts, aliases & scoped policy views |
| `@nanocell/harness-runtime` & `dsh-nanocell` | Agent Harnesses | **25 / 25** | 3-layer mount layout, browse-only `/host` (`list` policy), session host-access grants & DSH integration |
| `@nanocell/ai-sdk` | Vercel AI SDK | **7 / 7** | `bash-tool` `Sandbox` (AI SDK v6/v7) & `@ai-sdk/tool-bash` / `@ai-sdk/harness` `SandboxSession` (v7), streaming `spawn`, `PolicyVfs`, CoW snapshots |
| `@nanocell/agent-e2e` | Agent Simulation E2E | **4 / 4** (3 offline + 1 L3 run, `NANOCELL_E2E_L3=1`) | One cell, 15 steps: L1 Monty reasoning → L2 `rg`/review → L3 `uv run pytest` repair loop (2 iterations), `curl` a page, `git` commit |

Reproduce speed, memory & test numbers on your own hardware:

```bash
pnpm build && pnpm bench
pnpm test && cargo test --release --workspace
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
  - [QuickJS-NG](https://quickjs-ng.github.io/quickjs/) ([rquickjs](https://github.com/DelSkayn/rquickjs)), [Oxc](https://oxc.rs/), & [Pydantic Monty](https://github.com/pydantic/monty) — native in-process JS/TS and Python sandboxes.
  - [SQLite](https://www.sqlite.org/) & [unkernel](https://github.com/pithings/unkernel) — transactional VFS backing store and optional Wasm-Linux L3 runtime.
- *See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for the complete list of bundled components, upstream licenses, and copyright notices.*
