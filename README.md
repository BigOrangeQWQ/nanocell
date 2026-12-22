# nanocell

**A lightweight, local-first, containerless sandbox for AI Agents — sub-millisecond shell pipelines, in-process JS/TS & Python execution, and optional on-demand Linux over a single transactional SQLite filesystem.**

> Inspired by [Cloudflare Computer](https://github.com/cloudflare/computer), Nanocell brings a similar zero-Docker agent execution model to local Node.js and native FFI environments.

## Architecture

Nanocell executes agent workloads across a **two-layer model** (**Core Sandbox** + optional **OS Sandbox**), sharing the exact same virtual filesystem, path-level security policy, virtual devices, and host tool bus:

![Nanocell Architecture](./assets/architecture.jpg)

- **Core Sandbox (`core`) — Unified Pure-Rust In-Process Sandbox**:
  - **In-process JS/TS & Python**: Runs TypeScript/JavaScript natively via [QuickJS-NG](https://quickjs-ng.github.io/quickjs/) (`rquickjs`) + [Oxc](https://oxc.rs/) type stripping (`runtime: 'ts' | 'js'`) and Python 3 via [Monty](https://github.com/pydantic/monty) (`runtime: 'py'`), with hard memory limits, CPU preemption, binary-safe PTC, and a read-only `/usr/lib/nanocell` stdlib.
  - **Native WASI 0.3 Bash 5 & Rust Toolbox**: Runs a forked [Brush](https://github.com/reubeno/brush) Bash 5 shell and pure-Rust WASI 0.3 CLI components (90+ commands: `uutils/coreutils`, `ripgrep`/`grep`, `sed`, `awk`, `diffutils`, `jaq`/`jq`, `find`, `tar`, `strings`, `curl`, `wget`, `xh`, `git`, plus engine-native `xargs`/`gzip`/`gunzip`/`zcat` and direct Rust shell-to-interpreter bridges for `python3`/`node`/`js`/`ts`/`tsx`) on **[Wasmtime](https://github.com/bytecodealliance/wasmtime)** via zero-copy N-API bindings (`@nanocell/native`) or standalone C-ABI v3 FFI (`nanocell_ffi.{dll,so,dylib}`) with Cranelift AOT caching and epoch preemption (`runtime: 'bash'`).
- **OS Sandbox (`os`) — Optional Wasm-Linux / Native OS Fallback**: Powered by [unkernel](https://github.com/pithings/unkernel) (`@nanocell/runtime-wasm-os`, optional peer dependency). Boots a real Linux kernel in WebAssembly lazily only when a command requires Linux (or escalates on `exit 127` / unsupported interpreter or tool features), mounting the same VFS at `/work` over 9p. The default userland is **Debian slim** (downloaded once, ~74 MiB, then cached), so `curl`, `wget`, `apt`, `bash`, `vim-tiny`, `htop` and friends work out of the box. Guest networking is **on by default** over the host's sockets (`os: { network: false }` for an offline guest), and a preinstalled `git` shim installs git through the image's own `apt` on first use — changes persist across boots through unkernel's data disk (`os: { persist: false }` to keep every boot ephemeral). Use `os: { distro: 'alpine' | 'busybox' }` for a ~4 MiB Alpine image or unkernel's bundled base shell, `os: { distro: '<path-or-url>' }` for a custom erofs/ext4 image, and `NANOCELL_OS_DISTRO` to override the default per process. Set `os: { backend: 'native' }` (or `--os-backend native`) to use the host OS sandbox through `NativeOsSandboxRuntime` — macOS Seatbelt (`sandbox-exec`) or Linux bubblewrap (`bwrap`) — with optional `os.native` driver/path settings; `backend: 'auto'` prefers native when available and falls back to `wasm-os`. The default remains `backend: 'wasm-os'` for Debian compatibility. Omit the package or pass `os: false` / `--no-os` for a Core Sandbox only deployment with zero Linux VM overhead.
- **Transactional SQLite VFS & Security Layer**: Embedded [SQLite](https://www.sqlite.org/) POSIX filesystem with content-addressed (CAS) deduplication, instant snapshots and rollback (`--atomic`), storage quotas, and Copy-on-Write host directory overlays so host files stay untouched until committed. Both layers enforce uniform `rw` / `ro` / `list` / `deny` path policies, support custom `/dev/*` devices, and share a single `registerTool()` host bridge.

## Agent Harnesses & Integrations

Nanocell ships first-party adapters for popular AI agent frameworks and harnesses:

- **Vercel AI SDK & `bash-tool` ([`@nanocell/ai-sdk`](./harnesses/ai-sdk))** — Drop-in local, containerless upgrade to `just-bash` (981/981 `just-bash` conformance + 90+ Rust WASI CLI tools, QuickJS/Monty, SQLite CoW snapshots, and optional OS Sandbox). Supports both **`bash-tool`** (AI SDK v6 & v7) and **`@ai-sdk/tool-bash` / `@ai-sdk/harness`** (AI SDK v7 `Experimental_SandboxSession` / `HarnessV1NetworkSandboxSession`):
  ```ts
  // With `bash-tool` (AI SDK v6 & v7)
  import { createBashTool } from 'bash-tool';
  import { createBashToolSandbox } from '@nanocell/ai-sdk';

  await using sandbox = createBashToolSandbox({ os: false });
  const { tools } = await createBashTool({ sandbox, files: { 'data.json': '{"items":[3,1,2]}\n' } });

  // With `@ai-sdk/tool-bash` & `@ai-sdk/harness` (AI SDK v7)
  import { createBashTool as createAiSdkBashTool } from '@ai-sdk/tool-bash';
  import { createNanocellSandboxSession } from '@nanocell/ai-sdk';

  await using session = await createNanocellSandboxSession({ os: false });
  const bash = createAiSdkBashTool(); // pass `experimental_sandbox: session.restricted()`
  ```
- **DeepSeek Harness / DSH ([`@nanocell/dsh-nanocell`](./harnesses/dsh))** — Cordis plugin providing a consistent cross-platform Linux Bash environment (macOS, Linux, and Windows) and policy-guarded sandboxed filesystem for DeepSeek Harness, with 3-layer CoW/RO mount isolation, browse-only `/host` discovery, interactive session host-access grants, and live plugin hot-swap (built on [`@nanocell/harness-runtime`](./harnesses/runtime)). Its `ptcRuntime` is Nanocell-backed: PTC programs execute in the in-process Core Sandbox QuickJS runtime under the session's `PolicyVfs`, with `tools` bindings bridged over `PtcToolBus`. On Node.js 24+, its optional dependency automatically installs the Wasm-Linux OS Sandbox runtime (`@nanocell/runtime-wasm-os` / `unkernel`). See [`DEVELOPMENT.md`](./harnesses/dsh/DEVELOPMENT.md) for the local hot-reload loop.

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

// Register a structured PTC tool (for QuickJS/Monty) and a Shell CLI tool (for Bash/OS)
cell.ptc.register({
  name: 'sign',
  description: 'Sign a payload tag',
  parameters: { type: 'object', properties: { tag: { type: 'string' } }, required: ['tag'] },
  execute: ({ tag }: { tag: string }) => ({ sig: `SIG:${tag}` }),
});
cell.registerTool('sign-cli', (req) => ({ exitCode: 0, stdout: `SIG:${req.args.join('-')}\n` }));

// Core Sandbox QuickJS TS (~0.12ms): compute and write to /work/data.json
await cell.execJs(`
  const sig = await ptc.sign({ tag: 'v1' });
  fs.writeFile('/work/data.json', JSON.stringify({ sig: sig.data.sig, items: [3, 1, 2] }));
`);

// Core Sandbox Brush + Rust CLI toolbox: stays fast in-process without booting Linux
const bashRes = await cell.exec(`jq -r '.items[]' /work/data.json | sort -n`);

// OS Sandbox (unkernel Wasm-Linux): auto-routed for Linux kernel workloads
const osRes = await cell.exec(`uname -s && sign-cli os`);

// Policy-aware filesystem facade (`cell.fs.privileged.*` or `{ privileged: true }` bypasses PolicyVfs)
const config = cell.fs.readTextFile('ro/config.json');
```

## Quickstart (CLI)

The CLI operates on a persistent sandbox (stored in `~/.nanocell/sandboxes/<name>/`) with just **5 commands**: `exec`, `mount`, `unmount`, `pull`, and `swap`.

```bash
# Execute Core Sandbox (Bash + Rust CLI toolbox, TypeScript/JS, Python) or OS Sandbox (Wasm-Linux / native)
nanocell exec 'printf "b\na\nb\n" | sort | uniq -c; node -p "6*7"; python3 -c "print(6*7)"'
nanocell exec --runtime ts 'const x: number = 21 * 2; console.log(x); return x;'
nanocell exec --runtime py 'sum(x * x for x in range(5))'
nanocell exec --runtime os 'uname -a'
nanocell exec --no-os 'echo "Core Sandbox only deployment"'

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

## Native C-ABI FFI v3 & Distribution

Non-Node hosts (C#, C/C++, Go, Python) consume the standalone C-ABI v3 dynamic library (`nanocell_ffi.{dll,so,dylib}`) and platform-independent WASI 0.3 toolbox from GitHub Releases:

- **Contract & header**: [`crates/nanocell-ffi/include/nanocell_ffi.h`](./crates/nanocell-ffi/include/nanocell_ffi.h), [`docs/ffi-abi-v3.md`](./docs/ffi-abi-v3.md) ([简体中文](./docs/ffi-abi-v3.zh-CN.md))
- **Prebuilt platform FFI SDKs**: `linux-x64-gnu` (glibc 2.28), `linux-arm64-gnu` (glibc 2.28), `darwin-arm64`, `win32-x64-msvc` (plus standalone `nanocell_ffi.h`, optional Windows `.pdb` symbols, and `nanocell-toolbox-<ver>.{tar.gz,zip}`)

## Benchmarks

Measured locally via `pnpm bench` on Apple M5 (`darwin-arm64`, Node.js v24.15.0, warm AOT cache).

### Execution Speed

| Workload | Layer / Runtime | Avg | p50 | p95 | Notes |
| --- | --- | ---: | ---: | ---: | --- |
| TypeScript compute (`QuickJS-NG` + `Oxc`) | Core (`ts`) | **0.12 ms** | 0.11 ms | 0.17 ms | Native Oxc type stripping + in-process eval |
| Python 3 compute (`Monty`) | Core (`py`) | **0.04 ms** | 0.03 ms | 0.06 ms | In-process Rust Python micro-VM (zero child procs) |
| `echo hello` (`Brush`) | Core (`bash`) | **0.14 ms** | 0.14 ms | 0.18 ms | Wasmtime 51 via N-API v3 |
| 4-stage pipeline (`cat \| sort \| uniq -c \| awk`) | Core (`bash`) | **0.51 ms** | 0.50 ms | 0.56 ms | Pure-Rust WASI 0.3 components |
| `jq` + `rg` search pipeline | Core (`bash`) | **0.91 ms** | 0.90 ms | 0.98 ms | 50-item JSON filter + regex match |
| 2 MiB stdin → `wc -c` | Core (`bash`) | **2.70 ms** | — | — | Zero-copy pinned `Buffer` (~741 MiB/s) |
| Native SQLite VFS (`500 × 1 KiB` files) | VFS | **10.25 ms** | — | — | Read `6.90 ms` · Snapshot `0.74 ms` · Rollback `2.10 ms` |
| `uname -s` (`unkernel` Wasm-Linux, default Debian userland) | OS (`os`) | **3.24 ms** | 2.14 ms | — | Lazy cold boot `226.7 ms` from cached image (only if OS Sandbox invoked); `NANOCELL_OS_DISTRO=busybox` benchmarks the base shell |

### Memory Footprint

Measured in isolated Node.js processes (`Physical Footprint` = private dirty RAM via `vmmap`; `RSS` also includes clean, OS-evictable read-only `.cwasm`/`.node` `mmap` pages):

| Configuration | Physical Footprint | Total RSS | V8 Heap Used | Notes |
| --- | ---: | ---: | ---: | --- |
| Node.js baseline | 13.4 MiB | 46.8 MiB | 4.7 MiB | Empty Node.js process |
| Core Sandbox Bash only (after 50 pipelines) | **26.3 MiB** | 89.2 MiB | 7.3 MiB | Only **+12.9 MiB** private RAM over empty Node |
| Core Sandbox Full (`QuickJS-NG` + `Oxc` + `Monty` + `Brush`) | **26.5 MiB** | 93.6 MiB | 7.4 MiB | Core Sandbox only (`--no-os`), **+0.2 MiB** over Bash only |
| Core + OS Sandbox (`unkernel` 256 MiB guest, Debian userland) | **210.6 MiB** | 254.0 MiB | 13.4 MiB | Only allocated after first OS Sandbox command |

### Conformance & Test Suites

Continuously verified in CI against external GNU Bash 5 reference suites and Nanocell's own Rust + TypeScript test suites:

#### Shell Conformance (GNU Bash 5 Reference Suites)

| Corpus | Passed / Total | Pass Rate | 100% Suites | Runtime |
| --- | ---: | ---: | ---: | ---: |
| [`vercel-labs/just-bash`](https://github.com/vercel-labs/just-bash) | **981 / 981** | **100.0%** | 57 / 57 | 0.54 s |
| [`oils-for-unix/oils/spec`](https://github.com/oils-for-unix/oils) (29 Bash 5 specs, `$TMP`/`$SH` harness env) | **677 / 735** | **92.1%** | 8 / 29 | 0.77 s |

Reproduce speed, memory & test numbers on your own hardware:

```bash
pnpm build && pnpm bench
pnpm test && cargo test --release --workspace
```

## Development
Requires **Node.js 22.18+** (Node.js 24+ for optional OS Sandbox `@nanocell/runtime-wasm-os`) and **pnpm 10+**.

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
  - [SQLite](https://www.sqlite.org/) & [unkernel](https://github.com/pithings/unkernel) — transactional VFS backing store and optional Wasm-Linux OS Sandbox runtime.
- *See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for the complete list of bundled components, upstream licenses, and copyright notices.*
