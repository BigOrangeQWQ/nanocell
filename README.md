# nanocell

**A lightweight, containerless sandbox for AI agents — sub-millisecond shell, in-process JS/TS & Python, and transactional SQLite VFS with zero Docker or VM overhead.**

> Inspired by [Cloudflare Computer](https://github.com/cloudflare/computer), Nanocell brings a similar tiered, zero-Docker agent execution model to local Node.js environments.

## Architecture

Nanocell executes agent workloads across **two tiers** over a single transactional SQLite filesystem, sharing uniform path & network policies, tool buses, and audit logs:

![Nanocell Architecture](./assets/architecture.jpg)

- **L1 — Local Runtime (In-Process & WASI 0.3)**: Runs a forked [Brush](https://github.com/reubeno/brush) Bash 5 shell and 90+ pure-Rust WASI 0.3 CLI tools (`coreutils`, `rg`/`grep`, `sed`, `awk`, `jq`, `find`, `tar`, `curl`, `wget`, `xh`, `git`, plus direct in-process `node`/`python3`) on [Wasmtime](https://github.com/bytecodealliance/wasmtime) with Cranelift AOT caching — sub-millisecond pipelines with zero Docker or VM boot.
- **PTC & WIT Components (Built into L1)**: Runs Programmatic Tool Calling in-process via [QuickJS-NG](https://quickjs-ng.github.io/quickjs/) + [Oxc](https://oxc.rs/) (TS/JS) and [Monty](https://github.com/pydantic/monty) (Python 3), with built-in stdlib, policy-guarded HTTP (`fetch`/`axios`/`requests`), and progressive tool discovery (`ptc.*`). Invokes MCP/host tools as well as typed **WASI 0.3 WIT components** (such as [`@nanocell/toolbox-office`](https://github.com/nanocell-labs/wasi-toolbox/tree/main/packages/toolbox-office) for PDF/Office) directly over the shared VFS.
- **L2 — Optional OS Fallback**: Lazily escalates Linux-specific workloads to [unkernel](https://github.com/pithings/unkernel) (Wasm-Linux with cached Debian/Alpine/BusyBox images via `@nanocell/runtime-wasm-os`) or a **Native OS Sandbox** (macOS Seatbelt / Linux `bwrap`), sharing the same workspace and network policy. Omit it for a pure zero-VM L1 deployment.
- **Transactional SQLite POSIX VFS & Security Layer**: Embedded [SQLite](https://www.sqlite.org/) POSIX filesystem with CAS deduplication, instant snapshots/rollback, Copy-on-Write host mounts, ephemeral `/tmp`, virtual `/dev/*`, uniform `rw`/`ro`/`deny` path rules, and domain/CIDR network policies — accessible from Node.js (`@nanocell/core`), the CLI, and a cross-language [C-ABI v4 FFI](./docs/ffi-abi-v4.md) library.

## Agent Harnesses & Integrations

First-party adapters and plugins for popular AI agent frameworks live in dedicated companion repositories under `nanocell-labs`:

- **Vercel AI SDK & `bash-tool` ([`@nanocell/ai-sdk`](https://github.com/nanocell-labs/nanocell-integrations/tree/main/packages/ai-sdk))** — Drop-in local, containerless upgrade to `just-bash` (981/981 `just-bash` conformance + 90+ Rust WASI CLI tools, in-process QuickJS/Monty PTC, SQLite CoW snapshots, and optional Linux fallback). Supports both **`bash-tool`** (AI SDK v6 & v7) and **`@ai-sdk/tool-bash` / `@ai-sdk/harness`** (AI SDK v7 `Experimental_SandboxSession` / `HarnessV1NetworkSandboxSession`):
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
- **DeepSeek Harness / DSH ([`@nanocell/dsh-nanocell`](https://github.com/nanocell-labs/dsh-nanocell))** — Cordis plugin providing a consistent cross-platform Linux Bash environment (macOS, Linux, and Windows) and policy-guarded sandboxed filesystem for DeepSeek Harness, with 3-layer CoW/RO mount isolation, default read-only skill mounts (`~/.agents`, `~/.dsh/skills`, `~/.dsh/preset-skills`), browse-only `/host` discovery, interactive host-access grants, and live plugin hot-swap (built on [`@nanocell/harness-runtime`](https://github.com/nanocell-labs/nanocell-integrations/tree/main/packages/harness-runtime)). Its `ptcRuntime` executes PTC programs in the in-process QuickJS runtime under `PolicyVfs` with namespaced `PtcToolBus` bindings, read-only `~/nanocell/tools/*.d.ts` stubs, and built-in `fetch`/`axios`. On Node.js 24+, its optional dependency installs `@nanocell/runtime-wasm-os` (`unkernel`) automatically.

## Quickstart (SDK)

```bash
pnpm add @nanocell/core
# Optional: PDF & Office WASI 0.3 toolbox / Wasm-Linux OS fallback (Node.js 24+)
pnpm add @nanocell/toolbox-office @nanocell/runtime-wasm-os
```

```ts
import { createNanocell } from '@nanocell/core';

await using cell = createNanocell({
  policy: {
    rules: [
      { prefix: '/work/secrets', access: 'deny' },
      { prefix: '/work/ro', access: 'ro' },
    ],
  },
})
  // Pre-seed initial files into the sandbox VFS (privileged bootstrap; works for ro paths)
  .seedFiles({
    'ro/config.json': '{"env":"prod"}\n',
  })
  // Mount universal ~/.agents/skills (and any harness-specific ~/... skills) read-only
  .skills('~/.agents/skills');

// 1. Register structured PTC tools (also supports `cell.ptc.registerMcp()` & `registerJson()`)
cell.ptc.register({
  name: 'sign',
  description: 'Sign a payload tag',
  parameters: {
    type: 'object',
    properties: { tag: { type: 'string' } },
    required: ['tag'],
  },
  execute: ({ tag }: { tag: string }) => ({ sig: `SIG:${tag}` }),
});

// 2. PTC in TypeScript (QuickJS-NG + Oxc, ~0.6 ms): call ptc.* tools & write VFS
await cell.execJs(`
  import ptc from 'ptc';
  const { sig } = (await ptc.sign({ tag: 'v1' })).data;
  fs.writeFile('/work/data.json', JSON.stringify({ sig, items: [3, 1, 2] }));
`);

// 3. PTC in Python 3 (Monty, ~0.1 ms): same ptc.* tools & shared VFS
const py = await cell.execPy("import ptc\n(await ptc.sign(tag='py'))['data']['sig']");

// 4. Shell & WASI 0.3 CLI (Brush + 90+ Rust tools, sub-ms, zero VM boot)
const sh = await cell.exec(`jq -r '.items[]' /work/data.json | sort -n`);

// 5. Policy-aware VFS facade (`cell.fs.privileged.*` or `{ privileged: true }` bypasses policy)
const config = cell.fs.readTextFile('ro/config.json');
```

Add pluggable WASI 0.3 toolboxes via `cell.load(...)` (or load any custom `wasm32-wasip3` component with `cell.registerWasip3File()`):

```ts
import { office } from '@nanocell/toolbox-office';

cell.load(office({ preset: 'docs' })); // adds pdf, pdftotext, xlsx, docx, pptx, office2md, pdftoppm
const md = await cell.exec('office2md /work/report.pdf');
const rows = await cell.exec('xlsx read /work/sales.xlsx --format jsonl | jq -c "select(.Qty > 5)"');
```

## Quickstart (CLI)

The CLI operates on a persistent sandbox (following the XDG Base Directory Specification: sandboxes in `~/.local/share/nanocell/sandboxes/<name>/`, active state in `~/.local/state/nanocell/active-sandbox`, config in `~/.config/nanocell/config.toml`, caches in `~/.cache/nanocell/`) with just **5 commands**: `exec`, `mount`, `unmount`, `pull`, and `swap`.

```bash
# Execute Bash + Rust WASI CLI, in-process TypeScript/JS or Python, or optional OS fallback
nanocell exec 'printf "b\na\nb\n" | sort | uniq -c; node -p "6*7"; python3 -c "print(6*7)"'
nanocell exec --tier l1 'const x: number = 21 * 2; console.log(x); return x;'
nanocell exec --tier py 'sum(x * x for x in range(5))'
nanocell exec --no-l3 'echo "zero-VM local execution"'
nanocell exec --tier l3 --l3-backend auto 'uname -a'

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

Measured locally via `pnpm bench` on Apple M5 (`darwin-arm64`, Node.js v24.24.0, warm AOT cache).

### Speed & Memory

| Tier | Workload | Latency (Avg / p95) | Private RAM (RSS) | Notes |
| --- | --- | ---: | ---: | --- |
| **L1 (PTC)** | TypeScript (`QuickJS-NG` + `Oxc`) | **0.64 ms** / 0.87 ms | **28.6 MiB** *(97.3 MiB)* | Full L1 runtime (`--no-l3`, **+0.4 MiB** over shell-only); native Oxc type stripping |
| **L1 (PTC)** | Python 3 (`Monty`) | **0.09 ms** / 0.12 ms | — | In-process Rust Python micro-VM (zero child procs; shares L1 footprint) |
| **L1 (Shell)** | `echo hello` (`Brush`) | **0.26 ms** / 0.38 ms | **28.2 MiB** *(92.0 MiB)* | Shell-only after 50 pipelines (**+14.5 MiB** over `13.7 MiB` Node baseline) |
| **L1 (Shell)** | 4-stage pipeline (`cat \| sort \| uniq -c \| awk`) | **1.28 ms** / 1.57 ms | — | Pure-Rust WASI 0.3 components |
| **L1 (Shell)** | `jq` + `rg` search pipeline | **1.98 ms** / 2.11 ms | — | 50-item JSON filter + regex match |
| **L1 (Shell)** | 2 MiB stdin → `wc -c` | **4.38 ms** | — | Zero-copy pinned `Buffer` (~457 MiB/s) |
| **VFS** | Native SQLite VFS (`500 × 1 KiB` files) | **15.79 ms** | — | Read `11.16 ms` · Snapshot `1.51 ms` · Rollback `3.11 ms` |
| **L2 (Fallback)** | `uname -s` (`unkernel` Debian userland) | **7.98 ms** *(p50 5.49)* | **216.6 MiB** *(263.7 MiB)* | With L2 booted; lazy cold boot `369.1 ms` (only allocated if escalated) |

> Memory measured in isolated Node.js processes (`Private RAM` = private dirty RAM via `vmmap` Physical Footprint; `RSS` also includes clean, OS-evictable read-only `.cwasm`/`.node` `mmap` pages). Empty Node.js baseline: `13.7 MiB` private RAM (`48.1 MiB` RSS, `4.9 MiB` V8 heap); V8 heap used: `7.3 MiB` (L1 shell), `7.4 MiB` (full L1), `13.6 MiB` (with L2 256 MiB guest). Set `NANOCELL_L3_DISTRO=busybox` to benchmark the minimal base shell instead.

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
Requires **Node.js 22.18+** (Node.js 24+ for optional Wasm-Linux `@nanocell/runtime-wasm-os`) and **pnpm 10+**.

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
  - [SQLite](https://www.sqlite.org/) & [unkernel](https://github.com/pithings/unkernel) — transactional VFS backing store and optional Wasm-Linux fallback runtime.
- *See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for the complete list of bundled components, upstream licenses, and copyright notices.*
