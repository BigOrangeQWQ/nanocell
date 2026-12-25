# AGENTS.md

Guidance for AI coding agents and contributors working in the `nanocell` repository.

## Project Overview

Nanocell is a local-first, containerless sandbox for AI agents built on a **two-layer execution model** (**Core Sandbox** + optional **OS Sandbox**) over a single transactional SQLite POSIX virtual filesystem:

- **Core Sandbox (`core`)**: Unified pure-Rust in-process sandbox (`crates/nanocell-core`, `crates/nanocell-engine`, exposed via `@nanocell/native`, `@nanocell/core`, and C-ABI v4 `crates/nanocell-ffi`):
  - In-process TypeScript/JavaScript via QuickJS-NG + Oxc (`runtime: 'ts' | 'js'`) and Python 3 via Pydantic Monty (`runtime: 'py'`), with memory limits, CPU preemption, binary-safe PTC, and VFS stdlib (`/usr/lib/nanocell`).
  - Native WASI 0.3 Bash 5 shell (`Brush`) + pure-Rust WASI 0.3 CLI components (`coreutils`, `rg`, `sed`, `awk`, `diffutils`, `jaq`, `find`, `tar`, `strings`, `curl`, `wget`, `xh`, `git`, plus engine-native builtins and direct Rust shell-to-interpreter bridges for `python3`/`python` & `node`/`qjs`/`js`/`ts`/`tsx`) shipped in `@nanocell/toolbox` (`packages/toolbox/wasm/`, guest Rust crates under `wasi/`) and executed on Wasmtime 51 (`runtime: 'bash'`).
- **OS Sandbox (`os`, optional outer fallback)**: Lazy on-demand OS/Linux fallback (`runtime: 'os'`) for workloads unsupported by the Core Sandbox:
  - Default backend `'wasm-os'`: `@nanocell/runtime-wasm-os` (`unkernel`, optional peer dependency, Node.js 24+ with JSPI). Defaults to a cached Debian slim userland (`curl`/`apt`) with host networking on and a persistent data disk under `~/.cache/nanocell/os/`; a preinstalled `git` shim apt-installs git on first use. Pass `os: { distro: 'alpine' | 'busybox' }` (or `NANOCELL_OS_DISTRO`), `os: { network: false }`, or `os: { persist: false }` to customize.
  - Native backend `'native'`: `NativeOsSandboxRuntime` (macOS Seatbelt `sandbox-exec`, Linux `bwrap`), or `'auto'` to prefer native when available; see `packages/core/src/os-sandbox-loader.ts`. Also exports `DockerRuntime` for explicit container sidecars.
- **VFS & Policy Layer**: Transactional SQLite VFS with CAS deduplication, snapshots/rollback, CoW/RO host directory overlays, virtual `/dev/*` devices, and uniform `PolicyVfs` (`rw` / `ro` / `list` / `deny`) shared across Rust (`crates/nanocell-vfs`) and TypeScript (`@nanocell/vfs`, `@nanocell/wasi-host`).

## Repository Layout

- `crates/nanocell-vfs` — Rust SQLite/Memory/Overlay/Mount/Policy VFS & DevFS.
- `crates/nanocell-engine` — Wasmtime 51 WASI 0.3 engine, AOT cache, process pipes, epoch preemption, and native async builtins (`xargs`, `gzip`/`gunzip`/`zcat`, `grep`, etc.).
- `crates/nanocell-os` — Pure-Rust OS Sandbox backends (`wasm-os` portable Wasm-Linux `unkernel` on Wasmtime 51 with Cranelift JIT enabled by default; `native` Linux `bwrap` and macOS `seatbelt`).
- `crates/nanocell-core` — Pure-Rust Core Sandbox + OS Sandbox orchestrator (QuickJS/Monty + Wasmtime Bash/WASI + `nanocell-os`, binary-safe PTC, staged external tools, network policy).
- `crates/nanocell-ffi` — Panic-safe C-ABI v4 dynamic library (`nanocell_ffi.{dll,so,dylib}`) and header (`include/nanocell_ffi.h`) for non-Node hosts (C#, C/C++, Go, Python).
- `crates/nanocell-napi` — N-API v3 bindings exposed as `@nanocell/native`.
- `crates/nanocell-curl` — Lightweight curl/wget-compatible HTTP client (`curl.wasm`, `wget.wasm`).
- `crates/nanocell-xh` — Lightweight xh-compatible HTTP client (`xh.wasm`).
- `wasi/` — Standalone WASI 0.3 (`wasm32-wasip3`) guest Rust crates (`brush`, `find`, `git`, `jaq`, `strings`, `tar`).
- `packages/native` — JS wrapper & platform optionalDependencies (`packages/native/npm/*`).
- `packages/toolbox` — Base WASI 0.3 `.wasm` sandbox tools (`packages/toolbox/wasm/*.wasm`, built by CI into versioned `toolbox-v<ver>` pre-releases and fetched via `pnpm toolbox:fetch`).
- `packages/vfs`, `packages/wasi-host` — TS VFS, policy guard, audit log, and host command bus.
- `packages/runtime-wasm-os` — Optional OS Sandbox Wasm-Linux (`unkernel`, Node.js 24+ JSPI) peer dependency.
- `packages/core` — Unified `@nanocell/core` SDK (`createNanocell`, `QuickJsRuntime`, `MontyRuntime`, `BrushRuntime`, `NativeOsSandboxRuntime`, `DockerRuntime`), Core/OS router, and persistent-sandbox `nanocell` CLI.
- `e2e/` — Private simulated-agent end-to-end test suite (`@nanocell/agent-e2e`). First-party framework adapters and plugins now live in dedicated repositories (`nanocell-labs/dsh-nanocell` for `@nanocell/dsh-nanocell` and `nanocell-labs/nanocell-integrations` for `@nanocell/harness-runtime` and `@nanocell/ai-sdk`).
- `scripts/` — FFI SDK packaging (`build-ffi.mjs`), C-ABI verification & smoke tests (`verify-ffi-header.mjs`, `test-ffi-smoke.mjs`, `test-napi-smoke.mjs`), WASI toolbox build/optimization/packaging (`build-toolbox-wasm.mjs`, `build-upstream-toolbox-wasm.mjs`, `optimize-toolbox-wasm.mjs`, `package-toolbox.mjs`), release checksums (`generate-checksums.mjs`), version sync (`set-version.mjs`), and benchmarks (`bench.mjs`).

## Build, Test & Release Commands

Requires **Node.js 22.18+** (Node.js 24+ for Wasm-Linux OS Sandbox tests), **pnpm 10+**, and **Rust stable** (Rust nightly + `wasm32-wasip3` + Binaryen `wasm-opt` only when rebuilding `.wasm` components).

```bash
# Install & build
pnpm install
pnpm toolbox:fetch             # Download prebuilt WASI 0.3 .wasm toolboxes from `toolbox-v<ver>` release
pnpm --filter @nanocell/native build:native   # Rebuild Rust N-API addon after editing crates/*
pnpm build                     # Build all workspace TS packages
pnpm typecheck                 # Typecheck all workspace packages

# Cross-language C-ABI v4 FFI SDK & WASI toolbox bundles
pnpm verify:ffi                # Verify crates/nanocell-ffi exports match include/nanocell_ffi.h
pnpm verify:toolbox            # Verify all 15 base WASI .wasm components match Rust registries
pnpm verify:toolbox:all        # Verify base, office, and typst WASI .wasm components
pnpm verify:changelog          # Verify CHANGELOG.md release notes format
pnpm build:ffi                 # Build and archive nanocell-ffi SDK bundle into dist/ffi/
pnpm package:toolbox           # Package platform-independent WASI toolbox into dist/toolbox/
pnpm test:ffi:smoke            # Compile and run crates/nanocell-ffi/tests/c_smoke.c against dist/ bundles
pnpm test:napi:smoke           # Run zero-pnpm N-API smoke test against freshly built .node binary

# Tests
pnpm test                      # Run all Vitest suites across packages/* and e2e/*
cargo test --release --workspace   # Run Rust VFS & engine tests (requires @nanocell/vfs built)

# Local CLI & benchmarks
pnpm nanocell -- --help        # Run local CLI build
pnpm bench                     # Run execution speed & memory benchmarks

# Versioning
pnpm version:set <semver>      # Sync all package.json files, Cargo.toml workspace version, CLI VERSION, and wasi/* on x.y changes
pnpm version:wasi [patch|<ver>|--list|--check]  # Inspect or bump standalone wasi/*/Cargo.toml patch versions independently
```

## Engineering Conventions

- **Domain terminology**: Use **Core Sandbox** (`core`) and **OS Sandbox** (`os`) consistently across code, tests, CLI, FFI, and docs (see `GLOSSARY.md` and `docs/adr/0004-core-os-sandbox-model-and-ffi-v3.md`). Do not reintroduce retired `L1`/`L2`/`L3` or `tier` naming.
- **Public SDK style**: Keep `@nanocell/core` organized under Style 1 namespaces (`cell.exec*`, `cell.fs.*` + `cell.fs.privileged.*`, `cell.ptc.*`, `cell.plugins.*`, `cell.os.*`, `cell.seedFiles`, `cell.skills`, `cell.load`, `cell.atomic`, `cell.snapshot`/`rollback`/`diff`, `cell.mount`/`unmount`/`listMounts`/`requestMount`). Always enforce `PolicyVfs` by default on `cell.fs.*` and require explicit `{ privileged: true }` or `cell.fs.privileged.*` to bypass policy.
- **CLI minimalism**: Keep the CLI focused on the 5 persistent-sandbox commands (`exec`, `mount`, `unmount`, `pull`, `swap`), supporting host `stdin`/`stdout` pipes, `exec -f/--file`, `-c/--config`, `--runtime`, `--no-os`, and `--os-backend`.
- **Single-profile releases & CI-built WASI toolboxes**: Release builds use `[profile.release]` (Fat LTO + `opt-level = 3` + `strip = "symbols"`, preserving `panic = "unwind"` for FFI panic safety). Pre-optimized (`wasm-opt -Os`/`-Oz`) `.wasm` components are **not** committed to Git; `.github/workflows/toolbox.yml` builds changed WASI components incrementally and publishes immutable `toolbox-v<x>.<y>.<z>` GitHub Pre-releases (`x.y` stays synced with Nanocell via `pnpm version:set`, while `z` auto-increments independently per WASI rebuild). Local dev (`pnpm toolbox:fetch`), `ci.yml`, and `release.yml` automatically resolve the highest `toolbox-v<x>.<y>.<z>` for the current `x.y` track (see `docs/adr/0005-single-profile-release-architecture.md`).
- **Native / WASI changes**: Whenever editing `crates/*`, rebuild the local native addon (`pnpm --filter @nanocell/native build:native`) before running `pnpm test`. When editing `crates/nanocell-ffi`, keep `include/nanocell_ffi.h` and `docs/ffi-abi-v4{,.zh-CN}.md` in sync and run `pnpm verify:ffi` + `pnpm test:ffi:smoke`.
- **Rust CLI argument parsing (`lexopt`)**: All native Rust builtins in `crates/nanocell-engine` (and new Rust CLI tools) MUST parse flags and positional arguments with `lexopt` (`lexopt::Parser::from_args(...)` and shared helpers `lexopt_str` / `lexopt_val_str` in `crates/nanocell-engine/src/builtins/mod.rs`) instead of ad-hoc hand-rolled `while i < args.len()` / `for a in args` loops. When a tool requires non-POSIX single-dash long flags (e.g. `sqlite3 -json`, `xxd -ps`) or negative numeric/duration operands (e.g. `dadd 2026-01-01 -5d`), normalize those tokens cleanly before passing them to `lexopt::Parser::from_args(...)`.
- **Reuse upstream tools & crates**: For WASI 0.3 `.wasm` tools and native Rust builtins, reuse upstream Rust binaries/projects whenever possible and prefer battle-tested crates (e.g. `diffy`, `bigdecimal`, `jiff`, `encoding_rs`, `rusqlite`, `lexopt`) over hand-rolling large parsers, diff engines, or big-number arithmetic.
- **Cold-AOT test stability**: Tests that enforce tight `timeoutMs` limits on Wasmtime executions should warm up `brush.wasm` / `coreutils.wasm` first (or use generous vitest `testTimeout`) so parallel CI runners do not flake during cold Cranelift compilation.
- **Changelog**: After completing feature, fix, or behavioral changes, update both `CHANGELOG.md` (English) and `CHANGELOG_CN.md` (Simplified Chinese) under `## [Unreleased]`. Any breaking API, CLI, runtime, or FFI change MUST be explicitly documented under `### BREAKINGCHANGE:` with a `BREAKINGCHANGE:` prefix and clear migration guidance.
- **Verification**: Run `pnpm build`, `pnpm typecheck`, `pnpm test`, and (when Rust code changed) `cargo test --release --workspace` before committing.

## Commit Message Guidelines

- **Language**: All commit messages MUST be written in **English**.
- **Format**: Follow [Conventional Commits](https://www.conventionalcommits.org/):
  - `<type>: <concise imperative summary>`
  - Allowed types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`, `ci`, `build`.
  - Optional scope when helpful: e.g., `fix(engine): warm up AOT cache before timed pipe tests`.
- **Style**:
  - Use lowercase imperative mood in the subject line (e.g., `fix: avoid cold-AOT timeout in pipe test`, not `Fixed ...`).
  - Keep the subject line concise (under 72 characters) with no trailing period.
  - Keep commits focused and logically split rather than bundling unrelated changes.
