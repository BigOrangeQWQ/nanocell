# AGENTS.md

Guidance for AI coding agents and contributors working in the `nanocell` repository.

## Project Overview

Nanocell is a local-first, containerless sandbox for AI agents built on a tiered execution model over a single transactional SQLite POSIX virtual filesystem:

- **L1 (In-Process)**: TypeScript/JavaScript via QuickJS-NG + Oxc and Python 3 via Pydantic Monty (embedded in `crates/nanocell-core`, exposed via `@nanocell/native` and `@nanocell/core`), with memory limits, CPU preemption, and automatic fallback to L3 when unsupported imports/features are used.
- **L2 (Native WASI 0.3)**: Forked Brush Bash 5 shell + pure-Rust WASI 0.3 CLI components (`coreutils`, `rg`, `sed`, `awk`, `diffutils`, `jaq`, `find`, `tar`, `strings`, `curl`, `wget`, `xh`, `git`, plus engine-native builtins and direct Rust L2→L1 bridges for `python3`/`python` & `node`/`qjs`/`js`/`ts`/`tsx`) shipped in `@nanocell/toolbox` (`packages/toolbox/wasm/`, guest Rust crates under `wasi/`) and executed on Wasmtime 51 via N-API v3 (`crates/nanocell-engine`, `crates/nanocell-core`, `crates/nanocell-napi`, `@nanocell/native`) or the standalone C-ABI FFI library (`crates/nanocell-core`, `crates/nanocell-ffi`).
- **L3 (Optional Wasm-Linux / Native OS Fallback)**: Lazy on-demand Linux fallback powered by `unkernel` (`@nanocell/runtime-wasm-os`, optional peer dependency, Node.js 24+ with JSPI). Defaults to a cached Debian slim userland (real `curl`/`apt`) with host networking on and a persistent data disk under `~/.cache/nanocell/l3/`; a preinstalled `git` shim apt-installs git on first use. Pass `l3: { distro: 'alpine' | 'busybox' }` (or `NANOCELL_L3_DISTRO`) for the ~4 MiB Alpine image or unkernel's bundled base shell, `l3: { network: false }` to keep the guest offline, and `l3: { persist: false }` for an ephemeral root overlay. `l3: { backend: 'native' }` selects `OsSandboxRuntime` instead (macOS Seatbelt, Linux bwrap), `backend: 'auto'` prefers it when available, and the default stays `'wasm-os'`; see `packages/core/src/l3-loader.ts`.
- **VFS & Policy Layer**: Transactional SQLite VFS with CAS deduplication, snapshots/rollback, CoW/RO host directory overlays, virtual `/dev/*` devices, and uniform `PolicyVfs` (`rw` / `ro` / `deny`) shared across Rust (`crates/nanocell-vfs`) and TypeScript (`@nanocell/vfs`, `@nanocell/wasi-host`).

## Repository Layout

- `crates/nanocell-vfs` — Rust SQLite/Memory/Overlay/Mount/Policy VFS & DevFS.
- `crates/nanocell-engine` — Wasmtime 51 WASI 0.3 engine, AOT cache, process pipes, epoch preemption, and native async builtins (`xargs`, `gzip`/`gunzip`/`zcat`, etc.).
- `crates/nanocell-core` — Pure-Rust sandbox orchestrator (L1 QuickJS/Monty + L2 Wasmtime, binary-safe PTC, staged external tools, network policy).
- `crates/nanocell-ffi` — Panic-safe C-ABI dynamic library (`nanocell_ffi.{dll,so,dylib}`) and header (`include/nanocell_ffi.h`) for non-Node hosts (C#, C/C++, Go, Python).
- `crates/nanocell-napi` — N-API v3 bindings exposed as `@nanocell/native`.
- `crates/nanocell-curl` — Lightweight curl-compatible HTTP client (host test binary + `wasm32-wasip3` `curl.wasm`).
- `wasi/` — Standalone WASI 0.3 (`wasm32-wasip3`) guest Rust crates (`brush`, `find`, `git`, `jaq`, `strings`, `tar`).
- `packages/native` — JS wrapper & platform optionalDependencies (`packages/native/npm/*`).
- `packages/toolbox` — Base WASI 0.3 `.wasm` sandbox tools (`packages/toolbox/wasm/*.wasm`, composable with future WASI tool packs).
- `packages/vfs`, `packages/wasi-host` — TS VFS, policy guard, audit log, and host command bus.
- `packages/runtime-wasm-os` — Optional L3 Wasm-Linux (`unkernel`, Node.js 24+ JSPI) peer dependency.
- `packages/core` — Unified `@nanocell/core` SDK (`createNanocell`, `QuickJsRuntime`, `MontyRuntime`, `BrushRuntime`, `OsSandboxRuntime`, `DockerRuntime`), L1/L2/L3 router, and persistent-sandbox `nanocell` CLI.
- `scripts/` — FFI SDK packaging (`build-ffi.mjs`), C-ABI verification & smoke tests (`verify-ffi-header.mjs`, `test-ffi-smoke.mjs`), L2 WASI toolbox build/packaging (`build-l2-wasm.mjs`, `package-toolbox.mjs`), release checksums (`generate-checksums.mjs`), version sync (`set-version.mjs`), and benchmarks (`bench.mjs`).

## Build, Test & Release Commands

Requires **Node.js 22.18+** (Node.js 24+ for L3 tests), **pnpm 10+**, and **Rust stable** (Rust nightly + `wasm32-wasip3` only when rebuilding `.wasm` components).

```bash
# Install & build
pnpm install
pnpm --filter @nanocell/native build:native   # Rebuild Rust N-API addon after editing crates/*
pnpm build                     # Build all workspace TS packages
pnpm typecheck                 # Typecheck all workspace packages

# Cross-language C-ABI FFI SDK & L2 toolbox bundles
pnpm verify:ffi                # Verify crates/nanocell-ffi exports match include/nanocell_ffi.h
pnpm verify:toolbox            # Verify all 14 L2 .wasm components match TS and Rust registries
pnpm build:ffi                 # Build and archive nanocell-ffi SDK bundle into dist/ffi/
pnpm package:toolbox           # Package platform-independent L2 .wasm toolbox into dist/toolbox/
pnpm test:ffi:smoke            # Compile and run crates/nanocell-ffi/tests/c_smoke.c against dist/ bundles

# Tests
pnpm test                      # Run all Vitest suites across packages/*
cargo test --release --workspace   # Run Rust VFS & engine tests (requires @nanocell/vfs built)

# Local CLI & benchmarks
pnpm nanocell -- --help        # Run local CLI build
pnpm bench                     # Run execution speed & memory benchmarks

# Versioning
pnpm version:set <semver>      # Sync all package.json files and CLI VERSION constant
```

## Engineering Conventions

- **Public SDK style**: Keep `@nanocell/core` organized under Style 1 namespaces (`cell.exec*`, `cell.fs.*` + `cell.fs.privileged.*`, `cell.seedFiles`, `cell.atomic`, `cell.snapshot`/`rollback`/`diff`, `cell.mount`/`unmount`/`listMounts`/`requestMount`). Always enforce `PolicyVfs` by default on `cell.fs.*` and require explicit `{ privileged: true }` or `cell.fs.privileged.*` to bypass policy.
- **CLI minimalism**: Keep the CLI focused on the 5 persistent-sandbox commands (`exec`, `mount`, `unmount`, `pull`, `swap`), supporting host `stdin`/`stdout` pipes and `exec -f/--file`.
- **Native / WASI changes**: Whenever editing `crates/*`, rebuild the local native addon (`pnpm --filter @nanocell/native build:native`) before running `pnpm test`. When editing `crates/nanocell-ffi`, keep `include/nanocell_ffi.h` in sync and run `pnpm verify:ffi` + `pnpm test:ffi:smoke`.
- **Rust CLI argument parsing (`lexopt`)**: All native Rust builtins in `crates/nanocell-engine` (and new Rust CLI tools) MUST parse flags and positional arguments with `lexopt` (`lexopt::Parser::from_args(...)` and shared helpers `lexopt_next_str` / `lexopt_val_str` in `crates/nanocell-engine/src/builtins.rs`) instead of ad-hoc hand-rolled `while i < args.len()` / `for a in args` loops. When a tool requires non-POSIX single-dash long flags (e.g. `sqlite3 -json`, `xxd -ps`) or negative numeric/duration operands (e.g. `dadd 2026-01-01 -5d`), normalize those tokens cleanly before passing them to `lexopt::Parser::from_args(...)`.
- **Reuse upstream tools & crates**: For WASI 0.3 `.wasm` tools and native Rust builtins, reuse upstream Rust binaries/projects whenever possible and prefer battle-tested crates (e.g. `diffy`, `bigdecimal`, `jiff`, `encoding_rs`, `rusqlite`, `lexopt`) over hand-rolling large parsers, diff engines, or big-number arithmetic.
- **Cold-AOT test stability**: Tests that enforce tight `timeoutMs` limits on Wasmtime L2 executions should warm up `brush.wasm` / `coreutils.wasm` first (or use generous vitest `testTimeout`) so parallel CI runners do not flake during cold Cranelift compilation.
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
