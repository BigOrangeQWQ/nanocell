# AGENTS.md

Guidance for AI coding agents and contributors working in the `nanocell` repository.

## Project Overview

Nanocell is a local-first, containerless sandbox for AI agents built on a tiered execution model over a single transactional SQLite POSIX virtual filesystem:

- **L1 (In-Process)**: TypeScript/JavaScript via QuickJS (`@nanocell/runtime-quickjs`) and Python 3 via Pydantic Monty (`@nanocell/runtime-monty`), with memory limits, CPU preemption, and automatic fallback to L3 when unsupported imports/features are used.
- **L2 (Native WASI 0.3)**: Forked Brush Bash 5 shell + pure-Rust WASI 0.3 CLI components (`coreutils`, `rg`, `sed`, `awk`, `diffutils`, `jaq`, `find`, `tar`, `strings`, `monty`, plus engine-native `xargs` and `gzip`/`gunzip`/`zcat`) executed on Wasmtime 51 via N-API v3 (`crates/nanocell-engine`, `crates/nanocell-napi`, `@nanocell/native`, `@nanocell/runtime-brush`).
- **L3 (Optional Wasm-Linux)**: Lazy on-demand Linux fallback powered by `unkernel` (`@nanocell/runtime-wasm-os`, optional peer dependency, Node.js 24+ with JSPI). Defaults to a cached Debian slim userland (real `curl`/`apt`) with host networking on and a persistent data disk under `~/.cache/nanocell/l3/`; a preinstalled `git` shim apt-installs git on first use. Pass `l3: { distro: 'alpine' | 'busybox' }` (or `NANOCELL_L3_DISTRO`) for the ~4 MiB Alpine image or unkernel's bundled base shell, `l3: { network: false }` to keep the guest offline, and `l3: { persist: false }` for an ephemeral root overlay.
- **VFS & Policy Layer**: Transactional SQLite VFS with CAS deduplication, snapshots/rollback, CoW/RO host directory overlays, virtual `/dev/*` devices, and uniform `PolicyVfs` (`rw` / `ro` / `deny`) shared across Rust (`crates/nanocell-vfs`) and TypeScript (`@nanocell/vfs`, `@nanocell/wasi-host`).

## Repository Layout

- `crates/nanocell-vfs` — Rust SQLite/Memory/Overlay/Mount/Policy VFS & DevFS.
- `crates/nanocell-engine` — Wasmtime 51 WASI 0.3 engine, AOT cache, process pipes, epoch preemption, and native async builtins (`xargs`, `gzip`/`gunzip`/`zcat`).
- `crates/nanocell-napi` — N-API v3 bindings exposed as `@nanocell/native`.
- `packages/native` — JS wrapper & platform optionalDependencies (`packages/native/npm/*`).
- `packages/vfs`, `packages/wasi-host` — TS VFS, policy guard, audit log, and host command bus.
- `packages/runtime-quickjs`, `packages/runtime-monty`, `packages/runtime-brush`, `packages/runtime-wasm-os` — Tier runtimes.
- `packages/core` — Unified `@nanocell/core` SDK (`createNanocell`), L1/L2/L3 router, and persistent-sandbox `nanocell` CLI.
- `scripts/` — Version synchronization (`set-version.mjs`), benchmarks (`bench.mjs`), and conformance helpers.

## Build, Test & Release Commands

Requires **Node.js 22.18+** (Node.js 24+ for L3 tests), **pnpm 10+**, and **Rust stable** (Rust nightly + `wasm32-wasip3` only when rebuilding `.wasm` components).

```bash
# Install & build
pnpm install
pnpm --filter @nanocell/native build:native   # Rebuild Rust N-API addon after editing crates/*
pnpm build                     # Build all workspace TS packages
pnpm typecheck                 # Typecheck all workspace packages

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
- **Native / WASI changes**: Whenever editing `crates/*`, rebuild the local native addon (`pnpm --filter @nanocell/native build:native`) before running `pnpm test`.
- **Cold-AOT test stability**: Tests that enforce tight `timeoutMs` limits on Wasmtime L2 executions should warm up `brush.wasm` / `coreutils.wasm` first (or use generous vitest `testTimeout`) so parallel CI runners do not flake during cold Cranelift compilation.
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
