# Single-Profile Release Build and Distribution Architecture

Status: accepted

Previously, release workflows built every native target twice (`release` with `opt-level = 3` and `release-min` with `opt-level = "z"`), packaged two sets of WASI `.wasm` archives, dumped raw `.node` files onto GitHub Releases alongside npm platform packages, and assembled a separate `@nanocell/lite-core` + `@nanocell/native-min-*` npm track with hand-written `.d.ts` definitions. We consolidate onto a single canonical release profile optimized for peak performance at minimal binary footprint, retire `@nanocell/lite-core` and `-min` duplicates, use tier-number-free artifact names (`nanocell-toolbox`), and standardize on two first-class channels: lockstep npm packages and a lean GitHub Release bundle for non-Node FFI/WASI consumers.

## Considered Options

- **Single canonical profile (`opt-level = 3`, Fat LTO, `strip = "symbols"`, `panic = "unwind"`) + `wasm-opt -Os` WASI components**: Delivers maximum runtime throughput with cross-crate dead-code elimination while halving CI Rust build cost, preserving C-ABI `catch_unwind` panic safety, and ensuring local dev, CI, npm `@nanocell/toolbox`, and GitHub Release `nanocell-toolbox` ship byte-identical `.wasm` binaries.
- **Maintain dual `release` / `release-min` and `@nanocell/lite-core` tracks**: Doubles native matrix build time and artifact count while maintaining diverging `.d.ts` surfaces even though `@nanocell/runtime-wasm-os` is already an optional peer dependency.
- **Set `panic = "abort"` for smaller Rust binaries**: Rejected because `nanocell-ffi` relies on `std::panic::catch_unwind` at every `extern "C"` boundary to prevent host process aborts across C/C#/Go/Python callers.

## Consequences

- `[profile.release]` uses `opt-level = 3`, `lto = true`, `codegen-units = 1`, and `strip = "symbols"` (with default `panic = "unwind"`); `[profile.release-min]`, `@nanocell/lite-core`, and `@nanocell/native-min-*` are removed.
- Every release publishes all non-private workspace npm packages in lockstep (including `@nanocell/toolbox`, `@nanocell/toolbox-office`, and `@nanocell/toolbox-typst` with stamped `sha256` digests in `nanocell-toolbox.toml`) and attaches a 10-file GitHub Release matrix (4 platform FFI archives containing `include/nanocell_ffi.h` and `docs/ffi-abi-v3*.md`, 1 Windows PDB symbols archive, 1 standalone `nanocell_ffi.h`, 3 platform-independent `nanocell-toolbox` assets covering all 15 base `.wasm` components, and `SHA256SUMS.txt`).
- Prebuilt `.wasm` binaries (`packages/toolbox*/wasm/*.wasm`) are not committed to Git. `.github/workflows/toolbox.yml` detects changed WASI sources, incrementally rebuilds only affected components in consolidated jobs (using `.github/actions/setup-wasi-toolchain`), and publishes immutable `toolbox-v<x>.<y>.<z>` GitHub Pre-releases (`x.y` synced with Nanocell on minor bumps via `pnpm version:set`, while `z` auto-increments independently per WASI rebuild). Local contributors (`pnpm toolbox:fetch`), `ci.yml`, and `release.yml` (which locks a single immutable snapshot during `prepare`) automatically resolve the highest `toolbox-v<x>.<y>.<z>` for the active `x.y` track (falling back to the latest available `toolbox-v*` release if a newly bumped `x.y` track has not been published yet).
