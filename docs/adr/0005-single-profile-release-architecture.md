# Single-Profile Release Build and Distribution Architecture

Status: accepted

Previously, release workflows built every native target twice (`release` with `opt-level = 3` and `release-min` with `opt-level = "z"`), packaged two sets of WASI `.wasm` archives, dumped raw `.node` files onto GitHub Releases alongside npm platform packages, and assembled a separate `@nanocell/lite-core` + `@nanocell/native-min-*` npm track with hand-written `.d.ts` definitions. We consolidate onto a single canonical release profile optimized for peak performance at minimal binary footprint, retire `@nanocell/lite-core` and `-min` duplicates, use tier-number-free artifact names (`nanocell-toolbox`), and standardize on two first-class channels: lockstep npm packages and a lean GitHub Release bundle for non-Node FFI/WASI consumers.

## Considered Options

- **Single canonical profile (`opt-level = 3`, Fat LTO, `strip = "symbols"`, `panic = "unwind"`) + `wasm-opt -Os` WASI components**: Delivers maximum runtime throughput with cross-crate dead-code elimination while halving CI Rust build cost, preserving C-ABI `catch_unwind` panic safety, and ensuring local dev, CI, npm `@nanocell/toolbox`, and GitHub Release `nanocell-toolbox` ship byte-identical `.wasm` binaries.
- **Maintain dual `release` / `release-min` and `@nanocell/lite-core` tracks**: Doubles native matrix build time and artifact count while maintaining diverging `.d.ts` surfaces even though `@nanocell/runtime-wasm-os` is already an optional peer dependency.
- **Set `panic = "abort"` for smaller Rust binaries**: Rejected because `nanocell-ffi` relies on `std::panic::catch_unwind` at every `extern "C"` boundary to prevent host process aborts across C/C#/Go/Python callers.

## Consequences

- `[profile.release]` uses `opt-level = 3`, `lto = true`, `codegen-units = 1`, and `strip = "symbols"` (with default `panic = "unwind"`); `[profile.release-min]`, `@nanocell/lite-core`, and `@nanocell/native-min-*` are removed.
- Every release publishes all 13 non-private workspace npm packages in lockstep and attaches a 10-file GitHub Release matrix (4 platform FFI archives containing `include/nanocell_ffi.h` and `docs/ffi-abi-v3*.md`, 1 Windows PDB symbols archive, 1 standalone `nanocell_ffi.h`, 3 platform-independent `nanocell-toolbox` assets covering all 14 `.wasm` components, and `SHA256SUMS.txt`).
- All 4 native build matrix jobs run both C11 FFI smoke tests and lightweight Node.js N-API smoke tests before publishing; `toolbox.yml` handles source rebuilds and `wasm-opt -Os` optimization of WASI components without creating separate GitHub Releases.
