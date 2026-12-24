# Core/OS Two-Layer Sandbox Model and C-ABI v3

Status: accepted (FFI Core-only ABI v3 scope superseded by [ADR 0006](./0006-rust-os-sandbox-and-ffi-v4.md); Core/OS two-layer naming model retained)

Nanocell originally described its execution architecture with three numbered tiers (`L1` in-process QuickJS/Monty, `L2` WASI 0.3 Brush/toolbox, `L3` optional OS/Wasm-Linux fallback). Because the in-process script runtimes and the WASI 0.3 shell/toolbox now share a single pure-Rust execution core with direct in-process interpreter bridges, numbered tier names have become misleading and create severe ambiguity if renumbered. We retire all `L1`/`L2`/`L3` identifiers across Rust, C-ABI, N-API, TypeScript SDK, CLI, harnesses, and documentation in favor of a semantic two-layer model (**Core Sandbox** `core` and **OS Sandbox** `os`), rename execution target fields from `tier` to `runtime` (`auto | ts | js | py | bash | os`), and bump `NANOCELL_FFI_ABI_VERSION` from `2` to `3`.

## Considered Options

- **Semantic two-layer naming (`core` / `os`) + `runtime` field + FFI ABI v3**: Eliminates numbered tiers permanently, aligns execution selection across Rust/FFI/TS/CLI onto language/runtime identifiers, and uses an ABI version bump so foreign language bindings detect contract changes deterministically.
- **Renumber to two numbered tiers (`L1` = Core, `L2` = OS Sandbox)**: Reverses the meaning of `L2` from WASI Bash to OS/Linux VM, creating high risk of silent misconfiguration across existing mental models and documentation.
- **Keep `L1`/`L2`/`L3` in public APIs with deprecation aliases**: Carries legacy naming debt into the unreleased `v0.3.0` baseline without providing value to new adopters.

## Consequences

- `nanocell-ffi` bumps `NANOCELL_FFI_ABI_VERSION` to `3`, drops `"l3Available"` from `nanocell_ffi_capabilities_json()`, renames `"tiers"` to `"runtimes"`, replaces `tier` with `runtime` in execution/audit JSON payloads, and removes `ExecTier::L3` while preserving all 66 C function signatures.
- TypeScript SDK and CLI rename `l3` / `L3*` options and types to `os` / `OsSandbox*`, rename the native Seatbelt/bubblewrap implementation class from `OsSandboxRuntime` to `NativeOsSandboxRuntime` to avoid colliding with the outer **OS Sandbox** abstraction, and rename `--tier` / `--no-l3` / `--l3-backend` to `--runtime` / `--no-os` / `--os-backend`.
- Virtual `/usr/bin/<cmd>` stubs advertise `# runtime: core`, `# runtime: os`, or `# runtime: core, os`.
