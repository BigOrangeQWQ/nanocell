# Changelog

[English](./CHANGELOG.md) | [简体中文](./CHANGELOG_CN.md)

All notable changes to this project will be documented in this file.

## [Unreleased]

### BREAKINGCHANGE:

- **BREAKINGCHANGE: Unify two-layer sandbox terminology (`Core Sandbox` / `OS Sandbox`) and retire legacy `L1` / `L2` / `L3` and `tier` naming across the repository**:
  - **Two-layer model**: In-process JS/TS (`QuickJS-NG` + `Oxc`), Python 3 (`Monty`), and Wasmtime WASI 0.3 Bash/CLI components are unified under **Core Sandbox (`core`)**; the optional Linux / native OS fallback is unified under **OS Sandbox (`os`)** (see `GLOSSARY.md` and `docs/adr/0004-core-os-sandbox-model-and-ffi-v3.md`).
  - **TypeScript SDK (`@nanocell/core`) migration**:
    - `createNanocell({ l3 })` → `createNanocell({ os })`; `cell.l3Available` → `cell.osAvailable`; `cell.l3Booted` → `cell.osBooted`; `cell.getL3()` → `cell.getOsSandbox()`; `cell.l1` / `cell.l2` → `cell.js` / `cell.bash`.
    - `cell.exec(code, { tier, fallbackToL3 })` → `cell.exec(code, { runtime, fallbackToOs })` (`runtime`: `'auto' | 'ts' | 'js' | 'py' | 'bash' | 'os'`); result `res.tier` → `res.runtime`.
    - Router & loader exports: `selectShellTier` → `selectShellRuntime`, `L3UnavailableError` → `OsSandboxUnavailableError`, `loadL3Runtime` / `resolveL3Backend` / `isL3PackageAvailable` / `isL3RuntimeInstance` → `loadOsSandboxRuntime` / `resolveOsSandboxBackend` / `isOsSandboxPackageAvailable` / `isOsSandboxRuntimeInstance`, `OsSandboxRuntime` → `NativeOsSandboxRuntime` (`NativeOsSandboxRuntimeOptions`); inline directives `#!l2` / `#!l3` → `#!core` / `#!os`.
    - Virtual `/usr/bin/<cmd>` stub header updated from `# tier: ...` to `# runtime: core` / `# runtime: os` / `# runtime: core, os`; read-only `git.wasm` escalation prefix updated to `nanocell-git: unsupported in read-only mode (requires OS Sandbox):`.
  - **CLI (`nanocell`), `config.toml`, and environment variables**:
    - `--tier <auto|l1|py|l2|l3>` → `--runtime <auto|ts|js|py|bash|os>`; `--no-l3` → `--no-os`; `--l3-backend` → `--os-backend`.
    - `config.toml` / `nanocell.toml` unified onto `runtime` and `[os]` (replacing `tier` and `[l3]`).
    - `NANOCELL_NO_L3` → `NANOCELL_NO_OS`; `NANOCELL_L3_DISTRO` → `NANOCELL_OS_DISTRO`; `@nanocell/runtime-wasm-os` cache prefix `~/.cache/nanocell/l3/` → `~/.cache/nanocell/os/`.
  - **Rust / N-API exports**: `nanocell_core::ExecTier` → `ExecRuntime` (`Auto | Ts | Js | Py | Bash`); `nanocell_engine::L2_NATIVE_BUILTIN_COMMANDS` / `L2_WASM_TOOLBOX_COMMANDS` → `NATIVE_BUILTIN_COMMANDS` / `WASM_TOOLBOX_COMMANDS`; `@nanocell/native` `getL2ToolboxMetadata()` → `getToolboxMetadata()`.

- **BREAKINGCHANGE: Upgrade `crates/nanocell-ffi` C-ABI to v3 (`NANOCELL_FFI_ABI_VERSION = 3`, 66 unchanged export signatures; see `docs/ffi-abi-v3.md`)**:
  - `nanocell_ffi_abi_version()` bumped from `2` to `3`.
  - `nanocell_ffi_capabilities_json()` removes `"l3Available"` and renames `"tiers"` to `"runtimes"` (`["ts", "js", "py", "bash"]`).
  - `SessionExecRequest`, `NanocellExecOutput.meta_json`, and `SessionAuditEvent` rename `"tier"` to `"runtime"`; `SessionExecRequest` enforces `#[serde(deny_unknown_fields)]` (rejecting legacy `"tier"` and invalid runtime values with `NANOCELL_ERR_INVALID_ARG`, while accepting `"runtime": null` as `"auto"`).
  - FFI release archives (`nanocell-ffi-<ver>-<platform>.{tar.gz,zip}`) bundle `include/nanocell_ffi.h` and bilingual `docs/ffi-abi-v3{,.zh-CN}.md`, alongside a standalone top-level `nanocell_ffi.h` release asset.

- **BREAKINGCHANGE: Single-profile release architecture, CI-built versioned WASI toolboxes & converged release artifact matrix (see `docs/adr/0005-single-profile-release-architecture.md`)**:
  - Standardized `[profile.release]` on `opt-level = 3`, Fat LTO (`lto = true`), `codegen-units = 1`, and `strip = "symbols"` (preserving `panic = "unwind"` for FFI panic safety), retiring `[profile.release-min]`, `--minify`, and `@nanocell/lite-core` / `@nanocell/native-min-*`; all bundled `.wasm` components are optimized with Binaryen `wasm-opt`.
  - Stopped tracking prebuilt `.wasm` binaries (`packages/toolbox*/wasm/*.wasm`) in Git: `.github/workflows/toolbox.yml` now performs path-filtered incremental WASI builds in consolidated jobs (via `.github/actions/setup-wasi-toolchain`) and publishes immutable `toolbox-v<x>.<y>.<z>` GitHub Pre-releases (`x.y` synced with Nanocell on minor bumps via `pnpm version:set`, while `z` auto-increments independently per WASI rebuild). Contributors fetch the highest matching `toolbox-v<x>.<y>.<z>` via `pnpm toolbox:fetch` (`scripts/fetch-toolbox.mjs`, with automatic fallback if a new `x.y` track has not been published yet), `ci.yml` fetches them and reuses the Node 24 Linux N-API binary for Node 22 tests, and `release.yml` locks the resolved snapshot in `prepare`, stamps `nanocell-toolbox.toml` `sha256` digests before npm publishing, extracts bilingual `CHANGELOG.md` + `CHANGELOG_CN.md` release notes, and emits the exact 10-file GitHub Release matrix.

- **BREAKINGCHANGE: Adopt XDG Base Directory Specification for CLI config, sandbox data, state, and AOT cache**:
  - Persisted CLI sandboxes moved from `~/.nanocell/sandboxes/<name>/` to `$XDG_DATA_HOME/nanocell/sandboxes/<name>/` (default `~/.local/share/nanocell/sandboxes/<name>/`), and `active-sandbox` moved to `$XDG_STATE_HOME/nanocell/active-sandbox` (default `~/.local/state/nanocell/active-sandbox`).
  - User config lives at `$XDG_CONFIG_HOME/nanocell/config.toml` (default `~/.config/nanocell/config.toml`), and default Wasmtime AOT cache moved from `/tmp/nanocell-<uid>/aot-cache` to `$XDG_CACHE_HOME/nanocell/aot` (default `~/.cache/nanocell/aot`, alongside `~/.cache/nanocell/l3/`).
  - **Migration**: Existing CLI users can either set `NANOCELL_HOME=~/.nanocell` to retain the legacy single-directory layout, or move existing data (`mkdir -p ~/.local/share/nanocell ~/.local/state/nanocell && mv ~/.nanocell/sandboxes ~/.local/share/nanocell/ && mv ~/.nanocell/active-sandbox ~/.local/state/nanocell/`).

- **BREAKINGCHANGE: Consolidate `@nanocell/runtime-quickjs`, `@nanocell/runtime-monty`, and `@nanocell/runtime-brush` into `@nanocell/core`, and extract `@nanocell/toolbox`**:
  - `QuickJsRuntime`, `MontyRuntime`, and `BrushRuntime` are now exported directly from `@nanocell/core` (with identical class and type signatures). `getL2ToolboxMetadata()` moved to `@nanocell/native` and is re-exported by `@nanocell/core`. Update imports from the retired runtime subpackages to `@nanocell/core`.
  - Base WASI 0.3 `.wasm` assets moved from `packages/runtime-brush/wasm/` into the zero-dependency asset package `@nanocell/toolbox` (`packages/toolbox/wasm/`), enabling composable WASI tool packs. The standalone WASI 0.3 guest Rust crates (`brush`, `find`, `git`, `jaq`, `strings`, `tar`) moved to top-level `wasi/`.
  - `@nanocell/runtime-wasm-os` (optional Node.js 24+ `unkernel` L3 peer dependency) remains the only separate runtime package.

- **BREAKINGCHANGE: Decouple L1 (QuickJS / Monty) from `HostCommandBus` and remove the global `tools` binding**:
  - Shell/CLI commands registered via `cell.registerTool()` are now scoped to L2/L3 Bash (`HostCommandBus`) and are no longer exposed on a global `tools` object in L1 QuickJS / Monty.
  - Structured LLM tools moved to the dedicated `PtcToolBus` (`cell.ptc.register()`, `cell.ptc.registerJson()`, `cell.ptc.registerMcpServer()`, `createNanocell({ ptcTools })`). Inside L1, access them via `import ptc` / `import * as ptc from 'ptc'` or the global `ptc` binding (`ptc.<namespace>.<tool>(...)`, with flat `ptc.<tool>(...)` and `ptc.call(...)` supported for `preset`/`default` or unambiguous tool names).
  - L1 PTC audit events now emit `kind: 'ptc.call'` (previously shared `kind: 'tool.call'`, which now exclusively records L2/L3 CLI tool invocations).
  - Rust `nanocell-core` removed the `build_bash_ptc_bridge` export (Bash no longer bridges PTC tools).

- **BREAKINGCHANGE: Update PTC virtual type-stub layout and `ptc.list()` / `ptc.all()` behavior**:
  - `<homeDir>/nanocell/tools` (default `/root/nanocell/tools`, configurable via `homeDir`) now emits namespace-grouped stubs (`index.d.ts`, `__init__.pyi`, `<namespace>.d.ts`, `<namespace>.pyi`) instead of one file per tool.
  - `ptc.list(namespace)` returns the full `.pyi` / `.d.ts` declaration for that namespace; use `ptc.all()` for cross-namespace discovery (expands all namespaces when total tools `<= 50`, and switches to progressive disclosure above `50`).

- **BREAKINGCHANGE: Remove `cell.execBash()` and `tx.execBash()` from `@nanocell/core`**:
  - Migrate to `cell.exec(script, { tier: 'l2' })` or let `cell.exec(script)` auto-route.

- **BREAKINGCHANGE: Retire the legacy pure-JS WASI 0.3 / JCO host, `useNative: false`, and deprecated aliases**:
  - `@nanocell/wasi-host` retired the pure-JS WASI 0.3 / JCO host (removed `HandleTable`, `ManagedDescriptor`, `HostProcessTable`, `WasiBinaryRegistry`, `WasmModuleLoader`, `WasiHost.runCliComponent`, `streams`, `clocks`, `createPipeDeviceSpec`, `worker-runner`, `registerDefaultDevices`, `createDefaultDeviceRegistry`, `WasiFsError` / `WasiErrorTag` / `VFS_TO_WASI_ERROR` / `HostExitSignal`, and the `@bytecodealliance/preview3-shim` dependency). `WasiHost` is now a lightweight capability context container, and `VirtualDeviceRegistry` only registers custom `/dev/...` devices (standard `/dev/*` devices are provided natively by Rust `NativeDeviceRegistry`). `BrushRuntime.execIsolated` now takes `BrushIsolatedExecOptions`.
  - `@nanocell/core` removed `createNanocell({ useNative: false })`, `shell-shims` (`createQuickJsShellHandler` / `createMontyShellHandler`), `parseInlineShebang` / `wrapShebangScript` (moved into `nanocell-engine`), `cell.definePtcTool()` (use `cell.ptc.register()`), and the high-level `registerWasmFile()` / `registerWasmBytes()` aliases on `Nanocell` / `NativeWasmEngine` (use `registerWasip3File()` / `registerWasip3Bytes()`).
  - `@nanocell/native` removed string-concatenated `withPositionalArgs` (replaced by native Rust `args` forwarding).
  - Removed no-op compatibility shims (`registerDefaultToolbox` / `registerHostBinaries`) and duplicated static toolbox command lists (`UUTILS_COREUTILS_COMMANDS`, `L2_NATIVE_BUILTIN_COMMANDS`, `L2_WASM_TOOLBOX_COMMANDS`, `L2_DEFAULT_TOOLBOX_COMMANDS`, `DEFAULT_TOOLBOX_WASM_FILES`); use `getL2ToolboxMetadata()` instead.

- **BREAKINGCHANGE: Upgrade `crates/nanocell-ffi` C-ABI to v2 (`NANOCELL_FFI_ABI_VERSION = 2`, 66 exported symbols; see `docs/ffi-abi-v2.md`)**:
  - **Three-channel binary-safe execution output**: `nanocell_session_exec` now takes `on_output`, `output_user_data`, and `NanocellExecOutput* out_result` and returns an `int32_t` status code; raw unescaped `stdout_bytes` / `stderr_bytes` and structured `meta_json` are returned separately and released via `nanocell_exec_output_free()`.
  - **Structured errors & fine-grained status codes**: Added `NANOCELL_ERR_INVALID_ARG` (`-3`), `NANOCELL_ERR_VFS` (`-4`), `NANOCELL_ERR_POLICY` (`-5`), and `NANOCELL_ERR_NOT_SUPPORTED` (`-6`); `out_error` always returns UTF-8 JSON containing `code`/`kind`/`message`/`syscall?`/`path?`.
  - **Consolidated canonical symbols**: Removed legacy v1 callbacks without `cancel_token` (`NanocellPtcCallbackEx`/`NanocellStagedCallbackEx` merged into canonical `NanocellPtcCallback`/`NanocellStagedCallback`); unified PTC/staged management into `nanocell_session_ptc_{set_tools,remove_tools,inspect,restore_usage,set_handler}` and `nanocell_session_staged_{set_tools,set_handler}` (replacing `register_*`/`replace_*`/`generate_stubs`); added a `uint32_t flags` bitmask to all VFS exports (enforcing `PolicyVfs` by default, or bypassing with `NANOCELL_VFS_FLAG_PRIVILEGED`) and upgraded `nanocell_session_vfs_rm` to `nanocell_session_vfs_remove`; updated `nanocell_runtime_register_wasip3_{file,bytes}` to return `AotLoadStats` JSON; exposed authoritative L2 `toolbox` metadata in `nanocell_ffi_capabilities_json`.

- **BREAKINGCHANGE: Rust crate internal API signature changes (affects direct Rust crate consumers only)**:
  - `nanocell_core::PtcToolSpec` added `namespace`, `namespace_description`, `preset`, `output_schema`, and `source`; `PtcToolRequest` added `namespace` and `name` (FFI callback `meta_json` includes `namespace` and `name` while keeping C-ABI v1 binary-compatible).
  - `nanocell_core::SessionConfig` consolidated filesystem policy into `fs_policy: Option<FsPolicyConfig>`, removing the duplicated flat fields `policy_rules` and `default_access`; `nanocell_vfs::SharedMountVfs` became a type alias of the generic `SharedVfsHandle<V>`.
  - `nanocell_engine::NanocellFsState::new` added an `env: Vec<(String, String)>` parameter so `HOME` can be included as a WASI 0.3 preopen fallback root.

### Added

- **Third-Party WASI 0.3 ToolPack Manifest (`nanocell-toolbox.toml`), Functional SDK Plugins (`use` / `toolbox()` / `office()` / `typst()`), & `config.toml` CLI Startup**:
  - Added a zero-dependency TOML parser (`parseToml`), declarative ToolPack loader (`loadToolbox`, `loadToolboxManifest`, `resolveToolboxManifestPath`, `cell.loadToolbox()`), functional plugin composition (`createNanocell({ use: [...] })`, `cell.use(...)`, `toolbox(source, opts?)`, `office(opts?)`, `typst(opts?)`, `NanocellPlugin`), and config loader (`resolveNanocellConfigPath`, `parseNanocellConfigToml`, `loadNanocellConfig`, `configToNanocellOptions`, `createNanocellFromConfig`) to `@nanocell/core`, `@nanocell/toolbox-office`, and `@nanocell/toolbox-typst`.
  - Third-party and official WASI 0.3 ToolPacks publish a `nanocell-toolbox.toml` (or `.json`) manifest declaring `[[components]]`, `sha256` digests, `commands`/`aliases`, `[presets]`, and `ptc`/`capabilities` metadata; Nanocell loads them purely as WASI 0.3 Component binaries (never executing third-party host JS), verifies optional SHA-256 digests, blocks path traversal and protected core shell command overrides by default, isolates dynamically loaded components per `Nanocell` instance, and requires explicit opt-in (`use: [...]` in SDK or `enabled = true` in `config.toml`).
  - Published official `nanocell-toolbox.toml` manifests (with SHA-256 digests and `"nanocell": { "toolbox": "./nanocell-toolbox.toml" }`) in `@nanocell/toolbox-office` and `@nanocell/toolbox-typst`.
  - Added `-c`/`--config <path>` and `--no-config` to the `nanocell` CLI with config discovery priority: `--config` > `NANOCELL_CONFIG` > `./nanocell.toml` > `$XDG_CONFIG_HOME/nanocell/config.toml` (default `~/.config/nanocell/config.toml`, also honoring `NANOCELL_CONFIG_DIR`/`NANOCELL_HOME`), plus `NanocellOptions.env`, `NanocellOptions.use`, and XDG directory helpers (`getNanocellConfigDir`, `getNanocellDataDir`, `getNanocellStateDir`, `getNanocellCacheDir`).

- **Expanded `@nanocell/toolbox-office` (9 Dual-Export CLI + WIT PTC Components) & New `@nanocell/toolbox-typst` Package**:
  - Added full dual-export WIT PTC interfaces (`nanocell:office/{excel,docx,pptx,pdf,office,email,ical,chart,image}@0.1.0`) with embedded `nanocell:wit-source` docstrings across all 9 `@nanocell/toolbox-office` components, plus role-oriented presets (`docs`, `data`, `comms`, `media`, `all`) on `registerOfficeToolbox()`.
  - Extended `pdf.wasm` with `pdf watermark` (semi-transparent rotated text overlay) and `pdf stamp` (transparent PNG `/SMask` & JPEG seal/signature overlay); extended `excel.wasm` with `xlsx merge` (`--mode sheets|rows`) and `xlsx split` (`--by sheets | --by-col <col>`); extended `office.wasm` (`office2md`/`office info`) to auto-detect and convert HTML, RTF, and ODT documents.
  - Added 4 new WASI 0.3 components to `@nanocell/toolbox-office`: `email.wasm` (`.eml` MIME/RFC 2047 & Outlook `.msg` CFB parser, attachment extractor, draft creator), `ical.wasm` (`.ics` event parser, conflict detector, creator & `.vcf` contact deduplication/CSV export), `chart.wasm` (SVG `bar`/`hbar`/`line`/`pie`/`donut`/`gantt` charts from CSV/JSON), and `image.wasm` (`img` inspect/resize/crop/rotate/convert with EXIF stripping, `img2pdf`, and SVG/PNG `qr` code generation).
  - Added standalone optional package `@nanocell/toolbox-typst` (`wasi/typst` -> `typst.wasm`, dual-export CLI + `nanocell:typst/typst@0.1.0` WIT PTC) powered by pure-Rust Typst 0.15 for publication-grade PDF and SVG typesetting with bundled fonts and custom VFS `--font-path` support.

- **Built-in Encoding, SQL, Patching, Precision Math & JSON/YAML Ergonomics (`iconv`, `dos2unix`, `unix2dos`, `sqlite3`, `patch`, `bc`, `jo`, `gron`, `yq`, `tomlq`, `xq`, `jq -i`)**:
  - Added engine-native Rust builtins (`crates/nanocell-engine/src/builtins_{text_util,patch_bc,sqlite}.rs`): `iconv` (auto/explicit GBK/GB18030/UTF-16/Shift-JIS/Big5/UTF-8 conversion), `dos2unix` / `unix2dos` (CRLF & UTF-8 BOM cleanup), `sqlite3` (reusing bundled `rusqlite` over VFS `.db` or `:memory:` with `-json`/`-csv`/`-column`/`-markdown` and `.import`/`.tables`/`.schema`), `patch` (unified diff applier with `-p`/`-R`/`-i`/`--dry-run`, removed from `L3_COMMAND_PATTERNS`), `bc` (arbitrary-precision decimal calculator with `-l` mathlib), `jo` (quote-free JSON object/array constructor), and `gron` (greppable flattened JSON & `--ungron`).
  - Upgraded `jaq.wasm` (`wasi/jaq`) to multicall `jq` / `jaq` / `yq` / `tomlq` / `xq` exposing `jaq-fmts` (`json`, `yaml`, `toml`, `xml`, `csv`, `tsv`, `cbor`) via `--from`/`-p` and `--to`/`-o`, plus safe `-i` / `--in-place` file editing.

- **Universal L2 Archive Toolbox (`archive.wasm` replacing `tar.wasm`) & Upgraded Native `zip`/`unzip`**:
  - Replaced `tar.wasm` (`wasi/tar`) in `@nanocell/toolbox` with a pure-Rust WASI 0.3 multicall `archive.wasm` (`wasi/archive`) exposing `tar` (now with `-j`/bzip2, `-J`/xz, `--zstd`, `-a`, and bsdtar-style `.zip`/`.7z` extraction), `7z`/`7za` (including AES-256 encryption), `zstd`/`unzstd`/`zstdcat`, `xz`/`unxz`/`xzcat`, `bzip2`/`bunzip2`/`bzcat`, `ouch` (magic-byte auto-detect `d`/`c`/`l`/`cat`), and `unar`/`lsar`, with automatic GBK/GB18030/Shift-JIS/Big5 filename repair and Zip-Slip / decompression-quota protection.
  - Upgraded engine-native `zip` / `unzip` builtins (`crates/nanocell-engine/src/builtins_zip.rs`) with `-P` AES-256 encryption/decryption, passwordless `-l` listing of encrypted entries, and automatic GBK/Shift-JIS/Big5 filename decoding (plus explicit `-O <charset>`).
  - Removed `bzip2` and `xz` from `L3_COMMAND_PATTERNS` so they execute natively on L2 without L3 escalation.

- **Native Time-Awareness Builtins (`date`, `cal`, `dadd`, `ddiff`) & Session Timezone Propagation**:
  - Added pure-Rust `jiff`-backed engine builtins (`crates/nanocell-engine/src/builtins_time.rs`) with bundled IANA tzdb and host local timezone detection: `date` (superseding `coreutils.wasm`, supporting `TZ=` / `--tz`, GNU `-d` relative/epoch/`excel:<serial>` parsing, `-r <file>` VFS mtime, and `--json` time-context snapshots), `cal` (`-1`, `-3`, `-y`, `-m`, `-w`, `--json`), `dadd` (calendar & Mon–Fri business-day `+Nb` arithmetic), and `ddiff` (calendar/business-day/unit diffs & `--json`).
  - Added optional `timezone` configuration on `SessionConfig` (`crates/nanocell-core`) and `NanocellOptions` (`@nanocell/core`) to inject default `TZ` across L1/L2 executions (overridable per-call via `env.TZ`).

- **WASI 0.3 WIT Reflection & Native PTC Tool Bridge (`crates/nanocell-engine`, `crates/nanocell-core`, `.agents/skills/ptc-wit`)**:
  - Added `nanocell_engine::wit_ptc` (`WitPtcComponent`, `load_wit_ptc_{file,bytes}`, `invoke_wit_ptc`) to reflect exported WASI 0.3 WIT interfaces, parameters, records/variants, embedded WIT docstrings, and zero-boxing `stream<u8>` / `stream<string>` payloads directly from dual-export `.wasm` components.
  - Added `nanocell_core::ptc::wit_bridge` (`WitPtcRegistry`, `WitPtcRegisterOptions`, `wit_func_spec_to_ptc_spec`) and `NanocellSession::{register_wasip3_ptc_file, register_wasip3_ptc_bytes, unregister_wasip3_ptc_component, unregister_wasip3_ptc_namespace}` to expose WIT-exported component functions natively to L1 QuickJS & Monty `ptc.*` calls with auto-generated `~/nanocell/tools/*.{d.ts,pyi}` stubs, usage tracking, `SessionAuditEvent::PtcCall` audit events, and per-exec `PolicyVfs` / `NetworkPolicy` enforcement.
  - Added the `ptc-wit` authoring skill (`.agents/skills/ptc-wit/SKILL.md`) documenting WIT contract design and dual-export CLI + PTC component patterns.

- **Optional WASI 0.3 Office & PDF Toolbox (`@nanocell/toolbox-office`, `wasi/office`)**:
  - Added pure-Rust `wasm32-wasip3` Office & PDF components (`pdf.wasm`, `docx.wasm`, `excel.wasm`, `pptx.wasm`, `office.wasm`) with transparent `.zst`/`.bz2`/`.gz` decompression, `registerOfficeToolbox()` selective registration, and dual-export CLI + typed WIT PTC (`nanocell:office/pdf@0.1.0`) support on `pdf.wasm`.

- **Bilingual Changelog Workflow (`CHANGELOG.md` + `CHANGELOG_CN.md`)**:
  - Translated `CHANGELOG.md` to English, added `CHANGELOG_CN.md` (Simplified Chinese), updated `scripts/set-version.mjs` to promote `[Unreleased]` in both files, and updated `AGENTS.md`.

- **Pure-Rust Core & Cross-Language C-ABI FFI v2 Full Feature Parity (`crates/nanocell-core`, `crates/nanocell-ffi`, `docs/ffi-abi-v2*.md`)**:
  - **Dynamic mounts & Copy-on-Write overlays**: Added `nanocell_session_{mount,unmount,list_mounts}` and `nanocell_session_overlay_{diff,commit,discard}` across `NanocellSession` and C-ABI v2 supporting `host` (`cow`/`ro`), `memory` (with optional `excludeFromDiff` `tmpfs` semantics), `alias`, `virtualFiles`, and `virtualHostDir` mounts, including deadlock-free reentrant mounting inside PTC/Staged/Shell Command callbacks.
  - **Composite snapshots, explicit transactions, monotonic revisions & CAS GC**: Added `nanocell_session_snapshot_{create,list,rollback,diff,delete}` and `nanocell_session_vfs_{tx,rev,changes_since,gc}`.
  - **Complete 18 path-based POSIX VFS exports**: Added `write_range`, `truncate`, `exists`, `rename`, `copy`, `chmod`, `utimes`, `link` (hardlink/symlink), `readlink`, `realpath`, `seed` (UTF-8/Base64 batch seeding), and `APPEND`/`NOFOLLOW`/`DIR_ONLY`/`FILE_ONLY`/`PRIVILEGED` bitflags.
  - **Hot-swappable policy, zero-copy per-exec overrides & live audit**: Added `nanocell_session_set_fs_policy`, `SessionExecRequest.fsPolicyOverride` / `networkPolicyOverride`, `nanocell_session_set_audit_handler` (`fs.denied`, `exec.*`, `tool.call`, `ptc.call`, `mount.*`, `network.blocked`), and session-owned `VirtualDeviceRegistry` (supporting `devices.randomSeed` and `/dev/*` policy checks).
  - **Three-channel binary-safe output, live streaming & Shell Command bridge**: Added `NanocellExecOutput`, `NanocellOutputCallback` (including zero-buffer `captureOutput: false` streaming), `nanocell_session_cli_set_handler` (syncing `/usr/bin` and forwarding cancel tokens), `nanocell_session_list_commands`, and `RuntimeConfig.{epochTickMs,poolingAllocator,disabledWasm}`.
  - **Domain & header documentation**: Added `GLOSSARY.md`, architecture decision records `docs/adr/0001~0003`, bilingual C-ABI v2 contract docs `docs/ffi-abi-v2{,.zh-CN}.md`, and complete Doxygen API documentation for all macros, structs, callback typedefs, and 66 exported functions in `crates/nanocell-ffi/include/nanocell_ffi.h`.

- **Direct Rust L2 → L1 Interpreter Bridge & Retirement of `monty.wasm`**:
  - Added first-class `BinarySpec::NativeCommand` and per-exec `ExecOptions::native_commands` overrides/disables in `nanocell-engine` (fully integrated with `which`, `env`, `xargs`, shebangs, subshells, deadlines, streaming `BytePipe`, scoped `PolicyVfs`, `NetworkPolicy`, and `NetworkBlockTracker`).
  - Added `nanocell_core::shell_bridge` (`register_l1_shell_interpreters` / `build_l1_native_command_overrides`) routing `python3`/`python` directly to in-process L1 Monty and `node`/`qjs`/`js`/`ts`/`tsx` directly to in-process L1 QuickJS — zero Wasm instantiation and zero N-API round-trips — with streaming pipes, `#!` shebang stripping, common Node/TS flags (`--experimental-strip-types`, `--no-warnings`, `--input-type=...`, `-`), `AbortOnDrop` hard timeouts, atomic VFS rollback, `NetworkPolicy` enforcement, and session-level PTC calls.
  - Preserved `cell.registerTool()` override precedence and `registerShellInterpreters: false` disabling across Node.js SDK, Rust SDK, and C-ABI FFI.
  - Retired `monty.wasm` (-6.53 MiB raw / -2.35 MiB gzip) and `packages/runtime-monty/rust/`; L2 `python3`/`python` now runs exclusively through the in-process Rust Monty bridge.

- **L1 In-Process Networking (`NetworkPolicy`-Enforced HTTP/HTTPS)**:
  - Added a shared Rust HTTP/HTTPS client (`crates/nanocell-engine/src/http_client.rs`) backed by `send_request_with_policy_tracked` with DNS pinning, IPv6 SSRF protection, domain/CIDR allow & deny rules, HTTP proxy support, per-hop redirect policy checks with standard cross-origin header stripping/method downgrade, bounded `gzip`/`deflate` decompression, timeout/abort integration, and blocked-target diagnostics.
  - **QuickJS (L1 JS/TS)**: Built-in `fetch`, `Headers`, `Request`, `Response`, `URL`, `URLSearchParams`, `AbortController`/`AbortSignal`, `TextEncoder`/`TextDecoder`, `btoa`/`atob`, and `axios` (both ESM `import` and global, including `axios.create`, interceptors, `params`, `auth`, `timeout`, `responseType`, `validateStatus`, `AxiosError`, and `isAxiosError`).
  - **Monty (L1 Python 3)**: Built-in `requests` (`get`/`post`/`put`/`patch`/`delete`/`head`/`options`/`request`, `Session`, cookies, Basic Auth, multipart, JSON, `raise_for_status`), `urllib3` (`PoolManager`, `HTTPConnectionPool`, `HTTPSConnectionPool`, `HTTPResponse`, `HTTPHeaderDict`), and stdlib `urllib` (`urllib.request`, `urllib.parse`, `urllib.error`), stored under `/usr/lib/nanocell/py`.
  - Forwarded `allowNetwork` / `networkPolicy` and reported `networkBlockedCount` / `networkBlockedTargets` across `NanocellSession`, `@nanocell/native`, and `@nanocell/core`.

- **Unified Read-Only VFS Stdlib (`/usr/lib/nanocell`), Module Loader & P0 Libraries**:
  - Added a build-time collected read-only virtual stdlib layer at `/usr/lib/nanocell` (`crates/nanocell-core/stdlib/{py,js}`), automatically mounted on `MountVfs` (excluded from SQLite snapshots/diffs and auto-allowed `ro` under `PolicyVfs`), plus external read-only stdlib directory mounting (`createNanocell({ stdlib: { jsDir, pyDir, extraDirs } })`, `cell.mountStdlib()`, `SessionConfig.{extra_js_stdlib_dir, extra_py_stdlib_dir}`, `NanocellSession::mount_external_stdlib()`, and `NODE_PATH` / `PYTHONPATH`).
  - **QuickJS (L1 JS/TS)**: Added a VFS-backed native ESM `Resolver`/`Loader` (static `import`, dynamic `import()`, `import.meta.url`, `.ts`/`.mts`/`.tsx`/`.js`/`.mjs`/`.cjs`/`.json`, `node_modules` & `package.json` `exports`/`module`/`main`, top-level `import` + `return`, and single-line semicolon-separated imports) and synchronous CommonJS `require()` (`require.resolve`, `require.cache`, circular deps, ESM ↔ CJS interop) enforcing `PolicyVfs` while auto-escalating unsupported Node builtins (`node:os`, `node:crypto`, etc.) to L3.
  - **QuickJS Globals & P0 Libraries**: Added sandboxed `process`, `Buffer`, timers (`setTimeout`/`setInterval`/`setImmediate`/`queueMicrotask` with `.ref()`/`.unref()`), built-in VFS modules (`node:fs`, `node:fs/promises`, `node:path`, `node:url`, `node:buffer`, `node:process`, `node:timers`, `node:timers/promises`, `node:events`, `node:util`, `node:querystring`, `node:assert`, `node:assert/strict`), and vendored libraries (`zod`, `dayjs`, `yaml`/`js-yaml`, `toml`/`smol-toml`, `papaparse`, `uuid`, `nanoid` backed by Rust `getrandom`, `csv`/`csv-parse/sync`/`csv-stringify/sync`, `dotenv`).
  - **Monty (L1 Python 3)**: Unified VFS module lookup (`cwd` → `PYTHONPATH` → `/usr/lib/nanocell/ext/py` → `/usr/lib/nanocell/py`), native Rust `serde_yaml_ng`-backed `yaml` bridge (`crates/nanocell-core/src/py_yaml.rs`), and pure-Python stdlib/P0 modules (`toml`, `dotenv`, `uuid`, `dateutil.parser`, `difflib`, `textwrap`, `shlex`, `pprint`, `configparser`, `heapq`, `io`, `operator`, `string`).

- **PTC Hierarchical Namespaces, Multi-Format Parsers, Progressive Disclosure & Host Full View**:
  - Supported three tool origins: initial `preset` tools (uncounted), MCP Server tools (namespaced by server name), and dynamic tools (explicit namespace or `default`).
  - Added multi-format JSON tool parsers (`parse_ptc_tools_json` / `cell.ptc.registerJson()` / `cell.ptc.registerMcpServer()`) supporting MCP (`inputSchema`/`outputSchema`), OpenAI function tools (`function.parameters`), Anthropic tools (`input_schema`), and native `PtcToolSpec` while preserving JSON Schema parameter order (`serde_json/preserve_order`).
  - Exposed the `ptc` module in QuickJS & Monty (`ptc.all()`, `ptc.list(ns)`, `ptc.<ns>.<tool>(...)`) with Python positional/keyword/single-dict argument binding and `__doc__` introspection.
  - Implemented `PtcUsageTracker` (exponential recency decay + cumulative frequency): `ptc.all()` expands all tools when count `<= 50`, and above `50` expands all `preset` tools plus the hottest dynamic/MCP namespaces (up to 5 tools per module; unused namespaces show description and stub path only).
  - Added host-side full-expansion controls (`cell.ptc.all(language?, full?)` / `cell.ptc.all({ language, full })`, `cell.ptc.list(namespace, language?)`, `PtcToolBus.renderAll(..., full)`, `NativePtcRegistry.renderAll(..., full)`, and Rust `NanocellSession::ptc_all(language, full)` / `ptc_list(namespace, language)`) while keeping sandbox `ptc.all()` strictly progressively disclosed.
  - Added `cell.ptc`, `cell.homeDir`, `cell.ptcToolsDir`, and `createNanocell({ homeDir, ptcTools })`, auto-mounting `<homeDir>/nanocell/tools` read-only and excluding it from snapshot diffs.

- **Unified WASI 0.3 (`wasip3`) Dynamic CLI Component Registration**:
  - Added `register_wasip3_file` / `register_wasip3_bytes` (TS: `registerWasip3File` / `registerWasip3Bytes`; C-ABI FFI: `nanocell_runtime_register_wasip3_file` / `nanocell_runtime_register_wasip3_bytes`; Rust/N-API retain `register_wasm_*` aliases).
  - Switched dynamic component linking to `http_child_linker` so any third-party WASI 0.3 `wasi:cli/run` component can use `NetworkPolicy`-enforced `wasi:http/client`, with multi-command `aliases` and clear diagnostics when core Wasm modules are mistakenly passed.

- **L2 WASI 0.3 Toolchain & Engine Enhancements**:
  - Added direct execution of executable `#!` shebang scripts (e.g. `./script.sh`, `#!/usr/bin/env bash`).
  - Added `wget` (`nanocell-curl`'s `wget-wasi` frontend with `--create-dirs` / `-P`), `xh` / `http` / `https` (`crates/nanocell-xh`), extended read-only `git.wasm` subcommands (`grep`, `show-ref`, `for-each-ref`, `symbolic-ref`, `describe`, `shortlog`, `diff-tree`, `merge-base`), and per-component `.wasm` enable/disable toggles (`disabledWasm` / `configureSharedNativeEngine`).
  - Added native Rust engine builtins for `pwd`, `readlink`, `realpath` (supporting `-f`/`-e`/`-m`/`-s`/`-L`/`-P`/`--relative-to`/`--relative-base`), and `grep`.

- **Performance: QuickJS Stdlib Bytecode Cache & L2 AOT Fast-Path Validation**:
  - Enabled process-wide zero-copy `Module::write` / `Module::load` (`JS_READ_OBJ_ROM_DATA`) bytecode caching for immutable built-in `/usr/lib/nanocell/js/*` ESM modules in `nanocell-core`, skipping redundant Oxc syntax checks while still honoring `PolicyVfs` and external stdlib overrides.
  - Moved the default `AotCache` directory to `/tmp/nanocell-<uid>/aot-cache` (`%TEMP%\nanocell\aot-cache` on Windows, verified non-symlink, UID-owned, `0700`, overridable via `NANOCELL_CACHE_DIR` / `aotCacheDir`) and added a sidecar metadata index (`idx-*.meta`) fast path that validates unchanged `.wasm` binaries with a single `stat` syscall instead of hashing the full `.wasm` on every cold start.

- **L3 Native OS Sandbox Backend**:
  - Added `l3: { backend: 'native' | 'auto' | 'wasm-os' }` (CLI: `--l3-backend`) backed by `OsSandboxRuntime` (macOS Seatbelt / Linux bubblewrap).

- **Size-Optimized `minify` Builds & `@nanocell/lite-core` Distribution**:
  - Kept default `[profile.release]` (`opt-level = 3`) unchanged and added `[profile.release-min]` (`opt-level = "z"`, fat LTO, `strip = "symbols"`), `--minify` build flags (`build:native:minify`, `build:ffi:minify`, `scripts/build-l2-wasm.mjs --minify`, Binaryen `scripts/optimize-l2-wasm.mjs`), and the single-package L1+L2 `@nanocell/lite-core` + `@nanocell/native-min-*` npm distribution (plus `-min` FFI and L2 toolbox GitHub Release artifacts).

- **DSH Plugin (`@nanocell/dsh-nanocell`) Upgrades**:
  - Upgraded `NanocellPtcRuntime` to register DSH bindings directly into `PtcToolBus` namespaces, mount read-only `~/nanocell/tools/<namespace>.d.ts` stubs, persist per-session usage counts across turns (`PtcToolBus.restoreUsage()`), and support `import ptc from 'ptc'`, `ptc.all()`, `ptc.list(ns)`, and built-in `fetch`/`axios` alongside existing DSH `globalThis.<ns>.<fn>` / `errorClass` / `inspect()` / `Image` protocols.
  - Added `allowNetwork` configuration (default `true`), default read-only mounts for `~/.agents`, `~/.dsh/skills`, and `~/.dsh/preset-skills`, WASM hot-reload, and access-control panel improvements.

- **Release CI & Changelog Automation**:
  - Added `scripts/extract-changelog.mjs` and `pnpm verify:changelog`, wired Release CI to validate and extract versioned (or `[Unreleased]`) release notes automatically, and updated `scripts/set-version.mjs` to promote `[Unreleased]` entries on version bumps.

### Changed

- **Clear Rust Architecture Boundary (`nanocell-engine` vs `nanocell-core`)**:
  - Scoped `nanocell-engine` strictly to WASI 0.3 / Wasmtime capability registration and host interception, and introduced `nanocell_core::CoreExecutor` as the unified functional execution facade across Bash, QuickJS, and Monty (moving QuickJS/Monty escalation detection into `nanocell_core::escalation`).
  - Updated `nanocell-napi` `NativeEngine` to host `CoreExecutor` directly (`NativeEngine.execJs` / `execPy`, plus forwarding session-level `NativePtcRegistry` and `ptcHandler` into Bash-embedded interpreters); `Nanocell.execJs`/`execPy` now route directly through the unified engine while `QuickJsRuntime` and `MontyRuntime` act as thin compatibility facades.

- **Rust Consolidation of Virtual Mounts, PTC Registry, Escalation Hints & L2 Dispatch**:
  - Pushed virtual layer mounting and auto-`ro` policy injection into Rust (`MountVfs::virtual_mount_points()`, `nanocell_core::virtual_bin`, `NativeVfs.{mountBuiltinStdlib, syncPtcTools, syncPtcRegistry, syncVirtualBinFromEngine}`, and automatic `ro` policy rules in `NativeVfs::with_policy`), eliminating redundant Rust→JS→Rust copying and sharing one Rust `PolicyVfs` across `cell.fs` and L1/L2/L3.
  - Added `NativePtcRegistry` in `nanocell-napi` so `PtcToolBus` delegates storage, namespace resolution, usage decay tracking, and stub rendering to Rust with zero per-exec JSON serialization; delegated `parsePtcToolsInput` in `@nanocell/wasi-host` to Rust `parsePtcToolsJson`.
  - Added structured `EscalationHint` (`command-not-found`, `interpreter-unsupported`, `tool-unsupported`, `quickjs-unsupported`, `monty-unsupported`) and native Rust `ExecOptions::args` / `SessionExecRequest.args` / inline `#!` shebang handling / dynamic `getL2ToolboxMetadata()` from Rust.
  - Consolidated standard `/dev/*` devices and WASI errno mapping into Rust, removing duplicated TS device implementations.

- **Native `grep` Builtin, `lexopt` CLI Parsing & Rebuilt WASI Toolbox**:
  - Replaced the 900+ line `rg` flag-translation adapter (`grep_adapter.rs`) with a zero-Wasm-overhead native Rust `grep` builtin (`crates/nanocell-engine/src/builtins_grep.rs`, supporting POSIX BRE/ERE/`-F`, `-i`/`-v`/`-w`/`-x`/`-o`/`-n`/`-b`/`-c`/`-l`/`-L`/`-q`/`-m`/`-A`/`-B`/`-C`/`-e`/`-f`/`-r`/`-R`/`--include`/`--exclude`/`--exclude-dir`, and exact `0/1/2` exit codes).
  - Patched `rg.wasm` (`scripts/build-upstream-l2-wasm.mjs`) to check `NANOCELL_STDIN_READABLE=1` inside `grep-cli::is_readable_stdin()`, letting upstream `ripgrep` handle CLI parsing natively across pipes, here-strings, redirects, and directory scans.
  - Standardized all engine native builtins (`column`, `stat`, `mktemp`, `nl`, `wc`, `gzip`, `gunzip`, `zcat`, `pwd`, `readlink`, `realpath`, `du`, `df`, `tree`, `file`, `xxd`, `zip`, `unzip`, `grep`) on `lexopt` argument parsing and removed the obsolete `SortWrapper` workaround.

- **Codebase Modularization & Deduplication**:
  - Split large single-file modules across TS and Rust: `packages/core/src/nanocell.ts` → `nanocell/{types,vfs-storage,fs-facade,ptc-facade,mount-approval,virtual-layers,exec-orchestrator,nanocell}.ts`, `packages/core/src/cli.ts` → `cli/{args,helpers,exec,mount,pull,swap}.ts`, `packages/wasi-host/src/ptc-bus.ts` → `ptc/{types,parser,bus,index}.ts`, and `crates/nanocell-core/src/{ptc,monty,quickjs}` into focused submodules.
  - Extracted shared helpers (`@nanocell/native` `l1-bridge.ts`, `packages/core/src/l3/subprocess-runner.ts`, `packages/core/src/shared-exports.ts`) to eliminate cross-package duplication.
  - Streamlined `.wasm`-related Rust crates (~8,240 net LOC removed across two passes with equal or better runtime performance and smaller binaries):
    - `crates/nanocell-engine`: migrated `bc` to standalone `wasi/bc` (`bc.wasm`, 247 KiB) and `zip`/`unzip`/`gzip`/`gunzip`/`zcat` into `wasi/archive` (`archive.wasm`), dropping `zip` and `bigdecimal` from the host binary; unified `BuiltinErr`/`Result`, `BuiltinIo`, `define_native_builtins!`, `normalize_cli_args`, and shared `resolve_path`/`glob_match`/`resolve_encoding`/VFS walker helpers across all `builtins*.rs` modules; replaced `HyperTokioIo` (removing 2 `unsafe` blocks) with `wasmtime_wasi_http::io::TokioIo`, `http_client.rs` redirect resolution with `url::Url`, `wit_ptc.rs` custom-section parsing with `wasmparser`, `builtins_time.rs` strftime/business-day loops with native `jiff` + `O(1)` math, and `builtins_grep.rs` scanning with `memchr`; collapsed `fs_p3.rs` stream adapters and `*_at` routing; unified `BrushState`/`ChildState` store builders (fixing missing `single_root_preopen` in `run_shell_builtin`) and migrated `process.rs` (`xargs`/`env`/`which`) and `chmod`/`rev` to `lexopt`.
    - `crates/nanocell-curl` & `crates/nanocell-xh`: migrated `wget` CLI parsing to `lexopt` with embedded `options::Config`; macro-driven `lexopt` parsing in `options.rs` and `xh`; switched host-only `transport.rs` HTTP/1.1 & chunked parsing to `httparse` (0 bytes WASI overhead); replaced `time` parsing with `httpdate` and dropped unused `mime`/`serde_json` from `nanocell-curl`; unified streaming HTTP head formatting, single-pass URL globbing, `cli_main` shims, and shared `curl`/`xh` helpers; eliminated body cloning and unnecessary `HashSet` in `wasi_transport.rs`; optimized `xh` item splitting (`O(n)`) and in-place JSON key sorting.
    - `wasi/*` guest crates: upgraded `wasi/git` (-41.7% LOC) to native `gix-diff` (`diff_tree_to_tree`), `gix-status` (stat-cache), `rev_parse`, `prefix`, `branch_remote_tracking_ref_name`, `commit.message()`, `RegexSet`, `lexopt` across 22 subcommands, and lazy `for-each-ref`; upgraded `wasi/archive` with unified entry visitor, streaming `.tar.*`, `zip`/`unzip`/`gzip`/`gunzip`/`zcat`, and deduplicated `lzma-rust2`/`zlib-rs` codecs; replaced `globset` in `wasi/find` with lightweight `wildmatch` (`find.wasm` 530 KiB → 122 KiB); collapsed `wasi/jaq` monomorphizations & `ExecCtx`; refactored `wasi/office` with declarative `parse_cli!`, `lopdf 0.48` built-ins, `mail-builder`, `calcard` builder, `png` crate, OOXML/WIT helpers, and decoupled `email` from `docconv` via `html` feature; aligned size-optimized `[profile.release]` across guest crates and rebuilt minified `.wasm` artifacts.

  - **Zero non-test `.unwrap()` enforcement & edge-case hardening**:
    - Eliminated all non-test `.unwrap()` calls across first-party workspace Rust crates (`nanocell-vfs`, `nanocell-engine`, `nanocell-core`, `nanocell-ffi`, `nanocell-napi`, `nanocell-curl`, `nanocell-xh`) and `wasi/git` using typed error propagation (`lock_vfs`, `node`/`node_mut`) and poison-recovering coordination lock helpers (`lock_or_recover` / `read_or_recover` / `write_or_recover`), and added `cargo clippy --workspace --lib --bins --no-deps -- -A clippy::all -D clippy::unwrap_used` to `.github/workflows/ci.yml`.
    - Hardened SDK/CLI/native boundaries: declared `@nanocell/toolbox` in `@nanocell/native` to resolve `WASM_DIR` directly, deduplicated N-API VFS locks onto `SharedVfsHandle`, preserved `escalationHint` in streaming-only (`captureOutput: false`) Bash mode, fixed `parse_inline_shebang` for `#!/usr/bin/env os` and `#!/usr/bin/core`, enforced `#!os`/`#!core` directive word boundaries, and validated CLI options (`--cwd`/`--timeout`/`--mem`/unknown flags), `runtime`/`os.backend`, `-f` `.tsx` inference, explicit `--runtime` precedence, and JSPI bootstrap for `ts`/`js`/`py`.
    - Added `scripts/test-napi-smoke.mjs` for zero-pnpm N-API binary verification in CI/release builds and added `docs/adr/0004-core-os-sandbox-model-and-ffi-v3.md` & `docs/adr/0005-single-profile-release-architecture.md`.

### Fixed

- **WASI 0.3 `get-initial-cwd` & Standard POSIX Environment (`/tmp` tmpfs)**:
  - Wired WASI 0.3 `wasi:cli/environment.get-initial-cwd` end-to-end (`crates/nanocell-engine/src/registry.rs`, `fs_p3.rs`, shared zero-dependency `wasi/init-cwd` crate, and rebuilt all 13 toolbox components) using a single `/` root preopen to eliminate relative/absolute path collisions across mixed-path invocations (`ls / .`, `cp work/foo.txt /work/out.txt`, `diff work/foo.txt /work/foo.txt`) under non-root `cwd`.
  - Auto-mounted `/tmp` as an ephemeral in-memory `MemoryVfs` (`MountVfs::mount_tmpfs` / `NativeVfs::mountTmpfs`, `TMPDIR=/tmp`, excluded from SQLite persistence and `diff()`, atomic-rollback compatible, isolated under `PolicyVfs` `defaultAccess: 'deny'`).
  - Canonicalized logical `cwd` to physical paths on child-process spawn and relative `#!` resolution (preserving logical `$PWD`) and unified `spawn` / `env` / `xargs` command dispatch into `dispatch_binary_spec`.

- **`coreutils.wasm` Fluent Localization**:
  - Fixed `scripts/build-upstream-l2-wasm.mjs` failing to locate `uu_*-<ver>/locales/en-US.ftl` after copying `uucore`, which caused `coreutils.wasm` commands to emit raw Fluent keys (such as `sort-error-disorder`), and rebuilt `coreutils.wasm` with `LANG=C`.

- **L1 QuickJS Escalation Detection & `.tsx` Entry Parsing**:
  - Restricted missing-Node-global `ReferenceError` detection in `crates/nanocell-core/src/escalation.rs` to the error message line (preventing stack filenames like `process.js` from triggering false L3 escalations), scanned all `Cannot find module` occurrences, stopped misclassifying ordinary ESM `SyntaxError`s as `quickjs-unsupported`, and added `SourceType::tsx()` handling in `prepare_entry_source`.

- **Inline `#!` Shebang Wrapper Stdin & `/tmp` Creation**:
  - Fixed `wrap_shebang_script` in `crates/nanocell-engine/src/engine.rs` consuming piped `stdin` in helper commands (`mkdir`/`mktemp`/`chmod`/`rm` now redirect `</dev/null`) and creating `$PWD/tmp` instead of `/tmp` when `cwd != "/"`.

- **Python `bytearray` Polyfill & QuickJS `node:util`**:
  - Added on-demand Python `bytearray` support (`crates/nanocell-core/stdlib/py/bytearray.py`, injected via `ruff_python_parser` + `ruff_python_ast` without affecting comments/strings/multibyte docstrings), fixing `NameError` in `urllib.parse.unquote` / `unquote_plus`.
  - Added the missing `isDeepStrictEqual` export to QuickJS's built-in `node:util`.

- **WASI 0.3 `PolicyVfs` `HOME` Preopen Fallback**:
  - Fixed `crates/nanocell-engine/src/fs_p3.rs` and TS `wasi-host` omitting `HOME` from preopen fallback roots under `PolicyVfs` `defaultAccess: 'deny'`, which caused `ENOENT` when L2 subprocesses accessed `~/nanocell/tools`.

- **`wget -P` Directory Creation & `nanocell-xh` Tests**:
  - Fixed `nanocell-curl` ignoring `--create-dirs` on `wget -P <nonexistent-dir>` and rebuilt `packages/toolbox/wasm/wget.wasm`.
  - Fixed missing `serde` workspace dependency and `#[derive(Debug)]` on `Fail` in `crates/nanocell-xh` tests.

## [0.3.0] - 2026-12-20

- Extracted the pure-Rust core runtime `crates/nanocell-core` (L1 QuickJS/Monty + L2 Wasmtime + binary-safe PTC + staged external tools).
- Added the cross-language panic-safe C-ABI dynamic library and header `crates/nanocell-ffi` (ABI v1), packaging scripts, and C11 smoke tests.
- Added granular network policy enforcement (domain/IP CIDR allowlists, IPv6 SSRF protection, and blocked-target diagnostics).
