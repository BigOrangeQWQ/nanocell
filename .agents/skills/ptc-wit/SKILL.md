---
name: ptc-wit
description: >-
  Author and expose WASI 0.3 (.wasm) components as typed Nanocell PTC tools via WIT.
  Use when designing .wit contracts, adding dual-export (CLI + PTC) bindings to a WASI 0.3
  Rust crate, embedding WIT docstrings, handling zero-copy VFS/stream<u8>/stream<string>
  payloads, or verifying components with nanocell-engine's wit_ptc reflection engine.
---

# Authoring Nanocell PTC WIT Interfaces (`ptc-wit`)

Nanocell's `nanocell-engine` (`crates/nanocell-engine/src/wit_ptc.rs`) reflects any non-`wasi:*` WIT interface exported by a WASI 0.3 (`wasm32-wasip3`) component via Wasmtime 51 `ComponentType` + `Val` + `StreamReader`, turning it directly into typed Core Sandbox PTC tools for QuickJS (TS/JS) and Monty (Python) with full `PolicyVfs`, `NetworkPolicy`, memory limits, and epoch timeout enforcement.

## When to Expose `.wit` (and When Not To)

- **DO expose `.wit` PTC interfaces** for specialized domain ToolPacks (e.g. `@nanocell/toolbox-office`: `pdf`, `excel`, `docx`, `pptx`, `office`; future media/chart/email/compliance packs) where:
  - No universal POSIX CLI syntax exists in LLM pretraining, and
  - Core Sandbox Python/TS scripts benefit from strongly-typed structured inputs/outputs, `.d.ts`/`.pyi` stubs, and zero-copy VFS/stream payloads.
- **DO NOT add `.wit` PTC interfaces** to standard Unix / developer base CLI tools (`coreutils`, `git`, `tar`, `find`, `rg`, `sed`, `awk`, `diff`, `jq`, `curl`, `wget`, `xh`):
  - LLMs already have strong Bash muscle memory for these commands, Core Sandbox interpreters already have native JSON/HTTP/fs APIs, and wrapping them as PTC tools adds unnecessary `ptc.all()` catalog noise.

## Core Design Rules

1. **No JSON Strings in WIT**
   - Model inputs and outputs with native WIT types: `record`, `enum`, `variant`, `flags`, `option<T>`, `result<T, string>`, `list<T>`, `tuple<...>`, `map<K, V>`.
   - Never pass `args-json: string` or return JSON-encoded strings when a typed `record` or `list<record>` expresses the contract cleanly.

2. **Consolidate by Shared Capability Interfaces (Avoid Per-Wasm Bespoke WITs)**
   - Put shared value types and cross-cutting capabilities in a single domain package (e.g. `package nanocell:office@0.1.0;`), then compose per-component `world`s:
     - Shared `interface types` for common metadata/records.
     - Shared cross-cutting interfaces (e.g. `interface document`, `interface template`).
     - Narrow specialized interfaces only for genuinely distinct operations (e.g. `interface spreadsheet`, `interface pages`).
   - Do not invent an unrelated one-off `.wit` schema for every `.wasm` file.

3. **Dual-Export One `.wasm` for Both Core Sandbox CLI and WIT PTC**
   - Keep `fn main()` in the `[[bin]]` crate so `wasm32-wasip3` exports `wasi:cli/run@0.3.0` for Core Sandbox Bash.
   - Export the WIT world in the same binary via `wit_bindgen::generate!` + `export!(...)`. Both exports coexist in one `.wasm` (~+20 KB overhead, single `.cwasm` AOT cache entry).

4. **Always Use `async func` for Any WASI 0.3 I/O**
   - In `wasm32-wasip3`, `std::fs` and `wasi:http` perform async WASI 0.3 waits (`waitable-set.wait`). Calling them inside a synchronous WIT `func` traps with `cannot block a synchronous task before returning`.
   - Declare every PTC WIT function that touches VFS or network as `async func(...)`.
   - Call `nanocell_wasi_init_cwd::init_cwd()` at the start of any guest function that accepts relative VFS paths.

5. **Zero-Copy & Streaming Rules**
   - **Files on VFS (preferred for large documents)**: accept/return VFS `path: string`. The guest reads/writes directly through Nanocell's `fs_p3` VFS streams with 0 bytes copied across the Core Sandbox interpreter boundary.
   - **In-memory binary payloads**: prefer `stream<u8>` over `list<u8>` for payloads larger than a few tens of KiB. `nanocell-engine` converts `stream<u8>` via `StreamAny::try_into_stream_reader::<u8>()` with 1:1 bulk byte chunks (avoiding `Val::U8` per-byte boxing).
   - **Large text/page/row sequences**: use `stream<string>` (pages/SVG/lines), `stream<list<string>>` (batched table rows), `stream<list<u8>>` (binary frames), or primitive `stream<bool|s8..s64|u16..u64|f32|f64>` — all natively reflected and drained by `wit_ptc` with drop-aware backpressure.
   - **True incremental guest streaming**: inside `wit_bindgen::spawn_local(async move { ... })`, emit items/batches one at a time via `tx.write_one(...).await` or 64 KiB chunks via `tx.write_all(...).await` and `break` immediately when the receiver drops; bound incoming `stream<u8>` reads rather than calling unbounded `.collect().await`.
   - **Dynamic reflection boundary (v1)**: avoid `resource` (`own`/`borrow`), `future<T>`, `error-context`, and `stream<custom-record>` in dynamically reflected PTC exports — `wit_ptc` skips functions containing those types.

6. **Naming & Self-Contained Docstrings**
   - Use standard WIT `kebab-case` for interfaces, functions, parameters, and record fields (`extract-text`, `page-range`). `nanocell-engine` automatically normalizes them to `snake_case` for JS/Python (`extract_text`, `page_range`).
   - Write concise, LLM-actionable `///` comments on every `interface` and `async func` (specify concrete formats such as `"1-3,5"` or `"Sheet1!A1:F50"`).
   - Embed the `.wit` source directly into the `.wasm` via a custom section named `nanocell:wit-source` so docstrings survive compilation and `wasm-opt -Oz`:
     ```rust
     #[cfg(target_os = "wasi")]
     #[unsafe(link_section = "nanocell:wit-source")]
     #[used]
     static EMBEDDED_WIT: [u8; include_bytes!("../wit/my_tool.wit").len()] =
         *include_bytes!("../wit/my_tool.wit");
     ```

## Guest Crate Implementation Template

### 1. `Cargo.toml`
```toml
[dependencies]
nanocell-wasi-init-cwd = { path = "../init-cwd" }
wit-bindgen = { version = "0.64", default-features = false, features = ["macros", "realloc", "std", "async", "async-spawn"] }
```

### 2. `wit/example.wit`
```wit
package nanocell:example@0.1.0;

/// Short namespace description shown in `ptc.all()`.
interface example {
    record summary {
        pages: u32,
        title: option<string>,
    }

    /// Inspect a file inside the sandbox VFS.
    inspect: async func(path: string) -> result<summary, string>;

    /// Stream processed bytes back without Val::U8 boxing.
    render-stream: async func(input: string) -> result<stream<u8>, string>;
}

world example-exports {
    export example;
}
```

### 3. `src/wit_example.rs`
```rust
#[cfg(target_os = "wasi")]
#[unsafe(link_section = "nanocell:wit-source")]
#[used]
static EMBEDDED_WIT: [u8; include_bytes!("../wit/example.wit").len()] =
    *include_bytes!("../wit/example.wit");

#[cfg(target_os = "wasi")]
pub mod bindings {
    wit_bindgen::generate!({
        world: "example-exports",
        path: "wit/example.wit",
        pub_export_macro: true,
    });
}

#[cfg(target_os = "wasi")]
pub struct ExampleWit;

#[cfg(target_os = "wasi")]
impl bindings::exports::nanocell::example::example::Guest for ExampleWit {
    async fn inspect(
        path: String,
    ) -> Result<bindings::exports::nanocell::example::example::Summary, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let _bytes = std::fs::read(&path).map_err(|e| format!("read '{path}': {e}"))?;
        Ok(bindings::exports::nanocell::example::example::Summary {
            pages: 1,
            title: Some(path),
        })
    }

    async fn render_stream(input: String) -> Result<wit_bindgen::StreamReader<u8>, String> {
        let bytes = input.into_bytes();
        let (mut tx, rx) = bindings::wit_stream::new();
        wit_bindgen::spawn_local(async move {
            let _ = tx.write_all(bytes).await;
        });
        Ok(rx)
    }
}
```

### 4. Dual-Export Binary (`src/bin/example.rs`)
```rust
#[cfg(target_os = "wasi")]
use my_crate::wit_example::ExampleWit;

#[cfg(target_os = "wasi")]
my_crate::wit_example::bindings::export!(ExampleWit with_types_in my_crate::wit_example::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    // Existing Core Sandbox CLI entrypoint (exported as wasi:cli/run@0.3.0)
}
```

## Verification Steps

1. **Compile & optimize** for `wasm32-wasip3`:
   ```bash
   cargo +nightly build --manifest-path <crate>/Cargo.toml --target wasm32-wasip3 --release
   ```
   Run `optimizeWasmFile` (`wasm-opt -Oz --strip-debug --strip-producers`); confirm `nanocell:wit-source` is preserved.
2. **Verify reflection & invocation** via `NanocellEngine`:
   - `engine.load_wit_ptc_file(&wasm_path, WitPtcLoadOptions::default())` discovers every exported function, parameter schema, `returns_binary` / `returns_stream` flag, and embedded `///` docstring.
   - `engine.invoke_wit_ptc(...)` passes relative VFS paths, optional params, `stream<u8>` / `stream<string>`, and propagates `Result::Err`.
   - `PolicyVfs` `deny` / `ro` rules block unauthorized reads/writes inside WIT calls.
3. **Verify Core Sandbox CLI regression**: confirm `wasi:cli/run@0.3.0` still runs normally through `BrushRuntime` / `Nanocell`.

Reference implementation:
- Engine reflection & invocation: `crates/nanocell-engine/src/wit_ptc.rs`
- Dual-export guest example: `wasi/office/wit/pdf.wit`, `wasi/office/src/wit_pdf.rs`, `wasi/office/src/bin/pdf.rs`
- Integration tests: `crates/nanocell-engine/tests/wit_dual_export_poc.rs`
