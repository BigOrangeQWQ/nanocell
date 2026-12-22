# C-ABI v2 Interface Reset and Function Merge Rules

Status: superseded by [ADR 0004](./0004-core-os-sandbox-model-and-ffi-v3.md) (function merge rules retained in ABI v3)

Before releasing `v0.3.0`, we bump `NANOCELL_FFI_ABI_VERSION` from `1` to `2` to eliminate legacy v1 callback overloads, make execution output binary-safe and streamable, return structured error payloads, and establish strict rules governing when C-ABI functions are merged versus kept separate.

## Merge and Layering Rules

Every exported `extern "C"` symbol in `crates/nanocell-ffi` follows five rules:

1. **Preserve direct binary hot paths**: Any operation accepting or returning raw binary payloads (`read`, `write`, `read_range`, `write_range`, `exec` stdin/stdout/stderr, raw Wasm module bytes) MUST remain a dedicated C function using raw `(ptr, len)` slices and `NanocellBuffer` outputs rather than Base64-in-JSON.
2. **Merge orthogonal modifiers via `flags` bitmasks**: Operations sharing the same core verb and return contract whose variants differ only by orthogonal flags (e.g., `PRIVILEGED`, `RECURSIVE`, `APPEND`, `FOLLOW_SYMLINKS`, `FORCE`) MUST merge into one function accepting a `uint32_t flags` bitmask instead of adding `_ex` or variant-named exports.
   - *Merge*: `write_file` + `append_file` + `privileged` + `recursive` + `mode` → `nanocell_session_vfs_write(..., mode, flags, out_err)`; `stat` + `lstat` → `nanocell_session_vfs_stat(..., flags, out_err)`; `rm` + `unlink` + `rmdir` → `nanocell_session_vfs_remove(..., flags, out_err)`.
   - *Keep separate*: `vfs_read` vs `vfs_write` (different data direction and buffer ownership).
3. **Merge polymorphic configuration inputs via tagged JSON**: Control-plane operations that accept multiple structural configuration variants under one domain verb MUST merge into one function taking a camelCase JSON payload discriminated by a `kind` or `action` field so future variants extend without ABI breaks.
   - *Merge*: mounting host/memory/alias/virtual-files/virtual-host-dir → `nanocell_session_mount(session, spec_json, out_err)` with `"kind": "host" | "memory" | "alias" | "virtualFiles" | "virtualHostDir"`; PTC upsert/replace/preset/parse-options → `nanocell_session_ptc_set_tools(session, req_json, out_err)`; VFS transaction control → `nanocell_session_vfs_tx(session, op, out_err)`.
4. **Keep distinct lifecycle stages and side-effect classes separate**: Operations with fundamentally different safety consequences or return contracts MUST remain separate named exports so the C header stays self-documenting and prevents accidental destructive calls.
   - *Keep separate*: `session_overlay_diff` (read-only preview) vs `session_overlay_commit` (mutates host disk) vs `session_overlay_discard` (drops staged upper changes); `snapshot_create` / `snapshot_list` / `snapshot_rollback` / `snapshot_diff` / `snapshot_delete`.
5. **Single canonical callback signatures**: Each host callback category (PTC, Staged, Shell Command, Audit, Execution Stream) exposes exactly one C callback signature. Potentially blocking host callbacks always receive a borrowed `const NanocellCancelToken*`, and clearing a callback with `NULL` synchronously drains all in-flight invocations via `CallbackGate`.

## Error, Documentation, and Execution Output Contract

- `out_error` returns a UTF-8 JSON object (`code`, `kind`, `message`, plus optional `syscall` and `path`) so foreign bindings reconstruct typed exceptions without regex parsing.
- `nanocell_session_exec` populates a three-channel `NanocellExecOutput` (`meta_json`, raw `stdout_bytes`, raw `stderr_bytes`) and accepts an optional streaming `NanocellOutputCallback`, eliminating lossy UTF-8 conversion and redundant JSON escaping copies.
- Low-level inode handle APIs (`open_inode`, `read_inode_at`, etc.) remain internal to Rust/N-API WASI/9p drivers and are intentionally excluded from the C-ABI surface.
- `crates/nanocell-ffi/include/nanocell_ffi.h` MUST provide complete API documentation comments covering every macro, flag bitmask, struct, callback typedef, and exported function (contract, buffer ownership, thread/reentrancy safety, and error semantics).

## Considered Options

- **Incremental v1 compatibility**: Keep all 29 v1 exports untouched and layer `_ex` variants on top; rejected because `v0.3.0` is unreleased and carrying dual legacy callbacks plus UTF-8-lossy JSON execution output would lock in permanent bloat.
- **Single generic JSON-RPC dispatcher (~15 exports)**: Minimizes symbol count but forfeits static C header signature checking (`verify-ffi-header.mjs`) and forces binary payloads through awkward side channels.
- **1:1 flat POSIX/SDK expansion (~75+ exports)**: High binding boilerplate across C#, Go, and Python without improving performance on control-plane calls.

## Consequences

- Existing v1 FFI consumers must update bindings once for ABI v2 before `v0.3.0` stabilizes.
- The complete Core Sandbox surface fits in 66 clean, symmetrical C exports with zero legacy overloads and complete header documentation in `nanocell_ffi.h`.
