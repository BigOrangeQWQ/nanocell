# Nanocell C-ABI FFI v4 Contract

> English | [简体中文](./ffi-abi-v4.zh-CN.md)

This document specifies the cross-language C-ABI v4 contract (`NANOCELL_FFI_ABI_VERSION = 4`, 70 exported symbols) for `crates/nanocell-ffi` and `crates/nanocell-ffi/include/nanocell_ffi.h`. It is designed for zero-Node.js host embeddings (C# `LibraryImport`, C/C++, Go cgo, Python ctypes/cffi) exposing both the pure-Rust **Core Sandbox** and the optional pure-Rust **OS Sandbox** (`wasm-os` + `native`).

All domain terms follow [GLOSSARY.md](../GLOSSARY.md). Architectural rationales are recorded in [docs/adr/](./adr/) (see especially [ADR 0006](./adr/0006-rust-os-sandbox-and-ffi-v4.md)).

---

## 1. Design Principles & Handle Topology

- **Flat handle graph**: Only three opaque owned handles exist across the C-ABI boundary: `NanocellRuntimeHandle`, `NanocellSessionHandle`, and `NanocellAbortHandle`. `NanocellSessionHandle` is the sole aggregate root for VFS state, mounts, overlays, snapshots, policies, tools, and the optional **OS Sandbox** (see [ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)).
- **Zero-copy binary hot paths + structured JSON control plane**: Binary payloads (`read`, `write`, `read_range`, `write_range`, `exec` stdin/stdout/stderr, raw WASI 0.3 `.wasm` bytes) pass as raw `(const uint8_t* ptr, size_t len)` slices and `NanocellBuffer` values. Structured configs, metadata, and discriminated operations use UTF-8 camelCase JSON (except Anthropic/Claude-compatible tool schema & BM25 search payloads — `PtcToolSchemaEntry` and `PtcSearchMatch` — which intentionally use `snake_case` fields such as `input_schema`, `output_schema`, `tool_name`, `catalog_key`, `dispatch_name`, and `ptc_call`; see [ADR 0002](./adr/0002-ffi-v2-abi-design-and-merge-rules.md) and [ADR 0006](./adr/0006-rust-os-sandbox-and-ffi-v4.md)).
- **Complete header documentation**: Every macro, bitmask flag, struct, callback typedef, and exported function in `nanocell_ffi.h` MUST carry full API documentation covering contract, buffer ownership, thread/reentrancy safety, and error semantics.
- **Panic safety**: Every `extern "C"` export wraps execution in `catch_unwind` so Rust panics never unwind across FFI. Release builds keep `panic = "unwind"` to guarantee this invariant.

---

## 2. Core Types, Constants & Structured Errors

### 2.1 Status Codes (`int32_t`)

| Constant | Value | Meaning |
| :--- | ---: | :--- |
| `NANOCELL_OK` | `0` | Success |
| `NANOCELL_ERR` | `-1` | General runtime or internal failure |
| `NANOCELL_ERR_PANIC` | `-2` | Rust panic caught at FFI boundary |
| `NANOCELL_ERR_INVALID_ARG` | `-3` | Null pointer, invalid UTF-8, malformed JSON, unknown `runtime`, or invalid flag/argument |
| `NANOCELL_ERR_VFS` | `-4` | POSIX filesystem error (see `out_error.code`, e.g., `ENOENT`, `EROFS`, `ENOSPC`) |
| `NANOCELL_ERR_POLICY` | `-5` | Denied by filesystem capability policy (`PolicyVfs`); outbound `NetworkPolicy` denials during `exec` return `NANOCELL_OK` and report `networkBlockedCount` / `networkBlockedTargets` + `network.blocked` audit events |
| `NANOCELL_ERR_NOT_SUPPORTED` | `-6` | Unsupported or unavailable operation (e.g., overlay commit on a `ro` mount, or `OS_SANDBOX_UNAVAILABLE` when `runtime: "os"` / `boot` / `warmup` is requested while OS Sandbox is disabled or unavailable) |

### 2.2 Structured Error Payload (`out_error`)

All fallible functions accept `NanocellBuffer* out_error` (nullable). `out_error` is cleared on entry; callers MUST free any previously populated error buffer before reusing the variable. On failure, `out_error` contains UTF-8 JSON:

```json
{
  "code": "EROFS",
  "kind": "policy",
  "message": "read-only path under capability policy",
  "syscall": "writeFile",
  "path": "/work/config/app.json"
}
```

- `code`: POSIX `VfsErrorCode` (e.g. `ENOENT`, `EEXIST`, `EISDIR`, `ENOTDIR`, `ENOTEMPTY`, `EINVAL`, `EACCES`, `EROFS`, `ENOSPC`, `ELOOP`, `ENAMETOOLONG`, `EFBIG`, `EIO` — note that `kind: "policy"` denials emit POSIX `EACCES` or `EROFS`) or domain error code (`INVALID_ARG`, `NOT_SUPPORTED`, `OS_SANDBOX_UNAVAILABLE`, `RUNTIME_ERR`, `PANIC`).
- `kind`: `"vfs" | "policy" | "invalid_arg" | "not_supported" | "runtime" | "panic"`.
- `syscall` and `path`: Present when applicable.

### 2.3 Owned Buffers & Execution Output

```c
typedef struct NanocellBuffer {
    uint8_t* ptr;
    size_t len;
    size_t cap;
} NanocellBuffer;

typedef struct NanocellExecOutput {
    NanocellBuffer meta_json;
    NanocellBuffer stdout_bytes;
    NanocellBuffer stderr_bytes;
} NanocellExecOutput;
```

- Empty buffers satisfy `ptr == NULL && len == 0 && cap == 0`.
- Free single buffers once via `nanocell_buffer_free(buf)`.
- Free `NanocellExecOutput` once via `nanocell_exec_output_free(out)` (equivalent to freeing all three fields).
- `stdout_bytes` and `stderr_bytes` contain raw, unmodified bytes (100% binary-safe, zero JSON escaping overhead).

### 2.4 Bitmask Flags & Enumerations

**VFS Flags (`uint32_t`)**:

All 17 flag-taking `nanocell_session_vfs_*` functions accept a bitwise-OR (`|`) mask of the constants below (`nanocell_session_vfs_seed` instead uses JSON `"privileged": boolean`). **Strict validation**: passing any unknown bit or any flag bit outside a function's allowed mask immediately fails with `NANOCELL_ERR_INVALID_ARG` (flags are never silently ignored).

| Constant | Bit (Hex) | Applies To | Meaning & Interaction Rules |
| :--- | :--- | :--- | :--- |
| `NANOCELL_VFS_FLAG_NONE` | `0` (`0x00`) | All 17 flag-taking VFS calls | Default **Policy-Enforced Access** (`PolicyVfs` enforced, denials emit `fs.denied` audit events) |
| `NANOCELL_VFS_FLAG_PRIVILEGED` | `1u << 0` (`0x01`) | All 17 flag-taking VFS calls | **Privileged Access** (bypasses `PolicyVfs` and policy denial audit logging) |
| `NANOCELL_VFS_FLAG_RECURSIVE` | `1u << 1` (`0x02`) | `vfs_write`, `vfs_mkdir`, `vfs_remove` | Auto-create missing parent dirs (`vfs_write`, `mkdir -p` on `vfs_mkdir`), or delete directory trees recursively (`vfs_remove`, including with `DIR_ONLY`) |
| `NANOCELL_VFS_FLAG_APPEND` | `1u << 2` (`0x04`) | `vfs_write` | Append to existing file in place (preserves existing mode); if target does not exist yet, creates it honoring `mode` and `RECURSIVE` |
| `NANOCELL_VFS_FLAG_FORCE` | `1u << 3` (`0x08`) | `vfs_remove` | Ignore missing target (`ENOENT` → `NANOCELL_OK`); works with general `rm`, `DIR_ONLY`, and `FILE_ONLY` |
| `NANOCELL_VFS_FLAG_NOFOLLOW` | `1u << 4` (`0x10`) | `vfs_stat` | Do not follow final symlink (`lstat` semantics instead of `stat`) |
| `NANOCELL_VFS_FLAG_DIR_ONLY` | `1u << 5` (`0x20`) | `vfs_remove` | Remove directory targets only (`rmdir` semantics; fails with `ENOTDIR` on files, `ENOTEMPTY` on non-empty dirs unless `RECURSIVE` is set). **Mutually exclusive with `FILE_ONLY`** (`DIR_ONLY \| FILE_ONLY` → `NANOCELL_ERR_INVALID_ARG`) |
| `NANOCELL_VFS_FLAG_FILE_ONLY` | `1u << 6` (`0x40`) | `vfs_remove` | Remove non-directory targets only (`unlink` semantics; fails with `EISDIR` on dirs; `RECURSIVE` has no effect). **Mutually exclusive with `DIR_ONLY`** |
| `NANOCELL_VFS_FLAG_SYMLINK` | `1u << 7` (`0x80`) | `vfs_link` | Create symbolic link storing `target` verbatim (non-empty, no NUL; may be relative or non-existent). Omit for hard link (`target` must be an existing regular file, resolved against `workDir` if relative) |

**Per-Function Allowed VFS Flags Matrix**:

| Functions | Allowed Bitmask |
| :--- | :--- |
| `vfs_read`, `vfs_read_range`, `vfs_write_range`, `vfs_truncate`, `vfs_exists`, `vfs_list_dir`, `vfs_rename`, `vfs_copy`, `vfs_chmod`, `vfs_utimes`, `vfs_readlink`, `vfs_realpath` | `NONE \| PRIVILEGED` |
| `vfs_write` | `NONE \| PRIVILEGED \| RECURSIVE \| APPEND` |
| `vfs_stat` | `NONE \| PRIVILEGED \| NOFOLLOW` |
| `vfs_mkdir` | `NONE \| PRIVILEGED \| RECURSIVE` |
| `vfs_remove` | `NONE \| PRIVILEGED \| RECURSIVE \| FORCE \| DIR_ONLY \| FILE_ONLY` (`DIR_ONLY` & `FILE_ONLY` mutually exclusive) |
| `vfs_link` | `NONE \| PRIVILEGED \| SYMLINK` |
| `vfs_seed` | *(no `flags` parameter; uses JSON `"privileged"`, default `true`)* |

**Transaction Operations (`uint32_t` in `nanocell_session_vfs_tx`)**:
- `NANOCELL_TX_BEGIN = 1u` — start an explicit VFS transaction
- `NANOCELL_TX_COMMIT = 2u` — commit the active VFS transaction
- `NANOCELL_TX_ROLLBACK = 3u` — roll back the active VFS transaction
- Any other value returns `NANOCELL_ERR_INVALID_ARG`.

**Execution Stream IDs (`uint8_t` in `NanocellOutputCallback`)**:
- `NANOCELL_STREAM_STDOUT = 1u`
- `NANOCELL_STREAM_STDERR = 2u`

### 2.5 Host Callbacks (Single Canonical Signature per Category)

All blocking callbacks receive a borrowed `const NanocellCancelToken*` valid only during the callback invocation. Passing `NULL` as the callback clears the handler and synchronously drains all in-flight invocations via `CallbackGate`.

```c
typedef void (*NanocellOutputCallback)(
    void* user_data,
    uint8_t stream_id,
    const uint8_t* chunk_ptr,
    size_t chunk_len
);

typedef void (*NanocellAuditCallback)(
    void* user_data,
    const uint8_t* event_json_ptr,
    size_t event_json_len
);

typedef void (*NanocellPtcCallback)(
    void* user_data,
    const uint8_t* meta_json_ptr,
    size_t meta_json_len,
    const uint8_t* binary_ptr,
    size_t binary_len,
    const NanocellCancelToken* cancel_token,
    NanocellReplySink* reply_sink
);

typedef void (*NanocellStagedCallback)(
    void* user_data,
    const uint8_t* invocation_json_ptr,
    size_t invocation_json_len,
    const NanocellCancelToken* cancel_token,
    NanocellReplySink* reply_sink
);

typedef void (*NanocellCliCallback)(
    void* user_data,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    const uint8_t* stdin_ptr,
    size_t stdin_len,
    const NanocellCancelToken* cancel_token,
    NanocellCliReplySink* reply_sink
);
```

---

## 3. Complete Exported Function Inventory (70 Exports)

### 3.1 Metadata & Memory Management (4)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_ffi_abi_version` | `() -> uint32_t` | Returns `4` |
| `nanocell_ffi_capabilities_json` | `() -> NanocellBuffer` | Capability & build metadata JSON (`abiVersion`: `4`, `crateVersion`, `targetTriple`, `buildProfile`, `gitSha?`, `runtimes`: `["ts","js","py","bash","os"]`, `ptc`, `binarySafePtc`, `witPtc`, `stagedExternalTools`, `networkPolicy`, `wasip3Plugins`, `wasip3Http`, `hostMounts`, `overlayCow`, `snapshots`, `streamingOutput`, `shellCommands`, `shellInterpreters`, `audit`, `customDevices: false`, `osSandbox`: `{ backends, nativeDriver, jit, hostShellBridge }`, and authoritative WASI `toolbox`) |
| `nanocell_buffer_free` | `(NanocellBuffer buf) -> void` | Idempotent for empty buffers |
| `nanocell_exec_output_free` | `(NanocellExecOutput out) -> void` | Frees all three `NanocellExecOutput` buffers |

### 3.2 Runtime, Elastic Memory Pool, WASI 0.3 Plugins & Cancellation (9)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_runtime_create` | `(config_json, out_error) -> NanocellRuntimeHandle*` | See §4.1 `RuntimeConfig` (`wasmDir`, `aotCache`, `aotCacheDir`, `epochTickMs`, `totalMemoryLimitBytes`, `defaultMemoryLimitBytes`, `poolingAllocator`, `disabledWasm`, `workerThreads`, `stagingRoot`, `cleanStagingRootOnStart`) |
| `nanocell_runtime_destroy` | `(runtime) -> void` | Caller must destroy all sessions first |
| `nanocell_runtime_stats` | `(runtime, out_error) -> NanocellBuffer` | Returns **Elastic Memory Pool** `RuntimeStats` JSON (`{ totalMemoryLimitBytes, defaultMemoryLimitBytes, memoryUsedBytes }`) |
| `nanocell_runtime_register_wasip3_file` | `(runtime, cmd_name, wasm_path, opts_json, out_error) -> NanocellBuffer` | Registers a WASI 0.3 CLI component (`wasi:cli/run` + `wasi:http/client`); rejects empty `wasm_path` with `NANOCELL_ERR_INVALID_ARG`; `opts_json` supports `argvPrefix`, `componentName`, `aliases`; returns `AotLoadStats` JSON |
| `nanocell_runtime_register_wasip3_bytes` | `(runtime, cmd_name, wasm_bytes, opts_json, out_error) -> NanocellBuffer` | Same as above from raw bytes; rejects empty `wasm_bytes` with `NANOCELL_ERR_INVALID_ARG`; returns `AotLoadStats` JSON |
| `nanocell_abort_create` | `(runtime) -> NanocellAbortHandle*` | Unified cancellation handle covering in-process scripts (QuickJS/Monty), Wasmtime Bash/WASI, and **OS Sandbox** executions |
| `nanocell_abort_trigger` | `(abort) -> void` | Thread-safe; triggers in-process abort flag, Wasmtime epoch interrupt, and OS Sandbox termination |
| `nanocell_abort_destroy` | `(abort) -> void` | Releases abort handle |
| `nanocell_cancel_is_requested` | `(token) -> uint8_t` | Returns `1` if cancelled, `0` otherwise |

### 3.3 Session Lifecycle, Policies, Audit, Command Catalog & OS Control (8)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_create` | `(runtime, config_json, out_error) -> NanocellSessionHandle*` | See §4.2 `SessionConfig` schema (includes `timezone`, `env`, `os`) |
| `nanocell_session_destroy` | `(session) -> void` | Aborts active executions, stops any booted **OS Sandbox**, and drains all callbacks before drop |
| `nanocell_session_abort_all` | `(session) -> int32_t` | Cancels all active executions & in-flight callbacks on `session` |
| `nanocell_session_set_fs_policy` | `(session, policy_json, out_error) -> int32_t` | Hot-updates `FsPolicyConfig` (§4.3) + `/dev` device policy checker while preserving automatic `ro` rules on built-in virtual directories; empty slice resets to unrestricted `rw` |
| `nanocell_session_set_network_policy` | `(session, policy_json, out_error) -> int32_t` | Hot-updates outbound `NetworkPolicy` (§4.4) across both Core Sandbox and OS Sandbox; non-empty JSON required (pass `"{}"` to reset to defaults) |
| `nanocell_session_set_audit_handler` | `(session, callback, user_data) -> int32_t` | Installs/clears real-time JSON audit sink (see §4.9 `SessionAuditEvent`) |
| `nanocell_session_list_commands` | `(session, out_error) -> NanocellBuffer` | Sorted JSON array of all commands visible in `/usr/bin` (WASI toolbox + dynamic WASI 0.3 plugins + native shell interpreters + registered **Shell Commands** + lazy Linux distro commands when the **Wasm-Linux Backend** (`wasm-os`) is enabled) |
| `nanocell_session_os_control` | `(session, req_json, out_error) -> NanocellBuffer` | Controls or queries the session's **OS Sandbox** (`{ action: "status" \| "boot" \| "stop" \| "warmup" }`; empty slice `req_json_len == 0` defaults to `"status"`, whereas `"{}"` missing `action` returns `NANOCELL_ERR_INVALID_ARG`). Returns `OsSandboxStatus` JSON (§4.5) |

### 3.4 Execution (1)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_exec` | `(runtime, session, req_json, stdin_ptr, stdin_len, abort_handle, on_output, output_user_data, out_result, out_error) -> int32_t` | Blocking execution across `auto`, `ts`, `js`, `py`, `bash`, and `os` with optional automatic Core → OS routing/escalation (`fallbackToOs`); populates `NanocellExecOutput`; optional real-time `on_output` stream callback. See §4.6 |

### 3.5 Mounts & Copy-on-Write Overlays (6)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_mount` | `(session, spec_json, out_error) -> int32_t` | Polymorphic tagged JSON mount (`"kind": "host" \| "memory" \| "alias" \| "virtualFiles" \| "virtualHostDir"`). See §4.7 |
| `nanocell_session_unmount` | `(session, guest_path, out_error) -> int32_t` | Rejects `"/"` and targets still referenced by active aliases; refreshes virtual-mount policy rules and emits `mount.unmounted` audit event |
| `nanocell_session_list_mounts` | `(session, out_error) -> NanocellBuffer` | JSON array of active non-root mounts (`kind`, `guestPath`, `hostDir?`, `mode?`, `targetGuestPath?`) |
| `nanocell_session_overlay_diff` | `(session, guest_path, out_error) -> NanocellBuffer` | Returns `DiffEntry[]` JSON vs lower host directory; requires explicit `guest_path` and rejects non-`cow` mounts (`NANOCELL_ERR_NOT_SUPPORTED`) |
| `nanocell_session_overlay_commit` | `(session, guest_path, opts_json, out_error) -> NanocellBuffer` | Commits staged **Overlay** changes to host disk (`opts_json`: `{ checkCaseConflicts?: bool }`); returns `CommitResult` JSON; rejects non-`cow` mounts |
| `nanocell_session_overlay_discard` | `(session, guest_path, out_error) -> int32_t` | Discards all staged **Overlay** changes without modifying host disk; rejects non-`cow` mounts |

### 3.6 Composite Snapshots, Transactions, Revisions & GC (9)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_snapshot_create` | `(session, label_ptr, label_len, out_error) -> NanocellBuffer` | Creates a **Composite Snapshot** (excludes **Virtual Mounts** and **Alias Mounts**); returns `SnapshotInfo` JSON |
| `nanocell_session_snapshot_list` | `(session, out_error) -> NanocellBuffer` | Returns `SnapshotInfo[]` JSON |
| `nanocell_session_snapshot_rollback` | `(session, snapshot_id, out_error) -> int32_t` | Atomically restores tracked mounts to `snapshot_id` |
| `nanocell_session_snapshot_diff` | `(session, from_id, to_id_or_null, out_error) -> NanocellBuffer` | Diffs `from_id` against `to_id` (or current state when `to_id_len == 0`), excluding **Virtual Mounts**, **Alias Mounts**, `excludeFromDiff` `tmpfs` mounts, and `/host`; returns `DiffEntry[]` JSON |
| `nanocell_session_snapshot_delete` | `(session, snapshot_id, out_error) -> int32_t` | Removes snapshot metadata |
| `nanocell_session_vfs_tx` | `(session, op, out_error) -> int32_t` | Explicit VFS transaction (`NANOCELL_TX_BEGIN / COMMIT / ROLLBACK`) |
| `nanocell_session_vfs_rev` | `(session, out_rev, out_error) -> int32_t` | Writes current monotonic revision (`int64_t`) |
| `nanocell_session_vfs_changes_since` | `(session, since_rev, out_error) -> NanocellBuffer` | Returns `VfsChange[]` JSON since `since_rev` (returns `EINVAL` if a multi-mount checkpoint was evicted or is unknown) |
| `nanocell_session_vfs_gc` | `(session, out_error) -> NanocellBuffer` | Runs CAS blob garbage collection; returns `GcResult` JSON |

### 3.7 Path-Based POSIX VFS Operations (18)

All VFS functions resolve relative paths against `session.workDir` and take `uint32_t flags` (`0` = **Policy-Enforced Access**; `NANOCELL_VFS_FLAG_PRIVILEGED` = **Privileged Access**).

**Binary I/O (5)**:
- `nanocell_session_vfs_read(session, path, flags, out_error) -> NanocellBuffer`
- `nanocell_session_vfs_read_range(session, path, offset, max_len, flags, out_error) -> NanocellBuffer`
- `nanocell_session_vfs_write(session, path, data, mode, flags /* PRIVILEGED|RECURSIVE|APPEND */, out_error) -> int32_t` (`mode == 0` uses default `0o644`)
- `nanocell_session_vfs_write_range(session, path, offset, data, flags /* PRIVILEGED */, out_written, out_error) -> int32_t`
- `nanocell_session_vfs_truncate(session, path, length, flags /* PRIVILEGED */, out_error) -> int32_t`

**Metadata, Links & Bulk Seed (13)**:
- `nanocell_session_vfs_stat(session, path, flags /* PRIVILEGED|NOFOLLOW */, out_error) -> NanocellBuffer` (`VfsStat` JSON)
- `nanocell_session_vfs_exists(session, path, flags /* PRIVILEGED */, out_exists, out_error) -> int32_t`
- `nanocell_session_vfs_list_dir(session, path, flags /* PRIVILEGED */, out_error) -> NanocellBuffer` (`VfsDirent[]` JSON)
- `nanocell_session_vfs_mkdir(session, path, mode, flags /* PRIVILEGED|RECURSIVE */, out_error) -> int32_t` (`mode == 0` uses default `0o755`)
- `nanocell_session_vfs_remove(session, path, flags /* PRIVILEGED|RECURSIVE|FORCE|DIR_ONLY|FILE_ONLY */, out_error) -> int32_t`
- `nanocell_session_vfs_rename(session, old_path, new_path, flags /* PRIVILEGED */, out_error) -> int32_t`
- `nanocell_session_vfs_copy(session, src_path, dst_path, flags /* PRIVILEGED */, out_error) -> int32_t`
- `nanocell_session_vfs_chmod(session, path, mode, flags /* PRIVILEGED */, out_error) -> int32_t`
- `nanocell_session_vfs_utimes(session, path, atime_ms, mtime_ms, flags /* PRIVILEGED */, out_error) -> int32_t`
- `nanocell_session_vfs_link(session, target_or_existing, link_path, flags /* PRIVILEGED|SYMLINK */, out_error) -> int32_t`
- `nanocell_session_vfs_readlink(session, path, flags /* PRIVILEGED */, out_error) -> NanocellBuffer`
- `nanocell_session_vfs_realpath(session, path, flags /* PRIVILEGED */, out_error) -> NanocellBuffer`
- `nanocell_session_vfs_seed(session, seed_json, out_error) -> int32_t` (atomic batch write; relative `baseDir` resolves against `workDir`; `{ baseDir?, privileged?: true, files: Record<path, string | { content, encoding?: "utf8"|"base64", mode? }> }`)

### 3.8 PTC Tools, WIT PTC Tools, Staged Tools, Shell Commands & Reply Sinks (15)

**Reply Sinks (5)**:
- `nanocell_reply_set_json(reply_sink, json_ptr, json_len) -> void`
- `nanocell_reply_set_text(reply_sink, text_ptr, text_len) -> void`
- `nanocell_reply_set_binary(reply_sink, media_type_ptr, media_type_len, data_ptr, data_len) -> void`
- `nanocell_reply_set_error(reply_sink, err_ptr, err_len) -> void`
- `nanocell_cli_reply_set(reply_sink, exit_code, stdout_ptr, stdout_len, stderr_ptr, stderr_len) -> void` (leaving `reply_sink` unset signals unhandled → Bash POSIX `127`)

**PTC Tools & WIT PTC Tools (7)**:
- `nanocell_session_ptc_set_tools(session, req_json, out_error) -> int32_t` (`{ mode?: "upsert"|"replace" (default "upsert"), parseOptions?: { defaultNamespace?, defaultNamespaceDescription?, preset? }, tools?: <any supported JSON/MCP/OpenAI/Anthropic/Nanocell payload> }`; manages host-callback PTC specs only and leaves registered **WIT PTC Tools** intact)
- `nanocell_session_ptc_register_wasip3_file(session, wasm_path, opts_json, out_error) -> NanocellBuffer` (loads and reflects a WASI 0.3 `.wasm` **WIT PTC Tool** component file, including typed `stream<T>` payloads — `stream<u8>`, `stream<string>`, `stream<list<string>>`, `stream<list<u8>>`, and scalar streams — plus fixed-length lists and maps; rejects empty `wasm_path` with `NANOCELL_ERR_INVALID_ARG`; `opts_json`: `{ componentName? (default "wit-component"), namespace?, interfaceFilter?, witSource?, preset?, maxBinaryInputBytes? }`; returns `{ tools: PtcToolSpec[], stats: AotLoadStats }`)
- `nanocell_session_ptc_register_wasip3_bytes(session, wasm_bytes, opts_json, out_error) -> NanocellBuffer` (same as above from raw bytes; rejects empty `wasm_bytes` with `NANOCELL_ERR_INVALID_ARG`)
- `nanocell_session_ptc_remove_tools(session, req_json, out_error) -> int32_t` (`{ names?: string[], namespaces?: string[], witComponents?: string[], witNamespaces?: string[], clearAll?: bool, resetUsage?: bool }`; `clearAll: true` clears both host PTC tools and **WIT PTC Tools**)
- `nanocell_session_ptc_inspect(session, req_json, out_error) -> NanocellBuffer` (`{ action: "list"|"listNamespaces"|"listSpecs"|"renderAll"|"renderNamespace"|"generateStubs"|"generateFiles"|"usageSnapshot"|"search"|"renderSearch"|"schemas"|"searchToolSchema", namespace?: string, language?: "ts"|"py", full?: bool, query?: string, limit?: usize, includePreset?: bool, format?: "agent"|"ts"|"py", strict?: bool, includeSearchTool?: bool }`)
- `nanocell_session_ptc_restore_usage(session, snapshot_json, out_error) -> int32_t` (restores a `PtcUsageSnapshot` JSON previously exported by `ptc_inspect` `action: "usageSnapshot"`)
- `nanocell_session_ptc_set_handler(session, callback, user_data) -> int32_t`

**Staged Tools (2)**:
- `nanocell_session_staged_set_tools(session, req_json, out_error) -> int32_t` (`{ mode: "upsert"|"replace"|"remove"|"clear", specs?: StagedToolSpec[], names?: string[] }`, see §4.8)
- `nanocell_session_staged_set_handler(session, callback, user_data) -> int32_t`

**Shell Commands (1)**:
- `nanocell_session_cli_set_handler(session, commands_json, callback, user_data, out_error) -> int32_t` (`commands_json`: JSON array of command names synchronized into read-only `/usr/bin` and bridged into the **Wasm-Linux Backend** over vsock `kwbox cmd`; passing `callback == NULL` drains in-flight calls and removes those `/usr/bin` stubs)

---

## 4. Key JSON Schemas

### 4.1 `RuntimeConfig` (`nanocell_runtime_create`) & `RuntimeStats` (`nanocell_runtime_stats`)

All fields in `RuntimeConfig` are optional; passing `NULL` / `0` (or `"{}"`) uses defaults.

```json
{
  "wasmDir": "/path/to/toolbox/wasm",
  "aotCache": true,
  "aotCacheDir": null,
  "epochTickMs": 10,
  "totalMemoryLimitBytes": 536870912,
  "defaultMemoryLimitBytes": null,
  "poolingAllocator": false,
  "disabledWasm": [],
  "workerThreads": null,
  "stagingRoot": null,
  "cleanStagingRootOnStart": false
}
```

- `totalMemoryLimitBytes`: **Elastic Memory Pool** ceiling shared across all concurrent WASI stores (default `512 MiB`). When `defaultMemoryLimitBytes` is omitted, the per-store cap is automatically derived from `totalMemoryLimitBytes` (`256 MiB` for a `512 MiB` pool).
- `disabledWasm`: toolbox component names (e.g. `"curl"`, `"git"`) or embedded interpreters (`"monty"`, `"quickjs"`) to disable process-wide.
- `workerThreads`: Tokio worker thread count (defaults to `max(cpus / 2, 1)`).
- `cleanStagingRootOnStart`: when `true` and `stagingRoot` is set, removes stale `nanocell-stage-*` subdirectories on startup.

`nanocell_runtime_stats` returns:

```json
{
  "totalMemoryLimitBytes": 536870912,
  "defaultMemoryLimitBytes": 268435456,
  "memoryUsedBytes": 0
}
```

### 4.2 `SessionConfig` (`nanocell_session_create`)

All fields are optional; passing `NULL` / `0` (or `"{}"`) uses defaults. See §4.3 (`fsPolicy`), §4.4 (`networkPolicy`), §4.5 (`os`), and §4.7 (`mounts`) for full nested schemas.

```json
{
  "vfsBackend": "sqlite",
  "sqliteFilename": ":memory:",
  "workDir": "/work",
  "homeDir": "/root",
  "timezone": "Asia/Shanghai",
  "env": { "NODE_ENV": "production" },
  "quota": { "maxFileSize": null, "maxTotalSize": null, "maxNodes": null },
  "mounts": [
    { "kind": "host", "hostDir": "/path/to/repo", "guestPath": "/work", "mode": "cow", "upperDbFilename": ":memory:", "validateWindowsFilenames": false },
    { "kind": "memory", "guestPath": "/scratch", "quota": { "maxTotalSize": 67108864 }, "excludeFromDiff": true }
  ],
  "files": {
    "config.json": "{\"env\":\"prod\"}\n",
    "bin/run.sh": { "content": "#!/bin/sh\necho hi\n", "encoding": "utf8", "mode": 493 }
  },
  "fsPolicy": { "defaultAccess": "rw", "rules": [] },
  "networkPolicy": { "allowNetwork": true, "blockPrivateNetworks": true },
  "devices": { "randomSeed": null },
  "registerShellInterpreters": true,
  "extraJsStdlibDir": null,
  "extraPyStdlibDir": null,
  "memoryLimitBytes": null,
  "maxOutputBytes": 262144,
  "maxOpenHandles": null,
  "maxConcurrentPtc": 8,
  "maxPtcBinaryInputBytes": 16777216,
  "presetPtcTools": null,
  "os": null
}
```

- **Default `/tmp` tmpfs**: Whenever `workDir != "/tmp"` and `homeDir != "/tmp"`, sessions automatically mount an ephemeral in-memory `/tmp` tmpfs (honoring `quota`, excluded from `snapshot_diff`, participating in `snapshot_rollback`, paired with default `TMPDIR=/tmp`).
- **`timezone` & `env`**: `env` supplies default environment variables injected into every execution (`HOME` and `TMPDIR` are populated automatically if unset); `timezone` sets `TZ` (and Monty's `OsPolicy.timezone` via bundled IANA tzdb) unless overridden per-execution in `SessionExecRequest.env`.
- **`os`**: Optional **OS Sandbox** configuration (§4.5). Defaults to `null` (disabled: zero startup overhead, zero RAM, zero downloads).
- **Native shell interpreters**: When `registerShellInterpreters` is `true` (default), `python3`/`python` execute via in-process Rust Monty and `node`/`qjs`/`js`/`ts`/`tsx` execute via in-process Rust QuickJS-NG directly through `CoreExecutor` / `nanocell-engine` native command dispatch.
- **DevFS forward compatibility**: Standard POSIX devices (`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/dev/random`, `/dev/tty`, `/dev/stdin|stdout|stderr`, `/dev/fd/*`) and Bash `<(...)`/`>(...)` pipes work out of the box and respect explicit `/dev/*` rules in `fsPolicy`.

### 4.3 `FsPolicyConfig` (`nanocell_session_set_fs_policy`, `SessionConfig.fsPolicy`, `SessionExecRequest.fsPolicyOverride`)

```json
{
  "defaultAccess": "deny",
  "rules": [
    { "prefix": "/work", "access": "rw" },
    { "prefix": "/work/readonly", "access": "ro" },
    { "prefix": "/work/browse", "access": "list" },
    { "prefix": "/work/secrets", "access": "deny" },
    { "prefix": "/dev/urandom", "access": "deny" }
  ]
}
```

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `defaultAccess` | `"rw" \| "ro" \| "list" \| "deny"` | `"rw"` | Fallback access level when no rule prefix matches |
| `rules` | `Array<{ prefix: string, access: "rw" \| "ro" \| "list" \| "deny" }>` | `[]` | Normalized path-prefix rules; **longest matching prefix wins** (exact match or child subpath) |

- `"rw"`: full read/write/metadata access. `"ro"`: read/list/stat allowed; mutations fail with `NANOCELL_ERR_POLICY` (`EROFS`). `"list"`: browse-only (`stat`/`lstat`/`exists`/`list_dir`/`readlink`/`realpath` allowed; content reads & mutations fail). `"deny"`: hidden and blocked (`exists` returns `0`).
- Whenever `defaultAccess != "rw"` or `rules` is non-empty, `/usr/bin`, `/usr/lib/nanocell`, `<homeDir>/nanocell/tools`, and active user `virtualFiles`/`virtualHostDir` mounts are automatically granted `"ro"` unless overridden by an explicit rule on the same prefix.
- Passing `policy_json_len == 0` to `nanocell_session_set_fs_policy` resets to unrestricted `{ "defaultAccess": "rw", "rules": [] }`.

### 4.4 `NetworkPolicy` (`nanocell_session_set_network_policy`, `SessionConfig.networkPolicy`, `SessionExecRequest.networkPolicyOverride`)

```json
{
  "allowNetwork": true,
  "blockPrivateNetworks": true,
  "defaultDeny": true,
  "allowDomains": ["api.example.com", "*.github.com"],
  "denyDomains": ["internal.github.com"],
  "allowCidrs": ["203.0.113.0/24"],
  "denyCidrs": ["203.0.113.42/32"],
  "proxyUrl": "http://127.0.0.1:7890"
}
```

- Enforced across Core Sandbox (`fetch`, `curl`/`wget`/`xh`, Python `http.client`/`urllib`/`requests`, WASI 0.3 plugins) AND **Wasm-Linux Backend** guest IPv4 networking (SLiRP NAT).
- On the **Native OS Backend**, network enforcement is intentionally coarse-grained at OS isolation boundaries: `allowNetwork: false` (or `defaultDeny: true` with both `allowDomains` and `allowCidrs` empty) fails closed by disabling OS-level networking (`--unshare-net` on Linux, Seatbelt network deny on macOS, omitted `internetClient` capability on Windows AppContainer); on Windows AppContainer, `blockPrivateNetworks: true` also omits the `privateNetworkClientServer` capability. Fine-grained per-domain, per-CIDR, or HTTP proxy filtering requires **Core Sandbox** or the **Wasm-Linux Backend** (`wasm-os`).
- Evaluation order (highest to lowest): `allowNetwork == false` → `denyDomains`/`denyCidrs` → `allowDomains`/`allowCidrs` → `blockPrivateNetworks` → `defaultDeny`.
- Passing `policy_json_len == 0` to `nanocell_session_set_network_policy` returns `NANOCELL_ERR_INVALID_ARG`; pass `"{}"` to reset to defaults.

### 4.5 `OsSandboxConfig` (`SessionConfig.os`), `OsControlRequest` & `OsSandboxStatus` (`nanocell_session_os_control`)

```json
{
  "enabled": true,
  "backend": "wasm-os",
  "mountPath": "/work",
  "cacheDir": null,
  "dataDir": null,
  "wasmOs": {
    "distro": "debian",
    "memoryMib": 256,
    "cpus": 1,
    "jit": true,
    "persist": true,
    "bundlePath": null,
    "distroPath": null,
    "distroCacheDir": null,
    "artifactBaseUrl": null,
    "offline": false,
    "network": true
  },
  "native": {
    "driver": "auto",
    "hostWorkDir": null,
    "network": true,
    "extraReadOnlyPaths": [],
    "extraWritablePaths": [],
    "denyPaths": [],
    "bwrapBinary": null,
    "seatbeltBinary": null,
    "maxProcesses": 64,
    "memoryLimitBytes": null
  }
}
```

- **`backend`**:
  - `"wasm-os"` (default): Portable pure-Rust **Wasm-Linux Backend** running a real Linux micro-VM (`unkernel`) on Wasmtime 51 with Cranelift guest JIT enabled by default (`jit: true`), direct 9P2000.L over Nanocell's `SharedVfs`/`PolicyVfs` (automatically mirroring `homeDir`, `/usr/lib/nanocell`, dynamic mounts, and non-OS top-level VFS directories while preserving `/run/kw/bin` on `PATH` overrides), `/bin/bash` preference with non-shell inline shebang wrapping, SLiRP NAT over `NetworkPolicy`, compact SQLite sparse persistent disk (`persist`), and `kwbox cmd` host command bridge (with deadlock-free live 9P mount sync on reentrant `nanocell_session_mount`). External `unkernel.wasm` (GPL-2.0-only) and Linux rootfs images are never bundled into MIT release binaries; load from local `bundlePath`/`distroPath` (`offline: true`) or let Nanocell download on demand with SHA-256 verification into `<cacheDir>/os-images`.
  - `"native"`: Host-process **Native OS Backend** — Linux `bwrap`, macOS `seatbelt` (`/usr/bin/sandbox-exec`), or zero-driver user-mode Windows `AppContainer` + `Job Object` + NTFS ACL (no admin privileges or signed kernel driver required).
  - `"auto"`: Selects `native` on Linux/macOS (falling back to `wasm-os`), and selects `wasm-os` on Windows so POSIX/Linux workloads remain portable by default.
- **Configuration validation & backend-specific fields**:
  - `mountPath`: defaults to `"/work"`; `mountPath: "/"` is rejected eagerly at `nanocell_session_create` with `NANOCELL_ERR_INVALID_ARG`.
  - `wasmOs.memoryMib`: guest RAM in MiB (`48..=2048`, default `256`), validated eagerly at `nanocell_session_create`.
  - `wasmOs.cpus`: virtual CPU count (`1..=16`, default `1`), validated eagerly at `nanocell_session_create`.
  - `wasmOs.persist`: `bool | string | null` (`true` / omitted enables default per-distro SQLite sparse disk under `<dataDir>/os`, `false` disables persistence, and a non-empty string opens that explicit disk path — returning an error if unusable instead of silently falling back).
  - `native.maxProcesses` & `native.memoryLimitBytes`: enforced on Windows via Job Object limits; ignored on Unix (`bwrap` / `seatbelt`).
- **POSIX auto-routing safety**: Automatic Core → OS routing uses a shell-aware command-position tokenizer (skipping comments, quoted strings, and heredocs) and ONLY engages when the resolved OS backend is POSIX-compatible (`wasm-os`, `bwrap`, or `seatbelt`). Windows `AppContainer` (`driver: "appcontainer"`) executes explicit `runtime: "os"` / `#!os` commands and never intercepts POSIX Bash/JS/Python scripts.
- **`nanocell_session_os_control` response (`OsSandboxStatus`)**:

```json
{
  "enabled": true,
  "available": true,
  "backend": "wasm-os",
  "booted": true,
  "distro": "debian",
  "jit": {
    "enabled": true,
    "compiled": 42,
    "live": 38,
    "maxLive": 38,
    "freed": 4,
    "failed": 0,
    "compileMs": 148.2
  }
}
```

### 4.6 `SessionExecRequest` & `NanocellExecOutput.meta_json`

**Request (`req_json`)**:
- `code`, `runtime` (`"auto" | "ts" | "js" | "py" | "bash" | "os"`, omitting or passing `null` defaults to `"auto"`; unknown values or unknown fields return `NANOCELL_ERR_INVALID_ARG`), `args` (`string[]`), `cwd`, `env`, `filename`
- `timeoutMs` (`0` disables timeout, `null`/omitted defaults to `60000`), `memoryLimitBytes`, `maxOutputBytes`, `maxOpenHandles`
- `atomic`, `rollbackOnNonZeroExit`, `captureOutput` (default `true`; set `false` when consuming purely via `on_output`)
- `fallbackToOs` (default `true`; controls automatic Core → OS routing/escalation when a POSIX OS Sandbox is enabled)
- `fsPolicyOverride` (optional `FsPolicyConfig` per §4.3, applied zero-copy to this execution only)
- `networkPolicyOverride` (optional `NetworkPolicy` per §4.4, applied to this execution only)
- `quickjs`: `{ maxStackSizeBytes?, wrapAsyncIife? }`
- `monty`: `{ maxRecursionDepth?, inputsJson? }`

**Metadata Result (`out_result.meta_json`)**:
- `runtime` (`"ts" | "js" | "py" | "bash" | "os"`), `exitCode`, `valueJson`, `error`
- `stdoutTruncated`, `stderrTruncated`, `timedOut`, `aborted`, `durationMs`
- `peakOpenHandles`, `leakedHandlesAfterTeardown`
- `networkBlockedCount`, `networkBlockedTargets`
- `escalationHint` (optional structured Core → OS diagnostic string: `"command-not-found" | "interpreter-unsupported" | "tool-unsupported" | "quickjs-unsupported" | "monty-unsupported"`)
- `escalatedFrom` (optional `"bash" | "ts" | "js" | "py"` present when execution automatically escalated to **OS Sandbox**)
- `signal` (optional POSIX termination signal number from **OS Sandbox**)

### 4.7 `MountSpec` (`nanocell_session_mount` & `SessionConfig.mounts[]`)

| `kind` | Required Fields | Optional Fields | Behavior |
| :--- | :--- | :--- | :--- |
| `"host"` | `hostDir`, `guestPath` | `mode` (`"cow"` default or `"ro"`), `upperDbFilename`, `quota`, `validateWindowsFilenames` (defaults to `true` on Windows, `false` on Unix) | Attaches a **Host Mount**; `cow` supports **Overlay** diff/commit/discard |
| `"memory"` | `guestPath` | `quota`, `excludeFromDiff` (default `false`) | Attaches an ephemeral **Memory Mount** (inherits session `quota`; set `excludeFromDiff: true` for `tmpfs` semantics) |
| `"alias"` | `guestPath`, `targetGuestPath` | — | Attaches an **Alias Mount** sharing the exact underlying **Host Mount** instance |
| `"virtualFiles"` | `guestPath`, `files` (`Record<relPath, string>`) | `mode` (default `0o644`) | Attaches a read-only **Virtual Mount** excluded from snapshots, diffs, revisions, and GC |
| `"virtualHostDir"` | `guestPath`, `hostDir` | — | Attaches a read-only host directory as a **Virtual Mount** (e.g. `/usr/lib/nanocell/ext/*`) |

Reserved mount targets (`"/"`, `"/dev"`, `"/dev/*"`) are unconditionally rejected with `NANOCELL_ERR_INVALID_ARG`.

### 4.8 `StagedToolSpec` & `StagedInvocation` (`nanocell_session_staged_*`)

```json
{
  "name": "convert_media",
  "namespace": "media",
  "description": "Transcode an input media file into a target output path",
  "parametersSchema": { "type": "object", "properties": { "src": { "type": "string" }, "dst": { "type": "string" } } },
  "pathFields": [
    { "field": "src", "role": "inputFile", "required": true },
    { "field": "dst", "role": "outputFile", "required": true }
  ],
  "limits": {
    "maxInputFileBytes": 52428800,
    "maxTotalInputBytes": 104857600,
    "maxOutputFileBytes": 52428800,
    "maxTotalOutputBytes": 104857600,
    "maxOutputFiles": 64,
    "timeoutMs": 120000,
    "maxConcurrent": 4
  }
}
```

- `pathFields[].role`: `"inputFile" | "inputDir" | "inputFileArray" | "outputFile" | "outputDir"` (`field` supports dot-notation).
- `StagedInvocation` passed to `NanocellStagedCallback`:
  `{ "tool": string, "stagingDir": string, "stagedArgs": object, "inputMappings": Record<vfsPath, hostPath>, "outputMappings": Record<vfsPath, hostPath>, "timeoutMs": uint64 }`.

### 4.9 `SessionAuditEvent` (`NanocellAuditCallback`)

| `kind` | Fields |
| :--- | :--- |
| `"fs.denied"` | `ts`, `path`, `op`, `reason` |
| `"exec.start"` | `ts`, `runtime`, `cwd` |
| `"exec.end"` | `ts`, `runtime`, `exitCode`, `durationMs` |
| `"exec.timeout"` | `ts`, `runtime`, `timeoutMs`, `durationMs` |
| `"exec.abort"` | `ts`, `runtime`, `durationMs` |
| `"tool.call"` | `ts`, `command`, `args`, `exitCode`, `durationMs` |
| `"ptc.call"` | `ts`, `tool`, `ok`, `durationMs` |
| `"mount.mounted"` | `ts`, `mountKind`, `guestPath`, `hostDir?`, `mode?` |
| `"mount.unmounted"` | `ts`, `guestPath` |
| `"network.blocked"` | `ts`, `runtime`, `count`, `targets` |

### 4.10 VFS, Snapshot, Overlay & Tool Return JSON Schemas

| Type | Returned By | Exact JSON Fields |
| :--- | :--- | :--- |
| `RuntimeStats` | `runtime_stats` | `{ "totalMemoryLimitBytes", "defaultMemoryLimitBytes", "memoryUsedBytes" }` |
| `OsSandboxStatus` | `session_os_control` | `{ "enabled", "available", "backend"?, "driver"?, "booted", "distro"?, "jit"? }` |
| `VfsStat` | `vfs_stat` | `{ "ino", "type": "file"\|"dir"\|"symlink", "mode", "size", "uid", "gid", "nlink", "atimeMs", "mtimeMs", "ctimeMs", "rev" }` |
| `VfsDirent` | `vfs_list_dir` | `{ "name", "type": "file"\|"dir"\|"symlink", "ino" }` |
| `VfsChange` | `vfs_changes_since` | `{ "rev", "path", "op": "create"\|"modify"\|"delete"\|"chmod"\|"rename", "type": "file"\|"dir"\|"symlink", "mtimeMs" }` |
| `SnapshotInfo` | `snapshot_create`, `snapshot_list` | `{ "id", "name": string\|null, "rev", "createdAt", "nodeCount" }` |
| `DiffEntry` | `snapshot_diff`, `overlay_diff` | `{ "path", "kind": "added"\|"modified"\|"deleted", "type": "file"\|"dir"\|"symlink", "oldSize"?, "newSize"?, "oldHash"?, "newHash"? }` |
| `CommitResult` | `overlay_commit` | `{ "added", "modified", "deleted" }` |
| `GcResult` | `vfs_gc` | `{ "removedBlobs", "freedBytes" }` |
| `AotLoadStats` | `runtime_register_wasip3_{file,bytes}` | `{ "name", "wasmBytes", "cwasmBytes", "cacheHit", "compileMs", "loadMs" }` |
| `WitPtcRegisterResult` | `session_ptc_register_wasip3_{file,bytes}` | `{ "tools": PtcToolSpec[], "stats": AotLoadStats }` |
| `PtcToolSpec` | `ptc_inspect` (`listSpecs`), `WitPtcRegisterResult.tools[]` | `{ "name", "namespace"?, "namespaceDescription"?, "description", "parametersSchema", "outputSchema"?, "returnsBinary", "maxBinaryInputBytes"?, "preset" }` *(camelCase)* |
| `PtcSearchMatch` | `ptc_inspect` (`search`) | `{ "name", "ptc_call", "description", "input_schema", "output_schema"?, "namespace", "tool_name", "catalog_key", "dispatch_name", "preset", "score" }` *(snake_case)* |
| `PtcToolSchemaEntry` | `ptc_inspect` (`schemas`, `searchToolSchema`) | `{ "name", "description", "input_schema", "output_schema"?, "namespace"?, "tool_name"?, "catalog_key"?, "dispatch_name"?, "preset"? }` *(snake_case; optional metadata omitted when `strict: true`)* |
| `PtcUsageSnapshot` | `ptc_inspect` (`usageSnapshot`), `ptc_restore_usage` | `{ "seq", "entries": Record<catalogKey, { "totalCalls", "recentEma", "lastSeq" }> }` |

---

## 5. Thread Safety, Reentrancy & Free-Mount Composition Pattern

- **Concurrent sessions**: Multiple `NanocellSessionHandle` instances share one `NanocellRuntimeHandle` safely across threads.
- **Callback reentrancy**: During `nanocell_session_exec`, the engine acquires the VFS lock only for individual filesystem calls and **never holds `vfs` or `mount_root` locks while invoking host PTC, Staged, or Shell Command callbacks**. Hosts may safely call `nanocell_session_mount`, `nanocell_session_unmount`, `nanocell_session_list_mounts`, or `nanocell_session_vfs_*` directly from inside a host callback with zero deadlock risk.
- **Recommended dynamic mount approval pattern**: Hosts that want agent-initiated host directory access register a **PTC Tool** (for QuickJS/Monty) and/or a **Shell Command** (for Bash and **Wasm-Linux Backend**) with their own schema (for instance, logical workspace identifiers instead of raw host paths). After host-side approval, the callback calls `nanocell_session_mount` (and `nanocell_session_set_fs_policy` when widening a default-deny policy) directly; subsequent statements in the same execution immediately observe both the newly mounted directory and live policy update.

---

## 6. Intentional Differences from the TypeScript SDK

Hosts porting patterns from `@nanocell/core` should note these deliberate C-ABI v4 differences:

| Capability | TypeScript SDK (`@nanocell/core`) | C-ABI FFI v4 (`nanocell-ffi`) | Rationale |
| :--- | :--- | :--- | :--- |
| **OS Sandbox** outer layer | `@nanocell/runtime-wasm-os` (Node.js 24+ JSPI), `NativeOsSandboxRuntime` (Unix), `DockerRuntime` | Pure-Rust `crates/nanocell-os` (`wasm-os` on Wasmtime 51 with Cranelift JIT + `native` `bwrap`/`seatbelt`/Windows `AppContainer`) | Zero Node.js dependency, portable Linux + zero-driver Windows native isolation; explicit Docker sidecars stay host-composed ([ADR 0006](./adr/0006-rust-os-sandbox-and-ffi-v4.md)) |
| Standalone VFS handles | Exports standalone `NativeVfs`, `OverlayVfs`, `MountVfs` | Session-centric only (`NanocellSessionHandle`) | Avoids cross-FFI dangling borrows & foreign-GC ordering bugs ([ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)) |
| Scoped policy views | `cell.withPolicy(policy)` returns a `NanocellPolicyView` | `nanocell_session_set_fs_policy` + `SessionExecRequest.fsPolicyOverride` | Flat handle graph; concurrent zero-copy per-exec policy isolation ([ADR 0003](./adr/0003-policy-override-over-view-handles.md)) |
| Overlay target selection | Optional `guestPath` falls back to implicit `primary_mount` | Explicit `guest_path` required; rejects non-`cow` mounts | Prevents silent empty commits or wrong-mount writes when multiple overlays exist |
| Agent mount approval | Built-in `mountApproval`, `nanocell-mount`, `ptc.requestMount` | Composed by host via `session_mount` + PTC / Shell Command callbacks | Decouples mechanism from host approval UX and avoids exposing raw host paths to guests |
| Custom `/dev/*` devices | `devices` callback bridge | Standard POSIX `/dev/*` + `devices.randomSeed` + `/dev/*` policy rules (`customDevices: false`) | Avoids stateful cross-FFI device descriptor tables while preserving additive extension points |
| Low-level Inode handles | Exposed on `@nanocell/native` (`openInode`, etc.) | Excluded | Only needed by internal WASI/9p drivers; path-based range I/O covers host needs |
| Named sandbox directory store | `sandbox-store.ts` (`~/.local/share/nanocell/sandboxes`) | Left to host / upper-layer SDK | Application-level directory layout policy rather than sandbox kernel primitive |
| Staged External Tools | Not currently exposed on TS SDK | Built-in (`nanocell_session_staged_*`) | First-class Rust staging bridge for heavy external host binaries |
