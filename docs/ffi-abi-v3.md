# Nanocell C-ABI FFI v3 Contract

> English | [简体中文](./ffi-abi-v3.zh-CN.md)

This document specifies the cross-language C-ABI v3 contract (`NANOCELL_FFI_ABI_VERSION = 3`) for `crates/nanocell-ffi` and `crates/nanocell-ffi/include/nanocell_ffi.h`. It is designed for zero-Node.js host embeddings (C# `LibraryImport`, C/C++, Go cgo, Python ctypes/cffi) exposing the full pure-Rust **Core Sandbox** runtime.

All domain terms follow [GLOSSARY.md](../GLOSSARY.md). Architectural rationales are recorded in [docs/adr/](./adr/).

---

## 1. Design Principles & Handle Topology

- **Flat handle graph**: Only three opaque owned handles exist across the C-ABI boundary: `NanocellRuntimeHandle`, `NanocellSessionHandle`, and `NanocellAbortHandle`. `NanocellSessionHandle` is the sole aggregate root for VFS state, mounts, overlays, snapshots, policies, and tools (see [ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)).
- **Zero-copy binary hot paths + structured JSON control plane**: Binary payloads (`read`, `write`, `read_range`, `write_range`, `exec` stdin/stdout/stderr, raw WASI 0.3 `.wasm` bytes) pass as raw `(const uint8_t* ptr, size_t len)` slices and `NanocellBuffer` values. Structured configs, metadata, and discriminated operations use UTF-8 camelCase JSON (see [ADR 0002](./adr/0002-ffi-v2-abi-design-and-merge-rules.md) and [ADR 0004](./adr/0004-core-os-sandbox-model-and-ffi-v3.md)).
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
| `NANOCELL_ERR_NOT_SUPPORTED` | `-6` | Unsupported operation (e.g., overlay commit on a `ro` mount) |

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

- `code`: POSIX `VfsErrorCode` (e.g. `ENOENT`, `EEXIST`, `EISDIR`, `ENOTDIR`, `ENOTEMPTY`, `EINVAL`, `EACCES`, `EROFS`, `ENOSPC`, `ELOOP`, `ENAMETOOLONG`, `EFBIG`, `EIO`) or domain error code (`INVALID_ARG`, `POLICY_DENIED`, `NOT_SUPPORTED`, `RUNTIME_ERR`, `PANIC`).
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

```c
/* Example: privileged recursive write creating parent dirs with 0755 mode */
uint32_t write_flags = NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE;
nanocell_session_vfs_write(sess, path, path_len, data, data_len, 0755u, write_flags, &err);

/* Example: lstat (do not follow final symlink) under default Policy-Enforced Access */
NanocellBuffer st = nanocell_session_vfs_stat(sess, link_path, link_len, NANOCELL_VFS_FLAG_NOFOLLOW, &err);

/* Example: force-remove a directory tree (rm -rf equivalent) */
uint32_t rm_flags = NANOCELL_VFS_FLAG_RECURSIVE | NANOCELL_VFS_FLAG_FORCE;
nanocell_session_vfs_remove(sess, dir_path, dir_len, rm_flags, &err);
```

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

## 3. Complete Exported Function Inventory (66 Exports)

### 3.1 Metadata & Memory Management (4)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_ffi_abi_version` | `() -> uint32_t` | Returns `3` |
| `nanocell_ffi_capabilities_json` | `() -> NanocellBuffer` | Capability & build metadata JSON (`abiVersion`, `crateVersion`, `targetTriple`, `buildProfile`, `gitSha`, `runtimes`: `["ts","js","py","bash"]`, `ptc`, `binarySafePtc`, `stagedExternalTools`, `networkPolicy`, `wasip3Plugins`, `wasip3Http`, `hostMounts`, `overlayCow`, `snapshots`, `streamingOutput`, `shellCommands`, `shellInterpreters`, `audit`, `customDevices: false`, and authoritative WASI `toolbox`: `{ wasmFiles, coreutilsCommands, nativeBuiltinCommands, wasmToolboxCommands, defaultCommands }`) |
| `nanocell_buffer_free` | `(NanocellBuffer buf) -> void` | Idempotent for empty buffers |
| `nanocell_exec_output_free` | `(NanocellExecOutput out) -> void` | Frees all three `NanocellExecOutput` buffers |

### 3.2 Runtime, WASI 0.3 Plugins & Cancellation (8)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_runtime_create` | `(config_json, out_error) -> NanocellRuntimeHandle*` | See §4.1 `RuntimeConfig` (`wasmDir`, `aotCache`, `aotCacheDir`, `epochTickMs`, `defaultMemoryLimitBytes`, `poolingAllocator`, `disabledWasm`, `workerThreads`, `stagingRoot`, `cleanStagingRootOnStart`) |
| `nanocell_runtime_destroy` | `(runtime) -> void` | Caller must destroy all sessions first |
| `nanocell_runtime_register_wasip3_file` | `(runtime, cmd_name, wasm_path, opts_json, out_error) -> NanocellBuffer` | Registers a WASI 0.3 CLI component (`wasi:cli/run` + `wasi:http/client`); `opts_json` supports `argvPrefix`, `componentName`, `aliases`; returns `AotLoadStats` JSON |
| `nanocell_runtime_register_wasip3_bytes` | `(runtime, cmd_name, wasm_bytes, opts_json, out_error) -> NanocellBuffer` | Same as above from raw bytes; returns `AotLoadStats` JSON |
| `nanocell_abort_create` | `(runtime) -> NanocellAbortHandle*` | Unified cancellation handle covering in-process scripts (QuickJS/Monty) and Wasmtime Bash/WASI |
| `nanocell_abort_trigger` | `(abort) -> void` | Thread-safe; triggers in-process abort flag + Wasmtime epoch interrupt |
| `nanocell_abort_destroy` | `(abort) -> void` | Releases abort handle |
| `nanocell_cancel_is_requested` | `(token) -> uint8_t` | Returns `1` if cancelled, `0` otherwise |

### 3.3 Session Lifecycle, Policies, Audit & Command Catalog (7)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_create` | `(runtime, config_json, out_error) -> NanocellSessionHandle*` | See §4.2 `SessionConfig` schema |
| `nanocell_session_destroy` | `(session) -> void` | Aborts active executions and drains all callbacks before drop |
| `nanocell_session_abort_all` | `(session) -> int32_t` | Cancels all active executions & in-flight callbacks on `session` |
| `nanocell_session_set_fs_policy` | `(session, policy_json, out_error) -> int32_t` | Hot-updates `FsPolicyConfig` (§4.3) + `/dev` device policy checker while preserving automatic `ro` rules on built-in virtual directories; empty slice resets to unrestricted `rw` |
| `nanocell_session_set_network_policy` | `(session, policy_json, out_error) -> int32_t` | Hot-updates outbound `NetworkPolicy` (§4.4); non-empty JSON required (pass `"{}"` to reset to defaults) |
| `nanocell_session_set_audit_handler` | `(session, callback, user_data) -> int32_t` | Installs/clears real-time JSON audit sink (see §4.8 `SessionAuditEvent`) |
| `nanocell_session_list_commands` | `(session, out_error) -> NanocellBuffer` | Sorted JSON array of all commands visible in `/usr/bin` (WASI toolbox + dynamic WASI 0.3 plugins + native shell interpreters + registered **Shell Commands**) |

### 3.4 Execution (1)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_exec` | `(runtime, session, req_json, stdin_ptr, stdin_len, abort_handle, on_output, output_user_data, out_result, out_error) -> int32_t` | Blocking Core Sandbox execution across `auto`, `ts`, `js`, `py`, `bash`; populates `NanocellExecOutput`; optional real-time `on_output` stream callback. See §4.5 |

### 3.5 Mounts & Copy-on-Write Overlays (6)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_mount` | `(session, spec_json, out_error) -> int32_t` | Polymorphic tagged JSON mount (`"kind": "host" \| "memory" \| "alias" \| "virtualFiles" \| "virtualHostDir"`). See §4.6 |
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

### 3.8 PTC Tools, Staged Tools, Shell Commands & Reply Sinks (13)

**Reply Sinks (5)**:
- `nanocell_reply_set_json(reply_sink, json_ptr, json_len) -> void`
- `nanocell_reply_set_text(reply_sink, text_ptr, text_len) -> void`
- `nanocell_reply_set_binary(reply_sink, media_type_ptr, media_type_len, data_ptr, data_len) -> void`
- `nanocell_reply_set_error(reply_sink, err_ptr, err_len) -> void`
- `nanocell_cli_reply_set(reply_sink, exit_code, stdout_ptr, stdout_len, stderr_ptr, stderr_len) -> void` (leaving `reply_sink` unset signals unhandled → Bash POSIX `127`)

**PTC Tools (5)**:
- `nanocell_session_ptc_set_tools(session, req_json, out_error) -> int32_t` (`{ mode?: "upsert"|"replace" (default "upsert"), parseOptions?: { defaultNamespace?, defaultNamespaceDescription?, preset? }, tools?: <any supported JSON/MCP/OpenAI/Anthropic/Nanocell payload> }`)
- `nanocell_session_ptc_remove_tools(session, req_json, out_error) -> int32_t` (`{ names?: string[], namespaces?: string[], clearAll?: bool, resetUsage?: bool }`)
- `nanocell_session_ptc_inspect(session, req_json, out_error) -> NanocellBuffer` (`{ action: "list"|"listNamespaces"|"listSpecs"|"renderAll"|"renderNamespace"|"generateStubs"|"generateFiles"|"usageSnapshot", namespace?: string, language?: "ts"|"py" }`)
- `nanocell_session_ptc_restore_usage(session, snapshot_json, out_error) -> int32_t` (restores a `PtcUsageSnapshot` JSON previously exported by `ptc_inspect` `action: "usageSnapshot"`)
- `nanocell_session_ptc_set_handler(session, callback, user_data) -> int32_t`

**Staged Tools (2)**:
- `nanocell_session_staged_set_tools(session, req_json, out_error) -> int32_t` (`{ mode: "upsert"|"replace"|"remove"|"clear", specs?: StagedToolSpec[], names?: string[] }`, see §4.7)
- `nanocell_session_staged_set_handler(session, callback, user_data) -> int32_t`

**Shell Commands (1)**:
- `nanocell_session_cli_set_handler(session, commands_json, callback, user_data, out_error) -> int32_t` (`commands_json`: JSON array of command names synchronized into read-only `/usr/bin`; passing `callback == NULL` drains in-flight calls and removes those `/usr/bin` stubs)

---

## 4. Key JSON Schemas

### 4.1 `RuntimeConfig` (`nanocell_runtime_create`)

All fields are optional; passing `NULL` / `0` (or `"{}"`) uses defaults.

```json
{
  "wasmDir": "/path/to/toolbox/wasm",
  "aotCache": true,
  "aotCacheDir": null,
  "epochTickMs": 10,
  "defaultMemoryLimitBytes": 134217728,
  "poolingAllocator": false,
  "disabledWasm": [],
  "workerThreads": null,
  "stagingRoot": null,
  "cleanStagingRootOnStart": false
}
```

- `disabledWasm`: toolbox component names (e.g. `"curl"`, `"git"`) or embedded interpreters (`"monty"`, `"quickjs"`) to disable process-wide.
- `workerThreads`: Tokio worker thread count (defaults to `max(cpus / 2, 1)`).
- `cleanStagingRootOnStart`: when `true` and `stagingRoot` is set, removes stale `nanocell-stage-*` subdirectories on startup.

### 4.2 `SessionConfig` (`nanocell_session_create`)

All fields are optional; passing `NULL` / `0` (or `"{}"`) uses defaults. See §4.3 (`fsPolicy`), §4.4 (`networkPolicy`), and §4.6 (`mounts`) for full nested schemas.

```json
{
  "vfsBackend": "sqlite",
  "sqliteFilename": ":memory:",
  "workDir": "/work",
  "homeDir": "/root",
  "quota": { "maxFileSize": null, "maxTotalSize": null, "maxNodes": null },
  "mounts": [
    { "kind": "host", "hostDir": "/path/to/repo", "guestPath": "/work", "mode": "cow", "upperDbFilename": ":memory:", "validateWindowsFilenames": false },
    { "kind": "memory", "guestPath": "/scratch", "quota": { "maxTotalSize": 67108864 }, "excludeFromDiff": true }
  ],
  "files": {
    "config.json": "{\"env\":\"prod\"}\n",
    "bin/run.sh": { "content": "#!/bin/sh\necho hi\n", "encoding": "utf8", "mode": 493 }
  },
  "fsPolicy": {
    "defaultAccess": "rw",
    "rules": [
      { "prefix": "/work/secrets", "access": "deny" },
      { "prefix": "/work/ro", "access": "ro" },
      { "prefix": "/work/meta-only", "access": "list" }
    ]
  },
  "networkPolicy": {
    "allowNetwork": true,
    "blockPrivateNetworks": true,
    "defaultDeny": false,
    "allowDomains": [],
    "denyDomains": [],
    "allowCidrs": [],
    "denyCidrs": [],
    "proxyUrl": null
  },
  "devices": { "randomSeed": null },
  "registerShellInterpreters": true,
  "extraJsStdlibDir": null,
  "extraPyStdlibDir": null,
  "memoryLimitBytes": null,
  "maxOutputBytes": 262144,
  "maxOpenHandles": null,
  "maxConcurrentPtc": 8,
  "maxPtcBinaryInputBytes": 16777216,
  "presetPtcTools": null
}
```

- **Default `/tmp` tmpfs**: Whenever `workDir != "/tmp"` and `homeDir != "/tmp"`, sessions automatically mount an ephemeral in-memory `/tmp` tmpfs (honoring `quota`, excluded from `snapshot_diff`, participating in `snapshot_rollback`, paired with default `TMPDIR=/tmp`). Declaring a mount at `"/tmp"` in `mounts` overrides it.
- **Native shell interpreters**: When `registerShellInterpreters` is `true` (default), `python3`/`python` execute via in-process Rust Monty and `node`/`qjs`/`js`/`ts`/`tsx` execute via in-process Rust QuickJS-NG directly through `CoreExecutor` / `nanocell-engine` native command dispatch (with live `BytePipe` streaming, shared `/usr/lib/nanocell` virtual stdlib, `NetworkPolicy`, PTC, and cancellation). To disable either interpreter process-wide across all sessions, include `"monty"` or `"quickjs"` in `RuntimeConfig.disabledWasm`.
- **DevFS forward compatibility**: `NanocellSession` internally owns an independent `VirtualDeviceRegistry` seeded from `devices.randomSeed`. Standard POSIX devices (`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/dev/random`, `/dev/tty`, `/dev/stdin|stdout|stderr`, `/dev/fd/*`) and Bash `<(...)`/`>(...)` pipes work out of the box and respect explicit `/dev/*` rules in `fsPolicy`. Future custom device APIs can be added to `devices` or exported additively without breaking ABI v3.

### 4.3 `FsPolicyConfig` (`policy_json` in `nanocell_session_set_fs_policy`, `SessionConfig.fsPolicy`, `SessionExecRequest.fsPolicyOverride`)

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

**Access Level Semantics**:
- `"rw"`: Full read, write, create, delete, and metadata access.
- `"ro"`: Read file contents, list directories, and inspect metadata; all mutating operations fail with `NANOCELL_ERR_POLICY` (`EROFS`).
- `"list"`: Browse-only — `stat`, `lstat`, `exists`, `list_dir`, `readlink`, and `realpath` are allowed; file content reads (`read`, `read_range`) and all mutations fail with `NANOCELL_ERR_POLICY` (`EACCES` / `EROFS`).
- `"deny"`: Completely hidden and blocked (`exists` returns `0`; all other operations fail with `NANOCELL_ERR_POLICY` / `EACCES`).

**Special Rules**:
- **Auto read-only virtual layers**: Whenever `defaultAccess != "rw"` or `rules` is non-empty, `/usr/bin`, `/usr/lib/nanocell`, `<homeDir>/nanocell/tools`, and active user `virtualFiles` / `virtualHostDir` mounts are automatically granted `"ro"` unless an explicit rule targets that exact prefix.
- **`/dev/*` policy rules**: Explicit rules whose prefix matches `/dev/...` are also enforced by the virtual device policy checker.
- **Empty slice reset**: Passing `policy_json_len == 0` to `nanocell_session_set_fs_policy` resets to unrestricted `{ "defaultAccess": "rw", "rules": [] }`.

### 4.4 `NetworkPolicy` (`policy_json` in `nanocell_session_set_network_policy`, `SessionConfig.networkPolicy`, `SessionExecRequest.networkPolicyOverride`)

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

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `allowNetwork` | `boolean` | `true` | Master outbound HTTP/HTTPS switch (when `false`, all requests are blocked) |
| `blockPrivateNetworks` | `boolean` | `true` | Blocks loopback, link-local, RFC 1918, ULA, CGNAT, and reserved IPv4/IPv6 ranges (including IPv4-mapped IPv6) |
| `defaultDeny` | `boolean` | `false` | When `true`, blocks any destination not explicitly matched by `allowDomains` or `allowCidrs` |
| `denyDomains` | `string[]` | `[]` | Denied domain patterns (highest priority) |
| `allowDomains` | `string[]` | `[]` | Allowed domain patterns (overrides `blockPrivateNetworks` & `defaultDeny`, never overrides `denyDomains`/`denyCidrs`) |
| `denyCidrs` | `string[]` | `[]` | Denied IPv4/IPv6 CIDR blocks or bare IPs (highest priority) |
| `allowCidrs` | `string[]` | `[]` | Allowed IPv4/IPv6 CIDR blocks or bare IPs (overrides `blockPrivateNetworks` & `defaultDeny`, never overrides `denyCidrs`) |
| `proxyUrl` | `string \| null` | `null` | Optional outbound `http://` proxy URL (HTTPS proxy scheme is not supported) |

**Pattern Syntax & Precedence**:
- **Domain patterns**: Case-insensitive, trailing `.` ignored. Exact host (`"example.com"`) matches only that host; leading `*.` or `.` (`"*.example.com"` or `".example.com"`) matches both the apex domain and any subdomain.
- **CIDR entries**: IPv4/IPv6 CIDR (`"192.0.2.0/24"`, `"2001:db8::/32"`) or bare IP (`"10.0.0.1"` → `/32`, `"2001:db8::1"` → `/128`).
- **Evaluation order (highest to lowest)**: `allowNetwork == false` (deny) → `denyDomains` / `denyCidrs` (deny) → `allowDomains` / `allowCidrs` (allow) → `blockPrivateNetworks` (deny private/reserved IPs) → `defaultDeny` (deny if not allowlisted).
- **Empty slice note**: Unlike `nanocell_session_set_fs_policy`, passing `policy_json_len == 0` to `nanocell_session_set_network_policy` returns `NANOCELL_ERR_INVALID_ARG`; pass `"{}"` to reset to defaults.

### 4.5 `SessionExecRequest` & `NanocellExecOutput.meta_json`

**Request (`req_json`)**:
- `code`, `runtime` (`"auto" | "ts" | "js" | "py" | "bash"`, omitting or passing `null` defaults to `"auto"`; unknown values or unknown request fields such as legacy `"tier"` return `NANOCELL_ERR_INVALID_ARG`), `args` (`string[]` forwarded to Bash `$1..$N` and QuickJS/Monty `argv`), `cwd`, `env`, `filename`
- `timeoutMs` (`0` disables timeout, `null`/omitted defaults to `60000`), `memoryLimitBytes`, `maxOutputBytes`, `maxOpenHandles`
- `atomic`, `rollbackOnNonZeroExit`, `captureOutput` (default `true`; set `false` when consuming purely via `on_output` stream callback)
- `fsPolicyOverride` (optional `FsPolicyConfig` per §4.3, applied zero-copy to this execution only)
- `networkPolicyOverride` (optional `NetworkPolicy` per §4.4, applied to this execution only)
- `quickjs`: `{ maxStackSizeBytes?, wrapAsyncIife? }`
- `monty`: `{ maxRecursionDepth?, inputsJson? }`

**Metadata Result (`out_result.meta_json`)**:
- `runtime` (`"ts" | "js" | "py" | "bash"`), `exitCode`, `valueJson`, `error`
- `stdoutTruncated`, `stderrTruncated`, `timedOut`, `aborted`, `durationMs`
- `peakOpenHandles`, `leakedHandlesAfterTeardown`
- `networkBlockedCount`, `networkBlockedTargets`
- `escalationHint` (optional structured **Core Sandbox** → **OS Sandbox** escalation diagnostic string, e.g. `"command-not-found"`, `"interpreter-unsupported"`, `"tool-unsupported"`, `"quickjs-unsupported"`, `"monty-unsupported"`)

### 4.6 `MountSpec` (`nanocell_session_mount` & `SessionConfig.mounts[]`)

| `kind` | Required Fields | Optional Fields | Behavior |
| :--- | :--- | :--- | :--- |
| `"host"` | `hostDir`, `guestPath` | `mode` (`"cow"` default or `"ro"`), `upperDbFilename`, `quota`, `validateWindowsFilenames` | Attaches a **Host Mount**; `cow` supports **Overlay** diff/commit/discard |
| `"memory"` | `guestPath` | `quota`, `excludeFromDiff` (default `false`) | Attaches an ephemeral **Memory Mount** (inherits session `quota`; uses in-memory SQLite when quota is set, else `MemoryVfs`; set `excludeFromDiff: true` for `tmpfs` semantics excluded from `snapshot_diff` while participating in `snapshot_rollback`) |
| `"alias"` | `guestPath`, `targetGuestPath` | — | Attaches an **Alias Mount** sharing the exact underlying **Host Mount** instance (rejects self-alias; excluded from transactions/snapshots/diffs/revisions/GC; unmount aliases before unmounting or replacing target) |
| `"virtualFiles"` | `guestPath`, `files` (`Record<relPath, string>`) | `mode` (default `0o644`) | Attaches a read-only **Virtual Mount** excluded from snapshots, diffs, revisions, and GC |
| `"virtualHostDir"` | `guestPath`, `hostDir` | — | Attaches a read-only host directory as a **Virtual Mount** (e.g. external stdlib extensions under `/usr/lib/nanocell/ext/*`), excluded from snapshots, diffs, revisions, and GC |

Reserved mount targets (`"/"`, `"/dev"`, `"/dev/*"`) are unconditionally rejected with `NANOCELL_ERR_INVALID_ARG`.

### 4.7 `StagedToolSpec` & `StagedInvocation` (`nanocell_session_staged_*`)

**`StagedToolSpec`** (elements of `specs` in `nanocell_session_staged_set_tools`):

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

- `pathFields[].role`: `"inputFile" | "inputDir" | "inputFileArray" | "outputFile" | "outputDir"` (`field` supports dot-notation for nested objects).
- `StagedInvocation` passed to `NanocellStagedCallback`:
  `{ "tool": string, "stagingDir": string, "stagedArgs": object, "inputMappings": Record<vfsPath, hostPath>, "outputMappings": Record<vfsPath, hostPath>, "timeoutMs": uint64 }`.

### 4.8 `SessionAuditEvent` (`NanocellAuditCallback`)

Every audit callback payload is a tagged UTF-8 camelCase JSON object (`"kind"` + Unix-epoch milliseconds `"ts"`):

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

### 4.9 VFS, Snapshot & Overlay Return JSON Schemas

| Type | Returned By | Exact JSON Fields |
| :--- | :--- | :--- |
| `VfsStat` | `vfs_stat` | `{ "ino", "type": "file"\|"dir"\|"symlink", "mode", "size", "uid", "gid", "nlink", "atimeMs", "mtimeMs", "ctimeMs", "rev" }` |
| `VfsDirent` | `vfs_list_dir` | `{ "name", "type": "file"\|"dir"\|"symlink", "ino" }` |
| `VfsChange` | `vfs_changes_since` | `{ "rev", "path", "op": "create"\|"modify"\|"delete"\|"chmod"\|"rename", "type": "file"\|"dir"\|"symlink", "mtimeMs" }` |
| `SnapshotInfo` | `snapshot_create`, `snapshot_list` | `{ "id", "name": string\|null, "rev", "createdAt", "nodeCount" }` |
| `DiffEntry` | `snapshot_diff`, `overlay_diff` | `{ "path", "kind": "added"\|"modified"\|"deleted", "type": "file"\|"dir"\|"symlink", "oldSize"?, "newSize"?, "oldHash"?, "newHash"? }` |
| `CommitResult` | `overlay_commit` | `{ "added", "modified", "deleted" }` |
| `GcResult` | `vfs_gc` | `{ "removedBlobs", "freedBytes" }` |
| `AotLoadStats` | `runtime_register_wasip3_{file,bytes}` | `{ "name", "wasmBytes", "cwasmBytes", "cacheHit", "compileMs", "loadMs" }` |
| `PtcUsageSnapshot` | `ptc_inspect` (`usageSnapshot`), `ptc_restore_usage` | `{ "seq", "entries": Record<catalogKey, { "totalCalls", "recentEma", "lastSeq" }> }` |

---

## 5. Thread Safety, Reentrancy & Free-Mount Composition Pattern

- **Concurrent sessions**: Multiple `NanocellSessionHandle` instances share one `NanocellRuntimeHandle` safely across threads.
- **Callback reentrancy**: During `nanocell_session_exec`, the engine acquires the VFS lock only for individual filesystem calls and **never holds `vfs` or `mount_root` locks while invoking host PTC, Staged, or Shell Command callbacks**. Hosts may safely call `nanocell_session_mount`, `nanocell_session_unmount`, `nanocell_session_list_mounts`, or `nanocell_session_vfs_*` directly from inside a host callback with zero deadlock risk.
- **Recommended dynamic mount approval pattern**: Rather than hardcoding a fixed guest protocol, hosts that want agent-initiated host directory access register a **PTC Tool** (for QuickJS/Monty) and/or a **Shell Command** (for Bash) with their own schema (for instance, logical workspace identifiers instead of raw host paths). After host-side approval, the callback calls `nanocell_session_mount` (and `nanocell_session_set_fs_policy` when widening a default-deny policy) directly; subsequent statements in the same execution immediately observe both the newly mounted directory and live policy update.

---

## 6. Intentional Differences from the TypeScript SDK

Hosts porting patterns from `@nanocell/core` should note these deliberate C-ABI v3 differences:

| Capability | TypeScript SDK (`@nanocell/core`) | C-ABI FFI v3 (`nanocell-ffi`) | Rationale |
| :--- | :--- | :--- | :--- |
| **OS Sandbox** outer layer | Built-in `os` routing to `@nanocell/runtime-wasm-os`, `NativeOsSandboxRuntime`, or `DockerRuntime` | Pure-Rust **Core Sandbox** only (`ts`, `js`, `py`, `bash`) + structured `escalationHint` | Non-Node hosts compose their own outer OS/container sandbox using `escalationHint` ([ADR 0004](./adr/0004-core-os-sandbox-model-and-ffi-v3.md)) |
| Standalone VFS handles | Exports standalone `NativeVfs`, `OverlayVfs`, `MountVfs` | Session-centric only (`NanocellSessionHandle`) | Avoids cross-FFI dangling borrows & foreign-GC ordering bugs ([ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)) |
| Scoped policy views | `cell.withPolicy(policy)` returns a `NanocellPolicyView` | `nanocell_session_set_fs_policy` + `SessionExecRequest.fsPolicyOverride` | Flat handle graph; concurrent zero-copy per-exec policy isolation ([ADR 0003](./adr/0003-policy-override-over-view-handles.md)) |
| Overlay target selection | Optional `guestPath` falls back to implicit `primary_mount` | Explicit `guest_path` required; rejects non-`cow` mounts | Prevents silent empty commits or wrong-mount writes when multiple overlays exist |
| Agent mount approval | Built-in `onMountRequest`, `nanocell-mount`, `ptc.requestMount` | Composed by host via `session_mount` + PTC / Shell Command callbacks | Decouples mechanism from host approval UX and avoids exposing raw host paths to guests |
| Custom `/dev/*` devices | `cell.registerDevice(path, spec)` callback bridge | Standard POSIX `/dev/*` + `devices.randomSeed` + `/dev/*` policy rules (`customDevices: false`) | Avoids stateful cross-FFI device descriptor tables in v3 while preserving additive extension points |
| Low-level Inode handles | Exposed on `@nanocell/native` (`openInode`, etc.) | Excluded | Only needed by internal WASI/9p drivers; path-based range I/O covers host needs |
| Named sandbox directory store | `sandbox-store.ts` (`~/.local/share/nanocell/sandboxes`) | Left to host / upper-layer SDK | Application-level directory layout policy rather than sandbox kernel primitive |
| Staged External Tools | Not currently exposed on TS SDK | Built-in (`nanocell_session_staged_*`) | First-class Rust staging bridge for heavy external host binaries |
