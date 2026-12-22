# Nanocell C-ABI FFI v2 Contract

> English | [简体中文](./ffi-abi-v2.zh-CN.md)

This document specifies the cross-language C-ABI v2 contract (`NANOCELL_FFI_ABI_VERSION = 2`) for `crates/nanocell-ffi` and `crates/nanocell-ffi/include/nanocell_ffi.h`. It is designed for zero-Node.js host embeddings (C# `LibraryImport`, C/C++, Go cgo, Python ctypes/cffi) with full parity across core Rust sandbox capabilities.

All domain terms follow [GLOSSARY.md](../GLOSSARY.md). Architectural rationales are recorded in [docs/adr/](./adr/).

---

## 1. Design Principles & Handle Topology

- **Flat handle graph**: Only three opaque owned handles exist across the C-ABI boundary: `NanocellRuntimeHandle`, `NanocellSessionHandle`, and `NanocellAbortHandle`. `NanocellSessionHandle` is the sole aggregate root for VFS state, mounts, overlays, snapshots, policies, and tools (see [ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)).
- **Zero-copy binary hot paths + structured JSON control plane**: Binary payloads (`read`, `write`, `read_range`, `write_range`, `exec` stdin/stdout/stderr, raw WASI 0.3 `.wasm` bytes) pass as raw `(const uint8_t* ptr, size_t len)` slices and `NanocellBuffer` values. Structured configs, metadata, and discriminated operations use UTF-8 camelCase JSON (see [ADR 0002](./adr/0002-ffi-v2-abi-design-and-merge-rules.md)).
- **Complete header documentation**: Every macro, bitmask flag, struct, callback typedef, and exported function in `nanocell_ffi.h` MUST carry full API documentation covering contract, buffer ownership, thread/reentrancy safety, and error semantics.
- **Panic safety**: Every `extern "C"` export wraps execution in `catch_unwind` so Rust panics never unwind across FFI.

---

## 2. Core Types, Constants & Structured Errors

### 2.1 Status Codes (`int32_t`)

| Constant | Value | Meaning |
| :--- | ---: | :--- |
| `NANOCELL_OK` | `0` | Success |
| `NANOCELL_ERR` | `-1` | General runtime or internal failure |
| `NANOCELL_ERR_PANIC` | `-2` | Rust panic caught at FFI boundary |
| `NANOCELL_ERR_INVALID_ARG` | `-3` | Null pointer, invalid UTF-8, malformed JSON, or invalid flag/argument |
| `NANOCELL_ERR_VFS` | `-4` | POSIX filesystem error (see `out_error.code`, e.g., `ENOENT`, `EROFS`, `ENOSPC`) |
| `NANOCELL_ERR_POLICY` | `-5` | Denied by capability policy (`PolicyVfs`) or `NetworkPolicy` |
| `NANOCELL_ERR_NOT_SUPPORTED` | `-6` | Unsupported operation/tier (e.g., overlay commit on a `ro` mount, unavailable L3) |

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

| Constant | Bit | Applies To | Meaning |
| :--- | :--- | :--- | :--- |
| `NANOCELL_VFS_FLAG_NONE` | `0` | All VFS calls | Default **Policy-Enforced Access** |
| `NANOCELL_VFS_FLAG_PRIVILEGED` | `1u << 0` | All VFS calls | **Privileged Access** (bypasses `PolicyVfs` and policy denial audit) |
| `NANOCELL_VFS_FLAG_RECURSIVE` | `1u << 1` | `vfs_write`, `vfs_mkdir`, `vfs_remove` | Auto-create parent dirs or recursively remove directories |
| `NANOCELL_VFS_FLAG_APPEND` | `1u << 2` | `vfs_write` | Append bytes instead of truncating/overwriting |
| `NANOCELL_VFS_FLAG_FORCE` | `1u << 3` | `vfs_remove` | Ignore `ENOENT` if path does not exist |
| `NANOCELL_VFS_FLAG_NOFOLLOW` | `1u << 4` | `vfs_stat` | Do not follow final symlink (`lstat` semantics) |
| `NANOCELL_VFS_FLAG_DIR_ONLY` | `1u << 5` | `vfs_remove` | Remove directory only (`rmdir` semantics) |
| `NANOCELL_VFS_FLAG_FILE_ONLY` | `1u << 6` | `vfs_remove` | Remove non-directory only (`unlink` semantics) |
| `NANOCELL_VFS_FLAG_SYMLINK` | `1u << 7` | `vfs_link` | Create symbolic link; omit for hard link |

**Transaction Operations (`uint32_t`)**: `NANOCELL_TX_BEGIN = 1u`, `NANOCELL_TX_COMMIT = 2u`, `NANOCELL_TX_ROLLBACK = 3u`.

**Execution Stream IDs (`uint8_t`)**: `NANOCELL_STREAM_STDOUT = 1u`, `NANOCELL_STREAM_STDERR = 2u`.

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
| `nanocell_ffi_abi_version` | `() -> uint32_t` | Returns `2` |
| `nanocell_ffi_capabilities_json` | `() -> NanocellBuffer` | Capability & build metadata JSON (`abiVersion`, `crateVersion`, `targetTriple`, `buildProfile`, `gitSha`, `tiers`, `l3Available`, `ptc`, `binarySafePtc`, `stagedExternalTools`, `networkPolicy`, `wasip3Plugins`, `wasip3Http`, `hostMounts`, `overlayCow`, `snapshots`, `streamingOutput`, `shellCommands`, `shellInterpreters`, `audit`, `customDevices: false`, and authoritative L2 `toolbox`: `{ wasmFiles, coreutilsCommands, nativeBuiltinCommands, wasmToolboxCommands, defaultCommands }`) |
| `nanocell_buffer_free` | `(NanocellBuffer buf) -> void` | Idempotent for empty buffers |
| `nanocell_exec_output_free` | `(NanocellExecOutput out) -> void` | Frees all three `NanocellExecOutput` buffers |

### 3.2 Runtime, WASI 0.3 Plugins & Cancellation (8)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_runtime_create` | `(config_json, out_error) -> NanocellRuntimeHandle*` | `RuntimeConfig`: `wasmDir`, `aotCache`, `aotCacheDir`, `epochTickMs`, `defaultMemoryLimitBytes`, `poolingAllocator`, `disabledWasm`, `workerThreads`, `stagingRoot`, `cleanStagingRootOnStart` |
| `nanocell_runtime_destroy` | `(runtime) -> void` | Caller must destroy all sessions first |
| `nanocell_runtime_register_wasip3_file` | `(runtime, cmd_name, wasm_path, opts_json, out_error) -> NanocellBuffer` | Registers a WASI 0.3 CLI component (`wasi:cli/run` + `wasi:http/client`); `opts_json` supports `argvPrefix`, `componentName`, `aliases`; returns `AotLoadStats` JSON |
| `nanocell_runtime_register_wasip3_bytes` | `(runtime, cmd_name, wasm_bytes, opts_json, out_error) -> NanocellBuffer` | Same as above from raw bytes; returns `AotLoadStats` JSON |
| `nanocell_abort_create` | `(runtime) -> NanocellAbortHandle*` | Combined L1 + L2 cancellation handle |
| `nanocell_abort_trigger` | `(abort) -> void` | Thread-safe; triggers L1 flag + Wasmtime epoch interrupt |
| `nanocell_abort_destroy` | `(abort) -> void` | Releases abort handle |
| `nanocell_cancel_is_requested` | `(token) -> uint8_t` | Returns `1` if cancelled, `0` otherwise |

### 3.3 Session Lifecycle, Policies, Audit & Command Catalog (7)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_create` | `(runtime, config_json, out_error) -> NanocellSessionHandle*` | See §4.1 `SessionConfig` schema |
| `nanocell_session_destroy` | `(session) -> void` | Aborts active executions and drains all callbacks before drop |
| `nanocell_session_abort_all` | `(session) -> int32_t` | Cancels all active executions & in-flight callbacks on `session` |
| `nanocell_session_set_fs_policy` | `(session, policy_json, out_error) -> int32_t` | Hot-updates `PolicyVfs` rules + device policy checker while preserving automatic read-only rules on built-in virtual directories (`/usr/bin`, `/usr/lib/nanocell`, `<homeDir>/nanocell/tools`, etc.) |
| `nanocell_session_set_network_policy` | `(session, policy_json, out_error) -> int32_t` | Hot-updates outbound `NetworkPolicy` |
| `nanocell_session_set_audit_handler` | `(session, callback, user_data) -> int32_t` | Installs/clears real-time JSON audit sink (`fs.denied`, `exec.*`, `tool.call`, `ptc.call`, `mount.*`, `network.blocked`) |
| `nanocell_session_list_commands` | `(session, out_error) -> NanocellBuffer` | Sorted JSON array of all commands visible in `/usr/bin` (L2 toolbox + dynamic WASI 0.3 plugins + native L1 shell interpreters + registered **Shell Commands**) |

### 3.4 Execution (1)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_exec` | `(runtime, session, req_json, stdin_ptr, stdin_len, abort_handle, on_output, output_user_data, out_result, out_error) -> int32_t` | Blocking execution across `auto`, `ts`, `js`, `py`, `bash`; populates `NanocellExecOutput`; optional real-time `on_output` stream callback. See §4.2 |

### 3.5 Mounts & Copy-on-Write Overlays (6)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_mount` | `(session, spec_json, out_error) -> int32_t` | Polymorphic tagged JSON mount (`"kind": "host" \| "memory" \| "alias" \| "virtualFiles" \| "virtualHostDir"`). See §4.3 |
| `nanocell_session_unmount` | `(session, guest_path, out_error) -> int32_t` | Rejects `"/"` and targets still referenced by active aliases; refreshes virtual-mount policy rules and emits `mount.unmounted` audit event |
| `nanocell_session_list_mounts` | `(session, out_error) -> NanocellBuffer` | JSON array of active non-root mounts (`kind`, `guestPath`, `hostDir?`, `mode?`, `targetGuestPath?`) |
| `nanocell_session_overlay_diff` | `(session, guest_path, out_error) -> NanocellBuffer` | Returns `DiffEntry[]` JSON vs lower host directory; requires explicit `guest_path` and rejects non-`cow` mounts (`NANOCELL_ERR_NOT_SUPPORTED`) |
| `nanocell_session_overlay_commit` | `(session, guest_path, opts_json, out_error) -> NanocellBuffer` | Commits staged **Overlay** changes to host disk (`opts_json`: `{ checkCaseConflicts?: bool }`); returns `CommitResult` JSON; rejects non-`cow` mounts |
| `nanocell_session_overlay_discard` | `(session, guest_path, out_error) -> int32_t` | Discards all staged **Overlay** changes without modifying host disk; rejects non-`cow` mounts |

### 3.6 Composite Snapshots, Transactions, Revisions & GC (9)

| Function | Signature Summary | Notes |
| :--- | :--- | :--- |
| `nanocell_session_snapshot_create` | `(session, label_ptr, label_len, out_error) -> NanocellBuffer` | Creates a **Composite Snapshot** (excludes **Virtual Mounts** and `/host`); returns `SnapshotInfo` JSON |
| `nanocell_session_snapshot_list` | `(session, out_error) -> NanocellBuffer` | Returns `SnapshotInfo[]` JSON |
| `nanocell_session_snapshot_rollback` | `(session, snapshot_id, out_error) -> int32_t` | Atomically restores tracked mounts to `snapshot_id` |
| `nanocell_session_snapshot_diff` | `(session, from_id, to_id_or_null, out_error) -> NanocellBuffer` | Diffs `from_id` against `to_id` (or current state when `to_id_len == 0`); returns `DiffEntry[]` JSON |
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
- `nanocell_session_ptc_set_tools(session, req_json, out_error) -> int32_t` (`{ mode: "upsert"|"replace", parseOptions?: { defaultNamespace?, defaultNamespaceDescription?, preset? }, tools: <any supported JSON/MCP/OpenAI/Anthropic/Nanocell payload> }`)
- `nanocell_session_ptc_remove_tools(session, req_json, out_error) -> int32_t` (`{ names?: string[], namespaces?: string[], clearAll?: bool, resetUsage?: bool }`)
- `nanocell_session_ptc_inspect(session, req_json, out_error) -> NanocellBuffer` (`{ action: "list"|"listNamespaces"|"listSpecs"|"renderAll"|"renderNamespace"|"generateStubs"|"generateFiles"|"usageSnapshot", namespace?: string, language?: "ts"|"py" }`)
- `nanocell_session_ptc_restore_usage(session, snapshot_json, out_error) -> int32_t` (restores a `PtcUsageSnapshot` JSON previously exported by `ptc_inspect` `action: "usageSnapshot"`)
- `nanocell_session_ptc_set_handler(session, callback, user_data) -> int32_t`

**Staged Tools (2)**:
- `nanocell_session_staged_set_tools(session, req_json, out_error) -> int32_t` (`{ mode: "upsert"|"replace"|"remove"|"clear", specs?: StagedToolSpec[], names?: string[] }`)
- `nanocell_session_staged_set_handler(session, callback, user_data) -> int32_t`

**Shell Commands (1)**:
- `nanocell_session_cli_set_handler(session, commands_json, callback, user_data, out_error) -> int32_t` (`commands_json`: JSON array of command names synchronized into read-only `/usr/bin`; passing `callback == NULL` drains in-flight calls and removes those `/usr/bin` stubs)

---

## 4. Key JSON Schemas

### 4.1 `SessionConfig` (`nanocell_session_create`)

```json
{
  "vfsBackend": "sqlite",
  "sqliteFilename": ":memory:",
  "workDir": "/work",
  "homeDir": "/root",
  "quota": { "maxFileSize": null, "maxTotalSize": null, "maxNodes": null },
  "mounts": [
    { "kind": "host", "hostDir": "/path/to/repo", "guestPath": "/work", "mode": "cow", "upperDbFilename": ":memory:", "validateWindowsFilenames": false },
    { "kind": "memory", "guestPath": "/tmp", "quota": { "maxTotalSize": 67108864 } }
  ],
  "files": {
    "config.json": "{\"env\":\"prod\"}\n",
    "bin/run.sh": { "content": "#!/bin/sh\necho hi\n", "mode": 493 }
  },
  "fsPolicy": {
    "defaultAccess": "rw",
    "rules": [
      { "prefix": "/work/secrets", "access": "deny" },
      { "prefix": "/work/ro", "access": "ro" }
    ]
  },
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
  "presetPtcTools": null
}
```

- **Native L2 shell interpreters**: When `registerShellInterpreters` is `true` (default), `python3`/`python` execute via in-process Rust Monty and `node`/`qjs`/`js`/`ts`/`tsx` execute via in-process Rust QuickJS-NG directly through `CoreExecutor` / `nanocell-engine` native command dispatch (with live `BytePipe` streaming, shared `/usr/lib/nanocell` virtual stdlib, `NetworkPolicy`, PTC, and cancellation). To disable either interpreter process-wide across all sessions, include `"monty"` or `"quickjs"` in `RuntimeConfig.disabledWasm`.
- **DevFS forward compatibility**: `NanocellSession` internally owns an independent `VirtualDeviceRegistry` seeded from `devices.randomSeed`. Standard POSIX devices (`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/dev/random`, `/dev/tty`, `/dev/stdin|stdout|stderr`, `/dev/fd/*`) and Bash `<(...)`/`>(...)` pipes work out of the box and respect explicit `/dev/*` rules in `fsPolicy`. Future custom device APIs can be added to `devices` or exported additively without breaking ABI v2.

### 4.2 `SessionExecRequest` & `NanocellExecOutput.meta_json`

**Request (`req_json`)**:
- `code`, `tier` (`"auto" | "ts" | "js" | "py" | "bash" | "l3"`), `args` (`string[]` forwarded to Bash `$1..$N` and L1 `argv`), `cwd`, `env`, `filename`
- `timeoutMs` (`0` disables timeout, `null`/omitted defaults to `60000`), `memoryLimitBytes`, `maxOutputBytes`, `maxOpenHandles`
- `atomic`, `rollbackOnNonZeroExit`, `captureOutput` (default `true`; set `false` when consuming purely via `on_output` stream callback)
- `fsPolicyOverride` (optional `{ defaultAccess, rules }` applied zero-copy to this execution only)
- `networkPolicyOverride` (optional `NetworkPolicy` applied to this execution only)
- `quickjs`: `{ maxStackSizeBytes?, wrapAsyncIife? }`
- `monty`: `{ maxRecursionDepth?, inputsJson? }`

**Metadata Result (`out_result.meta_json`)**:
- `tier`, `exitCode`, `valueJson`, `error`
- `stdoutTruncated`, `stderrTruncated`, `timedOut`, `aborted`, `durationMs`
- `peakOpenHandles`, `leakedHandlesAfterTeardown`
- `networkBlockedCount`, `networkBlockedTargets`
- `escalationHint` (optional structured L1/L2 → L3 escalation diagnostic string)

### 4.3 `MountSpec` (`nanocell_session_mount` & `SessionConfig.mounts[]`)

| `kind` | Required Fields | Optional Fields | Behavior |
| :--- | :--- | :--- | :--- |
| `"host"` | `hostDir`, `guestPath` | `mode` (`"cow"` default or `"ro"`), `upperDbFilename`, `quota`, `validateWindowsFilenames` | Attaches a **Host Mount**; `cow` supports **Overlay** diff/commit/discard |
| `"memory"` | `guestPath` | `quota`, `excludeFromDiff` (default `false`) | Attaches an ephemeral **Memory Mount** (inherits session `quota`; uses in-memory SQLite when quota is set, else `MemoryVfs`; set `excludeFromDiff: true` for `tmpfs` semantics excluded from `snapshot_diff` while participating in `snapshot_rollback`) |
| `"alias"` | `guestPath`, `targetGuestPath` | — | Attaches an **Alias Mount** sharing the exact underlying **Host Mount** instance (rejects self-alias; excluded from transactions/snapshots/diffs/revisions/GC; unmount aliases before unmounting or replacing target) |
| `"virtualFiles"` | `guestPath`, `files` (`Record<relPath, string>`) | `mode` (default `0o644`) | Attaches a read-only **Virtual Mount** excluded from snapshots, diffs, revisions, and GC |
| `"virtualHostDir"` | `guestPath`, `hostDir` | — | Attaches a read-only host directory as a **Virtual Mount** (e.g. external stdlib extensions under `/usr/lib/nanocell/ext/*`), excluded from snapshots, diffs, revisions, and GC |

Reserved mount targets (`"/"`, `"/dev"`, `"/dev/*"`) are unconditionally rejected with `NANOCELL_ERR_INVALID_ARG`.

---

## 5. Thread Safety, Reentrancy & Free-Mount Composition Pattern

- **Concurrent sessions**: Multiple `NanocellSessionHandle` instances share one `NanocellRuntimeHandle` safely across threads.
- **Callback reentrancy**: During `nanocell_session_exec`, the engine acquires the VFS lock only for individual filesystem calls and **never holds `vfs` or `mount_root` locks while invoking host PTC, Staged, or Shell Command callbacks**. Hosts may safely call `nanocell_session_mount`, `nanocell_session_unmount`, `nanocell_session_list_mounts`, or `nanocell_session_vfs_*` directly from inside a host callback with zero deadlock risk.
- **Recommended dynamic mount approval pattern**: Rather than hardcoding a fixed guest protocol, hosts that want agent-initiated host directory access register a **PTC Tool** (for L1) and/or a **Shell Command** (for L2) with their own schema (for instance, logical workspace identifiers instead of raw host paths). After host-side approval, the callback calls `nanocell_session_mount` (and `nanocell_session_set_fs_policy` when widening a default-deny policy) directly; subsequent statements in the same execution immediately observe both the newly mounted directory and live policy update.

---

## 6. Intentional Differences from the TypeScript SDK

Hosts porting patterns from `@nanocell/core` should note these deliberate C-ABI v2 differences:

| Capability | TypeScript SDK (`@nanocell/core`) | C-ABI FFI v2 (`nanocell-ffi`) | Rationale |
| :--- | :--- | :--- | :--- |
| Standalone VFS handles | Exports standalone `NativeVfs`, `OverlayVfs`, `MountVfs` | Session-centric only (`NanocellSessionHandle`) | Avoids cross-FFI dangling borrows & foreign-GC ordering bugs ([ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)) |
| Scoped policy views | `cell.withPolicy(policy)` returns a `NanocellPolicyView` | `nanocell_session_set_fs_policy` + `SessionExecRequest.fsPolicyOverride` | Flat handle graph; concurrent zero-copy per-exec policy isolation ([ADR 0003](./adr/0003-policy-override-over-view-handles.md)) |
| Overlay target selection | Optional `guestPath` falls back to implicit `primary_mount` | Explicit `guest_path` required; rejects non-`cow` mounts | Prevents silent empty commits or wrong-mount writes when multiple overlays exist |
| Agent mount approval | Built-in `onMountRequest`, `nanocell-mount`, `ptc.requestMount` | Composed by host via `session_mount` + PTC / Shell Command callbacks | Decouples mechanism from host approval UX and avoids exposing raw host paths to guests |
| Custom `/dev/*` devices | `cell.registerDevice(path, spec)` callback bridge | Standard POSIX `/dev/*` + `devices.randomSeed` + `/dev/*` policy rules (`customDevices: false`) | Avoids stateful cross-FFI device descriptor tables in v2 while preserving additive extension points |
| Low-level Inode handles | Exposed on `@nanocell/native` (`openInode`, etc.) | Excluded | Only needed by internal WASI/9p drivers; path-based range I/O covers host needs |
| Named sandbox directory store | `sandbox-store.ts` (`~/.nanocell/sandboxes`) | Left to host / upper-layer SDK | Application-level directory layout policy rather than sandbox kernel primitive |
| Staged External Tools | Not currently exposed on TS SDK | Built-in (`nanocell_session_staged_*`) | First-class Rust staging bridge for heavy external host binaries |
