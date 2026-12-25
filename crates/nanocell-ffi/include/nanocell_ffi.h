/**
 * @file nanocell_ffi.h
 * @brief Panic-safe C-ABI v4 bindings for the pure-Rust Nanocell Core Sandbox and OS Sandbox runtime.
 *
 * This header defines the complete C11-compatible ABI v4 contract
 * (`NANOCELL_FFI_ABI_VERSION == 4`, 70 exported symbols) for zero-Node.js host
 * embeddings (C/C++, C# `LibraryImport`, Go cgo, Python ctypes/cffi).
 *
 * General ABI invariants:
 * - **Panic safety**: Every exported function catches Rust panics via
 *   `catch_unwind` and converts them to `NANOCELL_ERR_PANIC` (or an empty/NULL
 *   return value paired with a structured `out_error` payload).
 * - **String & slice encoding**: Input strings and JSON payloads are passed as
 *   explicit UTF-8 `(const uint8_t* ptr, size_t len)` byte slices and do NOT
 *   require a trailing NUL terminator. Passing `(NULL, len > 0)` or
 *   `len > PTRDIFF_MAX` is rejected with `NANOCELL_ERR_INVALID_ARG`.
 * - **Owned output buffers**: Every non-empty `NanocellBuffer` returned by the
 *   library (including populated `out_error` buffers and fields inside
 *   `NanocellExecOutput`) MUST be freed exactly once via `nanocell_buffer_free`
 *   (or `nanocell_exec_output_free` for `NanocellExecOutput`). Empty buffers
 *   always satisfy `ptr == NULL && len == 0 && cap == 0` and are safe to pass
 *   to free helpers.
 * - **Error reporting**: All fallible exports accept an optional
 *   `NanocellBuffer* out_error` (may be `NULL`). On entry, non-null `out_error`
 *   is reset to `{ NULL, 0, 0 }` WITHOUT freeing any previous contents; callers
 *   MUST free a previously populated `out_error` before reusing the variable.
 *   On failure, `out_error` receives a UTF-8 JSON object:
 *   `{ "code": "...", "kind": "vfs|policy|invalid_arg|not_supported|runtime|panic", "message": "...", "syscall"?: "...", "path"?: "..." }`.
 * - **Handle lifetime & concurrency**: Multiple `NanocellSessionHandle`
 *   instances may safely share one `NanocellRuntimeHandle` across threads. All
 *   sessions and abort handles bound to a runtime MUST be destroyed before
 *   destroying that runtime.
 * - **Callback reentrancy**: During `nanocell_session_exec`, internal VFS and
 *   mount locks are never held while invoking `NanocellPtcCallback`,
 *   `NanocellStagedCallback`, or `NanocellCliCallback`. Hosts may safely call
 *   `nanocell_session_mount`, `nanocell_session_unmount`,
 *   `nanocell_session_list_mounts`, or `nanocell_session_vfs_*` directly from
 *   within those callbacks without risking deadlock. Do NOT destroy the session
 *   or uninstall the currently executing callback from inside that callback.
 */

#ifndef NANOCELL_FFI_H
#define NANOCELL_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. ABI Version, Status Codes, Bitmask Flags & Enumerations                */
/* ========================================================================= */

/**
 * @brief C-ABI contract version expected by this header.
 *
 * Hosts should verify `nanocell_ffi_abi_version() == NANOCELL_FFI_ABI_VERSION`
 * immediately after loading the shared library.
 */
#define NANOCELL_FFI_ABI_VERSION 4u

/** @brief Operation succeeded. */
#define NANOCELL_OK 0

/** @brief General runtime or internal execution failure. */
#define NANOCELL_ERR (-1)

/** @brief An unexpected Rust panic was caught at the FFI boundary. */
#define NANOCELL_ERR_PANIC (-2)

/** @brief Null handle/pointer, invalid UTF-8, malformed JSON, or unsupported flag/argument. */
#define NANOCELL_ERR_INVALID_ARG (-3)

/** @brief POSIX virtual filesystem error (inspect `out_error.code`, e.g. `"ENOENT"`, `"ENOSPC"`). */
#define NANOCELL_ERR_VFS (-4)

/**
 * @brief Operation denied by filesystem capability policy (`PolicyVfs`).
 *
 * Outbound `NetworkPolicy` denials during `nanocell_session_exec` complete with
 * `NANOCELL_OK` and report `networkBlockedCount` / `networkBlockedTargets` in
 * `meta_json` plus `network.blocked` audit events.
 */
#define NANOCELL_ERR_POLICY (-5)

/** @brief Operation is unsupported or unavailable (e.g. overlay commit on `ro` mount, or `OS_SANDBOX_UNAVAILABLE`). */
#define NANOCELL_ERR_NOT_SUPPORTED (-6)

/**
 * @brief Default VFS flag mask (`0x00`): Policy-Enforced Access with default behavior.
 *
 * VFS flags are combined via bitwise OR (`|`) and passed to the 17 flag-taking
 * `nanocell_session_vfs_*` functions (`nanocell_session_vfs_seed` instead uses
 * JSON `"privileged"`). Passing any unknown bit or any bit not listed in a
 * function's allowed mask is strictly rejected with `NANOCELL_ERR_INVALID_ARG`.
 */
#define NANOCELL_VFS_FLAG_NONE 0u

/**
 * @brief Bit `0x01`: Bypass session `PolicyVfs` rules and policy denial auditing
 *        (Privileged Access).
 *
 * Valid on all 17 `nanocell_session_vfs_*` functions that accept `uint32_t flags`.
 */
#define NANOCELL_VFS_FLAG_PRIVILEGED (1u << 0)

/**
 * @brief Bit `0x02`: Auto-create missing parent directories (`vfs_write`, `vfs_mkdir`,
 *        `mkdir -p` semantics) or remove directories and their contents recursively
 *        (`vfs_remove`, including with `NANOCELL_VFS_FLAG_DIR_ONLY`).
 */
#define NANOCELL_VFS_FLAG_RECURSIVE (1u << 1)

/**
 * @brief Bit `0x04`: Append bytes to an existing file instead of truncating (`vfs_write`).
 *
 * If the target file does not yet exist, creates it (honoring `mode` and
 * `NANOCELL_VFS_FLAG_RECURSIVE`). If the target file exists, appends in place
 * without changing its existing mode.
 */
#define NANOCELL_VFS_FLAG_APPEND (1u << 2)

/**
 * @brief Bit `0x08`: Ignore missing paths (`ENOENT`) and return `NANOCELL_OK` (`vfs_remove`).
 *
 * Works for general `rm`, `NANOCELL_VFS_FLAG_DIR_ONLY`, and `NANOCELL_VFS_FLAG_FILE_ONLY`.
 */
#define NANOCELL_VFS_FLAG_FORCE (1u << 3)

/**
 * @brief Bit `0x10`: Do not follow the final symbolic link (`lstat` semantics on `vfs_stat`).
 */
#define NANOCELL_VFS_FLAG_NOFOLLOW (1u << 4)

/**
 * @brief Bit `0x20`: Remove directory targets only (`rmdir` semantics on `vfs_remove`).
 *
 * Fails with `ENOTDIR` on non-directories and `ENOTEMPTY` on non-empty directories
 * unless combined with `NANOCELL_VFS_FLAG_RECURSIVE`. Mutually exclusive with
 * `NANOCELL_VFS_FLAG_FILE_ONLY` (combining both returns `NANOCELL_ERR_INVALID_ARG`).
 */
#define NANOCELL_VFS_FLAG_DIR_ONLY (1u << 5)

/**
 * @brief Bit `0x40`: Remove non-directory targets only (`unlink` semantics on `vfs_remove`).
 *
 * Fails with `EISDIR` on directories. `NANOCELL_VFS_FLAG_RECURSIVE` has no effect.
 * Mutually exclusive with `NANOCELL_VFS_FLAG_DIR_ONLY` (combining both returns
 * `NANOCELL_ERR_INVALID_ARG`).
 */
#define NANOCELL_VFS_FLAG_FILE_ONLY (1u << 6)

/**
 * @brief Bit `0x80`: Create a symbolic link instead of a hard link (`vfs_link`).
 *
 * With this flag, `target_ptr` is stored verbatim (non-empty, no NUL; may be
 * relative or non-existent). Without this flag, `target_ptr` must refer to an
 * existing regular file (relative paths resolve against `session.workDir`).
 */
#define NANOCELL_VFS_FLAG_SYMLINK (1u << 7)

/** @brief Begin an explicit VFS transaction (`nanocell_session_vfs_tx`). */
#define NANOCELL_TX_BEGIN 1u

/** @brief Commit the active explicit VFS transaction (`nanocell_session_vfs_tx`). */
#define NANOCELL_TX_COMMIT 2u

/** @brief Roll back the active explicit VFS transaction (`nanocell_session_vfs_tx`). */
#define NANOCELL_TX_ROLLBACK 3u

/** @brief Stream identifier passed to `NanocellOutputCallback` for stdout chunks. */
#define NANOCELL_STREAM_STDOUT 1u

/** @brief Stream identifier passed to `NanocellOutputCallback` for stderr chunks. */
#define NANOCELL_STREAM_STDERR 2u

/* ========================================================================= */
/* 2. Owned Buffer Structs & Opaque Handles                                  */
/* ========================================================================= */

/**
 * @brief Owned contiguous byte buffer allocated by `nanocell-ffi`.
 *
 * Empty buffers always have `ptr == NULL`, `len == 0`, and `cap == 0`.
 * Non-empty buffers MUST be released exactly once with `nanocell_buffer_free`.
 * Buffers are NOT NUL-terminated; always read exactly `len` bytes.
 */
typedef struct NanocellBuffer {
    /** Pointer to allocated byte storage, or `NULL` when empty. */
    uint8_t* ptr;
    /** Number of valid bytes stored at `ptr`. */
    size_t len;
    /** Underlying allocator capacity (opaque to callers; pass back unchanged to free). */
    size_t cap;
} NanocellBuffer;

/**
 * @brief Binary-safe three-channel output populated by `nanocell_session_exec`.
 *
 * Callers MUST release all three component buffers once via
 * `nanocell_exec_output_free` (even if one or more channels are empty).
 */
typedef struct NanocellExecOutput {
    /**
     * UTF-8 JSON object containing execution metadata (`runtime`, `exitCode`,
     * `valueJson`, `error`, `stdoutTruncated`, `stderrTruncated`, `timedOut`,
     * `aborted`, `durationMs`, optional `peakOpenHandles`,
     * `leakedHandlesAfterTeardown`, `networkBlockedCount`,
     * `networkBlockedTargets`, `escalationHint`, `escalatedFrom`, `signal`).
     */
    NanocellBuffer meta_json;
    /** Raw unmodified stdout bytes (empty when nothing written or `captureOutput` is `false`). */
    NanocellBuffer stdout_bytes;
    /** Raw unmodified stderr bytes (empty when nothing written or `captureOutput` is `false`). */
    NanocellBuffer stderr_bytes;
} NanocellExecOutput;

/**
 * @brief Opaque process-wide runtime handle owning the shared Wasmtime engine,
 *        WASI 0.3 component registry, AOT cache, and Tokio worker pool.
 *
 * Created by `nanocell_runtime_create`; destroyed by `nanocell_runtime_destroy`.
 */
typedef struct NanocellRuntimeHandle NanocellRuntimeHandle;

/**
 * @brief Opaque isolated sandbox session handle serving as the sole aggregate root
 *        for VFS storage, mounts, CoW overlays, composite snapshots, policies,
 *        virtual devices, audit sink, PTC/staged/CLI tool registries, and the
 *        optional OS Sandbox.
 *
 * Created by `nanocell_session_create`; destroyed by `nanocell_session_destroy`.
 */
typedef struct NanocellSessionHandle NanocellSessionHandle;

/**
 * @brief Opaque combined cancellation handle capable of interrupting in-process
 *        scripts (QuickJS/Monty), WASI (Wasmtime epoch), and OS Sandbox executions.
 *
 * Created by `nanocell_abort_create`; triggered by `nanocell_abort_trigger`;
 * destroyed by `nanocell_abort_destroy`.
 */
typedef struct NanocellAbortHandle NanocellAbortHandle;

/**
 * @brief Opaque borrowed read-only cooperative cancellation token passed into
 *        blocking host callbacks (`NanocellPtcCallback`, `NanocellStagedCallback`,
 *        `NanocellCliCallback`).
 *
 * Poll via `nanocell_cancel_is_requested(token)`. Valid ONLY for the duration of
 * the callback invocation; never store or dereference after returning.
 */
typedef struct NanocellCancelToken NanocellCancelToken;

/**
 * @brief Opaque reply sink passed into `NanocellPtcCallback` and
 *        `NanocellStagedCallback`.
 *
 * Populate at most once before returning using `nanocell_reply_set_json`,
 * `nanocell_reply_set_text`, `nanocell_reply_set_binary`, or
 * `nanocell_reply_set_error`. Valid ONLY for the duration of the callback.
 */
typedef struct NanocellReplySink NanocellReplySink;

/**
 * @brief Opaque reply sink passed into `NanocellCliCallback`.
 *
 * Populate via `nanocell_cli_reply_set` to handle the command, or leave unset to
 * report the command as unhandled (causing Bash to return POSIX exit code `127`).
 * Valid ONLY for the duration of the callback.
 */
typedef struct NanocellCliReplySink NanocellCliReplySink;

/* ========================================================================= */
/* 3. Host Callback Signatures                                               */
/* ========================================================================= */

/**
 * @brief Optional streaming output callback passed to `nanocell_session_exec`.
 *
 * Invoked synchronously from execution worker threads as stdout/stderr bytes are
 * produced. `chunk_ptr` is borrowed and valid ONLY during the callback.
 * `user_data` must be thread-safe for the duration of the `nanocell_session_exec`
 * call; `nanocell_session_exec` drains all in-flight output callbacks before returning.
 *
 * @param user_data  Opaque caller context passed to `nanocell_session_exec`.
 * @param stream_id  `NANOCELL_STREAM_STDOUT` (1) or `NANOCELL_STREAM_STDERR` (2).
 * @param chunk_ptr  Borrowed pointer to raw output bytes (may be `NULL` if `chunk_len == 0`).
 * @param chunk_len  Number of bytes in `chunk_ptr`.
 */
typedef void (*NanocellOutputCallback)(
    void* user_data,
    uint8_t stream_id,
    const uint8_t* chunk_ptr,
    size_t chunk_len
);

/**
 * @brief Real-time structured audit event callback registered via
 *        `nanocell_session_set_audit_handler`.
 *
 * Invoked synchronously on the thread emitting the event. Every payload is a
 * UTF-8 camelCase JSON object tagged by `"kind"` with Unix-epoch milliseconds `"ts"`:
 * - `"fs.denied"`: `{ "kind", "ts", "path", "op", "reason" }`
 * - `"exec.start"`: `{ "kind", "ts", "runtime", "cwd" }`
 * - `"exec.end"`: `{ "kind", "ts", "runtime", "exitCode", "durationMs" }`
 * - `"exec.timeout"`: `{ "kind", "ts", "runtime", "timeoutMs", "durationMs" }`
 * - `"exec.abort"`: `{ "kind", "ts", "runtime", "durationMs" }`
 * - `"tool.call"`: `{ "kind", "ts", "command", "args", "exitCode", "durationMs" }`
 * - `"ptc.call"`: `{ "kind", "ts", "tool", "ok", "durationMs" }`
 * - `"mount.mounted"`: `{ "kind", "ts", "mountKind", "guestPath", "hostDir"?, "mode"? }`
 * - `"mount.unmounted"`: `{ "kind", "ts", "guestPath" }`
 * - `"network.blocked"`: `{ "kind", "ts", "runtime", "count", "targets" }`
 *
 * Keep implementations fast and non-blocking; do NOT call
 * `nanocell_session_set_audit_handler`, `nanocell_session_destroy`, or trigger
 * recursive policy denials from inside this callback.
 *
 * @param user_data       Opaque thread-safe caller context.
 * @param event_json_ptr  Borrowed UTF-8 JSON audit event bytes.
 * @param event_json_len  Byte length of `event_json_ptr`.
 */
typedef void (*NanocellAuditCallback)(
    void* user_data,
    const uint8_t* event_json_ptr,
    size_t event_json_len
);

/**
 * @brief Canonical callback for Programmatic Tool Calling (PTC) invocations from
 *        in-process QuickJS/Monty runtimes or embedded shell interpreters.
 *
 * Runs on a blocking worker thread. `meta_json_ptr`, `binary_ptr`, `cancel_token`,
 * and `reply_sink` are borrowed and valid ONLY until this function returns.
 * Safe to call `nanocell_session_mount`, `nanocell_session_unmount`,
 * `nanocell_session_list_mounts`, or `nanocell_session_vfs_*` reentrantly.
 *
 * @param user_data      Opaque thread-safe caller context.
 * @param meta_json_ptr  UTF-8 JSON `{ "tool", "namespace", "name", "args", "cwd" }`.
 * @param meta_json_len  Byte length of `meta_json_ptr`.
 * @param binary_ptr     Optional raw binary payload (`NULL` when `binary_len == 0`).
 * @param binary_len     Byte length of `binary_ptr`.
 * @param cancel_token   Read-only cooperative cancellation token; poll via `nanocell_cancel_is_requested`.
 * @param reply_sink     Reply sink populated via `nanocell_reply_set_*`.
 */
typedef void (*NanocellPtcCallback)(
    void* user_data,
    const uint8_t* meta_json_ptr,
    size_t meta_json_len,
    const uint8_t* binary_ptr,
    size_t binary_len,
    const NanocellCancelToken* cancel_token,
    NanocellReplySink* reply_sink
);

/**
 * @brief Canonical callback for staged external heavy tool invocations.
 *
 * Runs on a blocking worker thread after VFS inputs have been exported into a
 * temporary host staging directory. Populate `reply_sink` via
 * `nanocell_reply_set_*`; leaving `reply_sink` unset produces a tool error.
 *
 * @param user_data            Opaque thread-safe caller context.
 * @param invocation_json_ptr  UTF-8 JSON `StagedInvocation`:
 *                             `{ "tool": string, "stagingDir": string, "stagedArgs": object, "inputMappings": Record<vfsPath, hostPath>, "outputMappings": Record<vfsPath, hostPath>, "timeoutMs": uint64 }`.
 * @param invocation_json_len  Byte length of `invocation_json_ptr`.
 * @param cancel_token         Read-only cooperative cancellation token.
 * @param reply_sink           Reply sink populated via `nanocell_reply_set_*`.
 */
typedef void (*NanocellStagedCallback)(
    void* user_data,
    const uint8_t* invocation_json_ptr,
    size_t invocation_json_len,
    const NanocellCancelToken* cancel_token,
    NanocellReplySink* reply_sink
);

/**
 * @brief Canonical callback for host-backed Bash Shell Commands registered via
 *        `nanocell_session_cli_set_handler`.
 *
 * Runs on a blocking worker thread. Populate `reply_sink` via
 * `nanocell_cli_reply_set` to handle the command, or return without populating
 * `reply_sink` to leave the command unhandled (Bash exits `127`). Safe to call
 * `nanocell_session_mount` / `nanocell_session_vfs_*` reentrantly.
 *
 * @param user_data     Opaque thread-safe caller context.
 * @param req_json_ptr  UTF-8 JSON `{ "command": string, "args": string[], "env": Record<string,string>, "cwd": string }`.
 * @param req_json_len  Byte length of `req_json_ptr`.
 * @param stdin_ptr     Borrowed raw stdin bytes (`NULL` when `stdin_len == 0`).
 * @param stdin_len     Byte length of `stdin_ptr`.
 * @param cancel_token  Read-only cooperative cancellation token (triggered on timeout, abort, or teardown).
 * @param reply_sink    CLI reply sink populated via `nanocell_cli_reply_set`.
 */
typedef void (*NanocellCliCallback)(
    void* user_data,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    const uint8_t* stdin_ptr,
    size_t stdin_len,
    const NanocellCancelToken* cancel_token,
    NanocellCliReplySink* reply_sink
);

/* ========================================================================= */
/* 4. Metadata & Memory Management (4)                                       */
/* ========================================================================= */

/**
 * @brief Returns the C-ABI version implemented by this library (`4`).
 *
 * Thread-safe and infallible.
 */
uint32_t nanocell_ffi_abi_version(void);

/**
 * @brief Returns a UTF-8 JSON object advertising build metadata and ABI v4 features.
 *
 * Includes `abiVersion` (`4`), `crateVersion`, `targetTriple`, `buildProfile`,
 * optional `gitSha`, `runtimes` (`["ts","js","py","bash","os"]`), `ptc`,
 * `binarySafePtc`, `witPtc`, `stagedExternalTools`, `networkPolicy`,
 * `wasip3Plugins`, `wasip3Http`, `hostMounts`, `overlayCow`, `snapshots`,
 * `streamingOutput`, `shellCommands`, `shellInterpreters`, `audit`,
 * `customDevices` (`false` in ABI v4), `osSandbox` (`backends`, `nativeDriver`,
 * `jit`, `hostShellBridge`), and `toolbox` (`wasmFiles`, `coreutilsCommands`,
 * `nativeBuiltinCommands`, `wasmToolboxCommands`, `defaultCommands`).
 *
 * @return Owned `NanocellBuffer` that MUST be freed via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_ffi_capabilities_json(void);

/**
 * @brief Frees a `NanocellBuffer` previously allocated by `nanocell-ffi`.
 *
 * Safe no-op when `buf.ptr == NULL`. Never call twice on the same non-empty buffer.
 *
 * @param buf  Owned buffer to release.
 */
void nanocell_buffer_free(NanocellBuffer buf);

/**
 * @brief Frees all three owned buffers inside a `NanocellExecOutput`.
 *
 * Equivalent to calling `nanocell_buffer_free` on `meta_json`, `stdout_bytes`,
 * and `stderr_bytes`. Safe when any subset of fields is empty.
 *
 * @param out  Owned execution output struct to release.
 */
void nanocell_exec_output_free(NanocellExecOutput out);

/* ========================================================================= */
/* 5. Runtime, WASI 0.3 Plugins & Cancellation (9)                           */
/* ========================================================================= */

/**
 * @brief Creates a process-wide `NanocellRuntimeHandle`.
 *
 * @param config_json_ptr  Optional UTF-8 JSON `RuntimeConfig` (`wasmDir`, `aotCache`,
 *                         `aotCacheDir`, `epochTickMs`, `totalMemoryLimitBytes`,
 *                         `defaultMemoryLimitBytes`, `poolingAllocator`,
 *                         `disabledWasm`, `workerThreads`, `stagingRoot`,
 *                         `cleanStagingRootOnStart`). May be `NULL`
 *                         when `config_json_len == 0` to use defaults.
 * @param config_json_len  Byte length of `config_json_ptr`.
 * @param out_error        Optional error buffer populated with structured JSON on failure.
 * @return Live handle on success, or `NULL` on failure. Destroy via `nanocell_runtime_destroy`.
 */
NanocellRuntimeHandle* nanocell_runtime_create(
    const uint8_t* config_json_ptr,
    size_t config_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Destroys a `NanocellRuntimeHandle` previously returned by `nanocell_runtime_create`.
 *
 * Safe no-op when `runtime == NULL`. All sessions and abort handles bound to
 * `runtime` MUST be destroyed before calling this function.
 *
 * @param runtime  Runtime handle to destroy.
 */
void nanocell_runtime_destroy(NanocellRuntimeHandle* runtime);

/**
 * @brief Returns process-wide runtime telemetry (`RuntimeStats`) as UTF-8 JSON.
 *
 * JSON schema: `{ "totalMemoryLimitBytes": usize, "defaultMemoryLimitBytes": usize, "memoryUsedBytes": usize }`.
 *
 * @param runtime    Live runtime handle.
 * @param out_error  Optional structured error output.
 * @return Owned UTF-8 JSON `RuntimeStats` buffer on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_runtime_stats(
    const NanocellRuntimeHandle* runtime,
    NanocellBuffer* out_error
);

/**
 * @brief Registers a WASI 0.3 (`wasm32-wasip3`) CLI component file exporting
 *        `wasi:cli/run` across all sessions created from `runtime`.
 *
 * Registered components automatically receive VFS access and
 * `NetworkPolicy`-enforced `wasi:http/client` support. Core (non-component) Wasm
 * modules are rejected with an error. Empty `cmd_name` or `wasm_path` returns
 * `NANOCELL_ERR_INVALID_ARG` (empty buffer + `out_error`).
 *
 * @param runtime        Live runtime handle.
 * @param cmd_name_ptr   Primary command name exposed in Bash (non-empty UTF-8).
 * @param cmd_name_len   Byte length of `cmd_name_ptr`.
 * @param wasm_path_ptr  Non-empty host filesystem path to the `.wasm` component file (UTF-8).
 * @param wasm_path_len  Byte length of `wasm_path_ptr`.
 * @param opts_json_ptr  Optional UTF-8 JSON `{ "argvPrefix"?: string[], "componentName"?: string, "aliases"?: string[] }`.
 * @param opts_json_len  Byte length of `opts_json_ptr` (`0` for defaults).
 * @param out_error      Optional structured error output.
 * @return Owned UTF-8 JSON `AotLoadStats` (`name`, `wasmBytes`, `cwasmBytes`,
 *         `cacheHit`, `compileMs`, `loadMs`) on success, or empty buffer on error
 *         (check `out_error.ptr != NULL`). Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_runtime_register_wasip3_file(
    const NanocellRuntimeHandle* runtime,
    const uint8_t* cmd_name_ptr,
    size_t cmd_name_len,
    const uint8_t* wasm_path_ptr,
    size_t wasm_path_len,
    const uint8_t* opts_json_ptr,
    size_t opts_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Registers a WASI 0.3 (`wasm32-wasip3`) CLI component from raw in-memory
 *        bytes exporting `wasi:cli/run` across all sessions created from `runtime`.
 *
 * Empty `cmd_name` or `wasm_bytes` returns `NANOCELL_ERR_INVALID_ARG` (empty buffer + `out_error`).
 *
 * @param runtime         Live runtime handle.
 * @param cmd_name_ptr    Primary command name exposed in Bash (non-empty UTF-8).
 * @param cmd_name_len    Byte length of `cmd_name_ptr`.
 * @param wasm_bytes_ptr  Non-empty raw `.wasm` component binary bytes.
 * @param wasm_bytes_len  Byte length of `wasm_bytes_ptr`.
 * @param opts_json_ptr   Optional UTF-8 JSON `{ "argvPrefix"?: string[], "componentName"?: string, "aliases"?: string[] }`.
 * @param opts_json_len   Byte length of `opts_json_ptr` (`0` for defaults).
 * @param out_error       Optional structured error output.
 * @return Owned UTF-8 JSON `AotLoadStats` on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_runtime_register_wasip3_bytes(
    const NanocellRuntimeHandle* runtime,
    const uint8_t* cmd_name_ptr,
    size_t cmd_name_len,
    const uint8_t* wasm_bytes_ptr,
    size_t wasm_bytes_len,
    const uint8_t* opts_json_ptr,
    size_t opts_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Creates a unified Core Sandbox and OS Sandbox cancellation handle bound to `runtime`.
 *
 * @param runtime  Live runtime handle.
 * @return Owned `NanocellAbortHandle*`, or `NULL` if `runtime == NULL`.
 *         Destroy via `nanocell_abort_destroy`.
 */
NanocellAbortHandle* nanocell_abort_create(const NanocellRuntimeHandle* runtime);

/**
 * @brief Signals immediate cancellation on `abort` (interrupts in-process scripts,
 *        Wasmtime epoch executions, and OS Sandbox child processes).
 *
 * Thread-safe; safe to call concurrently from another thread while
 * `nanocell_session_exec` is running. Safe no-op when `abort == NULL`.
 *
 * @param abort  Abort handle to trigger.
 */
void nanocell_abort_trigger(const NanocellAbortHandle* abort);

/**
 * @brief Destroys a `NanocellAbortHandle` previously returned by `nanocell_abort_create`.
 *
 * Safe no-op when `abort == NULL`. Caller must ensure no concurrent
 * `nanocell_session_exec` or `nanocell_abort_trigger` call still references `abort`.
 *
 * @param abort  Abort handle to destroy.
 */
void nanocell_abort_destroy(NanocellAbortHandle* abort);

/**
 * @brief Polls whether cooperative cancellation has been requested on `token`.
 *
 * Thread-safe and lock-free. Returns `0` when `token == NULL`.
 *
 * @param token  Borrowed `NanocellCancelToken` passed into an active host callback.
 * @return `1` if cancellation has been requested, `0` otherwise.
 */
uint8_t nanocell_cancel_is_requested(const NanocellCancelToken* token);

/* ========================================================================= */
/* 6. Session Lifecycle, Policies, Audit, Command Catalog & OS Control (8)   */
/* ========================================================================= */

/**
 * @brief Creates an isolated sandbox session under `runtime`.
 *
 * @param runtime          Live runtime handle.
 * @param config_json_ptr  Optional UTF-8 JSON `SessionConfig` (`vfsBackend`,
 *                         `sqliteFilename`, `workDir`, `homeDir`, `timezone`,
 *                         `env`, `quota`, `mounts`, `files`, `fsPolicy`,
 *                         `networkPolicy`, `devices`,
 *                         `registerShellInterpreters`, `extraJsStdlibDir`,
 *                         `extraPyStdlibDir`, `memoryLimitBytes`, `maxOutputBytes`,
 *                         `maxOpenHandles`, `maxConcurrentPtc`,
 *                         `maxPtcBinaryInputBytes`, `presetPtcTools`, `os`).
 *                         May be `NULL` when `config_json_len == 0` to use defaults.
 * @param config_json_len  Byte length of `config_json_ptr`.
 * @param out_error        Optional structured error output.
 * @return Live session handle on success, or `NULL` on failure.
 *         Destroy via `nanocell_session_destroy`.
 */
NanocellSessionHandle* nanocell_session_create(
    const NanocellRuntimeHandle* runtime,
    const uint8_t* config_json_ptr,
    size_t config_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Destroys a `NanocellSessionHandle`, aborting active executions, stopping
 *        any booted OS Sandbox, and synchronously waiting for all in-flight host
 *        callbacks (PTC, staged, CLI, and audit) to exit before freeing resources.
 *
 * Safe no-op when `session == NULL`. Caller must ensure no concurrent
 * `nanocell_session_exec` or `nanocell_session_*` calls remain active.
 *
 * @param session  Session handle to destroy.
 */
void nanocell_session_destroy(NanocellSessionHandle* session);

/**
 * @brief Signals cancellation to all active executions and in-flight host
 *        callbacks on `session`. Subsequent executions start fresh.
 *
 * Thread-safe; safe to call from another thread while `nanocell_session_exec`
 * is running.
 *
 * @param session  Live session handle.
 * @return `NANOCELL_OK`, `NANOCELL_ERR_INVALID_ARG` (null session), or `NANOCELL_ERR_PANIC`.
 */
int32_t nanocell_session_abort_all(const NanocellSessionHandle* session);

/**
 * @brief Hot-updates the session's default filesystem capability policy (`PolicyVfs`
 *        and `/dev` device policy checker) while preserving automatic read-only
 *        rules on built-in virtual directories (`/usr/bin`, `/usr/lib/nanocell`,
 *        `<homeDir>/nanocell/tools`, and user virtual mounts).
 *
 * JSON schema (`FsPolicyConfig`, camelCase):
 * `{ "defaultAccess"?: "rw"|"ro"|"list"|"deny" (default "rw"), "rules"?: [{ "prefix": string, "access": "rw"|"ro"|"list"|"deny" }] }`.
 *
 * Evaluation rules:
 * - Longest normalized path prefix wins (exact match or child subpath).
 * - `"rw"`: full read/write/metadata access.
 * - `"ro"`: read content, stat, and list allowed; writes fail with `NANOCELL_ERR_POLICY` (`EROFS`).
 * - `"list"`: browse-only (`stat`/`lstat`/`exists`/`list_dir`/`readlink`/`realpath` allowed;
 *   content reads and all writes fail with `NANOCELL_ERR_POLICY` / `EACCES` / `EROFS`).
 * - `"deny"`: hidden and inaccessible (`exists` returns `0`; other calls fail with `NANOCELL_ERR_POLICY`).
 * - Explicit rules targeting `/dev` paths also govern virtual device access.
 * - Passing an empty slice (`policy_json_len == 0`) resets to unrestricted `{ "defaultAccess": "rw", "rules": [] }`.
 *
 * @param session          Live session handle.
 * @param policy_json_ptr  UTF-8 JSON `FsPolicyConfig` (`NULL` allowed when `policy_json_len == 0`).
 * @param policy_json_len  Byte length of `policy_json_ptr`.
 * @param out_error        Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_set_fs_policy(
    const NanocellSessionHandle* session,
    const uint8_t* policy_json_ptr,
    size_t policy_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Hot-updates the session's outbound `NetworkPolicy` across Core Sandbox
 *        and OS Sandbox for subsequent (and live Wasm-Linux) connections.
 *
 * JSON schema (`NetworkPolicy`, camelCase, all fields optional):
 * `{ "allowNetwork"?: bool (default true), "blockPrivateNetworks"?: bool (default true), "defaultDeny"?: bool (default false), "denyCidrs"?: string[], "allowCidrs"?: string[], "denyDomains"?: string[], "allowDomains"?: string[], "proxyUrl"?: string|null }`.
 *
 * Rule syntax & precedence (highest to lowest):
 * 1. `allowNetwork == false` blocks all outbound network requests.
 * 2. `denyDomains` / `denyCidrs` unconditionally block matching hosts/IPs.
 * 3. `allowDomains` / `allowCidrs` allow matching hosts/IPs (overrides `blockPrivateNetworks` and `defaultDeny`, never overrides `deny*`).
 * 4. `blockPrivateNetworks == true` blocks loopback, link-local, RFC 1918, ULA, CGNAT, and reserved IPv4/IPv6 ranges.
 * 5. `defaultDeny == true` blocks any destination not matched by `allowDomains` or `allowCidrs`.
 *
 * Enforcement scope:
 * - **Core Sandbox** and **Wasm-Linux OS Sandbox (`wasm-os`)**: Full domain/CIDR/SSRF/proxy enforcement;
 *   updating the policy immediately resets any live Wasm-Linux TCP connections that violate the new policy.
 * - **Native OS Sandbox (`native`)**: Coarse OS-level enforcement (`allowNetwork: false` disables OS networking;
 *   `defaultDeny: true` with empty allowlists fails closed; Windows AppContainer omits
 *   `privateNetworkClientServer` when `blockPrivateNetworks: true`).
 *
 * Domain patterns accept exact hosts (`"example.com"`) or wildcard suffixes (`"*.example.com"` / `".example.com"`).
 * CIDR entries accept IPv4/IPv6 CIDR notation (`"192.0.2.0/24"`, `"2001:db8::/32"`) or bare IPs (`"10.0.0.1"` -> `/32`).
 * `proxyUrl` accepts an `http://` proxy URL (HTTPS proxy URLs are not supported).
 * Unlike `nanocell_session_set_fs_policy`, an empty slice (`policy_json_len == 0`) is rejected with
 * `NANOCELL_ERR_INVALID_ARG`; pass `"{}"` to reset to defaults.
 *
 * @param session          Live session handle.
 * @param policy_json_ptr  Non-empty UTF-8 JSON `NetworkPolicy`.
 * @param policy_json_len  Byte length of `policy_json_ptr`.
 * @param out_error        Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_set_network_policy(
    const NanocellSessionHandle* session,
    const uint8_t* policy_json_ptr,
    size_t policy_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Installs or clears the real-time structured JSON audit callback on `session`.
 *
 * Replacing or clearing (`callback == NULL`) synchronously drains all in-flight
 * audit callback invocations before returning so `user_data` may be freed safely.
 *
 * @param session    Live session handle.
 * @param callback   Audit callback pointer, or `NULL` to uninstall.
 * @param user_data  Opaque thread-safe caller context passed to `callback`.
 * @return `NANOCELL_OK`, `NANOCELL_ERR_INVALID_ARG` (null session), or `NANOCELL_ERR_PANIC`.
 */
int32_t nanocell_session_set_audit_handler(
    const NanocellSessionHandle* session,
    NanocellAuditCallback callback,
    void* user_data
);

/**
 * @brief Synchronizes and returns a sorted JSON string array of all commands
 *        currently visible in `/usr/bin` (WASI toolbox, dynamic WASI 0.3 plugins,
 *        embedded shell interpreters, registered Shell Commands, and lazy Linux
 *        distro commands when the `wasm-os` OS Sandbox backend is enabled).
 *
 * @param session    Live session handle.
 * @param out_error  Optional structured error output.
 * @return Owned UTF-8 JSON `string[]` buffer on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_list_commands(
    const NanocellSessionHandle* session,
    NanocellBuffer* out_error
);

/**
 * @brief Queries or controls the lifecycle of the optional OS Sandbox attached to `session`.
 *
 * Request JSON (`OsControlRequest`):
 * `{ "action": "status" | "boot" | "stop" | "warmup" }`.
 * Passing an empty slice (`req_json_len == 0`) defaults to `{ "action": "status" }`,
 * whereas passing `"{}"` (missing required `"action"`) fails with `NANOCELL_ERR_INVALID_ARG`.
 *
 * Response JSON (`OsSandboxStatus`):
 * `{ "enabled": bool, "available": bool, "backend"?: "wasm-os"|"native", "driver"?: "bwrap"|"seatbelt"|"appcontainer", "booted": bool, "distro"?: string, "jit"?: { "enabled": bool, "compiled": uint64, "live": uint64, "maxLive": uint64, "freed": uint64, "failed": uint64, "compileMs": double } }`.
 *
 * When OS Sandbox is disabled or unavailable:
 * - `"status"` succeeds with `enabled: false` / `available: false`.
 * - `"stop"` is an idempotent no-op returning the current status.
 * - `"boot"` and `"warmup"` return an empty buffer and populate `out_error`
 *   with `kind: "not_supported"` and `code: "OS_SANDBOX_UNAVAILABLE"`.
 *
 * @param session       Live session handle.
 * @param req_json_ptr  Optional UTF-8 JSON `OsControlRequest` (`NULL` when `req_json_len == 0`).
 * @param req_json_len  Byte length of `req_json_ptr`.
 * @param out_error     Optional structured error output.
 * @return Owned UTF-8 JSON `OsSandboxStatus` buffer on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_os_control(
    const NanocellSessionHandle* session,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    NanocellBuffer* out_error
);

/* ========================================================================= */
/* 7. Execution (1)                                                          */
/* ========================================================================= */

/**
 * @brief Executes code or a shell script in `session` synchronously (blocking the
 *        calling thread) across `auto`, `ts`, `js`, `py`, `bash`, and `os` runtimes.
 *
 * Populates `out_result` with binary-safe `meta_json`, `stdout_bytes`, and
 * `stderr_bytes`. When `on_output != NULL`, stdout/stderr chunks are streamed
 * live as they are produced; set `captureOutput: false` in `req_json` to avoid
 * buffering captured output when consuming solely via `on_output`.
 *
 * `out_result` is reset to empty buffers on entry; callers MUST free any
 * previous result before reusing the struct, and MUST call
 * `nanocell_exec_output_free(*out_result)` after a successful call.
 *
 * Passing an unrecognized `runtime` value returns `NANOCELL_ERR_INVALID_ARG`.
 * Requesting `runtime: "os"` (or `#!os`) when OS Sandbox is disabled or
 * unavailable returns `NANOCELL_ERR_NOT_SUPPORTED` (`code: "OS_SANDBOX_UNAVAILABLE"`).
 *
 * @param runtime           Live runtime handle.
 * @param session           Live session handle.
 * @param req_json_ptr      UTF-8 JSON `SessionExecRequest` (`code`, `runtime`, `args`,
 *                          `cwd`, `env`, `filename`, `timeoutMs`, `memoryLimitBytes`,
 *                          `maxOutputBytes`, `maxOpenHandles`, `atomic`,
 *                          `rollbackOnNonZeroExit`, `captureOutput`,
 *                          `fsPolicyOverride`, `networkPolicyOverride`, `quickjs`,
 *                          `monty`, `fallbackToOs`).
 * @param req_json_len      Byte length of `req_json_ptr`.
 * @param stdin_ptr         Optional raw stdin bytes (`NULL` when `stdin_len == 0`).
 * @param stdin_len         Byte length of `stdin_ptr`.
 * @param abort_handle      Optional per-execution `NanocellAbortHandle*` (may be `NULL`).
 * @param on_output         Optional live streaming callback (may be `NULL`).
 * @param output_user_data  Opaque thread-safe caller context forwarded to `on_output`.
 * @param out_result        Required non-null pointer receiving `NanocellExecOutput`.
 * @param out_error         Optional structured error output.
 * @return `NANOCELL_OK` on completion (inspect `out_result->meta_json` for guest
 *         `exitCode`/`error`/`timedOut`/`aborted`), or negative `NANOCELL_ERR_*`
 *         status code on request/runtime error.
 */
int32_t nanocell_session_exec(
    const NanocellRuntimeHandle* runtime,
    const NanocellSessionHandle* session,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    const uint8_t* stdin_ptr,
    size_t stdin_len,
    const NanocellAbortHandle* abort_handle,
    NanocellOutputCallback on_output,
    void* output_user_data,
    NanocellExecOutput* out_result,
    NanocellBuffer* out_error
);

/* ========================================================================= */
/* 8. Mounts & Copy-on-Write Overlays (6)                                    */
/* ========================================================================= */

/**
 * @brief Dynamically attaches a mount onto `session`.
 *
 * Polymorphic `spec_json` discriminated by `"kind"`:
 * - `"host"`: `{ kind: "host", hostDir, guestPath, mode?: "cow"|"ro", upperDbFilename?, quota?, validateWindowsFilenames? }`
 * - `"memory"`: `{ kind: "memory", guestPath, quota?, excludeFromDiff? }`
 * - `"alias"`: `{ kind: "alias", guestPath, targetGuestPath }`
 * - `"virtualFiles"`: `{ kind: "virtualFiles", guestPath, files: Record<relPath, string>, mode? }`
 * - `"virtualHostDir"`: `{ kind: "virtualHostDir", guestPath, hostDir }`
 *
 * Reserved paths (`"/"`, `"/dev"`, and paths under `"/dev/"`) are rejected with
 * `NANOCELL_ERR_INVALID_ARG`. Safe to call reentrantly inside host PTC, Staged,
 * or Shell Command callbacks. Emits `mount.mounted` audit event.
 *
 * @param session        Live session handle.
 * @param spec_json_ptr  UTF-8 JSON `MountSpec`.
 * @param spec_json_len  Byte length of `spec_json_ptr`.
 * @param out_error      Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_mount(
    const NanocellSessionHandle* session,
    const uint8_t* spec_json_ptr,
    size_t spec_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Dynamically unmounts a non-root guest path from `session`.
 *
 * Rejects `"/"` and host mount targets still referenced by active alias mounts
 * with `NANOCELL_ERR_INVALID_ARG`. Refreshes auto read-only virtual mount policy
 * rules and emits a `mount.unmounted` audit event.
 *
 * @param session         Live session handle.
 * @param guest_path_ptr  UTF-8 guest mount path (e.g. `"/repo"`).
 * @param guest_path_len  Byte length of `guest_path_ptr`.
 * @param out_error       Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_unmount(
    const NanocellSessionHandle* session,
    const uint8_t* guest_path_ptr,
    size_t guest_path_len,
    NanocellBuffer* out_error
);

/**
 * @brief Lists all active non-root mounts attached to `session`.
 *
 * @param session    Live session handle.
 * @param out_error  Optional structured error output.
 * @return Owned UTF-8 JSON `MountInfo[]` (`kind`, `guestPath`, optional `hostDir`,
 *         `mode`, `targetGuestPath`) on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_list_mounts(
    const NanocellSessionHandle* session,
    NanocellBuffer* out_error
);

/**
 * @brief Previews staged Copy-on-Write changes against the lower host directory
 *        for an explicit `cow` host mount.
 *
 * Rejects read-only (`ro`), memory, alias, or virtual mounts with
 * `NANOCELL_ERR_NOT_SUPPORTED`, and missing mount paths with `NANOCELL_ERR_VFS` (`ENOENT`).
 *
 * @param session         Live session handle.
 * @param guest_path_ptr  Explicit non-empty UTF-8 guest mount path of a `cow` host mount.
 * @param guest_path_len  Byte length of `guest_path_ptr`.
 * @param out_error       Optional structured error output.
 * @return Owned UTF-8 JSON `DiffEntry[]` on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_overlay_diff(
    const NanocellSessionHandle* session,
    const uint8_t* guest_path_ptr,
    size_t guest_path_len,
    NanocellBuffer* out_error
);

/**
 * @brief Commits staged Copy-on-Write changes on an explicit `cow` host mount
 *        back to the underlying host filesystem.
 *
 * Rejects non-`cow` mounts with `NANOCELL_ERR_NOT_SUPPORTED`.
 *
 * @param session         Live session handle.
 * @param guest_path_ptr  Explicit non-empty UTF-8 guest mount path of a `cow` host mount.
 * @param guest_path_len  Byte length of `guest_path_ptr`.
 * @param opts_json_ptr   Optional UTF-8 JSON `{ "checkCaseConflicts"?: boolean }`.
 *                        Pass `NULL` / `0` for defaults.
 * @param opts_json_len   Byte length of `opts_json_ptr`.
 * @param out_error       Optional structured error output.
 * @return Owned UTF-8 JSON `CommitResult` (`{ "added", "modified", "deleted" }`)
 *         on success, or empty buffer on error. Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_overlay_commit(
    const NanocellSessionHandle* session,
    const uint8_t* guest_path_ptr,
    size_t guest_path_len,
    const uint8_t* opts_json_ptr,
    size_t opts_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Discards all staged Copy-on-Write upper-layer modifications on an
 *        explicit `cow` host mount without modifying host disk.
 *
 * Rejects non-`cow` mounts with `NANOCELL_ERR_NOT_SUPPORTED`.
 *
 * @param session         Live session handle.
 * @param guest_path_ptr  Explicit non-empty UTF-8 guest mount path of a `cow` host mount.
 * @param guest_path_len  Byte length of `guest_path_ptr`.
 * @param out_error       Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_overlay_discard(
    const NanocellSessionHandle* session,
    const uint8_t* guest_path_ptr,
    size_t guest_path_len,
    NanocellBuffer* out_error
);

/* ========================================================================= */
/* 9. Composite Snapshots, Transactions, Revisions & GC (9)                  */
/* ========================================================================= */

/**
 * @brief Creates a Composite Snapshot spanning the session's root VFS and all
 *        tracked writable mounts (excluding Virtual Mounts and Alias Mounts).
 *
 * @param session    Live session handle.
 * @param label_ptr  Optional UTF-8 human-readable snapshot label (`NULL` when `label_len == 0`).
 * @param label_len  Byte length of `label_ptr`.
 * @param out_error  Optional structured error output.
 * @return Owned UTF-8 JSON `SnapshotInfo` (`id`, `name`, `rev`, `createdAt`, `nodeCount`)
 *         on success, or empty buffer on error. Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_snapshot_create(
    const NanocellSessionHandle* session,
    const uint8_t* label_ptr,
    size_t label_len,
    NanocellBuffer* out_error
);

/**
 * @brief Lists all snapshots currently recorded on `session`.
 *
 * @param session    Live session handle.
 * @param out_error  Optional structured error output.
 * @return Owned UTF-8 JSON `SnapshotInfo[]` on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_snapshot_list(
    const NanocellSessionHandle* session,
    NanocellBuffer* out_error
);

/**
 * @brief Atomically restores all tracked mounts in `session` to `snapshot_id`.
 *
 * @param session          Live session handle.
 * @param snapshot_id_ptr  UTF-8 snapshot ID returned by `nanocell_session_snapshot_create`.
 * @param snapshot_id_len  Byte length of `snapshot_id_ptr`.
 * @param out_error        Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_snapshot_rollback(
    const NanocellSessionHandle* session,
    const uint8_t* snapshot_id_ptr,
    size_t snapshot_id_len,
    NanocellBuffer* out_error
);

/**
 * @brief Computes file-level differences between two snapshots or between a
 *        snapshot and the current live workspace state (excluding Virtual
 *        Mounts, Alias Mounts, `excludeFromDiff` tmpfs mounts, and `/host`).
 *
 * @param session      Live session handle.
 * @param from_id_ptr  UTF-8 base snapshot ID.
 * @param from_id_len  Byte length of `from_id_ptr`.
 * @param to_id_ptr    Optional UTF-8 target snapshot ID; pass `NULL` / `0` to diff
 *                     against current live filesystem state.
 * @param to_id_len    Byte length of `to_id_ptr`.
 * @param out_error    Optional structured error output.
 * @return Owned UTF-8 JSON `DiffEntry[]` on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_snapshot_diff(
    const NanocellSessionHandle* session,
    const uint8_t* from_id_ptr,
    size_t from_id_len,
    const uint8_t* to_id_ptr,
    size_t to_id_len,
    NanocellBuffer* out_error
);

/**
 * @brief Deletes snapshot metadata for `snapshot_id`.
 *
 * Unreferenced content blobs can subsequently be reclaimed via `nanocell_session_vfs_gc`.
 *
 * @param session          Live session handle.
 * @param snapshot_id_ptr  UTF-8 snapshot ID to remove.
 * @param snapshot_id_len  Byte length of `snapshot_id_ptr`.
 * @param out_error        Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_snapshot_delete(
    const NanocellSessionHandle* session,
    const uint8_t* snapshot_id_ptr,
    size_t snapshot_id_len,
    NanocellBuffer* out_error
);

/**
 * @brief Begins, commits, or rolls back an explicit VFS transaction on `session`.
 *
 * @param session    Live session handle.
 * @param op         One of `NANOCELL_TX_BEGIN` (1), `NANOCELL_TX_COMMIT` (2),
 *                   or `NANOCELL_TX_ROLLBACK` (3).
 * @param out_error  Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_tx(
    const NanocellSessionHandle* session,
    uint32_t op,
    NanocellBuffer* out_error
);

/**
 * @brief Reads the current monotonic filesystem revision counter for `session`.
 *
 * @param session    Live session handle.
 * @param out_rev    Required non-null pointer receiving the revision number.
 * @param out_error  Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_rev(
    const NanocellSessionHandle* session,
    int64_t* out_rev,
    NanocellBuffer* out_error
);

/**
 * @brief Returns filesystem change records (`VfsChange[]`) emitted strictly
 *        after `since_rev`.
 *
 * On multi-mount sessions, returns `NANOCELL_ERR_VFS` (`EINVAL`) if `since_rev > 0`
 * refers to an unknown or evicted revision checkpoint; pass `0` or call
 * `nanocell_session_vfs_rev` to establish a fresh checkpoint.
 *
 * @param session    Live session handle.
 * @param since_rev  Exclusive lower bound revision returned by a previous `nanocell_session_vfs_rev`.
 * @param out_error  Optional structured error output.
 * @return Owned UTF-8 JSON `VfsChange[]` on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_vfs_changes_since(
    const NanocellSessionHandle* session,
    int64_t since_rev,
    NanocellBuffer* out_error
);

/**
 * @brief Runs content-addressed blob garbage collection across tracked VFS mounts.
 *
 * @param session    Live session handle.
 * @param out_error  Optional structured error output.
 * @return Owned UTF-8 JSON `GcResult` (`{ "removedBlobs", "freedBytes" }`) on
 *         success, or empty buffer on error. Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_vfs_gc(
    const NanocellSessionHandle* session,
    NanocellBuffer* out_error
);

/* ========================================================================= */
/* 10. Path-Based POSIX VFS Operations (18)                                  */
/* ========================================================================= */

/**
 * @brief Reads the full raw byte contents of a VFS file.
 *
 * Relative paths resolve against `session.workDir`. Default (`flags == 0`) enforces
 * session `PolicyVfs`; set `NANOCELL_VFS_FLAG_PRIVILEGED` to bypass policy checks.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS file path.
 * @param path_len   Byte length of `path_ptr`.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error  Optional structured error output.
 * @return Owned raw bytes buffer (empty `{ NULL, 0, 0 }` for 0-byte files or error;
 *         distinguish via `out_error.ptr != NULL`). Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_vfs_read(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Reads up to `max_len` raw bytes starting at byte `offset` from a VFS file
 *        without loading the full file into memory.
 *
 * Returns an empty buffer (`ptr == NULL, len == 0`) with empty `out_error` when
 * `offset >= file_size` or `max_len == 0`.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS file path.
 * @param path_len   Byte length of `path_ptr`.
 * @param offset     Zero-based byte offset to start reading from.
 * @param max_len    Maximum number of bytes to read.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error  Optional structured error output.
 * @return Owned raw bytes slice on success, or empty buffer on EOF/error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_vfs_read_range(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint64_t offset,
    size_t max_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Writes or appends raw bytes to a VFS file.
 *
 * When `NANOCELL_VFS_FLAG_APPEND` is set: appends in place if the file exists
 * (preserving its existing mode), or creates the file (honoring `mode` and
 * `NANOCELL_VFS_FLAG_RECURSIVE`) if it does not exist. Disallowed flag bits
 * return `NANOCELL_ERR_INVALID_ARG`.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS file path.
 * @param path_len   Byte length of `path_ptr`.
 * @param data_ptr   Raw bytes to write (`NULL` allowed only when `data_len == 0`).
 * @param data_len   Byte length of `data_ptr`.
 * @param mode       POSIX permission bits (e.g. `0644`, `0755`), or `0` for default `0644`.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE | NANOCELL_VFS_FLAG_APPEND`.
 * @param out_error  Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_write(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    const uint8_t* data_ptr,
    size_t data_len,
    uint32_t mode,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Writes raw bytes at a specific byte `offset` within a VFS file (`pwrite` semantics).
 *
 * @param session      Live session handle.
 * @param path_ptr     UTF-8 VFS file path.
 * @param path_len     Byte length of `path_ptr`.
 * @param offset       Zero-based byte offset at which to begin writing.
 * @param data_ptr     Raw bytes to write (`NULL` allowed only when `data_len == 0`).
 * @param data_len     Byte length of `data_ptr`.
 * @param flags        Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_written  Optional pointer receiving the number of bytes written (may be `NULL`).
 * @param out_error    Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_write_range(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint64_t offset,
    const uint8_t* data_ptr,
    size_t data_len,
    uint32_t flags,
    size_t* out_written,
    NanocellBuffer* out_error
);

/**
 * @brief Truncates or zero-extends a VFS file to `length` bytes.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS file path.
 * @param path_len   Byte length of `path_ptr`.
 * @param length     Target file size in bytes.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error  Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_truncate(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint64_t length,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Retrieves POSIX metadata (`VfsStat`) for a VFS path as UTF-8 JSON.
 *
 * Follows symbolic links by default (`stat`); set `NANOCELL_VFS_FLAG_NOFOLLOW`
 * to inspect the symlink itself (`lstat`).
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS path.
 * @param path_len   Byte length of `path_ptr`.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_NOFOLLOW`.
 * @param out_error  Optional structured error output.
 * @return Owned UTF-8 JSON `VfsStat` (`ino`, `type`, `mode`, `size`, `uid`, `gid`,
 *         `nlink`, `atimeMs`, `mtimeMs`, `ctimeMs`, `rev`) on success, or empty
 *         buffer on error. Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_vfs_stat(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Checks whether a VFS path exists.
 *
 * Under Policy-Enforced Access (`flags == 0`), denied paths report `0` (non-existent).
 *
 * @param session     Live session handle.
 * @param path_ptr    UTF-8 VFS path.
 * @param path_len    Byte length of `path_ptr`.
 * @param flags       Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_exists  Required non-null pointer receiving `1` if the path exists, `0` otherwise.
 * @param out_error   Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_exists(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t flags,
    uint8_t* out_exists,
    NanocellBuffer* out_error
);

/**
 * @brief Lists directory entries at a VFS path as a UTF-8 JSON array of `VfsDirent`.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS directory path.
 * @param path_len   Byte length of `path_ptr`.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error  Optional structured error output.
 * @return Owned UTF-8 JSON `VfsDirent[]` (`{ "name", "type", "ino" }[]`) on success,
 *         or empty buffer on error. Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_vfs_list_dir(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Creates a directory at a VFS path.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS directory path.
 * @param path_len   Byte length of `path_ptr`.
 * @param mode       POSIX permission bits (e.g. `0755`), or `0` for default `0755`.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE`.
 * @param out_error  Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_mkdir(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t mode,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Removes a file, symlink, or directory from the VFS.
 *
 * Combine `NANOCELL_VFS_FLAG_DIR_ONLY` for `rmdir` semantics (supports `RECURSIVE`
 * and `FORCE`) or `NANOCELL_VFS_FLAG_FILE_ONLY` for `unlink` semantics (supports
 * `FORCE`; `RECURSIVE` has no effect). Combining `DIR_ONLY | FILE_ONLY` or any
 * disallowed flag bit returns `NANOCELL_ERR_INVALID_ARG`. Omit both for general
 * `rm` semantics.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS path.
 * @param path_len   Byte length of `path_ptr`.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE | NANOCELL_VFS_FLAG_FORCE | NANOCELL_VFS_FLAG_DIR_ONLY | NANOCELL_VFS_FLAG_FILE_ONLY`.
 * @param out_error  Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_remove(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Renames or moves a VFS entry from `old_path` to `new_path`.
 *
 * @param session       Live session handle.
 * @param old_path_ptr  UTF-8 source path.
 * @param old_path_len  Byte length of `old_path_ptr`.
 * @param new_path_ptr  UTF-8 destination path.
 * @param new_path_len  Byte length of `new_path_ptr`.
 * @param flags         Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error     Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_rename(
    const NanocellSessionHandle* session,
    const uint8_t* old_path_ptr,
    size_t old_path_len,
    const uint8_t* new_path_ptr,
    size_t new_path_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Copies a regular file from `src_path` to `dst_path`.
 *
 * @param session       Live session handle.
 * @param src_path_ptr  UTF-8 source file path.
 * @param src_path_len  Byte length of `src_path_ptr`.
 * @param dst_path_ptr  UTF-8 destination file path.
 * @param dst_path_len  Byte length of `dst_path_ptr`.
 * @param flags         Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error     Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_copy(
    const NanocellSessionHandle* session,
    const uint8_t* src_path_ptr,
    size_t src_path_len,
    const uint8_t* dst_path_ptr,
    size_t dst_path_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Updates POSIX permission bits (`mode`) on a VFS path.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS path.
 * @param path_len   Byte length of `path_ptr`.
 * @param mode       POSIX permission bits (e.g. `0755`, `0600`).
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error  Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_chmod(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t mode,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Updates access (`atime_ms`) and modification (`mtime_ms`) timestamps
 *        in milliseconds since the Unix epoch on a VFS path.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS path.
 * @param path_len   Byte length of `path_ptr`.
 * @param atime_ms   Access timestamp in milliseconds since Unix epoch.
 * @param mtime_ms   Modification timestamp in milliseconds since Unix epoch.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error  Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_utimes(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    int64_t atime_ms,
    int64_t mtime_ms,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Creates a hard link (default) or symbolic link (`NANOCELL_VFS_FLAG_SYMLINK`).
 *
 * @param session        Live session handle.
 * @param target_ptr     Existing regular file path resolved against `session.workDir` (hard link)
 *                       or raw non-empty symlink target string stored verbatim (`NANOCELL_VFS_FLAG_SYMLINK`).
 * @param target_len     Byte length of `target_ptr`.
 * @param link_path_ptr  UTF-8 path of the new link entry to create.
 * @param link_path_len  Byte length of `link_path_ptr`.
 * @param flags          Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_SYMLINK`.
 * @param out_error      Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_link(
    const NanocellSessionHandle* session,
    const uint8_t* target_ptr,
    size_t target_len,
    const uint8_t* link_path_ptr,
    size_t link_path_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Reads the target path stored in a symbolic link.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS symlink path.
 * @param path_len   Byte length of `path_ptr`.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error  Optional structured error output.
 * @return Owned raw UTF-8 symlink target bytes on success, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_vfs_readlink(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Resolves all symbolic links and relative path components to a canonical
 *        absolute VFS path.
 *
 * @param session    Live session handle.
 * @param path_ptr   UTF-8 VFS path.
 * @param path_len   Byte length of `path_ptr`.
 * @param flags      Allowed: `NANOCELL_VFS_FLAG_NONE | NANOCELL_VFS_FLAG_PRIVILEGED`.
 * @param out_error  Optional structured error output.
 * @return Owned raw UTF-8 canonical absolute path bytes on success, or empty
 *         buffer on error. Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_vfs_realpath(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t flags,
    NanocellBuffer* out_error
);

/**
 * @brief Bulk-writes seed files atomically into the VFS, creating parent directories automatically.
 *
 * Relative `baseDir` values resolve against `session.workDir`. If any file fails
 * (e.g. policy denial or quota exceeded), all writes in the batch are rolled back.
 *
 * Request schema:
 * `{ "baseDir"?: string, "privileged"?: boolean (default true), "files": Record<path, string | { "content": string, "encoding"?: "utf8"|"base64", "mode"?: uint32 }> }`.
 *
 * @param session        Live session handle.
 * @param seed_json_ptr  UTF-8 JSON `SeedFilesRequest`.
 * @param seed_json_len  Byte length of `seed_json_ptr`.
 * @param out_error      Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_vfs_seed(
    const NanocellSessionHandle* session,
    const uint8_t* seed_json_ptr,
    size_t seed_json_len,
    NanocellBuffer* out_error
);

/* ========================================================================= */
/* 11. PTC Tools, WIT PTC, Staged Tools, Shell Commands & Reply Sinks (15)   */
/* ========================================================================= */

/**
 * @brief Populates a JSON reply payload inside a `NanocellPtcCallback` or
 *        `NanocellStagedCallback`.
 *
 * Invalid JSON strings are automatically recorded as an error reply.
 * Safe no-op when `reply_sink == NULL`.
 *
 * @param reply_sink  Borrowed reply sink from the active callback.
 * @param json_ptr    UTF-8 JSON value bytes.
 * @param json_len    Byte length of `json_ptr`.
 */
void nanocell_reply_set_json(
    NanocellReplySink* reply_sink,
    const uint8_t* json_ptr,
    size_t json_len
);

/**
 * @brief Populates a UTF-8 text reply payload inside a `NanocellPtcCallback` or
 *        `NanocellStagedCallback`.
 *
 * Safe no-op when `reply_sink == NULL`.
 *
 * @param reply_sink  Borrowed reply sink from the active callback.
 * @param text_ptr    UTF-8 text bytes (`NULL` allowed when `text_len == 0`).
 * @param text_len    Byte length of `text_ptr`.
 */
void nanocell_reply_set_text(
    NanocellReplySink* reply_sink,
    const uint8_t* text_ptr,
    size_t text_len
);

/**
 * @brief Populates a binary reply payload inside a `NanocellPtcCallback` or
 *        `NanocellStagedCallback`.
 *
 * Empty or blank `media_type` defaults to `"application/octet-stream"`.
 * Safe no-op when `reply_sink == NULL`.
 *
 * @param reply_sink      Borrowed reply sink from the active callback.
 * @param media_type_ptr  Optional UTF-8 MIME media type (e.g. `"image/png"`).
 * @param media_type_len  Byte length of `media_type_ptr`.
 * @param data_ptr        Raw binary payload bytes (`NULL` allowed when `data_len == 0`).
 * @param data_len        Byte length of `data_ptr`.
 */
void nanocell_reply_set_binary(
    NanocellReplySink* reply_sink,
    const uint8_t* media_type_ptr,
    size_t media_type_len,
    const uint8_t* data_ptr,
    size_t data_len
);

/**
 * @brief Populates a tool error reply inside a `NanocellPtcCallback` or
 *        `NanocellStagedCallback`.
 *
 * Empty or whitespace-only error text defaults to `"host tool error"`.
 * Safe no-op when `reply_sink == NULL`.
 *
 * @param reply_sink  Borrowed reply sink from the active callback.
 * @param err_ptr     Error message bytes (decoded lossily as UTF-8).
 * @param err_len     Byte length of `err_ptr`.
 */
void nanocell_reply_set_error(
    NanocellReplySink* reply_sink,
    const uint8_t* err_ptr,
    size_t err_len
);

/**
 * @brief Populates exit code, stdout, and stderr inside a `NanocellCliCallback`.
 *
 * Calling this function marks the Shell Command as handled. Leaving `reply_sink`
 * untouched signals an unhandled command so Bash returns POSIX `127`.
 * Safe no-op when `reply_sink == NULL`.
 *
 * @param reply_sink  Borrowed CLI reply sink from the active callback.
 * @param exit_code   POSIX exit code (`0` = success).
 * @param stdout_ptr  Optional raw stdout bytes (`NULL` when `stdout_len == 0`).
 * @param stdout_len  Byte length of `stdout_ptr`.
 * @param stderr_ptr  Optional raw stderr bytes (`NULL` when `stderr_len == 0`).
 * @param stderr_len  Byte length of `stderr_ptr`.
 */
void nanocell_cli_reply_set(
    NanocellCliReplySink* reply_sink,
    int32_t exit_code,
    const uint8_t* stdout_ptr,
    size_t stdout_len,
    const uint8_t* stderr_ptr,
    size_t stderr_len
);

/**
 * @brief Upserts or atomically replaces host-callback PTC tool specifications on
 *        `session` and refreshes the read-only virtual `<homeDir>/nanocell/tools`
 *        stub files.
 *
 * Request schema:
 * `{ "mode"?: "upsert"|"replace" (default "upsert"), "parseOptions"?: { "defaultNamespace"?: string, "defaultNamespaceDescription"?: string, "preset"?: boolean }, "tools"?: <Nanocell/MCP/OpenAI/Anthropic JSON payload> }`.
 * Passing `mode: "replace"` with `tools: []` or omitted clears host-callback PTC
 * tools without removing WIT-backed PTC tools (use `nanocell_session_ptc_remove_tools`
 * to remove WIT-backed PTC tools).
 *
 * @param session       Live session handle.
 * @param req_json_ptr  UTF-8 JSON request payload.
 * @param req_json_len  Byte length of `req_json_ptr`.
 * @param out_error     Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_ptc_set_tools(
    const NanocellSessionHandle* session,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Loads, reflects, and registers a WASI 0.3 (`.wasm`) component file
 *        exporting typed WIT interfaces as native Core Sandbox PTC tools on
 *        `session`, refreshing `<homeDir>/nanocell/tools`.
 *
 * Reflected WIT functions support typed WASI 0.3 `stream<T>` payloads
 * (`stream<u8>`, `stream<string>`, `stream<list<string>>`, `stream<list<u8>>`,
 * and primitive scalar streams), fixed-length lists, and maps with automatic
 * backpressure.
 *
 * Optional `opts_json` schema (`WitPtcRegisterOptions`, camelCase):
 * `{ "componentName"?: string (default "wit-component"), "namespace"?: string, "interfaceFilter"?: string[], "witSource"?: string, "preset"?: bool, "maxBinaryInputBytes"?: usize }`.
 * Passing an empty `wasm_path` returns an empty buffer with `INVALID_ARG` in `out_error`.
 *
 * @param session        Live session handle.
 * @param wasm_path_ptr  Non-empty host filesystem path to the `.wasm` component file (UTF-8).
 * @param wasm_path_len  Byte length of `wasm_path_ptr`.
 * @param opts_json_ptr  Optional UTF-8 JSON options (`NULL` when `opts_json_len == 0`).
 * @param opts_json_len  Byte length of `opts_json_ptr`.
 * @param out_error      Optional structured error output.
 * @return Owned UTF-8 JSON `{ "tools": PtcToolSpec[], "stats": AotLoadStats }`
 *         on success, or empty buffer on error. Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_ptc_register_wasip3_file(
    const NanocellSessionHandle* session,
    const uint8_t* wasm_path_ptr,
    size_t wasm_path_len,
    const uint8_t* opts_json_ptr,
    size_t opts_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Loads, reflects, and registers an in-memory WASI 0.3 (`.wasm`) component
 *        exporting typed WIT interfaces as native Core Sandbox PTC tools on
 *        `session`, refreshing `<homeDir>/nanocell/tools`.
 *
 * Optional `opts_json` schema matches `nanocell_session_ptc_register_wasip3_file`.
 * Passing empty `wasm_bytes` returns an empty buffer with `INVALID_ARG` in `out_error`.
 *
 * @param session         Live session handle.
 * @param wasm_bytes_ptr  Non-empty raw `.wasm` component binary bytes.
 * @param wasm_bytes_len  Byte length of `wasm_bytes_ptr`.
 * @param opts_json_ptr   Optional UTF-8 JSON options (`NULL` when `opts_json_len == 0`).
 * @param opts_json_len   Byte length of `opts_json_ptr`.
 * @param out_error       Optional structured error output.
 * @return Owned UTF-8 JSON `{ "tools": PtcToolSpec[], "stats": AotLoadStats }`
 *         on success, or empty buffer on error. Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_ptc_register_wasip3_bytes(
    const NanocellSessionHandle* session,
    const uint8_t* wasm_bytes_ptr,
    size_t wasm_bytes_len,
    const uint8_t* opts_json_ptr,
    size_t opts_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Removes registered host PTC and/or WIT-backed PTC tools by name,
 *        namespace, or component, clears all tools, and/or resets
 *        progressive-disclosure usage statistics.
 *
 * Request schema:
 * `{ "names"?: string[], "namespaces"?: string[], "witComponents"?: string[], "witNamespaces"?: string[], "clearAll"?: boolean, "resetUsage"?: boolean }`.
 * When `clearAll` is `true`, both host PTC tools and WIT-backed PTC tools are cleared.
 *
 * @param session       Live session handle.
 * @param req_json_ptr  UTF-8 JSON request payload.
 * @param req_json_len  Byte length of `req_json_ptr`.
 * @param out_error     Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_ptc_remove_tools(
    const NanocellSessionHandle* session,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Queries PTC tool metadata, rendered progressive-disclosure catalogs,
 *        BM25 search hits, tool schemas, generated stubs/files, or usage statistics.
 *
 * Request schema:
 * `{ "action": "list"|"listNamespaces"|"listSpecs"|"renderAll"|"renderNamespace"|"generateStubs"|"generateFiles"|"usageSnapshot"|"search"|"renderSearch"|"schemas"|"searchToolSchema", "namespace"?: string, "language"?: "ts"|"py", "full"?: boolean, "query"?: string, "limit"?: usize, "includePreset"?: boolean, "format"?: "agent"|"ts"|"py", "strict"?: boolean, "includeSearchTool"?: boolean }`.
 *
 * Return buffer encoding by `action`:
 * - `"list"`: UTF-8 JSON `string[]` of tool dispatch names.
 * - `"listNamespaces"`: UTF-8 JSON `string[]` of active namespaces.
 * - `"listSpecs"`: UTF-8 JSON `PtcToolSpec[]` (camelCase: `{ "name", "namespace"?, "namespaceDescription"?, "description", "parametersSchema", "outputSchema"?, "returnsBinary", "maxBinaryInputBytes"?, "preset" }`; filtered by `namespace` if given).
 * - `"renderAll"`: Raw UTF-8 `ptc.all()` declarations (`full: true` disables truncation).
 * - `"renderNamespace"`: Raw UTF-8 declarations for required `namespace`.
 * - `"generateStubs"`: Raw UTF-8 ambient TypeScript (`"ts"`) or Python (`"py"`) stubs.
 * - `"generateFiles"`: UTF-8 JSON `Record<string, string>` map of virtual stub files.
 * - `"usageSnapshot"`: UTF-8 JSON `PtcUsageSnapshot` (`{ "seq", "entries" }`).
 * - `"search"`: UTF-8 JSON `PtcSearchMatch[]` BM25 search hits (`limit`, `namespace`, `includePreset`; snake_case: `{ "name", "ptc_call", "description", "input_schema", "output_schema"?, "namespace", "tool_name", "catalog_key", "dispatch_name", "preset", "score" }`).
 * - `"renderSearch"`: Raw UTF-8 rendered BM25 search output (`format`: `"agent"|"ts"|"py"`).
 * - `"schemas"`: UTF-8 JSON `PtcToolSchemaEntry[]` (`namespace`, `strict`, `includeSearchTool`; snake_case Anthropic/Claude wire schema: `{ "name", "description", "input_schema", "output_schema"?, "namespace"?, "tool_name"?, "catalog_key"?, "dispatch_name"?, "preset"? }`, where optional fields are omitted when `strict: true`).
 * - `"searchToolSchema"`: UTF-8 JSON `PtcToolSchemaEntry` for standalone `search_tool` (`strict`).
 *
 * @param session       Live session handle.
 * @param req_json_ptr  UTF-8 JSON inspection request.
 * @param req_json_len  Byte length of `req_json_ptr`.
 * @param out_error     Optional structured error output.
 * @return Owned buffer containing the inspection result, or empty buffer on error.
 *         Free via `nanocell_buffer_free`.
 */
NanocellBuffer nanocell_session_ptc_inspect(
    const NanocellSessionHandle* session,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Restores progressive-disclosure PTC tool call counts and recency weights
 *        from a previously exported `PtcUsageSnapshot` JSON payload.
 *
 * Accepts the exact JSON object produced by `nanocell_session_ptc_inspect` with
 * `action: "usageSnapshot"` (`{ "seq": uint64, "entries": Record<catalogKey, { "totalCalls": uint64, "recentEma": double, "lastSeq": uint64 }> }`).
 *
 * @param session            Live session handle.
 * @param snapshot_json_ptr  UTF-8 JSON `PtcUsageSnapshot`.
 * @param snapshot_json_len  Byte length of `snapshot_json_ptr`.
 * @param out_error          Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_ptc_restore_usage(
    const NanocellSessionHandle* session,
    const uint8_t* snapshot_json_ptr,
    size_t snapshot_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Installs or clears the canonical PTC tool callback on `session`.
 *
 * Replacing or clearing (`callback == NULL`) synchronously waits for any
 * in-flight invocations of the previous callback to finish before returning.
 *
 * @param session    Live session handle.
 * @param callback   Canonical `NanocellPtcCallback`, or `NULL` to clear.
 * @param user_data  Opaque thread-safe caller context passed to `callback`.
 * @return `NANOCELL_OK`, `NANOCELL_ERR_INVALID_ARG` (null session), or `NANOCELL_ERR_PANIC`.
 */
int32_t nanocell_session_ptc_set_handler(
    const NanocellSessionHandle* session,
    NanocellPtcCallback callback,
    void* user_data
);

/**
 * @brief Manages staged external heavy tool specifications on `session`.
 *
 * Request schema:
 * `{ "mode": "upsert"|"replace"|"remove"|"clear", "specs"?: StagedToolSpec[], "names"?: string[] }`.
 *
 * `StagedToolSpec` schema (camelCase):
 * `{ "name": string, "namespace"?: string, "description"?: string, "parametersSchema"?: object, "pathFields"?: [{ "field": string, "role": "inputFile"|"inputDir"|"inputFileArray"|"outputFile"|"outputDir", "required"?: bool }], "limits"?: { "maxInputFileBytes"?: uint64, "maxTotalInputBytes"?: uint64, "maxOutputFileBytes"?: uint64, "maxTotalOutputBytes"?: uint64, "maxOutputFiles"?: usize, "timeoutMs"?: uint64, "maxConcurrent"?: usize } }`.
 *
 * @param session       Live session handle.
 * @param req_json_ptr  UTF-8 JSON request payload.
 * @param req_json_len  Byte length of `req_json_ptr`.
 * @param out_error     Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_staged_set_tools(
    const NanocellSessionHandle* session,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    NanocellBuffer* out_error
);

/**
 * @brief Installs or clears the canonical staged external tool callback on `session`.
 *
 * Replacing or clearing (`callback == NULL`) synchronously waits for any
 * in-flight invocations of the previous callback to finish before returning.
 *
 * @param session    Live session handle.
 * @param callback   Canonical `NanocellStagedCallback`, or `NULL` to clear.
 * @param user_data  Opaque thread-safe caller context passed to `callback`.
 * @return `NANOCELL_OK`, `NANOCELL_ERR_INVALID_ARG` (null session), or `NANOCELL_ERR_PANIC`.
 */
int32_t nanocell_session_staged_set_handler(
    const NanocellSessionHandle* session,
    NanocellStagedCallback callback,
    void* user_data
);

/**
 * @brief Installs or clears the host Shell Command callback on `session`,
 *        synchronizes declared command names into the read-only virtual `/usr/bin`,
 *        and bridges those allowlisted commands into the Wasm-Linux OS Sandbox
 *        (`wasm-os`) via `kwbox cmd` over vsock (excluding interpreter/internal
 *        names such as `node`/`python3`/`js`/`ts`/`tsx`/`host.*`).
 *
 * When `callback == NULL`, drains in-flight invocations and removes previously
 * declared Shell Command stubs from `/usr/bin` and the guest shim set. Declared
 * Shell Commands take precedence over built-in embedded shell interpreters of the
 * same name. Calls to `nanocell_session_mount` / `nanocell_session_unmount` inside
 * a `NanocellCliCallback` running under `wasm-os` dynamically synchronize 9P
 * mounts and flush guest caches before returning so subsequent commands observe
 * the new mounts immediately without deadlock.
 *
 * @param session            Live session handle.
 * @param commands_json_ptr  Optional UTF-8 JSON `string[]` of command names to expose
 *                           in `/usr/bin` and allow over `kwbox cmd` (may be `NULL` / `0`
 *                           when clearing or when registering a Core-only fallback handler).
 * @param commands_json_len  Byte length of `commands_json_ptr`.
 * @param callback           Canonical `NanocellCliCallback`, or `NULL` to clear.
 * @param user_data          Opaque thread-safe caller context passed to `callback`.
 * @param out_error          Optional structured error output.
 * @return `NANOCELL_OK` on success, or negative `NANOCELL_ERR_*` status code.
 */
int32_t nanocell_session_cli_set_handler(
    const NanocellSessionHandle* session,
    const uint8_t* commands_json_ptr,
    size_t commands_json_len,
    NanocellCliCallback callback,
    void* user_data,
    NanocellBuffer* out_error
);

#ifdef __cplusplus
}
#endif

#endif /* NANOCELL_FFI_H */
