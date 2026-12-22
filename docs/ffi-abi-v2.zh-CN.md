# Nanocell C-ABI FFI v2 契约规范

> [English](./ffi-abi-v2.md) | 简体中文

本文档定义 `crates/nanocell-ffi` 与 `crates/nanocell-ffi/include/nanocell_ffi.h` 的跨语言 C-ABI v2 契约（`NANOCELL_FFI_ABI_VERSION = 2`），面向零 Node.js 宿主嵌入（C# `LibraryImport`、C/C++、Go cgo、Python ctypes/cffi），提供与核心 Rust 沙箱能力对等的完整接口。

领域术语以 [GLOSSARY.md](../GLOSSARY.md) 为准，关键架构决策记录于 [docs/adr/](./adr/)。

---

## 1. 设计原则与句柄拓扑

- **扁平句柄拓扑**：跨 C-ABI 边界仅存在三个拥有所有权的不透明句柄：`NanocellRuntimeHandle`、`NanocellSessionHandle` 与 `NanocellAbortHandle`。`NanocellSessionHandle` 是文件系统状态、挂载表、**Overlay**、快照、策略与工具注册表的唯一聚合根（见 [ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)）。
- **二进制零拷贝热路径 + 结构化 JSON 控制面**：原始二进制载荷（文件读写、分片读写、`exec` 的 stdin/stdout/stderr、WASI 0.3 `.wasm` 字节码）一律使用原始 `(const uint8_t* ptr, size_t len)` 切片与 `NanocellBuffer` 传递；结构化配置、元数据与多态操作统一使用 UTF-8 camelCase JSON（见 [ADR 0002](./adr/0002-ffi-v2-abi-design-and-merge-rules.md)）。
- **头文件完整文档覆盖**：`nanocell_ffi.h` 中的每一个宏、位掩码标志、结构体、回调类型定义和导出函数，都必须提供完整的 API 文档注释，明确说明契约、内存所有权、线程/重入安全性与错误语义。
- **Panic 安全**：所有 `extern "C"` 导出函数内部均经 `catch_unwind` 兜底，绝不让 Rust panic 跨越 FFI 边界展开。

---

## 2. 核心类型、常量与结构化错误模型

### 2.1 状态码（`int32_t`）

| 常量 | 数值 | 含义 |
| :--- | ---: | :--- |
| `NANOCELL_OK` | `0` | 成功 |
| `NANOCELL_ERR` | `-1` | 通用运行时或内部错误 |
| `NANOCELL_ERR_PANIC` | `-2` | FFI 边界捕获到 Rust panic |
| `NANOCELL_ERR_INVALID_ARG` | `-3` | 空指针、非法 UTF-8、非法 JSON 或非法标志位/参数 |
| `NANOCELL_ERR_VFS` | `-4` | POSIX 文件系统错误（具体错误码见 `out_error.code`，如 `ENOENT`、`EROFS`、`ENOSPC`） |
| `NANOCELL_ERR_POLICY` | `-5` | 被文件系统能力策略（`PolicyVfs`）或网络策略（`NetworkPolicy`）拒绝 |
| `NANOCELL_ERR_NOT_SUPPORTED` | `-6` | 不支持的操作或层级（如对 `ro` 挂载执行 `overlay_commit`，或调用未启用的 `l3`） |

### 2.2 结构化错误载荷（`out_error`）

所有可能失败的函数均接受可空的 `NanocellBuffer* out_error`。函数入口会先清空 `out_error`；调用方在复用同一 `NanocellBuffer` 变量前必须先释放旧的非空错误缓冲。失败时 `out_error` 写入 UTF-8 JSON：

```json
{
  "code": "EROFS",
  "kind": "policy",
  "message": "read-only path under capability policy",
  "syscall": "writeFile",
  "path": "/work/config/app.json"
}
```

- `code`：POSIX `VfsErrorCode`（如 `ENOENT`、`EEXIST`、`EISDIR`、`ENOTDIR`、`ENOTEMPTY`、`EINVAL`、`EACCES`、`EROFS`、`ENOSPC`、`ELOOP`、`ENAMETOOLONG`、`EFBIG`、`EIO`）或领域错误码（`INVALID_ARG`、`POLICY_DENIED`、`NOT_SUPPORTED`、`RUNTIME_ERR`、`PANIC`）。
- `kind`：`"vfs" | "policy" | "invalid_arg" | "not_supported" | "runtime" | "panic"`。
- `syscall` 与 `path`：适用时提供，便于跨语言 SDK 无损重建强类型异常。

### 2.3 缓冲所有权与执行三通道输出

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

- 空缓冲固定满足 `ptr == NULL && len == 0 && cap == 0`。
- 单个缓冲通过 `nanocell_buffer_free(buf)` 释放一次；`NanocellExecOutput` 通过 `nanocell_exec_output_free(out)` 一次性释放全部三个通道。
- `stdout_bytes` 与 `stderr_bytes` 直接承接原始字节，零 JSON 转义拷贝，100% 二进制安全。

### 2.4 位掩码标志与枚举常量

**VFS 标志位（`uint32_t`）**：

| 常量 | 位值 | 适用函数 | 含义 |
| :--- | :--- | :--- | :--- |
| `NANOCELL_VFS_FLAG_NONE` | `0` | 全部 VFS 函数 | 默认走 **Policy-Enforced Access**（受 `PolicyVfs` 约束） |
| `NANOCELL_VFS_FLAG_PRIVILEGED` | `1u << 0` | 全部 VFS 函数 | 走 **Privileged Access**（直通底层挂载表，绕过策略检查与拒绝审计） |
| `NANOCELL_VFS_FLAG_RECURSIVE` | `1u << 1` | `vfs_write`、`vfs_mkdir`、`vfs_remove` | 自动创建父目录或递归删除目录 |
| `NANOCELL_VFS_FLAG_APPEND` | `1u << 2` | `vfs_write` | 追加写入而非覆盖截断 |
| `NANOCELL_VFS_FLAG_FORCE` | `1u << 3` | `vfs_remove` | 路径不存在（`ENOENT`）时静默成功 |
| `NANOCELL_VFS_FLAG_NOFOLLOW` | `1u << 4` | `vfs_stat` | 不跟随末级符号链接（`lstat` 语义） |
| `NANOCELL_VFS_FLAG_DIR_ONLY` | `1u << 5` | `vfs_remove` | 仅允许删除目录（`rmdir` 语义） |
| `NANOCELL_VFS_FLAG_FILE_ONLY` | `1u << 6` | `vfs_remove` | 仅允许删除非目录（`unlink` 语义） |
| `NANOCELL_VFS_FLAG_SYMLINK` | `1u << 7` | `vfs_link` | 创建符号链接；不置位时创建硬链接 |

**事务操作常量（`uint32_t`）**：`NANOCELL_TX_BEGIN = 1u`、`NANOCELL_TX_COMMIT = 2u`、`NANOCELL_TX_ROLLBACK = 3u`。

**流式输出通道常量（`uint8_t`）**：`NANOCELL_STREAM_STDOUT = 1u`、`NANOCELL_STREAM_STDERR = 2u`。

### 2.5 宿主回调（每类唯一规范签名）

所有可能阻塞的宿主回调均接收仅在回调期间有效的借用指针 `const NanocellCancelToken*`。传入 `NULL` 卸载回调时，会通过 `CallbackGate` 同步排空所有在途回调后再返回。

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

## 3. 完整导出函数总表（共 66 个）

### 3.1 元信息与内存管理（4）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_ffi_abi_version` | `() -> uint32_t` | 返回 `2` |
| `nanocell_ffi_capabilities_json` | `() -> NanocellBuffer` | 构建与能力探测 JSON（`abiVersion`、`crateVersion`、`targetTriple`、`buildProfile`、`gitSha`、`tiers`、`l3Available`、`ptc`、`binarySafePtc`、`stagedExternalTools`、`networkPolicy`、`wasip3Plugins`、`wasip3Http`、`hostMounts`、`overlayCow`、`snapshots`、`streamingOutput`、`shellCommands`、`shellInterpreters`、`audit`、`customDevices: false`，以及权威 L2 `toolbox` 元数据：`wasmFiles`、`coreutilsCommands`、`nativeBuiltinCommands`、`wasmToolboxCommands`、`defaultCommands`） |
| `nanocell_buffer_free` | `(NanocellBuffer buf) -> void` | 空缓冲调用安全幂等 |
| `nanocell_exec_output_free` | `(NanocellExecOutput out) -> void` | 一次性释放 `NanocellExecOutput` 全部三个缓冲 |

### 3.2 Runtime、WASI 0.3 插件与取消控制（8）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_runtime_create` | `(config_json, out_error) -> NanocellRuntimeHandle*` | `RuntimeConfig`：`wasmDir`、`aotCache`、`aotCacheDir`、`epochTickMs`、`defaultMemoryLimitBytes`、`poolingAllocator`、`disabledWasm`、`workerThreads`、`stagingRoot`、`cleanStagingRootOnStart` |
| `nanocell_runtime_destroy` | `(runtime) -> void` | 销毁前调用方必须先销毁所有关联 Session |
| `nanocell_runtime_register_wasip3_file` | `(runtime, cmd_name, wasm_path, opts_json, out_error) -> NanocellBuffer` | 动态注册 WASI 0.3 CLI 组件文件（`wasi:cli/run` + `wasi:http/client`）；`opts_json` 支持 `argvPrefix`、`componentName`、`aliases`；返回 `AotLoadStats` JSON |
| `nanocell_runtime_register_wasip3_bytes` | `(runtime, cmd_name, wasm_bytes, opts_json, out_error) -> NanocellBuffer` | 同上，直接传入原始 `.wasm` 字节；返回 `AotLoadStats` JSON |
| `nanocell_abort_create` | `(runtime) -> NanocellAbortHandle*` | 创建 L1 + L2 联动取消句柄 |
| `nanocell_abort_trigger` | `(abort) -> void` | 线程安全；同时触发 L1 取消标志与 Wasmtime epoch 中断 |
| `nanocell_abort_destroy` | `(abort) -> void` | 释放取消句柄 |
| `nanocell_cancel_is_requested` | `(token) -> uint8_t` | 已取消返回 `1`，否则返回 `0` |

### 3.3 Session 生命周期、策略、审计与命令目录（7）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_session_create` | `(runtime, config_json, out_error) -> NanocellSessionHandle*` | 详见 §4.1 `SessionConfig` |
| `nanocell_session_destroy` | `(session) -> void` | 中止全部活跃执行并排空在途回调后销毁 |
| `nanocell_session_abort_all` | `(session) -> int32_t` | 取消该 Session 下所有活跃执行与在途回调 |
| `nanocell_session_set_fs_policy` | `(session, policy_json, out_error) -> int32_t` | 热更新 `PolicyVfs` 规则与 `/dev/*` 设备策略检查器，自动保留内置只读虚拟目录（`/usr/bin`、`/usr/lib/nanocell`、`<homeDir>/nanocell/tools` 等）的默认 `ro` 规则 |
| `nanocell_session_set_network_policy` | `(session, policy_json, out_error) -> int32_t` | 热更新出站 `NetworkPolicy` |
| `nanocell_session_set_audit_handler` | `(session, callback, user_data) -> int32_t` | 注册/卸载实时 JSON 审计回调（覆盖 `fs.denied`、`exec.*`、`tool.call`、`ptc.call`、`mount.*`、`network.blocked`） |
| `nanocell_session_list_commands` | `(session, out_error) -> NanocellBuffer` | 返回 `/usr/bin` 完整有序命令名 JSON 数组（含 L2 工具箱 + 动态 WASI 0.3 插件 + 原生下沉 L1 解释器 + 宿主 **Shell Commands**） |

### 3.4 统一执行入口（1）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_session_exec` | `(runtime, session, req_json, stdin_ptr, stdin_len, abort_handle, on_output, output_user_data, out_result, out_error) -> int32_t` | 同步阻塞执行 `auto`/`ts`/`js`/`py`/`bash`；填充三通道 `NanocellExecOutput`；支持可选流式回调 `on_output`。详见 §4.2 |

### 3.5 挂载与 Copy-on-Write Overlay 生命周期（6）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_session_mount` | `(session, spec_json, out_error) -> int32_t` | 多态 Tagged JSON 挂载入口（`"kind": "host" \| "memory" \| "alias" \| "virtualFiles" \| "virtualHostDir"`）。详见 §4.3 |
| `nanocell_session_unmount` | `(session, guest_path, out_error) -> int32_t` | 拒绝卸载 `"/"` 以及仍有活跃别名引用的宿主挂载目标；刷新虚拟挂载只读策略并触发 `mount.unmounted` 审计事件 |
| `nanocell_session_list_mounts` | `(session, out_error) -> NanocellBuffer` | 返回所有活跃非根挂载 JSON 数组（`kind`、`guestPath`、`hostDir?`、`mode?`、`targetGuestPath?`） |
| `nanocell_session_overlay_diff` | `(session, guest_path, out_error) -> NanocellBuffer` | 预览相对宿主机下层目录的暂存变更（`DiffEntry[]` JSON）；必须显式传入 `guest_path`，对非 `cow` 挂载返回 `NANOCELL_ERR_NOT_SUPPORTED` |
| `nanocell_session_overlay_commit` | `(session, guest_path, opts_json, out_error) -> NanocellBuffer` | 将 **Overlay** 暂存变更写回宿主机目录（`opts_json`: `{ checkCaseConflicts?: bool }`）；返回 `CommitResult` JSON；拒绝非 `cow` 挂载 |
| `nanocell_session_overlay_discard` | `(session, guest_path, out_error) -> int32_t` | 丢弃 **Overlay** 上层暂存变更而不改动宿主机；拒绝非 `cow` 挂载 |

### 3.6 复合快照、事务、变更追踪与 GC（9）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_session_snapshot_create` | `(session, label_ptr, label_len, out_error) -> NanocellBuffer` | 创建 **Composite Snapshot**（自动排除 **Virtual Mounts** 与 `/host` 命名空间）；返回 `SnapshotInfo` JSON |
| `nanocell_session_snapshot_list` | `(session, out_error) -> NanocellBuffer` | 返回 `SnapshotInfo[]` JSON |
| `nanocell_session_snapshot_rollback` | `(session, snapshot_id, out_error) -> int32_t` | 将全部受追踪挂载原子回滚至 `snapshot_id` |
| `nanocell_session_snapshot_diff` | `(session, from_id, to_id_or_null, out_error) -> NanocellBuffer` | 比对 `from_id` 与 `to_id`（`to_id_len == 0` 时比对当前状态）；返回 `DiffEntry[]` JSON |
| `nanocell_session_snapshot_delete` | `(session, snapshot_id, out_error) -> int32_t` | 删除指定快照元数据 |
| `nanocell_session_vfs_tx` | `(session, op, out_error) -> int32_t` | 显式 VFS 事务控制（`NANOCELL_TX_BEGIN / COMMIT / ROLLBACK`） |
| `nanocell_session_vfs_rev` | `(session, out_rev, out_error) -> int32_t` | 读取当前单调递增修订号（`int64_t`） |
| `nanocell_session_vfs_changes_since` | `(session, since_rev, out_error) -> NanocellBuffer` | 查询 `since_rev` 之后的变更记录（`VfsChange[]` JSON；多挂载场景下若检查点已被淘汰或未知则返回 `EINVAL`） |
| `nanocell_session_vfs_gc` | `(session, out_error) -> NanocellBuffer` | 执行 CAS Blob 垃圾回收；返回 `GcResult` JSON |

### 3.7 路径级 POSIX VFS 操作（18）

全部 VFS 函数均将相对路径解析到 `session.workDir`，并统一接受 `uint32_t flags`（`0` = **Policy-Enforced Access**；`NANOCELL_VFS_FLAG_PRIVILEGED` = **Privileged Access**）。

**二进制 I/O（5）**：
- `nanocell_session_vfs_read(session, path, flags, out_error) -> NanocellBuffer`
- `nanocell_session_vfs_read_range(session, path, offset, max_len, flags, out_error) -> NanocellBuffer`
- `nanocell_session_vfs_write(session, path, data, mode, flags /* PRIVILEGED|RECURSIVE|APPEND */, out_error) -> int32_t`（`mode == 0` 使用默认 `0o644`）
- `nanocell_session_vfs_write_range(session, path, offset, data, flags /* PRIVILEGED */, out_written, out_error) -> int32_t`
- `nanocell_session_vfs_truncate(session, path, length, flags /* PRIVILEGED */, out_error) -> int32_t`

**元数据、链接与批量种子（13）**：
- `nanocell_session_vfs_stat(session, path, flags /* PRIVILEGED|NOFOLLOW */, out_error) -> NanocellBuffer`（`VfsStat` JSON）
- `nanocell_session_vfs_exists(session, path, flags /* PRIVILEGED */, out_exists, out_error) -> int32_t`
- `nanocell_session_vfs_list_dir(session, path, flags /* PRIVILEGED */, out_error) -> NanocellBuffer`（`VfsDirent[]` JSON）
- `nanocell_session_vfs_mkdir(session, path, mode, flags /* PRIVILEGED|RECURSIVE */, out_error) -> int32_t`（`mode == 0` 使用默认 `0o755`）
- `nanocell_session_vfs_remove(session, path, flags /* PRIVILEGED|RECURSIVE|FORCE|DIR_ONLY|FILE_ONLY */, out_error) -> int32_t`
- `nanocell_session_vfs_rename(session, old_path, new_path, flags /* PRIVILEGED */, out_error) -> int32_t`
- `nanocell_session_vfs_copy(session, src_path, dst_path, flags /* PRIVILEGED */, out_error) -> int32_t`
- `nanocell_session_vfs_chmod(session, path, mode, flags /* PRIVILEGED */, out_error) -> int32_t`
- `nanocell_session_vfs_utimes(session, path, atime_ms, mtime_ms, flags /* PRIVILEGED */, out_error) -> int32_t`
- `nanocell_session_vfs_link(session, target_or_existing, link_path, flags /* PRIVILEGED|SYMLINK */, out_error) -> int32_t`
- `nanocell_session_vfs_readlink(session, path, flags /* PRIVILEGED */, out_error) -> NanocellBuffer`
- `nanocell_session_vfs_realpath(session, path, flags /* PRIVILEGED */, out_error) -> NanocellBuffer`
- `nanocell_session_vfs_seed(session, seed_json, out_error) -> int32_t`（原子事务批量写入，相对 `baseDir` 按 `workDir` 解析；`{ baseDir?, privileged?: true, files: Record<path, string | { content, encoding?: "utf8"|"base64", mode? }> }`）

### 3.8 PTC 工具、Staged 工具、Shell Command 与回复通道（13）

**回复通道（5）**：
- `nanocell_reply_set_json(reply_sink, json_ptr, json_len) -> void`
- `nanocell_reply_set_text(reply_sink, text_ptr, text_len) -> void`
- `nanocell_reply_set_binary(reply_sink, media_type_ptr, media_type_len, data_ptr, data_len) -> void`
- `nanocell_reply_set_error(reply_sink, err_ptr, err_len) -> void`
- `nanocell_cli_reply_set(reply_sink, exit_code, stdout_ptr, stdout_len, stderr_ptr, stderr_len) -> void`（回调中未设置即视作未处理，由 Bash 返回 POSIX `127`）

**PTC 工具（5）**：
- `nanocell_session_ptc_set_tools(session, req_json, out_error) -> int32_t`（`{ mode: "upsert"|"replace", parseOptions?: { defaultNamespace?, defaultNamespaceDescription?, preset? }, tools: <任意受支持的 JSON/MCP/OpenAI/Anthropic/Nanocell 定义> }`）
- `nanocell_session_ptc_remove_tools(session, req_json, out_error) -> int32_t`（`{ names?: string[], namespaces?: string[], clearAll?: bool, resetUsage?: bool }`）
- `nanocell_session_ptc_inspect(session, req_json, out_error) -> NanocellBuffer`（`{ action: "list"|"listNamespaces"|"listSpecs"|"renderAll"|"renderNamespace"|"generateStubs"|"generateFiles"|"usageSnapshot", namespace?: string, language?: "ts"|"py" }`）
- `nanocell_session_ptc_restore_usage(session, snapshot_json, out_error) -> int32_t`（从先前由 `ptc_inspect` `action: "usageSnapshot"` 导出的 `PtcUsageSnapshot` JSON 恢复用量与衰减权重）
- `nanocell_session_ptc_set_handler(session, callback, user_data) -> int32_t`

**Staged 工具（2）**：
- `nanocell_session_staged_set_tools(session, req_json, out_error) -> int32_t`（`{ mode: "upsert"|"replace"|"remove"|"clear", specs?: StagedToolSpec[], names?: string[] }`）
- `nanocell_session_staged_set_handler(session, callback, user_data) -> int32_t`

**Shell Command（1）**：
- `nanocell_session_cli_set_handler(session, commands_json, callback, user_data, out_error) -> int32_t`（`commands_json` 声明命令名数组并同步至只读 `/usr/bin`；传 `callback == NULL` 排空在途调用并清理对应 `/usr/bin` 存根）

---

## 4. 核心 JSON 结构说明

### 4.1 `SessionConfig`（`nanocell_session_create`）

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

- **L2 原生下沉解释器**：`registerShellInterpreters` 默认为 `true`，通过 `CoreExecutor` 与 `nanocell-engine` 的原生命令派发（`NativeCommand`）将 `python3`/`python` 直连进程内 Rust Monty、将 `node`/`qjs`/`js`/`ts`/`tsx` 直连进程内 Rust QuickJS-NG，具备实时 `BytePipe` 管道流、共享虚拟标准库 `/usr/lib/nanocell`、`NetworkPolicy`、PTC 与瞬时取消能力（无需独立的 `monty.wasm`）。如需在进程级禁用某个嵌入式解释器，可在 `RuntimeConfig.disabledWasm` 中加入 `"monty"` 或 `"quickjs"`。
- **DevFS 向前兼容预留**：`NanocellSession` 内部独立持有由 `devices.randomSeed` 初始化的 `VirtualDeviceRegistry`。标准 POSIX 设备（`/dev/null`、`/dev/zero`、`/dev/full`、`/dev/urandom`、`/dev/random`、`/dev/tty`、`/dev/stdin|stdout|stderr`、`/dev/fd/*`）及 Bash `<(...)`/`>(...)` 进程替换开箱可用，并服从 `fsPolicy` 中对 `/dev/*` 的显式规则。未来如需支持静态设备或自定义设备回调，只需在 `devices` 对象或导出函数中向后兼容增量追加，无需推翻 ABI v2。

### 4.2 `SessionExecRequest` 与 `NanocellExecOutput.meta_json`

**请求载荷（`req_json`）**：
- `code`、`tier`（`"auto" | "ts" | "js" | "py" | "bash" | "l3"`）、`args`（透传至 Bash 位置参数 `$1..$N` 及 L1 `argv`）、`cwd`、`env`、`filename`
- `timeoutMs`（`0` 表示禁用超时，缺省默认 `60000`）、`memoryLimitBytes`、`maxOutputBytes`、`maxOpenHandles`
- `atomic`、`rollbackOnNonZeroExit`、`captureOutput`（默认 `true`；纯流式消费时可设 `false` 避免双重缓冲）
- `fsPolicyOverride`（可选 `{ defaultAccess, rules }`，仅对本次执行生效的零拷贝策略覆盖）
- `networkPolicyOverride`（可选单次执行覆盖 `NetworkPolicy`）
- `quickjs`：`{ maxStackSizeBytes?, wrapAsyncIife? }`
- `monty`：`{ maxRecursionDepth?, inputsJson? }`

**结果元数据（`out_result.meta_json`）**：
- `tier`、`exitCode`、`valueJson`、`error`
- `stdoutTruncated`、`stderrTruncated`、`timedOut`、`aborted`、`durationMs`
- `peakOpenHandles`、`leakedHandlesAfterTeardown`
- `networkBlockedCount`、`networkBlockedTargets`
- `escalationHint`（可选的结构化 L1/L2 → L3 升级诊断提示）

### 4.3 `MountSpec`（`nanocell_session_mount` 与 `SessionConfig.mounts[]`）

| `kind` | 必填字段 | 可选字段 | 行为说明 |
| :--- | :--- | :--- | :--- |
| `"host"` | `hostDir`、`guestPath` | `mode`（默认 `"cow"`，可选 `"ro"`）、`upperDbFilename`、`quota`、`validateWindowsFilenames` | 挂载 **Host Mount**；仅 `cow` 模式支持 **Overlay** diff/commit/discard |
| `"memory"` | `guestPath` | `quota`、`excludeFromDiff`（默认 `false`） | 挂载临时 **Memory Mount**（继承会话 `quota`，带配额时使用内存 SQLite，否则使用 `MemoryVfs`；`excludeFromDiff: true` 时按 `tmpfs` 语义排除出 `snapshot_diff`，仍参与 `snapshot_rollback`） |
| `"alias"` | `guestPath`、`targetGuestPath` | — | 挂载 **Alias Mount**，零拷贝共享同一底层 **Host Mount** 实例（拒绝自别名；排除在事务/快照/Diff/修订追踪/GC 之外；卸载或替换源挂载前须先卸载别名） |
| `"virtualFiles"` | `guestPath`、`files`（`Record<relPath, string>`） | `mode`（默认 `0o644`） | 挂载只读 **Virtual Mount**，排除在快照、Diff、修订追踪与 GC 之外 |
| `"virtualHostDir"` | `guestPath`、`hostDir` | — | 将宿主机目录以只读 **Virtual Mount** 形式挂载（如 `/usr/lib/nanocell/ext/*` 外部标准库扩展），排除在快照、Diff、修订追踪与 GC 之外 |

保留路径（`"/"`、`"/dev"`、`"/dev/*"`）一律拒绝并返回 `NANOCELL_ERR_INVALID_ARG`。

---

## 5. 线程安全、回调重入与自由挂载范式

- **多会话并发**：多个 `NanocellSessionHandle` 可在多线程下安全共享同一个 `NanocellRuntimeHandle`。
- **回调重入安全**：执行 `nanocell_session_exec` 期间，引擎仅在单次底层文件调用时短暂加锁 `vfs`，**在触发宿主 PTC、Staged 或 Shell Command 回调时绝不持有 `vfs` 或 `mount_root` 锁**。宿主可在回调线程内部直接重入调用 `nanocell_session_mount`、`nanocell_session_unmount`、`nanocell_session_list_mounts` 或 `nanocell_session_vfs_*`，零死锁风险。
- **推荐的动态审批挂载范式**：宿主若需允许 Agent 按需申请访问宿主机目录，可自行注册 **PTC Tool**（供 L1 调用）和/或 **Shell Command**（供 L2 调用），并定义业务友好的参数结构（例如逻辑项目名而非暴露宿主机绝对路径）。宿主审批通过后在回调中直接调用 `nanocell_session_mount`（默认拒绝策略下可同步调用 `nanocell_session_set_fs_policy` 放行），同一条脚本的后续语句将立即看到新挂载的目录与最新策略。

---

## 6. 与 TypeScript SDK 的有意设计差异

从 `@nanocell/core` 迁移或编写多语言宿主封装时，请注意以下有意差异：

| 能力 | TypeScript SDK（`@nanocell/core`） | C-ABI FFI v2（`nanocell-ffi`） | 设计理由 |
| :--- | :--- | :--- | :--- |
| 独立 VFS 句柄 | 额外导出独立 `NativeVfs`、`OverlayVfs`、`MountVfs` | 仅以 `NanocellSessionHandle` 为唯一聚合根 | 消除跨 FFI 借用悬挂与异构 GC 析构序风险（[ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)） |
| 策略隔离视图 | `cell.withPolicy(policy)` 返回 `NanocellPolicyView` 对象 | `nanocell_session_set_fs_policy` + `SessionExecRequest.fsPolicyOverride` | 维持扁平句柄拓扑，同时支持同 Session 并发执行不同策略（[ADR 0003](./adr/0003-policy-override-over-view-handles.md)） |
| Overlay 目标选择 | 省略 `guestPath` 时隐式回退至 `primary_mount` | 强制显式传入 `guest_path`，且拒绝非 `cow` 挂载 | 避免多挂载场景下误写回或静默空提交 |
| 沙箱动态申请挂载 | 内置 `onMountRequest`、`nanocell-mount`、`ptc.requestMount` | 由宿主用 `session_mount` + PTC / Shell Command 回调自由组合 | 解耦底层机制与宿主审批交互，避免向沙箱暴露宿主机真实路径格式 |
| 自定义 `/dev/*` 设备 | 提供 `cell.registerDevice(path, spec)` 回调桥 | 内置标准 POSIX `/dev/*` + `devices.randomSeed` + `/dev/*` 策略拦截（`customDevices: false`） | 避免 v2 阶段引入有状态的跨语言设备描述符表，同时保留向后兼容的增量扩展点 |
| 底层 Inode 句柄 | `@nanocell/native` 暴露 `openInode` 等方法 | 不暴露 | 仅服务内部 WASI/9p 驱动，宿主侧已有完整路径分片读写 |
| 命名沙箱持久化目录 | `sandbox-store.ts`（`~/.nanocell/sandboxes`） | 留给宿主或上层 SDK 管理 | 属于应用层目录约定，非沙箱内核原语 |
| Staged External Tools | TS SDK 暂未暴露 | 原生提供（`nanocell_session_staged_*`） | Rust 内置的重型外部宿主程序暂存导出与原子回写桥接 |
