# Nanocell C-ABI FFI v4 契约规范

> [English](./ffi-abi-v4.md) | 简体中文

本文档定义 `crates/nanocell-ffi` 与 `crates/nanocell-ffi/include/nanocell_ffi.h` 的跨语言 C-ABI v4 契约（`NANOCELL_FFI_ABI_VERSION = 4`，共 70 个导出符号），面向零 Node.js 宿主嵌入（C# `LibraryImport`、C/C++、Go cgo、Python ctypes/cffi），同时提供完整的纯 Rust **Core Sandbox** 与可选的纯 Rust **OS Sandbox**（`wasm-os` + `native`）。

领域术语以 [GLOSSARY.md](../GLOSSARY.md) 为准，关键架构决策记录于 [docs/adr/](./adr/)（特别是 [ADR 0006](./adr/0006-rust-os-sandbox-and-ffi-v4.md)）。

---

## 1. 设计原则与句柄拓扑

- **扁平句柄拓扑**：跨 C-ABI 边界仅存在三个拥有所有权的不透明句柄：`NanocellRuntimeHandle`、`NanocellSessionHandle` 与 `NanocellAbortHandle`。`NanocellSessionHandle` 是文件系统状态、挂载表、**Overlay**、快照、策略、工具注册表与可选 **OS Sandbox** 的唯一聚合根（见 [ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)）。
- **二进制零拷贝热路径 + 结构化 JSON 控制面**：原始二进制载荷（文件读写、分片读写、`exec` 的 stdin/stdout/stderr、WASI 0.3 `.wasm` 字节码）一律使用原始 `(const uint8_t* ptr, size_t len)` 切片与 `NanocellBuffer` 传递；结构化配置、元数据与多态操作统一使用 UTF-8 camelCase JSON（兼容 Anthropic/Claude 工具 Schema 与 BM25 检索协议的 `PtcToolSchemaEntry` 和 `PtcSearchMatch` 除外，二者有意保留 `snake_case` 字段如 `input_schema`、`output_schema`、`tool_name`、`catalog_key`、`dispatch_name`、`ptc_call`；见 [ADR 0002](./adr/0002-ffi-v2-abi-design-and-merge-rules.md) 与 [ADR 0006](./adr/0006-rust-os-sandbox-and-ffi-v4.md)）。
- **头文件完整文档覆盖**：`nanocell_ffi.h` 中的每一个宏、位掩码标志、结构体、回调类型定义和导出函数，都必须提供完整的 API 文档注释，明确说明契约、内存所有权、线程/重入安全性与错误语义。
- **Panic 安全**：所有 `extern "C"` 导出函数内部均经 `catch_unwind` 兜底，绝不让 Rust panic 跨越 FFI 边界展开。Release 构建固定保留 `panic = "unwind"` 以保证该不变式。

---

## 2. 核心类型、常量与结构化错误模型

### 2.1 状态码（`int32_t`）

| 常量 | 数值 | 含义 |
| :--- | ---: | :--- |
| `NANOCELL_OK` | `0` | 成功 |
| `NANOCELL_ERR` | `-1` | 通用运行时或内部错误 |
| `NANOCELL_ERR_PANIC` | `-2` | FFI 边界捕获到 Rust panic |
| `NANOCELL_ERR_INVALID_ARG` | `-3` | 空指针、非法 UTF-8、非法 JSON、未知 `runtime` 或非法标志位/参数 |
| `NANOCELL_ERR_VFS` | `-4` | POSIX 文件系统错误（具体错误码见 `out_error.code`，如 `ENOENT`、`EROFS`、`ENOSPC`） |
| `NANOCELL_ERR_POLICY` | `-5` | 被文件系统能力策略（`PolicyVfs`）拒绝；执行期出站 `NetworkPolicy` 拦截仍返回 `NANOCELL_OK`，并在 `meta_json` 中上报 `networkBlockedCount` / `networkBlockedTargets` 及 `network.blocked` 审计事件 |
| `NANOCELL_ERR_NOT_SUPPORTED` | `-6` | 不支持或不可用的操作（如对 `ro` 挂载执行 `overlay_commit`，或在未启用/不可用 OS Sandbox 时请求 `runtime: "os"` / `boot` / `warmup`，对应 `code: "OS_SANDBOX_UNAVAILABLE"`） |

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

- `code`：POSIX `VfsErrorCode`（如 `ENOENT`、`EEXIST`、`EISDIR`、`ENOTDIR`、`ENOTEMPTY`、`EINVAL`、`EACCES`、`EROFS`、`ENOSPC`、`ELOOP`、`ENAMETOOLONG`、`EFBIG`、`EIO`——其中 `kind: "policy"` 拒绝固定上报 POSIX `EACCES` 或 `EROFS`）或领域错误码（`INVALID_ARG`、`NOT_SUPPORTED`、`OS_SANDBOX_UNAVAILABLE`、`RUNTIME_ERR`、`PANIC`）。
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

所有 17 个带 `uint32_t flags` 参数的 `nanocell_session_vfs_*` 函数均通过按位或（`|`）组合下列常量（`nanocell_session_vfs_seed` 不接受 `flags`，改为通过 JSON 字段 `"privileged": boolean` 控制）。**严格校验**：传入未知位或该函数允许掩码之外的任意位都会立即返回 `NANOCELL_ERR_INVALID_ARG`（绝不静默忽略）。

| 常量 | 位值（十六进制） | 适用函数 | 含义与组合规则 |
| :--- | :--- | :--- | :--- |
| `NANOCELL_VFS_FLAG_NONE` | `0`（`0x00`） | 全部 17 个带 `flags` 的 VFS 函数 | 默认走 **Policy-Enforced Access**（受 `PolicyVfs` 约束，拒绝时触发 `fs.denied` 审计事件） |
| `NANOCELL_VFS_FLAG_PRIVILEGED` | `1u << 0`（`0x01`） | 全部 17 个带 `flags` 的 VFS 函数 | 走 **Privileged Access**（直通底层挂载表，绕过策略检查与拒绝审计） |
| `NANOCELL_VFS_FLAG_RECURSIVE` | `1u << 1`（`0x02`） | `vfs_write`、`vfs_mkdir`、`vfs_remove` | 自动创建缺失父目录（`vfs_write`、`vfs_mkdir` 的 `mkdir -p` 语义），或递归删除整个目录树（`vfs_remove`，与 `DIR_ONLY` 联用亦生效） |
| `NANOCELL_VFS_FLAG_APPEND` | `1u << 2`（`0x04`） | `vfs_write` | 若文件已存在则在末尾追加（保留原有权限 `mode`）；若文件不存在则创建并应用 `mode` 与 `RECURSIVE` |
| `NANOCELL_VFS_FLAG_FORCE` | `1u << 3`（`0x08`） | `vfs_remove` | 路径不存在（`ENOENT`）时静默返回 `NANOCELL_OK`；对普通 `rm`、`DIR_ONLY` 与 `FILE_ONLY` 均生效 |
| `NANOCELL_VFS_FLAG_NOFOLLOW` | `1u << 4`（`0x10`） | `vfs_stat` | 不跟随末级符号链接（`lstat` 语义） |
| `NANOCELL_VFS_FLAG_DIR_ONLY` | `1u << 5`（`0x20`） | `vfs_remove` | 仅允许删除目录（`rmdir` 语义；对非目录报 `ENOTDIR`，对非空目录需配合 `RECURSIVE` 否则报 `ENOTEMPTY`）。**与 `FILE_ONLY` 互斥**（同时设置返回 `NANOCELL_ERR_INVALID_ARG`） |
| `NANOCELL_VFS_FLAG_FILE_ONLY` | `1u << 6`（`0x40`） | `vfs_remove` | 仅允许删除非目录（`unlink` 语义；对目录报 `EISDIR`；`RECURSIVE` 无效果）。**与 `DIR_ONLY` 互斥** |
| `NANOCELL_VFS_FLAG_SYMLINK` | `1u << 7`（`0x80`） | `vfs_link` | 创建符号链接，原样保存 `target`（非空且不含 NUL，允许相对路径或悬空目标）；不置位时创建硬链接（`target` 须为已存在的常规文件，相对路径按 `workDir` 解析） |

**各 VFS 函数允许的 `flags` 矩阵**：

| 函数 | 允许的位掩码 |
| :--- | :--- |
| `vfs_read`、`vfs_read_range`、`vfs_write_range`、`vfs_truncate`、`vfs_exists`、`vfs_list_dir`、`vfs_rename`、`vfs_copy`、`vfs_chmod`、`vfs_utimes`、`vfs_readlink`、`vfs_realpath` | `NONE \| PRIVILEGED` |
| `vfs_write` | `NONE \| PRIVILEGED \| RECURSIVE \| APPEND` |
| `vfs_stat` | `NONE \| PRIVILEGED \| NOFOLLOW` |
| `vfs_mkdir` | `NONE \| PRIVILEGED \| RECURSIVE` |
| `vfs_remove` | `NONE \| PRIVILEGED \| RECURSIVE \| FORCE \| DIR_ONLY \| FILE_ONLY`（`DIR_ONLY` 与 `FILE_ONLY` 互斥） |
| `vfs_link` | `NONE \| PRIVILEGED \| SYMLINK` |
| `vfs_seed` | *（无 `flags` 参数，使用 JSON 字段 `"privileged"`，默认 `true`）* |

**事务操作常量（`nanocell_session_vfs_tx` 的 `uint32_t op`）**：
- `NANOCELL_TX_BEGIN = 1u`：开启显式 VFS 事务
- `NANOCELL_TX_COMMIT = 2u`：提交当前显式 VFS 事务
- `NANOCELL_TX_ROLLBACK = 3u`：回滚当前显式 VFS 事务
- 其他任意值均返回 `NANOCELL_ERR_INVALID_ARG`。

**流式输出通道常量（`NanocellOutputCallback` 的 `uint8_t stream_id`）**：
- `NANOCELL_STREAM_STDOUT = 1u`
- `NANOCELL_STREAM_STDERR = 2u`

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

## 3. 完整导出函数总表（共 70 个）

### 3.1 元信息与内存管理（4）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_ffi_abi_version` | `() -> uint32_t` | 返回 `4` |
| `nanocell_ffi_capabilities_json` | `() -> NanocellBuffer` | 构建与能力探测 JSON（`abiVersion`: `4`、`crateVersion`、`targetTriple`、`buildProfile`、`gitSha?`、`runtimes`: `["ts","js","py","bash","os"]`、`ptc`、`binarySafePtc`、`witPtc`、`stagedExternalTools`、`networkPolicy`、`wasip3Plugins`、`wasip3Http`、`hostMounts`、`overlayCow`、`snapshots`、`streamingOutput`、`shellCommands`、`shellInterpreters`、`audit`、`customDevices: false`、`osSandbox`: `{ backends, nativeDriver, jit, hostShellBridge }`，以及权威 WASI `toolbox` 元数据） |
| `nanocell_buffer_free` | `(NanocellBuffer buf) -> void` | 空缓冲调用安全幂等 |
| `nanocell_exec_output_free` | `(NanocellExecOutput out) -> void` | 一次性释放 `NanocellExecOutput` 全部三个缓冲 |

### 3.2 Runtime、弹性内存池、WASI 0.3 插件与取消控制（9）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_runtime_create` | `(config_json, out_error) -> NanocellRuntimeHandle*` | 详见 §4.1 `RuntimeConfig`（`wasmDir`、`aotCache`、`aotCacheDir`、`epochTickMs`、`totalMemoryLimitBytes`、`defaultMemoryLimitBytes`、`poolingAllocator`、`disabledWasm`、`workerThreads`、`stagingRoot`、`cleanStagingRootOnStart`） |
| `nanocell_runtime_destroy` | `(runtime) -> void` | 销毁前调用方必须先销毁所有关联 Session |
| `nanocell_runtime_stats` | `(runtime, out_error) -> NanocellBuffer` | 返回 **Elastic Memory Pool** 运行时统计 JSON（`{ totalMemoryLimitBytes, defaultMemoryLimitBytes, memoryUsedBytes }`） |
| `nanocell_runtime_register_wasip3_file` | `(runtime, cmd_name, wasm_path, opts_json, out_error) -> NanocellBuffer` | 动态注册 WASI 0.3 CLI 组件文件（`wasi:cli/run` + `wasi:http/client`）；空 `wasm_path` 返回 `NANOCELL_ERR_INVALID_ARG`；`opts_json` 支持 `argvPrefix`、`componentName`、`aliases`；返回 `AotLoadStats` JSON |
| `nanocell_runtime_register_wasip3_bytes` | `(runtime, cmd_name, wasm_bytes, opts_json, out_error) -> NanocellBuffer` | 同上，直接传入原始 `.wasm` 字节；空 `wasm_bytes` 返回 `NANOCELL_ERR_INVALID_ARG`；返回 `AotLoadStats` JSON |
| `nanocell_abort_create` | `(runtime) -> NanocellAbortHandle*` | 创建统一取消句柄（联动进程内脚本解释器、Wasmtime Bash/WASI 与 **OS Sandbox** 执行） |
| `nanocell_abort_trigger` | `(abort) -> void` | 线程安全；同时触发进程内取消标志、Wasmtime epoch 中断与 OS Sandbox 中止 |
| `nanocell_abort_destroy` | `(abort) -> void` | 释放取消句柄 |
| `nanocell_cancel_is_requested` | `(token) -> uint8_t` | 已取消返回 `1`，否则返回 `0` |

### 3.3 Session 生命周期、策略、审计、命令目录与 OS 控制（8）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_session_create` | `(runtime, config_json, out_error) -> NanocellSessionHandle*` | 详见 §4.2 `SessionConfig`（含 `timezone`、`env`、`os`） |
| `nanocell_session_destroy` | `(session) -> void` | 中止全部活跃执行、停止已启动的 **OS Sandbox** 并排空在途回调后销毁 |
| `nanocell_session_abort_all` | `(session) -> int32_t` | 取消该 Session 下所有活跃执行与在途回调 |
| `nanocell_session_set_fs_policy` | `(session, policy_json, out_error) -> int32_t` | 热更新 `FsPolicyConfig`（§4.3）与 `/dev` 设备策略检查器，自动保留内置只读虚拟目录的默认 `ro` 规则；传空切片可重置为无限制 `rw` |
| `nanocell_session_set_network_policy` | `(session, policy_json, out_error) -> int32_t` | 热更新出站 `NetworkPolicy`（§4.4），同时生效于 Core Sandbox 与 OS Sandbox；必须传非空 JSON（传 `"{}"` 重置为默认值） |
| `nanocell_session_set_audit_handler` | `(session, callback, user_data) -> int32_t` | 注册/卸载实时 JSON 审计回调（详见 §4.9 `SessionAuditEvent`） |
| `nanocell_session_list_commands` | `(session, out_error) -> NanocellBuffer` | 返回 `/usr/bin` 完整有序命令名 JSON 数组（含 WASI 工具箱 + 动态 WASI 0.3 插件 + 原生下沉解释器 + 宿主 **Shell Commands** + 启用 **Wasm-Linux Backend**（`wasm-os`）时的懒加载 Linux 发行版命令） |
| `nanocell_session_os_control` | `(session, req_json, out_error) -> NanocellBuffer` | 查询或控制当前 Session 的 **OS Sandbox** 生命周期（`{ action: "status" \| "boot" \| "stop" \| "warmup" }`；空切片 `req_json_len == 0` 默认 `"status"`，而缺少 `action` 的 `"{}"` 返回 `NANOCELL_ERR_INVALID_ARG`），返回 `OsSandboxStatus` JSON（§4.5） |

### 3.4 统一执行入口（1）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_session_exec` | `(runtime, session, req_json, stdin_ptr, stdin_len, abort_handle, on_output, output_user_data, out_result, out_error) -> int32_t` | 同步阻塞执行 `auto`/`ts`/`js`/`py`/`bash`/`os`，支持可选 Core → OS 自动路由与升级（`fallbackToOs`）；填充三通道 `NanocellExecOutput`；支持实时流式回调 `on_output`。详见 §4.6 |

### 3.5 挂载与 Copy-on-Write Overlay 生命周期（6）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_session_mount` | `(session, spec_json, out_error) -> int32_t` | 多态 Tagged JSON 挂载入口（`"kind": "host" \| "memory" \| "alias" \| "virtualFiles" \| "virtualHostDir"`）。详见 §4.7 |
| `nanocell_session_unmount` | `(session, guest_path, out_error) -> int32_t` | 拒绝卸载 `"/"` 以及仍有活跃别名引用的宿主挂载目标；刷新虚拟挂载只读策略并触发 `mount.unmounted` 审计事件 |
| `nanocell_session_list_mounts` | `(session, out_error) -> NanocellBuffer` | 返回所有活跃非根挂载 JSON 数组（`kind`、`guestPath`、`hostDir?`、`mode?`、`targetGuestPath?`） |
| `nanocell_session_overlay_diff` | `(session, guest_path, out_error) -> NanocellBuffer` | 预览相对宿主机下层目录的暂存变更（`DiffEntry[]` JSON）；必须显式传入 `guest_path`，对非 `cow` 挂载返回 `NANOCELL_ERR_NOT_SUPPORTED` |
| `nanocell_session_overlay_commit` | `(session, guest_path, opts_json, out_error) -> NanocellBuffer` | 将 **Overlay** 暂存变更写回宿主机目录（`opts_json`: `{ checkCaseConflicts?: bool }`）；返回 `CommitResult` JSON；拒绝非 `cow` 挂载 |
| `nanocell_session_overlay_discard` | `(session, guest_path, out_error) -> int32_t` | 丢弃 **Overlay** 上层暂存变更而不改动宿主机；拒绝非 `cow` 挂载 |

### 3.6 复合快照、事务、变更追踪与 GC（9）

| 函数 | 签名概要 | 说明 |
| :--- | :--- | :--- |
| `nanocell_session_snapshot_create` | `(session, label_ptr, label_len, out_error) -> NanocellBuffer` | 创建 **Composite Snapshot**（排除 **Virtual Mounts** 与 **Alias Mounts**）；返回 `SnapshotInfo` JSON |
| `nanocell_session_snapshot_list` | `(session, out_error) -> NanocellBuffer` | 返回 `SnapshotInfo[]` JSON |
| `nanocell_session_snapshot_rollback` | `(session, snapshot_id, out_error) -> int32_t` | 将全部受追踪挂载原子回滚至 `snapshot_id` |
| `nanocell_session_snapshot_diff` | `(session, from_id, to_id_or_null, out_error) -> NanocellBuffer` | 比对 `from_id` 与 `to_id`（`to_id_len == 0` 时比对当前状态），自动排除 **Virtual Mounts**、**Alias Mounts**、`excludeFromDiff` `tmpfs` 与 `/host`；返回 `DiffEntry[]` JSON |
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

### 3.8 PTC 工具、WIT PTC 工具、Staged 工具、Shell Command 与回复通道（15）

**回复通道（5）**：
- `nanocell_reply_set_json(reply_sink, json_ptr, json_len) -> void`
- `nanocell_reply_set_text(reply_sink, text_ptr, text_len) -> void`
- `nanocell_reply_set_binary(reply_sink, media_type_ptr, media_type_len, data_ptr, data_len) -> void`
- `nanocell_reply_set_error(reply_sink, err_ptr, err_len) -> void`
- `nanocell_cli_reply_set(reply_sink, exit_code, stdout_ptr, stdout_len, stderr_ptr, stderr_len) -> void`（回调中未设置即视作未处理，由 Bash 返回 POSIX `127`）

**PTC 工具与 WIT PTC 工具（7）**：
- `nanocell_session_ptc_set_tools(session, req_json, out_error) -> int32_t`（`{ mode?: "upsert"|"replace"（默认 "upsert"）, parseOptions?: { defaultNamespace?, defaultNamespaceDescription?, preset? }, tools?: <任意受支持的 JSON/MCP/OpenAI/Anthropic/Nanocell 定义> }`；仅管理宿主回调 PTC 工具定义，不会移除已注册的 **WIT PTC Tools**）
- `nanocell_session_ptc_register_wasip3_file(session, wasm_path, opts_json, out_error) -> NanocellBuffer`（加载并反射 WASI 0.3 `.wasm` **WIT PTC Tool** 组件文件，完整支持类型化 `stream<T>` 载荷——含 `stream<u8>`、`stream<string>`、`stream<list<string>>`、`stream<list<u8>>` 及标量流——以及定长列表与映射；空 `wasm_path` 返回 `NANOCELL_ERR_INVALID_ARG`；`opts_json`: `{ componentName?（默认 "wit-component"）, namespace?, interfaceFilter?, witSource?, preset?, maxBinaryInputBytes? }`；返回 `{ tools: PtcToolSpec[], stats: AotLoadStats }`）
- `nanocell_session_ptc_register_wasip3_bytes(session, wasm_bytes, opts_json, out_error) -> NanocellBuffer`（同上，直接传入原始 `.wasm` 字节；空 `wasm_bytes` 返回 `NANOCELL_ERR_INVALID_ARG`）
- `nanocell_session_ptc_remove_tools(session, req_json, out_error) -> int32_t`（`{ names?: string[], namespaces?: string[], witComponents?: string[], witNamespaces?: string[], clearAll?: bool, resetUsage?: bool }`；`clearAll: true` 会同时清空宿主 PTC 工具与 **WIT PTC Tools**）
- `nanocell_session_ptc_inspect(session, req_json, out_error) -> NanocellBuffer`（`{ action: "list"|"listNamespaces"|"listSpecs"|"renderAll"|"renderNamespace"|"generateStubs"|"generateFiles"|"usageSnapshot"|"search"|"renderSearch"|"schemas"|"searchToolSchema", namespace?: string, language?: "ts"|"py", full?: bool, query?: string, limit?: usize, includePreset?: bool, format?: "agent"|"ts"|"py", strict?: bool, includeSearchTool?: bool }`）
- `nanocell_session_ptc_restore_usage(session, snapshot_json, out_error) -> int32_t`（从先前由 `ptc_inspect` `action: "usageSnapshot"` 导出的 `PtcUsageSnapshot` JSON 恢复用量与衰减权重）
- `nanocell_session_ptc_set_handler(session, callback, user_data) -> int32_t`

**Staged 工具（2）**：
- `nanocell_session_staged_set_tools(session, req_json, out_error) -> int32_t`（`{ mode: "upsert"|"replace"|"remove"|"clear", specs?: StagedToolSpec[], names?: string[] }`，详见 §4.8）
- `nanocell_session_staged_set_handler(session, callback, user_data) -> int32_t`

**Shell Command（1）**：
- `nanocell_session_cli_set_handler(session, commands_json, callback, user_data, out_error) -> int32_t`（`commands_json` 声明命令名数组并同步至只读 `/usr/bin`，同时通过 vsock `kwbox cmd` 桥接至 **Wasm-Linux Backend**；传 `callback == NULL` 排空在途调用并清理对应 `/usr/bin` 存根）

---

## 4. 核心 JSON 结构说明

### 4.1 `RuntimeConfig`（`nanocell_runtime_create`）与 `RuntimeStats`（`nanocell_runtime_stats`）

`RuntimeConfig` 全部字段均为可选；传 `NULL` / `0`（或 `"{}"`）即使用默认值。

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

- `totalMemoryLimitBytes`：所有并发 WASI Store 共享的 **Elastic Memory Pool** 总上限（默认 `512 MiB`）。省略 `defaultMemoryLimitBytes` 时按池容量自动派生单 Store 上限（`512 MiB` 池对应 `256 MiB`）。
- `disabledWasm`：需在进程级禁用的工具箱组件名（如 `"curl"`、`"git"`）或嵌入式解释器（`"monty"`、`"quickjs"`）。
- `workerThreads`：Tokio 工作线程数（默认 `max(cpus / 2, 1)`）。
- `cleanStagingRootOnStart`：设为 `true` 且配置了 `stagingRoot` 时，启动时自动清理残留的 `nanocell-stage-*` 子目录。

`nanocell_runtime_stats` 返回：

```json
{
  "totalMemoryLimitBytes": 536870912,
  "defaultMemoryLimitBytes": 268435456,
  "memoryUsedBytes": 0
}
```

### 4.2 `SessionConfig`（`nanocell_session_create`）

全部字段均为可选；传 `NULL` / `0`（或 `"{}"`）即使用默认值。嵌套结构完整字段详见 §4.3（`fsPolicy`）、§4.4（`networkPolicy`）、§4.5（`os`）与 §4.7（`mounts`）。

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

- **默认 `/tmp` tmpfs**：只要 `workDir != "/tmp"` 且 `homeDir != "/tmp"`，会话创建时会自动将 `/tmp` 挂载为内存 `tmpfs`（继承 `quota`，排除出 `snapshot_diff`，参与 `snapshot_rollback`，配合默认 `TMPDIR=/tmp`）。
- **`timezone` 与 `env`**：`env` 定义会话级默认环境变量（未设置时自动填充 `HOME` 与 `TMPDIR`）；`timezone` 注入 `TZ`（并通过内置 IANA 时区库透传至 Monty `OsPolicy.timezone`），均可被单次 `SessionExecRequest.env` 覆盖。
- **`os`**：可选 **OS Sandbox** 配置（§4.5）。默认 `null`（关闭，零启动开销、零内存占用、零网络下载）。
- **Shell 原生下沉解释器**：`registerShellInterpreters` 默认为 `true`，将 `python3`/`python` 直连进程内 Rust Monty、将 `node`/`qjs`/`js`/`ts`/`tsx` 直连进程内 Rust QuickJS-NG。
- **DevFS 向前兼容**：标准 POSIX 设备（`/dev/null`、`/dev/zero`、`/dev/full`、`/dev/urandom`、`/dev/random`、`/dev/tty`、`/dev/stdin|stdout|stderr`、`/dev/fd/*`）及 Bash `<(...)`/`>(...)` 进程替换开箱可用，并服从 `fsPolicy` 中对 `/dev/*` 的显式规则。

### 4.3 `FsPolicyConfig`（`nanocell_session_set_fs_policy`、`SessionConfig.fsPolicy`、`SessionExecRequest.fsPolicyOverride`）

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

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `defaultAccess` | `"rw" \| "ro" \| "list" \| "deny"` | `"rw"` | 无规则命中时的默认访问级别 |
| `rules` | `Array<{ prefix: string, access: "rw" \| "ro" \| "list" \| "deny" }>` | `[]` | 规范化路径前缀规则，按**最长前缀优先**匹配（精确路径或其子路径） |

- `"rw"`：完整读写与元数据权限。`"ro"`：允许读/列目录/查元数据，写操作返回 `NANOCELL_ERR_POLICY`（`EROFS`）。`"list"`：仅可浏览结构（`stat`/`lstat`/`exists`/`list_dir`/`readlink`/`realpath`），内容读取与写操作均被拒绝。`"deny"`：完全隐藏与禁止访问（`exists` 返回 `0`）。
- 当 `defaultAccess != "rw"` 或 `rules` 非空时，系统自动为 `/usr/bin`、`/usr/lib/nanocell`、`<homeDir>/nanocell/tools` 及活跃用户 `virtualFiles`/`virtualHostDir` 挂载注入 `"ro"` 规则（除非同前缀存在显式规则）。
- 向 `nanocell_session_set_fs_policy` 传入 `policy_json_len == 0` 将重置为无限制 `{ "defaultAccess": "rw", "rules": [] }`。

### 4.4 `NetworkPolicy`（`nanocell_session_set_network_policy`、`SessionConfig.networkPolicy`、`SessionExecRequest.networkPolicyOverride`）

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

- 同时生效于 Core Sandbox（`fetch`、`curl`/`wget`/`xh`、Python `http.client`/`urllib`/`requests`、WASI 0.3 插件）与 **Wasm-Linux Backend** 的 Guest IPv4 网络（SLiRP NAT）。
- 在 **Native OS Backend** 下，网络策略在 OS 隔离边界做粗粒度控制：`allowNetwork: false`（或 `defaultDeny: true` 且 `allowDomains`/`allowCidrs` 均为空）按 fail-closed 原则直接在 OS 级禁用联网（Linux `--unshare-net`、macOS Seatbelt 禁止网络、Windows AppContainer 不授予 `internetClient` 能力）；Windows AppContainer 在 `blockPrivateNetworks: true` 时还会去掉 `privateNetworkClientServer` 能力。细粒度的域名、CIDR 与 HTTP 代理过滤需通过 **Core Sandbox** 或 **Wasm-Linux Backend**（`wasm-os`）执行。
- 判定优先级（高到低）：`allowNetwork == false` → `denyDomains`/`denyCidrs` → `allowDomains`/`allowCidrs` → `blockPrivateNetworks` → `defaultDeny`。
- 向 `nanocell_session_set_network_policy` 传 `policy_json_len == 0` 返回 `NANOCELL_ERR_INVALID_ARG`；传 `"{}"` 重置为默认策略。

### 4.5 `OsSandboxConfig`（`SessionConfig.os`）、`OsControlRequest` 与 `OsSandboxStatus`（`nanocell_session_os_control`）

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

- **`backend`**：
  - `"wasm-os"`（默认）：可移植纯 Rust **Wasm-Linux Backend**，在 Wasmtime 51 上运行完整 Linux 微虚拟机（`unkernel`），默认开启 Cranelift Guest JIT（`jit: true`），通过 9P2000.L 直连 Nanocell `SharedVfs`/`PolicyVfs`（自动镜像 `homeDir`、`/usr/lib/nanocell`、动态挂载与非系统顶层 VFS 目录，并在覆写 `PATH` 时保留 `/run/kw/bin`）、优先使用 `/bin/bash` 并支持非 Shell 内联 Shebang 包装、SLiRP NAT 直连 `NetworkPolicy`、紧凑型 SQLite 稀疏盘持久化（`persist`）以及 vsock `kwbox cmd` 宿主命令桥接（支持回调中重入 `nanocell_session_mount` 零死锁实时同步 9P 挂载）。外部 `unkernel.wasm`（GPL-2.0-only）与 Linux rootfs 镜像绝不静态打包进 MIT 发布二进制，支持通过 `bundlePath`/`distroPath`（`offline: true`）本地加载，或按需下载并校验 SHA-256 缓存至 `<cacheDir>/os-images`。
  - `"native"`：宿主进程级 **Native OS Backend** —— Linux `bwrap`、macOS `seatbelt`（`/usr/bin/sandbox-exec`）或零驱动用户态 Windows `AppContainer` + `Job Object` + NTFS ACL（无需管理员权限或内核驱动签名）。
  - `"auto"`：Linux/macOS 优先选择 `native`（不可用时回退 `wasm-os`），Windows 默认选择 `wasm-os` 以保持 POSIX/Linux 脚本跨平台一致。
- **配置校验与后端专属字段**：
  - `mountPath`：默认 `"/work"`；设为 `"/"` 时会在 `nanocell_session_create` 阶段立即返回 `NANOCELL_ERR_INVALID_ARG`。
  - `wasmOs.memoryMib`：虚拟机内存上限（单位 MiB，范围 `48..=2048`，默认 `256`），创建 Session 时即校验。
  - `wasmOs.cpus`：虚拟 CPU 核数（范围 `1..=16`，默认 `1`），创建 Session 时即校验。
  - `wasmOs.persist`：`bool | string | null`（`true` 或省略时使用 `<dataDir>/os` 下按发行版划分的默认 SQLite 稀疏盘；`false` 禁用持久化；非空字符串显式指定磁盘文件路径，路径不可用时直接报错，不静默回退）。
  - `native.maxProcesses` 与 `native.memoryLimitBytes`：仅在 Windows 通过 Job Object 生效，Unix（`bwrap` / `seatbelt`）忽略这两个字段。
- **POSIX 自动路由保护**：Core → OS 自动路由采用 Shell 词法命令位解析（自动跳过注释、引号字面量与 heredoc），且仅当实际解析的 OS 后端兼容 POSIX（`wasm-os`、`bwrap`、`seatbelt`）时才启用；Windows `AppContainer`（`driver: "appcontainer"`）仅承接显式 `runtime: "os"` / `#!os` 执行，绝不误拦截 POSIX Bash/JS/Python 脚本。
- **`nanocell_session_os_control` 响应（`OsSandboxStatus`）**：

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

### 4.6 `SessionExecRequest` 与 `NanocellExecOutput.meta_json`

**请求载荷（`req_json`）**：
- `code`、`runtime`（`"auto" | "ts" | "js" | "py" | "bash" | "os"`，省略或传 `null` 默认为 `"auto"`；未知取值或未知字段返回 `NANOCELL_ERR_INVALID_ARG`）、`args`（`string[]`）、`cwd`、`env`、`filename`
- `timeoutMs`（`0` 表示禁用超时，缺省默认 `60000`）、`memoryLimitBytes`、`maxOutputBytes`、`maxOpenHandles`
- `atomic`、`rollbackOnNonZeroExit`、`captureOutput`（默认 `true`；纯流式消费时可设 `false`）
- `fallbackToOs`（默认 `true`；控制启用 POSIX OS Sandbox 时是否允许自动路由与升级）
- `fsPolicyOverride`（可选 `FsPolicyConfig`，仅对本次执行生效的零拷贝策略覆盖）
- `networkPolicyOverride`（可选 `NetworkPolicy`，仅对本次执行生效）
- `quickjs`：`{ maxStackSizeBytes?, wrapAsyncIife? }`
- `monty`：`{ maxRecursionDepth?, inputsJson? }`

**结果元数据（`out_result.meta_json`）**：
- `runtime`（`"ts" | "js" | "py" | "bash" | "os"`）、`exitCode`、`valueJson`、`error`
- `stdoutTruncated`、`stderrTruncated`、`timedOut`、`aborted`、`durationMs`
- `peakOpenHandles`、`leakedHandlesAfterTeardown`
- `networkBlockedCount`、`networkBlockedTargets`
- `escalationHint`（可选结构化 Core → OS 升级诊断提示：`"command-not-found" | "interpreter-unsupported" | "tool-unsupported" | "quickjs-unsupported" | "monty-unsupported"`）
- `escalatedFrom`（自动升级至 **OS Sandbox** 时记录来源运行时 `"bash" | "ts" | "js" | "py"`）
- `signal`（可选，**OS Sandbox** 内进程被信号终止时的 POSIX 信号编号）

### 4.7 `MountSpec`（`nanocell_session_mount` 与 `SessionConfig.mounts[]`）

| `kind` | 必填字段 | 可选字段 | 行为说明 |
| :--- | :--- | :--- | :--- |
| `"host"` | `hostDir`、`guestPath` | `mode`（默认 `"cow"`，可选 `"ro"`）、`upperDbFilename`、`quota`、`validateWindowsFilenames`（Windows 默认 `true`，Unix 默认 `false`） | 挂载 **Host Mount**；仅 `cow` 模式支持 **Overlay** diff/commit/discard |
| `"memory"` | `guestPath` | `quota`、`excludeFromDiff`（默认 `false`） | 挂载临时 **Memory Mount**（继承会话 `quota`；`excludeFromDiff: true` 为 `tmpfs` 语义） |
| `"alias"` | `guestPath`、`targetGuestPath` | — | 挂载 **Alias Mount**，零拷贝共享同一底层 **Host Mount** 实例 |
| `"virtualFiles"` | `guestPath`、`files`（`Record<relPath, string>`） | `mode`（默认 `0o644`） | 挂载只读 **Virtual Mount**，排除在快照、Diff、修订追踪与 GC 之外 |
| `"virtualHostDir"` | `guestPath`、`hostDir` | — | 将宿主机目录以只读 **Virtual Mount** 形式挂载（如 `/usr/lib/nanocell/ext/*`） |

保留路径（`"/"`、`"/dev"`、`"/dev/*"`）一律拒绝并返回 `NANOCELL_ERR_INVALID_ARG`。

### 4.8 `StagedToolSpec` 与 `StagedInvocation`（`nanocell_session_staged_*`）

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

- `pathFields[].role` 取值：`"inputFile" | "inputDir" | "inputFileArray" | "outputFile" | "outputDir"`（`field` 支持点号分隔的嵌套对象路径）。
- 传给 `NanocellStagedCallback` 的 `StagedInvocation` JSON：
  `{ "tool": string, "stagingDir": string, "stagedArgs": object, "inputMappings": Record<vfsPath, hostPath>, "outputMappings": Record<vfsPath, hostPath>, "timeoutMs": uint64 }`。

### 4.9 `SessionAuditEvent`（`NanocellAuditCallback`）

| `kind` | 字段列表 |
| :--- | :--- |
| `"fs.denied"` | `ts`、`path`、`op`、`reason` |
| `"exec.start"` | `ts`、`runtime`、`cwd` |
| `"exec.end"` | `ts`、`runtime`、`exitCode`、`durationMs` |
| `"exec.timeout"` | `ts`、`runtime`、`timeoutMs`、`durationMs` |
| `"exec.abort"` | `ts`、`runtime`、`durationMs` |
| `"tool.call"` | `ts`、`command`、`args`、`exitCode`、`durationMs` |
| `"ptc.call"` | `ts`、`tool`、`ok`、`durationMs` |
| `"mount.mounted"` | `ts`、`mountKind`、`guestPath`、`hostDir?`、`mode?` |
| `"mount.unmounted"` | `ts`、`guestPath` |
| `"network.blocked"` | `ts`、`runtime`、`count`、`targets` |

### 4.10 VFS、快照、Overlay 与工具返回值 JSON 结构

| 类型 | 对应接口 | 精确 JSON 字段 |
| :--- | :--- | :--- |
| `RuntimeStats` | `runtime_stats` | `{ "totalMemoryLimitBytes", "defaultMemoryLimitBytes", "memoryUsedBytes" }` |
| `OsSandboxStatus` | `session_os_control` | `{ "enabled", "available", "backend"?, "driver"?, "booted", "distro"?, "jit"? }` |
| `VfsStat` | `vfs_stat` | `{ "ino", "type": "file"\|"dir"\|"symlink", "mode", "size", "uid", "gid", "nlink", "atimeMs", "mtimeMs", "ctimeMs", "rev" }` |
| `VfsDirent` | `vfs_list_dir` | `{ "name", "type": "file"\|"dir"\|"symlink", "ino" }` |
| `VfsChange` | `vfs_changes_since` | `{ "rev", "path", "op": "create"\|"modify"\|"delete"\|"chmod"\|"rename", "type": "file"\|"dir"\|"symlink", "mtimeMs" }` |
| `SnapshotInfo` | `snapshot_create`、`snapshot_list` | `{ "id", "name": string\|null, "rev", "createdAt", "nodeCount" }` |
| `DiffEntry` | `snapshot_diff`、`overlay_diff` | `{ "path", "kind": "added"\|"modified"\|"deleted", "type": "file"\|"dir"\|"symlink", "oldSize"?, "newSize"?, "oldHash"?, "newHash"? }` |
| `CommitResult` | `overlay_commit` | `{ "added", "modified", "deleted" }` |
| `GcResult` | `vfs_gc` | `{ "removedBlobs", "freedBytes" }` |
| `AotLoadStats` | `runtime_register_wasip3_{file,bytes}` | `{ "name", "wasmBytes", "cwasmBytes", "cacheHit", "compileMs", "loadMs" }` |
| `WitPtcRegisterResult` | `session_ptc_register_wasip3_{file,bytes}` | `{ "tools": PtcToolSpec[], "stats": AotLoadStats }` |
| `PtcToolSpec` | `ptc_inspect`（`listSpecs`）、`WitPtcRegisterResult.tools[]` | `{ "name", "namespace"?, "namespaceDescription"?, "description", "parametersSchema", "outputSchema"?, "returnsBinary", "maxBinaryInputBytes"?, "preset" }` *（camelCase）* |
| `PtcSearchMatch` | `ptc_inspect`（`search`） | `{ "name", "ptc_call", "description", "input_schema", "output_schema"?, "namespace", "tool_name", "catalog_key", "dispatch_name", "preset", "score" }` *（snake_case）* |
| `PtcToolSchemaEntry` | `ptc_inspect`（`schemas`、`searchToolSchema`） | `{ "name", "description", "input_schema", "output_schema"?, "namespace"?, "tool_name"?, "catalog_key"?, "dispatch_name"?, "preset"? }` *（snake_case；`strict: true` 时省略可选元信息字段）* |
| `PtcUsageSnapshot` | `ptc_inspect`（`usageSnapshot`）、`ptc_restore_usage` | `{ "seq", "entries": Record<catalogKey, { "totalCalls", "recentEma", "lastSeq" }> }` |

---

## 5. 线程安全、回调重入与自由挂载范式

- **多会话并发**：多个 `NanocellSessionHandle` 可在多线程下安全共享同一个 `NanocellRuntimeHandle`。
- **回调重入安全**：执行 `nanocell_session_exec` 期间，引擎仅在单次底层文件调用时短暂加锁 `vfs`，**在触发宿主 PTC、Staged 或 Shell Command 回调时绝不持有 `vfs` 或 `mount_root` 锁**。宿主可在回调线程内部直接重入调用 `nanocell_session_mount`、`nanocell_session_unmount`、`nanocell_session_list_mounts` 或 `nanocell_session_vfs_*`，零死锁风险。
- **推荐的动态审批挂载范式**：宿主若需允许 Agent 按需申请访问宿主机目录，可自行注册 **PTC Tool**（供 QuickJS/Monty 调用）和/或 **Shell Command**（供 Bash 及 **Wasm-Linux Backend** 调用），并定义业务友好的参数结构（例如逻辑项目名而非暴露宿主机绝对路径）。宿主审批通过后在回调中直接调用 `nanocell_session_mount`（默认拒绝策略下可同步调用 `nanocell_session_set_fs_policy` 放行），同一条脚本的后续语句将立即看到新挂载的目录与最新策略。

---

## 6. 与 TypeScript SDK 的有意设计差异

从 `@nanocell/core` 迁移或编写多语言宿主封装时，请注意以下有意差异：

| 能力 | TypeScript SDK（`@nanocell/core`） | C-ABI FFI v4（`nanocell-ffi`） | 设计理由 |
| :--- | :--- | :--- | :--- |
| **OS Sandbox** 外层沙箱 | `@nanocell/runtime-wasm-os`（Node.js 24+ JSPI）、`NativeOsSandboxRuntime`（Unix）、`DockerRuntime` | 纯 Rust `crates/nanocell-os`（基于 Wasmtime 51 + Cranelift JIT 的 `wasm-os`，以及支持 `bwrap`/`seatbelt`/Windows `AppContainer` 的 `native`） | 零 Node.js 依赖、跨平台 Linux 与零驱动 Windows 原生隔离；显式 Docker 边车仍由宿主按需组合（[ADR 0006](./adr/0006-rust-os-sandbox-and-ffi-v4.md)） |
| 独立 VFS 句柄 | 额外导出独立 `NativeVfs`、`OverlayVfs`、`MountVfs` | 仅以 `NanocellSessionHandle` 为唯一聚合根 | 消除跨 FFI 借用悬挂与异构 GC 析构序风险（[ADR 0001](./adr/0001-session-centric-ffi-aggregate.md)） |
| 策略隔离视图 | `cell.withPolicy(policy)` 返回 `NanocellPolicyView` 对象 | `nanocell_session_set_fs_policy` + `SessionExecRequest.fsPolicyOverride` | 维持扁平句柄拓扑，同时支持同 Session 并发执行不同策略（[ADR 0003](./adr/0003-policy-override-over-view-handles.md)） |
| Overlay 目标选择 | 省略 `guestPath` 时隐式回退至 `primary_mount` | 强制显式传入 `guest_path`，且拒绝非 `cow` 挂载 | 避免多挂载场景下误写回或静默空提交 |
| 沙箱动态申请挂载 | 内置 `mountApproval`、`nanocell-mount`、`ptc.requestMount` | 由宿主用 `session_mount` + PTC / Shell Command 回调自由组合 | 解耦底层机制与宿主审批交互，避免向沙箱暴露宿主机真实路径格式 |
| 自定义 `/dev/*` 设备 | 提供 `devices` 回调桥 | 内置标准 POSIX `/dev/*` + `devices.randomSeed` + `/dev/*` 策略拦截（`customDevices: false`） | 避免引入有状态的跨语言设备描述符表，同时保留向后兼容的增量扩展点 |
| 底层 Inode 句柄 | `@nanocell/native` 暴露 `openInode` 等方法 | 不暴露 | 仅服务内部 WASI/9p 驱动，宿主侧已有完整路径分片读写 |
| 命名沙箱持久化目录 | `sandbox-store.ts`（`~/.local/share/nanocell/sandboxes`） | 留给宿主或上层 SDK 管理 | 属于应用层目录约定，非沙箱内核原语 |
| Staged External Tools | TS SDK 暂未暴露 | 原生提供（`nanocell_session_staged_*`） | Rust 内置的重型外部宿主程序暂存导出与原子回写桥接 |
