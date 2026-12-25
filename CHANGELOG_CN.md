# 更新日志（Changelog）

[English](./CHANGELOG.md) | [简体中文](./CHANGELOG_CN.md)

本项目的所有重要变更都将记录在此文件中。

## [Unreleased]

### BREAKINGCHANGE:

- **BREAKINGCHANGE: 将 `crates/nanocell-ffi` 从 C-ABI v3 升级至 C-ABI v4（`NANOCELL_FFI_ABI_VERSION = 4`，共 70 个导出符号），全面接入纯 Rust OS Sandbox 并对齐核心库能力**：
  - 将 `NANOCELL_FFI_ABI_VERSION` 由 `3` 升级为 `4`，以 `docs/ffi-abi-v4{,.zh-CN}.md` 替代 `docs/ffi-abi-v3{,.zh-CN}.md`。校验 `nanocell_ffi_abi_version()` 的外部语言绑定需同步更新期望版本号为 `4`。
  - `nanocell_session_exec` 现将 `"runtime": "os"` 视为合法运行时：当 `SessionConfig.os` 未启用或后端不可用时，请求 `"os"`（或 `#!os`）将返回 `NANOCELL_ERR_NOT_SUPPORTED`（结构化错误码 `OS_SANDBOX_UNAVAILABLE`），而非先前的 `NANOCELL_ERR_INVALID_ARG`。
  - 新增 4 个导出符号（`nanocell_runtime_stats`、`nanocell_session_os_control`、`nanocell_session_ptc_register_wasip3_file`、`nanocell_session_ptc_register_wasip3_bytes`），扩展 `nanocell_ffi_capabilities_json`（`runtimes` 包含 `"os"`，新增 `witPtc: true` 与 `osSandbox`），并扩展 `nanocell_session_ptc_remove_tools` 与 `nanocell_session_ptc_inspect`。

### Added

- **WASI 0.3 `wkg` OCI 分发与 `wac` 静态组件编排适配（`wasi/`、`scripts/`、`.github/workflows/toolbox.yml`）**：
  - **标准 `wkg` WIT 包与 OCI 组件分发（`wasi/wkg-config.toml`、`scripts/publish-toolbox-oci.mjs`、`pnpm verify:wit`、`pnpm publish:toolbox:oci`）**：新增 `nanocell:office@0.1.0` 与 `nanocell:typst@0.1.0` WIT 包构建（`ghcr.io/<owner>/nanocell/{office,typst}`）及全部 26 个标准 `wasi:*@0.3.0` 组件的 GHCR OCI 推送（`ghcr.io/<owner>/nanocell-wasm/<name>`），并接入 `.github/workflows/toolbox.yml` 自动执行 `wasm-tools validate` 校验与发布。
  - **可运行的 `wac` 组件编排示例与端到端校验（`wasi/examples/wac-compose/`、`scripts/verify-wac-compose.mjs`、`pnpm verify:wac`、`docs/wasi-wkg-wac.md`）**：新增独立的 WASI 0.3 Rust 消费端组件，跨组件调用 `nanocell:office/chart@0.1.0` 与 `nanocell:office/diagram@0.1.0`（含原生异步 `stream<u8>` PNG 字节流），端到端跑通 `wkg fetch`、`wac plug`、`wac compose`、`wasm-tools validate` 与 Wasmtime 51 实机运行。

- **WASI 0.3 XML 与独立 CLI 工具链迁移（`xml.wasm`、`utils.wasm`、`crates/nanocell-engine`）**：
  - **新增 WASI 0.3 XML 工具组件（`xml.wasm`，含 `xmllint` 与 `xmlstarlet`）**：在 `nanocell-labs/wasi-toolbox`（`wasi/xml`）中构建并接入基于 `quick-xml`、`sxd-document` 与 `sxd-xpath` 的纯 Rust 防 XXE XML 命令行工具，服务于 `.docx`/`.xlsx`/`.pptx`/`.odt`/`.epub`/`.svg`/`.plist`/`.vsdx` 等 ZIP+XML 复合文档及常规 XML 任务——支持 `--noout` 良构性校验与 `file:line:col` 诊断、`--format`/`fo` 格式化（保留 `xml:space="preserve"`）、`--xpath`/`sel` XPath 1.0 查询（自动绑定根元素 `xmlns:*` 及默认命名空间 `_`）、`el` 结构骨架列出、`ed` 原地 DOM 编辑、`esc`/`unesc`，并强制拦截 `<!ENTITY`（XXE/十亿笑声）、超深嵌套（`> 512`）与超大输入。
  - **将 10 个零引擎依赖的 CLI 工具从 `nanocell-engine` 迁移至 `utils.wasm`（`nanocell-labs/wasi-toolbox` 的 `wasi/utils`）**：将 `iconv`、`dos2unix`、`unix2dos`、`jo`、`gron`、`patch`、`file`、`xxd`、`column`、`rev` 从 `crates/nanocell-engine/src/builtins/` 迁出为独立 WASI 0.3 multicall 组件 `utils.wasm`，从 `nanocell-engine` 彻底移除 `encoding_rs`、`diffy` 与 `builtins/{inspect,patch,text_util}.rs` 等约 3,900 行代码；强依赖引擎/VFS 元数据/宿主机本地时区的内建命令（`bash`/`sh`/`env`/`timeout`/`xargs`/`which`/`sleep`、`date`/`cal`/`dadd`/`ddiff`、`chmod`/`df`/`du`/`stat`/`tree`、`grep`/`wc`/`nl`/`pwd`/`readlink`/`realpath`/`mktemp`、`sqlite3`）继续保留为原生内建。

- **纯 Rust OS Sandbox（`crates/nanocell-os`）、`nanocell-core` 深度集成与 C-ABI v4 核心能力对齐（`crates/nanocell-os`、`crates/nanocell-core`、`crates/nanocell-ffi`）**：
  - 新增 `crates/nanocell-os`，默认启用两套纯 Rust OS Sandbox 后端（`wasm-os` 与 `native`）：
    - **Wasm-Linux 后端（`wasm-os`）**：基于仓库唯一 `wasmtime 51` 运行时直接承载 `unkernel` Linux 微虚拟机，默认开启 Cranelift Guest JIT（`jit: true`），零 Node.js / JSPI 依赖；通过 9P2000.L 直连 `SharedVfs`/`PolicyVfs`、SLiRP NAT 直连 `NetworkPolicy`、紧凑型 SQLite 4 KiB 稀疏数据盘持久化、vsock `kwbox cmd` 宿主命令桥接，并采用外部按需 SHA-256 加载机制（绝不将 GPL-2.0 `unkernel.wasm` 打包进 MIT 发布二进制）。
    - **Native OS 后端（`native`）**：支持 Linux `bwrap` 与 macOS `seatbelt`，配合增量 VFS 暂存同步与 `atomic` 快照回滚（Windows 现阶段统一使用 `wasm-os`，后续规划以 WSL2 实现 Windows 原生后端）。
  - 将 `nanocell-os` 懒加载集成至 `crates/nanocell-core`（`SessionConfig.os`、`ExecRuntime::Os`、`SessionExecRequest.fallback_to_os`、`NanocellSession::os_status` / `os_control`、`SessionExecMeta.escalated_from` / `signal`、`CoreError::os_unavailable` -> `OS_SANDBOX_UNAVAILABLE`），支持 Shell 词法命令位 POSIX 自动路由、优先 `/bin/bash` 与非 Shell 内联 Shebang 包装、`$HOME`/额外挂载 9P 镜像、`PATH` 覆写保留 `/run/kw/bin`、宿主 CLI 回调内零死锁重入 9P 动态挂载同步以及升级前快照回滚。
  - 全面对齐纯 Rust `nanocell-core` 与 C-ABI v4 `nanocell-ffi`（70 个导出符号）：补齐 `RuntimeConfig.totalMemoryLimitBytes` 与 `nanocell_runtime_stats`、`SessionConfig.env` 与 `timezone`、`nanocell_session_os_control`（`status`/`boot`/`stop`/`warmup`）、`nanocell_session_ptc_register_wasip3_{file,bytes}`、`nanocell_session_ptc_remove_tools` 的 WIT PTC 卸载字段（`witComponents`/`witNamespaces`/`clearAll`）以及 `nanocell_session_ptc_inspect` 全部 12 种查询动作（含 `full`、`includePreset`、`searchToolSchema`）。

- **Rust 核心 Crates 集体性能优化与 SQLite/VFS 安全加固（`crates/nanocell-{vfs,engine,core,napi}`）**：
  - **`HostRoVfs` 只读宿主机目录直通挂载**：新增零 SQLite、零额外 `PolicyVfs` 的 `HostRoVfs`（`crates/nanocell-vfs/src/host_ro_vfs.rs`，接入 `nanocell-core` 与 `nanocell-napi`）服务于 `mode: 'ro'` 宿主机挂载与外部只读 stdlib 目录，保持同等宿主机符号链接边界隔离、`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` 防 TOCTOU/特殊设备文件护栏与 `EROFS` 写拒绝，彻底消除 `ro` 慢于 `cow` 的多层转发损耗。
  - **`SqliteVfs` 与 `sqlite3` 内建命令安全及性能加固**：
    - 全仓升级 `sha2` 至 `0.11`（启用 ARMv8 SHA2 / x86 SHA-NI 硬件加速）；新增有界 `dirent_cache`、`:memory:`/WAL PRAGMA 调优、基于 `PRAGMA data_version` 同步（每次路径解析仅同步 1 次）的文件型空表/whiteout/symlink 缓存，以及 `MemoryVfs`/`SqliteVfs` 零分配 `stat`/`lstat`/`read_file` 路径解析。
    - 加固 `SqliteVfs` 防护：校验损坏 `chunk_size`/`size`、限制稀疏文件单次整读（`MAX_UNBOUNDED_READ_BYTES`）、超长符号链接（`MAX_SYMLINK_TARGET_LEN`）、递归删除深度（`MAX_RECURSIVE_RM_DEPTH`）、变更日志行数（`MAX_CHANGES_ROWS`），并新增孤儿 CAS Blob 内联 GC 堵住 `maxTotalSize` 配额绕过。
    - 为 `sqlite3` 内建命令实现直连 `SharedVfs` 的自定义 `"nanocell_vfs"` `sqlite3_vfs` 桥接（彻底消除宿主机 `/tmp` 临时文件与双倍 SHA-256），叠加 `SQLITE_DBCONFIG_DEFENSIVE`、严格 `SQLITE_LIMIT_*` + `PRAGMA max_page_count`、`PRAGMA` authorizer 白名单、输出预算早停及 `.schema`/`.import` 加固。
  - **小文件与深层目录遍历 WASI 0.3 / VFS 热路径优化**：
    - 新增单遍 `Vfs::open_inode_with_stat`、`MountVfs::try_route_direct`、一次性 `last_probe` hint + `reset_probe_hint()`（消除多规则 `PolicyVfs` 双重 `lstat`）、宿主机打开省去叶子 `lstat`，以及单次命令作用域受控 `ScopedDirFdCache`（`openat`/`fstatat`，命令退出即关闭全部 fd）。
    - 将 `HostRoVfs`/`OverlayVfs`/`MountVfs`/`PolicyVfs` 句柄表升级为 O(1) 槽位表并消除普通文件冗余 `path: String` 分配；在 `VirtualDeviceRegistry` 增加 O(1) `/dev` 前缀短路；宿主机 `readdir` 改为零拷贝 `OsString::into_string()`；`fs_p3` 支持 `<= 64 KiB` 只读小文件单次往返内联 `read_via_stream`、`Vec` 直出 `read_directory`、缓存 `file_type` 与 512B 栈缓冲路径解析。
    - 新增 [`crates/nanocell-vfs/examples/vfs_profile.rs`](./crates/nanocell-vfs/examples/vfs_profile.rs) 用于延迟、精确堆分配与经验复杂度（Big-O）剖析。

### Changed

- **将 WASI 0.3 基础 CLI 工具链与可选 ToolPacks 拆分至 `nanocell-labs/wasi-toolbox`**：
  - 将 `crates/nanocell-{curl,xh,wasi-init-cwd}`、`wasi/{archive,bc,find,git,jaq,strings,office,typst}`、`packages/toolbox{,-office,-typst}` 以及 WASI 工具链构建与发布流水线迁移至独立仓库 [`nanocell-labs/wasi-toolbox`](https://github.com/nanocell-labs/wasi-toolbox)。
  - 将核心 base shell 组件 `wasi/brush` 移入 `crates/nanocell-brush`，`@nanocell/core` 与 `@nanocell/native` 改为直接依赖 npm 上的 `@nanocell/toolbox`，并同步更新 `THIRD_PARTY_NOTICES.md`。
- **将官方宿主插件与生态适配包拆分至独立仓库**：
  - 将 `@nanocell/dsh-nanocell`（`harnesses/dsh`）与 `.github/workflows/dsh.yml` 迁移至独立仓库 [`nanocell-labs/dsh-nanocell`](https://github.com/nanocell-labs/dsh-nanocell)。
  - 将 `@nanocell/harness-runtime`（`harnesses/runtime`）与 `@nanocell/ai-sdk`（`harnesses/ai-sdk`）迁移至独立 Monorepo [`nanocell-labs/nanocell-integrations`](https://github.com/nanocell-labs/nanocell-integrations)。
  - 将私有模拟 Agent 端到端测试套件（`@nanocell/agent-e2e`）从 `harnesses/agent-e2e` 移至 `e2e/agent-e2e`，并移除 `harnesses/` 工作区目录。

## [0.3.1] - 2026-12-24

### BREAKINGCHANGE:

- **BREAKINGCHANGE: 精简 `@nanocell/core` 的 `NanocellOptions`（30 个平铺字段收敛至 12 个），统一核心链式方法与 `.load()` 插件加载**：
  - **存储与工作区配置收敛**：`sqliteFilename` 重命名为 `sqlite`；`hostDir`、`hostDirMode`、`hostDirRo`、`overlayDbFilename` 合并为 `hostDir?: string | { dir, mode?, ro?, upperDb? }`。
  - **资源上限、挂载审批与底层注入分组**：`quota`、`maxOpenHandles`、`maxOutputBytes`、`maxConcurrentPtc`、`maxPtcBinaryInputBytes` 归入 `limits?: { ... }`；`onMountRequest`、`registerMountCommand`、`registerMountPtc` 合并为 `mountApproval?: MountRequestHandler | { handler, cli?, ptc? }`；`vfs`、`nativeEngine`、`registerShellInterpreters`（现为 `shellInterpreters`）、`devices`、`deviceOptions`、`onAudit` 归入 `runtime?: { ... }`。
  - **用链式实例方法替代重复构造项**：从 `NanocellOptions` 中移除 `files`、`mounts`、`ptcTools`、`mcpServers`、`stdlib`，统一使用链式调用：`cell.seedFiles(...)`、`cell.mount(...)`（改为返回 `this` 并新增位置参数 `(hostDir, guestPath, opts?)` 重载）、`cell.skills(...)`、`cell.mountStdlib(...)`、`cell.mountMemory(...)`、`cell.mountAlias(...)`、`cell.unmount(...)`，以及 `cell.ptc.registerPreset(...)` / `cell.ptc.registerMcp(...)`。
  - **可选包/插件加载与 Style 1 `cell.os` 命名空间**：插件加载统一收敛至 `cell.load(office(...), typst(), toolbox(...))`、`createNanocell({ plugins: [...] })` 与 `cell.plugins.*`；将 `cell.osAvailable`、`cell.osBooted`、`cell.getOsSandbox()`、`cell.execLinux(...)` 统一收口至 `cell.os` 命名空间（`cell.os.available`、`cell.os.booted`、`cell.os.runtime()`、`cell.os.exec(...)`）。

### Added

- **内存占用与增长基准测试、纯 Rust 内存回归测试与沙箱释放/标准库内存优化（`scripts/bench.mjs`、`crates/nanocell-core`、`crates/nanocell-napi`、`@nanocell/native`、`@nanocell/core`）**：
  - **整合内存占用与增长基准（`pnpm bench`、`pnpm bench:memory`、`pnpm bench:memory:rust`）**：在 `scripts/bench.mjs` 中新增独立子进程（`--expose-gc`）驱动的长跑、大 payload I/O 抖动、VFS 快照 GC 抖动、多沙箱并发扩展、生命周期创建释放抖动、WASI 工具链渐进加载与可选 OS Sandbox 长跑共 9 个场景，采集真实物理脏内存（`physicalMiB`）、`RSS`、V8 `heapUsed`/`external`/`arrayBuffers`、最小二乘增长斜率（`KiB/op`）、单沙箱边际开销与 `close()` 后残留，支持 `--memory-only`、`--speed-only`、`--no-growth`、`--quick`、`--scenario=<csv>`、`--with-rust`、`--check`、`--json`，并同步将 OS Sandbox 探测迁移至 Style 1 `cell.os.available` / `cell.os.exec(...)`。
  - **纯 Rust 侧内存基准与回归测试（`crates/nanocell-core`）**：新增 `examples/mem_bench.rs`（基于 `proc_pid_rusage`/`smaps_rollup` 与独立子进程采样，支持在 `--with-rust` 模式下与 Node/N-API 侧直出增量二分对比）以及 `tests/memory_growth_tests.rs`（覆盖混合长跑、生命周期高频抖动、多会话扩展与 SQLite VFS 快照回滚 GC）。
  - **确定性 N-API 资源释放与内置 stdlib 进程级共享（`crates/nanocell-core`、`crates/nanocell-napi`、`@nanocell/native`、`@nanocell/core`）**：将不可变只读 `/usr/lib/nanocell`（约 864 KiB）改为进程级 `OnceLock` 共享只读树，消除每沙箱重复拷贝；同时补齐 `NativeVfs.close()`（区分策略视图与根 VFS，避免误清空底层存储）与 `NativeDeviceRegistry.close()` 并接入 `Nanocell.close()`，关闭沙箱时立即释放 SQLite 连接、挂载表、overlay 及策略/设备 `ThreadsafeFunction` 回调，不再堆积等待 V8 GC finalizer。

- **Rust 全仓 Crate 安全加固、高频热路径性能优化与代码去重瘦身（`crates/nanocell-{vfs,engine,core,ffi,napi,curl,xh}`）**：
  - **安全与沙箱隔离修复**：
    - `nanocell-vfs`：阻断 `OverlayVfs::{lstat_lower,open_inode,readlink,commit_to_host}` 经由宿主机符号链接逃逸读写（提交前先解除已有宿主机符号链接）；修复 `PolicyVfs::link` 的 `RO → RW` 硬链接提权，为递归 `rm`/`rmdir`/`mkdir`/`write_file`/`rename` 补齐子树与缺失祖先策略校验，为 `inode_access` 补齐引用计数与 fail-closed，阻断中间 `Deny` 跳转；限制 `write_file`/`copy_file` 符号链接递归深度；将 SQLite whiteout `LIKE` 查询替换为精确 B-Tree 范围查询。
    - `nanocell-core`：阻断循环 `package.json` 栈溢出；将 QuickJS ESM `.json` 原始求值改为 `JSON.parse` 消除任意 JS 执行；将 `device_policy`/`devices`/内存句柄上限与禁用解释器配置完整透传至 Python `subprocess.run()`；为 `monty/yaml.rs` 增加 `MAX_YAML_NODES` 预算防别名/DAG 炸弹 OOM；在 `MontyAllocGuard` 中隔离宿主机 VFS 写入；将 `RetryingTempDir` 清理卸载至 `spawn_blocking`。
    - `nanocell-engine`：在 `NetworkPolicy` 中补齐 IPv6 Teredo（`2001::/32`）拦截；从 HTTP `Host` 头剥离 URL `userinfo`；在 HTTP `await` 期间及时响应 `abort_flag`；解压后移除旧 `content-length` 并直接透传 zlib `BodyTooLarge`；`sqlite3` 临时文件改用 `0o600` + `create_new` 安全创建。
    - `nanocell-curl` 与 `nanocell-xh`：对 `-O` 与 `Content-Disposition` 文件名做路径穿越过滤；为 `CookieJar` 补齐 `Domain=` 归属校验与过期删除语义；拦截 CRLF 与 multipart 头注入；修复 `wget --post-data="@..."` 误读本地文件外泄；跨协议重定向剥离 `Authorization`；修复恶意 `Content-Length`/chunk size 整数溢出 panic。
  - **并发、FFI/N-API 健全性与功能正确性修复**：
    - `nanocell-engine`：`BytePipe` 升级多 waker 队列消除 `xargs -P` 永久死锁；区分借用的 `/dev/stdio`/`/dev/fd` 管道避免 `Drop` 误关活管道；为后台排空任务增加中止守卫；修复 `BoundedCapture` UTF-8 截断后乱序拼接；将 `sqlite3` 移至 `spawn_blocking` 并修复 DDL/`PRAGMA` 回写、SQL+点命令混写与 `CREATE TRIGGER` 分割；补齐 `wit_ptc` 对 `FixedLengthList`、非字符串 `Map` 键及超限 `StreamResult::Dropped` 的支持。
    - `nanocell-ffi` 与 `nanocell-napi`：修复全部 4 个 `set_*_handler` 并发替换 gate 竞态，为 `nanocell_session_exec` 的 `output_user_data` 增加 panic 展开 `DeactivateOnDrop` 守卫与中毒锁排空；统一 `execBash`/`execQuickJs`/`execMonty` 异步流式输出刷新消除 Promise 抢跑；在 `make_host_handler` 中显式返回 JS 异常；拒绝在只读挂载上执行 `commitToHost`/`discardOverlay`；消除 `JsVirtualDeviceInstance::Drop` 主线程事件循环死锁风险。
    - `nanocell-vfs` / `nanocell-curl` / `nanocell-xh`：修复 `OverlayVfs` 跨层符号链接、opaque 子目录旧文件清理及下层重命名/链接冲突；修复 `MountVfs::realpath` 缺失返回 `ENOENT` 及按 `mount_id` 索引虚拟 inode；修复 `curl -C -`/`wget -c` 续传截断与新文件报错、204/304 keep-alive 卡死、`--url-query +` 非 ASCII UTF-8 破坏及 `xh -q -d/-o` 静默不落盘。
  - **高频热路径性能与代码精简**：
    - 通过单趟 `probe_path` / `open_inode_with_mode`、单条 `JOIN` 的 `SqliteVfs::resolve_node`、零分配 `path.rs` 辅助函数及 `Arc<Vec<u8>>` undo-log 事务消除跨层 VFS $O(D^3)$ 路径解析与全量拷贝。
    - 在 `NanocellSession`、`PtcRegistry` 与 `nanocell-napi` 缓存 `Arc<PtcRenderedCatalog>` 消除每次 exec 全量 Schema 深拷贝与双份渲染；合并 QuickJS Oxc 模块解析为单趟；用 `tokio::sync::Notify` 替代 10–15ms 轮询取消任务；将 64–128 KiB 异步 `Future` 栈数组移至堆上；消除 `AotCache`/`WitPtcComponent` 重复读盘；将 `nanocell-curl` chunked 解码从 $O(N^2)$ 改为增量游标解码；`nanocell-napi` 审计事件改为单次 fence 刷新；`nanocell-ffi` 回调改为零 DOM 借用 DTO 序列化。
    - 全仓 7 个 crate 清理重复样板与死代码（VFS 透传宏、`OverlayVfs::run_transaction`、`grep`/`rev`/`nl`/`xxd` 流式统一、`monty` resume 合并、`ptc/render` 统一、`nanocell-ffi` 守卫助手，并移除多余的 `unsafe` `PinnedJsBuffer`）。

- **DSH 插件（`@nanocell/dsh-nanocell`）与 `@nanocell/harness-runtime` 全面升级至 0.3.0 / `dsh-v0.4.0-alpha.1`、分类存储适配、交互体验升级与 E2E 测试套件**：
  - 将 `@deepseek-ai/dsh-*` 升级至 `^0.4.0-alpha.1`、`@deepseek-ai/cordis` 升级至 `~4.2.2-alpha.3`、`@deepseek-ai/schemastery` 升级至 `~3.20.2-alpha.3`，补充 `"engines": { "dsh": "^0.4.0-alpha.1" }` 与 Windows `pwsh-sandbox` 禁用补丁，完整适配 v0.4 多目录工作区（`policy.additionalWritableRoots`、`ensureHostMount()` `ro -> cow` 别名重绑、`nanocell_request_host_access` 严格 JSON Schema 及 `ConnectionState === 'connected'`）。
  - 新增按需加载的 WASI 0.3 工具包配置（`toolboxes`、`configFile`、`skills`、`timezone`、`env`、`networkPolicy` 与带按次 `policyOverride` 的 `os: { backend: 'auto' }` 回退）、迁入新版插件设置页（`plugins.bundle.config`）的双语 WASI 工具包自动扫描配置界面、宿主机权限面板子目录展开与直接 RO/RW 授权（`NANOCELL_ACCESS_LIST_DIRS`）、`ctx.spillStore.root` 自动只读挂载（`mountSpillStore`，默认开启）及热替换/HMR 在途排空加固（`Nanocell.reloadWasmEngine()`、`Nanocell.resetWasip3()`、`mountProviderWhenSlotFree`）。
  - 通过 `@deepseek-ai/dsh-home-paths` 将 DSH 插件目录收口至 `$DSH_HOME/{config,data,state,cache}/nanocell`（遵守 `显式 storage > config.toml [storage] > NANOCELL_*_DIR > $DSH_HOME` 优先级、将工具包开关以 YAML 持久化至 `config/nanocell/toolboxes.yaml` 并兼容旧版 JSON 迁移、通过 `computeInternalStorageDenySubpaths()` 与 `AccessGrantStore` 自动保护内部存储目录），新增命令与 PTC 执行耗时遥测（`listRecentTimings()`、`NANOCELL_EXEC_TIMING_EVENT`）、自包含 `dev-profile.mjs --template`、独立 DSH CI 工作流（`.github/workflows/dsh.yml` / `pnpm test:dsh`）以及 `harnesses/dsh/test/dsh-e2e.test.ts`。

- **统一跨平台宿主存储目录规范（`NanocellStoragePaths`）、`NANOCELL_CACHE_DIR` 修复与用户自定义配置（`crates/nanocell-engine`、`crates/nanocell-napi`、`@nanocell/native`、`@nanocell/core`、`@nanocell/runtime-wasm-os`）**：
  - 在 `@nanocell/core` 新增 `NanocellStoragePaths`（`configDir`、`dataDir`、`stateDir`、`cacheDir`）、`NanocellStorageInput`（支持逐项覆写或单根目录 `{ rootDir }`）、`resolveNanocellStorage()`、`mergeNanocellStorageInputs()` 及派生路径辅助函数（`getNanocellAotCacheDir`、`getNanocellOsDataDir`、`getNanocellOsImageCacheDir`、`getNanocellToolboxesDir`），并在 `@nanocell/native` / `@nanocell/core` 导出 `getSharedNativeEngineOptions()`。
  - 全链路统一存储目录优先级（`显式 storage > config.toml [storage] > NANOCELL_{CONFIG,DATA,STATE,CACHE}_DIR > 宿主 Harness 默认目录 > 平台默认目录`）；在 `config.toml` / `nanocell.toml` 中新增 `[storage]`（`root_dir`、`config_dir`、`data_dir`、`state_dir`、`cache_dir`）与 `[os]` `distro_cache_dir`/路径型 `persist` 自定义配置，并在 Rust（`AotCache`）与 TypeScript（`sandbox-store`、`WasmOsRuntime`）统一支持跨平台 `~` / `~/` / `~\` 路径展开。
  - 对齐 Rust `AotCache::default_cache_dir()` 与 TypeScript `getNanocell*Dir()` 在 Unix 与 Windows 下的默认目录与环境变量行为：设置 `NANOCELL_CACHE_DIR` 时统一将 Wasmtime AOT 缓存落至 `$NANOCELL_CACHE_DIR/aot`；Windows 默认统一使用 `%APPDATA%\nanocell\config` 与 `%LOCALAPPDATA%\nanocell\{data,state,cache}`（兼容 `%USERPROFILE%` 回退）；将 Wasm-Linux 持久化数据盘迁移至 `<dataDir>/os/<distro>-data.img`，在 `opts.storage` 与独立 `NANOCELL_CACHE_DIR` 模式下统一透传 `distroCacheDir`（`<cacheDir>/os-images`），过滤空字符串/纯空白 `aotCacheDir`，并让 `getSharedNativeEngine()` 在未设显式 `aotCacheDir` 时自动感知 `NANOCELL_CACHE_DIR` 变化。

- **全局共享弹性内存池（默认 `512 MiB` 池、`256 MiB` 单工具上限）（`crates/nanocell-engine`、`crates/nanocell-napi`、`@nanocell/native`、`@nanocell/core`、`@nanocell/harness-runtime`）**：
  - 在引擎中新增无锁 `SharedMemoryBudget` 账本与 Wasmtime `BudgetedStoreLimits`（`ResourceLimiter` + `Drop`），覆盖全部并发 WASI `Store`（`BrushState`、`ChildState`、WIT PTC）：默认全局共享池上限为 `DEFAULT_TOTAL_MEMORY_LIMIT_BYTES = 512 MiB`，单 Store 默认上限为 `DEFAULT_MEMORY_LIMIT_BYTES = 256 MiB`（通过 `derive_per_store_memory_limit` 随池子规模自动派生）。并发工具按需申请线性内存、退出 `Drop` 后立刻全额归还池子，并同步修复 `pooling_allocator` 的 `max_memory_size`。
  - 通过 N-API `execBash` 将 `memoryLimitBytes` 透传至内置 `node`/`js`/`ts`/`python3` 解释器桥接（`ShellBridgeConfig`），并在 `NativeEngine` 暴露 `totalMemoryLimitBytes` 与 `memoryUsedBytes()`。
  - 对外收敛为单一的共享弹性池配置项：`@nanocell/core` 的 `limits.memoryBytes`（及单次 `memoryLimitBytes`、`DEFAULT_MEMORY_POOL_BYTES`、`DEFAULT_MEMORY_LIMIT_BYTES`、`derivePerExecMemoryLimitBytes`）、`config.toml` 的 `[limits] memory_mb`/`memory_bytes`/`mem_mib`、CLI 的 `--mem`（同步作用于 Bash/WASI 与 JS/Python），以及 `@nanocell/harness-runtime` 的 `HarnessCellOptions.memoryLimitBytes`。

- **引擎内建命令与 WASI 0.3 工具链安全加固、可靠中断与流式内存优化（`crates/nanocell-engine`、`crates/nanocell-napi`、`crates/nanocell-curl`、`crates/nanocell-xh`、`wasi/*`）**：
  - **可靠中断（`crates/nanocell-engine`、`crates/nanocell-napi`）**：将 `ExecAbortHandle` 底层由 `tokio::sync::Notify` 升级为 `tokio::sync::watch` 消除唤醒丢失竞态，将 `abort_flag` 经由 `BrushState`（仅顶层 `shell_depth == 0` 退出时置位）与 `ChildRunContext::is_cancelled()` 贯穿 `du`/`tree`/`grep`/`chmod -R`/`xargs`/`sqlite3` `progress_handler`，并在中止路径上改用 `NonBlocking` 刷新 TSFN 批次。
  - **原生 Rust 内建命令安全与流式优化（`crates/nanocell-engine`）**：启用 `rusqlite` `limits`+`hooks` 阻断 `ATTACH DATABASE`/`VACUUM INTO` 宿主机逃逸（`SQLITE_LIMIT_ATTACHED = 0` + authorizer）并限制 `.read` 递归深度（`<= 32`）；新增共享 64 KiB `VfsChunkReader`（`open_inode`/`read_inode_at_into` + `Drop` 释放）驱动 `wc`/`grep`/`rev`/`nl`/`xxd` 全流式执行；收口 `file`（文件及 stdin `-`）至 64 KiB、`xxd -r` 偏移上限（`<= 64 MiB`）、`du -L` 符号链接环、`grep -B`/`nl -w`/`gron -u`/`iconv` 采样与 `resolve_shebang_path`（256 B）；流式化 `dos2unix`/`unix2dos` stdin 与 `sqlite3` 查询行输出；将 `BytePipe::try_read_chunk` 改为切片拷贝 + `drain`、新增 `BytePipe::drain_bounded_async` 并定期回收 `BrushState::child_abort_handles`。
  - **WASI 0.3 工具与 HTTP 客户端（`wasi/*`、`crates/nanocell-curl`、`crates/nanocell-xh`）**：
    - `wasi/archive`：阻断 Tar-Slip 符号链接逃逸与 `zip -r` 环递归，将 `stream_cli`/`tar_cli`/`zip_cli`（含 `zip -d` `raw_copy_file`）/`ouch`/`7z`/`unar`/`lsar` 与 `ExtractSink`/`CatSink` 全面改为 64 KiB 端到端流式读写。
    - `crates/nanocell-curl` 与 `crates/nanocell-xh`：修复浮点超时 panic、限制 URL glob（`10_000`）与 HTTP 解压上限（`256 MiB`）、消除 3 倍 body 拷贝（`std::mem::take` + 分段直写），并在 `WasiTransport` 中按 `<= 64 KiB` 分块增量校验 `max_filesize`。
    - `wasi/office`：补齐 OOXML/解压炸弹/Excel 范围/PNG 像素/字体环防护；PDF 单次解析流式渲染 + RGBA→RGB 直出 JPEG；逐文件 `PdfMerger` + 单次解析 `run_split` + `BufWriter<File>` 落盘；Excel 流式读 / `raw_copy_file` 编辑 / 逐文件合并 / 索引拆分；`ooxml_common::transform_zip` 非 XML 媒体走 `raw_copy_file` + 有界流式 XML/媒体；消除 `office.rs` 双重读盘；逐张 `img2pdf` + `/DCTDecode` JPEG 直通 + 仅读头 `ImageReader::open` `img info`；`email info`/`read` 跳过附件解码；`svg_raster` 零拷贝静态 DejaVu 字体。
    - `wasi/{jaq,git,typst,bc,brush,find}`：全线补齐 64 KiB `BufWriter` + `BrokenPipe` 静默早停；`jaq` 逐文件流式读；`git` 仅读头 `find_header` + 流式 `walk_commits`/`diff`/`ls-tree -r`/`grep`；`typst` `--font-path` `OnceLock` 懒加载 + 流式 SVG；`bc` 直写 `BufWriter` + ASCII 字节词法；`brush` 懒分配 `read_buf`；`find` 借用 `Cow<str>` 与 ASCII `wildmatch` 快路径。

- **扩展 Python（Monty）内置标准库（`zoneinfo`、`argparse`、`enum`、`logging`、`tempfile`、`http.client`、`email`、`subprocess`）并补齐会话时区与 `SystemExit` 语义（`crates/nanocell-core`、`crates/nanocell-napi`）**：
  - 新增 PEP 615 **`zoneinfo`**（`ZoneInfo`、`no_cache`、`from_file`、`clear_cache`、`available_timezones`、`reset_tzpath`、`ZoneInfoNotFoundError`），底层由基于 `jiff` 内置 IANA 时区数据库的 Rust 原生桥接 `_nanocell_zoneinfo` 驱动（支持完整夏令时跳变、fold 消歧以及通过 AST polyfill 实现与原生 `datetime`/`time` 的无缝互操作），并启用 `monty-types/tzdb-bundled` 将 `TZ` / 会话 `timezone` 直连到 Monty `OsPolicy.timezone`，使 `datetime.now()`、`datetime.fromtimestamp()` 与 `time.localtime()`/`time.tzname` 自动遵循配置的时区。
  - 新增 **`argparse`**（`ArgumentParser`、`Namespace`、子命令 `subparsers`、参数组与互斥组、`BooleanOptionalAction`、`FileType`、短选项合并、前缀缩写与 `fromfile_prefix_chars`），通过 `_nanocell_runtime` 自动读取宿主与 Bash `python3` 传入的真实 `argv`，并完善 `SystemExit` 退出码处理（`--help`/`--version` 返回 `0`，参数校验失败返回 `2`）。
  - 新增 **`enum`**（`Enum`、`IntEnum`、`StrEnum`、`Flag`、`IntFlag`、`ReprEnum`、`EnumType`、`auto`、`unique`、`verify`、`member`、`nonmember` 及函数式 `Enum(...)` API），通过 AST 类成员捕获与 `isinstance`/`issubclass` 解包在 Monty 中完整支持标准枚举定义与运算。
  - 新增 **`logging`**（层级 `Logger`、`LogRecord`、支持 `%`/`{`/`$` 三种风格的 `Formatter`、`Filter`、`StreamHandler`、`FileHandler`、`NullHandler`、`LoggerAdapter`、`basicConfig`）与 **`logging.handlers`**（`RotatingFileHandler`、`TimedRotatingFileHandler`、`MemoryHandler`、`BufferingHandler`、`QueueHandler`）。
  - 新增 **`tempfile`**（`NamedTemporaryFile`、`TemporaryFile`、`SpooledTemporaryFile`、`TemporaryDirectory`、`mkstemp`、`mkdtemp`、`gettempdir`），基于 Nanocell VFS 与 `os.urandom` 实现并透明兼容 `'+'` 读写更新模式。
  - 新增 **`http`**（`HTTPStatus`、`HTTPMethod`）与 **`http.client`**（`HTTPConnection`、`HTTPSConnection`、`HTTPResponse`、`HTTPMessage`、`parse_headers`、`responses`），底层复用 `_nanocell_http` 桥接（严格遵守 `NetworkPolicy` 并保持不自动跟随重定向的 `http.client` 语义）。
  - 新增 **`email`**（`message_from_string`/`bytes`/`file`、`email.message.Message`/`EmailMessage`、`email.parser`、`email.header` RFC 2047 编解码、`email.utils` RFC 2822 地址与日期解析格式化、`email.policy`、`email.encoders` Base64/quoted-printable 编码，以及 `email.mime.{base,nonmultipart,multipart,text,application,image,audio}`）。
  - 新增沙箱化 **`subprocess`**（`run`、`Popen`、`CompletedProcess`、`call`、`check_call`、`check_output`、`getoutput`、`getstatusoutput`、`PIPE`/`STDOUT`/`DEVNULL`、`CalledProcessError`、`TimeoutExpired`、`list2cmdline`），所有子命令均严格执行在 Nanocell 自身的 WASI 0.3 `NanocellEngine` 沙箱内（共享 `SharedVfs`/`PolicyVfs`、`NetworkPolicy`、超时截止时间、中断信号及嵌套深度上限，绝不拉起宿主机 OS 进程）。

- **`OverlayVfs` 区间读取、Inode 句柄缓存与 `SqliteVfs`/`PolicyVfs` 快路径优化（`crates/nanocell-vfs`）**：
  - 将 `OverlayVfs::read_at()` 从每次整文件 `fs::read()` 改为真正的区间读取（Unix `pread` / Windows `seek+read`）并实现 `OverlayVfs::read_at_into()`，消除分块读宿主机文件的 $O(N^2)$ 放大及零字节探测触发的整文件读取与无谓 `copy_up`。
  - 为 `OverlayVfs` 实现完整 `open_inode`/`read_inode_at_into`/`stat_inode`/`write_inode_at`/`close_inode` 并缓存只读宿主机 OS `File` 句柄消除流式读取的重复 `open/stat/canonicalize/close`；`OverlayVfs::readdir()` 改用 `DirEntry::file_type()`/`ino()` 跳过逐项 `symlink_metadata`；非符号链接 `stat_lower()` 降为单次 stat；`commit_to_host()` 跳过冗余 `diffFromHost()` SHA-256 哈希并在无变更时 O(1) 返回。
  - 为内存 `SqliteVfs` 新增原子空表缓存（`has_non_root_nodes`/`has_whiteouts`）、`list_child_whiteout_names()` 与零 SQL 内存空快照快路径，并在 `PolicyVfs`/`MountVfs` 接入零分配 `is_normalized_subpath_or_equal()` 与 `normalize_path()` 单扫快路径。

- **可自省插件系统（`cell.plugins.*`）、插件描述对象与不可变 FP `plugin()` 构造器（`@nanocell/core`、`@nanocell/toolbox-office`、`@nanocell/toolbox-typst`、`@nanocell/harness-runtime`）**：
  - 在 `Nanocell` 与 `HarnessCell` 上新增 Style 1 `cell.plugins` 命名空间（`cell.plugins.list()`、`cell.plugins.get(idOrName)`、`cell.plugins.has(idOrName)`、`cell.plugins.load(...)` 与逆序 `dispose()` 生命周期钩子），返回包含 `id`、`name`、`kind`、`version`、`description`、`config`、`commands`、`mounts`、`loadedAt` 的不可变 `LoadedPluginInfo` 快照。
  - `cell.load(...)` 与 `plugins: [...]` 同时兼容三种形态：声明式插件描述对象 `NanocellPluginObject`（`{ name, id?, kind?, version?, config?, commands?, mounts?, setup, dispose? }`）、不可变函数式 `plugin(nameOrSource)` 链式构造器（`.id()` / `.kind()` / `.version()` / `.description()` / `.config()` / `.preset()` / `.include()` / `.exclude()` / `.commands()` / `.mounts()` / `.aliases()` / `.verifySha256()` / `.allowOverride()` / `.resolveFrom()` / `.setup()` / `.dispose()`）以及裸函数。
  - 在 `loadToolbox()` 中新增按命令/别名/组件筛选的 `commands` 选项（如 `plugin('@nanocell/toolbox-office').commands('pdf', 'xlsx')`），并升级 `office()`、`typst()`、`toolbox()`、`skills()` 全部返回带完整元数据的 `NanocellPluginObject` 描述对象，加载后自动登记进 `cell.plugins.list()`。

- **链式核心扩展方法（`.skills()`、`.load()`、`.mountStdlib()`、`.mountMemory()`、`.mountAlias()`、`.unmount()`）与通用跨 Agent `~/.agents/skills` 挂载（`@nanocell/core`、`config.toml`、`@nanocell/harness-runtime`）**：
  - 在 `Nanocell` 实例上新增直接链式调用的 `cell.skills(...)`（同时保留独立可变参插件工厂 `skills(...)`，支持 `skills()`、`skills('~/.agents/skills', '~/.claude/skills', ...)`、数组写法及末尾共享 `{ mode, ro, strict, baseDir }` 选项），并导出 `DEFAULT_SKILLS_SUBPATH`（`'.agents/skills'`）、`resolveDefaultSkillsDir()`（优先 `$NANOCELL_SKILLS_DIR`，默认 `~/.agents/skills`）、`resolveSkillsMount()` 与 `expandHomePath()`。默认以只读（`ro`）挂载，`~/` 前缀路径自动一一镜像到沙箱对应的 `<homeDir>/...` 路径（如 `'~/.claude/skills'` → `<homeDir>/.claude/skills`，无需重复书写），目录不存在时默认静默跳过（设 `strict: true` 抛错），且同 `guestPath` 下已有挂载优先。
  - 将可选包与第三方插件加载统一收敛至 `cell.load(...)` / `createNanocell({ plugins: [...] })`（替换 `.use()` / `use: [...]`），并让 `mountStdlib()`、`mountMemory()`、`mountAlias()`、`unmount()` 均返回 `this` 支持流畅链式调用。
  - 在 `nanocell.toml` / `~/.config/nanocell/config.toml`（`packages/core/src/config.ts`）中支持 `skills = true | false | "<path>" | ["~/.agents/skills", "~/.claude/skills"]`、`[skills]` 及 `[[skills]]` 配置，自动编译为 `skills(...)` 插件合入 `plugins: [...]`，同时生效于 `createNanocellFromConfig()` 与 `nanocell` CLI。
  - 在 `@nanocell/harness-runtime` 的 `HarnessCell` 与 `HarnessCellManager` 中新增直接链式 `.skills(...)`、`.load(...plugins)`、`plugins: [...]`、`mountSkillsLayer()` 与 `DEFAULT_SKILLS_MOUNT`（`'/home/agent/.agents/skills'`），自动具备双向符号链接镜像、`PolicyVfs` 规则镜像以及同路径/父目录挂载（如 `~/.agents`）自动去重。

- **BM25 `search_tool` 与全量 PTC Tool Schema 导出（`crates/nanocell-core`、`crates/nanocell-napi`、`crates/nanocell-ffi`、`@nanocell/core`）**：
  - 新增字段加权 Okapi BM25 工具检索（`search_ptc_tools` / `render_ptc_search_results`，单次最多返回 8 条），在索引侧拼接 `<namespace>__<name>` 并支持下划线/驼峰/中文分词以及描述与参数 Schema 检索；面向 Agent 的文本返回采用独立紧凑格式，直接展示 `ptc.<ns>.<tool>(...)` 签名并展开 `enum`/`array` 类型（不向 Agent 暴露内部 `__` 前缀）。
  - 新增全量 PTC Tool Schema 导出（`export_ptc_tool_schemas` / `build_search_tool_schema` / `cell.ptc.schemas({ strict, includeSearchTool })` / `cell.ptc.searchToolSchema()`），忠实返回 `{ name, description, input_schema }`（含 `<namespace>__<name>` 与 `[PTC: ptc.<ns>.<tool>]` 调用提示），并让 `resolve_ptc_spec` 同时兼容 `<ns>.<tool>` 与 `<ns>__<tool>`。
  - 在沙盒内 QuickJS（`.d.ts`）与 Monty（`.pyi`）同步暴露 `ptc.search(query, limit?, namespace?)`，在 `@nanocell/core` 暴露 `cell.ptc.search()` / `cell.ptc.renderSearch()`，并在 C-ABI v3 `nanocell_session_ptc_inspect` 新增 `search` / `renderSearch` / `schemas` 动作。

- **引擎原生 `timeout` 与 `sleep` 内建命令（`crates/nanocell-engine`）**：
  - 新增 `BinarySpec::TimeoutBuiltin`（`timeout`），基于 `lexopt` 解析 GNU coreutils 选项（`-s`/`--signal`、`-k`/`--kill-after`、`--preserve-status`、`--foreground`、`-v`/`--verbose`），支持 `0`/`inf` 禁用超时、VFS shebang 脚本调用，向嵌套子 Shell 及内置 QuickJS/Monty 桥接传递收紧后的截止时间并精确对齐 GNU 退出码（超时 `124`、`--preserve-status` 返回 `128+信号`、参数错误 `125`、命令不存在 `127`）。
  - 将 `sleep` 从 `coreutils.wasm` 升格为引擎原生异步 Rust 内建命令（`crates/nanocell-engine/src/builtins_time.rs`），与 `timeout` 复用同一套 GNU 时长解析器（支持 `s`/`m`/`h`/`d`、小数、多参数累加与 `inf`/`infinity`），实现零 Wasm 实例化开销并可在 `timeout` / `AbortSignal` 取消时瞬时释放。

- **在 `@nanocell/toolbox-office` 新增纯 Rust PDF/SVG 光栅化、Mermaid/Graphviz 架构图渲染与 1D/2D 条码解码（`render.wasm`、`diagram.wasm`、`image.wasm`）**：
  - 新增双导出组件 `render.wasm`（`nanocell:office/render@0.1.0`），提供主流 CLI **`pdftoppm`**（基于纯 Rust `hayro` 将 PDF 渲染为 PNG/JPEG，支持 `-png`/`-jpeg`/`-r`/`-f`/`-l`/`-singlefile`/`-scale-to`/`-transp` 与 `--font-path`）及 **`rsvg-convert`** / **`resvg`**（基于 `resvg` + 内置 DejaVu 字体与 VFS `--font-path`），零浏览器即可形成多模态排版视觉自检闭环。
  - 新增双导出组件 `diagram.wasm`（`nanocell:office/diagram@0.1.0`），提供 **`mmdc`**（`mmdr`/`mermaid`，基于 `mermaid-rs-renderer` 支持 23 类 Mermaid 图表）与 **`dot`**（`neato`/`fdp`/`sfdp`/`twopi`/`circo`，基于纯 Rust Graphviz 16 移植 `graphviz-pure`），支持直接输出 SVG、JSON 或光栅 PNG。
  - 扩展 `image.wasm`（`nanocell:office/image@0.1.0`），基于 `rxing` 新增 1D/2D 条形码与二维码解码（`zbarimg`、`qr decode`、`img scan` 及 WIT PTC `decode-barcodes`）并兼容 `qrencode` 别名；更新预设组合（`docs` 纳入 `render`，`media` 纳入 `render` 与 `diagram`）。

### Changed

- **全仓 Rust Crates 算法复杂度与流式内存系统性优化（`crates/nanocell-{vfs,engine,core,curl,xh,napi}`）**：
  - **`nanocell-vfs`**：将 `CompiledFsPolicy` 与 `MountVfs` 的线性规则/挂载扫描重构为前缀树（查找降至 $O(\min(D, D_{\text{rule}}))$，`readdir` 零分配过滤、`MountVfs::readdir` 空挂载快路径与 $O(E+K)$ 有序归并）并实现跨挂载 64 KiB 流式 `copy_file`/`rename`；`MemoryVfs` 升级为 64 KiB 分块 CoW `ChunkedBytes`（事务/快照后追加仅复制触碰块 $O(C+B)$、稀疏块共享零块、`copy_file` 零拷贝）与 $O(N)$ `BTreeMap` `rollback`；`OverlayVfs` 改写自顶向下 $O(D)$ 边界校验、新增 `copy_up_truncated`（`truncate(0)` 零读盘）、$O(1)$ 早退 `is_dir_empty`、upper-to-upper `copy_file`、小写 basename $O(E_{\text{lower}})$ `detect_case_conflicts`，并将 `copy_up`/`copy_tree_to_upper`/`commit_to_host`/`summarize_lower_entry` 全面改为 64 KiB 流式读写（`commit_to_host` 免排序、免逐文件路径重查）；`SqliteVfs` 引入递归 CTE 批量删除 `remove_dir_recursive_by_ino`、单条 `INSERT ... SELECT` `copy_file_inner`、整块覆写零读盘 `write_inode_at_named`、零快照纯 SQL 与有快照流式 `TEMP TABLE` `gc`、流式多块哈希 `walk_tree_with_full_hashes`、`BTreeMap` 原地 `WhiteoutIndex::remove_under` 以及 `VirtualDeviceRegistry` 子树跳跃查询。
  - **`nanocell-engine`**：为多行 `sqlite3` 脚本引入增量 $O(B)$ `SqlStmtScanner`、流式 CSV `.import` 与 1× DB 内存摘要比对；`grep -F` 升级为 SIMD `memchr::memmem::Finder` / 线性编译 `aho_corasick::AhoCorasick` / 整行 `HashSet`（突破 Regex 10 MiB DFA 上限），为 `grep`/`rev`/`nl` 补齐 `scan_from` 游标消除长行 $O(L^2/B)$ 重扫描并让 `grep` 对 `/dev/fd/<n>` 直连流式管道；将 `xargs`（64 KiB 分块流式派发消除 3× 全量 stdin 缓冲）、管道 `xxd`（含流式 `CInclude`）、`iconv`（64 KiB `encoding_rs` 分块转码）、`gron`、`tree`（可变前缀 + 32 KiB 刷新）、非 `-t` `column`（`-t` 用 ASCII 位图与借用切片）以及 `net::client` HTTP gzip/deflate 解压（1× 内存且下载中途即拦截解压炸弹）全面流式化；`canonicalize_vfs_path` 降至 $O(|\text{path}|)$、`BrushState::child_abort_handles` 清理改为倍增阈值均摊 $O(1)$、`build_device_policy_checker` 预过滤非 `/dev` 规则。
  - **`nanocell-core` 与 `nanocell-napi`**：为 `PtcRegistry` 补齐 `by_catalog_key` + `lookup_index` 索引、批量 `remove_tools` 与零克隆 `with_specs`；在 `PtcRenderedCatalog` 内置预分词 `PtcBm25Index` 倒排索引（结合 Top-$K$ `select_nth_unstable_by`）以及 `py_ordered_params`/`monty_flat_aliases`/`js_ptc_export_names` 缓存；消除 `ptc/render.rs` 中 $O(G^2)$/$O(P \cdot R)$/联合类型整棵 Schema 克隆；将 QuickJS `globalThis.ptc` 改为惰性 JS `Proxy`（启动固定 $O(1)$ 闭包与堆占用）、定时器升级为 `TimerTable`（$O(T^2) \to O(T \log T)$ 与 $O(1)$ `refed_count`）并新增 ESM Resolver→Loader 单次交接缓存消除重复读盘；优化 Monty `build_ptc_module`（$O(G \cdot N) \to O(N)$）、`enum` polyfill 二分查找（$O(C \cdot T) \to O(C \log T)$）与 `VfsScanSource::list` 去冗余 `lstat`；`is_builtin_stdlib_dir` 改二分查找、`staging::allocate_unique_name` 降至 $O(K)$；`NativeDeviceRegistry::snapshot_arc` 改为 $O(1)$ CoW `Arc::clone`。
  - **`nanocell-curl` 与 `nanocell-xh`**：将 `HttpRequest.body` 改为 `Arc<[u8]>` 消除重定向克隆，新增 `Transport::send_streaming` 在 `WasiTransport`/`curl`/`wget`/`xh --download` 实现 $O(1)$ 内存流式落盘（并为非流式 WASI 响应补齐 256 MiB 上限护栏），新增单缓冲 `MultipartBuilder::push_reader`（1× 上传内存），为 `StdTransport` 补齐响应头/chunk trailer 增量游标（$O(N^2/R) \to O(N)$）与零拷贝 `finish_body`，引入域名索引 `CookieJar`（$O(C^2) \to O(C)$）并将 `write_netscape` 移出单 URL 循环，单遍括号映射消除 URL glob 未闭合 $O(L^2)$，`unique_path` 冲突超阈值改读一次目录（$O(M^2) \to O(M)$），`HeaderMap::set` 原地更新，`xh` JSON 格式化后即时释放原始 body 并修复 `parse_cd_filename` 的 $O(L^2)$ 重扫描。

- **扩展 WASI 0.3 类型化 `stream<T>` 反射、Guest 侧真增量异步流式输出与 `BytePipe` 并发加固（`crates/nanocell-engine`、`wasi/office`、`wasi/typst`）**：
  - **扩展 `wit_ptc` 类型化流反射与背压早停（`crates/nanocell-engine/src/wit_ptc.rs`）**：将 `CollectConsumer`、`drain_stream_any`、`json_to_wit_val` 与 JSON Schema 反射从仅支持 `stream<u8>` / `stream<string>` 扩展至 `stream<list<string>>`、`stream<list<u8>>` 及全部基础标量流（`bool`、`s8..s64`、`u16..u64`、`f32`、`f64`），并在触及上限时立即返回 `StreamResult::Dropped` 触发背压早停。
  - **Guest 侧真增量异步流式产出（`wasi/office`、`wasi/typst`）**：
    - 重构 `pdf::stream-pages` 并新增 `typst::compile-svg-stream`（`stream<string>`），改为在 `wit_bindgen::spawn_local` 内**逐页提取/渲染并逐页推送**，消费端关闭即立刻早停，不再预先全量拼装。
    - 新增 `excel::stream-rows`（`stream<list<string>>`），按 64 行分批异步流式推送表格行，避免大表格一次性全量实体化。
    - 新增零 VFS 落盘流式接口：`render::render-svg-from-stream`（全双工 `stream<u8> -> stream<u8>`）、`image::info-from-stream`、`image::generate-qr-stream`、`diagram::render-mermaid-png-stream` 与 `diagram::render-dot-png-stream`。
    - 为所有入参 `stream<u8>` 增加 64 KiB 分块有界读取 `collect_stream_bounded()`（消除 `data.collect().await` 无界 OOM 风险），并将输出字节流统一改为 64 KiB 分块异步推送 `spawn_wit_byte_stream!`（支持消费端 drop 早停）。
  - **`BytePipe` 多唤醒防死锁与缓冲回收（`crates/nanocell-engine/src/pipes.rs`）**：将单 `Option<Waker>` 升级为去重 `Vec<Waker>`（释放锁后再唤醒）彻底消除多并发写者/读者唤醒丢失死锁，并在 `close_read()`、`abort()` 与大突发排空后即时释放 `VecDeque` 内存。

- **全面消除 Rust VFS 与 WASI FS 层的超线性时间复杂度热点（`crates/nanocell-vfs`、`crates/nanocell-engine`）**：
  - **单趟 $O(D)$ 分层路径解析（`Vfs::probe_path` / `PathResolveOutcome`）**：为 `SqliteVfs`、`MemoryVfs`、`OverlayVfs`、`MountVfs` 与 `PolicyVfs` 统一实现非递归单趟 `probe_path`，将多层叠加 VFS（如 `PolicyVfs → MountVfs → PolicyVfs(Ro) → OverlayVfs → SqliteVfs`）单次路径访问的 $O(D^3)\sim O(D^5)$ 逐前缀 `lstat` 级联压降至单趟 $O(D)$；同时为无显式规则的统一策略（如只读宿主机挂载与 `/usr/bin` 虚拟层）提供 $O(1)$ 快速路径，跳过冗余符号链接遍历。
  - **$O(1)$ `MemoryVfs` 撤销日志事务与文件内容哈希缓存**：将 `MemoryVfs::begin_tx` 由 $O(N + H)$ 的全量节点与历史变更日志深拷贝重构为增量节点/目录项撤销日志（完整支持嵌套事务提交/回滚及事务内快照回滚），并在 `MemNode` 上缓存 SHA-256 哈希以避免 `snapshot()` / `diff()` 重复全量哈希未改动文件。
  - **$O(1)$ `SqliteVfs` 配额计数与 whiteout 索引、批量快照采集及 $O(D)$/`O(N)` 递归操作**：引入惰性缓存的节点数/文件总大小配额计数（文件库通过 `PRAGMA data_version` 感知跨连接变更）与内存 `WhiteoutIndex`（零表结构变更，100% 兼容 TS `@nanocell/vfs` 互通）；将 `capture_tree_payload` 的 N+1 查询合并为 3 条批量 SQL；将 `mkdir(recursive)` 与 `OverlayVfs::ensure_parent_dirs_in_upper` 优化为 $O(D)$ 递进遍历、`rm(recursive)` 优化为 $O(N)$ 按 inode 递归（消除嵌套 savepoint）、`OverlayVfs::copy_tree_to_upper` 优化为 $O(N + D)$、`OverlayVfs::discard_overlay` 改为批量 `DELETE`、`walk_upper_tree` 直接复用单分块 CAS 哈希、`detect_case_conflicts` 改为 $O(1)$ 子项 whiteout 查询，并对 `collect_deleted_lower_subtree` 增加重叠子树去重。
  - **$O(1)$ `MountVfs` / `PolicyVfs` / `VirtualDeviceRegistry` 与 `fs_p3` 热路径优化**：为 `MountVfs` 预构建挂载 ID、虚拟祖先及直接子挂载索引；为 `PolicyVfs::readdir` 增加无 `Deny` 子规则短路，并让 `check_missing_ancestors_writable` 跳过已可写祖先；将 `VirtualDeviceRegistry::list_directory` 改为基于范围索引的零分配快返；预归一化 `build_device_policy_checker` 规则；让 `fs_p3::read_directory` 在非 devfs 目录下免 `BTreeMap` 直转输出，并将 `open_at(..., O_TRUNC)` 收敛为 `open_inode_with_mode` + `truncate_inode`。

- **重构 `ptc.all()` 为“轻量目录 + 小热集”渐进式披露策略（`crates/nanocell-core`、`@nanocell/wasi-host`、`@nanocell/core`）**：
  - 将渐进式披露阈值从 `50` 降至 `16`（`PTC_PROGRESSIVE_THRESHOLD = 16`），动态热工具上限收紧至全局 `12` 个（`PTC_ALL_MAX_TOOLS = 12`）、单命名空间 `4` 个（`PTC_ALL_MAX_TOOLS_PER_NAMESPACE = 4`），`preset: true` 工具改为独立全量展开，不再挤压动态热工具配额。
  - 冷命名空间不再输出冗长空壳代码块，改为每命名空间 1 行的紧凑目录（包含工具数、描述、前 6 个工具名预览 `PTC_ALL_DIRECTORY_PREVIEW_TOOLS = 6`、桩文件路径及 `ptc.search()` / `ptc.list()` 引导提示），并在 `index.d.ts` / `__init__.pyi` 补齐 `ptc.search(...)` 声明。
  - 改进调用热度算法：PTC 循环内连续重复调用同一工具不再推进 `seq` 或洗掉其他工具的新近度；评分改为新鲜度 + 对数压缩 EMA + 对数频次并采用两轮公平分配（每个活跃命名空间先保底 1 个）；同一命名空间内按注册顺序稳定输出以保护 LLM Prompt Cache。

### Fixed

- **Core Sandbox（`brush`+WASI）与 OS Sandbox（`unkernel`）衔接顺畅度、动态挂载与执行语义一致性修复（`@nanocell/core`、`@nanocell/runtime-wasm-os`）**：
  - **`WasmOsRuntime` 动态多挂载同步与 `$HOME` 对齐**：除工作目录外，通过 9p `vm.mount()`/`unmount()` 自动同步镜像 `homeDir`（默认 `/root` 或自定义 `/home/agent`）、`cell.skills()` 技能目录、动态宿主机/内存/别名挂载（`cell.mount`、`cell.mountMemory`、`cell.mountAlias`、`cell.mountStdlib`、`/usr/lib/nanocell`）、用户创建的非系统顶层 VFS 目录以及在 `unkernel` 内实时调用 `nanocell-mount` 新增的挂载（避开 Linux 系统保留路径、追踪 Core Sandbox VFS epoch 并对齐 `HOME`/`TMPDIR`）。
  - **对齐 Shell 方言、位置参数 `args`、Shebang、`PATH`、流式透传与宿主命令桥接**：在 OS Sandbox 自动探测并优先使用 `/bin/bash`（在 Debian 及原生后端匹配 Core Sandbox Bash 5 语法而非 `dash`），在 `execRouted()` 透传位置参数 `opts.args`、`onStdoutChunk`/`onStderrChunk`、`maxOutputBytes` 与 `allowNetwork`，兼容非 Shell 内联 Shebang（如 `#!/usr/bin/env python3`），覆盖 `PATH` 时始终保留 `/run/kw/bin` 与 `/usr/lib/kw/bin`，同步过滤 `host.*`/内置解释器并通过 `vm.removeCommand()` 清理已注销命令，且 `policyOverride` 优先复用 Rust `NativeVfsAdapter.withPolicy()`。
  - **Shell 命令位置精准路由与失败升级干净回滚**：将 `selectShellRuntime()` 中易误判的空白符正则替换为单遍 Shell 词法扫描（跳过注释、引号内字面量、heredoc 正文及自定义 `/dev/*` 设备，消除 `echo "free memory"`、`grep make README.md` 等误触发 Linux VM 启动）；当回退升级因 OS 侧缺失解释器/工具（`exit 127`）退回 Core Sandbox 结果前，重新回滚 OS 侧已产生的部分 VFS 变更。
  - **补齐 `NanocellUnkernelFs` 9p 适配器 POSIX 与 Rust `NativeVfs` 子挂载一致性**：`create()` 改用 `lstat()`（悬空符号链接返回 `EEXIST`、拒绝路径返回 `EACCES`），在打开阶段对 Rust `NativeVfsAdapter.withPolicy` 探测读权限以在 `open()` 阶段拦截 `list`-only 策略，过滤非法 `ino <= 0`，并支持 `resolveDev` 为 Rust `NativeVfsAdapter` 下嵌套子挂载分配独立 9p `dev` 编号。

- **为 OS Sandbox 持久化数据盘改用紧凑 SQLite 稀疏块存储，消除 4 GiB 原始镜像物理分配（`@nanocell/runtime-wasm-os`）**：
  - 基于 Node.js 24 内置 `node:sqlite`（`DatabaseSync`）与 `unkernel` 原生 `CowDisk` + `ZeroBase`（支持 `F_FLUSH | F_DISCARD | F_WRITE_ZEROES`），新增 `SqliteOverlayStore`、`SqliteCowDisk`、`openCompactDataDisk()`、`seedCompactDataDisk()` 与 `isSqliteFile()`。
  - 在 `WasmOsRuntime` 中替换原有的 `createImageFromKwsparse()` 4 GiB 原始镜像创建逻辑：新建持久化数据盘（`<distro>-data.img`）在 Windows NTFS / exFAT / FAT32、macOS 与 Linux 上仅占约 2.4 MiB 实际磁盘空间（不再触发 4 GiB 物理零填充或拷贝膨胀），支持 `DISCARD`/TRIM 通过 `PRAGMA incremental_vacuum` 回收空间，并在 `WasmOsRuntime.stop()` 时刷盘、checkpoint WAL 并关闭句柄。
  - 通过检测 SQLite 文件头自动识别历史 4 GiB 原始 ext4 `*-data.img` 文件并平滑回退到 `unkernel` 的 `openDisk()`，完全兼容旧数据盘。

- **全面加固 `unkernel` OS Sandbox 在网络、执行生命周期、9P VFS、磁盘锁与镜像下载中的隐藏缺陷（`@nanocell/runtime-wasm-os`、`@nanocell/vfs`、`@nanocell/wasi-host`、`@nanocell/core`）**：
  - **网络 SSRF 与 DoS 防护（`createHardenedNetworkBackend`）**：替换裸 `directBackend()`，默认拦截内网/回环/Docker/CGNAT/云元数据（`169.254.169.254`）IP 与任意非 DNS UDP，限制最大并发 TCP 连接数（`maxTcpConnections`）、单连接上传缓冲（`maxSocketBufferedBytes`）和 DNS 并发/超时，并对定时器与 UDP socket 调用 `.unref()` 且增加空闲连接超时。
  - **按次执行安全策略与流式输出对齐（`WasmOsRuntime`）**：正式接线 `policyOverride`、`allowNetwork: false`、`onStdoutChunk` 与 `onStderrChunk`；改用 `vm.spawn({ pty: false })` + 串行执行队列 + 硬超时 `Promise.race`（杜绝后台孙进程占住 stdout 导致 `timeoutMs`/`AbortSignal` 永久挂起），并对 >32 KiB 长脚本自动改走 stdin/临时脚本执行，突破 `unkernel` 的 64 KiB `OPEN` 帧上限。
  - **数据盘排他锁、内核崩溃自愈与默认关闭 JIT**：新增跨进程/同进程 `acquireDiskLock()`（支持死进程陈旧锁自动清理及旧 `FileDisk` 的幂等关闭 `wrapIdempotentDiskClose()`）、启动后检测 `/run/kw-overlay.msg` 坏盘告警、`stop()` 前优雅 `vm.sync()`、`vm.exited` 意外退出自动冷重启自愈，并将 `jit` 默认设为 `false`（可通过 `jit: true` 或 `NANOCELL_OS_JIT=1` 开启），兼顾更快冷启动并彻底规避 `JitHost` 高达 4 GiB 的 GC 内存尖刺。
  - **安全加固镜像下载器（`fetchDistroSafe`）**：替换上游 `fetchDistro()`，改用 `FileHandle` 避免未捕获 `WriteStream` 崩溃与 Windows `rename` 前句柄未关 `EBUSY` 竞态，加入跨进程下载锁、流式 SHA-256 校验、下载途中字节上限校验、`HTTP_PROXY`/`HTTPS_PROXY` 支持及 `/tmp` 符号链接 `lstatSync` 防护。
  - **9P VFS、`OverlayVfs`、`PolicyVfs` 与运行时检测修复**：修复 `NanocellUnkernelFs.open()` 在 `OverlayVfs` 下因不支持 `InodeVfs` 报错 `EINVAL`；优化 `OverlayVfs.readAt()` 为按区间局部读取且 0 字节 `writeAt()` 不误触发 `copyUp`；为 `PolicyVfs.closeInode()` 补齐引用计数堵住 `ro` 绕过；修复 `drop_caches` 以 `root` 执行并在 `HostCommandBus` 修改 VFS 后即时刷缓存；为 `MountVfs` 按挂载点生成独立 `dev` 消除 QID 碰撞；跟踪 `rename` 后打开文件路径并保留未传时间戳；透传 `workDir` 之外的 `extraMounts`；在 `resolveOsSandboxBackend('wasm-os')` 校验 Node 24 + JSPI（`isWasmOsRuntimeSupported()`）。

## [0.3.0] - 2026-12-23

### BREAKINGCHANGE:

- **BREAKINGCHANGE: 全仓库统一迁移至两层沙箱架构命名（`Core Sandbox` / `OS Sandbox`），彻底移除历史 `L1` / `L2` / `L3` 与 `tier` 标识**：
  - **两层架构语义**：原进程内 JS/TS（QuickJS-NG + Oxc）、Python 3（Monty）与 Wasmtime WASI 0.3 Shell/工具箱统一为 **Core Sandbox (`core`)**；原可选外层 Linux/宿主机 OS 沙箱统一为 **OS Sandbox (`os`)**（见 `GLOSSARY.md` 与 `docs/adr/0004-core-os-sandbox-model-and-ffi-v3.md`）。
  - **TypeScript SDK (`@nanocell/core`) 迁移**：
    - `createNanocell({ l3 })` → `createNanocell({ os })`；`cell.l3Available` → `cell.osAvailable`；`cell.l3Booted` → `cell.osBooted`；`cell.getL3()` → `cell.getOsSandbox()`；`cell.l1` / `cell.l2` → `cell.js` / `cell.bash`。
    - `cell.exec(code, { tier, fallbackToL3 })` → `cell.exec(code, { runtime, fallbackToOs })`（`runtime` 取值 `'auto' | 'ts' | 'js' | 'py' | 'bash' | 'os'`）；返回值 `res.tier` → `res.runtime`。
    - 路由与加载器导出：`selectShellTier` → `selectShellRuntime`，`L3UnavailableError` → `OsSandboxUnavailableError`，`loadL3Runtime` / `resolveL3Backend` / `isL3PackageAvailable` / `isL3RuntimeInstance` → `loadOsSandboxRuntime` / `resolveOsSandboxBackend` / `isOsSandboxPackageAvailable` / `isOsSandboxRuntimeInstance`，`OsSandboxRuntime` → `NativeOsSandboxRuntime`（`NativeOsSandboxRuntimeOptions`）；内联路由指令 `#!l2` / `#!l3` → `#!core` / `#!os`。
    - 虚拟 `/usr/bin/<cmd>` 存根头注释更新为 `# runtime: core` / `# runtime: os` / `# runtime: core, os`；只读 `git.wasm` 升级前缀更新为 `nanocell-git: unsupported in read-only mode (requires OS Sandbox):`。
  - **CLI (`nanocell`)、`config.toml` 与环境变量迁移**：
    - `--tier <auto|l1|py|l2|l3>` → `--runtime <auto|ts|js|py|bash|os>`；`--no-l3` → `--no-os`；`--l3-backend` → `--os-backend`。
    - `config.toml` / `nanocell.toml` 统一迁移为 `runtime` 与 `[os]`（移除 `tier` 与 `[l3]`）。
    - `NANOCELL_NO_L3` → `NANOCELL_NO_OS`；`NANOCELL_L3_DISTRO` → `NANOCELL_OS_DISTRO`；`@nanocell/runtime-wasm-os` 缓存前缀 `~/.cache/nanocell/l3/` 迁至 `~/.cache/nanocell/os/`。
  - **Rust / N-API 导出迁移**：`nanocell_core::ExecTier` → `ExecRuntime`（`Auto | Ts | Js | Py | Bash`）；`nanocell_engine::L2_NATIVE_BUILTIN_COMMANDS` / `L2_WASM_TOOLBOX_COMMANDS` → `NATIVE_BUILTIN_COMMANDS` / `WASM_TOOLBOX_COMMANDS`；`@nanocell/native` 的 `getL2ToolboxMetadata()` → `getToolboxMetadata()`。

- **BREAKINGCHANGE: 单一主线发布构建、CI 版本化构建 WASI 工具箱与 Release 产物矩阵收敛（详见 `docs/adr/0005-single-profile-release-architecture.md`）**：
  - `[profile.release]` 统一升级为 `opt-level = 3` + Fat LTO（`lto = true`）+ `codegen-units = 1` + `strip = "symbols"`（保留 `panic = "unwind"` 以确保 FFI `catch_unwind` 安全）；所有 `.wasm` 组件均经 Binaryen `wasm-opt` 优化。
  - 仓库不再直接提交预编译 `.wasm` 二进制（`packages/toolbox*/wasm/*.wasm` 移出 Git 跟踪）：`.github/workflows/toolbox.yml` 改为基于路径变更检测的合并单任务增量构建（复用 `.github/actions/setup-wasi-toolchain`），并发布不可变的 `toolbox-v<x>.<y>.<z>` GitHub Pre-release（`x.y` 随 `pnpm version:set` 同步对齐主版本，`z` 每次 WASI 重建独立自动递增，如 `toolbox-v0.3.0` → `toolbox-v0.3.1` → `toolbox-v0.3.2`）。本地开发可通过 `pnpm toolbox:fetch`（`scripts/fetch-toolbox.mjs`，自动解析当前 `x.y` 轨最新 `z` 并在新轨未就绪时自动回退）一键拉取，`ci.yml` 自动拉取并复用 Node 24 编好的 Linux N-API 二进制跑 Node 22 兼容测试，`release.yml` 在 `prepare` 阶段锁定当次发布的不可变工具箱快照、在发布 npm 前自动写入 `nanocell-toolbox.toml` 的 `sha256` 校验值、抽取 `CHANGELOG.md` + `CHANGELOG_CN.md` 双语发布说明并输出精确 10 文件 GitHub Release 矩阵。

- **BREAKINGCHANGE: 遵循 XDG Base Directory 规范拆分 CLI 配置、持久化沙箱数据、运行状态与 AOT 缓存目录**：
  - CLI 持久化沙箱目录由 `~/.nanocell/sandboxes/<name>/` 迁至 `$XDG_DATA_HOME/nanocell/sandboxes/<name>/`（默认 `~/.local/share/nanocell/sandboxes/<name>/`）；`active-sandbox` 状态文件迁至 `$XDG_STATE_HOME/nanocell/active-sandbox`（默认 `~/.local/state/nanocell/active-sandbox`）。
  - 用户级配置位于 `$XDG_CONFIG_HOME/nanocell/config.toml`（默认 `~/.config/nanocell/config.toml`）；Wasmtime 默认 AOT 缓存目录迁至 `$XDG_CACHE_HOME/nanocell/aot`（默认 `~/.cache/nanocell/aot`，与 `~/.cache/nanocell/os/` 统一归入缓存目录）。
  - **迁移方式**：如需沿用旧单目录结构，可设置 `NANOCELL_HOME=~/.nanocell`；或将既有数据迁入 XDG 目录（`mkdir -p ~/.local/share/nanocell ~/.local/state/nanocell && mv ~/.nanocell/sandboxes ~/.local/share/nanocell/ && mv ~/.nanocell/active-sandbox ~/.local/state/nanocell/`）。

- **BREAKINGCHANGE: 合并退役独立运行时包 `@nanocell/runtime-quickjs`、`@nanocell/runtime-monty` 与 `@nanocell/runtime-brush`，拆出纯资产工具包 `@nanocell/toolbox`**：
  - `QuickJsRuntime`、`MontyRuntime` 与 `BrushRuntime` 已直接合入 `@nanocell/core`（类与类型签名保持完全一致），`getToolboxMetadata()` 移入 `@nanocell/native` 并由 `@nanocell/core` 统一重导出；直接从旧三个子包导入的调用方请改为从 `@nanocell/core` 导入。
  - 原 `packages/runtime-brush/wasm/` 下的基础 WASI 0.3 `.wasm` 工具资产迁入零依赖纯资产包 `@nanocell/toolbox`（`packages/toolbox/wasm/`，便于后续按场景组合扩展其它 WASI 工具集）；独立 WASI 0.3 Rust guest crate（`archive`、`bc`、`brush`、`find`、`git`、`jaq`、`strings`）迁至顶层 `wasi/` 目录。
  - 仅保留可选 OS Sandbox peer 依赖包 `@nanocell/runtime-wasm-os`（Node.js 24+ `unkernel`）。

- **BREAKINGCHANGE: 进程内 JS/Python 运行时（QuickJS / Monty）彻底解耦 `HostCommandBus`，移除全局 `tools` 绑定**：
  - 通过 `cell.registerTool()` 注册的 Shell/CLI 命令现仅在 Bash / OS Sandbox（`HostCommandBus`）中可见，不再暴露到 QuickJS / Monty 的全局 `tools` 对象。
  - LLM 结构化工具统一迁移至独立的 `PtcToolBus`（`cell.ptc.register()`、`cell.ptc.registerJson()`、`cell.ptc.registerMcpServer()`、`createNanocell({ ptcTools })`），在 QuickJS / Monty 中通过 `import ptc` / `import * as ptc from 'ptc'` 或全局 `ptc` 访问（`ptc.<namespace>.<tool>(...)`，对 `preset`/`default` 命名空间及无歧义工具名兼容扁平 `ptc.<tool>(...)` 与 `ptc.call(...)`）。
  - PTC 工具调用审计事件类型变更为 `kind: 'ptc.call'`（此前混用 `kind: 'tool.call'`；`tool.call` 现仅记录 Bash / OS Sandbox CLI 工具调用）。

- **BREAKINGCHANGE: 调整 PTC 虚拟类型存根目录结构与 `ptc.list()` / `ptc.all()` 行为**：
  - `<homeDir>/nanocell/tools`（默认 `/root/nanocell/tools`，可通过 `homeDir` 配置）不再为每个工具生成单独文件，改为按 namespace 聚合生成：`index.d.ts`、`__init__.pyi`、`<namespace>.d.ts`、`<namespace>.pyi`。
  - `ptc.list(namespace)` 改为按命名空间返回该 namespace 的完整 `.pyi` / `.d.ts` 声明；跨命名空间总览请使用 `ptc.all()`（总工具数 `<= 50` 时展开全部 namespace，超过 `50` 时自动启用渐进式披露）。

- **BREAKINGCHANGE: 移除 `@nanocell/core` 的 `cell.execBash()` 与 `tx.execBash()`**：
  - 请统一迁移为 `cell.exec(script, { runtime: 'bash' })`，或直接使用默认自动路由 `cell.exec(script)`。

- **BREAKINGCHANGE: 退役遗留纯 JS WASI 0.3 / JCO 宿主、`useNative: false` 双路径与历史兼容别名**：
  - `@nanocell/wasi-host` 退役遗留纯 JS WASI 0.3 / JCO 宿主（移除 `HandleTable`、`ManagedDescriptor`、`HostProcessTable`、`WasiBinaryRegistry`、`WasmModuleLoader`、`WasiHost.runCliComponent`、`streams`、`clocks`、`createPipeDeviceSpec`、`worker-runner`、`registerDefaultDevices`、`createDefaultDeviceRegistry`、`WasiFsError` / `WasiErrorTag` / `VFS_TO_WASI_ERROR` / `HostExitSignal`，并移除 `@bytecodealliance/preview3-shim` 依赖）。`WasiHost` 收敛为轻量能力上下文容器，`VirtualDeviceRegistry` 仅承载自定义 `/dev/...` 设备（标准 `/dev/*` 统一由 Rust `NativeDeviceRegistry` 提供）；`BrushRuntime.execIsolated` 改用独立的 `BrushIsolatedExecOptions`。
  - `@nanocell/core` 移除 `createNanocell({ useNative: false })` 双路径、`shell-shims`（`createQuickJsShellHandler` / `createMontyShellHandler`）、`parseInlineShebang` / `wrapShebangScript`（已下沉到 `nanocell-engine`）、`cell.definePtcTool()`（请改用 `cell.ptc.register()`），以及 `Nanocell` / `NativeWasmEngine` 上的高层 `registerWasmFile()` / `registerWasmBytes()` 别名（请改用 `registerWasip3File()` / `registerWasip3Bytes()`）。
  - `@nanocell/native` 移除字符串拼接版 `withPositionalArgs`（改由 Rust 原生 `args` 透传）。
  - 移除无操作兼容垫片（`registerDefaultToolbox` / `registerHostBinaries`）与静态重复命令数组（`UUTILS_COREUTILS_COMMANDS`、`L2_NATIVE_BUILTIN_COMMANDS`、`L2_WASM_TOOLBOX_COMMANDS`、`L2_DEFAULT_TOOLBOX_COMMANDS`、`DEFAULT_TOOLBOX_WASM_FILES`），统一改用从 Rust 动态读取的 `getToolboxMetadata()`。

- **BREAKINGCHANGE: Rust crate 内部 API 签名变更（仅影响直接依赖 Rust crate 的宿主）**：
  - `nanocell_vfs::SharedMountVfs` 收敛为通用 `SharedVfsHandle<V>` 的类型别名。
  - `nanocell_engine::NanocellFsState::new` 新增 `env: Vec<(String, String)>` 参数，用于将 `HOME` 纳入 WASI 0.3 preopen 回退根目录。

### Added

- **纯 Rust 核心运行时（`crates/nanocell-core`）与跨语言 C-ABI v3 FFI SDK（`crates/nanocell-ffi`、`docs/ffi-abi-v3*.md`）**：
  - 提取统一纯 Rust Core Sandbox 运行时 `crates/nanocell-core`，进程内统一编排 QuickJS-NG + Oxc（`ts`/`js`）、Monty（`py`）与 Wasmtime WASI 0.3 Bash/CLI（`bash`），提供二进制安全 PTC、外部工具暂存与细粒度 `NetworkPolicy` 管控（域名/IP CIDR 白黑名单、DNS pinning、IPv6 SSRF 防护与拦截诊断）。
  - 新增跨语言 Panic-safe C-ABI v3 动态库（`nanocell_ffi.{dll,so,dylib}`，`NANOCELL_FFI_ABI_VERSION = 3`，66 个导出符号）、构建脚本（`scripts/build-ffi.mjs`）、C11 冒烟测试（`scripts/test-ffi-smoke.mjs`）、完整 Doxygen 头文件文档 `crates/nanocell-ffi/include/nanocell_ffi.h`、中英双语契约规范 `docs/ffi-abi-v3{,.zh-CN}.md` 及 GitHub Release 顶层独立 `nanocell_ffi.h` 资产：
    - **三通道二进制安全输出与实时流式输出**：`nanocell_session_exec` 支持 `NanocellOutputCallback` 流式输出（含 `captureOutput: false` 零缓冲流式消费）并分离返回原始未转义 `stdout_bytes` / `stderr_bytes` 与结构化 `meta_json`（`NanocellExecOutput`，通过 `nanocell_exec_output_free()` 释放），统一使用 `runtime`（`"auto" | "ts" | "js" | "py" | "bash"`，启用 `#[serde(deny_unknown_fields)]`）与结构化 UTF-8 JSON 错误（`NANOCELL_ERR_INVALID_ARG`、`VFS`、`POLICY`、`NOT_SUPPORTED`）。
    - **动态挂载、CoW Overlay、快照与完整 POSIX VFS**：提供 `nanocell_session_{mount,unmount,list_mounts}`（`host` `cow`/`ro`、`memory`/`tmpfs`、`alias`、`virtualFiles`、`virtualHostDir`，支持在宿主回调中无死锁重入动态挂载）、`nanocell_session_overlay_{diff,commit,discard}`、`nanocell_session_snapshot_{create,list,rollback,diff,delete}`、`nanocell_session_vfs_{tx,rev,changes_since,gc}` 及完整 18 个路径型 POSIX VFS 导出（`write_range`、`truncate`、`exists`、`rename`、`copy`、`chmod`、`utimes`、`link`、`readlink`、`realpath`、`seed`、`remove`，默认走 `PolicyVfs`，传 `NANOCELL_VFS_FLAG_PRIVILEGED` 绕过）。
    - **策略热更新、实时审计、宿主桥接与元数据**：提供 `nanocell_session_set_fs_policy`、执行级零拷贝 `fsPolicyOverride`/`networkPolicyOverride`、`nanocell_session_set_audit_handler`（`fs.denied`、`exec.*`、`tool.call`、`ptc.call`、`mount.*`、`network.blocked`）、会话级独立 `VirtualDeviceRegistry`（`devices.randomSeed`）、带取消令牌的规范化 PTC/Staged/Shell Command 回调（`nanocell_session_{ptc,staged,cli}_*`）、返回 `AotLoadStats` JSON 的 `nanocell_runtime_register_wasip3_{file,bytes}`，以及在 `nanocell_ffi_capabilities_json` 中暴露权威 `runtimes` 与 `toolbox` 元数据。
  - 新增领域术语表 `GLOSSARY.md` 与架构决策记录 `docs/adr/0001`–`0005`。

- **开放第三方 WASI 0.3 工具包清单（`nanocell-toolbox.toml`）、函数式 SDK 插件组合（`use` / `toolbox()` / `office()` / `typst()`）与 `config.toml` CLI 启动**：
  - 在 `@nanocell/core`、`@nanocell/toolbox-office` 与 `@nanocell/toolbox-typst` 新增零依赖 TOML 解析器（`parseToml`）、声明式工具包加载器（`loadToolbox`、`loadToolboxManifest`、`resolveToolboxManifestPath`、`cell.loadToolbox()`）、函数式插件组合 API（`createNanocell({ use: [...] })`、`cell.use(...)`、`toolbox(source, opts?)`、`office(opts?)`、`typst(opts?)`、`NanocellPlugin`）及配置文件加载器（`resolveNanocellConfigPath`、`parseNanocellConfigToml`、`loadNanocellConfig`、`configToNanocellOptions`、`createNanocellFromConfig`）。
  - 第三方与官方 WASI 0.3 工具包可通过 `nanocell-toolbox.toml`（兼容 `.json`）声明 `[[components]]`、`sha256` 校验、命令/别名、`[presets]` 与 `ptc`/`capabilities` 元数据；Nanocell 仅直接加载 WASI 0.3 Component 二进制（绝不执行第三方宿主机 JS），默认执行 SHA-256 校验、防路径穿越与核心内置命令防覆盖保护，按 `Nanocell` 实例隔离动态注册的引擎，并坚持“安装不等于启用”（SDK 通过 `use` 显式组合，TOML 通过 `enabled = true` 显式开关）。
  - 为 `@nanocell/toolbox-office` 与 `@nanocell/toolbox-typst` 补充正式 `nanocell-toolbox.toml`（含真实 SHA-256 摘要及 `package.json` `"nanocell": { "toolbox": "./nanocell-toolbox.toml" }` 声明）。
  - `nanocell` CLI 新增 `-c`/`--config <path>` 与 `--no-config` 全局参数，按 `--config` > `NANOCELL_CONFIG` > `./nanocell.toml` > `$XDG_CONFIG_HOME/nanocell/config.toml`（默认 `~/.config/nanocell/config.toml`，同时兼容 `NANOCELL_CONFIG_DIR`/`NANOCELL_HOME`）优先级自动发现配置，并在 `NanocellOptions` 中新增 `env`、`use` 与 XDG 目录辅助函数（`getNanocellConfigDir`、`getNanocellDataDir`、`getNanocellStateDir`、`getNanocellCacheDir`）。

- **可选 WASI 0.3 Office 工具包（`@nanocell/toolbox-office`，9 个 CLI + WIT PTC 双导出组件）与独立排版包（`@nanocell/toolbox-typst`）**：
  - 新增纯 Rust `wasm32-wasip3` Office 与 PDF 工具包 `@nanocell/toolbox-office`（`wasi/office`），内置 9 个 CLI + 类型化 WIT PTC 双导出组件（`nanocell:office/{excel,docx,pptx,pdf,office,email,ical,chart,image}@0.1.0`），内嵌 `nanocell:wit-source` 文档注释、支持 `.zst`/`.bz2`/`.gz` 透明解压，并在 `registerOfficeToolbox()` / `office()` 上提供场景预设（`docs`、`data`、`comms`、`media`、`all`）：
    - `pdf.wasm`（查信息、提取、合并/拆分、`pdf watermark` 半透明旋转文字水印、`pdf stamp` 透明 PNG `/SMask` 与 JPEG 公章/签名叠加）、`docx.wasm`、`excel.wasm`（含 `xlsx merge --mode sheets|rows` 与 `xlsx split --by sheets | --by-col <col>`）、`pptx.wasm` 与 `office.wasm`（`office2md`/`office info` 支持 Office、HTML、RTF 与 ODT 自动魔数识别与 Markdown 转换）。
    - `email.wasm`（解析 `.eml` MIME/RFC 2047 与 Outlook `.msg` CFB、抽附件、生成 `.eml` 草稿）、`ical.wasm`（解析/生成 `.ics` 日程与冲突检测、`.vcf` 通讯录去重与转 CSV）、`chart.wasm`（从 CSV/JSON 生成 `bar`/`hbar`/`line`/`pie`/`donut`/`gantt` 矢量 SVG 图表）以及 `image.wasm`（`img` 查信息/缩放/裁切/旋转/格式转换并去除 EXIF、`img2pdf` 多图合 PDF 与 `qr` 二维码 SVG/PNG 生成）。
  - 新增独立可选排版包 `@nanocell/toolbox-typst`（`wasi/typst` -> `typst.wasm`，双导出 `typst` CLI 与 `nanocell:typst/typst@0.1.0` WIT PTC），基于纯 Rust Typst 0.15 生成出版级 PDF/SVG，内置基础字体并支持 `--font-path` 从 VFS 加载自定义中文字体。

- **内置编码清洗、SQL、补丁、高精度计算与多格式数据易用性全家桶（`iconv`、`dos2unix`/`unix2dos`、`sqlite3`、`patch`、`bc`、`jo`、`gron`、`yq`/`tomlq`/`xq`、`jq -i`）**：
  - 新增引擎原生 Rust 内建命令（`crates/nanocell-engine/src/builtins_{text_util,patch,sqlite}.rs`）：`iconv`（支持自动/显式 GBK/GB18030/UTF-16/Shift-JIS/Big5/UTF-8 编码转换）、`dos2unix` / `unix2dos`（CRLF 与 UTF-8 BOM 清洗）、`sqlite3`（直接复用内置 `rusqlite`，支持 VFS `.db` 持久化与 `:memory:`、`-json`/`-csv`/`-column`/`-markdown` 以及 `.import`/`.tables`/`.schema`）、`patch`（统一 diff 打补丁，支持 `-p`/`-R`/`-i`/`--dry-run`，并移出 `OS_SANDBOX_COMMAND_PATTERNS`）、`jo`（免引号地狱一行构造安全 JSON）以及 `gron`（JSON 扁平化配合 `rg`/`grep` 搜索及 `--ungron` 还原）。
  - 新增独立 WASI 0.3 组件 `bc.wasm`（`wasi/bc`，247 KiB），提供任意精度十进制计算与 `-l` 数学库。
  - 升级 `jaq.wasm`（`wasi/jaq`）为多命令组件（`jq`/`jaq`/`yq`/`tomlq`/`xq`），开放已链接的 `jaq-fmts` 全格式读写转换（`json`/`yaml`/`toml`/`xml`/`csv`/`tsv`/`cbor`，支持 `-p`/`--from`、`-o`/`--to`），并新增 `-i` / `--in-place` 原地修改文件支持。

- **内置 WASI 0.3 万用压缩工具链（`archive.wasm` 替换 `tar.wasm` 及宿主原生 `zip`/`gzip`）**：
  - 以纯 Rust WASI 0.3 多命令组件 `archive.wasm`（`wasi/archive`）替代 `@nanocell/toolbox` 原 `tar.wasm`（`wasi/tar`）及宿主内建 `zip`/`unzip`/`gzip`/`gunzip`/`zcat`，统一提供 `tar`（支持 `-j`/bzip2、`-J`/xz、`--zstd`、`-a` 及类 `bsdtar` 直接解 `.zip`/`.7z`）、`zip`/`unzip`（支持 `-P` AES-256 加密/解密、加密包无密码 `-l` 列目录及 `-O <charset>`）、`gzip`/`gunzip`/`zcat`、`7z`/`7za`（支持 AES-256 加密）、`zstd`/`unzstd`/`zstdcat`、`xz`/`unxz`/`xzcat`、`bzip2`/`bunzip2`/`bzcat`、`ouch`（魔数自动识别 `d`/`c`/`l`/`cat`）与 `unar`/`lsar`，内置 Windows 中文 GBK/GB18030/Shift-JIS/Big5 文件名乱码自动修复以及 Zip-Slip 与解压配额防护。
  - 从路由表 `OS_SANDBOX_COMMAND_PATTERNS` 移除 `bzip2` 与 `xz`，使其默认留在 Core Sandbox 原生执行。

- **引擎原生时间感知内建命令（`date`、`cal`、`dadd`、`ddiff`）与会话级时区透传**：
  - 基于纯 Rust `jiff`（内嵌完整 IANA 时区库并默认继承宿主机本地时区）新增 `crates/nanocell-engine/src/builtins_time.rs`：`date`（优先覆盖 `coreutils.wasm`，支持 `TZ=`/`--tz`、GNU `-d` 相对时间/时间戳/`excel:<serial>` 序列号、`-r <file>` 读取 VFS mtime 及 `--json` 结构化时间快照）、`cal`（`-1`/`-3`/`-y`/`-m`/`-w`/`--json`）、`dadd`（支持自然月对齐与 `+Nb` 工作日加减）及 `ddiff`（支持日历天数/工作日/周数差与 `--json`）。
  - 在 `SessionConfig`（`crates/nanocell-core`）与 `NanocellOptions`（`@nanocell/core`）新增可选 `timezone` 配置，自动向 Core Sandbox 执行环境注入默认 `TZ`（支持单次执行通过 `env.TZ` 覆写）。

- **WASI 0.3 WIT 反射与原生 PTC 工具桥接（`crates/nanocell-engine`、`crates/nanocell-core`、`.agents/skills/ptc-wit`）**：
  - 新增 `nanocell_engine::wit_ptc`（`WitPtcComponent`、`load_wit_ptc_{file,bytes}`、`invoke_wit_ptc`），可直接从双导出 `.wasm` 组件反射 WIT 接口、参数/记录/变体类型、内嵌 WIT 文档注释，并原生支持零装箱 `stream<u8>` / `stream<string>` 载荷。
  - 新增 `nanocell_core::ptc::wit_bridge`（`WitPtcRegistry`、`WitPtcRegisterOptions`、`wit_func_spec_to_ptc_spec`）与 `NanocellSession::{register_wasip3_ptc_file, register_wasip3_ptc_bytes, unregister_wasip3_ptc_component, unregister_wasip3_ptc_namespace}`，将 WASI 0.3 组件的 WIT 导出函数原生暴露为 QuickJS / Monty 的 `ptc.*` 工具，自动生成 `~/nanocell/tools/*.{d.ts,pyi}` 存根、记录调用热度与 `SessionAuditEvent::PtcCall` 审计事件，并严格执行每次执行级 `PolicyVfs` / `NetworkPolicy` 策略。
  - 新增 `ptc-wit` 编写指南技能（`.agents/skills/ptc-wit/SKILL.md`），规范 WIT 契约设计与 CLI + PTC 双导出组件开发流程。

- **Bash 直连进程内解释器桥接（Rust 原生 `BinarySpec::NativeCommand`）与退役 `monty.wasm`**：
  - `nanocell-engine` 新增一等 `BinarySpec::NativeCommand` 与每次执行级 `ExecOptions::native_commands` 覆写/屏蔽机制（完整集成 `which`、`env`、`xargs`、shebang、子 Shell，并透传截止时间 `deadline`、流式 `BytePipe`、作用域 `PolicyVfs`、`NetworkPolicy` 与 `NetworkBlockTracker`）。
  - `nanocell-core` 新增 `shell_bridge`（`register_l1_shell_interpreters` / `build_l1_native_command_overrides`），将 Bash 中的 `python3`/`python` 与 `node`/`qjs`/`js`/`ts`/`tsx` 直接在 Rust 进程内桥接至 Monty 与 QuickJS（零 Wasm 实例化、零 N-API 往返），支持流式管道、首行 `#!` shebang 剥离、常用 Node/TS 标志（`--experimental-strip-types`、`--no-warnings`、`--input-type=...`、`-`）、`AbortOnDrop` 硬超时中断、原子 VFS 回滚、`NetworkPolicy` 管控及会话级 PTC 工具调用。
  - 在 Node.js SDK、纯 Rust SDK 与 C-ABI FFI 三端保持 `cell.registerTool()` 覆写优先与 `registerShellInterpreters: false` 屏蔽语义完全一致。
  - 退役 `monty.wasm`（-6.53 MiB 原始体积 / -2.35 MiB gzip）与 `packages/runtime-monty/rust/`，Shell 中的 `python3`/`python` 统一走上述进程内 Rust Monty 桥接。

- **进程内网络请求支持（QuickJS + Monty，统一受 `NetworkPolicy` 管控）**：
  - 新增共享 Rust HTTP/HTTPS 客户端（`crates/nanocell-engine/src/http_client.rs`），基于 `send_request_with_policy_tracked` 复用 DNS pinning、IPv6 SSRF 防护、域名/CIDR 白黑名单、HTTP 代理、重定向逐跳策略校验与跨源敏感头清理/方法降级、有界 `gzip`/`deflate` 解压、超时/取消联动与拦截诊断。
  - **QuickJS（JS/TS）**：内置 `fetch`、`Headers`、`Request`、`Response`、`URL`、`URLSearchParams`、`AbortController`/`AbortSignal`、`TextEncoder`/`TextDecoder`、`btoa`/`atob` 与 `axios`（同时支持 ESM `import` 与全局访问，含 `axios.create`、拦截器、`params`、`auth`、`timeout`、`responseType`、`validateStatus`、`AxiosError` 与 `isAxiosError`）。
  - **Monty（Python 3）**：内置 `requests`（`get`/`post`/`put`/`patch`/`delete`/`head`/`options`/`request`、`Session`、cookie、Basic Auth、multipart、JSON、`raise_for_status`）、`urllib3`（`PoolManager`、`HTTPConnectionPool`、`HTTPSConnectionPool`、`HTTPResponse`、`HTTPHeaderDict`）与标准库 `urllib`（`urllib.request`、`urllib.parse`、`urllib.error`），统一存放于 `/usr/lib/nanocell/py`。
  - 在 `NanocellSession`、`@nanocell/native` 与 `@nanocell/core` 全链路透传 `allowNetwork` / `networkPolicy` 并上报 `networkBlockedCount` / `networkBlockedTargets`。

- **统一只读 VFS 标准库层（`/usr/lib/nanocell`）、模块加载器与 P0 常用库**：
  - 新增构建期自动收集的只读虚拟标准库挂载 `/usr/lib/nanocell`（`crates/nanocell-core/stdlib/{py,js}`），默认自动挂载至 `MountVfs`（不污染 SQLite 快照与 `diff`，且在 `PolicyVfs` 下自动放行 `ro`），并支持外部只读标准库目录扩展挂载（`createNanocell({ stdlib: { jsDir, pyDir, extraDirs } })`、`cell.mountStdlib()`、`SessionConfig.{extra_js_stdlib_dir, extra_py_stdlib_dir}`、`NanocellSession::mount_external_stdlib()` 及 `NODE_PATH` / `PYTHONPATH`）。
  - **QuickJS（JS/TS）**：接入基于 VFS 的原生 ESM `Resolver`/`Loader`（支持静态 `import`、动态 `import()`、`import.meta.url`、`.ts`/`.mts`/`.tsx`/`.js`/`.mjs`/`.cjs`/`.json`、`node_modules` 与 `package.json` `exports`/`module`/`main`、顶层 `import` + `return` 混写以及单行分号分隔导入）与同步 CommonJS `require()`（`require.resolve`、`require.cache`、循环依赖与 ESM ↔ CJS 双向互操作），严格遵循 `PolicyVfs`，未支持的 Node 原生模块（如 `node:os`、`node:crypto`）继续自动回退至 OS Sandbox。
  - **QuickJS 全局对象与 P0 库**：补齐沙箱化 `process`、`Buffer`、timers（`setTimeout`/`setInterval`/`setImmediate`/`queueMicrotask`，支持 `.ref()`/`.unref()`）、内置 VFS 模块（`node:fs`、`node:fs/promises`、`node:path`、`node:url`、`node:buffer`、`node:process`、`node:timers`、`node:timers/promises`、`node:events`、`node:util`、`node:querystring`、`node:assert`、`node:assert/strict`）以及 vendor 内建库（`zod`、`dayjs`、`yaml`/`js-yaml`、`toml`/`smol-toml`、`papaparse`、`uuid`、对接 Rust `getrandom` 的 `nanoid`、`csv`/`csv-parse/sync`/`csv-stringify/sync`、`dotenv`）。
  - **Monty（Python 3）**：统一走 VFS 按 `cwd` → `PYTHONPATH` → `/usr/lib/nanocell/ext/py` → `/usr/lib/nanocell/py` 解析模块，新增基于 Rust `serde_yaml_ng` 的原生 `yaml` 桥接（`crates/nanocell-core/src/py_yaml.rs`），并补齐 `toml`、`dotenv`、`uuid`、`dateutil.parser`、`difflib`、`textwrap`、`shlex`、`pprint`、`configparser`、`heapq`、`io`、`operator`、`string`。

- **PTC 分层命名空间、多格式解析器、渐进式披露与宿主全量展开模式**：
  - 支持三类工具来源：初始预注册（`preset` 命名空间，不参与调用计数）、MCP Server（以 server 名作为命名空间）及动态注册工具（支持显式 namespace 或归入 `default`）。
  - 内置多格式 JSON 工具解析器（`parse_ptc_tools_json` / `cell.ptc.registerJson()` / `cell.ptc.registerMcpServer()`），兼容 MCP（`inputSchema`/`outputSchema`）、OpenAI function tools（`function.parameters`）、Anthropic tools（`input_schema`）及原生 `PtcToolSpec`，并保留 JSON Schema 参数顺序（`serde_json/preserve_order`）。
  - 在 QuickJS 与 Monty 中提供 `ptc` 模块（`ptc.all()`、`ptc.list(ns)`、`ptc.<ns>.<tool>(...)`），支持 Python 位置参数 / 关键字参数 / 单字典参数绑定与 `__doc__` 自省。
  - 实现基于「近期指数衰减 + 历史总频次」的 `PtcUsageTracker`：总工具数 `<= 50` 时 `ptc.all()` 全量展开；`> 50` 时展开全部 `preset`（计入 50 上限）并按热度展开最常用动态/MCP 命名空间（单模块最多 5 个，0 次调用仅展示说明与存根路径）。
  - 补齐宿主侧无截断全量接口：`cell.ptc.all(language?, full?)` / `cell.ptc.all({ language, full })`、`cell.ptc.list(namespace, language?)`、`PtcToolBus.renderAll(..., full)`、`NativePtcRegistry.renderAll(..., full)` 以及 Rust `NanocellSession::ptc_all(language, full)` / `ptc_list(namespace, language)`；沙箱内 `ptc.all()` 继续严格保持渐进式披露。
  - `Nanocell` 新增 `cell.ptc`、`cell.homeDir`、`cell.ptcToolsDir` 与 `createNanocell({ homeDir, ptcTools })`，自动只读挂载 `<homeDir>/nanocell/tools` 并排除在快照 diff 之外。

- **统一 WASI 0.3（`wasip3`）CLI 组件动态注册**：
  - 新增 `register_wasip3_file` / `register_wasip3_bytes`（TS：`registerWasip3File` / `registerWasip3Bytes`；C-ABI FFI：`nanocell_runtime_register_wasip3_file` / `nanocell_runtime_register_wasip3_bytes`；Rust/N-API 底层保留 `register_wasm_*` 别名）。
  - 统一改用 `http_child_linker` 使任意第三方导出 `wasi:cli/run` 的 WASI 0.3 组件均可按需使用受 `NetworkPolicy` 管控的 `wasi:http/client`，支持多命令 `aliases` 并对误传 core Wasm 模块给出清晰错误提示。

- **Core Sandbox WASI 0.3 工具链与引擎增强**：
  - 支持直接执行带 `#!` shebang 的脚本（如 `./script.sh`、`#!/usr/bin/env bash`）。
  - 新增 `wget`（`nanocell-curl` 的 `wget-wasi` 前端，支持 `--create-dirs` / `-P`）、`xh` / `http` / `https`（`crates/nanocell-xh`），扩展只读 `git.wasm` 子命令（`grep`、`show-ref`、`for-each-ref`、`symbolic-ref`、`describe`、`shortlog`、`diff-tree`、`merge-base`），并支持按组件名开关内置 `.wasm`（`disabledWasm` / `configureSharedNativeEngine`）。
  - 新增引擎原生 Rust 内建命令 `pwd`、`readlink`、`realpath`（支持 `-f`/`-e`/`-m`/`-s`/`-L`/`-P`/`--relative-to`/`--relative-base`）与 `grep`。

- **性能优化：QuickJS 标准库字节码缓存与 AOT 校验快路径**：
  - `nanocell-core` 对不可变内置 `/usr/lib/nanocell/js/*` ESM 标准库启用进程级 `Module::write` / `Module::load`（`JS_READ_OBJ_ROM_DATA` 零拷贝）字节码缓存并跳过重复的 Oxc 语法探测，同时严格保留 `PolicyVfs` 与外部扩展覆盖校验。
  - `nanocell-engine` `AotCache`（默认位于 `$XDG_CACHE_HOME/nanocell/aot`，即 `~/.cache/nanocell/aot`，校验非符号链接、当前 UID 归属与 `0700` 权限，支持 `NANOCELL_CACHE_DIR` / `aotCacheDir` 覆写）新增侧车元数据索引（`idx-*.meta`）快路径，命中时仅需 1 次 `stat` 即可反序列化 `.cwasm`，避免每次冷启动全量计算 `.wasm` SHA-256。

- **原生 OS 沙箱后端**：
  - 新增 `os: { backend: 'native' | 'auto' | 'wasm-os' }`（CLI 支持 `--os-backend`），由 `NativeOsSandboxRuntime` 提供 macOS Seatbelt `sandbox-exec` / Linux `bwrap` 原生 OS 沙箱运行时。

- **DSH 插件（`@nanocell/dsh-nanocell`）升级**：
  - `NanocellPtcRuntime` 直接将 DSH binding 注册至 `PtcToolBus` 分层命名空间、挂载只读 `~/nanocell/tools/<namespace>.d.ts` 存根、跨轮持久化会话调用计数（新增 `PtcToolBus.restoreUsage()`），并在完全兼容原有 DSH `globalThis.<ns>.<fn>` / `errorClass` / `inspect()` / `Image` 协议的同时支持 `import ptc from 'ptc'`、`ptc.all()`、`ptc.list(ns)` 与内置 `fetch`/`axios`。
  - 新增 `allowNetwork` 配置项（默认 `true`），默认只读挂载 `~/.agents`、`~/.dsh/skills` 与 `~/.dsh/preset-skills`，并带来 WASM 热重载与访问控制面板改进。

- **中英双语更新日志与 Release 自动化**：
  - 建立中英双语更新日志（`CHANGELOG.md` + `CHANGELOG_CN.md`），新增 `scripts/extract-changelog.mjs` 与 `pnpm verify:changelog`，Release 工作流自动校验并提取双语日志作为 GitHub Release 正文；`scripts/set-version.mjs` 支持在升版时自动将 `[Unreleased]` 升格为带日期的版本段落。

### Changed

- **明确 `nanocell-engine` 与 `nanocell-core` 的 Rust 架构边界**：
  - `nanocell-engine` 收敛为 WASI 0.3 / Wasmtime 能力注册与宿主拦截层；`nanocell-core` 新增 `CoreExecutor` 统一编排 Bash、QuickJS 与 Monty 执行（QuickJS/Monty 升级检测迁回 `nanocell_core::escalation`）。
  - `nanocell-napi` `NativeEngine` 直接托管 `CoreExecutor`（新增 `NativeEngine.execJs` / `execPy`，并在 `execBash` 中向 Bash 内嵌解释器透传会话级 `NativePtcRegistry` 与 `ptcHandler`）；TS 侧 `Nanocell.execJs` / `execPy` 直接走统一引擎，`QuickJsRuntime` / `MontyRuntime` 收敛为薄兼容封装。

- **虚拟层挂载、PTC 注册表、结构化升级信号与命令分发全面下沉 Rust**：
  - 虚拟目录挂载、`/usr/bin` 生成与策略自动放行下沉 Rust（`MountVfs::virtual_mount_points()`、`nanocell_core::virtual_bin`、`NativeVfs.{mountBuiltinStdlib, syncPtcTools, syncPtcRegistry, syncVirtualBinFromEngine}` 及 `NativeVfs::with_policy` 自动注入 `ro` 规则），消除启动时 Rust→JS→Rust 重复拷贝，并让 `cell.fs`、Core Sandbox 与 OS Sandbox 共享同一 Rust `PolicyVfs`。
  - `nanocell-napi` 新增 `NativePtcRegistry`，`PtcToolBus` 将存储、命名空间解析、用量衰减追踪与存根渲染委托给 Rust（消除每次执行跨 N-API 的 JSON 序列化）；`@nanocell/wasi-host` 的 `parsePtcToolsInput` 改为委托 Rust `parsePtcToolsJson`。
  - 新增结构化 `EscalationHint`（`command-not-found` / `interpreter-unsupported` / `tool-unsupported` / `quickjs-unsupported` / `monty-unsupported`），并将位置参数（`ExecOptions::args` / `SessionExecRequest.args`）、内联 `#!` shebang 包装与 `getToolboxMetadata()` 工具箱元信息统一收归 Rust。
  - 标准 `/dev/*` 设备与 WASI errno 映射统一归口 Rust，移除 TS 侧重复标准设备实现。

- **原生 `grep` 内建、`lexopt` 参数解析统一与 WASI 工具箱重编**：
  - `grep` 迁为引擎原生 Rust 内建命令（`crates/nanocell-engine/src/builtins_grep.rs`，零 Wasm 实例化开销，原生支持 POSIX BRE/ERE/`-F`、`-i`/`-v`/`-w`/`-x`/`-o`/`-n`/`-b`/`-c`/`-l`/`-L`/`-q`/`-m`/`-A`/`-B`/`-C`/`-e`/`-f`/`-r`/`-R`/`--include`/`--exclude`/`--exclude-dir` 与精确 `0/1/2` 退出码），替换原 900+ 行 `rg` 参数转译适配器 `grep_adapter.rs`。
  - `scripts/build-upstream-toolbox-wasm.mjs` 为 `rg.wasm` 的 `grep-cli::is_readable_stdin()` 补丁接入 `NANOCELL_STDIN_READABLE=1`，让上游 `ripgrep` 在管道、here-string、重定向与目录扫描场景下原生解析参数。
  - 引擎全部原生内建命令（`column`、`stat`、`mktemp`、`nl`、`wc`、`pwd`、`readlink`、`realpath`、`du`、`df`、`tree`、`file`、`xxd`、`grep`、`chmod`、`rev`、`xargs`、`env`、`which` 等）统一改用 `lexopt` 解析参数，并移除旧补丁壳 `SortWrapper`。

- **代码库模块化拆分与跨包去重**：
  - 拆分 TS 与 Rust 多个大型单文件模块：`packages/core/src/nanocell.ts` → `nanocell/{types,vfs-storage,fs-facade,ptc-facade,mount-approval,virtual-layers,exec-orchestrator,nanocell}.ts`、`packages/core/src/cli.ts` → `cli/{args,helpers,exec,mount,pull,swap}.ts`、`packages/wasi-host/src/ptc-bus.ts` → `ptc/{types,parser,bus,index}.ts`，以及 `crates/nanocell-core/src/{ptc,monty,quickjs}` 拆为目录子模块。
  - 抽取 `packages/native/src/in-process-bridge.ts`、`packages/core/src/os-sandbox/subprocess-runner.ts` 与 `packages/core/src/shared-exports.ts`，消除跨包重复实现。
  - 系统性精简 `.wasm` 相关 Rust crate（两轮累计净减少约 8,240 行源码，性能持平或更强、产物更小）：
    - `crates/nanocell-engine`：将 `bc` 拆为独立 `wasi/bc`（`bc.wasm`，247 KiB），将 `zip`/`unzip`/`gzip`/`gunzip`/`zcat` 并入 `wasi/archive`（`archive.wasm`），宿主二进制彻底卸载 `zip` 与 `bigdecimal` 依赖；统一 `BuiltinErr`/`Result`、`BuiltinIo`、`define_native_builtins!`、`normalize_cli_args` 与 VFS 遍历/路径/编码共享辅助；用 `wasmtime_wasi_http::io::TokioIo` 替换 `HyperTokioIo`（删 2 处 `unsafe`）、`url::Url` 替手写重定向解析、`wasmparser` 替手写 custom section 解析、`jiff` 原生 `%N` 与 `O(1)` 工作日算法、`memchr` 加速 `grep`；收拢 `fs_p3.rs` 流适配器与目标路由，统一 `BrushState`/`ChildState` 构建（顺带修复 `run_shell_builtin` 漏设 `single_root_preopen`）。
    - `crates/nanocell-curl` 与 `crates/nanocell-xh`：`wget` CLI 迁至 `lexopt` 并直接内嵌 `options::Config`；`options.rs` 与 `xh` 宏驱动 `lexopt`；宿主专用 `transport.rs` 改用零依赖 `httparse`（对 `.wasm` 零字节增量）；用 `httpdate` 替代 `time` 解析特性并移除未用的 `mime`/`serde_json`；统一流式 HTTP 头、单趟 URL glob、`cli_main` 入口与共享 multipart/Basic auth；去除 `wasi_transport.rs` 请求体拷贝与多余 `HashSet`；优化 `xh` 参数切分（`O(n)`）与原地 JSON 键排序。
    - `wasi/*` Guest 组件：`wasi/git`（总计精简 41.7%）切换为原生 `gix-diff`（`diff_tree_to_tree`）、`gix-status`（stat-cache）、`rev_parse`/`prefix`/`branch_remote_tracking_ref_name`/`commit.message()`、`RegexSet`、22 子命令 `lexopt` 与惰性 `for-each-ref`；`wasi/archive` 统一 entry visitor、流式 `.tar.*`、吸收 `zip`/`unzip`/`gzip`/`gunzip`/`zcat` 并消除双份 `lzma-rust2`/`miniz_oxide` 编解码器；`wasi/find` 用轻量 `wildmatch` 替换 `globset`（`find.wasm` 530 KiB → 122 KiB）；`wasi/jaq` 收拢单态化与 `ExecCtx`；`wasi/office` 引入声明式 `parse_cli!`、复用 `lopdf 0.48` 内置 API / `mail-builder` / `calcard` / `png` 与 OOXML/WIT 公共层并拆分 `html` 特性解耦 `email`；统一各 guest crate 的 release 体积配置。

- **零非测试 `.unwrap()` 门禁与边界加固**：
  - 全面消除工作区全部第一方 Rust crate（`nanocell-vfs`、`nanocell-engine`、`nanocell-core`、`nanocell-ffi`、`nanocell-napi`、`nanocell-curl`、`nanocell-xh`）与 `wasi/git` 中的非测试 `.unwrap()` 调用，统一改用类型化错误传播（`lock_vfs`、`node`/`node_mut`）与中毒恢复锁辅助（`lock_or_recover` / `read_or_recover` / `write_or_recover`），并在 `.github/workflows/ci.yml` 新增 `cargo clippy --workspace --lib --bins --no-deps -- -A clippy::all -D clippy::unwrap_used` 强制门禁。
  - 加固 SDK/CLI/N-API 边界校验：`@nanocell/native` 正式声明 `@nanocell/toolbox` 依赖并直接解析 `WASM_DIR`，N-API VFS 锁去重复用 `SharedVfsHandle`，修复纯流式 Bash（`captureOutput: false`）保留 `escalationHint`、`parse_inline_shebang` 正确处理 `#!/usr/bin/env os` 与 `#!/usr/bin/core`、`#!os`/`#!core` 词边界、CLI 参数校验（未知参数、`--cwd`/`--timeout`/`--mem`、`runtime`/`os.backend`）、`-f` `.tsx` 推断、显式 `--runtime` 优先级及 `ts`/`js`/`py` 的 JSPI 引导。
  - 新增零 pnpm N-API 冒烟脚本 `scripts/test-napi-smoke.mjs`。

### Fixed

- **WASI 0.3 `get-initial-cwd` 全链路适配与标准 POSIX 环境（`/tmp` tmpfs）**：
  - 贯通 WASI 0.3 `wasi:cli/environment.get-initial-cwd`（`crates/nanocell-engine/src/registry.rs`、`fs_p3.rs`、共享零依赖 crate `crates/nanocell-wasi-init-cwd` 与全部工具箱组件），统一使用单一 `/` 根 preopen，根治非根目录 `cwd` 下混用相对/绝对路径（如 `ls / .`、`cp work/foo.txt /work/out.txt`、`diff work/foo.txt /work/foo.txt`）的碰撞问题。
  - 默认自动将 `/tmp` 挂载为独立内存 `MemoryVfs`（`MountVfs::mount_tmpfs` / `NativeVfs::mountTmpfs`，配默认 `TMPDIR=/tmp`，不落盘 SQLite、不污染 `diff()`、支持 `atomic` 回滚，且遵循 `PolicyVfs` `defaultAccess: 'deny'` 隔离）。
  - 在派生子进程与解析相对 `#!` 时将逻辑 `cwd` 规范化为物理路径（保留逻辑 `$PWD`），并将 `spawn`、`env`、`xargs` 重复分发统一收敛为 `dispatch_binary_spec`。

- **`coreutils.wasm` Fluent 本地化消息修复**：
  - 修复 `scripts/build-upstream-toolbox-wasm.mjs` 复制 `uucore` 后找不到 `uu_*-<ver>/locales/en-US.ftl` 导致 `coreutils.wasm` 输出裸 Fluent key（如 `sort-error-disorder`）的问题，并固定 `LANG=C` 重编 `coreutils.wasm`。

- **QuickJS 升级检测与 `.tsx` 入口解析修复**：
  - `crates/nanocell-core/src/escalation.rs` 仅按错误消息行匹配缺失 Node 全局的 `ReferenceError`（避免堆栈文件名含 `process.js` 误触发 OS Sandbox 升级），扫描全部 `Cannot find module` 出现位置，不再把普通 ESM `SyntaxError` 误判为 `quickjs-unsupported`，并在 `prepare_entry_source` 中补齐 `.tsx` 的 `SourceType::tsx()` 解析支持。

- **内联 `#!` Shebang 包装脚本 `stdin` 与 `/tmp` 修复**：
  - 修复 `crates/nanocell-engine/src/engine.rs` `wrap_shebang_script` 中辅助命令（`mkdir`/`mktemp`/`chmod`/`rm`）未重定向 `</dev/null` 导致吞掉调用方管道 `stdin`，以及 `cwd != "/"` 时误建 `$PWD/tmp` 的问题。

- **Python `bytearray` 补丁与 QuickJS `node:util` 补齐**：
  - 补齐 Python（Monty）缺失的内置 `bytearray`（`crates/nanocell-core/stdlib/py/bytearray.py`，基于 `ruff_python_parser` + `ruff_python_ast` 按需注入，避免误伤注释/字符串与多字节 docstring），同步修复 `urllib.parse.unquote` / `unquote_plus` 的 `NameError`。
  - 补齐 QuickJS 内置 `node:util` 缺失的 `isDeepStrictEqual` 导出。

- **WASI 0.3 `PolicyVfs` `HOME` Preopen 回退修复**：
  - 修复 `crates/nanocell-engine/src/fs_p3.rs` 与 TS `wasi-host` 在 `PolicyVfs` `defaultAccess: 'deny'` 下未将 `HOME` 加入 preopen 回退根目录，导致 WASI 子进程访问 `~/nanocell/tools` 返回 `ENOENT` 的问题。

- **`wget -P` 目录创建与 `nanocell-xh` 测试编译修复**：
  - 修复 `nanocell-curl` 忽略 `--create-dirs` 导致 `wget -P <nonexistent-dir>` 写入失败的问题，并重编 `wget.wasm`。
  - 修复 `crates/nanocell-xh` 缺少 `serde` 工作区依赖与 `Fail` 缺少 `#[derive(Debug)]` 导致的测试编译错误。
