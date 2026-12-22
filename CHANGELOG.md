# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### BREAKINGCHANGE:

- **BREAKINGCHANGE: 全仓库统一迁移至两层沙箱架构命名（`Core Sandbox` / `OS Sandbox`），彻底移除历史 `L1` / `L2` / `L3` 与 `tier` 标识**：
  - **两层架构语义**：原进程内 JS/TS（QuickJS-NG + Oxc）、Python 3（Monty）与 Wasmtime WASI 0.3 Shell/工具箱（Brush + 14 个纯 Rust 工具组件）统一为 **Core Sandbox (`core`)**；原可选外层 Linux/宿主机 OS 沙箱统一为 **OS Sandbox (`os`)**（见 `GLOSSARY.md` 与 `docs/adr/0004-core-os-sandbox-model-and-ffi-v3.md`）。
  - **TypeScript SDK (`@nanocell/core`) 迁移**：
    - `createNanocell({ l3 })` → `createNanocell({ os })`；`cell.l3Available` → `cell.osAvailable`；`cell.l3Booted` → `cell.osBooted`；`cell.getL3()` → `cell.getOsSandbox()`；`cell.l1` / `cell.l2` 惰性访问器 → `cell.js` / `cell.bash`。
    - `cell.exec(code, { tier, fallbackToL3 })` → `cell.exec(code, { runtime, fallbackToOs })`（`runtime` 取值 `'auto' | 'ts' | 'js' | 'py' | 'bash' | 'os'`）；返回值 `res.tier` → `res.runtime`。
    - 路由与加载器导出：`selectShellTier` → `selectShellRuntime`，`L3UnavailableError` → `OsSandboxUnavailableError`，`loadL3Runtime` / `resolveL3Backend` / `isL3PackageAvailable` / `isL3RuntimeInstance` → `loadOsSandboxRuntime` / `resolveOsSandboxBackend` / `isOsSandboxPackageAvailable` / `isOsSandboxRuntimeInstance`，`OsSandboxRuntime`（原原生驱动类）重命名为 `NativeOsSandboxRuntime`（对应选项类型 `NativeOsSandboxRuntimeOptions`）；内联路由指令 `#!l2` / `#!l3` → `#!core` / `#!os`。
    - 虚拟 `/usr/bin/<cmd>` 存根头注释由 `# tier: l1|l2|l3` 更新为 `# runtime: core` / `# runtime: os` / `# runtime: core, os`；只读 `git.wasm` 升级前缀更新为 `nanocell-git: unsupported in read-only mode (requires OS Sandbox):`。
  - **CLI (`nanocell`) 与环境变量迁移**：
    - `--tier <auto|l1|py|l2|l3>` → `--runtime <auto|ts|js|py|bash|os>`；`--no-l3` → `--no-os`；`--l3-backend` → `--os-backend`。
    - `NANOCELL_NO_L3` → `NANOCELL_NO_OS`；`NANOCELL_L3_DISTRO` → `NANOCELL_OS_DISTRO`；`@nanocell/runtime-wasm-os` 持久化目录前缀 `~/.cache/nanocell/l3/` 迁至 `~/.cache/nanocell/os/`。
  - **Rust / N-API 导出迁移**：`nanocell_core::ExecTier`（含 `L3`）→ `ExecRuntime`（仅 `Auto | Ts | Js | Py | Bash`）；`nanocell_engine::L2_NATIVE_BUILTIN_COMMANDS` / `L2_WASM_TOOLBOX_COMMANDS` → `NATIVE_BUILTIN_COMMANDS` / `WASM_TOOLBOX_COMMANDS`；`@nanocell/native` 的 `getL2ToolboxMetadata()` → `getToolboxMetadata()`。
- **BREAKINGCHANGE: `crates/nanocell-ffi` C-ABI 升级至 v3（`NANOCELL_FFI_ABI_VERSION = 3`，66 个导出函数签名不变，详见 `docs/ffi-abi-v3.md`）**：
  - `nanocell_ffi_abi_version()` 返回值由 `2` 升级为 `3`。
  - `nanocell_ffi_capabilities_json()` 移除 `"l3Available"` 字段，将 `"tiers"` 重命名为 `"runtimes"`（`["ts", "js", "py", "bash"]`）。
  - `SessionExecRequest`、`NanocellExecOutput.meta_json` 与 `SessionAuditEvent`（`exec.*`、`network.blocked`）中 `"tier"` 字段统一重命名为 `"runtime"`；`SessionExecRequest.runtime` 仅接受 `"auto" | "ts" | "js" | "py" | "bash"`，传入非法值（如旧 `"l3"`）返回 `NANOCELL_ERR_INVALID_ARG`。
  - 发布压缩包 `nanocell-ffi-<ver>-<platform>.{tar.gz,zip}` 现内置 `include/nanocell_ffi.h` 与中英双语 `docs/ffi-abi-v3{,.zh-CN}.md`，GitHub Release 顶层同时附带独立的 `nanocell_ffi.h`。
- **BREAKINGCHANGE: 单一主线发布构建与 Release 产物矩阵收敛（退役双轨 `release-min`、`-min` 与 `@nanocell/lite-core` / `@nanocell/native-min-*`，详见 `docs/adr/0005-single-profile-release-architecture.md`）**：
  - `[profile.release]` 统一升级为 `opt-level = 3` + Fat LTO（`lto = true`）+ `codegen-units = 1` + `strip = "symbols"`（保留 `panic = "unwind"` 以确保 FFI `catch_unwind` 安全），移除 `[profile.release-min]`、`--minify` 与 `scripts/build-npm-lite.mjs`；全部 14 个 `.wasm` 组件在提交前统一经 `wasm-opt -Os` 优化并直接复用。
  - GitHub Release 产物收敛为精确 10 文件（4 平台 FFI 归档 + Windows `.pdb` 符号包 + 独立 `nanocell_ffi.h` + 3 个平台无关 `nanocell-toolbox-<ver>` 文件 + `SHA256SUMS.txt`，不再上传裸 `.node` 文件）；npm 每次发布锁定全量 13 个非私有 workspace 包；`.github/workflows/l2-toolbox.yml` 升级为 `.github/workflows/toolbox.yml`（补全 8 个仓库内组件含 `wget`/`xh` 及可选上游重建，不再创建独立 GitHub Release）。

- **BREAKINGCHANGE: 合并退役独立的 `@nanocell/runtime-quickjs`、`@nanocell/runtime-monty` 与 `@nanocell/runtime-brush` 包，拆出纯资产基础工具包 `@nanocell/toolbox`**：
  - `QuickJsRuntime`、`MontyRuntime` 与 `BrushRuntime` 已直接合入 `@nanocell/core`（保留完全相同的类与类型导出），`getToolboxMetadata()` 移入 `@nanocell/native` 并由 `@nanocell/core` 统一重导出；直接从旧三个子包导入的调用方请改为从 `@nanocell/core` 导入。
  - 原 `packages/runtime-brush/wasm/*.wasm` 基础 WASI 0.3 工具资产迁入零依赖纯资产包 `@nanocell/toolbox`（`packages/toolbox/wasm/`，便于后续按场景组合扩展其它 WASI 工具集）；6 个独立 WASI 0.3 Rust guest crate（`brush`、`find`、`git`、`jaq`、`strings`、`tar`）迁至顶层 `wasi/` 目录。
  - 仅保留可选 OS Sandbox peer 依赖包 `@nanocell/runtime-wasm-os`（Node.js 24+ `unkernel`）。

- **BREAKINGCHANGE: QuickJS / Monty 彻底解耦 `HostCommandBus`，移除全局 `tools` 绑定**：
  - `cell.registerTool()` 注册的 Shell/CLI 命令仅在 Bash / OS Sandbox（`HostCommandBus`）中可见，不再暴露到 QuickJS / Monty 的全局 `tools` 对象。
  - LLM 结构化工具统一迁移至独立的 `PtcToolBus`（`cell.ptc.*`、`createNanocell({ ptcTools })`），在 QuickJS / Monty 中通过 `import ptc` / `import * as ptc from 'ptc'` 或全局 `ptc` 访问（`ptc.<namespace>.<tool>(...)`，预注册/默认命名空间及无歧义工具兼容扁平 `ptc.<tool>(...)` 与 `ptc.call(...)`）。
  - PTC 工具调用审计事件类型变更为 `kind: 'ptc.call'`（原先混用 `kind: 'tool.call'`；`tool.call` 现仅记录 Shell CLI 工具调用）。
  - Rust `nanocell-core` 移除 `build_bash_ptc_bridge` 导出（Bash 不再桥接 PTC 工具）。
- **BREAKINGCHANGE: 移除 `@nanocell/core` 的 `cell.execBash()` / `tx.execBash()`**：
  - 请统一迁移为 `cell.exec(script, { runtime: 'bash' })`（或使用默认自动路由 `cell.exec(script)`）。
- **BREAKINGCHANGE: PTC 虚拟类型存根目录结构与 `ptc.list()` / `ptc.all()` 行为调整**：
  - `<homeDir>/nanocell/tools`（默认 `/root/nanocell/tools`，可通过 `homeDir` 配置）下不再为每个工具生成单独的 `<tool>.pyi` / `<tool>.d.ts`，改为按 namespace 聚合生成：`index.d.ts`、`__init__.pyi`、`<namespace>.d.ts`、`<namespace>.pyi`。
  - `ptc.list(namespace)` 改为按命名空间返回该 namespace 的完整 `.pyi` / `.d.ts` 定义；跨命名空间总览请使用 `ptc.all()`（总工具数 `<= 50` 时展开全部 namespace，超过 50 时自动启用渐进式披露策略）。
- **BREAKINGCHANGE: 退役遗留纯 JS WASI 0.3 / JCO 宿主与 `Nanocell` `useNative: false` 双路径，移除历史兼容别名**：
  - `@nanocell/wasi-host` 退役遗留纯 JS WASI 0.3 / JCO 宿主（移除 `HandleTable`、`ManagedDescriptor`、`HostProcessTable`、`WasiBinaryRegistry`、`WasmModuleLoader`、`WasiHost.runCliComponent`、`streams`、`clocks`、`createPipeDeviceSpec`、`worker-runner`、`registerDefaultDevices`、`createDefaultDeviceRegistry`、`WasiFsError` / `WasiErrorTag` / `VFS_TO_WASI_ERROR` / `HostExitSignal`，同步移除 `@bytecodealliance/preview3-shim` 依赖），`WasiHost` 收敛为轻量能力上下文容器，`VirtualDeviceRegistry` 仅承载自定义 `/dev/...` 设备（标准 `/dev/*` 统一由 Rust `NativeDeviceRegistry` 提供）；`BrushRuntime.execIsolated` 改用独立的 `BrushIsolatedExecOptions`。
  - `@nanocell/core` 移除 `createNanocell({ useNative: false })` 双路径、`shell-shims`（`createQuickJsShellHandler` / `createMontyShellHandler`）、`parseInlineShebang` / `wrapShebangScript`（已下沉到 `nanocell-engine`）、`cell.definePtcTool()`（请用 `cell.ptc.register()`），以及 `registerWasmFile()` / `registerWasmBytes()` 别名（含 `NativeWasmEngine`，请用 `registerWasip3File()` / `registerWasip3Bytes()`）；`@nanocell/native` 移除字符串拼接版 `withPositionalArgs`（改由 Rust 原生 `args` 透传）。
  - 静态重复命令清单统一改由从 Rust 动态读取的 `getToolboxMetadata()` 提供。
- **BREAKINGCHANGE: `crates/nanocell-ffi` C-ABI 重构（66 个导出符号，详见 `docs/ffi-abi-v3.md`）**：
  - **执行结果改为三通道二进制安全输出**：`nanocell_session_exec` 签名新增 `on_output`、`output_user_data` 与 `NanocellExecOutput* out_result` 参数并返回 `int32_t` 状态码；原始未转义的 `stdout_bytes` / `stderr_bytes` 与结构化 `meta_json` 分离返回，使用新增的 `nanocell_exec_output_free()` 释放。
  - **统一结构化错误与细粒度状态码**：新增 `NANOCELL_ERR_INVALID_ARG`（`-3`）、`NANOCELL_ERR_VFS`（`-4`）、`NANOCELL_ERR_POLICY`（`-5`）与 `NANOCELL_ERR_NOT_SUPPORTED`（`-6`），`out_error` 统一返回包含 `code`/`kind`/`message`/`syscall?`/`path?` 的 UTF-8 JSON。
  - **合并与规范化导出符号**：移除 v1 遗留的无 `cancel_token` 回调签名（`NanocellPtcCallbackEx`/`NanocellStagedCallbackEx` 合并为唯一规范的 `NanocellPtcCallback`/`NanocellStagedCallback`）；PTC / Staged 工具管理统一为 `nanocell_session_ptc_{set_tools,remove_tools,inspect,restore_usage,set_handler}` 与 `nanocell_session_staged_{set_tools,set_handler}`（取代原 `register_*`/`replace_*`/`generate_stubs`）；所有 VFS 导出统一携带 `uint32_t flags` 位掩码（默认走 `PolicyVfs`，传 `NANOCELL_VFS_FLAG_PRIVILEGED` 绕过策略），`nanocell_session_vfs_rm` 升级为 `nanocell_session_vfs_remove`；`nanocell_runtime_register_wasip3_{file,bytes}` 改为返回 `AotLoadStats` JSON `NanocellBuffer`；`nanocell_ffi_capabilities_json` 同步暴露权威 WASI `toolbox` 元数据。
- **BREAKINGCHANGE: Rust crate 内部 API 签名变更（仅影响直接依赖 Rust crate 的宿主）**：
  - `nanocell_core::PtcToolSpec` 新增 `namespace`、`namespace_description`、`preset`、`output_schema`、`source` 字段；`PtcToolRequest` 新增 `namespace` 与 `name` 字段。
  - `nanocell_core::SessionConfig` 统一使用 `fs_policy: Option<FsPolicyConfig>`，移除重复的扁平字段 `policy_rules` 与 `default_access`；`nanocell_vfs::SharedMountVfs` 收敛为通用 `SharedVfsHandle<V>` 的类型别名。
  - `nanocell_engine::NanocellFsState::new` 新增 `env: Vec<(String, String)>` 参数（用于将 `HOME` 纳入 WASI 0.3 preopen 回退根目录）。

### Added

- **PTC 宿主侧 `all(full)` 全量展开模式与 `list(namespace)` 统一接口**：
  - 沙箱内 `ptc.all()` 继续严格保持 `> 50` 工具渐进式披露（不向沙箱内暴露 `full` 参数），宿主侧接口新增可选 `full` 参数支持无截断展开全部 namespace 与全部工具声明。
  - 宿主外部接口全链路补齐：TS `cell.ptc.all(language?, full?)` / `cell.ptc.all({ language, full })` 与 `cell.ptc.list(namespace, language?)`（0 参 `cell.ptc.list()` 保持返回 `string[]` 兼容）、`PtcToolBus.renderAll(..., full)`、`NativePtcRegistry.renderAll(..., full)`、以及 Rust `NanocellSession::ptc_all(language, full)` / `ptc_list(namespace, language)` 与 `PtcRenderedCatalog::render_{ts,py}_all_full()` / `render_{ts,py}_all_with_mode()`。
- **纯 Rust 核心与跨语言 C-ABI FFI v2 全能力对齐（`crates/nanocell-core`、`crates/nanocell-ffi`、`docs/ffi-abi-v2*.md`）**：
  - **动态挂载与 Copy-on-Write Overlay**：`NanocellSession` 与 C-ABI v2 新增 `nanocell_session_{mount,unmount,list_mounts}` 与 `nanocell_session_overlay_{diff,commit,discard}`，支持 `host`（`cow`/`ro`）、`memory`（支持可选 `excludeFromDiff` `tmpfs` 语义）、`alias`、`virtualFiles`、`virtualHostDir` 五类挂载，支持在 PTC/Staged/Shell Command 宿主回调中无死锁重入动态挂载。
  - **复合快照、显式事务、单调修订号与 CAS GC**：新增 `nanocell_session_snapshot_{create,list,rollback,diff,delete}` 与 `nanocell_session_vfs_{tx,rev,changes_since,gc}`。
  - **完整 18 个路径型 POSIX VFS 导出**：补齐 `write_range`、`truncate`、`exists`、`rename`、`copy`、`chmod`、`utimes`、`link`（硬链接/软链接）、`readlink`、`realpath`、`seed`（UTF-8/Base64 批量写入）以及 `APPEND`/`NOFOLLOW`/`DIR_ONLY`/`FILE_ONLY`/`PRIVILEGED` 标志位。
  - **运行时策略热更新、执行级零拷贝覆写与实时审计**：新增 `nanocell_session_set_fs_policy`、`SessionExecRequest.fsPolicyOverride` / `networkPolicyOverride`、`nanocell_session_set_audit_handler`（`fs.denied`、`exec.*`、`tool.call`、`ptc.call`、`mount.*`、`network.blocked`）与会话级独立 `VirtualDeviceRegistry`（支持 `devices.randomSeed` 与 `/dev/*` 策略检查）。
  - **三通道二进制安全输出、实时流式输出与宿主 Shell Command 桥接**：新增 `NanocellExecOutput`、`NanocellOutputCallback`（支持 `captureOutput: false` 零缓冲流式消费）、`nanocell_session_cli_set_handler`（同步 `/usr/bin` 并透传取消令牌）、`nanocell_session_list_commands` 与 `RuntimeConfig.{epochTickMs,poolingAllocator,disabledWasm}`。
  - **完整领域文档与头文件文档**：新增 `GLOSSARY.md`、架构决策记录 `docs/adr/0001~0003`、中英双语契约规范 `docs/ffi-abi-v2{,.zh-CN}.md`，并为 `crates/nanocell-ffi/include/nanocell_ffi.h` 全部宏、结构体、回调类型与 66 个导出函数补全 Doxygen API 文档。
- **L2 Bash 直连 L1 执行（Rust 原生 `BinarySpec::NativeCommand` 桥接，零 N-API 往返 & 零 Wasm 实例化）**：
  - `nanocell-engine` 新增一等 `BinarySpec::NativeCommand` 与 `ExecOptions::native_commands` 每次执行级覆写/屏蔽机制（完整支持 `which`、`env`、`xargs`、shebang 与子 Shell 嵌套，并透传截止时间 `deadline`、流式 `BytePipe`、作用域 `PolicyVfs`、`NetworkPolicy` 与 `NetworkBlockTracker`）。
  - `nanocell-core` 新增 `shell_bridge`（`register_l1_shell_interpreters` / `build_l1_native_command_overrides`），将 L2 Bash 中的 `python3`/`python` 与 `node`/`qjs`/`js`/`ts`/`tsx` 直接在 Rust 进程内转接回 L1 Monty 与 L1 QuickJS 执行，支持实时流式管道、`AbortOnDrop` 硬超时中断与原子 VFS 回滚、网络拦截计数上报及 `NanocellSession` 会话级 PTC 工具调用。
  - `nanocell-napi`、`@nanocell/native` 与 `@nanocell/core` 全面接入该直连桥接，同时保持 `cell.registerTool()` 用户覆写优先及 `registerShellInterpreters: false` 屏蔽语义；Node SDK、纯 Rust SDK 与 C-ABI FFI 三端 L1/L2 行为 100% 一致。
  - **退役 `monty.wasm`**：移除 `monty.wasm`（-6.53 MB 原始体积 / -2.35 MB gzip）与 `packages/runtime-monty/rust/`，Bash 中 `python3`/`python` 统一走进程内 Monty 桥接。
  - **零 pnpm 原生 N-API 冒烟验证（`scripts/test-napi-smoke.mjs`）**：跨 4 大发布平台（Linux manylinux_2_28 x64/arm64、macOS arm64、Windows x64）在构建阶段同时验证 C11 FFI v3 与 Node N-API `.node` 二进制可用性。
  - **统一 WASI 0.3（`wasip3`）CLI 组件动态注册（支持 `wasi:http/client` 与多别名）**：新增语义更明确的 `register_wasip3_file` / `register_wasip3_bytes`（TS：`registerWasip3File` / `registerWasip3Bytes`，C-ABI FFI：`nanocell_runtime_register_wasip3_file` / `nanocell_runtime_register_wasip3_bytes`，原 `register_wasm_*` 保留为兼容别名）；统一改用 `http_child_linker` 使任意导出 `wasi:cli/run` 的第三方 WASI 0.3 组件均可按需使用受 `NetworkPolicy` 管控的 `wasi:http/client`，支持 `aliases` 多命令绑定并对误传 core Wasm 模块给出清晰报错。
  - **L1 QuickJS stdlib 字节码缓存与 L2 AOT 缓存校验快路径**：
    - `nanocell-core` 对不可变内置 `/usr/lib/nanocell/js/*` ESM 标准库（`bootstrap.js`/`web.js`/`buffer.js` 及 `zod`/`yaml`/`dayjs` 等 vendor 库）启用进程级 `Module::write` / `Module::load`（`JS_READ_OBJ_ROM_DATA` 零拷贝）字节码缓存，并跳过重复的 Oxc ESM 语法探测，显著降低每次 L1 QuickJS 启动与模块导入延迟（同时严格保留 `PolicyVfs` 与外部扩展覆盖校验）。
    - `nanocell-engine` `AotCache` 默认缓存目录迁至 `/tmp/nanocell-<uid>/aot-cache`（Windows 为 `%TEMP%\nanocell\aot-cache`，校验非符号链接、当前 UID 归属与 `0700` 权限，仍支持 `NANOCELL_CACHE_DIR` / `aotCacheDir` 覆写），并新增基于私有 `0700` 目录侧车元数据索引（`idx-*.meta`：`size`/`mtime`/`dev`/`ino`/`configTag`）的校验快路径，命中时仅需 1 次 `stat` 系统调用即可直接反序列化 `.cwasm`，避免每次冷启动全量读取 `.wasm` 计算 SHA-256；文件有任何变更自动回落全量 SHA-256 并原子刷新索引。
- **L1/L2 P0 常用库补齐（官方 JS 库 vendor 打包 + Monty Python 标准库 & Rust `serde_yaml_ng` 原生桥接）**：
  - **QuickJS（JS/TS）**：通过 `scripts/vendor-stdlib.mjs`（esbuild）内建官方 `zod`、`dayjs`、`yaml` / `js-yaml`、`toml` / `smol-toml`、`papaparse`、`uuid`、`nanoid`（对接 Rust `getrandom` Web `crypto`），并补齐 `csv` / `csv-parse/sync` / `csv-stringify/sync`、`dotenv`、`node:querystring`、`node:assert` / `node:assert/strict`。
  - **Monty（Python 3）**：新增基于 Rust `serde_yaml_ng` 的原生 `yaml` 桥接（`crates/nanocell-core/src/py_yaml.rs`），以及 `toml`、`dotenv`、`uuid`、`dateutil.parser`、`difflib`、`textwrap`、`shlex`、`pprint`、`configparser`、`heapq`、`io`、`operator`、`string`（均位于只读虚拟 `/usr/lib/nanocell/py`，通过 `ruff` 检查）。
- **L1 统一只读 VFS 标准库层（`/usr/lib/nanocell`）与 QuickJS Node/Web 全局及模块加载**：
  - 新增构建期自动收集的只读虚拟标准库挂载 `/usr/lib/nanocell`（`crates/nanocell-core/stdlib/{py,js}` + `build.rs`），默认自动挂载至 `Nanocell` / `NanocellSession` 的 `MountVfs` 虚拟只读层（不污染 SQLite 快照与 `diff`，且受 `PolicyVfs` 默认只读放行）；同时支持外部目录只读扩展挂载（`createNanocell({ stdlib: { jsDir, pyDir, extraDirs } })`、`cell.mountStdlib()`、`SessionConfig.{extra_js_stdlib_dir, extra_py_stdlib_dir}`、`NanocellSession::mount_external_stdlib()` 及 `NODE_PATH` / `PYTHONPATH`）。
  - **QuickJS（L1 JS/TS）**：
    - 接入基于 VFS 的原生 ESM `Resolver`/`Loader`（支持静态 `import`、动态 `import()`、`import.meta.url`、`.ts`/`.mts`/`.tsx`/`.js`/`.mjs`/`.cjs`/`.json`、`node_modules` 与 `package.json` `exports`/`module`/`main` 解析，以及顶层 `import` + `return` 混写）与同步 CommonJS `require()`（含 `require.resolve`、`require.cache`、循环依赖与 ESM ↔ CJS 双向互操作）；所有用户路径模块读取严格遵循 `PolicyVfs`，未支持的 Node 原生模块（如 `node:os`、`node:crypto`）继续自动回退至 L3。
    - 补齐沙箱化 `process`（`env`、`argv`、`cwd`/`chdir`、`stdout`/`stderr`/`stdin`、`exit`/`exitCode`、`nextTick`、`hrtime`、`uptime`）、`Buffer`、timers（`setTimeout`/`clearTimeout`/`setInterval`/`clearInterval`/`setImmediate`/`clearImmediate`/`queueMicrotask`，支持 `.ref()`/`.unref()` 并受 `timeoutMs` 与取消信号约束），以及内置 VFS 模块 `node:fs`、`node:fs/promises`、`node:path`、`node:url`、`node:buffer`、`node:process`、`node:timers`、`node:timers/promises`、`node:events`、`node:util` 与按需懒加载的 `axios`。
  - **Monty（L1 Python）**：将内置 `urllib` / `urllib3` / `requests` 迁移至统一 VFS 只读目录 `/usr/lib/nanocell/py`，模块解析按 `cwd` → `PYTHONPATH` → `/usr/lib/nanocell/ext/py` → `/usr/lib/nanocell/py` 顺序统一走 VFS 查找。
- **L1 CodeMode 内置网络请求支持（QuickJS + Monty，统一受 `NetworkPolicy` 管控）**：
  - 新增共享 Rust HTTP/HTTPS 客户端（`crates/nanocell-engine/src/http_client.rs`），基于 `send_request_with_policy_tracked` 复用 DNS pinning、IPv6 SSRF 防护、CIDR/域名白黑名单、HTTP 代理与拦截统计；重定向链路逐跳校验网络策略并按标准清理跨源敏感请求头与降级请求方法，内置有界 `gzip`/`deflate` 解压与超时/取消联动。
  - **QuickJS（L1 JS/TS）**：内置 `fetch`、`Headers`、`Request`、`Response`、`URL`、`URLSearchParams`、`AbortController`/`AbortSignal`、`TextEncoder`/`TextDecoder`、`btoa`/`atob` 与 `axios`（支持 `import axios from 'axios'`、`import { AxiosError, isAxiosError } from 'axios'` 及全局 `axios`，含 `axios.create`、请求/响应拦截器、`params`、`auth`、`timeout`、`responseType`、`validateStatus`）。
  - **Monty（L1 Python）**：内置 `requests`（`get`/`post`/`put`/`patch`/`delete`/`head`/`options`/`request`、`Session`、cookie、Basic Auth、multipart、JSON、`raise_for_status`）、`urllib3`（`PoolManager`、`HTTPConnectionPool`、`HTTPSConnectionPool`、`HTTPResponse`、`HTTPHeaderDict`）与标准库 `urllib`（`urllib.request`、`urllib.parse`、`urllib.error`），全部源码拆分为独立 `.py` 文件位于 `crates/nanocell-core/src/py_http/`。
  - `NanocellSession`、`@nanocell/native` N-API、QuickJS/Monty 运行时与 `@nanocell/core` 全面透传 `allowNetwork` / `networkPolicy` 并上报 `networkBlockedCount` / `networkBlockedTargets`。
  - QuickJS 内置模块导入改写同时支持单行分号分隔脚本（如 `tsx -e "import axios from 'axios'; ..."`）。
- **L2 Bash JS/TS 快捷执行与全量网络库支持（`monty.wasm` + `js`/`ts`/`tsx`/`node`/`qjs`）**：
  - **L2 `python3`（`monty.wasm`）**：在 Wasmtime 51 引擎中为 `monty.wasm` 接入受 `NetworkPolicy` 管控的 WASI 0.3 `wasi:http/client`，并内嵌共享 Python HTTP 模块（`requests`、`urllib3`、`urllib`），在 L2 Bash 中直接执行 `python3` 即可使用与 L1 一致的三大 Python 网络库并遵守 `allowNetwork` 策略。
  - **L2 快捷 JS/TS 执行**：在 `HostCommandBus` 与虚拟 `/usr/bin` 目录新增 `js`、`ts`、`tsx` 快捷命令（与 `node`/`qjs` 共享 QuickJS 执行器），支持剥离脚本首行 `#!` shebang（可直接运行 `#!/usr/bin/env tsx` / `#!/usr/bin/env node`）、兼容常用 Node/TS 标志（`--experimental-strip-types`、`--no-warnings`、`--input-type=...`、`-`）、内置 `fetch`/`axios`，并在 `cell.exec()` 与 `cell.withPolicy().exec()` 中精确透传 `allowNetwork` 与作用域 `PolicyVfs`。
- **DSH 插件（`@nanocell/dsh-nanocell`）PTC 分层命名空间与网络能力升级**：
  - `NanocellPtcRuntime` 直接将所有 DSH binding 注册至 `PtcToolBus` 分层命名空间，同步挂载只读虚拟目录 `~/nanocell/tools/<namespace>.d.ts`，并在同会话 Cell 内跨轮持久化 `PtcToolBus` 调用计数（新增 `PtcToolBus.restoreUsage()`）；在完全兼容 DSH `globalThis.<ns>.<fn>` + `errorClass` + `inspect()` + `Image` 协议的同时，支持 `import ptc from 'ptc'`、`ptc.all()`、`ptc.list(ns)`、`ptc.<ns>.<fn>()` 与内置 `fetch` / `axios`。
  - 插件配置新增 `allowNetwork`（默认 `true`），统一管控 DSH `ctx.shell` 与 `ctx.ptcRuntime` 的出站 HTTP/HTTPS 访问。
- **Release CI 与版本脚本集成 Changelog**：
  - 新增 `scripts/extract-changelog.mjs` 与 `pnpm verify:changelog`，`.github/workflows/release.yml` 自动校验并提取对应版本（或 `[Unreleased]`）日志作为 GitHub Release 正文；`scripts/set-version.mjs` 支持自动将 `[Unreleased]` 升格为带日期的版本段落。
- **PTC 分层命名空间、多格式 JSON/MCP 解析与渐进式披露**：
  - 支持三类工具来源：初始预注册（`preset` 命名空间，不参与调用计数）、MCP Server（以 server 名为命名空间）及动态注册工具（支持显式 namespace 或归入 `default` 命名空间）。
  - 内置多格式 JSON 工具定义解析器（`parse_ptc_tools_json` / `cell.ptc.registerJson` / `cell.ptc.registerMcpServer`），自动兼容 MCP Server/Tool（`inputSchema` / `outputSchema`）、OpenAI function tools（`function.parameters`）、Anthropic tools（`input_schema`）及原生 `PtcToolSpec`，并保留 JSON Schema 参数声明顺序（启用 `serde_json/preserve_order`）。
  - 在 QuickJS 与 Monty 中提供 `ptc` 模块（支持 `import ptc` 与全局 `ptc`），暴露 `ptc.all()`、`ptc.list(ns)`、`ptc.<ns>.<tool>(...)`，支持 Python 位置参数 / 关键字参数 / 单字典参数绑定与 `__doc__` 自省。
  - 实现基于「近期指数衰减得分 + 历史总调用频次」的 `PtcUsageTracker`：总工具数 `<= 50` 时 `ptc.all()` 展开全部工具；`> 50` 时全量展开 `preset`（计入 50 上限），剩余配额分配给最热动态/MCP 命名空间（单模块最多展开 5 个，0 次调用仅展示命名空间说明与存根路径）。
  - `Nanocell` 新增 `cell.ptc` 命名空间、`cell.homeDir`、`cell.ptcToolsDir` 及 `createNanocell({ homeDir, ptcTools })`，并将 `<homeDir>/nanocell/tools` 作为只读虚拟目录自动挂载且排除在快照 diff 之外。
- **L2 WASI 0.3 工具链与引擎增强**：
  - 支持直接执行带 shebang 的脚本（如 `./script.sh`、`#!/usr/bin/env bash`）。
  - 新增 `wget`（`nanocell-curl` 的 `wget-wasi` 前端，支持 `--create-dirs` / `-P` 自动建目录）与 `xh` / `http` / `https`（`crates/nanocell-xh`）组件，扩展只读 `git.wasm` 子命令（`grep`、`show-ref`、`for-each-ref`、`symbolic-ref`、`describe`、`shortlog`、`diff-tree`、`merge-base`）。
  - 支持按组件名开关内置 `.wasm` 组件（`configureSharedNativeEngine` / DSH `wasm` 配置）。
- **L3 原生 OS 沙箱后端**：
  - 新增 `l3: { backend: 'native' | 'auto' | 'wasm-os' }`（CLI 支持 `--l3-backend`），提供 macOS Seatbelt / Linux bubblewrap 原生 L3 运行时 `OsSandboxRuntime`。
- **DSH 插件与 Harness 增强**：
  - 默认只读挂载 `~/.agents`、`~/.dsh/skills` 与 `~/.dsh/preset-skills`；新增基于 Nanocell QuickJS 的 `NanocellPtcRuntime`、WASM 热重载与 DSH 访问控制面板改进。

### Changed

- **TS SDK 全面模块化重构、Rust 虚拟层下沉与跨包去重**：
  - **明确 `nanocell-engine`（WASI/Wasmtime 注册与拦截）与 `nanocell-core`（统一功能层执行）边界**：将 QuickJS/Monty 专属升级检测从 `nanocell-engine` 迁回 `nanocell-core::escalation`，新增 `nanocell_core::CoreExecutor` 统一封装 Bash/QuickJS/Monty 执行，并让 `nanocell-napi` `NativeEngine` 直接托管 `CoreExecutor`（新增 `NativeEngine.execJs` / `execPy` 并在 `execBash` 中为 Bash 内嵌 `python3`/`node` 透传会话级 `NativePtcRegistry` 与 `ptcHandler`）；TS 侧 `Nanocell.execJs`/`execPy` 直接走统一引擎，`QuickJsRuntime`/`MontyRuntime` 收敛为极薄兼容封装。
  - **虚拟目录层、`/usr/bin` 目录与策略自动放行全面下沉 Rust**：`nanocell-vfs` 新增 `MountVfs::virtual_mount_points()`，`nanocell-core` 新增 `virtual_bin` 模块（`NanocellSession` 开箱自动挂载 `/usr/bin`），`nanocell-napi` `NativeVfs` 新增 `mountBuiltinStdlib()`、`syncPtcTools()`、`syncPtcRegistry()`、`syncVirtualBinFromEngine()`（直接复用 `MountVfs::mount_virtual_files` 与正确文件权限，消除启动时 Rust→JS→Rust 数百 KB 标准库/存根双重拷贝），且 `NativeVfs::with_policy` 自动为所有已挂载虚拟只读目录注入默认 `ro` 规则，`Nanocell` 的 `cell.fs` 与 L1/L2/L3 共享同一 Rust `PolicyVfs` 实例。
  - **Rust `NativePtcRegistry` 与结构化 `escalationHint` 下沉**：`nanocell-napi` 新增 `NativePtcRegistry`（薄包装 `Arc<nanocell_core::PtcRegistry>`），`PtcToolBus` 将 spec 存储、命名空间解析、用量衰减追踪与存根渲染委托给 Rust，L1 `execQuickjs`/`execMonty` 与 `syncPtcRegistry` 直接共享 Rust 句柄（消除每次 L1 执行跨 N-API 的 spec/usage JSON 序列化）；`nanocell-engine` / `nanocell-core` 新增结构化 `EscalationHint`（`command-not-found` / `interpreter-unsupported` / `tool-unsupported` / `quickjs-unsupported` / `monty-unsupported`）及 `SessionExecRequest.args`，TS `exec-orchestrator` 优先依据结构化信号升级 L3。
  - **L2 位置参数、内联 `#!` Shebang 与工具箱元信息下沉 Rust**：`nanocell-engine` 新增 `ExecOptions::args`（在引擎内原生校验并注入位置参数，消除 TS 侧 `withPositionalArgs` 拼接）、`parse_inline_shebang` / `wrap_shebang_script`（在 `exec_bash_raw` 内自动处理非 Shell 内联 `#!` 脚本）与 `DEFAULT_TOOLBOX_WASM_FILES` / `L2_NATIVE_BUILTIN_COMMANDS` / `L2_WASM_TOOLBOX_COMMANDS` / `default_toolbox_commands()`（经 `nanocell-napi` `getL2ToolboxMetadata()` 暴露给 TS，消除 `packages/runtime-brush/src/toolbox.ts` 160+ 行静态清单重复）。
  - **标准 `/dev/*` 设备与 WASI errno 映射统一归口 Rust**：TS `VirtualDeviceRegistry` 仅保留自定义设备注册，移除 TS 侧 11 个重复标准设备实现、SplitMix64 副本与 `BrushRuntime` 中的 `STANDARD_DEVICE_PATHS` 过滤表。
  - **PTC JSON/MCP 解析复用 Rust 核心**：`@nanocell/wasi-host` 的 `parsePtcToolsInput` 改为委托给 `nanocell-napi` 暴露的 Rust `parsePtcToolsJson`，消除 TS 侧 270+ 行重复解析器。
  - 拆分 2,474 行的 `packages/core/src/nanocell.ts` 为 `packages/core/src/nanocell/` 下 8 个职责单一的子模块（`types`、`vfs-storage`、`fs-facade`、`ptc-facade`、`mount-approval`、`virtual-layers`、`exec-orchestrator`、`nanocell`），统一 L1/Py/L2→L3 原子回滚升级逻辑。
  - 在 `@nanocell/native`（`l1-bridge.ts`）抽取 `executeNativeL1`、`toNativePtcSpecs`、`createNativePtcHandler` 与 `resolveNativeVfsHandle`，消除 `QuickJsRuntime`、`MontyRuntime` 与 `@nanocell/core` 之间 ~80% 的 L1 执行与 PTC 序列化重复代码。
  - 抽取 `packages/core/src/l3/subprocess-runner.ts` 消除 `OsSandboxRuntime` 与 `DockerRuntime` 的子进程/超时/取消/镜像原子回滚重复实现；抽取 `packages/core/src/shared-exports.ts` 消除 `index.ts` 与 `lite.ts` 的重导出重复；清理 `scripts/build-npm-lite.mjs` 中不再需要的 `preview3-shim` stub。
  - 拆分 `packages/core/src/cli.ts` 为 `packages/core/src/cli/{args,helpers,exec,mount,pull,swap}.ts`；拆分 `packages/wasi-host/src/ptc-bus.ts` 为 `packages/wasi-host/src/ptc/{types,parser,bus,index}.ts`；拆分 `crates/nanocell-core/src/` 下三个大型单文件模块为目录子模块：`ptc/{mod,parser,usage,registry,render,tests}.rs`、`monty/{mod,convert,polyfill,os_calls,tests}.rs` 与 `quickjs/{mod,helpers,loader,bindings,tests}.rs`。

### Fixed

- 补齐 WASI 0.3 / POSIX 标准执行环境（ENV），从根源解决非根目录 `cwd` 下的目录、相对路径与符号链接问题：
  - **WASI 0.3 `wasi:cli/environment.get-initial-cwd` 全链路适配**：`crates/nanocell-engine/src/registry.rs` 在 `WasiCtxBuilder` 注入 `initial_cwd(&ctx.cwd)` 并在组件加载时自动检测 `get-initial-cwd` 导入；支持组件通过 `crates/nanocell-engine/src/fs_p3.rs` 统一使用单一 `/` 根 preopen（零前缀碰撞，支持同命令混用 `ls / .`、`cp work/foo.txt /work/out.txt`、`diff work/foo.txt /work/foo.txt`、根文件读取与新建顶层目录）。新增共享零依赖 crate `wasi/init-cwd` 并重编全部 13 个工具箱组件（8 个仓库内组件 + 5 个上游组件，见 `scripts/build-upstream-l2-wasm.mjs`）。
  - **标准 POSIX 环境默认补齐**：在 `nanocell-engine`、`nanocell-core` 与 `@nanocell/core` 默认将 `/tmp` 自动挂载为独立内存 `MemoryVfs`（`MountVfs::mount_tmpfs` / `NativeVfs::mountTmpfs`，配默认 `TMPDIR=/tmp`，不落盘 SQLite、不污染 `diff()`、支持 `atomic` 回滚、`close()`/`unmount('/tmp')` 即清空释放，且保持 `PolicyVfs` `defaultAccess: 'deny'` 隔离）；`crates/nanocell-engine/src/process.rs` 在派生子进程与解析相对 `#!` 时将逻辑 `cwd` 规范化为物理路径（保留逻辑 `$PWD`），并将 `spawn`、`env`、`xargs` 三份重复分发收敛为单一 `dispatch_binary_spec`。
  - `crates/nanocell-engine/src/builtins.rs` 新增 Rust 原生 `pwd`、`readlink`、`realpath` 内建命令（支持 `-f`/`-e`/`-m`/`-s`/`-L`/`-P`/`--relative-to`/`--relative-base`）。
- 修复并重构 `nanocell-engine` 在 WASI 0.3 下 `rg` 与 `grep` 的实现，彻底消除宿主侧手写参数穷举：
  - `scripts/build-upstream-l2-wasm.mjs` 在编译 `rg.wasm` 时为 `grep-cli::is_readable_stdin()` 补丁接入 `NANOCELL_STDIN_READABLE=1` 检测，`run_rg_wrapper` 仅需透传该环境变量即可让 `ripgrep` 原生 CLI 解析器在管道、here-string、重定向、宿主 `stdin` 与无输入扫描 `./` 场景下自动决策，移除 `grep_adapter.rs` 中全部 `rg` flag 穷举表。
  - `grep` 迁为引擎原生 Rust 内建命令（`crates/nanocell-engine/src/builtins_grep.rs`，复用 `lexopt` + `regex` 直读 VFS、零 Wasm 实例化开销），原生支持 POSIX BRE/ERE/`-F`、`-i`/`-v`/`-w`/`-x`/`-o`/`-n`/`-b`/`-c`/`-l`/`-L`/`-q`/`-m`/`-A`/`-B`/`-C`/`-e`/`-f`/`-r`/`-R`/`--include`/`--exclude`/`--exclude-dir` 与精确 `0/1/2` 退出码，替换原 900+ 行 `rg` 参数转译适配器。
  - 修复 `scripts/build-upstream-l2-wasm.mjs` 复制 `uucore` 后 `build.rs` 找不到 Cargo 缓存中 `uu_*-<ver>/locales/en-US.ftl` 导致 `coreutils.wasm` 78 个命令输出裸 Fluent key（如 `sort-error-disorder`）的问题，并固定 `LANG=C` 重编 `coreutils.wasm`；同步移除引擎侧补丁壳 `BinarySpec::SortWrapper`、`run_sort_wrapper` 与 `format_sort_disorder`。
  - 统一 `nanocell-engine` 内建命令（`column`/`stat`/`mktemp`/`nl`/`wc`/`gzip`/`gunzip`/`zcat`/`pwd`/`readlink`/`realpath`/`du`/`df`/`tree`/`file`/`xxd`/`zip`/`unzip`/`grep`）使用 `lexopt` 解析参数，消除手写选项解析循环。
- 修复 L1 QuickJS 升级检测与 `.tsx` 入口解析边界问题：
  - `crates/nanocell-core/src/escalation.rs` 仅按错误消息行匹配缺失 Node 全局的 `ReferenceError`（避免堆栈文件名含 `process.js`/`module.js` 误触发 L3 升级），扫描全部 `Cannot find module` 出现位置，且不再把 ESM 脚本里的普通 `SyntaxError` 误判为 `quickjs-unsupported`（同步修复 `packages/core/src/nanocell/exec-orchestrator.ts`）。
  - `crates/nanocell-core/src/js_module.rs` 的 `prepare_entry_source` 补齐 `.tsx` 的 `SourceType::tsx()` 解析支持；顺带清理 `nanocell-xh` / `nanocell-curl` 不可达分支与死代码告警。
- 修复内联 `#!` shebang 包装脚本（`crates/nanocell-engine/src/engine.rs` `wrap_shebang_script`）中辅助命令（`mkdir`/`mktemp`/`chmod`/`rm`）未重定向 `</dev/null` 导致调用方管道 `stdin` 丢失，以及在 `cwd != "/"` 下执行 `mkdir -p /tmp` 误建到 `$PWD/tmp` 的问题。
- 补齐 Python（Monty）缺失的内置 `bytearray`（`crates/nanocell-core/stdlib/py/bytearray.py`，基于 `ruff_python_parser` + `ruff_python_ast` 精确分析标识符引用与模块 prelude 位置后按需注入，避免误伤注释/字符串与多字节 UTF-8 docstring，兼容 `bytes()` 互操作、切片修改、`fromhex`/`hex`/`decode` 等 CPython 接口），同步修复 `urllib.parse.unquote` / `unquote_plus` 抛出 `NameError` 的问题。
- 补齐 QuickJS 内置 `node:util` 缺失的 `isDeepStrictEqual` 导出。

- 修复 WASI 0.3（`crates/nanocell-engine/src/fs_p3.rs`）与 TS `wasi-host` 在 `PolicyVfs` `defaultAccess: 'deny'` 下未将 `HOME` 加入 preopen 回退根目录，导致 L2 子进程访问 `~/nanocell/tools` 返回 `ENOENT` 的问题。
- 修复 `nanocell-curl` 忽略 `--create-dirs` 导致 `wget -P <nonexistent-dir>` 写入失败的问题，并重新编译 `packages/runtime-brush/wasm/wget.wasm`。
- 修复 `crates/nanocell-xh` 缺少 `serde` 工作区依赖与 `Fail` 缺少 `#[derive(Debug)]` 导致的测试编译错误。
- 更新 `packages/core/test/core.e2e.test.ts` 以验证解耦后的 `ptc.call` 与 `tool.call` 审计事件计数。

## [0.3.0] - 2026-12-20

- 提取纯 Rust 核心运行时 `crates/nanocell-core`（L1 QuickJS/Monty + L2 Wasmtime + 二进制安全 PTC + 外部工具暂存）。
- 新增跨语言 Panic-safe C-ABI 动态库与头文件 `crates/nanocell-ffi`（ABI v1）、构建脚本与 C11 冒烟测试。
- 新增细粒度网络策略（域名/IP CIDR 白名单、IPv6 SSRF 防护与拦截诊断）。
