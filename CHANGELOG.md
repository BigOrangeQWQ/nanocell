# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### BREAKINGCHANGE:

- **BREAKINGCHANGE: L1（QuickJS / Monty）彻底解耦 `HostCommandBus`，移除全局 `tools` 绑定**：
  - `cell.registerTool()` 注册的 Shell/CLI 命令仅在 L2/L3 Bash（`HostCommandBus`）中可见，不再暴露到 L1 QuickJS / Monty 的全局 `tools` 对象。
  - LLM 结构化工具统一迁移至独立的 `PtcToolBus`（`cell.ptc.*`、`cell.definePtcTool()`、`createNanocell({ ptcTools })`），在 L1 中通过 `import ptc` / `import * as ptc from 'ptc'` 或全局 `ptc` 访问（`ptc.<namespace>.<tool>(...)`，预注册/默认命名空间及无歧义工具兼容扁平 `ptc.<tool>(...)` 与 `ptc.call(...)`）。
  - L1 PTC 工具调用审计事件类型变更为 `kind: 'ptc.call'`（原先混用 `kind: 'tool.call'`；`tool.call` 现仅记录 L2/L3 CLI 工具调用）。
  - Rust `nanocell-core` 移除 `build_bash_ptc_bridge` 导出（Bash 不再桥接 PTC 工具）。
- **BREAKINGCHANGE: 移除 `@nanocell/core` 的 `cell.execBash()` / `tx.execBash()`**：
  - 请统一迁移为 `cell.exec(script, { tier: 'l2' })`（或使用默认自动路由 `cell.exec(script)`）。
- **BREAKINGCHANGE: PTC 虚拟类型存根目录结构与 `ptc.list()` / `ptc.all()` 行为调整**：
  - `<homeDir>/nanocell/tools`（默认 `/root/nanocell/tools`，可通过 `homeDir` 配置）下不再为每个工具生成单独的 `<tool>.pyi` / `<tool>.d.ts`，改为按 namespace 聚合生成：`index.d.ts`、`__init__.pyi`、`<namespace>.d.ts`、`<namespace>.pyi`。
  - `ptc.list(namespace)` 改为按命名空间返回该 namespace 的完整 `.pyi` / `.d.ts` 定义；跨命名空间总览请使用 `ptc.all()`（总工具数 `<= 50` 时展开全部 namespace，超过 50 时自动启用渐进式披露策略）。
- **BREAKINGCHANGE: Rust crate 内部 API 签名变更（仅影响直接依赖 Rust crate 的宿主）**：
  - `nanocell_core::PtcToolSpec` 新增 `namespace`、`namespace_description`、`preset`、`output_schema`、`source` 字段；`PtcToolRequest` 新增 `namespace` 与 `name` 字段（FFI 回调 `meta_json` 同步附加 `namespace`、`name`，C-ABI v1 保持二进制兼容）。
  - `nanocell_engine::NanocellFsState::new` 新增 `env: Vec<(String, String)>` 参数（用于将 `HOME` 纳入 WASI 0.3 preopen 回退根目录）。

### Added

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

### Fixed

- 修复 WASI 0.3（`crates/nanocell-engine/src/fs_p3.rs`）与 TS `wasi-host` 在 `PolicyVfs` `defaultAccess: 'deny'` 下未将 `HOME` 加入 preopen 回退根目录，导致 L2 子进程访问 `~/nanocell/tools` 返回 `ENOENT` 的问题。
- 修复 `nanocell-curl` 忽略 `--create-dirs` 导致 `wget -P <nonexistent-dir>` 写入失败的问题，并重新编译 `packages/runtime-brush/wasm/wget.wasm`。
- 修复 `crates/nanocell-xh` 缺少 `serde` 工作区依赖与 `Fail` 缺少 `#[derive(Debug)]` 导致的测试编译错误。
- 更新 `packages/core/test/core.e2e.test.ts` 以验证解耦后的 `ptc.call` 与 `tool.call` 审计事件计数。

## [0.3.0] - 2026-12-20

- 提取纯 Rust 核心运行时 `crates/nanocell-core`（L1 QuickJS/Monty + L2 Wasmtime + 二进制安全 PTC + 外部工具暂存）。
- 新增跨语言 Panic-safe C-ABI 动态库与头文件 `crates/nanocell-ffi`（ABI v1）、构建脚本与 C11 冒烟测试。
- 新增细粒度网络策略（域名/IP CIDR 白名单、IPv6 SSRF 防护与拦截诊断）。
