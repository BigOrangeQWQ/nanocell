# 稳定性与安全性加固（Core Sandbox / OS Sandbox）

## P0（防卡死 & 防宿主 OOM 崩溃）

- [x] **消除 OS Sandbox 宿主机目录全量拷贝卡死**：`NativeOsSandboxRuntime` 通过 `resolveHostMounts` 自动识别已挂载的宿主机目录并直接绑定（`Seatbelt` / `bwrap` 仍强制执行 `PolicyVfs` 与只读/拒绝规则），不再触发 `VfsStageMirror.syncOut()` 同步拷贝/哈希整个宿主机项目；同时移除纯 VFS 场景 `syncOut()` 的二次全盘哈希并跳过嵌套宿主机挂载。
- [x] **消除 `OverlayVfs` 读宿主机文件 $O(N^2)$ 与冗余 `copy_up`**：实现 `OverlayVfs::read_at` / `read_at_into` 基于 `pread` / `seek+read` 的真正区间读取，`open_at` 零字节权限探测不再整文件读取或触发 `copy_up`，`readdir` / `is_hidden_in_lower` 在无 whiteout 时跳过 SQLite 逐条目查询，且 `resolve_shebang_path` 仅读取首 256 字节。
- [x] **VFS & Host P0/P1 性能优化**：
  - `SqliteVfs` 为内存库维护原子空表缓存（`has_non_root_nodes` / `has_whiteouts`），`OverlayVfs` 零 SQL 快检、`stat_lower` 去冗余 `fs::metadata`、`readdir` 改用 `DirEntry::file_type()` + `DirEntryExt::ino()` 免逐项 `lstat`；
  - `OverlayVfs` 实现完整 `open_inode` / `read_inode_at_into` / `stat_inode` / `write_inode_at` / `close_inode`，为只读宿主机文件缓存真实 OS `File` fd，流式读取零重复 `open/stat/canonicalize/close`；
  - `OverlayVfs::commit_to_host()` 与 `HarnessCell::syncWritableMountsIfAuto()` 跳过前置 `diffFromHost()` 全量 SHA-256 哈希并在无变更时 O(1) 返回；
  - `NanocellService` 按 `(mode, session, layout.revision, grantsRevision, extraRoots)` 缓存 `buildPolicyForCell()` 与 `expandHostPathVariants()`，`NativeOsSandboxRuntime` 按 `PATH` 缓存 Seatbelt 工具链只读路径。
- [x] **DSH 停止按钮可靠中断与执行耗时遥测**：`ExecAbortHandle` 改为 `tokio::sync::watch` 消除丢唤醒、`du`/`tree`/`grep` 接入 `is_cancelled()`、N-API 中止路径非阻塞刷新 TSFN、OS Sandbox 进程组 `SIGKILL` + stdio 销毁 + 250ms 兜底防孙进程卡死，并在 `@nanocell/dsh-nanocell` 增加 `nanocell/exec-timing` 事件、`listRecentTimings()` 与结构化耗时日志。
- [x] **限制原生 Rust Builtin 宿主机堆内存上限与防逃逸/防崩加固**：为 `BytePipe::drain_all_async()` 增加 128 MiB 护栏（`drain_bounded_async`）并将 `wc`/`rev`/`nl`/`grep` 改为流式分块读写、`file`/`xxd -l` 改为区间读；阻断 `sqlite3` `ATTACH`/`VACUUM INTO` 宿主机逃逸并接入 `progress_handler` 取消与 `.read` 深度上限；修复 `xxd -r`/`grep -B`/`nl -w`/`du -L`/`gron -u`/`date` 宿主机崩溃/OOM；为 `wasi/archive` 阻断 Tar-Slip 符号链接逃逸、为 `wasi/{find,jaq,git,bc,archive,office,typst}` 与 `curl`/`wget`/`xh` 补齐 `BufWriter` + `BrokenPipe` 静默早停与解压/指数/范围上限。

## P1（防小命令崩溃、进程爆炸与静默吞错）

- [ ] **增加执行期进程/管道配额**：在 `BrushState` 增加 `max_concurrent_children`、`max_total_spawns`、`max_open_pipes` 及总管道内存上限；为剩余递归 builtin 补齐周期性 `yield_now()`。
- [ ] **完善 Wasm Trap 诊断与 `git.wasm` 大仓库降级**：`extract_exit_code` 区分 OOM / 栈溢出 / Unreachable 并向 stderr 与审计日志输出明确原因；为 `git.wasm` 大仓库 packfile OOM 增加 OS Sandbox 自动降级提示（或流式读取改造）。
- [ ] **建立“小命令崩溃轰炸”对抗回归集与模糊测试**：覆盖 `yes | <cmd>`、`cat /dev/zero | <cmd>`、大文件、深层 symlink 环、fork 炸弹、非 UTF-8 二进制、EPIPE 早断、特殊设备文件（FIFO/socket）等场景。

## P2（VFS / Host 架构演进与安全边界收紧）

- [ ] **合并 `PolicyVfs` + `MountVfs` 单次路径解析（消除深目录 $O(\text{depth}^2)$ `lstat`）**：提供非递归的内部单段解析接口，避免 `PolicyVfs::resolve_effective_path()` 每段都触发 `MountVfs::resolve_across_mounts()` 从 `/` 重头遍历；同时评估对已验证无 symlink 前缀的快速路径。
- [ ] **`SharedVfs` 读写锁并发化（`Mutex` → `RwLock` + lower 放锁 I/O）**：将 `Vfs` 纯读方法（`stat`、`lstat`、`readdir`、`read_at_into`、`read_inode_at_into`）逐步演进为 `&self` + `RwLock`，允许并发管道（`cmd1 | cmd2`）与 `ctx.fs` 并行读取，且 `OverlayVfs` 执行宿主机 `pread`/`read_dir` 时不持有全局锁或阻塞 Tokio worker。
- [ ] **加固 `HostCommandBridge` 本地通信**：Unix socket 权限从 `0o666` 收紧至 `0o600`（目录 `0o700`），增加每次启动随机 Bearer Token 校验、请求体大小上限与超时，消除 `Buffer.concat` $O(N^2)$ 拼接。
- [ ] **内置默认高危凭据路径黑名单**：在 `browseHostRoot: true` 场景下默认将 `~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.kube`、`~/.docker/config.json`、`~/.npmrc`、`~/.netrc`、`~/.git-credentials`、Keychain 等加入默认 `hardDenyHostPaths`（可显式覆写）。
- [ ] **收紧 macOS Seatbelt Profile 与 OS Sandbox 环境变量透传**：收敛全局 `(allow mach-lookup)`、去除全局 `(allow ipc-posix-shm*)`、对 `denyPaths` 同步禁止 `file-read-metadata`；OS Sandbox 默认采用环境变量白名单避免泄露宿主密钥变量。

## P3（纵深防御与故障隔离）

- [ ] **`OverlayVfs` 防 TOCTOU 符号链接竞态**：宿主机 lower 层访问与 `commit_to_host()` 改用基于目录句柄的 `openat` + `O_NOFOLLOW`（如 `cap-std`）与同目录临时文件原子替换。
- [ ] **可选独立 Worker / Sidecar 隔离进程模式**：供常驻宿主服务（如 DSH）按需启用，将底层原生异常隔离在单次会话/进程内并自动从 SQLite VFS 恢复。

# 发布与仓库卫生（P0）

- [ ] 当前工作区有大量未提交改动，拆分提交，避免功能和 WIP 混在一起。
- [ ] 同步版本号：`@nanocell/agent-e2e` 仍是 `0.2.1`，其余包是 `0.2.2`。
- [ ] 更新 README 里的测试/覆盖率数字（harness 的 `25 / 25` 已过时），并补充最近 DSH 默认技能挂载的说明（`~/.agents`、`~/.dsh/skills`、`~/.dsh/preset-skills`）。
- [ ] 把 `.pnpm-store/` 加入 `.gitignore`；把 `TODO.md`、`DEVELOPMENT.md` 等未跟踪文件纳入 Git。

# CI 与跨平台验证（P0）

- [ ] CI 的 `node-test` 目前只有 Ubuntu，补 Windows + macOS 的 build / typecheck / test。
- [ ] 原生发布目标补 macOS x64、Windows arm64、Linux musl（或在 README 明确说明不支持）。
- [ ] 增加 lint / format：ESLint/Prettier（或 Biome）+ `cargo fmt` / `cargo clippy`，并接入 CI。
- [ ] 增加覆盖率统计与阈值，至少覆盖 `core`、`dsh-nanocell`、`harness-runtime`。

# 安全与文档

- [ ] 写清楚 threat model 和非目标：WASI / QuickJS / Monty / L3 的隔离边界，L3 默认联网、镜像下载等风险提示。
- [ ] 兼容性矩阵：L1 支持的 JS/Python 子集，L2 Bash 的已知差距（oils 92.1%），各平台限制。
- [ ] 各 package 缺 README / CHANGELOG / CONTRIBUTING / SECURITY；`dsh-nanocell` 还需要用户向的配置与权限文档（目前只有 `DEVELOPMENT.md`）。

# DSH 插件可靠性

- [ ] 增加真实 DSH 进程 + Web UI 的 e2e / smoke test（目前主要靠独立 Cordis Context 单测）。
- [ ] 热重载失败要有健康检查与回退/恢复路径：插件 reload 或编译失败时，不能把会话的 fs/shell 工具一起弄没。
- [ ] 补客户端面板的实际渲染/交互测试；现在多数只断言导出函数和字符串。
- [ ] 把默认技能挂载、`displayPath` 展示压平、复制路径 icon 动画、`~/.dsh/skills` 自动创建等行为补进文档与回归测试。

# DSH PTC 与 sandbox 外执行

- [x] 实现 Nanocell-backed PTC：`NanocellPtcRuntime` 在 QuickJS L1 + PolicyVfs 中运行 TypeScript function-body，`tools` bindings 经 HostCommandBus JSON bridge 回宿主，支持 inspect、错误类、timeout 与 sandbox 结果；已重新启用 `preset-ptc`，shipped `ptc-runtime` 保持关闭。
- [ ] `workflow-ptc` 的 guest 仍假设 Node 环境（`node:vm`、dynamic import），Nanocell QuickJS provider 暂不能运行它；需要补 workflow runtime 或继续禁用该路径。
- [ ] 为 PTC 下多 session / 并发 `run_code`、嵌套工具调用、cwd 路径映射和 cell 生命周期补集成测试。

# 调研：DSH execution host（单独研究，暂不实现）

- [ ] `dsh-tool-bash` 在非本地 exec host 上走 `/usr/bin/env bash -c`，`read` / `write` / `edit` 走 `execHosts` + `dsh-fs-exec-host`；Nanocell 目前只提供本地 `ctx.fs` / `ctx.shell`，没有 `toolExecHosts` / `execHosts` 适配。
- [ ] 评估是提供 Nanocell-backed 的 exec-host provider（把 sandbox 当成一个执行主机），还是明确声明不支持；调研项包括 `ctx.execHosts.register` / `ExecHostTransport` 协议、远程与本地沙箱的权限/路径映射、Windows / SSH 场景，以及如何避免普通工具静默绕过 Nanocell。

# L1 / L2 运行时

- [ ] L1 QuickJS 补 Node / Web 常用全局与模块加载：`require` / ESM import、`process`、`Buffer`、`URL`、`TextEncoder` / `TextDecoder`、timers、`fetch`；基于 VFS 的本地模块解析。
- [ ] L1 Monty 明确并扩展 Python 标准库 / 本地模块支持矩阵，减少只能靠 L3 `ModuleNotFoundError` 回退的情况。
- [x] L2 支持直接执行带 shebang 的脚本（`./script.sh`）：已在 engine 的 `process::spawn` 中解析 `#!/bin/sh`、`/usr/bin/env bash`、带参数 shebang；`sh script.sh`、`bash script.sh`、`. script.sh` 原本就正常。已补 `l2_executes_shebang_scripts_directly` 测试并重建 native addon。
- [ ] 把 Bash 语义缺口（oils 92.1%）和 L2 缺失命令（`patch`、`xz` / `bzip2`、完整 `curl` / `git` 写操作等）列表化，逐项决定做进 L2 还是明确依赖 L3。
- [ ] L1/L2 自动升级 L3 目前依赖 stderr 正则匹配，而且会整段重跑脚本（宿主工具、网络等非 VFS 副作用可能重复）；改为结构化 unsupported 错误并明确回退边界。
- [ ] 增加 L2 网络策略（域名/协议白名单、审计）；目前只有 `allowNetwork` 布尔开关。
- [ ] 评估 L1/L2 跨调用持久上下文 / 模块缓存 / 持久 shell；目前每次 exec 都是新上下文。
- [ ] 补 L1/L2 并发、编码/大文件、模块导入与异常的回归测试，以及性能基准门禁。

# L3 层

- [x] 接入原生 OS L3 backend：`l3: { backend: 'native' }` 走 `OsSandboxRuntime`（macOS Seatbelt；Linux bwrap），`backend: 'auto'` 优先 native、否则回退 wasm-os；wasm-os 仍是默认 L3，CLI 增加 `--l3-backend`。
- [ ] 原生 L3 后续：Windows -> WSL；Linux bwrap 加 landlock 限制；在真实 Linux 上补 bwrap 集成测试。
- [ ] 多 Session 的 L3 进程内复用同一 kernel。
- [ ] 原生回退路径需单独适配 `~/workspace` 的路径映射。
- [ ] 继续探索 unkernel 的 wasmtime 情形。
