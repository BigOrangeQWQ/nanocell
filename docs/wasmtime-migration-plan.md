# Rust + Wasmtime 动态 `.wasm` 拼装器迁移方案

> 本文档规划将 `nanocell` 的 L2 WASI 0.3 拼装底座从当前的 **Node.js + `jco` 静态转译 + V8 JIT** 迁移至 **Rust + Wasmtime 51 动态组件拼装器（`napi-rs` v3 桥接）**，保留全部上层 SDK、多运行时（L1 QuickJS/Monty、可选 L3 `unkernel`）与既有 95.7% `just-bash` / 87.0% `oils/spec` 兼容性基线。

---

## 1. 迁移背景与量化目标

### 当前 `jco` 拼装方案的结构性瓶颈
1. **非真正动态拼装**：每个工具 `.wasm` 必须提前跑 `jco transpile` 生成 500 KB–1.5 MB 的 `.js` 胶水与拆分 `.core*.wasm`，用户无法在运行时直接塞入任意第三方标准 `.wasm`。
2. **内存与胶水按工具数线性膨胀**：7 个组件带入 7 份独立 JS 胶水 + V8 Liftoff/TurboFan 实时编译，全量加载后 RSS 达 **162.5 MB**（Node 24 空进程 63 MB + WASI 净增量 **~100 MB**）。
3. **跨边界与实验特性绑定**：所有 VFS 读写、管道转发都绕经 JS 事件循环；强依赖 Node 24 `--experimental-wasm-jspi`，CLI 必须二次 `spawnSync` 自举；主线程死循环抢占依赖 `worker_threads`。

### 迁移前后核心指标对比

| 指标 | 现状（TS + `jco` + V8） | 目标（Rust + Wasmtime 51 AOT） | 改善方式 |
|---|---|---|---|
| **Node 之上净增内存** | ~100 MB（总 RSS 162.5 MB） | **15–25 MB**（总 RSS ~80–90 MB） | 零 `jco` JS 胶水；`.cwasm` `mmap` 按需换页 |
| **独立 CLI 整进程 RSS** | ~162.5 MB（含 Node） | **15–28 MB**（纯 Rust 二进制） | 去掉 V8/Node 底座 |
| **4 级管道延迟**（`cat\|sort\|uniq\|awk`） | ~80 ms | **5–15 ms** | Tokio 内存通道直连 + `memory_init_cow` |
| **动态插件能力** | 需提前 `jco transpile` | **运行时 `registerWasm(name, path)`** | 原生加载任意 WASI 0.2/0.3 `.wasm` |
| **Node.js 版本要求** | 强绑定 Node 24 + `--experimental-wasm-jspi` | **任意 Node 18/20/22/24，零实验开关** | N-API v3 标准原生绑定 |
| **死循环硬抢占** | 需 `worker_threads` 隔离杀线程 | **单进程内毫秒级硬中断** | Wasmtime `epoch_interruption` + `tokio::time::timeout` |
| **兼容基线门禁** | `just-bash` 95.7% / `oils` 87.0% | **≥ 95.7% / ≥ 87.0%（零倒退）** | 复用现有 7 个 `wasm32-wasip3` 组件与测试集 |

---

## 2. 目标架构设计

### 2.1 分层拓扑

```mermaid
flowchart TD
    subgraph TS["TypeScript / Node.js Layer"]
        Core["@nanocell/core (SDK & Router)"]
        L1JS["@nanocell/runtime-quickjs (L1 JS/TS)"]
        L1Py["@nanocell/runtime-monty (L1 Python)"]
        L3["@nanocell/runtime-wasm-os (Optional L3 unkernel)"]
        Bus["HostCommandBus (node / qjs / python3 / custom tools)"]
    end

    subgraph NAPI["crates/nanocell-napi (napi-rs v3)"]
        Bridge["NativeCell + ThreadsafeFunction + Sync VFS Proxy"]
    end

    subgraph RUST["Rust Core Engine (Zero JSPI, Single Process)"]
        Engine["crates/nanocell-engine (Wasmtime 51 P3 + P2)"]
        AOT["AOT Cache (~/.cache/nanocell/aot/*.cwasm via mmap)"]
        Proc["HostProcessTable (Tokio Pipes + /dev/fd/N)"]
        DevFS["VirtualDeviceRegistry (/dev/null, zero, full, urandom, tty, fd/*)"]
        VFS["crates/nanocell-vfs (rusqlite CAS + CoW Snapshot + Overlay + PolicyVfs)"]
    end

    subgraph WASM["Dynamic .wasm Components (No jco!)"]
        Brush["brush.wasm"]
        RIIR["coreutils / rg / sed / diffutils / awk / jaq .wasm"]
        Custom["User-supplied *.wasm"]
    end

    Core --> Bridge
    Core --> L1JS
    Core --> L1Py
    Core -. optional .-> L3
    L1JS --> Bridge
    L1Py --> Bridge
    L3 -. 9p adapter .-> Bridge
    Bridge <--> Bus
    Bridge --> Engine
    Bridge --> VFS
    Engine --> AOT
    Engine --> Proc
    Engine --> DevFS
    Engine --> VFS
    Proc --> Brush
    Proc --> RIIR
    Proc --> Custom
```

### 2.2 Workspace Crate 布局

在现有 monorepo 下新增 `crates/`（与 `packages/` 并列），保留完全兼容的 npm 包名：

```text
nanocell/
  Cargo.toml                     # Rust workspace root
  crates/
    nanocell-vfs/                # rusqlite CAS + CoW 快照 + OverlayVfs + PolicyVfs（兼容 schema v1）
    nanocell-engine/             # Wasmtime 51 动态拼装器 + AOT 缓存 + devfs + process + grep 适配
    nanocell-napi/               # napi-rs v3 绑定，导出给 @nanocell/engine-native
    nanocell-cli/                # （Phase 4）可选零 Node 依赖原生 CLI
  packages/
    engine-native/               # npm 壳包 + optionalDependencies 多平台预编译 .node
    vfs/                         # 保留接口类型 + 纯 JS fallback；支持包装 NativeVfsProxy
    wasi-host/                   # 保留为纯 JS fallback（可选），共享 Policy/Audit 类型
    runtime-brush/               # 仅分发原始 .wasm 文件（删除 generated/toolbox/*/*.js 胶水）
    runtime-quickjs/             # L1 JS/TS，直接挂载同一个 VFS（NativeVfsProxy）
    runtime-monty/               # L1 Python，直接挂载同一个 VFS
    runtime-wasm-os/             # 可选 L3 peer dependency，9p 适配器直连 NativeVfsProxy
    core/                        # 统一 SDK；默认走 Wasmtime 引擎，支持 backend: 'wasmtime' | 'jco' 灰度切换
```

---

## 3. 关键技术设计细节

### 3.1 动态 `.wasm` 注册与 AOT `.cwasm` 磁盘缓存

避免把预编译 `.cwasm` 打进 npm 包导致体积成倍膨胀，采用 **“分发一份跨平台 `.wasm` + 首次本地 AOT 编译缓存 + 后续纯 `mmap` 加载”**：

1. **缓存键设计**：
   ```text
   key = sha256(wasm_bytes || wasmtime_version || target_triple || engine_config_hash)
   path = $NANOCELL_CACHE_DIR (默认 ~/.cache/nanocell/aot) / <key>.cwasm
   ```
2. **原子写入防并发损坏**：
   - 缓存未命中时调用 `engine.precompile_component(&wasm_bytes)` 生成机器码字节；
   - 写入同目录临时文件 `<key>.cwasm.tmp.<pid>.<rand>` 后 `fs::rename` 原子替换；
   - 命中后执行 `unsafe { Component::deserialize_file(&engine, &cwasm_path) }` 走 OS `mmap` 只读映射。
3. **内存表与注册接口**：
   - `EngineRegistry` 维护 `HashMap<String, BinarySpec>`（支持普通单命令 `.wasm` 与 multicall 如 `coreutils.wasm` 的 `argv0` 映射）；
   - 运行时暴露 `cell.registerWasm(cmdName, pathOrBytes, { argvPrefix?, componentName? })`，新增任意第三方 WASI 0.2/0.3 `.wasm` 即刻在 `brush` 中可用。
4. **安全说明**：`.cwasm` 属于信任的本机缓存文件，目录权限设为 `0700`，加载前校验版本号与文件归属（`uid` 一致），或允许用户通过 `aotCache: false` 退回内存编译。

### 3.2 WASI 0.3 (`p3`) 自定义文件系统 + `devfs`

基于 `wasmtime = "51"` 与 `wasmtime-wasi = { version = "51", features = ["p3"] }`：

1. **选择性 Linker 装配**：
   - 复用 `wasmtime_wasi::p3` 的 `cli`、`clocks`、`random`；
   - **不注册**默认的 OS `filesystem`，改为把自定义 `NanocellFsState` 注册进 `wasmtime_wasi::p3::bindings::filesystem::{preopens, types}::add_to_linker`（同时为兼容旧版 `wasm32-wasip2` 第三方工具，可选补一层 `p2` filesystem 桥接）。
2. **直接复用已踩平的 WASI 语义**：
   - **Preopen 规则**：完全沿用我们在 TS 版验证通过的 `buildPreopenDirectories(vfs, cwd, devfs)` 策略——`cwd != '/'` 时暴露 `[cwd, "."]` + 根目录顶层目录 + `/dev`，彻底避免 `wasi-libc` `/` 与 `.` 前缀冲突；
   - **时间与元数据**：完整实现 `set_times` / `set_times_at`、`metadata_hash` / `metadata_hash_at`；
   - **Open-unlink 语义**：`Descriptor` 资源直接绑定 SQLite VFS 的 `ino` 句柄与引用计数；
   - **同步一致性**：因为 VFS 就在同一进程 Rust 内存/SQLite 中，`write_via_stream` 边拉流边落盘，且父子进程共享同一个 `Arc<Mutex<VfsBackend>>`，天然强一致、无跨语言排空竞态。
3. **内置 `VirtualDeviceRegistry` (`devfs`)**：
   - 原样移植 [devices.ts](file:///Users/bigorangeqwq/projects/nanocell/packages/wasi-host/src/devices.ts)：
     - `/dev/null`、`/dev/zero`、`/dev/full`（在 `write_via_stream` 拉取首个字节前立即 drop 写流并返回 `ErrorCode::InsufficientSpace`）、`/dev/urandom` & `/dev/random`（支持确定性 `random_seed`）、`/dev/tty`（`ErrorCode::NoSuchDevice`）；
     - `/dev/stdin` (`/dev/fd/0`)、`/dev/stdout` (`/dev/fd/1`)、`/dev/stderr` (`/dev/fd/2`)；
     - 每个子进程持有轻量 overlay 映射表，把继承的 `extra_fds`（`fd >= 3`）绑定为 `/dev/fd/<n>` 内存流管道；
     - 支持宿主通过 N-API 注册自定义虚拟设备。

### 3.3 跨组件进程拼装（`nanocell:host/process`）

1. **直接复用现有 WIT**：通过 `wasmtime::component::bindgen!` 加载 [packages/runtime-brush/rust/wit/world.wit](file:///Users/bigorangeqwq/projects/nanocell/packages/runtime-brush/rust/wit/world.wit)，**现有的 `nanocell-brush-probe.wasm` 零修改即可直接接入**！
2. **纯 Rust Tokio 管道**：
   - 每个 `Child` 资源在 Rust 侧对应一个 `tokio::spawn` 的异步 Wasmtime 组件任务 + 有界内存通道（`stdin` / `stdout` / `stderr` / `extra_fds` 均为 64 KiB `VecDeque` + `tokio::sync::Notify`）；
   - `wait_progress(since_seq)` 直接监听 `tokio::sync::watch::Receiver<u64>`，无轮询、微秒级唤醒；
   - **后续优化（Phase 4 可选）**：待迁移稳定后，可把 `nanocell:host/process` 升级为纯 WASI 0.3 原生 `stream<u8>` 直传，连 `brush` 侧的 `drive_child` 轮询循环都彻底消掉，实现真正的零拷贝异步流管道。
3. **JS `HostCommandBus` 回调桥接**：
   - 当命令未命中 Rust `WasmRegistry` 时，回落到通过 `napi-rs` v3 `ThreadsafeFunction` 绑定的 JS `HostCommandBus`（让 `node`/`qjs`/`python3` 及用户注册的 TS 工具继续无缝工作）。
4. **`grep` 兼容适配器**：
   - 将 [grep-adapter.ts](file:///Users/bigorangeqwq/projects/nanocell/packages/runtime-brush/src/grep-adapter.ts)（约 350 行）原样移植进 `crates/nanocell-engine/src/grep_adapter.rs`，依然 100% 驱动 `rg.wasm`，保持 4 套 `grep` 套件 **114/114 (100%)**。

### 3.4 SQLite VFS 架构与 L1 / L3 共享策略（最关键决策）

为保证 **L2 热路径零跨语言开销**，同时让 **L1 QuickJS、L1 Monty、可选 L3 `unkernel` 看到同一份 VFS**：

- **单一真相源在 Rust (`crates/nanocell-vfs`)**：
  - 使用 `rusqlite`（带 `bundled` feature，零系统 SQLite 依赖），**100% 沿用 [schema.ts](file:///Users/bigorangeqwq/projects/nanocell/packages/vfs/src/schema.ts) 的 `VFS_SCHEMA_SQL` v1 表结构**（`vfs_meta`, `vfs_nodes`, `vfs_dirents`, `vfs_blobs`, `vfs_chunks`, `vfs_changes`, `vfs_snapshots`, `vfs_whiteouts`）；
  - 同一份 `.db` 文件可被旧 TS `SqliteVfs` 和新 Rust `SqliteVfs` 互读互写；
  - 完整实现 `SqliteVfs`、`OverlayVfs`（lowerDir 宿主只读层 + SQLite upper 层 + `diffFromHost` / `commitToHost`）、`PolicyVfs`（含 `resolveExplicitAccess` 与 symlink 逃逸防护）。
- **如何与 TS 侧 L1 / L3 共享**：
  - `nanocell-napi` 把 Rust VFS 实例包装为同步 JS `NativeVfsProxy`（实现 TS 的 `InodeVfs` 接口）；
  - L1 QuickJS、L1 Monty、L3 `NanocellUnkernelFs` 全部照旧接收一个 `Vfs` 对象（传入 `NativeVfsProxy`），**一行代码都不用改**！
  - 收益：高频的 L2 Bash/RIIR 读写（如 `rg` 扫几千个文件、`sort`/`awk` 读写）100% 在 Rust 内部完成，零 N-API 调用；低频的 L1/L3 文件访问通过同步 N-API 访问同一份内存/SQLite 状态，无需多连接锁协调。

### 3.5 内存预算与单进程硬抢占超时

1. **Wasmtime `Config` 推荐基线**：
   ```rust
   let mut config = Config::new();
   config.async_support(true);
   config.wasm_component_model_async(true);
   config.epoch_interruption(true);
   config.memory_init_cow(true);
   // 默认采用 OnDemand 分配器避免在受限容器触发 ulimit -v；
   // 高并发服务器场景可通过配置切换到 PoolingAllocationConfig（如 32 槽 × 64 MiB）
   ```
2. **硬内存限额**：
   - 每个 `Store` 挂载 `StoreLimitsBuilder::new().memory_size(max_mem).instances(64).tables(64).build()`，防止恶意或 Bug Wasm 组件 OOM 拖垮宿主进程。
3. **单进程硬超时（替代 `worker_threads`）**：
   - 全局启动一条轻量的 10 ms epoch ticker 线程（`engine.increment_epoch()`）；
   - 每个 `Store` 设置 `store.epoch_deadline_async_yield_and_update(1)`；
   - 顶层 `exec` 包在 `tokio::time::timeout(timeout, run_fut)` 内：一旦超时（无论是 `while true; do :; done` CPU 死循环还是 `sleep 3600`），`timeout` drop future → Wasmtime 安全清理 fiber 与所有子组件任务 → 触发 VFS 原子回滚。
   - **完全不再需要 `worker_threads` 隔离进程来强杀同步死循环**。

---

## 4. 分阶段实施路线图与验收门禁

采用 **“PoC 实测先行 → 核心引擎 → N-API 接入 → 灰度切换 → 清理旧层”** 的稳健节奏，每阶段均有硬性 Go/No-Go 门禁：

### Phase 0：最小可行 PoC & 真实性能摸底（1–2 天）
- **内容**：在独立实验目录建立最小 Rust crate，引入 `wasmtime = "51"` + `wasmtime-wasi = { version = "51", features = ["p3"] }`，直接加载现有的 `nanocell-brush-probe.wasm` + `coreutils.wasm`（先用极简内存 map 模拟 VFS），跑通：
  1. `printf "b\na\nb\n" | sort | uniq -c`
  2. `while true; do :; done` 100ms `epoch_interruption` 硬打断
  3. 首次 AOT `.cwasm` 编译 + 第二次 `deserialize_file` `mmap` 加载
- **Go/No-Go 验收门禁**：
  - [ ] 现有 `wasm32-wasip3` 二进制零重编直接跑通；
  - [ ] 实测常驻 RSS（`brush` + `coreutils`）**< 30 MB**；
  - [ ] 4 级管道平均延迟 **< 20 ms**；
  - [ ] `while true; do :; done` 100ms 内干净中断、无内存/句柄泄漏。

### Phase 1：`crates/nanocell-vfs`（3–4 天）
- **内容**：
  - 用 `rusqlite` 实现 `SqliteVfs`（严格兼容 `VFS_SCHEMA_SQL` v1）、`OverlayVfs`、`PolicyVfs`（含符号链接越界拦截与 `resolveExplicitAccess`）；
  - 实现 `VirtualDeviceRegistry`（`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`+seed, `/dev/tty`, `/dev/stdin|stdout|stderr`, `/dev/fd/<n>`）。
- **验收门禁**：
  - [ ] 移植 `@nanocell/vfs` 全部 23 项单测 + 7 项 fuzzer（随机操作序列对拍）+ 4 项 `devfs` 测试；
  - [ ] 与 TS `SqliteVfs` 互读同一个 `.db` 文件通过一致性校验。

### Phase 2：`crates/nanocell-engine`（4–5 天）
- **内容**：
  - 实现 Wasmtime 51 `p3` 自定义 `HostDescriptor` + `Preopens` 绑定；
  - 实现 `EngineRegistry` + AOT `.cwasm` 磁盘缓存；
  - 实现 `nanocell:host/process`（含 `extra-fds` `/dev/fd/<n>` 进程替换）与 `grep_adapter.rs`；
  - 接入 `epoch_interruption` 硬超时、原子快照回滚、结构化 `AuditEvent`。
- **验收门禁**：
  - [ ] 用独立 Rust runner 直接跑 `vercel-labs/just-bash`（981 例）与 `oils/spec`（598 例）：
    - `just-bash` **≥ 939 / 981（95.7%）**，0 超时 0 异常；
    - `oils/spec` **≥ 520 / 598（87.0%）**；
  - [ ] 20 次 4 级管道压测：RSS 稳定、延迟 **< 15 ms**。

### Phase 3：`crates/nanocell-napi` & `@nanocell/core` 接入（2–3 天）
- **内容**：
  - 用 `napi-rs` v3 实现 `NativeCell`、`NativeVfsProxy`、`registerWasm`、`registerTool` (`ThreadsafeFunction`)、`registerDevice`、`snapshot`/`rollback`/`diff`/`commitToHost`；
  - `@nanocell/core` 增加 `backend?: 'wasmtime' | 'jco'`（默认 `'wasmtime'`），平滑接入 L1 QuickJS、L1 Monty、可选 L3 `unkernel`；
  - CLI 去掉 Node 24 JSPI 自举重启逻辑（仅在显式选用 `backend: 'jco'` 时才需 JSPI）。
- **验收门禁**：
  - [ ] 全仓 7 个包 **81/81** 测试在 **普通 `node`（无 `--experimental-wasm-jspi`）** 下全绿；
  - [ ] Node 进程加载全套 L1+L2 实测净增 RSS **≤ 25–30 MB**。

### Phase 4：多平台打包、独立 CLI 与清理（2 天）
- **内容**：
  - 配置 `@napi-rs/cli` + GitHub Actions 构建矩阵（`darwin-arm64`, `darwin-x64`, `linux-x64-gnu`, `linux-arm64-gnu`, `linux-x64-musl`, `win32-x64-msvc`）通过 `optionalDependencies` 分发；
  - 清理 `packages/runtime-brush/generated/toolbox/*/*.js` 巨型 `jco` 产物，仅保留精简的纯 `.wasm` 文件；
  - 可选产出零 Node 依赖的独立 `nanocell` Rust CLI 二进制。

---

## 5. 风险矩阵与应对策略

| 风险点 | 影响 | 缓解与回退方案 |
|---|---|---|
| **Wasmtime 51 `p3` filesystem trait 细节变更或边界 Bug** | Phase 0/2 开发受阻 | Phase 0 先用最小 PoC 验证 `p3` trait 签名；如遇 Wasmtime `p3` 某方法缺陷，可局部降级或锁版本，同时保留 `backend: 'jco'` 作为兜底对照 |
| **原生二进制体积偏大（含 Cranelift 约 12–18 MB）** | 影响 `npm install` 下载时间 | 通过 `optionalDependencies` 只下载当前平台 1 个包；Release 构建开启 `lto = "thin"`, `opt-level = "s"`, `strip = true`；同时去掉了 7 个 `jco` 产物总计 ~6 MB JS 胶水，净增可控 |
| **跨平台构建/ABI 兼容（glibc vs musl / Windows）** | CI 发布复杂 | 沿用 `napi-rs` v3 官方标准 CI 模板 + `rusqlite` `bundled` 静态编入 SQLite，零系统动态库依赖 |
| **JS 宿主回调（`registerTool`）死锁风险** | `ThreadsafeFunction` 回调重入 Rust VFS 锁 | Rust 侧调出 JS `ThreadsafeFunction` 前**绝不持有 VFS Mutex 锁**；所有 `exec` 运行在 Tokio 工作线程，永不阻塞 Node 主事件循环 |
| **`wasmtime` 虚拟内存预留触发受限容器 `ulimit -v`** | 部分云函数/容器报 OOM | 默认使用 `OnDemand` + `memory_init_cow(true)` 而非大槽位 Pooling；提供显式 `pooling: true` 开关给高并发服务 |
