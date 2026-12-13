# Nanocell 性能与内存优化计划

> 目标：在保持跨平台、强隔离、SQLite 毫秒级快照/回滚与统一 `PolicyVfs` 语义的前提下，逐步将运行时内存占用与子进程延迟压到接近原生 `bwrap` 的体验。

---

## 1. 当前实测基线（Node 24.15 + `jco 1.43` + WASI 0.3 RIIR）

测试环境：macOS arm64，Node.js `v24.15.0` (`--experimental-wasm-jspi --expose-gc`)，SQLite `:memory:` VFS。

| 阶段 | RSS 总内存 | 相对空 Node 净增 | V8 Heap | External | 耗时 |
|---|---:|---:|---:|---:|---:|
| 0. 空 Node 24 基线 | 63.0 MB | 0 MB | 6.0 MB | 2.1 MB | — |
| 1. 加载 `brush.wasm`（3.8 MB，冷） | 97.2 MB | +34.2 MB | 9.4 MB | 5.7 MB | 35.7 ms |
| 2. `brush` 热启动（`echo hello`） | 97.5 MB | +34.5 MB | 9.4 MB | 5.7 MB | **2.7 ms** |
| 3. + `coreutils.wasm` 78 合 1（7.7 MB，冷） | 131.2 MB | +68.2 MB | 12.9 MB | 18.4 MB | 71.9 ms |
| 4. `cat \| sort \| uniq -c`（热，3 进程） | 137.8 MB | +74.8 MB | 13.4 MB | 20.8 MB | 55.3 ms |
| 5. 全部 6 个 RIIR 加载完毕（`brush` + `coreutils` + `rg` + `sed` + `awk` + `diff` + `jq`） | 162.5 MB | +99.5 MB | 20.2 MB | 11.9 MB | 159.3 ms |
| 6. 连续 20 次 4 级管道（80 个子进程）+ GC | 201.0 MB | +138.0 MB | 21.7 MB | 19.9 MB | 平均 79.8 ms |

### 瓶颈根因拆解

1. **V8 Wasm JIT 代码页膨胀（最大头，占净增 ~85%）**：V8 对 21 MB 总计 `.wasm` 字节码执行 Liftoff + TurboFan 两阶段 JIT，机器码页通常膨胀 5–8 倍，且常驻在进程地址空间里。
2. **78 合 1 `coreutils.wasm` 过重**：全量 `feat_wasm`（7.7 MB）拉入了 `fluent` 本地化、`icu`、`bigdecimal` 等重依赖；单次实例化 ~15–18 ms，单独吃掉 ~34 MB RSS。
3. **每个子命令需经 JS `jco` 实例化与事件循环调度**：单条命令/管道（20–80 ms）对 LLM 单次调用无感，但在 bash 紧循环（如 `for i in $(seq 1 300); do cut ...; done`）中会放大为秒级。
4. **CPU 硬抢占目前依赖 `worker_threads`**：V8 不暴露 Wasm Fuel/Epoch 抢占接口，同步死循环只能通过协作式 deadline 或独立 Worker 硬杀兜底。

---

## 2. 已落地的低成本优化

- `packages/wasi-host/src/streams.ts`：`detachIfSharedView` 独占缓冲区零拷贝快路径；`HostByteSink` 单块输出直接返回原 `Uint8Array`，消除二次拼接。
- `packages/wasi-host/src/host.ts` / `packages/runtime-brush/src/toolbox.ts`：`WebAssembly.Module` 与动态 `import()` 按需懒加载并常驻缓存。
- `packages/runtime-brush/rust/src/main.rs`：基于去重空闲任务集合（`IDLE_STATE`）+ 单调序号 `get_progress_seq()` / `wait_progress()` 的零轮询 N 级管道调度，避免 busy-wait 与丢失唤醒。

---

## 3. 分阶段优化路线图

### Phase 1 — 纯 TS / Wasm 零原生依赖瘦身（优先配合整体闭环）

- **L1 QuickJS 吸收高频轻调用**：简单 JSON/文本/JS 工具走 `@nanocell/runtime-quickjs`（`.wasm` ~400 KB、常驻 2–5 MB），避免唤醒 L2 `brush` 与 RIIR 工具箱。
- **`coreutils.wasm` 拆冷热包**：拆成高频轻包（~15–20 个核心命令：`cat`/`ls`/`cp`/`mv`/`rm`/`mkdir`/`touch`/`head`/`tail`/`wc`/`sort`/`uniq`/`cut`/`tr`/`tee`/`ln`/`sleep`/`yes`/`base64`/`sha256sum`，去除 `bigdecimal`/`icu` 重依赖，目标 ~1.5–2 MB）+ 冷门懒加载包。
- **`WasmModuleLoader` 空闲 LRU 淘汰**：对 `rg` / `diff` / `awk` / `sed` / `jaq` 增加空闲 TTL（如 60–120s 无调用释放模块引用），让 V8 GC 回收冷门工具的 JIT 机器码页。
- **预期收益**：日常会话净增 RSS 压到 **~35–55 MB**，高频 `coreutils` 热启动降至 **~5–8 ms**。

### Phase 2 — 原生 Rust `Wasmtime` 微内核后端（`@nanocell/wasi-host-native`，核心突破）

保持上层 `@nanocell/vfs` 语义、7 个已编译 `wasm32-wasip3` `.wasm` 组件与 TS API **完全不变**，为 `@nanocell/wasi-host` 增加可选原生后端（自动探测加载，缺失预编译包时无缝回退当前纯 TS `jco` 后端）：

- **引擎与绑定**：`wasmtime 51+`（原生 `wasmtime-wasi::p3`）+ `napi-rs 3`。
- **AOT `.cwasm` + `mmap` 只读代码页**：首次安装/启动预编译 `.wasm -> .cwasm`，运行时 `Component::deserialize_file()` 直接映射 OS page cache，彻底绕开 V8 Liftoff/TurboFan 内存膨胀，也去掉 Node `--experimental-wasm-jspi` 参数依赖。
- **`InstancePre` 池化 + 纯 Rust `tokio` 管道**：子进程实例化不经 V8，`cat | sort | uniq -c | awk` 全程在 Rust 内存直连；仅用户注册的 TS `HostCommandBus` 工具跨 NAPI 回调 JS。
- **原生 `epoch_interruption` / `fuel` 硬抢占**：同步死循环微秒级硬杀，彻底退役 `worker_threads` 隔离层与 `brush` 协作式 deadline 补丁。
- **共享 SQLite Schema 的 Rust VFS**：用 `rusqlite` 直接读写与 `@nanocell/vfs` 100% 相同的 SQLite 表结构（`vfs_nodes` / `vfs_dirents` / `vfs_chunks` / `vfs_snapshots`，WAL 模式）并内置 Rust 版 `PolicyVfs`，使 Wasm 文件 I/O 零次跨 NAPI。
- **预期收益**：
  - 常驻净增内存：**138 MB -> 15–30 MB**
  - 单次子进程启动：**15–20 ms -> 0.3–1 ms**
  - 4 级管道总耗时：**~80 ms -> 3–8 ms**

### Phase 3 — Linux 宿主机混合加速（可选 L3 / Server 模式）

- 在统一 `nanocell` VFS / Policy / Snapshot 契约下，针对 L3 原生 Linux ELF / Python / Git 重活：
  - Linux 宿主且具备 user namespace 时优先走 `bwrap` 原生沙箱（近 0 额外内存）；
  - macOS / Windows / 无内核特权容器自动回退到 `@nanocell/runtime-wasm-os`（`unkernel` Wasm-Linux）。

---

## 4. 验收基准（回归门禁）

实施每个阶段前均以同一套基准脚本对比：
1. 空载启动 RSS、`brush` 冷/热启动延迟（`echo hello`）；
2. 全工具加载后 RSS 与连续 20 次 4 级管道（`cat | sort | uniq -c | awk`）平均/P50 耗时及 GC 后 Heap 稳定性；
3. 同步死循环 `while true; do :; done` 熔断延迟与原子回滚正确性；
4. 全仓测试套件 100% 通过。
