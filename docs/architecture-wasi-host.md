# `@nanocell/wasi-host` — Host Framework ("Userspace Microkernel") Architecture

## 1. Why a Formal Host Framework Layer?

In a kernel-free TypeScript sandbox (`nanocell`), there are no Linux namespaces, cgroups, seccomp, or netfilter. **The TS Host Framework layer *is* the userspace microkernel.** Every WASI 0.3 component (`brush`, future Rust/Python/WASM tools) and JS isolate (`runtime-quickjs`) interacts with the outside world strictly through this layer.

Ad-hoc glue inside individual runtimes breaks down quickly under real workloads (as seen during our first WASI 0.3 E2E pass: write-then-read stream drain races, dangling readers on exit, lack of timeout/FD limits). Centralizing host semantics into `@nanocell/wasi-host` ensures strict invariants tested once and reused everywhere.

---

## 2. Package Boundaries

```text
packages/
  vfs/              # Storage primitives: SqliteVfs, OverlayVfs, MemoryVfs, MountVfs
  wasi-host/        # Userspace microkernel / host framework (all host invariants live here)
  runtime-quickjs/  # L1: thin wrapper using vfs + wasi-host Policy/ToolBus
  runtime-brush/    # L2: thin wrapper shipping brush.wasm + calling wasi-host
  runtime-wasm-os/  # L3: unkernel adapter syncing against vfs
  core/             # Workspace lifecycle, tiered routing (L1 -> L2 -> L3), CLI entry
```

---

## 3. Six Core Subsystems of `@nanocell/wasi-host`

### 3.1 Handle Table & Descriptor State Machine (`fs/`)
Every WASI 0.3 `Descriptor` is managed inside a per-execution `HandleTable`:
- **States**: `Open` -> `Closing` (draining active write streams) -> `Closed`.
- **FD Quota**: Enforces `maxOpenHandles` (default e.g. `256`) to prevent FD exhaustion.
- **Read-Your-Own-Writes without Self-Deadlock**:
  - Track active writes per handle.
  - When a handle transitions to `Closing` (guest dropped/closed it while `writeViaStream` is still draining the final chunk), subsequent `openAt` / `stat` / `read` on the same path awaits **only `Closing` writes** to settle — never blocking on a concurrently open sibling handle.
- **Deterministic Teardown**: On execution end, trap, or timeout, all open handles transition to `Closed` and any pending stream readers are disposed cleanly.

### 3.2 Stream Primitives (`streams/`)
Isolates `jco` / `preview3-shim` ABI details behind audited, cancellable primitives:
- **`HostByteSink`**: Consumes guest `stream<u8>` directly via bounded `read({ count })` chunks (no extra `ReadableStream` buffering layer), enforces `maxBytes` truncation, supports live `onChunk` callbacks for streaming UI/agent output, and honors `AbortSignal`.
- **`HostByteSource`**: Pulls chunks lazily from `Vfs.readAt(path, offset, chunkSize)` with clean cancellation when the guest drops the read stream early (e.g., `head -n 1`).
- **`HostErrorMapper`**: Translates internal `VfsError` / `PolicyError` strictly into standard WASI `ErrorCode` tags, never leaking host paths or stack traces.

### 3.3 Capability Policy Guard (`policy/`)
Deny-by-default wrapper enforced before any I/O touches VFS or network:
- **Filesystem Policy (`PolicyVfs`)**: Path-prefix rules (`read-only`, `read-write`, `deny`), symlink boundary enforcement, quota guardrails.
- **Network Policy (for `wasi:http` & L1 `fetch`)**: Domain allowlists, private-IP / SSRF blocking, response size & rate limits, and **host-side Secret injection** (API keys/tokens are attached by the host on matching domains and never enter sandbox memory or env).

### 3.4 Execution Lifecycle & Guardrails (`runtime/`)
Each invocation runs inside a scoped `HostExecution`:
- **Timeout & Cancellation**: Supports `timeoutMs` + external `AbortSignal`; triggers `instance._util.stop()` and disposes all host streams/handles deterministically.
- **Exact Exit Semantics**: Captures WASI 0.3 `exit-with-code` (`0..255`) without clamping to `1`.
- **Zero-Leak Invariant**: After `run()` settles (success, non-zero exit, trap, or timeout), zero active timers, streams, or handles remain.

### 3.5 External Tool & Command Bus (`bus/`)
Unified async dispatch contract shared across L1 and L2:
- L1 (`runtime-quickjs`): `await tools.call(name, args)`
- L2 (`runtime-brush`): unresolved external commands routed via our `brush-core` fork's `ProcessLauncher::accepts_unresolved_commands()` hook -> `HostCommandBus` (routing `git` -> `isomorphic-git`, custom agent tools -> L1, heavy POSIX binaries -> L3 `unkernel`).

### 3.6 Structured Audit & Observability (`audit/`)
Every host boundary crossing (FS mutation, command dispatch, policy denial, HTTP request, truncation, timeout) emits a structured `AuditEvent` that can be streamed in real time or persisted into the same workspace SQLite `.db` for deterministic replay and debugging.

### 3.7 Userspace Virtual Device Layer (`devices.ts` / `devfs`)
Pluggable `VirtualDeviceRegistry` mounted seamlessly inside `HandleTable` and exposed via preopens (`/dev`):
- **Standard POSIX byte devices**: `/dev/null`, `/dev/zero`, `/dev/full` (`ENOSPC` via `insufficient-space`), `/dev/urandom` & `/dev/random` (crypto or optional deterministic `randomSeed`), `/dev/tty` (`ENXIO`).
- **Process stdio & FD aliases**: `/dev/stdin` (`/dev/fd/0`), `/dev/stdout` (`/dev/fd/1`), `/dev/stderr` (`/dev/fd/2`).
- **Per-child streaming virtual pipes (`/dev/fd/<n>`)**: Isolated child overlays (`createChildOverlay()`) bind `AsyncByteQueue` pipes for inherited extra FDs (`nanocell:host/process`), enabling true streaming cross-component `<(...)` and `>(...)` process substitution without L3 Linux.
- **Custom host devices**: `host.devices.register('/dev/...', spec)` / `cell.registerDevice(...)` for Plan 9 style virtual files, governed by explicit `PolicyVfs` rules (`resolveExplicitAccess`).

---

## 4. Verification Matrix for `@nanocell/wasi-host`

Before upper runtimes rely on it, `@nanocell/wasi-host` must pass a dedicated concurrency & fault-injection test suite:
1. Write-close-immediately-read ordering (100x stress loop).
2. Concurrent open write handle + open read handle on the same file (must not deadlock).
3. Early stream cancellation (`head -n 1` on a multi-MB CAS file).
4. Hard timeout mid-execution (`while true; do :; done`) verifying clean disposal and zero leaked handles.
5. `maxOpenHandles`, `maxOutputBytes`, and `PolicyVfs` read-only / deny enforcement.
