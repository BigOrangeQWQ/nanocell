# Nanocell

A local-first, containerless two-layer sandbox for AI agents built over a transactional virtual filesystem and uniform capability policies.

## Language

### Core Topology

**Core Sandbox**:
The containerless pure-Rust execution layer (`core`) combining in-process scripting runtimes with the WASI 0.3 shell and CLI toolbox over the **Session** virtual filesystem.
_Avoid_: L1, L2, embedded tier, local tier

**OS Sandbox**:
The optional outer operating-system-level sandbox layer (`os`) providing full OS or Linux container/VM isolation when workloads exceed the **Core Sandbox**.
_Avoid_: L3, fallback VM, Linux tier

**Wasm-Linux Backend**:
The portable **OS Sandbox** backend running a Linux userland inside a WebAssembly virtual machine with identical POSIX semantics across host operating systems.
_Avoid_: Linux VM, unkernel backend, JSPI backend

**Native OS Backend**:
The **OS Sandbox** backend providing an isolated POSIX execution environment through the host operating system's native sandboxing or OS-level subsystem facilities rather than a WebAssembly virtual machine.
_Avoid_: Host driver, local sandbox, OS driver

**Runtime**:
The process-wide execution host shared across multiple **Sessions**, owning pooled execution engines and compiled component caches.
_Avoid_: Engine, global context, host

**Elastic Memory Pool**:
The process-wide linear memory budget shared dynamically across concurrent executions within a **Runtime**, enforcing both an aggregate ceiling and a per-execution cap.
_Avoid_: Global heap, memory quota, Wasm limit

**Session**:
An isolated sandbox **Workspace** and aggregate root owning its filesystem state, mount table, access policies, and registered tool catalogs.
_Avoid_: Cell, sandbox instance, container

**Workspace**:
The primary working directory inside a **Session** where agent commands execute by default and where tracked workspace changes live.
_Avoid_: Project dir, working folder, root

### Mounts & Versioning

**Host Mount**:
A host directory attached into a **Session** mount table in either read-only or Copy-on-Write mode.
_Avoid_: Bind mount, folder share, host dir

**Overlay**:
The isolated writable upper layer of a Copy-on-Write **Host Mount** that holds staged additions, modifications, and deletions until explicitly committed to or discarded from the host directory.
_Avoid_: Diff layer, scratch layer, shadow dir

**Memory Mount**:
An ephemeral in-memory filesystem branch attached inside a **Session** (such as `/tmp`) that never persists to disk and never enters an **Overlay**.
_Avoid_: Ramdisk, temp folder, cache mount

**Alias Mount**:
An additional mount path pointing to the exact same underlying **Host Mount** instance with zero duplication.
_Avoid_: Mirror mount, symlink mount, hard mount

**Virtual Mount**:
A read-only directory attached inside a **Session** (such as synthesized command stubs, tool catalogs, or runtime standard libraries) that is excluded from snapshots, diffs, revision tracking, and garbage collection.
_Avoid_: Synthetic dir, pseudo fs, stub mount

**Composite Snapshot**:
A point-in-time checkpoint spanning a **Session** root filesystem and its tracked writable mounts while excluding **Virtual Mounts** and **Alias Mounts** (with snapshot diffs additionally excluding `tmpfs` and the `/host` discovery namespace).
_Avoid_: Full backup, global snapshot, checkpoint

### Access Control

**Policy-Enforced Access**:
Filesystem access evaluated against a **Session** path capability policy (`rw`, `ro`, `list`, or `deny`), matching the exact permissions visible to sandboxed code.
_Avoid_: Restricted mode, sandboxed read, guarded access

**Privileged Access**:
Host-trusted filesystem access that operates directly on the underlying mount table, bypassing capability policy checks and policy denial auditing.
_Avoid_: Root access, admin mode, unsafe access

### Host Extensibility

**PTC Tool**:
A structured, binary-safe host capability exposed to in-process code runtimes under a two-tier namespace catalog.
_Avoid_: Function tool, in-process tool, callback tool

**WIT PTC Tool**:
A typed **PTC Tool** reflected directly from a WebAssembly component interface and executed natively inside the sandbox without host callback marshaling.
_Avoid_: Wasm tool, component tool, native PTC

**Staged Tool**:
An external host capability whose declared filesystem inputs and outputs are safely exported to an isolated host staging directory, executed by the host, and atomically committed back into the **Session**.
_Avoid_: Heavy tool, external binary, sidecar tool

**Shell Command**:
A host-provided command invoked by name from shell pipelines inside a **Session**, communicating through exit codes and standard I/O streams.
_Avoid_: CLI tool, host binary, shell plugin
