# Session-Centric C-ABI Aggregate Root

Status: accepted

Across the TypeScript SDK and N-API layer, Nanocell exposes standalone filesystem handles (`NativeVfs`, `OverlayVfs`, `MountVfs`) alongside the high-level sandbox facade. For `nanocell-ffi`, we keep `NanocellSessionHandle` as the sole workspace aggregate root rather than exporting standalone VFS or overlay handles.

## Considered Options

- **Session-centric aggregate root**: All filesystem operations, mounts, Copy-on-Write overlay commits/diffs/discards, snapshots, and policy controls hang off `NanocellSessionHandle`.
- **Standalone VFS and overlay handles**: Export independent `NanocellVfsHandle` and `NanocellOverlayHandle` objects that can outlive or be injected into sessions.

## Consequences

- Eliminates cross-FFI pointer aliasing, lock-order deadlocks, and foreign-GC destruction order bugs between sessions and borrowed storage handles.
- Standalone VFS usage without the execution runtime remains a Rust (`nanocell-vfs`) and Node.js (`@nanocell/vfs`, `@nanocell/native`) capability rather than a C-ABI contract.
- Multi-policy isolation over a shared workspace is modeled inside a session (policy hot-update or per-execution/scoped views) instead of sharing one raw VFS handle across separate sessions.
