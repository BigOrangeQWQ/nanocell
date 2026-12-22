# Per-Execution Policy Override Over Scoped Policy View Handles in FFI

Status: accepted

In the TypeScript SDK, `cell.withPolicy(policy)` returns a lightweight `NanocellPolicyView` wrapper object sharing the underlying VFS and mount table under an independent `PolicyVfs`. In `nanocell-ffi`, we instead expose `nanocell_session_set_fs_policy` for hot-updating the session's default policy and an optional `fsPolicyOverride` field on `SessionExecRequest` for zero-copy per-execution policy isolation.

## Considered Options

- **Session hot-update + per-execution `fsPolicyOverride`**: Zero additional handle types; concurrent executions on the same session can each run under independent `PolicyVfs` rules over the shared live mount table.
- **Dedicated `NanocellPolicyViewHandle` child handle**: Mirrors `cell.withPolicy()` 1:1 but introduces parent-child handle lifetime ordering across foreign FFI boundaries and duplicates the entire VFS/exec API surface for view handles.

## Consequences

- Keeps the C-ABI handle graph flat (`Runtime`, `Session`, `Abort`) with no cross-handle destruction ordering hazards.
- Intentional API divergence from the TypeScript SDK: cross-language developer documentation must explicitly note how to map `cell.withPolicy()` patterns onto `fsPolicyOverride` and `NANOCELL_VFS_FLAG_PRIVILEGED`.
