//! Unified read-only virtual stdlib layer (`/usr/lib/nanocell`) shared by Monty & QuickJS.
//!
//! - **Option A (default)**: Every file under `crates/nanocell-core/stdlib/{py,js}/...` is
//!   discovered automatically by `build.rs` and mounted read-only as a virtual directory at
//!   `/usr/lib/nanocell` (excluded from snapshots, diffs, and SQLite persistence).
//! - **Option B (extensible)**: Hosts can mount external module directories read-only at
//!   `/usr/lib/nanocell/ext/py`, `/usr/lib/nanocell/ext/js`, or directly override
//!   `/usr/lib/nanocell/py` / `/usr/lib/nanocell/js` (or configure `PYTHONPATH` / `NODE_PATH`).

use std::collections::BTreeMap;
use std::path::Path;

use nanocell_vfs::{
    FsAccessLevel, MountVfs, OverlayVfs, OverlayVfsOptions, PolicyVfs, PolicyVfsOptions,
    VfsError, VfsErrorCode, VfsResult, normalize_path,
};

include!(concat!(env!("OUT_DIR"), "/stdlib_files.rs"));

/// Root virtual mount point for built-in runtime libraries.
pub const STDLIB_MOUNT_POINT: &str = "/usr/lib/nanocell";
const STDLIB_MOUNT_PREFIX: &str = "/usr/lib/nanocell/";
/// Built-in Python stdlib root inside VFS.
pub const PY_STDLIB_DIR: &str = "/usr/lib/nanocell/py";
/// Optional external Python stdlib extension mount point (searched before `PY_STDLIB_DIR`).
pub const PY_EXT_STDLIB_DIR: &str = "/usr/lib/nanocell/ext/py";
/// Built-in JS/TS stdlib root inside VFS.
pub const JS_STDLIB_DIR: &str = "/usr/lib/nanocell/js";
/// Optional external JS/TS stdlib extension mount point (searched before `JS_STDLIB_DIR`).
pub const JS_EXT_STDLIB_DIR: &str = "/usr/lib/nanocell/ext/js";

/// Return all built-in stdlib files as `(relative_path_under_stdlib_mount, content)` pairs.
pub fn builtin_stdlib_files() -> Vec<(String, String)> {
    BUILTIN_STDLIB_FILES
        .iter()
        .map(|(rel, content)| ((*rel).to_string(), (*content).to_string()))
        .collect()
}

/// Return all built-in stdlib files as a deterministic map (useful for N-API / TS mounts).
pub fn builtin_stdlib_file_map() -> BTreeMap<String, String> {
    BUILTIN_STDLIB_FILES
        .iter()
        .map(|(rel, content)| ((*rel).to_string(), (*content).to_string()))
        .collect()
}

/// Look up a built-in stdlib file by its absolute VFS path (e.g. `/usr/lib/nanocell/js/path.js`).
///
/// Used as a zero-allocation fallback when in-process runtimes execute against a standalone VFS that
/// did not explicitly mount `/usr/lib/nanocell`. Callers should always check the live VFS first
/// so external mounts / overrides take precedence.
pub fn lookup_builtin_stdlib_file(abs_vfs_path: &str) -> Option<&'static str> {
    let rel = abs_vfs_path.strip_prefix(STDLIB_MOUNT_PREFIX)?;
    BUILTIN_STDLIB_FILES
        .binary_search_by_key(&rel, |(k, _)| *k)
        .ok()
        .map(|idx| BUILTIN_STDLIB_FILES[idx].1)
}

/// Check if an absolute VFS path is a directory within the built-in static stdlib tree (O(log N)).
pub fn is_builtin_stdlib_dir(abs_vfs_path: &str) -> bool {
    if abs_vfs_path == STDLIB_MOUNT_POINT {
        return true;
    }
    let Some(rel) = abs_vfs_path.strip_prefix(STDLIB_MOUNT_PREFIX) else {
        return false;
    };
    let idx = BUILTIN_STDLIB_FILES.partition_point(|(k, _)| *k <= rel);
    BUILTIN_STDLIB_FILES
        .get(idx)
        .is_some_and(|(k, _)| k.len() > rel.len() && k.starts_with(rel) && k.as_bytes()[rel.len()] == b'/')
}

/// Mount the built-in read-only virtual stdlib tree at `/usr/lib/nanocell`.
///
/// Mounted via `MountVfs::mount_virtual_files` so it is read-only (`0o644`), visible across
/// Core Sandbox runtimes, and excluded from snapshots, diffs, revisions, and SQLite persistence.
pub fn mount_builtin_stdlib(mount: &mut MountVfs) -> VfsResult<()> {
    mount.mount_virtual_files(STDLIB_MOUNT_POINT, builtin_stdlib_files(), 0o644)
}

/// Mount an external host directory as a read-only virtual stdlib overlay (Option B).
///
/// Typical mount points are `/usr/lib/nanocell/ext/js`, `/usr/lib/nanocell/ext/py`, or custom
/// library roots referenced via `NODE_PATH` / `PYTHONPATH`. Because it uses `mount_virtual`,
/// it never perturbs workspace snapshots, diffs, or SQLite state.
pub fn mount_external_stdlib_dir(
    mount: &mut MountVfs,
    mount_point: &str,
    host_dir: &Path,
) -> VfsResult<()> {
    let norm = normalize_path(mount_point)?;
    if norm == "/" || norm == "/dev" || norm.starts_with("/dev/") {
        return Err(VfsError::new(
            VfsErrorCode::Einval,
            format!("cannot mount external stdlib at reserved path '{norm}'"),
        ));
    }
    if !host_dir.is_dir() {
        return Err(VfsError::new(
            VfsErrorCode::Enoent,
            format!("external stdlib host directory does not exist: {}", host_dir.display()),
        ));
    }
    let overlay = OverlayVfs::new(OverlayVfsOptions::new(host_dir))?;
    let ro = PolicyVfs::new(
        overlay,
        PolicyVfsOptions {
            rules: Vec::new(),
            default_access: FsAccessLevel::Ro,
            on_audit: None,
        },
    )?;
    mount.mount_virtual(&norm, Box::new(ro))
}
