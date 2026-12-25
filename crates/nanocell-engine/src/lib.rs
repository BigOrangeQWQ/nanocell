pub mod aot;
pub mod builtins;
pub mod engine;
pub mod escalation;
pub mod fs_p3;
pub mod manifest;
pub mod net;
pub mod pipes;
pub mod process;
pub mod registry;
pub mod wit_ptc;

pub use aot::{AotCache, AotLoadStats};
pub use engine::{
    EngineAuditEvent, EngineAuditSink, EngineOptions, ExecAbortHandle, ExecOptions, ExecResult,
    ExecStats, NanocellEngine, RawExecResult, parse_inline_shebang, wrap_shebang_script,
};
pub use escalation::{
    EscalationHint, contains_ascii_ci, detect_shell_escalation_hint, is_curl_unsupported_error,
    is_git_unsupported_error,
};
pub use fs_p3::{
    DEFAULT_MAX_OPEN_HANDLES, DevicePolicyChecker, ProcessDevIo, SharedVfs,
    build_device_policy_checker, new_shared_vfs,
};
pub use net::{
    DEFAULT_HTTP_MAX_REDIRECTS, DEFAULT_HTTP_MAX_RESPONSE_BYTES, DEFAULT_HTTP_TIMEOUT_MS,
    DomainPattern, HttpClientError, HttpErrorKind, HttpRequest, HttpResponse, IpCidr,
    NetworkBlockTracker, NetworkDeniedReason, NetworkPolicy, ParsedHttpProxy, build_tls_connector,
    establish_http_connect_tunnel, establish_http_connect_tunnel_sync, execute_http_request,
    is_private_or_reserved_ip, parse_http_proxy, send_request_with_policy,
    send_request_with_policy_tracked, strip_host_brackets, tls_server_name_from_host,
    unwrap_mapped_ip,
};
pub use pipes::{
    BoundedCapture, BytePipe, DEFAULT_MAX_OUTPUT_BYTES, OutputChunkCallback, align_utf8_boundary,
};
pub use manifest::{
    DiscoveredToolboxComponent, ToolboxMetadata, discover_toolbox_manifest,
    discover_toolbox_metadata, static_toolbox_metadata,
};
pub use registry::{
    BinarySpec, BudgetedStoreLimits, DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_TOTAL_MEMORY_LIMIT_BYTES, DEFAULT_TOOLBOX_WASM_FILES, EngineRegistry,
    HostCommandFuture, HostCommandHandler, HostCommandRequest, HostCommandResponse,
    NATIVE_BUILTIN_COMMANDS, NativeCommandFuture, NativeCommandHandler, NativeCommandInvocation,
    RegisterWasmOptions, SharedMemoryBudget, UUTILS_COREUTILS_COMMANDS, WASM_TOOLBOX_COMMANDS,
    default_toolbox_commands, derive_per_store_memory_limit,
};
pub use wit_ptc::{
    DEFAULT_MAX_STREAM_BYTES, DEFAULT_MAX_STREAM_ITEMS, WIT_SOURCE_CUSTOM_SECTION,
    WitPtcComponent, WitPtcFuncSpec, WitPtcInvokeOptions, WitPtcInvokeOutput, WitPtcLoadOptions,
    WitPtcParamSpec, WitPtcRawValOutput, WitPtcValue, extract_custom_section,
    wit_type_to_json_schema, wit_val_to_json,
};

/// Lock a [`SharedVfs`] exclusively, surfacing lock poisoning as `VfsErrorCode::Eio` instead of panicking.
pub(crate) fn lock_vfs(
    vfs: &SharedVfs,
) -> nanocell_vfs::VfsResult<std::sync::RwLockWriteGuard<'_, Box<dyn nanocell_vfs::Vfs>>> {
    vfs.lock().map_err(|_| {
        nanocell_vfs::VfsError::new(nanocell_vfs::VfsErrorCode::Eio, "VFS lock poisoned")
    })
}

/// Acquire a shared concurrent read lock on a [`SharedVfs`].
pub(crate) fn read_vfs(
    vfs: &SharedVfs,
) -> nanocell_vfs::VfsResult<std::sync::RwLockReadGuard<'_, Box<dyn nanocell_vfs::Vfs>>> {
    vfs.read().map_err(|_| {
        nanocell_vfs::VfsError::new(nanocell_vfs::VfsErrorCode::Eio, "VFS lock poisoned")
    })
}

/// Stat a path under a shared read lock first, falling back to an exclusive lock only on `Ok(None)`.
pub(crate) fn vfs_stat(
    vfs: &SharedVfs,
    path: &str,
) -> nanocell_vfs::VfsResult<nanocell_vfs::VfsStat> {
    let shared = {
        let g = read_vfs(vfs)?;
        g.stat_shared(path)
    }?;
    if let Some(st) = shared {
        return Ok(st);
    }
    lock_vfs(vfs)?.stat(path)
}

/// Lstat a path under a shared read lock first, falling back to an exclusive lock only on `Ok(None)`.
pub(crate) fn vfs_lstat(
    vfs: &SharedVfs,
    path: &str,
) -> nanocell_vfs::VfsResult<nanocell_vfs::VfsStat> {
    let shared = {
        let g = read_vfs(vfs)?;
        g.lstat_shared(path)
    }?;
    if let Some(st) = shared {
        return Ok(st);
    }
    lock_vfs(vfs)?.lstat(path)
}

/// Check path existence under a shared read lock first, falling back to an exclusive lock only on `None`.
pub(crate) fn vfs_exists(vfs: &SharedVfs, path: &str) -> bool {
    let shared = read_vfs(vfs).ok().and_then(|g| g.exists_shared(path));
    if let Some(exists) = shared {
        return exists;
    }
    lock_vfs(vfs).is_ok_and(|mut g| g.exists(path))
}

/// Read directory entries under a shared read lock first, falling back to an exclusive lock only on `Ok(None)`.
pub(crate) fn vfs_readdir(
    vfs: &SharedVfs,
    path: &str,
) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::VfsDirent>> {
    let shared = {
        let g = read_vfs(vfs)?;
        g.readdir_shared(path)
    }?;
    if let Some(entries) = shared {
        return Ok(entries);
    }
    lock_vfs(vfs)?.readdir(path)
}

/// Read a symlink target under a shared read lock first, falling back to an exclusive lock only on `Ok(None)`.
pub(crate) fn vfs_readlink(vfs: &SharedVfs, path: &str) -> nanocell_vfs::VfsResult<String> {
    let shared = {
        let g = read_vfs(vfs)?;
        g.readlink_shared(path)
    }?;
    if let Some(target) = shared {
        return Ok(target);
    }
    lock_vfs(vfs)?.readlink(path)
}

/// Read an entire file under a shared read lock first, falling back to an exclusive lock only on `Ok(None)`.
pub(crate) fn vfs_read_file(vfs: &SharedVfs, path: &str) -> nanocell_vfs::VfsResult<Vec<u8>> {
    let shared = {
        let g = read_vfs(vfs)?;
        g.read_file_shared(path)
    }?;
    if let Some(bytes) = shared {
        return Ok(bytes);
    }
    lock_vfs(vfs)?.read_file(path)
}

/// Read a file slice by path under a shared read lock first, falling back to an exclusive lock only on `Ok(None)`.
pub(crate) fn vfs_read_at_into(
    vfs: &SharedVfs,
    path: &str,
    offset: u64,
    dst: &mut [u8],
) -> nanocell_vfs::VfsResult<usize> {
    let shared = {
        let g = read_vfs(vfs)?;
        g.read_at_into_shared(path, offset, dst)
    }?;
    if let Some(n) = shared {
        return Ok(n);
    }
    lock_vfs(vfs)?.read_at_into(path, offset, dst)
}

/// Read a file slice by inode handle (preferred) or path under a shared read lock first,
/// falling back to an exclusive lock only when the backend returns `Ok(None)`.
pub(crate) fn vfs_read_inode_or_path(
    vfs: &SharedVfs,
    ino: Option<i64>,
    path: &str,
    offset: u64,
    dst: &mut [u8],
) -> nanocell_vfs::VfsResult<usize> {
    if let Some(i) = ino {
        let shared = {
            let g = read_vfs(vfs)?;
            g.read_inode_at_into_shared(i, offset, dst)
        }?;
        if let Some(n) = shared {
            return Ok(n);
        }
        return lock_vfs(vfs)?.read_inode_at_into(i, offset, dst);
    }
    vfs_read_at_into(vfs, path, offset, dst)
}

/// Stat a file by inode handle (preferred) or path under a shared read lock first,
/// falling back to an exclusive lock only when the backend returns `Ok(None)`.
pub(crate) fn vfs_stat_inode_or_path(
    vfs: &SharedVfs,
    ino: Option<i64>,
    path: &str,
) -> nanocell_vfs::VfsResult<nanocell_vfs::VfsStat> {
    if let Some(i) = ino {
        let shared = {
            let g = read_vfs(vfs)?;
            g.stat_inode_shared(i)
        }?;
        if let Some(st) = shared {
            return Ok(st);
        }
        return lock_vfs(vfs)?.stat_inode(i);
    }
    vfs_stat(vfs, path)
}

/// Acquire an internal coordination mutex, recovering its guard if a previous holder panicked.
pub(crate) fn lock_or_recover<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Acquire a read guard on an internal `RwLock`, recovering cleanly if poisoned.
pub(crate) fn read_or_recover<T>(
    rw: &std::sync::RwLock<T>,
) -> std::sync::RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|e| e.into_inner())
}

/// Acquire a write guard on an internal `RwLock`, recovering cleanly if poisoned.
pub(crate) fn write_or_recover<T>(
    rw: &std::sync::RwLock<T>,
) -> std::sync::RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|e| e.into_inner())
}
