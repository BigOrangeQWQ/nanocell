use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use monty_types::{
    ExcType, ExtFunctionResult, FileMode, ModuleFile, MontyException, MontyFileHandle, MontyObject,
    OsFunctionCall, dir_stat, file_stat,
    scan::{ScanReply, collect_scan},
    symlink_stat,
};
use nanocell_vfs::{FileType, VfsError, VfsErrorCode, normalize_path};

use crate::in_process::{InProcessVfsOps, resolve_vfs_path, without_monty_tracking};
use crate::stdlib::{PY_EXT_STDLIB_DIR, PY_STDLIB_DIR, lookup_builtin_stdlib_file};

use super::MAX_URANDOM_BYTES;
use super::convert::{VfsScanSource, vfs_err_to_monty_exc};
use super::polyfill::inject_monty_builtin_polyfills;

fn resolve_os_path(cwd: &str, raw: &str) -> Result<String, MontyException> {
    resolve_vfs_path(cwd, raw).map_err(|e| vfs_err_to_monty_exc(&e, raw))
}

/// Resolve symlinks along `abs_path` using `vfs.realpath`. If the target does not exist yet
/// (matching CPython `Path.resolve(strict=False)`), resolve the deepest existing ancestor and
/// re-append the remaining path segments.
fn resolve_with_symlinks(vfs: &dyn InProcessVfsOps, abs_path: &str) -> String {
    if let Ok(real) = vfs.realpath(abs_path) {
        return real;
    }
    let mut cur = abs_path;
    let mut tail: Vec<&str> = Vec::new();
    while let Some(slash) = cur.rfind('/') {
        let seg = &cur[slash + 1..];
        if !seg.is_empty() {
            tail.push(seg);
        }
        let parent = if slash == 0 { "/" } else { &cur[..slash] };
        if let Ok(real_parent) = vfs.realpath(parent) {
            let mut joined = real_parent;
            for seg in tail.into_iter().rev() {
                if !joined.ends_with('/') {
                    joined.push('/');
                }
                joined.push_str(seg);
            }
            return normalize_path(&joined).unwrap_or(joined);
        }
        if slash == 0 {
            break;
        }
        cur = parent;
    }
    abs_path.to_string()
}


#[allow(clippy::too_many_arguments)]
pub(super) fn handle_os_call(
    call: OsFunctionCall,
    vfs: &dyn InProcessVfsOps,
    cwd: &str,
    env: &BTreeMap<String, String>,
    deadline: Option<Instant>,
    abort_flag: &AtomicBool,
    aborted_hit: &AtomicBool,
    timed_out_hit: &AtomicBool,
) -> ExtFunctionResult {
    match call {
        OsFunctionCall::Exists(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.exists(&full)) {
                Ok(b) => MontyObject::bool(b).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsFile(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.stat(&full)) {
                Ok(m) => MontyObject::bool(m.file_type == FileType::File).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsDir(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.stat(&full)) {
                Ok(m) => MontyObject::bool(m.file_type == FileType::Dir).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsSymlink(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.lstat(&full)) {
                Ok(m) => MontyObject::bool(m.file_type == FileType::Symlink).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::ReadText(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.read_text_file(&full)) {
                Ok(s) => MontyObject::string(s).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::ReadBytes(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.read_file(&full)) {
                Ok(b) => MontyObject::bytes(b).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Stat(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.stat(&full)) {
                Ok(st) => {
                    let mtime = (st.mtime_ms as f64) / 1000.0;
                    let mode = (st.mode & 0o7777) as i64;
                    match st.file_type {
                        FileType::Dir => dir_stat(mode, mtime).into(),
                        FileType::Symlink => symlink_stat(mode, mtime).into(),
                        FileType::File => file_stat(mode, st.size as i64, mtime).into(),
                    }
                }
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Iterdir(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.readdir(&full)) {
                Ok(entries) => {
                    let out = entries.into_iter().map(|e| {
                        let child = if full == "/" {
                            format!("/{}", e.name)
                        } else {
                            format!("{full}/{}", e.name)
                        };
                        MontyObject::path(child)
                    });
                    MontyObject::list(out).into()
                }
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Scan(args) => {
            let root = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let mut src = VfsScanSource {
                vfs,
                root,
                visits: 0,
                budget_bytes: 0,
                deadline,
                abort_flag,
                aborted_hit,
                timed_out_hit,
            };
            match without_monty_tracking(|| collect_scan(&args, &mut src)) {
                Ok(Some(reply)) => reply.into_object().into(),
                Ok(None) => ScanReply::Tree(Vec::new()).into_object().into(),
                Err(exc) => exc.into(),
            }
        }
        OsFunctionCall::Resolve(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let resolved = without_monty_tracking(|| resolve_with_symlinks(vfs, &full));
            MontyObject::path(resolved).into()
        }
        OsFunctionCall::Absolute(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            MontyObject::path(full).into()
        }
        OsFunctionCall::WriteText(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let char_len = args.data.chars().count() as i64;
            match without_monty_tracking(|| vfs.write_file(&full, args.data.as_bytes())) {
                Ok(()) => MontyObject::int(char_len).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::AppendText(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let char_len = args.data.chars().count() as i64;
            match without_monty_tracking(|| vfs.append_file(&full, args.data.as_bytes())) {
                Ok(()) => MontyObject::int(char_len).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::WriteBytes(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let n = args.data.len() as i64;
            match without_monty_tracking(|| vfs.write_file(&full, &args.data)) {
                Ok(()) => MontyObject::int(n).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::AppendBytes(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let n = args.data.len() as i64;
            match without_monty_tracking(|| vfs.append_file(&full, &args.data)) {
                Ok(()) => MontyObject::int(n).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::WriteBytesAt(args) => {
            if let Err(msg) = args.validate() {
                return MontyException::new(ExcType::ValueError, Some(msg.to_string())).into();
            }
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let n = args.data.len() as i64;
            match without_monty_tracking(|| vfs.write_at(&full, args.offset, &args.data)) {
                Ok(_) => MontyObject::int(n).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Open(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let res: Result<(), VfsError> = without_monty_tracking(|| match args.mode {
                FileMode::Read(_) => match vfs.stat(&full) {
                    Ok(st) if st.file_type == FileType::Dir => Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        format!("Is a directory: {full}"),
                    )),
                    Ok(_) => Ok(()),
                    Err(e) => Err(e),
                },
                FileMode::ReadUpdate(_) => match vfs.stat(&full) {
                    Ok(st) if st.file_type == FileType::Dir => Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        format!("Is a directory: {full}"),
                    )),
                    Ok(_) => vfs.append_file(&full, &[]),
                    Err(e) => Err(e),
                },
                FileMode::Write(_) | FileMode::WriteUpdate(_) => vfs.write_file(&full, &[]),
                FileMode::Append(_) | FileMode::AppendUpdate(_) => {
                    if vfs.exists(&full).unwrap_or(false) {
                        vfs.append_file(&full, &[])
                    } else {
                        vfs.write_file(&full, &[])
                    }
                }
            });
            match res {
                Ok(()) => MontyObject::file_handle(MontyFileHandle {
                    path: full,
                    mode: args.mode,
                    position: 0,
                })
                .into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::CreateExclusive(args) => {
            if let Err(msg) = args.validate() {
                return MontyException::new(ExcType::ValueError, Some(msg.to_string())).into();
            }
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            // Use `lstat` so dangling symlinks are rejected under O_CREAT|O_EXCL semantics.
            let create_res: Result<(), VfsError> = without_monty_tracking(|| {
                match vfs.lstat(&full) {
                    Ok(_) => {
                        return Err(VfsError::new(
                            VfsErrorCode::Eexist,
                            format!("File exists: {full}"),
                        ));
                    }
                    Err(e) if e.code != VfsErrorCode::Enoent => return Err(e),
                    Err(_) => {}
                }
                vfs.write_file(&full, &[])
            });
            match create_res {
                Ok(()) => MontyObject::file_handle(MontyFileHandle {
                    path: full,
                    mode: args.mode,
                    position: 0,
                })
                .into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Mkdir(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let res = without_monty_tracking(|| {
                if args.exist_ok
                    && let Ok(st) = vfs.stat(&full)
                    && st.file_type == FileType::Dir
                {
                    return Ok(());
                }
                vfs.mkdir(&full, args.parents)
            });
            match res {
                Ok(()) => MontyObject::none().into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Unlink(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.unlink(&full)) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Rmdir(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.rmdir(&full)) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Rename(args) => {
            let src = match resolve_os_path(cwd, args.src.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let dst = match resolve_os_path(cwd, args.dst.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match without_monty_tracking(|| vfs.rename(&src, &dst)) {
                Ok(()) => MontyObject::path(dst).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &src).into(),
            }
        }
        OsFunctionCall::Getenv(args) => match env.get(&args.key) {
            Some(v) => MontyObject::string(v.clone()).into(),
            None => args.default.into(),
        },
        OsFunctionCall::GetEnviron => {
            let pairs = env
                .iter()
                .map(|(k, v)| (MontyObject::string(k.clone()), MontyObject::string(v.clone())));
            MontyObject::dict(pairs).into()
        }
        OsFunctionCall::Urandom(args) => {
            let size = args.size as usize;
            if size > MAX_URANDOM_BYTES {
                return MontyException::new(
                    ExcType::ValueError,
                    Some(format!("urandom size ({size}) exceeds limit ({MAX_URANDOM_BYTES})")),
                )
                .into();
            }
            let mut buf = vec![0u8; size];
            if size > 0
                && let Err(e) = getrandom::fill(&mut buf)
            {
                return MontyException::new(
                    ExcType::OSError,
                    Some(format!("CSPRNG failed: {e}")),
                )
                .into();
            }
            MontyObject::bytes(buf).into()
        }
        OsFunctionCall::Time(_) => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            MontyObject::float(secs).into()
        }
        OsFunctionCall::Sleep(dur)
        | OsFunctionCall::SystemSleep(dur)
        | OsFunctionCall::AsyncSleep(dur)
        | OsFunctionCall::AsyncSystemSleep(dur) => {
            let now = Instant::now();
            let target = match (now.checked_add(dur), deadline) {
                (Some(t), Some(dl)) => t.min(dl),
                (Some(t), None) => t,
                (None, Some(dl)) => dl,
                (None, None) => now + Duration::from_secs(3600),
            };
            loop {
                if abort_flag.load(Ordering::Relaxed) {
                    aborted_hit.store(true, Ordering::Relaxed);
                    return MontyException::new(
                        ExcType::KeyboardInterrupt,
                        Some("execution aborted".to_string()),
                    )
                    .into();
                }
                let cur = Instant::now();
                if let Some(dl) = deadline
                    && cur >= dl
                {
                    timed_out_hit.store(true, Ordering::Relaxed);
                    return MontyException::new(
                        ExcType::TimeoutError,
                        Some("time limit exceeded".to_string()),
                    )
                    .into();
                }
                if cur >= target {
                    break;
                }
                let step = target
                    .saturating_duration_since(cur)
                    .min(Duration::from_millis(10));
                if !step.is_zero() {
                    std::thread::sleep(step);
                }
            }
            MontyObject::none().into()
        }
        OsFunctionCall::Import(args) => without_monty_tracking(|| {
            let stdlib_prefix = format!("{PY_STDLIB_DIR}/");
            // 1. First honour Monty's own `args.candidates()` (script dir, sys.path, package `__path__`).
            for candidate in args.candidates() {
                let Ok(full) = resolve_vfs_path(cwd, &candidate) else {
                    continue;
                };
                match vfs.read_text_file(&full) {
                    Ok(source) => {
                        let source =
                            inject_monty_builtin_polyfills(&source, Some(&args.module)).into_owned();
                        return ExtFunctionResult::ModuleFile(ModuleFile { path: full, source });
                    }
                    Err(e) if e.code == VfsErrorCode::Eacces => {
                        return ExtFunctionResult::Error(vfs_err_to_monty_exc(&e, &full));
                    }
                    Err(e) if e.code == VfsErrorCode::Enoent => {
                        if full.starts_with(&stdlib_prefix)
                            && let Some(src) = lookup_builtin_stdlib_file(&full)
                        {
                            let source =
                                inject_monty_builtin_polyfills(src, Some(&args.module)).into_owned();
                            return ExtFunctionResult::ModuleFile(ModuleFile { path: full, source });
                        }
                    }
                    Err(_) => {}
                }
            }

            // 2. Fall back to `PYTHONPATH`, external stdlib (`/usr/lib/nanocell/ext/py`),
            //    and built-in stdlib (`/usr/lib/nanocell/py`).
            let valid_mod = !args.module.is_empty()
                && args.module.split('.').all(|seg| {
                    !seg.is_empty()
                        && seg != "."
                        && seg != ".."
                        && !seg.contains('/')
                        && !seg.contains('\0')
                });
            if valid_mod {
                let rel_mod = args.module.replace('.', "/");
                let mut extra_roots: Vec<(String, bool)> = Vec::new();
                if let Some(py_path) = env.get("PYTHONPATH") {
                    for entry in py_path.split(':') {
                        let trimmed = entry.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(resolved) = resolve_vfs_path(cwd, trimmed)
                            && !extra_roots.iter().any(|(r, _)| r == &resolved)
                        {
                            extra_roots.push((resolved, false));
                        }
                    }
                }
                if !extra_roots.iter().any(|(r, _)| r == PY_EXT_STDLIB_DIR) {
                    extra_roots.push((PY_EXT_STDLIB_DIR.to_string(), false));
                }
                if !extra_roots.iter().any(|(r, _)| r == PY_STDLIB_DIR) {
                    extra_roots.push((PY_STDLIB_DIR.to_string(), true));
                }

                for (root, allow_static_fallback) in &extra_roots {
                    let root_trimmed = root.trim_end_matches('/');
                    let candidates = [
                        format!("{root_trimmed}/{rel_mod}/__init__.py"),
                        format!("{root_trimmed}/{rel_mod}.py"),
                    ];
                    for full in candidates {
                        match vfs.read_text_file(&full) {
                            Ok(source) => {
                                let source =
                                    inject_monty_builtin_polyfills(&source, Some(&args.module))
                                        .into_owned();
                                return ExtFunctionResult::ModuleFile(ModuleFile {
                                    path: full,
                                    source,
                                });
                            }
                            Err(e) if e.code == VfsErrorCode::Eacces => {
                                return ExtFunctionResult::Error(vfs_err_to_monty_exc(&e, &full));
                            }
                            Err(e) if e.code == VfsErrorCode::Enoent => {
                                if *allow_static_fallback
                                    && let Some(src) = lookup_builtin_stdlib_file(&full)
                                {
                                    let source =
                                        inject_monty_builtin_polyfills(src, Some(&args.module))
                                            .into_owned();
                                    return ExtFunctionResult::ModuleFile(ModuleFile {
                                        path: full,
                                        source,
                                    });
                                }
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
            ExtFunctionResult::NotFound(args.module)
        }),
        OsFunctionCall::ImportStubs(_) | OsFunctionCall::GetTypeHints(_) => {
            MontyObject::dict(std::iter::empty::<(MontyObject, MontyObject)>()).into()
        }
        OsFunctionCall::DateToday | OsFunctionCall::DateTimeNow(_) => MontyException::new(
            ExcType::NotImplementedError,
            Some("host datetime callback not configured".to_string()),
        )
        .into(),
    }
}
