//! Zero-driver, non-admin Windows user-mode **Native OS Backend** built on
//! `AppContainer` + `Job Object` + NTFS ACL isolation.
//!
//! All Win32 FFI calls are encapsulated in this module behind safe RAII wrappers with explicit
//! `// SAFETY:` invariants. No kernel driver, code-signing certificate, or administrator
//! privilege is required.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nanocell_engine::OutputChunkCallback;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, LocalFree, S_OK, SetHandleInformation, TRUE, WAIT_FAILED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
    NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW,
    SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, FreeSid, GetSecurityDescriptorControl,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, SECURITY_DESCRIPTOR_CONTROL, SID_AND_ATTRIBUTES,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, ReadFile, WriteFile,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::config::{OsCommand, OsError, OsExecOutput, OsResult};

const SE_GROUP_ENABLED_ATTR: u32 = 0x0000_0004;
const HRESULT_ERROR_ALREADY_EXISTS: i32 = (0x8007_0000u32 | ERROR_ALREADY_EXISTS) as i32;
const INTERNET_CLIENT_CAPABILITY_SID: &str = "S-1-15-3-1";
const PRIVATE_NETWORK_CAPABILITY_SID: &str = "S-1-15-3-3";
const DEFAULT_MAX_PROCESSES: u32 = 64;
const MAX_INLINE_CMD_CHARS: usize = 7_500;

fn to_wide_nul_checked(s: impl AsRef<OsStr>, label: &str) -> OsResult<Vec<u16>> {
    let mut out = Vec::new();
    for unit in s.as_ref().encode_wide() {
        if unit == 0 {
            return Err(OsError::invalid_arg(format!(
                "{label} must not contain embedded NUL characters"
            )));
        }
        out.push(unit);
    }
    out.push(0);
    Ok(out)
}

fn to_wide_nul_literal(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn is_reparse_point(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| {
        m.file_type().is_symlink() || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    })
}

/// RAII wrapper around a Win32 kernel `HANDLE`.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is a valid uniquely owned Win32 kernel handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

// SAFETY: Win32 anonymous pipe handles are kernel objects safe to transfer to a dedicated I/O thread.
unsafe impl Send for OwnedHandle {}

/// RAII wrapper around memory freed with `LocalFree` (e.g. `GetNamedSecurityInfoW` descriptors,
/// `SetEntriesInAclW` ACLs, `ConvertStringSidToSidW` SIDs).
struct OwnedLocalMem(*mut core::ffi::c_void);

impl Drop for OwnedLocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a Win32 API documented to require `LocalFree`.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// RAII wrapper around a pointer-aligned `PROC_THREAD_ATTRIBUTE_LIST` buffer.
struct OwnedAttrList {
    buf: Vec<usize>,
    initialized: bool,
}

impl OwnedAttrList {
    fn new(attr_count: u32) -> OsResult<Self> {
        let mut size: usize = 0;
        // SAFETY: Querying required byte size with NULL attribute list pointer is the documented Win32 pattern.
        unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), attr_count, 0, &mut size);
        }
        if size == 0 {
            return Err(OsError::runtime(format!(
                "InitializeProcThreadAttributeList size probe failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let words = size.div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; words];
        // SAFETY: `buf` is `align_of::<usize>()`-aligned and has at least `size` bytes.
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST,
                attr_count,
                0,
                &mut size,
            )
        };
        if ok == 0 {
            return Err(OsError::runtime(format!(
                "InitializeProcThreadAttributeList failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self {
            buf,
            initialized: true,
        })
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }
}

impl Drop for OwnedAttrList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: `self.buf` was successfully initialized by `InitializeProcThreadAttributeList`.
            unsafe {
                DeleteProcThreadAttributeList(self.as_mut_ptr());
            }
        }
    }
}

/// Per-sandbox Windows AppContainer profile owning its unique package SID and tracking every
/// path granted temporary ACEs (plus whether *we* added `SE_DACL_PROTECTED`) so sequential
/// executions and teardown cleanly restore NTFS ACLs without weakening pre-protected folders.
pub struct AppContainerProfile {
    profile_name: String,
    sid: PSID,
    /// Maps touched path -> `true` ONLY if we flipped `SE_DACL_PROTECTED` from unprotected to protected.
    tracked_acl_paths: BTreeMap<PathBuf, bool>,
}

// SAFETY: `PSID` is an immutable Win32 SID buffer allocated by `CreateAppContainerProfile` /
// `DeriveAppContainerSidFromAppContainerName` and freed only in `Drop`.
unsafe impl Send for AppContainerProfile {}
// SAFETY: Same immutable SID lifetime invariant.
unsafe impl Sync for AppContainerProfile {}

impl AppContainerProfile {
    pub fn create() -> OsResult<Self> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let profile_name = format!("nanocell.os.{}", &id[..16]);
        let name_w = to_wide_nul_literal(&profile_name);
        let display_w = to_wide_nul_literal("Nanocell OS Sandbox");
        let desc_w = to_wide_nul_literal("Isolated user-mode sandbox profile managed by Nanocell");

        let mut sid: PSID = ptr::null_mut();
        // SAFETY: All wide strings are NUL-terminated and live for the duration of the call;
        // passing NULL/0 capabilities creates a zero-capability profile in user mode without admin rights.
        let hr = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                display_w.as_ptr(),
                desc_w.as_ptr(),
                ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr == HRESULT_ERROR_ALREADY_EXISTS {
            // SAFETY: `name_w` is NUL-terminated and `sid` is writable out-pointer.
            let derive_hr =
                unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
            if derive_hr != S_OK || sid.is_null() {
                return Err(OsError::runtime(format!(
                    "DeriveAppContainerSidFromAppContainerName failed (HRESULT 0x{:08x})",
                    derive_hr as u32
                )));
            }
        } else if hr != S_OK || sid.is_null() {
            return Err(OsError::runtime(format!(
                "CreateAppContainerProfile failed (HRESULT 0x{:08x})",
                hr as u32
            )));
        }

        Ok(Self {
            profile_name,
            sid,
            tracked_acl_paths: BTreeMap::new(),
        })
    }

    fn ensure_live_sid(&self) -> OsResult<PSID> {
        if self.sid.is_null() {
            return Err(OsError::runtime(
                "Windows AppContainer profile has already been cleaned up",
            ));
        }
        Ok(self.sid)
    }

    fn record_tracked(&mut self, path: &Path, added_protection: bool) {
        let entry = self
            .tracked_acl_paths
            .entry(path.to_path_buf())
            .or_insert(false);
        if added_protection {
            *entry = true;
        }
    }

    /// Revoke our AppContainer SID from all previously tracked paths and restore DACL inheritance
    /// only on paths where this profile originally added `SE_DACL_PROTECTED`.
    pub fn revoke_tracked_acls(&mut self) {
        if self.sid.is_null() {
            self.tracked_acl_paths.clear();
            return;
        }
        let paths: Vec<(PathBuf, bool)> = std::mem::take(&mut self.tracked_acl_paths)
            .into_iter()
            .collect();
        // Revoke deepest first so child protections are restored cleanly before parent ACEs.
        let mut sorted = paths;
        sorted.sort_by_key(|(p, _)| std::cmp::Reverse(p.as_os_str().len()));
        for (p, we_added_protection) in sorted {
            let _ = revoke_sid_ace(&p, self.sid, we_added_protection);
        }
    }

    pub fn grant_read_write(&mut self, path: &Path, track_for_revoke: bool) -> OsResult<()> {
        let sid = self.ensure_live_sid()?;
        if is_reparse_point(path) {
            return Err(OsError::invalid_arg(format!(
                "refusing to grant AppContainer ACL on symlink/reparse point {path:?}"
            )));
        }
        // Omit `FILE_DELETE_CHILD` so a writable parent cannot delete protected RO/Deny direct children;
        // writable children inherit `DELETE` via `SUB_CONTAINERS_AND_OBJECTS_INHERIT`.
        let mask = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
        apply_single_ace(path, sid, SET_ACCESS, mask, false)?;
        if track_for_revoke {
            self.record_tracked(path, false);
        }
        Ok(())
    }

    pub fn grant_read_only(
        &mut self,
        path: &Path,
        break_parent_inheritance: bool,
        track_for_revoke: bool,
    ) -> OsResult<()> {
        let sid = self.ensure_live_sid()?;
        if is_reparse_point(path) {
            return Err(OsError::invalid_arg(format!(
                "refusing to apply AppContainer read-only ACL on symlink/reparse point {path:?}"
            )));
        }
        // When `path` is nested inside a writable ancestor, protect its DACL first (recording
        // whether it was previously unprotected), then strip prior SID ACEs before granting RX.
        let added_protection = if break_parent_inheritance {
            let added = protect_dacl_copy_inherited(path)?;
            apply_single_ace(path, sid, REVOKE_ACCESS, 0, true)?;
            added
        } else {
            false
        };
        let read_mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        // Use `SET_ACCESS` (replaces any prior explicit ACE for our SID rather than unioning).
        apply_single_ace(
            path,
            sid,
            if break_parent_inheritance {
                GRANT_ACCESS
            } else {
                SET_ACCESS
            },
            read_mask,
            break_parent_inheritance,
        )?;
        if track_for_revoke || added_protection {
            self.record_tracked(path, added_protection);
        }
        Ok(())
    }

    pub fn deny_all(&mut self, path: &Path, track_for_revoke: bool) -> OsResult<()> {
        let sid = self.ensure_live_sid()?;
        if is_reparse_point(path) {
            return Err(OsError::invalid_arg(format!(
                "refusing to apply AppContainer deny ACL on symlink/reparse point {path:?}"
            )));
        }
        let added_protection = protect_dacl_copy_inherited(path)?;
        apply_single_ace(path, sid, REVOKE_ACCESS, 0, true)?;
        if track_for_revoke || added_protection {
            self.record_tracked(path, added_protection);
        }
        Ok(())
    }

    pub fn cleanup(&mut self) {
        self.revoke_tracked_acls();
        if !self.sid.is_null() {
            // SAFETY: `self.sid` was returned by `CreateAppContainerProfile` or
            // `DeriveAppContainerSidFromAppContainerName` and is freed exactly once.
            unsafe {
                FreeSid(self.sid);
            }
            self.sid = ptr::null_mut();
        }
        let name_w = to_wide_nul_literal(&self.profile_name);
        // SAFETY: `name_w` is a valid NUL-terminated UTF-16 profile name.
        unsafe {
            let _ = DeleteAppContainerProfile(name_w.as_ptr());
        }
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Protect `path`'s DACL copying inherited entries as explicit ACEs.
/// Returns `Ok(true)` if `SE_DACL_PROTECTED` was newly added by this call, or `Ok(false)` if
/// the path did not exist or was already protected.
fn protect_dacl_copy_inherited(path: &Path) -> OsResult<bool> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(false);
    }
    let path_w = to_wide_nul_checked(path, "ACL path")?;
    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = ptr::null_mut();

    // SAFETY: `path_w` is NUL-terminated; `old_dacl` points inside `sd` owned by `_sd_guard`.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    let _sd_guard = OwnedLocalMem(sd);
    if rc != ERROR_SUCCESS {
        return Err(OsError::runtime(format!(
            "GetNamedSecurityInfoW({path:?}) failed with Win32 error {rc}"
        )));
    }

    let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
    let mut revision: u32 = 0;
    // SAFETY: `sd` is a valid security descriptor returned by `GetNamedSecurityInfoW`.
    let already_protected = unsafe {
        GetSecurityDescriptorControl(sd, &mut control, &mut revision) != 0
            && (control & SE_DACL_PROTECTED) != 0
    };
    if already_protected {
        return Ok(false);
    }

    // SAFETY: Re-applying `old_dacl` with `PROTECTED_DACL_SECURITY_INFORMATION` converts inherited
    // parent ACEs into explicit entries on `path` so `REVOKE_ACCESS` can strip our AppContainer SID.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            old_dacl,
            ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(OsError::runtime(format!(
            "SetNamedSecurityInfoW(PROTECTED, {path:?}) failed with Win32 error {rc}"
        )));
    }
    Ok(true)
}

fn apply_single_ace(
    path: &Path,
    sid: PSID,
    mode: i32,
    permissions: u32,
    protect_dacl: bool,
) -> OsResult<()> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let path_w = to_wide_nul_checked(path, "ACL path")?;
    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = ptr::null_mut();

    // SAFETY: `path_w` is NUL-terminated; `old_dacl` points inside `sd` which is owned by `_sd_guard`.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    let _sd_guard = OwnedLocalMem(sd);
    if rc != ERROR_SUCCESS {
        return Err(OsError::runtime(format!(
            "GetNamedSecurityInfoW({path:?}) failed with Win32 error {rc}"
        )));
    }

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: mode,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid as *mut u16,
        },
    };

    let mut new_dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `ea` contains a valid `sid` and `old_dacl` lives inside `_sd_guard`; `new_dacl` is freed by `_acl_guard`.
    let rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    let _acl_guard = OwnedLocalMem(new_dacl as *mut core::ffi::c_void);
    if rc != ERROR_SUCCESS {
        return Err(OsError::runtime(format!(
            "SetEntriesInAclW({path:?}) failed with Win32 error {rc}"
        )));
    }

    let sec_info = if protect_dacl {
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        DACL_SECURITY_INFORMATION
    };

    // SAFETY: `path_w` is NUL-terminated and `new_dacl` is a valid ACL built by `SetEntriesInAclW`.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            sec_info,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(OsError::runtime(format!(
            "SetNamedSecurityInfoW({path:?}) failed with Win32 error {rc}"
        )));
    }
    Ok(())
}

fn revoke_sid_ace(path: &Path, sid: PSID, restore_inheritance: bool) -> OsResult<()> {
    if std::fs::symlink_metadata(path).is_err() || is_reparse_point(path) {
        return Ok(());
    }
    let path_w = to_wide_nul_checked(path, "ACL path")?;
    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = ptr::null_mut();

    // SAFETY: `path_w` is NUL-terminated; `old_dacl` lives inside `_sd_guard`.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    let _sd_guard = OwnedLocalMem(sd);
    if rc != ERROR_SUCCESS {
        return Ok(());
    }

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: 0,
        grfAccessMode: REVOKE_ACCESS,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid as *mut u16,
        },
    };
    let mut new_dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `ea` and `old_dacl` are valid for this call; `new_dacl` is freed by `_acl_guard`.
    let rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    let _acl_guard = OwnedLocalMem(new_dacl as *mut core::ffi::c_void);
    if rc != ERROR_SUCCESS {
        return Ok(());
    }

    let sec_info = if restore_inheritance {
        DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION
    } else {
        DACL_SECURITY_INFORMATION
    };
    // SAFETY: `path_w` is NUL-terminated and `new_dacl` is a valid ACL.
    unsafe {
        let _ = SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            sec_info,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null_mut(),
        );
    }
    Ok(())
}

/// Parameters for executing one command inside a Windows `AppContainer` + `Job Object`.
pub struct WindowsSandboxExecParams<'a> {
    pub profile: &'a AppContainerProfile,
    pub command: &'a OsCommand,
    pub work_dir: &'a Path,
    pub cwd: &'a Path,
    pub tmp_dir: &'a Path,
    pub env: &'a BTreeMap<String, String>,
    pub network: bool,
    pub allow_private_networks: bool,
    pub max_processes: Option<u32>,
    pub memory_limit_bytes: Option<usize>,
    pub stdin_bytes: Vec<u8>,
    pub timeout_ms: Option<u64>,
    pub max_output_bytes: usize,
    pub capture_output: bool,
    pub abort_flag: Option<Arc<AtomicBool>>,
    pub on_stdout_chunk: Option<OutputChunkCallback>,
    pub on_stderr_chunk: Option<OutputChunkCallback>,
}

struct TempBatchFile(Option<PathBuf>);

impl Drop for TempBatchFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Run a single command inside the AppContainer profile guarded by a Win32 Job Object.
pub fn run_windows_appcontainer(params: WindowsSandboxExecParams<'_>) -> OsResult<OsExecOutput> {
    let profile_sid = params.profile.ensure_live_sid()?;

    if params
        .abort_flag
        .as_ref()
        .is_some_and(|f| f.load(Ordering::Acquire))
    {
        return Ok(OsExecOutput {
            exit_code: 130,
            signal: Some(9),
            stdout_bytes: Vec::new(),
            stderr_bytes: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            aborted: true,
            duration_ms: 0.0,
            network_blocked_count: 0,
            network_blocked_targets: Vec::new(),
        });
    }

    let t0 = Instant::now();
    let (stdin_read, stdin_write) = create_pipe_pair(true)?;
    let (stdout_read, stdout_write) = create_pipe_pair(false)?;
    let (stderr_read, stderr_write) = create_pipe_pair(false)?;

    let job = create_sandbox_job(
        params.max_processes.unwrap_or(DEFAULT_MAX_PROCESSES),
        params.memory_limit_bytes,
    )?;

    // Optional network capability SIDs when networking is explicitly enabled.
    // Respect `block_private_networks` by omitting `S-1-15-3-3` unless explicitly allowed.
    let mut cap_guards: Vec<OwnedLocalMem> = Vec::new();
    let mut cap_entries: Vec<SID_AND_ATTRIBUTES> = Vec::new();
    if params.network {
        let mut cap_sids: Vec<&str> = vec![INTERNET_CLIENT_CAPABILITY_SID];
        if params.allow_private_networks {
            cap_sids.push(PRIVATE_NETWORK_CAPABILITY_SID);
        }
        for sid_str in cap_sids {
            let sid_w = to_wide_nul_literal(sid_str);
            let mut cap_sid: PSID = ptr::null_mut();
            // SAFETY: `sid_w` is a valid NUL-terminated well-known SID string; `cap_sid` is freed via `OwnedLocalMem`.
            let ok = unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut cap_sid) };
            if ok != 0 && !cap_sid.is_null() {
                cap_guards.push(OwnedLocalMem(cap_sid));
                cap_entries.push(SID_AND_ATTRIBUTES {
                    Sid: cap_sid,
                    Attributes: SE_GROUP_ENABLED_ATTR,
                });
            }
        }
    }

    let mut sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: profile_sid,
        Capabilities: if cap_entries.is_empty() {
            ptr::null_mut()
        } else {
            cap_entries.as_mut_ptr()
        },
        CapabilityCount: cap_entries.len() as u32,
        Reserved: 0,
    };

    let mut inherited_handles: [HANDLE; 3] = [
        stdin_read.raw(),
        stdout_write.raw(),
        stderr_write.raw(),
    ];

    let mut attr_list = OwnedAttrList::new(2)?;
    // SAFETY: `sec_caps` and `cap_entries`/`cap_guards` outlive `CreateProcessW` and `attr_list`.
    let ok_cap = unsafe {
        UpdateProcThreadAttribute(
            attr_list.as_mut_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            &mut sec_caps as *mut SECURITY_CAPABILITIES as *const core::ffi::c_void,
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if ok_cap == 0 {
        return Err(OsError::runtime(format!(
            "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: `inherited_handles` outlives `CreateProcessW` and `attr_list`.
    let ok_handles = unsafe {
        UpdateProcThreadAttribute(
            attr_list.as_mut_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherited_handles.as_mut_ptr() as *const core::ffi::c_void,
            std::mem::size_of_val(&inherited_handles),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if ok_handles == 0 {
        return Err(OsError::runtime(format!(
            "UpdateProcThreadAttribute(HANDLE_LIST) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let (mut cmdline_w, _temp_batch) = build_windows_command_line(params.command, params.tmp_dir)?;
    let cwd_w = to_wide_nul_checked(params.cwd, "cwd")?;
    let env_block = build_windows_env_block(params.work_dir, params.tmp_dir, params.env);

    // SAFETY: Zero-initializing Win32 POD `STARTUPINFOEXW` and `PROCESS_INFORMATION` before setting `cb`.
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = stdin_read.raw();
    si.StartupInfo.hStdOutput = stdout_write.raw();
    si.StartupInfo.hStdError = stderr_write.raw();
    si.lpAttributeList = attr_list.as_mut_ptr();

    // SAFETY: POD output struct populated by `CreateProcessW`.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let flags = EXTENDED_STARTUPINFO_PRESENT
        | CREATE_SUSPENDED
        | CREATE_NO_WINDOW
        | CREATE_UNICODE_ENVIRONMENT;

    // SAFETY: All pointers (`cmdline_w`, `env_block`, `cwd_w`, `si` referencing `attr_list`,
    // `sec_caps`, and `inherited_handles`) remain valid and pinned for the entire `CreateProcessW` call.
    let created = unsafe {
        CreateProcessW(
            ptr::null(),
            cmdline_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            TRUE,
            flags,
            env_block.as_ptr() as *const core::ffi::c_void,
            cwd_w.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    // Release `attr_list` immediately after `CreateProcessW` so it never outlives `sec_caps`/`cap_guards`.
    drop(attr_list);
    drop(cap_entries);
    drop(cap_guards);
    if created == 0 {
        return Err(OsError::runtime(format!(
            "CreateProcessW inside AppContainer failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let proc_handle = OwnedHandle::new(pi.hProcess)
        .ok_or_else(|| OsError::runtime("CreateProcessW returned null process handle"))?;
    let thread_handle = OwnedHandle::new(pi.hThread)
        .ok_or_else(|| OsError::runtime("CreateProcessW returned null thread handle"))?;

    // Close parent's copies of child pipe ends immediately so EOF propagates cleanly on child exit.
    drop(stdin_read);
    drop(stdout_write);
    drop(stderr_write);

    // Bind child process into the Job Object before resuming its primary thread.
    // SAFETY: Both `job` and `proc_handle` are valid owned Win32 handles.
    let assigned = unsafe { AssignProcessToJobObject(job.raw(), proc_handle.raw()) };
    if assigned == 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `proc_handle` was NOT added to `job`, so terminate the suspended child directly.
        unsafe {
            let _ = TerminateProcess(proc_handle.raw(), 1);
        }
        return Err(OsError::runtime(format!(
            "AssignProcessToJobObject failed: {err}"
        )));
    }

    // SAFETY: `thread_handle` is the valid suspended primary thread of the sandboxed child.
    let resumed = unsafe { ResumeThread(thread_handle.raw()) };
    if resumed == u32::MAX {
        // SAFETY: Killing the job object if resuming the child fails.
        unsafe {
            let _ = TerminateJobObject(job.raw(), 1);
        }
        return Err(OsError::runtime(format!(
            "ResumeThread failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    drop(thread_handle);

    // Pump stdin and stream stdout/stderr concurrently on dedicated I/O threads.
    let stdin_bytes = params.stdin_bytes;
    let stdin_thread = std::thread::spawn(move || {
        write_win_pipe(&stdin_write, &stdin_bytes);
        drop(stdin_write);
    });

    let max_out = params.max_output_bytes;
    let capture = params.capture_output;
    let out_cb = params.on_stdout_chunk;
    let stdout_thread = std::thread::spawn(move || {
        read_win_pipe_bounded(&stdout_read, max_out, capture, out_cb)
    });

    let err_cb = params.on_stderr_chunk;
    let stderr_thread = std::thread::spawn(move || {
        read_win_pipe_bounded(&stderr_read, max_out, capture, err_cb)
    });

    let deadline = params
        .timeout_ms
        .filter(|&ms| ms > 0)
        .map(|ms| t0 + Duration::from_millis(ms));
    let mut timed_out = false;
    let mut aborted = false;

    loop {
        // SAFETY: `proc_handle` is a valid live Win32 process handle.
        let wait_rc = unsafe { WaitForSingleObject(proc_handle.raw(), 20) };
        if wait_rc == WAIT_OBJECT_0 {
            break;
        }
        if wait_rc == WAIT_FAILED {
            let err = std::io::Error::last_os_error();
            // SAFETY: Terminate the sandbox Job Object cleanly on wait failure to prevent spin/leak.
            unsafe {
                let _ = TerminateJobObject(job.raw(), 1);
            }
            let _ = stdin_thread.join();
            let _ = stdout_thread.join();
            let _ = stderr_thread.join();
            return Err(OsError::runtime(format!(
                "WaitForSingleObject failed on AppContainer process: {err}"
            )));
        }
        if params
            .abort_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
        {
            aborted = true;
            // SAFETY: Terminating all processes inside the sandbox Job Object on cancellation.
            unsafe {
                let _ = TerminateJobObject(job.raw(), 130);
                let _ = WaitForSingleObject(proc_handle.raw(), 2000);
            }
            break;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            timed_out = true;
            // SAFETY: Terminating all processes inside the sandbox Job Object on timeout.
            unsafe {
                let _ = TerminateJobObject(job.raw(), 124);
                let _ = WaitForSingleObject(proc_handle.raw(), 2000);
            }
            break;
        }
    }

    // Ensure no orphaned descendants keep stdout/stderr pipes open after primary process exits.
    // SAFETY: `job` is a valid owned Job Object handle; terminating after main exit reaps stray grandchildren.
    unsafe {
        let _ = TerminateJobObject(job.raw(), 0);
    }

    let mut raw_exit: u32 = 1;
    // SAFETY: `proc_handle` is a valid Win32 process handle and `raw_exit` is writable.
    unsafe {
        let _ = GetExitCodeProcess(proc_handle.raw(), &mut raw_exit);
    }

    let _ = stdin_thread.join();
    let (stdout_bytes, stdout_truncated) = stdout_thread.join().unwrap_or_default();
    let (stderr_bytes, stderr_truncated) = stderr_thread.join().unwrap_or_default();

    let exit_code = if timed_out {
        124
    } else if aborted {
        130
    } else {
        raw_exit as i32
    };

    Ok(OsExecOutput {
        exit_code,
        signal: if timed_out || aborted { Some(9) } else { None },
        stdout_bytes,
        stderr_bytes,
        stdout_truncated,
        stderr_truncated,
        timed_out,
        aborted,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        network_blocked_count: 0,
        network_blocked_targets: Vec::new(),
    })
}

fn create_pipe_pair(child_reads: bool) -> OsResult<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: TRUE,
    };
    let mut read_h: HANDLE = ptr::null_mut();
    let mut write_h: HANDLE = ptr::null_mut();
    // SAFETY: `read_h` and `write_h` are valid writable out-pointers and `sa` is initialized.
    let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) };
    if ok == 0 {
        return Err(OsError::runtime(format!(
            "CreatePipe failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let read_owned =
        OwnedHandle::new(read_h).ok_or_else(|| OsError::runtime("CreatePipe returned null read"))?;
    let write_owned = OwnedHandle::new(write_h)
        .ok_or_else(|| OsError::runtime("CreatePipe returned null write"))?;

    // Clear inheritance on the parent-side handle so only child-side handles can be inherited.
    let parent_end = if child_reads {
        write_owned.raw()
    } else {
        read_owned.raw()
    };
    // SAFETY: `parent_end` is a valid pipe handle created above.
    let ok_flag = unsafe { SetHandleInformation(parent_end, HANDLE_FLAG_INHERIT, 0) };
    if ok_flag == 0 {
        return Err(OsError::runtime(format!(
            "SetHandleInformation failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok((read_owned, write_owned))
}

fn create_sandbox_job(max_processes: u32, memory_limit_bytes: Option<usize>) -> OsResult<OwnedHandle> {
    // SAFETY: Creating an unnamed Job Object with default security attributes.
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    let job = OwnedHandle::new(raw).ok_or_else(|| {
        OsError::runtime(format!(
            "CreateJobObjectW failed: {}",
            std::io::Error::last_os_error()
        ))
    })?;

    // SAFETY: POD Win32 struct zero-initialized before setting fields.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let mut limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if max_processes > 0 {
        limit_flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = max_processes;
    }
    if let Some(mem) = memory_limit_bytes.filter(|&m| m > 0) {
        limit_flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.JobMemoryLimit = mem;
    }
    info.BasicLimitInformation.LimitFlags = limit_flags;

    // SAFETY: `job` is a valid Job Object handle and `info` matches `JobObjectExtendedLimitInformation`.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(OsError::runtime(format!(
            "SetInformationJobObject failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(job)
}

fn write_win_pipe(handle: &OwnedHandle, data: &[u8]) {
    let mut offset = 0usize;
    while offset < data.len() {
        let chunk = &data[offset..data.len().min(offset + 65_536)];
        let mut written: u32 = 0;
        // SAFETY: `handle` is a valid writable pipe handle and `chunk` is valid readable bytes.
        let ok = unsafe {
            WriteFile(
                handle.raw(),
                chunk.as_ptr(),
                chunk.len() as u32,
                &mut written,
                ptr::null_mut(),
            )
        };
        if ok == 0 || written == 0 {
            break;
        }
        offset += written as usize;
    }
}

fn read_win_pipe_bounded(
    handle: &OwnedHandle,
    max_bytes: usize,
    capture_output: bool,
    callback: Option<OutputChunkCallback>,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        let mut bytes_read: u32 = 0;
        // SAFETY: `handle` is a valid readable pipe handle and `buf` is valid writable memory.
        let ok = unsafe {
            ReadFile(
                handle.raw(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut bytes_read,
                ptr::null_mut(),
            )
        };
        if ok == 0 || bytes_read == 0 {
            break;
        }
        let chunk = &buf[..bytes_read as usize];
        if let Some(ref cb) = callback {
            cb(chunk);
        }
        if capture_output {
            if out.len() < max_bytes {
                let take = (max_bytes - out.len()).min(chunk.len());
                out.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    truncated = true;
                }
            } else {
                truncated = true;
            }
        }
    }
    (out, truncated)
}

fn is_batch_program(prog: &str) -> bool {
    let trimmed = prog.trim().trim_matches('"');
    let lower = trimmed.to_ascii_lowercase();
    lower.ends_with(".bat") || lower.ends_with(".cmd")
}

fn build_windows_command_line(
    command: &OsCommand,
    tmp_dir: &Path,
) -> OsResult<(Vec<u16>, TempBatchFile)> {
    match command {
        OsCommand::Shell(script) | OsCommand::ShellWithArgs { script, .. } => {
            if script.contains('\0') {
                return Err(OsError::invalid_arg(
                    "OS Sandbox shell command must not contain NUL bytes",
                ));
            }
            let comspec = std::env::var("COMSPEC")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".to_string());
            if script.contains('\n') || script.contains('\r') || script.len() > MAX_INLINE_CMD_CHARS {
                // Multi-line or long scripts must be staged as a `.cmd` file because `cmd.exe /c`
                // truncates at the first CR/LF and rejects lines longer than 8,191 characters.
                let batch_path = tmp_dir.join(format!("nanocell-run-{}.cmd", uuid::Uuid::new_v4()));
                let normalized = script.replace("\r\n", "\n").replace('\r', "\n").replace('\n', "\r\n");
                let body = format!("@echo off\r\n{normalized}\r\n");
                std::fs::write(&batch_path, body.as_bytes()).map_err(|e| {
                    OsError::runtime(format!("stage temporary Windows batch script failed: {e}"))
                })?;
                let line = format!(
                    "{} /d /c {}",
                    quote_windows_arg(&comspec),
                    quote_windows_arg(&batch_path.to_string_lossy())
                );
                let wide = to_wide_nul_checked(line, "command line")?;
                Ok((wide, TempBatchFile(Some(batch_path))))
            } else {
                let line = format!("{} /d /s /c \"{}\"", quote_windows_arg(&comspec), script);
                let wide = to_wide_nul_checked(line, "command line")?;
                Ok((wide, TempBatchFile(None)))
            }
        }
        OsCommand::Argv(argv) => {
            if argv.is_empty() || argv[0].trim().is_empty() {
                return Err(OsError::invalid_arg(
                    "OS Sandbox command argv[0] cannot be empty",
                ));
            }
            for arg in argv {
                if arg.contains('\0') {
                    return Err(OsError::invalid_arg(
                        "OS Sandbox command argv must not contain NUL bytes",
                    ));
                }
            }
            // Guard against BatBadBut (CVE-2024-24576) when invoking `.bat`/`.cmd` scripts directly.
            if is_batch_program(&argv[0]) {
                for arg in &argv[1..] {
                    if arg
                        .chars()
                        .any(|c| matches!(c, '\r' | '\n' | '&' | '|' | '<' | '>' | '%' | '^'))
                    {
                        return Err(OsError::invalid_arg(
                            "batch script argv contains unsafe cmd.exe metacharacters",
                        ));
                    }
                }
            }
            let joined = argv
                .iter()
                .map(|a| quote_windows_arg(a))
                .collect::<Vec<_>>()
                .join(" ");
            let wide = to_wide_nul_checked(joined, "command line")?;
            Ok((wide, TempBatchFile(None)))
        }
    }
}

/// Quote a single argument according to Windows `CommandLineToArgvW` / MSVCRT rules.
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_windows_env_block(
    work_dir: &Path,
    tmp_dir: &Path,
    extra: &BTreeMap<String, String>,
) -> Vec<u16> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut upsert = |k: &str, v: String| {
        if let Some(pos) = entries
            .iter()
            .position(|(ek, _)| ek.eq_ignore_ascii_case(k))
        {
            entries[pos].1 = v;
        } else {
            entries.push((k.to_string(), v));
        }
    };

    let sys_root = std::env::var("SYSTEMROOT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let sys_drive = std::env::var("SYSTEMDRIVE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| sys_root.get(0..2).unwrap_or("C:").to_string());
    let comspec = std::env::var("COMSPEC")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!(r"{sys_root}\System32\cmd.exe"));
    let default_path = format!(r"{sys_root}\System32;{sys_root};{sys_root}\System32\Wbem");
    let tmp_str = tmp_dir.to_string_lossy().into_owned();
    let work_str = work_dir.to_string_lossy().into_owned();

    upsert("SYSTEMROOT", sys_root.clone());
    upsert("WINDIR", sys_root);
    upsert("SYSTEMDRIVE", sys_drive);
    upsert("COMSPEC", comspec);
    upsert("PATHEXT", ".COM;.EXE;.BAT;.CMD".to_string());
    upsert("PATH", default_path);
    upsert("LOCALAPPDATA", tmp_str.clone());
    upsert("APPDATA", tmp_str.clone());
    upsert("TEMP", tmp_str.clone());
    upsert("TMP", tmp_str.clone());
    upsert("TMPDIR", tmp_str);
    upsert("USERPROFILE", work_str.clone());
    upsert("HOME", work_str);

    for (k, v) in extra {
        if !k.is_empty() && !k.contains('=') && !k.contains('\0') && !v.contains('\0') {
            upsert(k, v.clone());
        }
    }

    // Win32 `CREATE_UNICODE_ENVIRONMENT` requires keys sorted case-insensitively.
    entries.sort_by_key(|a| a.0.to_ascii_uppercase());

    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        block.extend(OsStr::new(&k).encode_wide());
        block.push(b'=' as u16);
        block.extend(OsStr::new(&v).encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// Probe whether Windows AppContainer user-mode sandboxing is supported on the current host.
pub fn is_windows_appcontainer_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let probe_w = to_wide_nul_literal("nanocell.os.probe");
        let mut sid: PSID = ptr::null_mut();
        // SAFETY: `DeriveAppContainerSidFromAppContainerName` is a read-only deterministic SID derivation.
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(probe_w.as_ptr(), &mut sid) };
        if !sid.is_null() {
            // SAFETY: `sid` was allocated by `DeriveAppContainerSidFromAppContainerName`.
            unsafe {
                FreeSid(sid);
            }
        }
        hr == S_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_args_safely() {
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
        assert_eq!(quote_windows_arg(r#"a "b" c\"#), r#""a \"b\" c\\""#);
    }
}
