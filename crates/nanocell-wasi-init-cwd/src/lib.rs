//! WASI 0.3 startup CWD initializer using `wasi:cli/environment@0.3.0.get-initial-cwd`.
//!
//! Calling [`init_cwd`] at process startup queries `wasi:cli/environment.get-initial-cwd`
//! (provided by `wasi-libc` on `wasm32-wasip3`) and calls `std::env::set_current_dir`,
//! enabling the host runtime to auto-detect `get-initial-cwd` and expose a single clean
//! `/` root preopen with full POSIX `cwd` semantics and zero prefix collisions.

#[cfg(target_os = "wasi")]
#[repr(C)]
struct Wasip3String {
    ptr: *mut u8,
    len: usize,
}

#[cfg(target_os = "wasi")]
unsafe extern "C" {
    fn environment_get_initial_cwd(ret: *mut Wasip3String) -> bool;
    fn free(ptr: *mut core::ffi::c_void);
}

/// Initialize the WASI guest's working directory from `wasi:cli/environment.get-initial-cwd`.
pub fn init_cwd() {
    #[cfg(target_os = "wasi")]
    {
        let mut raw = Wasip3String {
            ptr: core::ptr::null_mut(),
            len: 0,
        };
        let has_cwd = unsafe { environment_get_initial_cwd(&mut raw) };
        if has_cwd && !raw.ptr.is_null() {
            let bytes = unsafe { core::slice::from_raw_parts(raw.ptr, raw.len) };
            if let Ok(path) = core::str::from_utf8(bytes)
                && !path.is_empty()
                && path != "/"
            {
                let _ = std::env::set_current_dir(path);
            }
            unsafe { free(raw.ptr.cast()) };
        }
    }
}
