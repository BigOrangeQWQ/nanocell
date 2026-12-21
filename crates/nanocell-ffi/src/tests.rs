use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::buffer::{bytes_from_raw, str_from_raw};
use crate::*;

extern "C" fn test_ptc_cb(
    _ud: *mut c_void,
    meta_ptr: *const u8,
    meta_len: usize,
    _bin_ptr: *const u8,
    _bin_len: usize,
    reply_sink: *mut NanocellReplySink,
) {
    let meta = unsafe { str_from_raw(meta_ptr, meta_len) }.unwrap();
    let val: serde_json::Value = serde_json::from_str(meta).unwrap();
    match val["tool"].as_str().unwrap_or("") {
        "bin_echo" => {
            let data = [0x89u8, 0x50, 0x4E, 0x47];
            unsafe {
                // Empty media type must fall back to "application/octet-stream".
                nanocell_reply_set_binary(
                    reply_sink,
                    std::ptr::null(),
                    0,
                    data.as_ptr(),
                    data.len(),
                );
            }
        }
        "json_echo" => {
            let reply = br#"{"sum":42}"#;
            unsafe {
                nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len());
            }
        }
        "text_echo" => {
            let reply = b"hello-text";
            unsafe {
                nanocell_reply_set_text(reply_sink, reply.as_ptr(), reply.len());
            }
        }
        _ => unsafe {
            // Null/empty error must fall back to "host tool error".
            nanocell_reply_set_error(reply_sink, std::ptr::null(), 0);
        },
    }
}

extern "C" fn slow_user_data_cb(
    ud: *mut c_void,
    _meta_ptr: *const u8,
    _meta_len: usize,
    _bin_ptr: *const u8,
    _bin_len: usize,
    reply_sink: *mut NanocellReplySink,
) {
    std::thread::sleep(std::time::Duration::from_millis(80));
    // SAFETY: `ud` points to an `AtomicBool` freed only after `nanocell_session_destroy`.
    let flag = unsafe { &*(ud as *const AtomicBool) };
    assert!(
        flag.load(Ordering::SeqCst),
        "user_data must still be live during in-flight callback"
    );
    let reply = br#"{"done":true}"#;
    unsafe {
        nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len());
    }
}

extern "C" fn cancel_aware_ptc_cb(
    ud: *mut c_void,
    _meta_ptr: *const u8,
    _meta_len: usize,
    _bin_ptr: *const u8,
    _bin_len: usize,
    cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellReplySink,
) {
    // SAFETY: `ud` points to an `AtomicBool` freed only after `nanocell_session_destroy`.
    let observed = unsafe { &*(ud as *const AtomicBool) };
    for _ in 0..200 {
        if unsafe { nanocell_cancel_is_requested(cancel_token) } != 0 {
            observed.store(true, Ordering::SeqCst);
            let msg = b"cancelled";
            unsafe { nanocell_reply_set_error(reply_sink, msg.as_ptr(), msg.len()) };
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let reply = br#"{"done":true}"#;
    unsafe { nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len()) };
}

extern "C" fn cancel_aware_staged_cb(
    ud: *mut c_void,
    _inv_ptr: *const u8,
    _inv_len: usize,
    cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellReplySink,
) {
    // SAFETY: `ud` points to an `AtomicBool` freed only after `nanocell_session_destroy`.
    let observed = unsafe { &*(ud as *const AtomicBool) };
    for _ in 0..200 {
        if unsafe { nanocell_cancel_is_requested(cancel_token) } != 0 {
            observed.store(true, Ordering::SeqCst);
            let msg = b"staged-cancelled";
            unsafe { nanocell_reply_set_error(reply_sink, msg.as_ptr(), msg.len()) };
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let reply = br#"{"done":true}"#;
    unsafe { nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len()) };
}

#[test]
fn c_abi_end_to_end_session_ptc_vfs_and_safety_guards() {
    assert_eq!(nanocell_ffi_abi_version(), NANOCELL_FFI_ABI_VERSION);
    let caps_buf = nanocell_ffi_capabilities_json();
    unsafe {
        let caps: serde_json::Value =
            serde_json::from_str(str_from_raw(caps_buf.ptr, caps_buf.len).unwrap()).unwrap();
        nanocell_buffer_free(caps_buf);
        assert_eq!(caps["abiVersion"], NANOCELL_FFI_ABI_VERSION);
        assert_eq!(caps["crateVersion"], env!("CARGO_PKG_VERSION"));
        assert_ne!(caps["targetTriple"], "unknown");
        assert_ne!(caps["buildProfile"], "unknown");
    }
    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        nanocell_buffer_free(err);

        let mut err = NanocellBuffer::empty();
        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        // 1. Reject `(NULL, len > 0)` instead of silently truncating to empty
        let path = b"/work/guard.txt";
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                path.as_ptr(),
                path.len(),
                std::ptr::null(),
                16,
                1,
                &mut err
            ),
            NANOCELL_ERR
        );
        assert!(!err.ptr.is_null());
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        // 2. Reject empty or NUL-terminated path in vfs_rm (must NOT wipe /work)
        let keep = b"/work/keep.txt";
        let keep_data = b"safe";
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                keep.as_ptr(),
                keep.len(),
                keep_data.as_ptr(),
                keep_data.len(),
                1,
                &mut err
            ),
            NANOCELL_OK
        );
        let bad_nul = b"tmp.txt\0";
        assert_eq!(
            nanocell_session_vfs_rm(sess, bad_nul.as_ptr(), bad_nul.len(), 1, 1, &mut err),
            NANOCELL_ERR
        );
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(
            nanocell_session_vfs_rm(sess, std::ptr::null(), 0, 1, 1, &mut err),
            NANOCELL_ERR
        );
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        // 3. Empty file read returns NULL ptr (never dangling 0x1)
        let empty_path = b"/work/empty.bin";
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                empty_path.as_ptr(),
                empty_path.len(),
                std::ptr::null(),
                0,
                1,
                &mut err
            ),
            NANOCELL_OK
        );
        let empty_buf =
            nanocell_session_vfs_read(sess, empty_path.as_ptr(), empty_path.len(), &mut err);
        assert!(err.ptr.is_null());
        assert!(empty_buf.ptr.is_null());
        assert_eq!(empty_buf.len, 0);
        nanocell_buffer_free(empty_buf);

        // 4. VFS mkdir, stat, list_dir, rm
        let dir = b"/work/sub";
        assert_eq!(
            nanocell_session_vfs_mkdir(sess, dir.as_ptr(), dir.len(), 1, &mut err),
            NANOCELL_OK
        );
        let stat_buf = nanocell_session_vfs_stat(sess, keep.as_ptr(), keep.len(), &mut err);
        assert!(err.ptr.is_null());
        let stat_json: serde_json::Value =
            serde_json::from_str(str_from_raw(stat_buf.ptr, stat_buf.len).unwrap()).unwrap();
        nanocell_buffer_free(stat_buf);
        assert_eq!(stat_json["type"], "file");
        assert_eq!(stat_json["size"], 4);
        assert!(stat_json.get("rev").is_some());

        let work = b"/work";
        let list_buf = nanocell_session_vfs_list_dir(sess, work.as_ptr(), work.len(), &mut err);
        assert!(err.ptr.is_null());
        let list_str = str_from_raw(list_buf.ptr, list_buf.len).unwrap().to_string();
        nanocell_buffer_free(list_buf);
        assert!(list_str.contains("keep.txt"));
        assert!(list_str.contains("sub"));

        assert_eq!(
            nanocell_session_vfs_rm(sess, dir.as_ptr(), dir.len(), 1, 0, &mut err),
            NANOCELL_OK
        );

        // 5. PTC binary/json/text/error replies + stubs + network policy
        let specs = br#"[
            {"name":"bin_echo","description":"echo png","returnsBinary":true},
            {"name":"json_echo","description":"echo json"},
            {"name":"text_echo","description":"echo text"},
            {"name":"fail_echo","description":"echo error"}
        ]"#;
        assert_eq!(
            nanocell_session_register_ptc_tools(sess, specs.as_ptr(), specs.len(), &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_set_ptc_handler(sess, Some(test_ptc_cb), std::ptr::null_mut()),
            NANOCELL_OK
        );

        let lang = b"ts";
        let stubs = nanocell_session_generate_stubs(sess, lang.as_ptr(), lang.len(), &mut err);
        assert!(err.ptr.is_null());
        assert!(
            str_from_raw(stubs.ptr, stubs.len)
                .unwrap()
                .contains("function bin_echo")
        );
        nanocell_buffer_free(stubs);

        let policy = br#"{"allowNetwork":true,"blockPrivateNetworks":true,"defaultDeny":true}"#;
        assert_eq!(
            nanocell_session_set_network_policy(sess, policy.as_ptr(), policy.len(), &mut err),
            NANOCELL_OK
        );

        let req = serde_json::json!({
            "code": r#"
                const b = await ptc.bin_echo({});
                const j = await ptc.json_echo({});
                const t = await ptc.text_echo({});
                const e = await ptc.fail_echo({});
                fs.writeFile('/work/out.png', b.binary);
                return { mime: b.mediaType, len: b.binary.length, sum: j.data.sum, txt: t.data, err: e.error };
            "#,
            "tier": "ts"
        })
        .to_string();
        let out_buf = nanocell_session_exec(
            rt,
            sess,
            req.as_ptr(),
            req.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut err,
        );
        assert!(err.ptr.is_null());
        let parsed: serde_json::Value =
            serde_json::from_str(str_from_raw(out_buf.ptr, out_buf.len).unwrap()).unwrap();
        nanocell_buffer_free(out_buf);
        assert_eq!(parsed["exitCode"], 0);
        let val: serde_json::Value =
            serde_json::from_str(parsed["valueJson"].as_str().unwrap()).unwrap();
        assert_eq!(val["mime"], "application/octet-stream");
        assert_eq!(val["len"], 4);
        assert_eq!(val["sum"], 42);
        assert_eq!(val["txt"], "hello-text");
        assert_eq!(val["err"], "host tool error");

        let out_path = b"/work/out.png";
        let read_buf =
            nanocell_session_vfs_read(sess, out_path.as_ptr(), out_path.len(), &mut err);
        assert!(err.ptr.is_null());
        assert_eq!(
            bytes_from_raw(read_buf.ptr, read_buf.len).unwrap(),
            &[0x89, 0x50, 0x4E, 0x47]
        );
        nanocell_buffer_free(read_buf);

        // 6. Abort handle interrupts infinite Python loop
        let abort = nanocell_abort_create(rt);
        assert!(!abort.is_null());
        let abort_addr = abort as usize;
        let trigger_thread = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            nanocell_abort_trigger(abort_addr as *const NanocellAbortHandle);
        });
        let py_loop = r#"{"code":"while True:\n    pass","tier":"py","timeoutMs":5000}"#;
        let aborted_buf = nanocell_session_exec(
            rt,
            sess,
            py_loop.as_ptr(),
            py_loop.len(),
            std::ptr::null(),
            0,
            abort,
            &mut err,
        );
        let _ = trigger_thread.join();
        assert!(err.ptr.is_null());
        let aborted_val: serde_json::Value =
            serde_json::from_str(str_from_raw(aborted_buf.ptr, aborted_buf.len).unwrap()).unwrap();
        nanocell_buffer_free(aborted_buf);
        assert_eq!(aborted_val["aborted"], true);
        nanocell_abort_destroy(abort);

        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_session_destroy_waits_for_inflight_callback_after_timeout() {
    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        let user_ctx = Box::new(AtomicBool::new(true));
        let ud_ptr = (&*user_ctx as *const AtomicBool as *mut AtomicBool).cast::<c_void>();

        let specs = br#"[{"name":"slow_cb","description":"slow"}]"#;
        assert_eq!(
            nanocell_session_register_ptc_tools(sess, specs.as_ptr(), specs.len(), &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_set_ptc_handler(sess, Some(slow_user_data_cb), ud_ptr),
            NANOCELL_OK
        );

        let req = r#"{"code":"return await ptc.slow_cb({});","tier":"ts","timeoutMs":20}"#;
        let res_buf = nanocell_session_exec(
            rt,
            sess,
            req.as_ptr(),
            req.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut err,
        );
        assert!(err.ptr.is_null());
        let parsed: serde_json::Value =
            serde_json::from_str(str_from_raw(res_buf.ptr, res_buf.len).unwrap()).unwrap();
        nanocell_buffer_free(res_buf);
        assert_eq!(parsed["timedOut"], true);

        // Destroy session while callback may still be running; must wait before returning
        // so invalidating & freeing `user_ctx` afterwards cannot UAF.
        nanocell_session_destroy(sess);
        user_ctx.store(false, Ordering::SeqCst);
        drop(user_ctx);

        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_cancel_token_propagates_to_ptc_and_staged_callbacks() {
    unsafe {
        assert_eq!(nanocell_cancel_is_requested(std::ptr::null()), 0);

        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        // 1. PTC `*_ex` callback receives cancel signal on `nanocell_session_abort_all`
        let ptc_cancel_seen = Box::new(AtomicBool::new(false));
        let ptc_ud = (&*ptc_cancel_seen as *const AtomicBool as *mut AtomicBool).cast::<c_void>();
        let specs = br#"[{"name":"hang_ptc","description":"waits for cancel"}]"#;
        assert_eq!(
            nanocell_session_register_ptc_tools(sess, specs.as_ptr(), specs.len(), &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_set_ptc_handler_ex(sess, Some(cancel_aware_ptc_cb), ptc_ud),
            NANOCELL_OK
        );

        let sess_addr = sess as usize;
        let aborter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            assert_eq!(
                nanocell_session_abort_all(sess_addr as *const NanocellSessionHandle),
                NANOCELL_OK
            );
        });
        let req = r#"{"code":"return await ptc.hang_ptc({});","tier":"ts","timeoutMs":5000}"#;
        let out = nanocell_session_exec(
            rt,
            sess,
            req.as_ptr(),
            req.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut err,
        );
        let _ = aborter.join();
        assert!(err.ptr.is_null());
        let parsed: serde_json::Value =
            serde_json::from_str(str_from_raw(out.ptr, out.len).unwrap()).unwrap();
        nanocell_buffer_free(out);
        assert_eq!(parsed["aborted"], true);

        // 2. Staged `*_ex` callback receives cancel signal on per-tool timeout
        let staged_cancel_seen = Box::new(AtomicBool::new(false));
        let staged_ud =
            (&*staged_cancel_seen as *const AtomicBool as *mut AtomicBool).cast::<c_void>();
        let staged_specs =
            br#"[{"name":"hang_staged","description":"waits","limits":{"timeoutMs":30}}]"#;
        assert_eq!(
            nanocell_session_register_staged_tools(
                sess,
                staged_specs.as_ptr(),
                staged_specs.len(),
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_set_staged_handler_ex(sess, Some(cancel_aware_staged_cb), staged_ud),
            NANOCELL_OK
        );

        let staged_req =
            r#"{"code":"return await ptc.hang_staged({});","tier":"ts","timeoutMs":5000}"#;
        let staged_out = nanocell_session_exec(
            rt,
            sess,
            staged_req.as_ptr(),
            staged_req.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut err,
        );
        assert!(err.ptr.is_null());
        let staged_parsed: serde_json::Value =
            serde_json::from_str(str_from_raw(staged_out.ptr, staged_out.len).unwrap()).unwrap();
        nanocell_buffer_free(staged_out);
        assert!(
            staged_parsed["valueJson"]
                .as_str()
                .unwrap_or_default()
                .contains("timed out")
        );

        // `session_destroy` waits for callbacks, which should have exited quickly via cancel
        nanocell_session_destroy(sess);
        assert!(
            ptc_cancel_seen.load(Ordering::SeqCst),
            "PTC *_ex callback must observe nanocell_cancel_is_requested == 1"
        );
        assert!(
            staged_cancel_seen.load(Ordering::SeqCst),
            "Staged *_ex callback must observe nanocell_cancel_is_requested == 1"
        );
        drop(ptc_cancel_seen);
        drop(staged_cancel_seen);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_replace_tools_and_vfs_read_range() {
    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        // 1. Replace PTC & staged tool specs atomically (and clear with empty slice)
        let init = br#"[{"name":"old_tool","description":"old"}]"#;
        assert_eq!(
            nanocell_session_register_ptc_tools(sess, init.as_ptr(), init.len(), &mut err),
            NANOCELL_OK
        );
        let next = br#"[{"name":"new_tool","description":"new"}]"#;
        assert_eq!(
            nanocell_session_replace_ptc_tools(sess, next.as_ptr(), next.len(), &mut err),
            NANOCELL_OK
        );
        let lang = b"ts";
        let stubs = nanocell_session_generate_stubs(sess, lang.as_ptr(), lang.len(), &mut err);
        assert!(err.ptr.is_null());
        let stubs_str = str_from_raw(stubs.ptr, stubs.len).unwrap().to_string();
        nanocell_buffer_free(stubs);
        assert!(!stubs_str.contains("old_tool"));
        assert!(stubs_str.contains("new_tool"));

        let staged = br#"[{"name":"s_tool","description":"staged"}]"#;
        assert_eq!(
            nanocell_session_replace_staged_tools(sess, staged.as_ptr(), staged.len(), &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_replace_ptc_tools(sess, std::ptr::null(), 0, &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_replace_staged_tools(sess, std::ptr::null(), 0, &mut err),
            NANOCELL_OK
        );
        let empty_stubs =
            nanocell_session_generate_stubs(sess, lang.as_ptr(), lang.len(), &mut err);
        assert!(err.ptr.is_null());
        let empty_str = str_from_raw(empty_stubs.ptr, empty_stubs.len)
            .unwrap()
            .to_string();
        nanocell_buffer_free(empty_stubs);
        assert!(!empty_str.contains("new_tool"));
        assert!(!empty_str.contains("s_tool"));

        // 2. `vfs_read_range` reads slices without reading full file and returns NULL on EOF
        let p = b"/work/slice.txt";
        let payload = b"abcdefghij";
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                p.as_ptr(),
                p.len(),
                payload.as_ptr(),
                payload.len(),
                1,
                &mut err
            ),
            NANOCELL_OK
        );
        let part = nanocell_session_vfs_read_range(sess, p.as_ptr(), p.len(), 2, 4, &mut err);
        assert!(err.ptr.is_null());
        assert_eq!(bytes_from_raw(part.ptr, part.len).unwrap(), b"cdef");
        nanocell_buffer_free(part);

        let eof = nanocell_session_vfs_read_range(sess, p.as_ptr(), p.len(), 50, 10, &mut err);
        assert!(err.ptr.is_null());
        assert!(eof.ptr.is_null());
        assert_eq!(eof.len, 0);
        nanocell_buffer_free(eof);

        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn ffi_registers_wasip3_cli_component_with_aliases_and_rejects_core_module() {
    let wasm_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/runtime-brush/wasm");
    let strings_path = wasm_dir.join("strings.wasm");
    if !wasm_dir.join("brush.wasm").exists() || !strings_path.exists() {
        return;
    }

    unsafe {
        let mut err = NanocellBuffer::empty();
        let cfg = serde_json::json!({ "wasmDir": wasm_dir }).to_string();
        let rt = nanocell_runtime_create(cfg.as_ptr(), cfg.len(), &mut err);
        assert!(!rt.is_null(), "err={:?}", str_from_raw(err.ptr, err.len));

        // 1. Core Wasm module must fail cleanly via out_error
        let bad_cmd = b"bad-core";
        let core_bytes = b"\x00asm\x01\x00\x00\x00";
        let rc = nanocell_runtime_register_wasip3_bytes(
            rt,
            bad_cmd.as_ptr(),
            bad_cmd.len(),
            core_bytes.as_ptr(),
            core_bytes.len(),
            std::ptr::null(),
            0,
            &mut err,
        );
        assert_eq!(rc, NANOCELL_ERR);
        assert!(!err.ptr.is_null());
        nanocell_buffer_free(err);
        err = NanocellBuffer::empty();

        // 2. Register real WASI 0.3 component via file with alias
        let cmd = b"ffi-strings";
        let path_str = strings_path.to_string_lossy();
        let opts = br#"{"aliases":["ffi-str-alias"]}"#;
        let rc2 = nanocell_runtime_register_wasip3_file(
            rt,
            cmd.as_ptr(),
            cmd.len(),
            path_str.as_ptr(),
            path_str.len(),
            opts.as_ptr(),
            opts.len(),
            &mut err,
        );
        assert_eq!(rc2, NANOCELL_OK, "err={:?}", str_from_raw(err.ptr, err.len));

        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        let req = serde_json::json!({
            "code": "printf '\\x00hello-ffi\\x00' | ffi-str-alias",
            "tier": "bash"
        })
        .to_string();
        let out = nanocell_session_exec(
            rt,
            sess,
            req.as_ptr(),
            req.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut err,
        );
        assert!(err.ptr.is_null());
        let json: serde_json::Value =
            serde_json::from_str(str_from_raw(out.ptr, out.len).unwrap()).unwrap();
        nanocell_buffer_free(out);
        assert_eq!(json["exitCode"], 0);
        assert_eq!(json["stdout"], "hello-ffi\n");

        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
    }
}
