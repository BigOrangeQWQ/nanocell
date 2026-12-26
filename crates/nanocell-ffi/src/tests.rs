use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::buffer::{bytes_from_raw, str_from_raw};
use crate::*;

struct TestCallbackCtx {
    session: *const NanocellSessionHandle,
    saw_cancel: AtomicBool,
}

unsafe impl Send for TestCallbackCtx {}
unsafe impl Sync for TestCallbackCtx {}

extern "C" fn test_ptc_cb(
    ud: *mut c_void,
    meta_ptr: *const u8,
    meta_len: usize,
    _bin_ptr: *const u8,
    _bin_len: usize,
    cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellReplySink,
) {
    assert_eq!(unsafe { nanocell_cancel_is_requested(cancel_token) }, 0);
    let meta = unsafe { str_from_raw(meta_ptr, meta_len) }.unwrap();
    let val: serde_json::Value = serde_json::from_str(meta).unwrap();
    match val["name"].as_str().unwrap_or("") {
        "bin_echo" => {
            let data = [0x89u8, 0x50, 0x4E, 0x47];
            unsafe {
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
        "reentrant_mount" => {
            let ctx = unsafe { &*(ud as *const TestCallbackCtx) };
            let spec = br#"{"kind":"virtualFiles","guestPath":"/reentrant","files":{"ok.txt":"mounted-inside-callback"}}"#;
            let mut err = NanocellBuffer::empty();
            let rc = unsafe {
                nanocell_session_mount(ctx.session, spec.as_ptr(), spec.len(), &mut err)
            };
            assert_eq!(rc, NANOCELL_OK, "reentrant mount failed");
            unsafe { nanocell_buffer_free(err) };
            let reply = br#"{"mounted":"/reentrant"}"#;
            unsafe {
                nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len());
            }
        }
        _ => unsafe {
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
    _cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellReplySink,
) {
    std::thread::sleep(std::time::Duration::from_millis(80));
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

struct StreamCollector {
    stdout: Mutex<Vec<u8>>,
    stderr: Mutex<Vec<u8>>,
    chunks: AtomicUsize,
}

extern "C" fn stream_collect_cb(
    ud: *mut c_void,
    stream_id: u8,
    chunk_ptr: *const u8,
    chunk_len: usize,
) {
    let col = unsafe { &*(ud as *const StreamCollector) };
    let bytes = unsafe { bytes_from_raw(chunk_ptr, chunk_len) }.unwrap_or(&[]);
    col.chunks.fetch_add(1, Ordering::SeqCst);
    if stream_id == NANOCELL_STREAM_STDOUT {
        col.stdout.lock().unwrap().extend_from_slice(bytes);
    } else if stream_id == NANOCELL_STREAM_STDERR {
        col.stderr.lock().unwrap().extend_from_slice(bytes);
    }
}

extern "C" fn audit_collect_cb(ud: *mut c_void, ptr: *const u8, len: usize) {
    let list = unsafe { &*(ud as *const Mutex<Vec<serde_json::Value>>) };
    if let Ok(s) = unsafe { str_from_raw(ptr, len) }
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(s)
    {
        list.lock().unwrap().push(v);
    }
}

extern "C" fn cli_test_cb(
    ud: *mut c_void,
    req_ptr: *const u8,
    req_len: usize,
    stdin_ptr: *const u8,
    stdin_len: usize,
    cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellCliReplySink,
) {
    let ctx = unsafe { &*(ud as *const TestCallbackCtx) };
    let raw = unsafe { str_from_raw(req_ptr, req_len) }.unwrap();
    let req: serde_json::Value = serde_json::from_str(raw).unwrap();
    let stdin = unsafe { bytes_from_raw(stdin_ptr, stdin_len) }.unwrap();
    match req["command"].as_str().unwrap_or("") {
        "cli-echo" => {
            let mut out = b"ECHO:".to_vec();
            out.extend_from_slice(stdin);
            unsafe {
                nanocell_cli_reply_set(reply_sink, 0, out.as_ptr(), out.len(), std::ptr::null(), 0);
            }
        }
        "cli-mount" => {
            let spec = br#"{"kind":"virtualFiles","guestPath":"/cli_mounted","files":{"hi.txt":"from-cli-cb"}}"#;
            let mut err = NanocellBuffer::empty();
            let rc = unsafe {
                nanocell_session_mount(ctx.session, spec.as_ptr(), spec.len(), &mut err)
            };
            unsafe { nanocell_buffer_free(err) };
            let out = if rc == NANOCELL_OK { b"MOUNTED\n".as_slice() } else { b"ERR\n".as_slice() };
            unsafe {
                nanocell_cli_reply_set(reply_sink, rc, out.as_ptr(), out.len(), std::ptr::null(), 0);
            }
        }
        "cli-hang" => {
            for _ in 0..200 {
                if unsafe { nanocell_cancel_is_requested(cancel_token) } != 0 {
                    ctx.saw_cancel.store(true, Ordering::SeqCst);
                    let err_msg = b"cli-cancelled\n";
                    unsafe {
                        nanocell_cli_reply_set(
                            reply_sink,
                            130,
                            std::ptr::null(),
                            0,
                            err_msg.as_ptr(),
                            err_msg.len(),
                        );
                    }
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        _ => {}
    }
}

fn parse_buf_json(buf: NanocellBuffer) -> serde_json::Value {
    let v = unsafe {
        let s = str_from_raw(buf.ptr, buf.len).unwrap();
        serde_json::from_str::<serde_json::Value>(s).unwrap()
    };
    unsafe { nanocell_buffer_free(buf) };
    v
}

#[test]
fn c_abi_v4_capabilities_errors_full_vfs_and_ptc_reentrancy() {
    assert_eq!(nanocell_ffi_abi_version(), 4);
    let caps = parse_buf_json(nanocell_ffi_capabilities_json());
    assert_eq!(caps["abiVersion"], 4);
    assert_eq!(
        caps["runtimes"],
        serde_json::json!(["ts", "js", "py", "bash", "os"])
    );
    assert!(caps.get("l3Available").is_none());
    assert!(caps.get("tiers").is_none());
    assert_eq!(caps["witPtc"], true);
    assert!(caps["osSandbox"].is_object());
    assert!(caps["osSandbox"]["backends"].is_array());
    #[cfg(windows)]
    {
        assert_eq!(caps["osSandbox"]["backends"], serde_json::json!(["wasm-os"]));
        assert!(caps["osSandbox"]["nativeDriver"].is_null());
    }
    assert_eq!(caps["hostMounts"], true);
    assert_eq!(caps["overlayCow"], true);
    assert_eq!(caps["snapshots"], true);
    assert_eq!(caps["streamingOutput"], true);
    assert_eq!(caps["shellCommands"], true);
    assert_eq!(caps["shellInterpreters"], true);
    assert_eq!(caps["audit"], true);
    assert_eq!(caps["customDevices"], false);

    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        let audit_events = Box::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let audit_ud = (&*audit_events as *const Mutex<Vec<serde_json::Value>>
            as *mut Mutex<Vec<serde_json::Value>>)
            .cast::<c_void>();
        assert_eq!(
            nanocell_session_set_audit_handler(sess, Some(audit_collect_cb), audit_ud),
            NANOCELL_OK
        );

        // Structured INVALID_ARG error on unknown flag bits and `(NULL, len > 0)`
        let path = b"/work/guard.txt";
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                path.as_ptr(),
                path.len(),
                std::ptr::null(),
                8,
                0,
                NANOCELL_VFS_FLAG_NONE,
                &mut err
            ),
            NANOCELL_ERR_INVALID_ARG
        );
        let err_json = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(err_json["kind"], "invalid_arg");
        assert_eq!(err_json["code"], "INVALID_ARG");

        assert_eq!(
            nanocell_session_vfs_read(sess, path.as_ptr(), path.len(), 1u32 << 20, &mut err).ptr,
            std::ptr::null_mut()
        );
        let flag_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(flag_err["kind"], "invalid_arg");

        // Policy enforcement + PRIVILEGED bypass
        let fs_policy =
            br#"{"defaultAccess":"rw","rules":[{"prefix":"/work/ro","access":"ro"}]}"#;
        assert_eq!(
            nanocell_session_set_fs_policy(sess, fs_policy.as_ptr(), fs_policy.len(), &mut err),
            NANOCELL_OK
        );
        let ro_path = b"/work/ro/secret.txt";
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                ro_path.as_ptr(),
                ro_path.len(),
                b"no".as_ptr(),
                2,
                0,
                NANOCELL_VFS_FLAG_RECURSIVE,
                &mut err
            ),
            NANOCELL_ERR_POLICY
        );
        let pol_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(pol_err["kind"], "policy");
        assert_eq!(pol_err["code"], "EROFS");

        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                ro_path.as_ptr(),
                ro_path.len(),
                b"yes".as_ptr(),
                3,
                0o600,
                NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE,
                &mut err
            ),
            NANOCELL_OK
        );

        // Full 18 VFS exports smoke: write, append, write_range, truncate, read, read_range,
        // stat, lstat, exists, list_dir, mkdir, rename, copy, chmod, utimes, link(hard+sym),
        // readlink, realpath, remove(dir_only/file_only), seed
        let f1 = b"/work/a.txt";
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                f1.as_ptr(),
                f1.len(),
                b"hello ".as_ptr(),
                6,
                0o644,
                NANOCELL_VFS_FLAG_NONE,
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                f1.as_ptr(),
                f1.len(),
                b"world!".as_ptr(),
                6,
                0,
                NANOCELL_VFS_FLAG_APPEND,
                &mut err
            ),
            NANOCELL_OK
        );
        let mut written = 0usize;
        assert_eq!(
            nanocell_session_vfs_write_range(
                sess,
                f1.as_ptr(),
                f1.len(),
                6,
                b"WORLD".as_ptr(),
                5,
                NANOCELL_VFS_FLAG_NONE,
                &mut written,
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(written, 5);
        assert_eq!(
            nanocell_session_vfs_truncate(sess, f1.as_ptr(), f1.len(), 11, 0, &mut err),
            NANOCELL_OK
        );
        let full_buf = nanocell_session_vfs_read(sess, f1.as_ptr(), f1.len(), 0, &mut err);
        assert!(err.ptr.is_null());
        assert_eq!(bytes_from_raw(full_buf.ptr, full_buf.len).unwrap(), b"hello WORLD");
        nanocell_buffer_free(full_buf);

        let part_buf =
            nanocell_session_vfs_read_range(sess, f1.as_ptr(), f1.len(), 6, 5, 0, &mut err);
        assert_eq!(bytes_from_raw(part_buf.ptr, part_buf.len).unwrap(), b"WORLD");
        nanocell_buffer_free(part_buf);

        let f_copy = b"/work/b.txt";
        assert_eq!(
            nanocell_session_vfs_copy(sess, f1.as_ptr(), f1.len(), f_copy.as_ptr(), f_copy.len(), 0, &mut err),
            NANOCELL_OK
        );
        let f_ren = b"/work/c.txt";
        assert_eq!(
            nanocell_session_vfs_rename(sess, f_copy.as_ptr(), f_copy.len(), f_ren.as_ptr(), f_ren.len(), 0, &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_vfs_chmod(sess, f_ren.as_ptr(), f_ren.len(), 0o750, 0, &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_vfs_utimes(
                sess,
                f_ren.as_ptr(),
                f_ren.len(),
                1_700_000_000_000,
                1_700_000_001_000,
                0,
                &mut err
            ),
            NANOCELL_OK
        );
        let st = parse_buf_json(nanocell_session_vfs_stat(
            sess,
            f_ren.as_ptr(),
            f_ren.len(),
            0,
            &mut err,
        ));
        assert_eq!(st["mode"].as_u64().unwrap() & 0o777, 0o750);
        assert_eq!(st["mtimeMs"], 1_700_000_001_000i64);

        let hard = b"/work/c.hard";
        assert_eq!(
            nanocell_session_vfs_link(sess, f_ren.as_ptr(), f_ren.len(), hard.as_ptr(), hard.len(), 0, &mut err),
            NANOCELL_OK
        );
        let sym = b"/work/c.sym";
        assert_eq!(
            nanocell_session_vfs_link(
                sess,
                f_ren.as_ptr(),
                f_ren.len(),
                sym.as_ptr(),
                sym.len(),
                NANOCELL_VFS_FLAG_SYMLINK,
                &mut err
            ),
            NANOCELL_OK
        );
        let lstat = parse_buf_json(nanocell_session_vfs_stat(
            sess,
            sym.as_ptr(),
            sym.len(),
            NANOCELL_VFS_FLAG_NOFOLLOW,
            &mut err,
        ));
        assert_eq!(lstat["type"], "symlink");
        let rl = nanocell_session_vfs_readlink(sess, sym.as_ptr(), sym.len(), 0, &mut err);
        assert_eq!(str_from_raw(rl.ptr, rl.len).unwrap(), "/work/c.txt");
        nanocell_buffer_free(rl);
        let rp = nanocell_session_vfs_realpath(sess, sym.as_ptr(), sym.len(), 0, &mut err);
        assert_eq!(str_from_raw(rp.ptr, rp.len).unwrap(), "/work/c.txt");
        nanocell_buffer_free(rp);

        // DIR_ONLY / FILE_ONLY remove & mkdir
        let d = b"/work/dir1/nested";
        assert_eq!(
            nanocell_session_vfs_mkdir(
                sess,
                d.as_ptr(),
                d.len(),
                0o755,
                NANOCELL_VFS_FLAG_RECURSIVE,
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_vfs_remove(
                sess,
                d.as_ptr(),
                d.len(),
                NANOCELL_VFS_FLAG_DIR_ONLY,
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_vfs_remove(
                sess,
                hard.as_ptr(),
                hard.len(),
                NANOCELL_VFS_FLAG_FILE_ONLY,
                &mut err
            ),
            NANOCELL_OK
        );
        let mut ex = 99u8;
        assert_eq!(
            nanocell_session_vfs_exists(sess, hard.as_ptr(), hard.len(), 0, &mut ex, &mut err),
            NANOCELL_OK
        );
        assert_eq!(ex, 0);

        // Bulk seed (base64 + UTF-8)
        let seed = br#"{"files":{"bin.dat":{"content":"AQIDBA==","encoding":"base64"},"txt.md":"hi"}}"#;
        assert_eq!(
            nanocell_session_vfs_seed(sess, seed.as_ptr(), seed.len(), &mut err),
            NANOCELL_OK
        );
        let bin_buf =
            nanocell_session_vfs_read(sess, b"/work/bin.dat".as_ptr(), 13, 0, &mut err);
        assert_eq!(bytes_from_raw(bin_buf.ptr, bin_buf.len).unwrap(), &[1, 2, 3, 4]);
        nanocell_buffer_free(bin_buf);

        let dir_entries = parse_buf_json(nanocell_session_vfs_list_dir(
            sess,
            b"/work".as_ptr(),
            5,
            0,
            &mut err,
        ));
        assert!(dir_entries.as_array().unwrap().len() >= 3);

        // PTC set_tools, inspect, remove_tools, reentrant mount + streaming exec + invalid runtime
        let ptc_req = br#"{
            "mode":"replace",
            "parseOptions":{"defaultNamespace":"demo"},
            "tools":[
                {"name":"bin_echo","description":"png","returnsBinary":true},
                {"name":"json_echo","description":"json"},
                {"name":"text_echo","description":"text"},
                {"name":"reentrant_mount","description":"mounts /reentrant"},
                {"name":"remove_me","description":"temp"}
            ]
        }"#;
        assert_eq!(
            nanocell_session_ptc_set_tools(sess, ptc_req.as_ptr(), ptc_req.len(), &mut err),
            NANOCELL_OK
        );
        let rm_req = br#"{"names":["demo.remove_me"]}"#;
        assert_eq!(
            nanocell_session_ptc_remove_tools(sess, rm_req.as_ptr(), rm_req.len(), &mut err),
            NANOCELL_OK
        );
        let list_ns_req = br#"{"action":"listNamespaces"}"#;
        let list_ns = parse_buf_json(nanocell_session_ptc_inspect(
            sess,
            list_ns_req.as_ptr(),
            list_ns_req.len(),
            &mut err,
        ));
        assert_eq!(list_ns, serde_json::json!(["demo"]));

        let list_req = br#"{"action":"list"}"#;
        let list_names = parse_buf_json(nanocell_session_ptc_inspect(
            sess,
            list_req.as_ptr(),
            list_req.len(),
            &mut err,
        ));
        assert!(!list_names.to_string().contains("remove_me"));

        let render_ns_req = br#"{"action":"renderNamespace","namespace":"demo","language":"ts"}"#;
        let render_ns = nanocell_session_ptc_inspect(
            sess,
            render_ns_req.as_ptr(),
            render_ns_req.len(),
            &mut err,
        );
        assert!(err.ptr.is_null());
        assert!(str_from_raw(render_ns.ptr, render_ns.len).unwrap().contains("bin_echo"));
        nanocell_buffer_free(render_ns);

        let files_req = br#"{"action":"generateFiles"}"#;
        let files_map = parse_buf_json(nanocell_session_ptc_inspect(
            sess,
            files_req.as_ptr(),
            files_req.len(),
            &mut err,
        ));
        assert!(files_map.as_object().unwrap().contains_key("index.d.ts"));

        let cb_ctx = Box::new(TestCallbackCtx {
            session: sess,
            saw_cancel: AtomicBool::new(false),
        });
        let cb_ud = (&*cb_ctx as *const TestCallbackCtx as *mut TestCallbackCtx).cast::<c_void>();
        assert_eq!(
            nanocell_session_ptc_set_handler(sess, Some(test_ptc_cb), cb_ud),
            NANOCELL_OK
        );

        let stream = Box::new(StreamCollector {
            stdout: Mutex::new(Vec::new()),
            stderr: Mutex::new(Vec::new()),
            chunks: AtomicUsize::new(0),
        });
        let stream_ud = (&*stream as *const StreamCollector as *mut StreamCollector).cast::<c_void>();

        let exec_req = serde_json::json!({
            "code": r#"
                const b = await ptc.demo.bin_echo({});
                const j = await ptc.demo.json_echo({});
                const t = await ptc.demo.text_echo({});
                await ptc.demo.reentrant_mount({});
                const note = fs.readFile('/reentrant/ok.txt');
                console.log('STREAM_OUT:' + note);
                console.error('STREAM_ERR');
                return { mime: b.mediaType, sum: j.data.sum, txt: t.data, note };
            "#,
            "runtime": "ts"
        })
        .to_string();
        let mut out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                exec_req.as_ptr(),
                exec_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                Some(stream_collect_cb),
                stream_ud,
                &mut out,
                &mut err
            ),
            NANOCELL_OK
        );
        let meta = parse_buf_json(std::mem::replace(&mut out.meta_json, NanocellBuffer::empty()));
        assert_eq!(meta["exitCode"], 0);
        let val: serde_json::Value =
            serde_json::from_str(meta["valueJson"].as_str().unwrap()).unwrap();
        assert_eq!(val["mime"], "application/octet-stream");
        assert_eq!(val["sum"], 42);
        assert_eq!(val["txt"], "hello-text");
        assert_eq!(val["note"], "mounted-inside-callback");
        assert!(
            str_from_raw(out.stdout_bytes.ptr, out.stdout_bytes.len)
                .unwrap()
                .contains("STREAM_OUT:mounted-inside-callback")
        );
        assert!(
            String::from_utf8_lossy(&stream.stdout.lock().unwrap())
                .contains("STREAM_OUT:mounted-inside-callback")
        );
        assert!(
            String::from_utf8_lossy(&stream.stderr.lock().unwrap()).contains("STREAM_ERR")
        );
        nanocell_exec_output_free(out);

        // Usage snapshot updated
        let usage_req = br#"{"action":"usageSnapshot"}"#;
        let usage = parse_buf_json(nanocell_session_ptc_inspect(
            sess,
            usage_req.as_ptr(),
            usage_req.len(),
            &mut err,
        ));
        assert!(usage["seq"].as_u64().unwrap() >= 4);

        // captureOutput: false delivers chunks without buffering stdout_bytes
        stream.stdout.lock().unwrap().clear();
        let py_req = br#"{"code":"print('STREAM_ONLY_PY')","runtime":"py","captureOutput":false}"#;
        let mut py_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                py_req.as_ptr(),
                py_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                Some(stream_collect_cb),
                stream_ud,
                &mut py_out,
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(py_out.stdout_bytes.len, 0);
        assert!(
            String::from_utf8_lossy(&stream.stdout.lock().unwrap()).contains("STREAM_ONLY_PY")
        );
        nanocell_exec_output_free(py_out);

        // Unknown runtime returns NANOCELL_ERR_INVALID_ARG
        let bad_rt_req = br#"{"code":"echo hi","runtime":"unknown"}"#;
        let mut bad_rt_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                bad_rt_req.as_ptr(),
                bad_rt_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut bad_rt_out,
                &mut err
            ),
            NANOCELL_ERR_INVALID_ARG
        );
        let bad_rt_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(bad_rt_err["kind"], "invalid_arg");
        nanocell_exec_output_free(bad_rt_out);

        // Audit events captured fs.denied, ptc.call, mount.mounted, exec.start, exec.end
        assert_eq!(
            nanocell_session_set_audit_handler(sess, None, std::ptr::null_mut()),
            NANOCELL_OK
        );
        let kinds: Vec<String> = audit_events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| e["kind"].as_str().map(str::to_string))
            .collect();
        assert!(kinds.iter().any(|k| k == "fs.denied"));
        assert!(kinds.iter().any(|k| k == "ptc.call"));
        assert!(kinds.iter().any(|k| k == "mount.mounted"));
        assert!(kinds.iter().any(|k| k == "exec.start"));
        assert!(kinds.iter().any(|k| k == "exec.end"));

        nanocell_session_destroy(sess);
        drop(cb_ctx);
        drop(stream);
        drop(audit_events);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_v3_mounts_overlays_snapshots_tx_rev_changes_and_gc() {
    let host_cow = tempfile::tempdir().unwrap();
    std::fs::write(host_cow.path().join("base.txt"), "base\n").unwrap();
    let host_ro = tempfile::tempdir().unwrap();
    std::fs::write(host_ro.path().join("ro.txt"), "readonly\n").unwrap();

    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        let cow_spec = serde_json::json!({
            "kind": "host",
            "hostDir": host_cow.path(),
            "guestPath": "/repo",
            "mode": "cow"
        })
        .to_string();
        assert_eq!(
            nanocell_session_mount(sess, cow_spec.as_ptr(), cow_spec.len(), &mut err),
            NANOCELL_OK
        );
        let ro_spec = serde_json::json!({
            "kind": "host",
            "hostDir": host_ro.path(),
            "guestPath": "/ro_mount",
            "mode": "ro"
        })
        .to_string();
        assert_eq!(
            nanocell_session_mount(sess, ro_spec.as_ptr(), ro_spec.len(), &mut err),
            NANOCELL_OK
        );
        let alias_spec = br#"{"kind":"alias","guestPath":"/repo_alias","targetGuestPath":"/repo"}"#;
        assert_eq!(
            nanocell_session_mount(sess, alias_spec.as_ptr(), alias_spec.len(), &mut err),
            NANOCELL_OK
        );

        let mounts = parse_buf_json(nanocell_session_list_mounts(sess, &mut err));
        assert_eq!(mounts.as_array().unwrap().len(), 3);

        // Write via alias, inspect diff on /repo, discard, re-write, commit to host
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                b"/repo_alias/new.txt".as_ptr(),
                19,
                b"staged".as_ptr(),
                6,
                0,
                0,
                &mut err
            ),
            NANOCELL_OK
        );
        let diff = parse_buf_json(nanocell_session_overlay_diff(
            sess,
            b"/repo".as_ptr(),
            5,
            &mut err,
        ));
        assert_eq!(diff.as_array().unwrap().len(), 1);

        // Non-cow mount must reject overlay ops with NOT_SUPPORTED
        let ro_commit = nanocell_session_overlay_commit(
            sess,
            b"/ro_mount".as_ptr(),
            9,
            std::ptr::null(),
            0,
            &mut err,
        );
        assert!(ro_commit.ptr.is_null());
        let ro_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(ro_err["kind"], "not_supported");

        assert_eq!(
            nanocell_session_overlay_discard(sess, b"/repo".as_ptr(), 5, &mut err),
            NANOCELL_OK
        );
        let diff_after = parse_buf_json(nanocell_session_overlay_diff(
            sess,
            b"/repo".as_ptr(),
            5,
            &mut err,
        ));
        assert!(diff_after.as_array().unwrap().is_empty());

        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                b"/repo/commit.txt".as_ptr(),
                16,
                b"committed".as_ptr(),
                9,
                0,
                0,
                &mut err
            ),
            NANOCELL_OK
        );
        let commit_res = parse_buf_json(nanocell_session_overlay_commit(
            sess,
            b"/repo".as_ptr(),
            5,
            br#"{"checkCaseConflicts":true}"#.as_ptr(),
            27,
            &mut err,
        ));
        assert_eq!(commit_res["added"], 1);
        assert_eq!(
            std::fs::read_to_string(host_cow.path().join("commit.txt")).unwrap(),
            "committed"
        );

        // Explicit TX begin / rollback & begin / commit
        assert_eq!(nanocell_session_vfs_tx(sess, NANOCELL_TX_BEGIN, &mut err), NANOCELL_OK);
        assert_eq!(
            nanocell_session_vfs_write(sess, b"/work/tx_rb.txt".as_ptr(), 15, b"x".as_ptr(), 1, 0, 0, &mut err),
            NANOCELL_OK
        );
        assert_eq!(nanocell_session_vfs_tx(sess, NANOCELL_TX_ROLLBACK, &mut err), NANOCELL_OK);
        let mut ex = 1u8;
        assert_eq!(
            nanocell_session_vfs_exists(sess, b"/work/tx_rb.txt".as_ptr(), 15, 0, &mut ex, &mut err),
            NANOCELL_OK
        );
        assert_eq!(ex, 0);

        assert_eq!(nanocell_session_vfs_tx(sess, NANOCELL_TX_BEGIN, &mut err), NANOCELL_OK);
        assert_eq!(
            nanocell_session_vfs_write(sess, b"/work/tx_ok.txt".as_ptr(), 15, b"y".as_ptr(), 1, 0, 0, &mut err),
            NANOCELL_OK
        );
        assert_eq!(nanocell_session_vfs_tx(sess, NANOCELL_TX_COMMIT, &mut err), NANOCELL_OK);

        // Snapshots, rev, changes_since, gc
        let mut rev0 = 0i64;
        assert_eq!(nanocell_session_vfs_rev(sess, &mut rev0, &mut err), NANOCELL_OK);
        let snap1 = parse_buf_json(nanocell_session_snapshot_create(
            sess,
            b"snap1".as_ptr(),
            5,
            &mut err,
        ));
        let snap1_id = snap1["id"].as_str().unwrap().to_string();
        assert_eq!(
            nanocell_session_vfs_write(sess, b"/work/post.txt".as_ptr(), 14, b"z".as_ptr(), 1, 0, 0, &mut err),
            NANOCELL_OK
        );
        let changes = parse_buf_json(nanocell_session_vfs_changes_since(sess, rev0, &mut err));
        assert!(!changes.as_array().unwrap().is_empty());

        let snap_diff = parse_buf_json(nanocell_session_snapshot_diff(
            sess,
            snap1_id.as_ptr(),
            snap1_id.len(),
            std::ptr::null(),
            0,
            &mut err,
        ));
        assert!(!snap_diff.as_array().unwrap().is_empty());

        let snaps = parse_buf_json(nanocell_session_snapshot_list(sess, &mut err));
        assert_eq!(snaps.as_array().unwrap().len(), 1);

        assert_eq!(
            nanocell_session_snapshot_rollback(sess, snap1_id.as_ptr(), snap1_id.len(), &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_snapshot_delete(sess, snap1_id.as_ptr(), snap1_id.len(), &mut err),
            NANOCELL_OK
        );
        let gc = parse_buf_json(nanocell_session_vfs_gc(sess, &mut err));
        assert!(gc.get("removedBlobs").is_some());

        // Unmount works and rejects "/"
        assert_eq!(
            nanocell_session_unmount(sess, b"/".as_ptr(), 1, &mut err),
            NANOCELL_ERR_INVALID_ARG
        );
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(
            nanocell_session_unmount(sess, b"/repo_alias".as_ptr(), 11, &mut err),
            NANOCELL_OK
        );

        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_v3_teardown_drain_and_cancel_propagation() {
    unsafe {
        assert_eq!(nanocell_cancel_is_requested(std::ptr::null()), 0);
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());

        // 1. session_destroy waits for slow in-flight PTC callback
        let sess1 = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        let user_ctx = Box::new(AtomicBool::new(true));
        let ud_ptr = (&*user_ctx as *const AtomicBool as *mut AtomicBool).cast::<c_void>();
        let specs = br#"{"mode":"replace","tools":[{"name":"slow_cb","description":"slow"}]}"#;
        assert_eq!(
            nanocell_session_ptc_set_tools(sess1, specs.as_ptr(), specs.len(), &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_ptc_set_handler(sess1, Some(slow_user_data_cb), ud_ptr),
            NANOCELL_OK
        );
        let req = br#"{"code":"return await ptc.slow_cb({});","runtime":"ts","timeoutMs":20}"#;
        let mut out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess1,
                req.as_ptr(),
                req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut out,
                &mut err
            ),
            NANOCELL_OK
        );
        let meta = parse_buf_json(std::mem::replace(&mut out.meta_json, NanocellBuffer::empty()));
        assert_eq!(meta["timedOut"], true);
        nanocell_exec_output_free(out);

        nanocell_session_destroy(sess1);
        user_ctx.store(false, Ordering::SeqCst);
        drop(user_ctx);

        // 2. Cancel token propagates to PTC and staged callbacks + staged remove/clear
        let sess2 = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        let ptc_cancel_seen = Box::new(AtomicBool::new(false));
        let ptc_ud = (&*ptc_cancel_seen as *const AtomicBool as *mut AtomicBool).cast::<c_void>();
        let hang_specs = br#"{"mode":"replace","tools":[{"name":"hang_ptc","description":"wait"}]}"#;
        assert_eq!(
            nanocell_session_ptc_set_tools(sess2, hang_specs.as_ptr(), hang_specs.len(), &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_ptc_set_handler(sess2, Some(cancel_aware_ptc_cb), ptc_ud),
            NANOCELL_OK
        );
        let sess_addr = sess2 as usize;
        let aborter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            assert_eq!(
                nanocell_session_abort_all(sess_addr as *const NanocellSessionHandle),
                NANOCELL_OK
            );
        });
        let hang_req = br#"{"code":"return await ptc.hang_ptc({});","runtime":"ts","timeoutMs":5000}"#;
        let mut hang_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess2,
                hang_req.as_ptr(),
                hang_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut hang_out,
                &mut err
            ),
            NANOCELL_OK
        );
        let _ = aborter.join();
        let hang_meta =
            parse_buf_json(std::mem::replace(&mut hang_out.meta_json, NanocellBuffer::empty()));
        assert_eq!(hang_meta["aborted"], true);
        nanocell_exec_output_free(hang_out);

        let staged_cancel_seen = Box::new(AtomicBool::new(false));
        let staged_ud =
            (&*staged_cancel_seen as *const AtomicBool as *mut AtomicBool).cast::<c_void>();
        let staged_set = br#"{"mode":"upsert","specs":[{"name":"hang_staged","description":"wait","limits":{"timeoutMs":30}},{"name":"drop_staged","description":"drop"}]}"#;
        assert_eq!(
            nanocell_session_staged_set_tools(
                sess2,
                staged_set.as_ptr(),
                staged_set.len(),
                &mut err
            ),
            NANOCELL_OK
        );
        let staged_rm = br#"{"mode":"remove","names":["drop_staged"]}"#;
        assert_eq!(
            nanocell_session_staged_set_tools(
                sess2,
                staged_rm.as_ptr(),
                staged_rm.len(),
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_staged_set_handler(sess2, Some(cancel_aware_staged_cb), staged_ud),
            NANOCELL_OK
        );
        let staged_req =
            br#"{"code":"return await ptc.hang_staged({});","runtime":"ts","timeoutMs":5000}"#;
        let mut staged_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess2,
                staged_req.as_ptr(),
                staged_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut staged_out,
                &mut err
            ),
            NANOCELL_OK
        );
        let staged_meta =
            parse_buf_json(std::mem::replace(&mut staged_out.meta_json, NanocellBuffer::empty()));
        assert!(
            staged_meta["valueJson"]
                .as_str()
                .unwrap_or_default()
                .contains("timed out")
        );
        nanocell_exec_output_free(staged_out);

        let staged_clear = br#"{"mode":"clear"}"#;
        assert_eq!(
            nanocell_session_staged_set_tools(
                sess2,
                staged_clear.as_ptr(),
                staged_clear.len(),
                &mut err
            ),
            NANOCELL_OK
        );

        nanocell_session_destroy(sess2);
        assert!(ptc_cancel_seen.load(Ordering::SeqCst));
        assert!(staged_cancel_seen.load(Ordering::SeqCst));
        drop(ptc_cancel_seen);
        drop(staged_cancel_seen);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_v3_wasip3_cli_reentrancy_devices_and_binary_stdout() {
    let wasm_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../dist/toolbox-wasm/base");
    let (strings_path, use_multicall_utils) = if wasm_dir.join("strings.wasm").exists() {
        (wasm_dir.join("strings.wasm"), false)
    } else {
        (wasm_dir.join("utils.wasm"), true)
    };
    if !wasm_dir.join("brush.wasm").exists() || !strings_path.exists() {
        return;
    }

    unsafe {
        let mut err = NanocellBuffer::empty();
        let cfg = serde_json::json!({ "wasmDir": wasm_dir }).to_string();
        let rt = nanocell_runtime_create(cfg.as_ptr(), cfg.len(), &mut err);
        assert!(!rt.is_null());

        // 1. WASI 0.3 bytes rejects core module; file registration returns AotLoadStats JSON
        let bad_cmd = b"bad-core";
        let core_bytes = b"\x00asm\x01\x00\x00\x00";
        let bad_buf = nanocell_runtime_register_wasip3_bytes(
            rt,
            bad_cmd.as_ptr(),
            bad_cmd.len(),
            core_bytes.as_ptr(),
            core_bytes.len(),
            std::ptr::null(),
            0,
            &mut err,
        );
        assert!(bad_buf.ptr.is_null());
        assert!(!err.ptr.is_null());
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        let cmd = b"ffi-strings";
        let path_str = strings_path.to_string_lossy();
        let opts: &[u8] = if use_multicall_utils {
            br#"{"aliases":["ffi-str-alias"],"argvPrefix":["strings"]}"#
        } else {
            br#"{"aliases":["ffi-str-alias"]}"#
        };
        let stats_buf = nanocell_runtime_register_wasip3_file(
            rt,
            cmd.as_ptr(),
            cmd.len(),
            path_str.as_ptr(),
            path_str.len(),
            opts.as_ptr(),
            opts.len(),
            &mut err,
        );
        assert!(err.ptr.is_null());
        let stats = parse_buf_json(stats_buf);
        assert!(stats["wasmBytes"].as_u64().unwrap() > 0);
        assert!(stats.get("cacheHit").is_some());

        // 2. Deterministic devices.randomSeed across two sessions
        let seed_cfg = br#"{"devices":{"randomSeed":123456789}}"#;
        let s_a = nanocell_session_create(rt, seed_cfg.as_ptr(), seed_cfg.len(), &mut err);
        let s_b = nanocell_session_create(rt, seed_cfg.as_ptr(), seed_cfg.len(), &mut err);
        assert!(!s_a.is_null() && !s_b.is_null());
        let rand_req = br#"{"code":"head -c 16 /dev/urandom","runtime":"bash"}"#;
        let mut r_a = NanocellExecOutput::empty();
        let mut r_b = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                s_a,
                rand_req.as_ptr(),
                rand_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut r_a,
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_exec(
                rt,
                s_b,
                rand_req.as_ptr(),
                rand_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut r_b,
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(r_a.stdout_bytes.len, 16);
        assert_eq!(
            bytes_from_raw(r_a.stdout_bytes.ptr, r_a.stdout_bytes.len).unwrap(),
            bytes_from_raw(r_b.stdout_bytes.ptr, r_b.stdout_bytes.len).unwrap()
        );
        nanocell_exec_output_free(r_a);
        nanocell_exec_output_free(r_b);
        nanocell_session_destroy(s_b);

        // 3. Shell Command handler + /usr/bin list_commands + reentrant mount + binary stdout + cancel
        let cli_ctx = Arc::new(TestCallbackCtx {
            session: s_a,
            saw_cancel: AtomicBool::new(false),
        });
        let cli_ud = (&*cli_ctx as *const TestCallbackCtx as *mut TestCallbackCtx).cast::<c_void>();
        let cli_cmds = br#"["cli-echo","cli-mount","cli-hang"]"#;
        assert_eq!(
            nanocell_session_cli_set_handler(
                s_a,
                cli_cmds.as_ptr(),
                cli_cmds.len(),
                Some(cli_test_cb),
                cli_ud,
                &mut err
            ),
            NANOCELL_OK
        );
        let cmd_list = parse_buf_json(nanocell_session_list_commands(s_a, &mut err));
        let cmd_arr: Vec<&str> = cmd_list
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(cmd_arr.contains(&"cli-echo"));
        assert!(cmd_arr.contains(&"ffi-str-alias"));

        let bash_req = serde_json::json!({
            "code": "printf 'hi' | cli-echo; echo ''; cli-mount; cat /cli_mounted/hi.txt; echo ''; printf '\\x00hello-ffi\\x00' | ffi-str-alias; echo \"$1\"",
            "args": ["POS_ARG_1"],
            "runtime": "bash"
        })
        .to_string();
        let mut bash_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                s_a,
                bash_req.as_ptr(),
                bash_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut bash_out,
                &mut err
            ),
            NANOCELL_OK
        );
        let bash_stdout = str_from_raw(bash_out.stdout_bytes.ptr, bash_out.stdout_bytes.len)
            .unwrap()
            .to_string();
        assert!(bash_stdout.contains("ECHO:hi"));
        assert!(bash_stdout.contains("MOUNTED"));
        assert!(bash_stdout.contains("from-cli-cb"));
        assert!(bash_stdout.contains("hello-ffi"));
        assert!(bash_stdout.contains("POS_ARG_1"));
        nanocell_exec_output_free(bash_out);

        // CLI callback cancellation via timeout
        let hang_cli_req = br#"{"code":"cli-hang","runtime":"bash","timeoutMs":80}"#;
        let mut hang_cli_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                s_a,
                hang_cli_req.as_ptr(),
                hang_cli_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut hang_cli_out,
                &mut err
            ),
            NANOCELL_OK
        );
        let hang_cli_meta = parse_buf_json(std::mem::replace(
            &mut hang_cli_out.meta_json,
            NanocellBuffer::empty(),
        ));
        assert_eq!(hang_cli_meta["timedOut"], true);
        nanocell_exec_output_free(hang_cli_out);

        // Clearing CLI handler drains in-flight calls and removes stubs from /usr/bin
        assert_eq!(
            nanocell_session_cli_set_handler(
                s_a,
                std::ptr::null(),
                0,
                None,
                std::ptr::null_mut(),
                &mut err
            ),
            NANOCELL_OK
        );
        assert!(cli_ctx.saw_cancel.load(Ordering::SeqCst));
        let cmd_list_after = parse_buf_json(nanocell_session_list_commands(s_a, &mut err));
        assert!(!cmd_list_after.to_string().contains("cli-echo"));

        nanocell_session_destroy(s_a);
        drop(cli_ctx);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_v3_abort_all_cancels_inflight_cli_callback() {
    let wasm_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../dist/toolbox-wasm/base");
    if !wasm_dir.join("brush.wasm").exists() {
        return;
    }

    unsafe {
        let mut err = NanocellBuffer::empty();
        let cfg = serde_json::json!({ "wasmDir": wasm_dir }).to_string();
        let rt = nanocell_runtime_create(cfg.as_ptr(), cfg.len(), &mut err);
        assert!(!rt.is_null());
        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        // Warm up brush.wasm AOT cache before timed abort test.
        let warm_req = br#"{"code":"true","runtime":"bash"}"#;
        let mut warm_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                warm_req.as_ptr(),
                warm_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut warm_out,
                &mut err
            ),
            NANOCELL_OK
        );
        nanocell_exec_output_free(warm_out);

        let cli_ctx = Arc::new(TestCallbackCtx {
            session: sess,
            saw_cancel: AtomicBool::new(false),
        });
        let cli_ud = (&*cli_ctx as *const TestCallbackCtx as *mut TestCallbackCtx).cast::<c_void>();
        let cli_cmds = br#"["cli-hang"]"#;
        assert_eq!(
            nanocell_session_cli_set_handler(
                sess,
                cli_cmds.as_ptr(),
                cli_cmds.len(),
                Some(cli_test_cb),
                cli_ud,
                &mut err
            ),
            NANOCELL_OK
        );

        let sess_addr = sess as usize;
        let aborter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(80));
            assert_eq!(
                nanocell_session_abort_all(sess_addr as *const NanocellSessionHandle),
                NANOCELL_OK
            );
        });

        let req = br#"{"code":"cli-hang","runtime":"bash","timeoutMs":5000}"#;
        let mut out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                req.as_ptr(),
                req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut out,
                &mut err
            ),
            NANOCELL_OK
        );
        let _ = aborter.join();
        let meta = parse_buf_json(std::mem::replace(&mut out.meta_json, NanocellBuffer::empty()));
        assert_eq!(meta["aborted"], true);
        nanocell_exec_output_free(out);

        // Drain in-flight CLI handler and verify it observed cancellation promptly.
        assert_eq!(
            nanocell_session_cli_set_handler(
                sess,
                std::ptr::null(),
                0,
                None,
                std::ptr::null_mut(),
                &mut err
            ),
            NANOCELL_OK
        );
        assert!(cli_ctx.saw_cancel.load(Ordering::SeqCst));

        nanocell_session_destroy(sess);
        drop(cli_ctx);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_v3_default_deny_reentrant_mount_alias_dedup_and_seed_atomicity() {
    let host_dir = tempfile::tempdir().unwrap();
    std::fs::write(host_dir.path().join("base.txt"), "base").unwrap();

    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());

        let sess_cfg = br#"{
            "fsPolicy": {
                "defaultAccess": "deny",
                "rules": [{ "prefix": "/work", "access": "rw" }]
            }
        }"#;
        let sess = nanocell_session_create(rt, sess_cfg.as_ptr(), sess_cfg.len(), &mut err);
        assert!(!sess.is_null());

        // Privileged seed under /private, then mount & unmount virtualFiles at /private.
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                b"/private/secret.txt".as_ptr(),
                19,
                b"secret".as_ptr(),
                6,
                0,
                NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE,
                &mut err
            ),
            NANOCELL_OK
        );
        let vmount = br#"{"kind":"virtualFiles","guestPath":"/private","files":{"pub.txt":"ok"}}"#;
        assert_eq!(
            nanocell_session_mount(sess, vmount.as_ptr(), vmount.len(), &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_unmount(sess, b"/private".as_ptr(), 8, &mut err),
            NANOCELL_OK
        );
        let leaked = nanocell_session_vfs_read(sess, b"/private/secret.txt".as_ptr(), 19, 0, &mut err);
        assert!(leaked.ptr.is_null());
        let leak_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(leak_err["kind"], "policy");

        // Reentrant virtualFiles mount inside PTC callback must be immediately readable under defaultAccess=deny.
        let ptc_set = br#"{"mode":"replace","tools":[{"name":"reentrant_mount","description":"mount"}]}"#;
        assert_eq!(
            nanocell_session_ptc_set_tools(sess, ptc_set.as_ptr(), ptc_set.len(), &mut err),
            NANOCELL_OK
        );
        let cb_ctx = Box::new(TestCallbackCtx {
            session: sess,
            saw_cancel: AtomicBool::new(false),
        });
        let cb_ud = (&*cb_ctx as *const TestCallbackCtx as *mut TestCallbackCtx).cast::<c_void>();
        assert_eq!(
            nanocell_session_ptc_set_handler(sess, Some(test_ptc_cb), cb_ud),
            NANOCELL_OK
        );

        let exec_req = br#"{
            "code": "await ptc.reentrant_mount({}); return [fs.readFile('/reentrant/ok.txt'), argv];",
            "args": ["arg1"],
            "runtime": "ts"
        }"#;
        let mut out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                exec_req.as_ptr(),
                exec_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut out,
                &mut err
            ),
            NANOCELL_OK
        );
        let meta = parse_buf_json(std::mem::replace(&mut out.meta_json, NanocellBuffer::empty()));
        assert_eq!(meta["exitCode"], 0, "meta={meta}");
        let val: serde_json::Value =
            serde_json::from_str(meta["valueJson"].as_str().unwrap()).unwrap();
        assert_eq!(val[0], "mounted-inside-callback");
        assert_eq!(val[1], serde_json::json!(["main.ts", "arg1"]));
        nanocell_exec_output_free(out);

        // Widen policy to rw for alias + seed atomicity checks.
        assert_eq!(
            nanocell_session_set_fs_policy(
                sess,
                br#"{"defaultAccess":"rw","rules":[{"prefix":"/work/z_ro","access":"ro"}]}"#.as_ptr(),
                70,
                &mut err
            ),
            NANOCELL_OK
        );

        let seed_bad = br#"{"privileged":false,"files":{"a_ok.txt":"1","z_ro/fail.txt":"2"}}"#;
        assert_eq!(
            nanocell_session_vfs_seed(sess, seed_bad.as_ptr(), seed_bad.len(), &mut err),
            NANOCELL_ERR_POLICY
        );
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));
        let mut ex = 1u8;
        assert_eq!(
            nanocell_session_vfs_exists(sess, b"/work/a_ok.txt".as_ptr(), 14, 0, &mut ex, &mut err),
            NANOCELL_OK
        );
        assert_eq!(ex, 0);

        let cow_spec = serde_json::json!({
            "kind": "host",
            "hostDir": host_dir.path(),
            "guestPath": "/repo",
            "mode": "cow"
        })
        .to_string();
        assert_eq!(
            nanocell_session_mount(sess, cow_spec.as_ptr(), cow_spec.len(), &mut err),
            NANOCELL_OK
        );
        let alias_spec = br#"{"kind":"alias","guestPath":"/repo_alias","targetGuestPath":"/repo"}"#;
        assert_eq!(
            nanocell_session_mount(sess, alias_spec.as_ptr(), alias_spec.len(), &mut err),
            NANOCELL_OK
        );
        let self_alias = br#"{"kind":"alias","guestPath":"/repo","targetGuestPath":"/repo"}"#;
        assert_eq!(
            nanocell_session_mount(sess, self_alias.as_ptr(), self_alias.len(), &mut err),
            NANOCELL_ERR_INVALID_ARG
        );
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        let snap = parse_buf_json(nanocell_session_snapshot_create(
            sess,
            b"s0".as_ptr(),
            2,
            &mut err,
        ));
        let snap_id = snap["id"].as_str().unwrap().to_string();
        assert_eq!(
            nanocell_session_vfs_write(
                sess,
                b"/repo/one.txt".as_ptr(),
                13,
                b"1".as_ptr(),
                1,
                0,
                0,
                &mut err
            ),
            NANOCELL_OK
        );
        let diff = parse_buf_json(nanocell_session_snapshot_diff(
            sess,
            snap_id.as_ptr(),
            snap_id.len(),
            std::ptr::null(),
            0,
            &mut err,
        ));
        assert_eq!(diff.as_array().unwrap().len(), 1);
        assert_eq!(diff[0]["path"], "/repo/one.txt");

        assert_eq!(
            nanocell_session_unmount(sess, b"/repo".as_ptr(), 5, &mut err),
            NANOCELL_ERR_INVALID_ARG
        );
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        nanocell_session_destroy(sess);
        drop(cb_ctx);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_v3_toolbox_metadata_ptc_restore_usage_and_memory_exclude_from_diff() {
    unsafe {
        // Capabilities JSON exposes authoritative WASI 0.3 toolbox metadata.
        let caps = parse_buf_json(nanocell_ffi_capabilities_json());
        let wasm_files = caps["toolbox"]["wasmFiles"].as_array().unwrap();
        assert!(wasm_files.iter().any(|v| v == "brush.wasm"));
        assert!(wasm_files.iter().any(|v| v == "coreutils.wasm"));
        assert!(caps["toolbox"]["coreutilsCommands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "cat"));
        assert!(caps["toolbox"]["nativeBuiltinCommands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "pwd"));
        assert!(caps["toolbox"]["wasmToolboxCommands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "rg"));
        assert!(!caps["toolbox"]["defaultCommands"].as_array().unwrap().is_empty());

        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        let s1 = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!s1.is_null());

        let ptc_req = br#"{
            "mode": "replace",
            "tools": [{ "namespace": "kb", "name": "json_echo", "description": "echo" }]
        }"#;
        assert_eq!(
            nanocell_session_ptc_set_tools(s1, ptc_req.as_ptr(), ptc_req.len(), &mut err),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_ptc_set_handler(s1, Some(test_ptc_cb), std::ptr::null_mut()),
            NANOCELL_OK
        );

        let exec_req = br#"{"code":"return await ptc.kb.json_echo({});","runtime":"ts"}"#;
        let mut out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                s1,
                exec_req.as_ptr(),
                exec_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut out,
                &mut err
            ),
            NANOCELL_OK
        );
        nanocell_exec_output_free(out);

        let inspect_usage = br#"{"action":"usageSnapshot"}"#;
        let snap_buf = nanocell_session_ptc_inspect(
            s1,
            inspect_usage.as_ptr(),
            inspect_usage.len(),
            &mut err,
        );
        assert!(err.ptr.is_null());
        let snap_bytes = std::slice::from_raw_parts(snap_buf.ptr, snap_buf.len).to_vec();
        nanocell_buffer_free(snap_buf);

        // Restore exported usage snapshot into a brand-new session.
        let s2 = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!s2.is_null());
        assert_eq!(
            nanocell_session_ptc_restore_usage(s2, snap_bytes.as_ptr(), snap_bytes.len(), &mut err),
            NANOCELL_OK
        );
        let restored = parse_buf_json(nanocell_session_ptc_inspect(
            s2,
            inspect_usage.as_ptr(),
            inspect_usage.len(),
            &mut err,
        ));
        assert_eq!(restored["seq"], 1);
        assert_eq!(restored["entries"]["kb.json_echo"]["totalCalls"], 1);

        // Malformed usage JSON returns NANOCELL_ERR_INVALID_ARG.
        let bad_json = br#"{"seq":"oops"}"#;
        assert_eq!(
            nanocell_session_ptc_restore_usage(s2, bad_json.as_ptr(), bad_json.len(), &mut err),
            NANOCELL_ERR_INVALID_ARG
        );
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        // Memory mount with excludeFromDiff=true is excluded from snapshot_diff but rolls back.
        let tmpfs_spec = br#"{"kind":"memory","guestPath":"/scratch","excludeFromDiff":true}"#;
        assert_eq!(
            nanocell_session_mount(s2, tmpfs_spec.as_ptr(), tmpfs_spec.len(), &mut err),
            NANOCELL_OK
        );
        let snap = parse_buf_json(nanocell_session_snapshot_create(
            s2,
            b"t0".as_ptr(),
            2,
            &mut err,
        ));
        let snap_id = snap["id"].as_str().unwrap().to_string();
        assert_eq!(
            nanocell_session_vfs_write(
                s2,
                b"/scratch/a.tmp".as_ptr(),
                14,
                b"tmp".as_ptr(),
                3,
                0,
                0,
                &mut err
            ),
            NANOCELL_OK
        );
        assert_eq!(
            nanocell_session_vfs_write(
                s2,
                b"/work/b.txt".as_ptr(),
                11,
                b"keep".as_ptr(),
                4,
                0,
                0,
                &mut err
            ),
            NANOCELL_OK
        );
        let diff = parse_buf_json(nanocell_session_snapshot_diff(
            s2,
            snap_id.as_ptr(),
            snap_id.len(),
            std::ptr::null(),
            0,
            &mut err,
        ));
        assert_eq!(diff.as_array().unwrap().len(), 1);
        assert_eq!(diff[0]["path"], "/work/b.txt");

        assert_eq!(
            nanocell_session_snapshot_rollback(s2, snap_id.as_ptr(), snap_id.len(), &mut err),
            NANOCELL_OK
        );
        let mut ex = 1u8;
        assert_eq!(
            nanocell_session_vfs_exists(s2, b"/scratch/a.tmp".as_ptr(), 14, 0, &mut ex, &mut err),
            NANOCELL_OK
        );
        assert_eq!(ex, 0);

        nanocell_session_destroy(s2);
        nanocell_session_destroy(s1);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_v4_runtime_validation_audit_schema_and_streaming_escalation_hint() {
    let wasm_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../dist/toolbox-wasm/base");
    if !wasm_dir.join("brush.wasm").exists() {
        return;
    }

    unsafe {
        assert_eq!(nanocell_ffi_abi_version(), 4);
        let caps = parse_buf_json(nanocell_ffi_capabilities_json());
        assert_eq!(caps["abiVersion"], 4);
        assert_eq!(
            caps["runtimes"],
            serde_json::json!(["ts", "js", "py", "bash", "os"])
        );
        assert!(caps.get("tiers").is_none());
        assert!(caps.get("l3Available").is_none());

        let mut err = NanocellBuffer::empty();
        let cfg = serde_json::json!({ "wasmDir": wasm_dir }).to_string();
        let rt = nanocell_runtime_create(cfg.as_ptr(), cfg.len(), &mut err);
        assert!(!rt.is_null());
        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        let audits: Mutex<Vec<serde_json::Value>> = Mutex::new(Vec::new());
        let audit_ud = (&audits as *const Mutex<Vec<serde_json::Value>>).cast_mut().cast::<c_void>();
        assert_eq!(
            nanocell_session_set_audit_handler(sess, Some(audit_collect_cb), audit_ud),
            NANOCELL_OK
        );

        // 1. Legacy `"tier"` field and unknown runtimes are strictly rejected (`INVALID_ARG`).
        for bad_req in [
            r#"{"code":"return 1","tier":"ts"}"#,
            r#"{"code":"echo hi","runtime":"unknown"}"#,
            r#"{"code":"echo hi","runtime":""}"#,
        ] {
            let mut out = NanocellExecOutput::empty();
            assert_eq!(
                nanocell_session_exec(
                    rt,
                    sess,
                    bad_req.as_ptr(),
                    bad_req.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    None,
                    std::ptr::null_mut(),
                    &mut out,
                    &mut err
                ),
                NANOCELL_ERR_INVALID_ARG,
                "expected INVALID_ARG for {bad_req}"
            );
            nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));
            nanocell_exec_output_free(out);
        }

        // Requesting `runtime: "os"` while OS Sandbox is disabled returns `NOT_SUPPORTED`
        // with structured error code `OS_SANDBOX_UNAVAILABLE`.
        {
            let os_req = br#"{"code":"echo hi","runtime":"os"}"#;
            let mut out = NanocellExecOutput::empty();
            assert_eq!(
                nanocell_session_exec(
                    rt,
                    sess,
                    os_req.as_ptr(),
                    os_req.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    None,
                    std::ptr::null_mut(),
                    &mut out,
                    &mut err
                ),
                NANOCELL_ERR_NOT_SUPPORTED
            );
            let err_json = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
            assert_eq!(err_json["code"], "OS_SANDBOX_UNAVAILABLE");
            assert_eq!(err_json["kind"], "not_supported");
            nanocell_exec_output_free(out);
        }

        // 2. Explicit `"runtime": null` defaults cleanly to Auto (`"bash"`), and `"runtime": "js"` works.
        let null_rt_req = br#"{"code":"echo null-rt-ok","runtime":null}"#;
        let mut null_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                null_rt_req.as_ptr(),
                null_rt_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut null_out,
                &mut err
            ),
            NANOCELL_OK
        );
        let null_meta = parse_buf_json(std::mem::replace(
            &mut null_out.meta_json,
            NanocellBuffer::empty(),
        ));
        assert_eq!(null_meta["runtime"], "bash");
        assert!(null_meta.get("tier").is_none());
        assert_eq!(
            str_from_raw(null_out.stdout_bytes.ptr, null_out.stdout_bytes.len)
                .unwrap()
                .trim(),
            "null-rt-ok"
        );
        nanocell_exec_output_free(null_out);

        let js_req = br#"{"code":"return 20 + 22;","runtime":"js"}"#;
        let mut js_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                js_req.as_ptr(),
                js_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut js_out,
                &mut err
            ),
            NANOCELL_OK
        );
        let js_meta = parse_buf_json(std::mem::replace(
            &mut js_out.meta_json,
            NanocellBuffer::empty(),
        ));
        assert_eq!(js_meta["runtime"], "js");
        assert_eq!(js_meta["valueJson"], "42");
        assert!(js_meta.get("tier").is_none());
        nanocell_exec_output_free(js_out);

        // 3. `captureOutput: false` streaming-only Bash execution still computes `escalationHint`
        //    while leaving returned stdout_bytes/stderr_bytes empty and streaming chunks to callback.
        let collector = StreamCollector {
            stdout: Mutex::new(Vec::new()),
            stderr: Mutex::new(Vec::new()),
            chunks: AtomicUsize::new(0),
        };
        let col_ud = (&collector as *const StreamCollector).cast_mut().cast::<c_void>();
        let stream_req = br#"{"code":"definitely_missing_cmd_ffi_v3","runtime":"bash","captureOutput":false}"#;
        let mut stream_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                stream_req.as_ptr(),
                stream_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                Some(stream_collect_cb),
                col_ud,
                &mut stream_out,
                &mut err
            ),
            NANOCELL_OK
        );
        let stream_meta = parse_buf_json(std::mem::replace(
            &mut stream_out.meta_json,
            NanocellBuffer::empty(),
        ));
        assert_eq!(stream_meta["exitCode"], 127);
        assert_eq!(stream_meta["escalationHint"], "command-not-found");
        assert_eq!(stream_out.stdout_bytes.len, 0);
        assert_eq!(stream_out.stderr_bytes.len, 0);
        assert!(collector.chunks.load(Ordering::SeqCst) > 0);
        let streamed_stderr = String::from_utf8_lossy(&collector.stderr.lock().unwrap()).to_string();
        assert!(streamed_stderr.contains("command not found"), "stderr={streamed_stderr}");
        nanocell_exec_output_free(stream_out);

        // 4. Audit events carry `"runtime"` and never legacy `"tier"`.
        assert_eq!(
            nanocell_session_set_audit_handler(sess, None, std::ptr::null_mut()),
            NANOCELL_OK
        );
        let events = audits.lock().unwrap();
        let exec_events: Vec<&serde_json::Value> = events
            .iter()
            .filter(|e| e["kind"].as_str().is_some_and(|k| k.starts_with("exec.")))
            .collect();
        assert!(!exec_events.is_empty());
        for ev in exec_events {
            assert!(ev["runtime"].is_string(), "missing runtime in audit event: {ev}");
            assert!(ev.get("tier").is_none(), "unexpected legacy tier field: {ev}");
        }

        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_v4_runtime_stats_session_env_ptc_inspect_and_wit_ptc_validation() {
    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt_cfg = br#"{"totalMemoryLimitBytes":134217728}"#;
        let rt = nanocell_runtime_create(rt_cfg.as_ptr(), rt_cfg.len(), &mut err);
        assert!(!rt.is_null());
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        // 1. `nanocell_runtime_stats` reports configured elastic pool and derived per-store cap.
        let stats = parse_buf_json(nanocell_runtime_stats(rt, &mut err));
        assert!(err.ptr.is_null());
        assert_eq!(stats["totalMemoryLimitBytes"], 134_217_728);
        assert_eq!(stats["defaultMemoryLimitBytes"], 134_217_728);
        assert_eq!(stats["memoryUsedBytes"], 0);

        // Null runtime returns structured `INVALID_ARG`.
        let bad_stats = nanocell_runtime_stats(std::ptr::null(), &mut err);
        assert!(bad_stats.ptr.is_null());
        let bad_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(bad_err["kind"], "invalid_arg");

        // 2. `SessionConfig.env` + `timezone` propagate to executions and respect per-exec overrides.
        let sess_cfg = br#"{"timezone":"Asia/Shanghai","env":{"APP_ENV":"ffi-v4","SHARED":"base"}}"#;
        let sess = nanocell_session_create(rt, sess_cfg.as_ptr(), sess_cfg.len(), &mut err);
        assert!(!sess.is_null());
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        let js_req = br#"{"code":"return [env.APP_ENV, env.SHARED, env.TZ];","runtime":"js","env":{"SHARED":"override"}}"#;
        let mut js_out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                js_req.as_ptr(),
                js_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut js_out,
                &mut err
            ),
            NANOCELL_OK
        );
        let js_meta = parse_buf_json(std::mem::replace(
            &mut js_out.meta_json,
            NanocellBuffer::empty(),
        ));
        assert_eq!(
            js_meta["valueJson"],
            r#"["ffi-v4","override","Asia/Shanghai"]"#
        );
        nanocell_exec_output_free(js_out);

        // 3. `ptc_inspect`: `renderAll` with `full: true`, `search`/`renderSearch` with
        //    `includePreset: false`, and `searchToolSchema` (`strict: true`).
        let mut tools = vec![serde_json::json!({
            "name": "read_ticket",
            "namespace": "preset_ns",
            "description": "Read a preset support ticket",
            "preset": true
        })];
        for i in 0..20 {
            tools.push(serde_json::json!({
                "name": format!("item_{i:02}"),
                "namespace": format!("ns_{}", i % 5),
                "description": format!("Dynamic item {i}")
            }));
        }
        let set_req = serde_json::json!({ "mode": "replace", "tools": tools }).to_string();
        assert_eq!(
            nanocell_session_ptc_set_tools(sess, set_req.as_ptr(), set_req.len(), &mut err),
            NANOCELL_OK
        );
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        let compact_req = br#"{"action":"renderAll","language":"ts","full":false}"#;
        let compact_buf =
            nanocell_session_ptc_inspect(sess, compact_req.as_ptr(), compact_req.len(), &mut err);
        let compact = str_from_raw(compact_buf.ptr, compact_buf.len)
            .unwrap()
            .to_string();
        nanocell_buffer_free(compact_buf);

        let full_req = br#"{"action":"renderAll","language":"ts","full":true}"#;
        let full_buf =
            nanocell_session_ptc_inspect(sess, full_req.as_ptr(), full_req.len(), &mut err);
        let full = str_from_raw(full_buf.ptr, full_buf.len)
            .unwrap()
            .to_string();
        nanocell_buffer_free(full_buf);
        assert!(full.len() > compact.len());
        assert!(full.contains("item_19"));

        let search_excl_req =
            br#"{"action":"search","query":"ticket","includePreset":false}"#;
        let hits_excl = parse_buf_json(nanocell_session_ptc_inspect(
            sess,
            search_excl_req.as_ptr(),
            search_excl_req.len(),
            &mut err,
        ));
        assert!(hits_excl.as_array().unwrap().is_empty());

        let search_incl_req =
            br#"{"action":"search","query":"ticket","includePreset":true}"#;
        let hits_incl = parse_buf_json(nanocell_session_ptc_inspect(
            sess,
            search_incl_req.as_ptr(),
            search_incl_req.len(),
            &mut err,
        ));
        assert!(
            hits_incl
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h["tool_name"] == "read_ticket")
        );

        let schema_req = br#"{"action":"searchToolSchema","strict":true}"#;
        let search_schema = parse_buf_json(nanocell_session_ptc_inspect(
            sess,
            schema_req.as_ptr(),
            schema_req.len(),
            &mut err,
        ));
        assert_eq!(search_schema["name"], "search_tool");

        // 4. WIT PTC registration validates empty inputs and invalid bytes cleanly, and
        //    `ptc_remove_tools` accepts `witComponents` / `witNamespaces` / `clearAll`.
        let empty_file = nanocell_session_ptc_register_wasip3_file(
            sess,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            &mut err,
        );
        assert!(empty_file.ptr.is_null());
        let empty_file_err =
            parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(empty_file_err["kind"], "invalid_arg");

        let bad_wasm = b"not-a-wasm-component";
        let bad_bytes = nanocell_session_ptc_register_wasip3_bytes(
            sess,
            bad_wasm.as_ptr(),
            bad_wasm.len(),
            std::ptr::null(),
            0,
            &mut err,
        );
        assert!(bad_bytes.ptr.is_null());
        let bad_bytes_err =
            parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(bad_bytes_err["kind"], "runtime");

        let rm_wit = br#"{"witComponents":["missing_comp"],"witNamespaces":["missing_ns"]}"#;
        assert_eq!(
            nanocell_session_ptc_remove_tools(sess, rm_wit.as_ptr(), rm_wit.len(), &mut err),
            NANOCELL_OK
        );
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        // Live WIT PTC registration if optional `typst.wasm` component is available locally.
        let typst_wasm = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../dist/toolbox-wasm/typst/typst.wasm");
        if typst_wasm.is_file() {
            let path_s = typst_wasm.to_string_lossy();
            let reg_opts = br#"{"componentName":"typst_ffi_test","namespace":"typst_ffi"}"#;
            let reg_json = parse_buf_json(nanocell_session_ptc_register_wasip3_file(
                sess,
                path_s.as_ptr(),
                path_s.len(),
                reg_opts.as_ptr(),
                reg_opts.len(),
                &mut err,
            ));
            assert!(err.ptr.is_null());
            assert!(!reg_json["tools"].as_array().unwrap().is_empty());
            assert!(reg_json["stats"]["wasmBytes"].as_u64().unwrap() > 0);

            let rm_comp = br#"{"witComponents":["typst_ffi_test"]}"#;
            assert_eq!(
                nanocell_session_ptc_remove_tools(
                    sess,
                    rm_comp.as_ptr(),
                    rm_comp.len(),
                    &mut err
                ),
                NANOCELL_OK
            );
            nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));
        }

        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn c_abi_v4_os_control_disabled_native_and_live_wasm_os() {
    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

        // 1. Default session: OS Sandbox disabled -> status ok, stop ok, boot/warmup -> OS_SANDBOX_UNAVAILABLE.
        let disabled_sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!disabled_sess.is_null());

        let st_default = parse_buf_json(nanocell_session_os_control(
            disabled_sess,
            std::ptr::null(),
            0,
            &mut err,
        ));
        assert!(err.ptr.is_null());
        assert_eq!(st_default["enabled"], false);
        assert_eq!(st_default["available"], false);
        assert_eq!(st_default["booted"], false);

        let boot_req = br#"{"action":"boot"}"#;
        let boot_buf = nanocell_session_os_control(
            disabled_sess,
            boot_req.as_ptr(),
            boot_req.len(),
            &mut err,
        );
        assert!(boot_buf.ptr.is_null());
        let boot_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
        assert_eq!(boot_err["code"], "OS_SANDBOX_UNAVAILABLE");
        assert_eq!(boot_err["kind"], "not_supported");

        nanocell_session_destroy(disabled_sess);

        // 2. Windows Native OS Backend unavailability and `auto` -> `wasm-os` fallback over C-ABI v4.
        #[cfg(windows)]
        {
            let native_cfg = br#"{"os":{"enabled":true,"backend":"native"}}"#;
            let native_sess =
                nanocell_session_create(rt, native_cfg.as_ptr(), native_cfg.len(), &mut err);
            assert!(!native_sess.is_null());
            nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

            let st0 = parse_buf_json(nanocell_session_os_control(
                native_sess,
                std::ptr::null(),
                0,
                &mut err,
            ));
            assert!(err.ptr.is_null());
            assert_eq!(st0["enabled"], true);
            assert_eq!(st0["available"], false);
            assert!(st0.get("backend").is_none());
            assert!(st0.get("driver").is_none());
            assert_eq!(st0["booted"], false);

            let boot_req = br#"{"action":"boot"}"#;
            let boot_buf = nanocell_session_os_control(
                native_sess,
                boot_req.as_ptr(),
                boot_req.len(),
                &mut err,
            );
            assert!(boot_buf.ptr.is_null());
            let boot_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
            assert_eq!(boot_err["code"], "OS_SANDBOX_UNAVAILABLE");
            assert_eq!(boot_err["kind"], "not_supported");

            let exec_req = br#"{"code":"echo native-unavail","runtime":"os","timeoutMs":15000}"#;
            let mut out = NanocellExecOutput::empty();
            assert_eq!(
                nanocell_session_exec(
                    rt,
                    native_sess,
                    exec_req.as_ptr(),
                    exec_req.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    None,
                    std::ptr::null_mut(),
                    &mut out,
                    &mut err
                ),
                NANOCELL_ERR_NOT_SUPPORTED
            );
            let exec_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
            assert_eq!(exec_err["code"], "OS_SANDBOX_UNAVAILABLE");
            nanocell_exec_output_free(out);

            let directive_req =
                br##"{"code":"#!os\necho native-directive","runtime":"auto","timeoutMs":15000}"##;
            let mut directive_out = NanocellExecOutput::empty();
            assert_eq!(
                nanocell_session_exec(
                    rt,
                    native_sess,
                    directive_req.as_ptr(),
                    directive_req.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    None,
                    std::ptr::null_mut(),
                    &mut directive_out,
                    &mut err
                ),
                NANOCELL_ERR_NOT_SUPPORTED
            );
            let dir_err = parse_buf_json(std::mem::replace(&mut err, NanocellBuffer::empty()));
            assert_eq!(dir_err["code"], "OS_SANDBOX_UNAVAILABLE");
            nanocell_exec_output_free(directive_out);

            let stop_req = br#"{"action":"stop"}"#;
            let st_stop = parse_buf_json(nanocell_session_os_control(
                native_sess,
                stop_req.as_ptr(),
                stop_req.len(),
                &mut err,
            ));
            assert!(err.ptr.is_null());
            assert_eq!(st_stop["booted"], false);
            assert_eq!(st_stop["available"], false);
            nanocell_session_destroy(native_sess);

            // `backend: "auto"` falls back to `wasm-os` on Windows.
            let auto_cfg = br#"{"os":{"enabled":true,"backend":"auto"}}"#;
            let auto_sess =
                nanocell_session_create(rt, auto_cfg.as_ptr(), auto_cfg.len(), &mut err);
            assert!(!auto_sess.is_null());
            nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));
            let st_auto = parse_buf_json(nanocell_session_os_control(
                auto_sess,
                std::ptr::null(),
                0,
                &mut err,
            ));
            assert!(err.ptr.is_null());
            assert_eq!(st_auto["enabled"], true);
            assert_eq!(st_auto["available"], true);
            assert_eq!(st_auto["backend"], "wasm-os");
            assert!(st_auto.get("driver").is_none());
            assert_eq!(st_auto["booted"], false);
            nanocell_session_destroy(auto_sess);
        }

        // 3. Live Wasm-Linux (`wasm-os` + Cranelift JIT) over C-ABI v4 when local unkernel.wasm exists.
        let bundle_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../packages/runtime-wasm-os/node_modules/unkernel/dist/unkernel.wasm");
        if bundle_path.is_file() {
            let cache_dir = tempfile::tempdir().unwrap();
            let os_cfg = serde_json::json!({
                "os": {
                    "enabled": true,
                    "backend": "wasm-os",
                    "cacheDir": cache_dir.path(),
                    "wasmOs": {
                        "distro": "busybox",
                        "memoryMib": 128,
                        "cpus": 1,
                        "jit": true,
                        "persist": false,
                        "bundlePath": bundle_path,
                        "distroCacheDir": cache_dir.path(),
                        "offline": true,
                        "network": false
                    }
                }
            })
            .to_string();
            let wasm_sess = nanocell_session_create(rt, os_cfg.as_ptr(), os_cfg.len(), &mut err);
            assert!(!wasm_sess.is_null(), "err={:?}", err.len);

            // Lazy before boot; warmup compiles AOT without booting.
            let warm_req = br#"{"action":"warmup"}"#;
            let st_warm = parse_buf_json(nanocell_session_os_control(
                wasm_sess,
                warm_req.as_ptr(),
                warm_req.len(),
                &mut err,
            ));
            assert!(err.ptr.is_null());
            assert_eq!(st_warm["backend"], "wasm-os");
            assert_eq!(st_warm["distro"], "busybox");
            assert_eq!(st_warm["booted"], false);

            // Write via VFS -> execute inside Linux guest via `runtime: "os"` -> read back via VFS.
            let path = b"/work/ffi_in.txt";
            let body = b"from-ffi-v4";
            assert_eq!(
                nanocell_session_vfs_write(
                    wasm_sess,
                    path.as_ptr(),
                    path.len(),
                    body.as_ptr(),
                    body.len(),
                    0,
                    NANOCELL_VFS_FLAG_RECURSIVE,
                    &mut err
                ),
                NANOCELL_OK
            );

            let exec_req = br#"{"code":"uname -s && cat /work/ffi_in.txt && echo '' && echo linux-reply > /work/ffi_out.txt","runtime":"os","timeoutMs":30000}"#;
            let mut out = NanocellExecOutput::empty();
            assert_eq!(
                nanocell_session_exec(
                    rt,
                    wasm_sess,
                    exec_req.as_ptr(),
                    exec_req.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    None,
                    std::ptr::null_mut(),
                    &mut out,
                    &mut err
                ),
                NANOCELL_OK
            );
            let meta = parse_buf_json(std::mem::replace(&mut out.meta_json, NanocellBuffer::empty()));
            assert_eq!(meta["runtime"], "os");
            assert_eq!(meta["exitCode"], 0);
            let stdout = str_from_raw(out.stdout_bytes.ptr, out.stdout_bytes.len).unwrap();
            assert!(stdout.contains("Linux"), "stdout={stdout}");
            assert!(stdout.contains("from-ffi-v4"), "stdout={stdout}");
            nanocell_exec_output_free(out);

            let out_path = b"/work/ffi_out.txt";
            let read_back = nanocell_session_vfs_read(
                wasm_sess,
                out_path.as_ptr(),
                out_path.len(),
                0,
                &mut err,
            );
            assert!(err.ptr.is_null());
            let reply = str_from_raw(read_back.ptr, read_back.len).unwrap();
            assert_eq!(reply.trim(), "linux-reply");
            nanocell_buffer_free(read_back);

            let st_live = parse_buf_json(nanocell_session_os_control(
                wasm_sess,
                std::ptr::null(),
                0,
                &mut err,
            ));
            assert_eq!(st_live["booted"], true);
            assert_eq!(st_live["jit"]["enabled"], true);
            assert!(st_live["jit"]["compiled"].as_u64().unwrap() > 0);

            let stop_req = br#"{"action":"stop"}"#;
            let st_stop = parse_buf_json(nanocell_session_os_control(
                wasm_sess,
                stop_req.as_ptr(),
                stop_req.len(),
                &mut err,
            ));
            assert_eq!(st_stop["booted"], false);

            nanocell_session_destroy(wasm_sess);
        }

        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn concurrent_handler_swap_never_deactivates_active_gate() {
    use crate::callback::{CallbackGate, install_gated_handler};

    // 1. Direct stress test of `install_gated_handler` under heavy multi-threaded contention.
    let gate_slot: Arc<Mutex<Option<Arc<CallbackGate>>>> = Arc::new(Mutex::new(None));
    let active_handler: Arc<Mutex<Option<Arc<CallbackGate>>>> = Arc::new(Mutex::new(None));
    let barrier = Arc::new(std::sync::Barrier::new(8));

    let mut threads = Vec::new();
    for _ in 0..8 {
        let gate_slot = Arc::clone(&gate_slot);
        let active_handler = Arc::clone(&active_handler);
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            for _ in 0..100 {
                let new_gate = Arc::new(CallbackGate::new());
                let gate_for_handler = Arc::clone(&new_gate);
                install_gated_handler(
                    &gate_slot,
                    Some(new_gate),
                    Some(gate_for_handler),
                    |h| {
                        // Yield to widen any race window if locking were broken.
                        std::thread::yield_now();
                        *active_handler.lock().unwrap() = h;
                    },
                );
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }

    let final_active = active_handler.lock().unwrap().clone().expect("active handler installed");
    assert!(
        final_active.try_enter().is_some(),
        "currently installed handler's CallbackGate must never be deactivated by a racing swap"
    );

    // 2. End-to-end concurrent `nanocell_session_ptc_set_handler` swaps on a live session.
    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        let ptc_req = br#"{
            "mode": "replace",
            "tools": [{ "namespace": "kb", "name": "json_echo", "description": "echo" }]
        }"#;
        assert_eq!(
            nanocell_session_ptc_set_tools(sess, ptc_req.as_ptr(), ptc_req.len(), &mut err),
            NANOCELL_OK
        );

        let sess_addr = sess as usize;
        let b2 = Arc::new(std::sync::Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let b2 = Arc::clone(&b2);
            handles.push(std::thread::spawn(move || {
                b2.wait();
                let s = sess_addr as *const NanocellSessionHandle;
                for _ in 0..50 {
                    assert_eq!(
                        nanocell_session_ptc_set_handler(s, Some(test_ptc_cb), std::ptr::null_mut()),
                        NANOCELL_OK
                    );
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // The winning installed PTC handler must still be active and callable.
        let exec_req = br#"{"code":"return await ptc.kb.json_echo({});","runtime":"ts"}"#;
        let mut out = NanocellExecOutput::empty();
        assert_eq!(
            nanocell_session_exec(
                rt,
                sess,
                exec_req.as_ptr(),
                exec_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                &mut out,
                &mut err
            ),
            NANOCELL_OK
        );
        let meta = parse_buf_json(std::mem::replace(&mut out.meta_json, NanocellBuffer::empty()));
        assert_eq!(meta["exitCode"], 0);
        let value: serde_json::Value =
            serde_json::from_str(meta["valueJson"].as_str().unwrap()).unwrap();
        assert_eq!(value, serde_json::json!({ "ok": true, "data": { "sum": 42 } }));
        nanocell_exec_output_free(out);

        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn deactivate_on_drop_drains_callback_gate_on_panic_unwind() {
    use crate::callback::{CallbackGate, DeactivateOnDrop};

    let gate = Arc::new(CallbackGate::new());
    let entered = Arc::new(std::sync::Barrier::new(2));
    let finished = Arc::new(AtomicBool::new(false));

    let gate_bg = Arc::clone(&gate);
    let entered_bg = Arc::clone(&entered);
    let finished_bg = Arc::clone(&finished);
    let bg = std::thread::spawn(move || {
        let _enter = gate_bg.try_enter().expect("gate active before unwind");
        entered_bg.wait();
        std::thread::sleep(std::time::Duration::from_millis(60));
        finished_bg.store(true, Ordering::SeqCst);
    });

    let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = DeactivateOnDrop(Arc::clone(&gate));
        entered.wait();
        panic!("simulated panic inside block_on");
    }));

    assert!(unwind_res.is_err(), "panic should be caught");
    assert!(
        finished.load(Ordering::SeqCst),
        "DeactivateOnDrop must block during unwind until in-flight callback exits"
    );
    assert!(
        gate.try_enter().is_none(),
        "CallbackGate must reject new entries after DeactivateOnDrop unwind"
    );
    assert!(
        gate.cancel_flag().load(Ordering::Acquire),
        "CallbackGate cancel flag must be set after DeactivateOnDrop unwind"
    );
    bg.join().unwrap();
}

#[test]
fn session_drop_drains_gate_even_when_mutex_poisoned() {
    use crate::callback::CallbackGate;

    unsafe {
        let mut err = NanocellBuffer::empty();
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
        assert!(!sess.is_null());

        let gate = Arc::new(CallbackGate::new());
        let sess_addr = sess as usize;
        let gate_for_poison = Arc::clone(&gate);

        // Poison `sess.ptc_gate` while installing a live gate inside it.
        let poison_res = std::thread::spawn(move || {
            let s = &*(sess_addr as *const NanocellSessionHandle);
            let mut slot = s.ptc_gate.lock().unwrap();
            *slot = Some(gate_for_poison);
            panic!("intentional mutex poison");
        })
        .join();
        assert!(poison_res.is_err());
        assert!((&*sess).ptc_gate.is_poisoned());

        let entered = Arc::new(std::sync::Barrier::new(2));
        let finished = Arc::new(AtomicBool::new(false));
        let gate_bg = Arc::clone(&gate);
        let entered_bg = Arc::clone(&entered);
        let finished_bg = Arc::clone(&finished);
        let bg = std::thread::spawn(move || {
            let _enter = gate_bg.try_enter().expect("gate active before destroy");
            entered_bg.wait();
            std::thread::sleep(std::time::Duration::from_millis(60));
            finished_bg.store(true, Ordering::SeqCst);
        });

        entered.wait();
        nanocell_session_destroy(sess);
        assert!(
            finished.load(Ordering::SeqCst),
            "Drop for NanocellSessionHandle must drain active gate even if slot mutex was poisoned"
        );
        assert!(gate.try_enter().is_none());

        bg.join().unwrap();
        nanocell_runtime_destroy(rt);
    }
}

#[test]
fn borrowed_dto_serialization_matches_exact_json_schema() {
    use crate::callback::{serialize_cli_callback_req, serialize_ptc_callback_meta};
    use crate::runtime::serialize_aot_stats;

    // 1. PTC callback metadata DTO
    let ptc_req = nanocell_core::PtcToolRequest {
        tool: "kb.search".to_string(),
        namespace: "kb".to_string(),
        name: "search".to_string(),
        args: serde_json::json!({ "q": "nanocell", "limit": 5 }),
        binary_input: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        cwd: "/work".to_string(),
        cancel_token: nanocell_core::CancelToken::new(),
    };
    let ptc_json = serialize_ptc_callback_meta(&ptc_req).expect("serialize PTC meta");
    let ptc_val: serde_json::Value = serde_json::from_str(&ptc_json).unwrap();
    assert_eq!(
        ptc_val,
        serde_json::json!({
            "tool": "kb.search",
            "namespace": "kb",
            "name": "search",
            "args": { "q": "nanocell", "limit": 5 },
            "cwd": "/work"
        })
    );

    // 2. CLI callback request DTO (populated env & empty env)
    let cli_req = nanocell_core::HostCommandRequest {
        command: "my-cli".to_string(),
        args: vec!["--flag".to_string(), "value".to_string()],
        env: vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("FOO".to_string(), "bar".to_string()),
        ],
        cwd: "/workspace".to_string(),
        stdin: b"ignored-in-json".to_vec(),
    };
    let cli_json = serialize_cli_callback_req(&cli_req).expect("serialize CLI req");
    let cli_val: serde_json::Value = serde_json::from_str(&cli_json).unwrap();
    assert_eq!(
        cli_val,
        serde_json::json!({
            "command": "my-cli",
            "args": ["--flag", "value"],
            "env": { "PATH": "/usr/bin", "FOO": "bar" },
            "cwd": "/workspace"
        })
    );

    let cli_empty_env = nanocell_core::HostCommandRequest {
        command: "noop".to_string(),
        args: Vec::new(),
        env: Vec::new(),
        cwd: "/".to_string(),
        stdin: Vec::new(),
    };
    let cli_empty_val: serde_json::Value =
        serde_json::from_str(&serialize_cli_callback_req(&cli_empty_env).unwrap()).unwrap();
    assert_eq!(
        cli_empty_val,
        serde_json::json!({
            "command": "noop",
            "args": [],
            "env": {},
            "cwd": "/"
        })
    );

    // 3. AOT load stats DTO (both compileMs = Some and compileMs = None)
    let stats_compiled = nanocell_core::AotLoadStats {
        name: "rg.wasm".to_string(),
        wasm_bytes: 1024,
        cwasm_bytes: 2048,
        cache_hit: false,
        compile_ms: Some(12.5),
        load_ms: 1.25,
    };
    let compiled_val = parse_buf_json(serialize_aot_stats(&stats_compiled).unwrap());
    assert_eq!(
        compiled_val,
        serde_json::json!({
            "name": "rg.wasm",
            "wasmBytes": 1024,
            "cwasmBytes": 2048,
            "cacheHit": false,
            "compileMs": 12.5,
            "loadMs": 1.25
        })
    );

    let stats_cached = nanocell_core::AotLoadStats {
        name: "brush.wasm".to_string(),
        wasm_bytes: 4096,
        cwasm_bytes: 8192,
        cache_hit: true,
        compile_ms: None,
        load_ms: 0.5,
    };
    let cached_val = parse_buf_json(serialize_aot_stats(&stats_cached).unwrap());
    assert_eq!(
        cached_val,
        serde_json::json!({
            "name": "brush.wasm",
            "wasmBytes": 4096,
            "cwasmBytes": 8192,
            "cacheHit": true,
            "compileMs": null,
            "loadMs": 0.5
        })
    );
}

#[test]
fn lock_free_callback_gate_concurrent_stress_drains_without_lost_wakeups() {
    use crate::callback::CallbackGate;

    for _round in 0..32 {
        let gate = Arc::new(CallbackGate::new());
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let entered_any = Arc::new(std::sync::Barrier::new(5));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let g = Arc::clone(&gate);
            let act = Arc::clone(&active);
            let bar = Arc::clone(&entered_any);
            workers.push(std::thread::spawn(move || {
                bar.wait();
                let mut count = 0usize;
                while let Some(_guard) = g.try_enter() {
                    act.fetch_add(1, Ordering::AcqRel);
                    count += 1;
                    if count % 64 == 0 {
                        std::thread::yield_now();
                    }
                    act.fetch_sub(1, Ordering::AcqRel);
                }
            }));
        }
        entered_any.wait();
        std::thread::yield_now();
        gate.deactivate_and_wait();
        assert!(gate.is_closed());
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "active callback count must be 0 immediately after deactivate_and_wait returns"
        );
        assert!(gate.try_enter().is_none());
        for w in workers {
            w.join().unwrap();
        }
    }
}

#[test]
fn single_pass_parse_json_raw_rejects_invalid_utf8_and_capabilities_schema_matches() {
    unsafe {
        let mut err = NanocellBuffer::empty();
        let bad_utf8: &[u8] = b"{\"workDir\":\"/\xFF\"}";
        let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
        assert!(!rt.is_null());
        let sess = nanocell_session_create(rt, bad_utf8.as_ptr(), bad_utf8.len(), &mut err);
        assert!(sess.is_null(), "invalid UTF-8 JSON must be rejected");
        let err_val = parse_buf_json(err);
        assert_eq!(err_val["kind"], "invalid_arg");
        nanocell_runtime_destroy(rt);

        let caps = parse_buf_json(nanocell_ffi_capabilities_json());
        assert_eq!(caps["abiVersion"], NANOCELL_FFI_ABI_VERSION);
        assert_eq!(caps["ptc"], true);
        assert_eq!(caps["binarySafePtc"], true);
        assert!(caps["toolbox"]["defaultCommands"].is_array());
    }
}
