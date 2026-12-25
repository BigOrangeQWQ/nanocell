#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nanocell_ffi.h"

static void print_buf_snippet(FILE* stream, NanocellBuffer buf) {
    if (buf.ptr != NULL && buf.len > 0) {
        fprintf(stream, "%.*s", (int)buf.len, (const char*)buf.ptr);
    } else {
        fprintf(stream, "<empty>");
    }
}

static void fail_with_buf(const char* stage, NanocellBuffer err) {
    fprintf(stderr, "[c_smoke] %s failed: ", stage);
    print_buf_snippet(stderr, err);
    fprintf(stderr, "\n");
    nanocell_buffer_free(err);
    exit(1);
}

static void fail_msg(const char* stage, const char* msg) {
    fprintf(stderr, "[c_smoke] %s failed: %s\n", stage, msg);
    exit(1);
}

static bool buf_contains(NanocellBuffer buf, const char* needle) {
    size_t needle_len = strlen(needle);
    if (buf.ptr == NULL || buf.len < needle_len) {
        return false;
    }
    for (size_t i = 0; i + needle_len <= buf.len; i++) {
        if (memcmp(buf.ptr + i, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

static size_t append_json_escaped(char* dst, size_t cap, size_t offset, const char* src) {
    for (const unsigned char* p = (const unsigned char*)src; *p != '\0'; p++) {
        if (*p == '\\' || *p == '"') {
            if (offset + 2 >= cap) {
                fail_msg("append_json_escaped", "buffer overflow");
            }
            dst[offset++] = '\\';
            dst[offset++] = (char)*p;
        } else {
            if (offset + 1 >= cap) {
                fail_msg("append_json_escaped", "buffer overflow");
            }
            dst[offset++] = (char)*p;
        }
    }
    dst[offset] = '\0';
    return offset;
}

static size_t append_literal(char* dst, size_t cap, size_t offset, const char* src) {
    size_t n = strlen(src);
    if (offset + n >= cap) {
        fail_msg("append_literal", "buffer overflow");
    }
    memcpy(dst + offset, src, n);
    offset += n;
    dst[offset] = '\0';
    return offset;
}

static void extract_json_string_field(NanocellBuffer buf, const char* key, char* out, size_t out_cap) {
    char pattern[128];
    size_t off = 0;
    off = append_literal(pattern, sizeof(pattern), off, "\"");
    off = append_literal(pattern, sizeof(pattern), off, key);
    off = append_literal(pattern, sizeof(pattern), off, "\":\"");

    if (buf.ptr == NULL || buf.len < off) {
        fail_msg("extract_json_string_field", "key not found");
    }
    for (size_t i = 0; i + off <= buf.len; i++) {
        if (memcmp(buf.ptr + i, pattern, off) == 0) {
            size_t start = i + off;
            size_t end = start;
            while (end < buf.len && buf.ptr[end] != '"') {
                end++;
            }
            size_t len = end - start;
            if (len + 1 > out_cap) {
                fail_msg("extract_json_string_field", "value too long");
            }
            memcpy(out, buf.ptr + start, len);
            out[len] = '\0';
            return;
        }
    }
    fail_msg("extract_json_string_field", "key missing in JSON");
}

typedef struct SmokeStreamState {
    size_t stdout_bytes;
    size_t stderr_bytes;
} SmokeStreamState;

static void smoke_output_cb(
    void* user_data,
    uint8_t stream_id,
    const uint8_t* chunk_ptr,
    size_t chunk_len
) {
    (void)chunk_ptr;
    SmokeStreamState* st = (SmokeStreamState*)user_data;
    if (st == NULL) {
        return;
    }
    if (stream_id == NANOCELL_STREAM_STDOUT) {
        st->stdout_bytes += chunk_len;
    } else if (stream_id == NANOCELL_STREAM_STDERR) {
        st->stderr_bytes += chunk_len;
    }
}

typedef struct SmokeAuditState {
    size_t total_events;
    bool saw_fs_denied;
    bool saw_ptc_call;
    bool saw_mount;
} SmokeAuditState;

static void smoke_audit_cb(
    void* user_data,
    const uint8_t* event_json_ptr,
    size_t event_json_len
) {
    SmokeAuditState* st = (SmokeAuditState*)user_data;
    if (st == NULL || event_json_ptr == NULL) {
        return;
    }
    st->total_events++;
    NanocellBuffer view = { (uint8_t*)event_json_ptr, event_json_len, 0 };
    if (buf_contains(view, "\"kind\":\"fs.denied\"")) {
        st->saw_fs_denied = true;
    }
    if (buf_contains(view, "\"kind\":\"ptc.call\"")) {
        st->saw_ptc_call = true;
    }
    if (buf_contains(view, "\"kind\":\"mount.mounted\"")) {
        st->saw_mount = true;
    }
}

typedef struct SmokeCallbackCtx {
    const NanocellSessionHandle* session;
} SmokeCallbackCtx;

static void smoke_ptc_cb(
    void* user_data,
    const uint8_t* meta_json_ptr,
    size_t meta_json_len,
    const uint8_t* binary_ptr,
    size_t binary_len,
    const NanocellCancelToken* cancel_token,
    NanocellReplySink* reply_sink
) {
    (void)binary_ptr;
    (void)binary_len;
    if (cancel_token == NULL || nanocell_cancel_is_requested(cancel_token) != 0) {
        const char* err = "unexpected cancellation";
        nanocell_reply_set_error(reply_sink, (const uint8_t*)err, strlen(err));
        return;
    }
    NanocellBuffer meta = { (uint8_t*)meta_json_ptr, meta_json_len, 0 };
    if (buf_contains(meta, "\"name\":\"mount_virtual\"")) {
        SmokeCallbackCtx* ctx = (SmokeCallbackCtx*)user_data;
        const char* spec =
            "{\"kind\":\"virtualFiles\",\"guestPath\":\"/approved\",\"files\":{\"note.txt\":\"granted-by-host\"}}";
        NanocellBuffer err = { NULL, 0, 0 };
        int32_t rc = nanocell_session_mount(ctx->session, (const uint8_t*)spec, strlen(spec), &err);
        if (rc != NANOCELL_OK) {
            nanocell_reply_set_error(reply_sink, err.ptr, err.len);
            nanocell_buffer_free(err);
            return;
        }
        nanocell_buffer_free(err);
        const char* reply = "{\"mounted\":\"/approved\"}";
        nanocell_reply_set_json(reply_sink, (const uint8_t*)reply, strlen(reply));
        return;
    }
    const char* reply = "{\"ok\":true,\"answer\":42}";
    nanocell_reply_set_json(reply_sink, (const uint8_t*)reply, strlen(reply));
}

static void smoke_cli_cb(
    void* user_data,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    const uint8_t* stdin_ptr,
    size_t stdin_len,
    const NanocellCancelToken* cancel_token,
    NanocellCliReplySink* reply_sink
) {
    (void)user_data;
    (void)stdin_ptr;
    (void)stdin_len;
    if (cancel_token == NULL || nanocell_cancel_is_requested(cancel_token) != 0) {
        const char* e = "cancelled\n";
        nanocell_cli_reply_set(reply_sink, 130, NULL, 0, (const uint8_t*)e, strlen(e));
        return;
    }
    NanocellBuffer req = { (uint8_t*)req_json_ptr, req_json_len, 0 };
    if (buf_contains(req, "\"command\":\"host-echo\"")) {
        const char* out = "CLI_BRIDGE_OK\n";
        nanocell_cli_reply_set(reply_sink, 0, (const uint8_t*)out, strlen(out), NULL, 0);
    }
}

int main(int argc, char** argv) {
    const char* wasm_dir = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : NULL;
    const char* aot_cache_dir = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : NULL;

    uint32_t abi = nanocell_ffi_abi_version();
    if (abi != NANOCELL_FFI_ABI_VERSION || abi != 4u) {
        fprintf(stderr, "[c_smoke] unexpected ABI version: %u (expected %u)\n", abi, NANOCELL_FFI_ABI_VERSION);
        return 1;
    }

    NanocellBuffer caps = nanocell_ffi_capabilities_json();
    if (!buf_contains(caps, "\"abiVersion\":4") ||
        !buf_contains(caps, "\"runtimes\":[\"ts\",\"js\",\"py\",\"bash\",\"os\"]") ||
        buf_contains(caps, "\"l3Available\"") ||
        !buf_contains(caps, "\"witPtc\":true") ||
        !buf_contains(caps, "\"osSandbox\":{") ||
        !buf_contains(caps, "\"hostMounts\":true") ||
        !buf_contains(caps, "\"overlayCow\":true") ||
        !buf_contains(caps, "\"snapshots\":true") ||
        !buf_contains(caps, "\"streamingOutput\":true") ||
        !buf_contains(caps, "\"shellCommands\":true") ||
        !buf_contains(caps, "\"shellInterpreters\":true") ||
        !buf_contains(caps, "\"audit\":true") ||
        !buf_contains(caps, "\"customDevices\":false") ||
        !buf_contains(caps, "\"toolbox\":{") ||
        !buf_contains(caps, "\"brush.wasm\"")) {
        fprintf(stderr, "[c_smoke] capabilities JSON missing v4 fields: ");
        print_buf_snippet(stderr, caps);
        fprintf(stderr, "\n");
        nanocell_buffer_free(caps);
        return 1;
    }
    nanocell_buffer_free(caps);

    char rt_cfg[4096];
    size_t off = 0;
    off = append_literal(rt_cfg, sizeof(rt_cfg), off, "{");
    bool has_field = false;
    if (wasm_dir != NULL) {
        off = append_literal(rt_cfg, sizeof(rt_cfg), off, "\"wasmDir\":\"");
        off = append_json_escaped(rt_cfg, sizeof(rt_cfg), off, wasm_dir);
        off = append_literal(rt_cfg, sizeof(rt_cfg), off, "\"");
        has_field = true;
    }
    if (aot_cache_dir != NULL) {
        if (has_field) {
            off = append_literal(rt_cfg, sizeof(rt_cfg), off, ",");
        }
        off = append_literal(rt_cfg, sizeof(rt_cfg), off, "\"aotCacheDir\":\"");
        off = append_json_escaped(rt_cfg, sizeof(rt_cfg), off, aot_cache_dir);
        off = append_literal(rt_cfg, sizeof(rt_cfg), off, "\"");
    }
    off = append_literal(rt_cfg, sizeof(rt_cfg), off, "}");

    NanocellBuffer err = { NULL, 0, 0 };
    NanocellRuntimeHandle* rt = nanocell_runtime_create((const uint8_t*)rt_cfg, off, &err);
    if (rt == NULL) {
        fail_with_buf("nanocell_runtime_create", err);
    }
    nanocell_buffer_free(err);

    NanocellBuffer rt_stats = nanocell_runtime_stats(rt, &err);
    if (err.ptr != NULL ||
        !buf_contains(rt_stats, "\"totalMemoryLimitBytes\":") ||
        !buf_contains(rt_stats, "\"defaultMemoryLimitBytes\":") ||
        !buf_contains(rt_stats, "\"memoryUsedBytes\":0")) {
        nanocell_buffer_free(rt_stats);
        fail_with_buf("nanocell_runtime_stats", err);
    }
    nanocell_buffer_free(rt_stats);
    nanocell_buffer_free(err);

    const char* sess_cfg = "{\"env\":{\"SMOKE_ENV\":\"v4_ok\"},\"timezone\":\"UTC\"}";
    NanocellSessionHandle* sess = nanocell_session_create(
        rt,
        (const uint8_t*)sess_cfg,
        strlen(sess_cfg),
        &err
    );
    if (sess == NULL) {
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_create", err);
    }
    nanocell_buffer_free(err);

    /* Verify OS Sandbox defaults to disabled, stop is idempotent, boot & exec(os) return OS_SANDBOX_UNAVAILABLE. */
    NanocellBuffer os_st = nanocell_session_os_control(sess, NULL, 0, &err);
    if (err.ptr != NULL || !buf_contains(os_st, "\"enabled\":false")) {
        nanocell_buffer_free(os_st);
        fail_with_buf("nanocell_session_os_control(status)", err);
    }
    nanocell_buffer_free(os_st);
    nanocell_buffer_free(err);

    const char* os_stop = "{\"action\":\"stop\"}";
    NanocellBuffer os_stop_res = nanocell_session_os_control(
        sess,
        (const uint8_t*)os_stop,
        strlen(os_stop),
        &err
    );
    if (err.ptr != NULL || !buf_contains(os_stop_res, "\"enabled\":false")) {
        nanocell_buffer_free(os_stop_res);
        fail_with_buf("nanocell_session_os_control(stop disabled)", err);
    }
    nanocell_buffer_free(os_stop_res);
    nanocell_buffer_free(err);

    const char* os_boot = "{\"action\":\"boot\"}";
    NanocellBuffer os_boot_res = nanocell_session_os_control(
        sess,
        (const uint8_t*)os_boot,
        strlen(os_boot),
        &err
    );
    if (os_boot_res.ptr != NULL || !buf_contains(err, "\"code\":\"OS_SANDBOX_UNAVAILABLE\"")) {
        nanocell_buffer_free(os_boot_res);
        fail_with_buf("nanocell_session_os_control(boot disabled)", err);
    }
    nanocell_buffer_free(err);

    NanocellExecOutput os_exec_out = { { NULL, 0, 0 }, { NULL, 0, 0 }, { NULL, 0, 0 } };
    const char* os_exec_req = "{\"code\":\"echo hi\",\"runtime\":\"os\"}";
    int32_t os_exec_rc = nanocell_session_exec(
        rt,
        sess,
        (const uint8_t*)os_exec_req,
        strlen(os_exec_req),
        NULL,
        0,
        NULL,
        NULL,
        NULL,
        &os_exec_out,
        &err
    );
    nanocell_exec_output_free(os_exec_out);
    if (os_exec_rc != NANOCELL_ERR_NOT_SUPPORTED ||
        !buf_contains(err, "\"code\":\"OS_SANDBOX_UNAVAILABLE\"")) {
        fail_with_buf("session_exec(os disabled)", err);
    }
    nanocell_buffer_free(err);

    /* Verify WIT PTC registration argument & invalid-bytes validation. */
    NanocellBuffer bad_wit_file = nanocell_session_ptc_register_wasip3_file(
        sess,
        (const uint8_t*)"",
        0,
        NULL,
        0,
        &err
    );
    if (bad_wit_file.ptr != NULL || !buf_contains(err, "\"code\":\"INVALID_ARG\"")) {
        nanocell_buffer_free(bad_wit_file);
        fail_with_buf("ptc_register_wasip3_file(empty)", err);
    }
    nanocell_buffer_free(err);

    const uint8_t bad_wasm[4] = { 0x00, 0x01, 0x02, 0x03 };
    NanocellBuffer bad_wit_bytes = nanocell_session_ptc_register_wasip3_bytes(
        sess,
        bad_wasm,
        sizeof(bad_wasm),
        NULL,
        0,
        &err
    );
    if (bad_wit_bytes.ptr != NULL || !buf_contains(err, "\"kind\":\"runtime\"")) {
        nanocell_buffer_free(bad_wit_bytes);
        fail_with_buf("ptc_register_wasip3_bytes(invalid)", err);
    }
    nanocell_buffer_free(err);

    const char* wit_remove =
        "{\"witComponents\":[\"none\"],\"witNamespaces\":[\"none\"],\"clearAll\":false}";
    if (nanocell_session_ptc_remove_tools(
            sess,
            (const uint8_t*)wit_remove,
            strlen(wit_remove),
            &err
        ) != NANOCELL_OK) {
        fail_with_buf("ptc_remove_tools(wit fields)", err);
    }
    nanocell_buffer_free(err);

    SmokeAuditState audit = { 0, false, false, false };
    if (nanocell_session_set_audit_handler(sess, smoke_audit_cb, &audit) != NANOCELL_OK) {
        fail_msg("nanocell_session_set_audit_handler", "non-OK status");
    }

    /* 1. Policy + Privileged VFS + full POSIX surface */
    const char* fs_policy =
        "{\"defaultAccess\":\"rw\",\"rules\":[{\"prefix\":\"/work/ro\",\"access\":\"ro\"}]}";
    if (nanocell_session_set_fs_policy(sess, (const uint8_t*)fs_policy, strlen(fs_policy), &err) != NANOCELL_OK) {
        fail_with_buf("nanocell_session_set_fs_policy", err);
    }
    nanocell_buffer_free(err);

    const char* ro_file = "/work/ro/cfg.txt";
    const char* cfg_body = "locked";
    int32_t denied_rc = nanocell_session_vfs_write(
        sess,
        (const uint8_t*)ro_file,
        strlen(ro_file),
        (const uint8_t*)cfg_body,
        strlen(cfg_body),
        0,
        NANOCELL_VFS_FLAG_RECURSIVE,
        &err
    );
    if (denied_rc != NANOCELL_ERR_POLICY || !buf_contains(err, "\"kind\":\"policy\"")) {
        fail_with_buf("policy denial check", err);
    }
    nanocell_buffer_free(err);

    if (nanocell_session_vfs_write(
            sess,
            (const uint8_t*)ro_file,
            strlen(ro_file),
            (const uint8_t*)cfg_body,
            strlen(cfg_body),
            0644,
            NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE,
            &err
        ) != NANOCELL_OK) {
        fail_with_buf("privileged vfs_write", err);
    }
    nanocell_buffer_free(err);

    const char* path = "/work/input.txt";
    const char* part1 = "hello ";
    const char* part2 = "nanocell v4\n";
    if (nanocell_session_vfs_write(
            sess,
            (const uint8_t*)path,
            strlen(path),
            (const uint8_t*)part1,
            strlen(part1),
            0,
            NANOCELL_VFS_FLAG_RECURSIVE,
            &err
        ) != NANOCELL_OK) {
        fail_with_buf("vfs_write", err);
    }
    nanocell_buffer_free(err);
    if (nanocell_session_vfs_write(
            sess,
            (const uint8_t*)path,
            strlen(path),
            (const uint8_t*)part2,
            strlen(part2),
            0,
            NANOCELL_VFS_FLAG_APPEND,
            &err
        ) != NANOCELL_OK) {
        fail_with_buf("vfs_write(append)", err);
    }
    nanocell_buffer_free(err);

    size_t written = 0;
    const char* patch = "V4";
    if (nanocell_session_vfs_write_range(
            sess,
            (const uint8_t*)path,
            strlen(path),
            15,
            (const uint8_t*)patch,
            2,
            NANOCELL_VFS_FLAG_NONE,
            &written,
            &err
        ) != NANOCELL_OK || written != 2) {
        fail_with_buf("vfs_write_range", err);
    }
    nanocell_buffer_free(err);

    NanocellBuffer range_buf = nanocell_session_vfs_read_range(
        sess,
        (const uint8_t*)path,
        strlen(path),
        6,
        11,
        NANOCELL_VFS_FLAG_NONE,
        &err
    );
    if (err.ptr != NULL || range_buf.len != 11 || memcmp(range_buf.ptr, "nanocell V4", 11) != 0) {
        nanocell_buffer_free(range_buf);
        fail_with_buf("vfs_read_range", err);
    }
    nanocell_buffer_free(range_buf);
    nanocell_buffer_free(err);

    /* symlink + lstat + readlink + realpath + seed */
    const char* link_path = "/work/input.link";
    if (nanocell_session_vfs_link(
            sess,
            (const uint8_t*)path,
            strlen(path),
            (const uint8_t*)link_path,
            strlen(link_path),
            NANOCELL_VFS_FLAG_SYMLINK,
            &err
        ) != NANOCELL_OK) {
        fail_with_buf("vfs_link(symlink)", err);
    }
    nanocell_buffer_free(err);

    NanocellBuffer lstat_buf = nanocell_session_vfs_stat(
        sess,
        (const uint8_t*)link_path,
        strlen(link_path),
        NANOCELL_VFS_FLAG_NOFOLLOW,
        &err
    );
    if (err.ptr != NULL || !buf_contains(lstat_buf, "\"type\":\"symlink\"")) {
        nanocell_buffer_free(lstat_buf);
        fail_with_buf("vfs_stat(nofollow)", err);
    }
    nanocell_buffer_free(lstat_buf);
    nanocell_buffer_free(err);

    NanocellBuffer real_buf = nanocell_session_vfs_realpath(
        sess,
        (const uint8_t*)link_path,
        strlen(link_path),
        NANOCELL_VFS_FLAG_NONE,
        &err
    );
    if (err.ptr != NULL || real_buf.len != strlen(path) || memcmp(real_buf.ptr, path, real_buf.len) != 0) {
        nanocell_buffer_free(real_buf);
        fail_with_buf("vfs_realpath", err);
    }
    nanocell_buffer_free(real_buf);
    nanocell_buffer_free(err);

    const char* seed_json =
        "{\"files\":{\"seeded.bin\":{\"content\":\"AQID\",\"encoding\":\"base64\",\"mode\":420}}}";
    if (nanocell_session_vfs_seed(sess, (const uint8_t*)seed_json, strlen(seed_json), &err) != NANOCELL_OK) {
        fail_with_buf("vfs_seed", err);
    }
    nanocell_buffer_free(err);

    uint8_t exists = 0;
    const char* seeded_path = "/work/seeded.bin";
    if (nanocell_session_vfs_exists(
            sess,
            (const uint8_t*)seeded_path,
            strlen(seeded_path),
            NANOCELL_VFS_FLAG_NONE,
            &exists,
            &err
        ) != NANOCELL_OK || exists != 1) {
        fail_with_buf("vfs_exists", err);
    }
    nanocell_buffer_free(err);

    /* 2. Memory mount + Composite snapshot + rollback + rev + gc */
    const char* mem_mount = "{\"kind\":\"memory\",\"guestPath\":\"/scratch\"}";
    if (nanocell_session_mount(sess, (const uint8_t*)mem_mount, strlen(mem_mount), &err) != NANOCELL_OK) {
        fail_with_buf("session_mount(memory)", err);
    }
    nanocell_buffer_free(err);

    int32_t bad_ov = nanocell_session_overlay_discard(
        sess,
        (const uint8_t*)"/scratch",
        8,
        &err
    );
    if (bad_ov != NANOCELL_ERR_NOT_SUPPORTED) {
        fail_with_buf("overlay_discard non-cow check", err);
    }
    nanocell_buffer_free(err);

    int64_t rev_before = 0;
    if (nanocell_session_vfs_rev(sess, &rev_before, &err) != NANOCELL_OK) {
        fail_with_buf("vfs_rev", err);
    }
    nanocell_buffer_free(err);

    NanocellBuffer snap_buf = nanocell_session_snapshot_create(sess, (const uint8_t*)"s0", 2, &err);
    if (err.ptr != NULL || snap_buf.ptr == NULL) {
        nanocell_buffer_free(snap_buf);
        fail_with_buf("snapshot_create", err);
    }
    char snap_id[128];
    extract_json_string_field(snap_buf, "id", snap_id, sizeof(snap_id));
    nanocell_buffer_free(snap_buf);
    nanocell_buffer_free(err);

    const char* ephem = "/work/ephemeral.txt";
    if (nanocell_session_vfs_write(
            sess,
            (const uint8_t*)ephem,
            strlen(ephem),
            (const uint8_t*)"tmp",
            3,
            0,
            NANOCELL_VFS_FLAG_NONE,
            &err
        ) != NANOCELL_OK) {
        fail_with_buf("vfs_write(ephemeral)", err);
    }
    nanocell_buffer_free(err);

    if (nanocell_session_snapshot_rollback(sess, (const uint8_t*)snap_id, strlen(snap_id), &err) != NANOCELL_OK) {
        fail_with_buf("snapshot_rollback", err);
    }
    nanocell_buffer_free(err);

    exists = 1;
    if (nanocell_session_vfs_exists(
            sess,
            (const uint8_t*)ephem,
            strlen(ephem),
            NANOCELL_VFS_FLAG_NONE,
            &exists,
            &err
        ) != NANOCELL_OK || exists != 0) {
        fail_with_buf("post-rollback exists check", err);
    }
    nanocell_buffer_free(err);

    NanocellBuffer gc_buf = nanocell_session_vfs_gc(sess, &err);
    if (err.ptr != NULL || !buf_contains(gc_buf, "\"removedBlobs\"")) {
        nanocell_buffer_free(gc_buf);
        fail_with_buf("vfs_gc", err);
    }
    nanocell_buffer_free(gc_buf);
    nanocell_buffer_free(err);

    /* 3. PTC tools + reentrant mount inside PTC callback + streaming TS/Py exec */
    const char* ptc_set =
        "{\"mode\":\"replace\",\"tools\":[{\"name\":\"ping_host\",\"description\":\"ping\"},{\"name\":\"mount_virtual\",\"description\":\"mount\"}]}";
    if (nanocell_session_ptc_set_tools(sess, (const uint8_t*)ptc_set, strlen(ptc_set), &err) != NANOCELL_OK) {
        fail_with_buf("ptc_set_tools", err);
    }
    nanocell_buffer_free(err);

    SmokeCallbackCtx cb_ctx = { sess };
    if (nanocell_session_ptc_set_handler(sess, smoke_ptc_cb, &cb_ctx) != NANOCELL_OK) {
        fail_msg("ptc_set_handler", "non-OK status");
    }

    const char* inspect_req = "{\"action\":\"generateStubs\",\"language\":\"py\"}";
    NanocellBuffer stubs = nanocell_session_ptc_inspect(
        sess,
        (const uint8_t*)inspect_req,
        strlen(inspect_req),
        &err
    );
    if (err.ptr != NULL || !buf_contains(stubs, "async def ping_host")) {
        nanocell_buffer_free(stubs);
        fail_with_buf("ptc_inspect(generateStubs)", err);
    }
    nanocell_buffer_free(stubs);
    nanocell_buffer_free(err);

    const char* usage_json = "{\"seq\":2,\"entries\":{\"default.ping_host\":{\"totalCalls\":2,\"recentEma\":1.5,\"lastSeq\":2}}}";
    if (nanocell_session_ptc_restore_usage(
            sess,
            (const uint8_t*)usage_json,
            strlen(usage_json),
            &err
        ) != NANOCELL_OK) {
        fail_with_buf("ptc_restore_usage", err);
    }
    nanocell_buffer_free(err);
    const char* usage_inspect_req = "{\"action\":\"usageSnapshot\"}";
    NanocellBuffer usage_snap = nanocell_session_ptc_inspect(
        sess,
        (const uint8_t*)usage_inspect_req,
        strlen(usage_inspect_req),
        &err
    );
    if (err.ptr != NULL || !buf_contains(usage_snap, "\"totalCalls\":2")) {
        nanocell_buffer_free(usage_snap);
        fail_with_buf("ptc_inspect(usageSnapshot)", err);
    }
    nanocell_buffer_free(usage_snap);
    nanocell_buffer_free(err);

    const char* search_schema_req = "{\"action\":\"searchToolSchema\",\"strict\":true}";
    NanocellBuffer search_schema = nanocell_session_ptc_inspect(
        sess,
        (const uint8_t*)search_schema_req,
        strlen(search_schema_req),
        &err
    );
    if (err.ptr != NULL || !buf_contains(search_schema, "\"name\":\"search_tool\"")) {
        nanocell_buffer_free(search_schema);
        fail_with_buf("ptc_inspect(searchToolSchema)", err);
    }
    nanocell_buffer_free(search_schema);
    nanocell_buffer_free(err);

    SmokeStreamState stream_st = { 0, 0 };
    NanocellExecOutput ts_out = { { NULL, 0, 0 }, { NULL, 0, 0 }, { NULL, 0, 0 } };
    const char* ts_req =
        "{\"code\":\"const r = await ptc.ping_host({}); await ptc.mount_virtual({}); console.log(fs.readFile('/approved/note.txt'), process.env.SMOKE_ENV, process.env.TZ); return r.data.answer;\",\"runtime\":\"ts\"}";
    if (nanocell_session_exec(
            rt,
            sess,
            (const uint8_t*)ts_req,
            strlen(ts_req),
            NULL,
            0,
            NULL,
            smoke_output_cb,
            &stream_st,
            &ts_out,
            &err
        ) != NANOCELL_OK) {
        nanocell_exec_output_free(ts_out);
        fail_with_buf("session_exec(ts)", err);
    }
    if (!buf_contains(ts_out.meta_json, "\"exitCode\":0") ||
        !buf_contains(ts_out.meta_json, "\"valueJson\":\"42\"") ||
        !buf_contains(ts_out.stdout_bytes, "granted-by-host") ||
        !buf_contains(ts_out.stdout_bytes, "v4_ok") ||
        !buf_contains(ts_out.stdout_bytes, "UTC") ||
        stream_st.stdout_bytes == 0) {
        fprintf(stderr, "[c_smoke] unexpected TS output meta=");
        print_buf_snippet(stderr, ts_out.meta_json);
        fprintf(stderr, " stdout=");
        print_buf_snippet(stderr, ts_out.stdout_bytes);
        fprintf(stderr, "\n");
        nanocell_exec_output_free(ts_out);
        return 1;
    }
    nanocell_exec_output_free(ts_out);
    nanocell_buffer_free(err);

    /* Python with captureOutput: false + live stream callback */
    SmokeStreamState py_stream = { 0, 0 };
    NanocellExecOutput py_out = { { NULL, 0, 0 }, { NULL, 0, 0 }, { NULL, 0, 0 } };
    const char* py_req = "{\"code\":\"print(6 * 7)\",\"runtime\":\"py\",\"captureOutput\":false}";
    if (nanocell_session_exec(
            rt,
            sess,
            (const uint8_t*)py_req,
            strlen(py_req),
            NULL,
            0,
            NULL,
            smoke_output_cb,
            &py_stream,
            &py_out,
            &err
        ) != NANOCELL_OK) {
        nanocell_exec_output_free(py_out);
        fail_with_buf("session_exec(py)", err);
    }
    if (!buf_contains(py_out.meta_json, "\"exitCode\":0") ||
        py_out.stdout_bytes.len != 0 ||
        py_stream.stdout_bytes == 0) {
        nanocell_exec_output_free(py_out);
        fail_msg("session_exec(py captureOutput=false)", "stream or capture mismatch");
    }
    nanocell_exec_output_free(py_out);
    nanocell_buffer_free(err);

    /* 4. Bash + Shell Command + binary stdout + embedded interpreters */
    if (wasm_dir != NULL) {
        const char* cli_cmds = "[\"host-echo\"]";
        if (nanocell_session_cli_set_handler(
                sess,
                (const uint8_t*)cli_cmds,
                strlen(cli_cmds),
                smoke_cli_cb,
                NULL,
                &err
            ) != NANOCELL_OK) {
            fail_with_buf("cli_set_handler", err);
        }
        nanocell_buffer_free(err);

        NanocellBuffer cmds_buf = nanocell_session_list_commands(sess, &err);
        if (err.ptr != NULL || !buf_contains(cmds_buf, "\"host-echo\"")) {
            nanocell_buffer_free(cmds_buf);
            fail_with_buf("session_list_commands", err);
        }
        nanocell_buffer_free(cmds_buf);
        nanocell_buffer_free(err);

        NanocellExecOutput bash_out = { { NULL, 0, 0 }, { NULL, 0, 0 }, { NULL, 0, 0 } };
        const char* bash_req =
            "{\"code\":\"host-echo; printf 'A\\\\0B'; echo ''; no_such_cmd_xyz 2>/dev/null; echo EXIT:$?\",\"runtime\":\"bash\"}";
        if (nanocell_session_exec(
                rt,
                sess,
                (const uint8_t*)bash_req,
                strlen(bash_req),
                NULL,
                0,
                NULL,
                NULL,
                NULL,
                &bash_out,
                &err
            ) != NANOCELL_OK) {
            nanocell_exec_output_free(bash_out);
            fail_with_buf("session_exec(bash)", err);
        }
        bool found_nul = false;
        for (size_t i = 0; i + 2 < bash_out.stdout_bytes.len; i++) {
            if (bash_out.stdout_bytes.ptr[i] == 'A' &&
                bash_out.stdout_bytes.ptr[i + 1] == '\0' &&
                bash_out.stdout_bytes.ptr[i + 2] == 'B') {
                found_nul = true;
                break;
            }
        }
        if (!buf_contains(bash_out.meta_json, "\"exitCode\":0") ||
            !buf_contains(bash_out.stdout_bytes, "CLI_BRIDGE_OK") ||
            !buf_contains(bash_out.stdout_bytes, "EXIT:127") ||
            !found_nul) {
            nanocell_exec_output_free(bash_out);
            fail_msg("session_exec(bash)", "missing CLI bridge, binary NUL byte, or POSIX 127");
        }
        nanocell_exec_output_free(bash_out);
        nanocell_buffer_free(err);
    }

    if (!audit.saw_fs_denied || !audit.saw_ptc_call || !audit.saw_mount) {
        fail_msg("audit verification", "missing expected audit events");
    }

    NanocellAbortHandle* abort_h = nanocell_abort_create(rt);
    if (abort_h == NULL) {
        fail_msg("nanocell_abort_create", "returned NULL");
    }
    nanocell_abort_trigger(abort_h);
    nanocell_abort_destroy(abort_h);

    nanocell_session_destroy(sess);
    nanocell_runtime_destroy(rt);
    printf("[c_smoke] OK (abi=%u, audit_events=%zu, toolbox=%s)\n",
           abi,
           audit.total_events,
           wasm_dir != NULL ? "bash+toolbox+cli" : "skipped");
    return 0;
}
