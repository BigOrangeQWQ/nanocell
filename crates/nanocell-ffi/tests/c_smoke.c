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
                fprintf(stderr, "[c_smoke] config buffer overflow\n");
                exit(1);
            }
            dst[offset++] = '\\';
            dst[offset++] = (char)*p;
        } else {
            if (offset + 1 >= cap) {
                fprintf(stderr, "[c_smoke] config buffer overflow\n");
                exit(1);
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
        fprintf(stderr, "[c_smoke] config buffer overflow\n");
        exit(1);
    }
    memcpy(dst + offset, src, n);
    offset += n;
    dst[offset] = '\0';
    return offset;
}

static void smoke_ptc_cb_ex(
    void* user_data,
    const uint8_t* meta_json_ptr,
    size_t meta_json_len,
    const uint8_t* binary_ptr,
    size_t binary_len,
    const NanocellCancelToken* cancel_token,
    NanocellReplySink* reply_sink
) {
    (void)user_data;
    (void)meta_json_ptr;
    (void)meta_json_len;
    (void)binary_ptr;
    (void)binary_len;
    if (cancel_token == NULL || nanocell_cancel_is_requested(cancel_token) != 0) {
        const char* err = "unexpected cancellation";
        nanocell_reply_set_error(reply_sink, (const uint8_t*)err, strlen(err));
        return;
    }
    const char* reply = "{\"ok\":true,\"answer\":42}";
    nanocell_reply_set_json(reply_sink, (const uint8_t*)reply, strlen(reply));
}

int main(int argc, char** argv) {
    const char* wasm_dir = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : NULL;
    const char* aot_cache_dir = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : NULL;

    uint32_t abi = nanocell_ffi_abi_version();
    if (abi != NANOCELL_FFI_ABI_VERSION) {
        fprintf(stderr, "[c_smoke] unexpected ABI version: %u (expected %u)\n", abi, NANOCELL_FFI_ABI_VERSION);
        return 1;
    }

    NanocellBuffer caps = nanocell_ffi_capabilities_json();
    if (!buf_contains(caps, "\"abiVersion\":1") ||
        !buf_contains(caps, "\"crateVersion\":") ||
        !buf_contains(caps, "\"targetTriple\":") ||
        !buf_contains(caps, "\"buildProfile\":")) {
        fprintf(stderr, "[c_smoke] capabilities JSON missing metadata: ");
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

    NanocellSessionHandle* sess = nanocell_session_create(rt, NULL, 0, &err);
    if (sess == NULL) {
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_create", err);
    }
    nanocell_buffer_free(err);

    const char* path = "/work/input.txt";
    const char* content = "hello nanocell ffi\n";
    if (nanocell_session_vfs_write(
            sess,
            (const uint8_t*)path,
            strlen(path),
            (const uint8_t*)content,
            strlen(content),
            1,
            &err
        ) != NANOCELL_OK) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_vfs_write", err);
    }
    nanocell_buffer_free(err);

    NanocellBuffer read_back = nanocell_session_vfs_read(
        sess,
        (const uint8_t*)path,
        strlen(path),
        &err
    );
    if (err.ptr != NULL || read_back.ptr == NULL || read_back.len != strlen(content) ||
        memcmp(read_back.ptr, content, read_back.len) != 0) {
        nanocell_buffer_free(read_back);
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_vfs_read", err);
    }
    nanocell_buffer_free(read_back);
    nanocell_buffer_free(err);

    NanocellBuffer range_buf = nanocell_session_vfs_read_range(
        sess,
        (const uint8_t*)path,
        strlen(path),
        6,
        8,
        &err
    );
    if (err.ptr != NULL || range_buf.ptr == NULL || range_buf.len != 8 ||
        memcmp(range_buf.ptr, "nanocell", 8) != 0) {
        nanocell_buffer_free(range_buf);
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_vfs_read_range", err);
    }
    nanocell_buffer_free(range_buf);
    nanocell_buffer_free(err);

    /* VFS stat / mkdir / list_dir / rm smoke */
    NanocellBuffer stat_buf = nanocell_session_vfs_stat(sess, (const uint8_t*)path, strlen(path), &err);
    if (err.ptr != NULL || !buf_contains(stat_buf, "\"type\":\"file\"")) {
        nanocell_buffer_free(stat_buf);
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_vfs_stat", err);
    }
    nanocell_buffer_free(stat_buf);
    nanocell_buffer_free(err);

    const char* tmp_dir = "/work/tmp_dir";
    if (nanocell_session_vfs_mkdir(sess, (const uint8_t*)tmp_dir, strlen(tmp_dir), 1, &err) != NANOCELL_OK) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_vfs_mkdir", err);
    }
    nanocell_buffer_free(err);

    const char* work_dir = "/work";
    NanocellBuffer list_buf = nanocell_session_vfs_list_dir(sess, (const uint8_t*)work_dir, strlen(work_dir), &err);
    if (err.ptr != NULL || !buf_contains(list_buf, "tmp_dir")) {
        nanocell_buffer_free(list_buf);
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_vfs_list_dir", err);
    }
    nanocell_buffer_free(list_buf);
    nanocell_buffer_free(err);

    if (nanocell_session_vfs_rm(sess, (const uint8_t*)tmp_dir, strlen(tmp_dir), 1, 0, &err) != NANOCELL_OK) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_vfs_rm", err);
    }
    nanocell_buffer_free(err);

    /* Register PTC callback & verify replace + stubs + network policy */
    const char* temp_specs = "[{\"name\":\"stale_tool\",\"description\":\"temp\"}]";
    if (nanocell_session_register_ptc_tools(sess, (const uint8_t*)temp_specs, strlen(temp_specs), &err) != NANOCELL_OK) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_register_ptc_tools", err);
    }
    nanocell_buffer_free(err);
    const char* specs = "[{\"name\":\"ping_host\",\"description\":\"ping\"}]";
    if (nanocell_session_replace_ptc_tools(sess, (const uint8_t*)specs, strlen(specs), &err) != NANOCELL_OK) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_replace_ptc_tools", err);
    }
    nanocell_buffer_free(err);
    if (nanocell_session_replace_staged_tools(sess, NULL, 0, &err) != NANOCELL_OK) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_replace_staged_tools", err);
    }
    nanocell_buffer_free(err);
    if (nanocell_session_set_ptc_handler_ex(sess, smoke_ptc_cb_ex, NULL) != NANOCELL_OK) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_set_ptc_handler_ex", err);
    }
    if (nanocell_session_abort_all(sess) != NANOCELL_OK) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_abort_all", err);
    }

    const char* lang = "py";
    NanocellBuffer stubs = nanocell_session_generate_stubs(sess, (const uint8_t*)lang, strlen(lang), &err);
    if (err.ptr != NULL || !buf_contains(stubs, "async def ping_host")) {
        nanocell_buffer_free(stubs);
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_generate_stubs", err);
    }
    nanocell_buffer_free(stubs);
    nanocell_buffer_free(err);

    const char* net_policy = "{\"allowNetwork\":false}";
    if (nanocell_session_set_network_policy(sess, (const uint8_t*)net_policy, strlen(net_policy), &err) != NANOCELL_OK) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_set_network_policy", err);
    }
    nanocell_buffer_free(err);

    /* L1 TypeScript + PTC smoke test */
    const char* ts_req =
        "{\"code\":\"const txt: string = fs.readFile('/work/input.txt').trim(); const r = await ptc.ping_host({}); return txt.length + r.data.answer;\",\"tier\":\"ts\"}";
    NanocellBuffer ts_res = nanocell_session_exec(
        rt,
        sess,
        (const uint8_t*)ts_req,
        strlen(ts_req),
        NULL,
        0,
        NULL,
        &err
    );
    if (err.ptr != NULL || !buf_contains(ts_res, "\"exitCode\":0") || !buf_contains(ts_res, "\"valueJson\":\"60\"")) {
        fprintf(stderr, "[c_smoke] unexpected TS result: ");
        print_buf_snippet(stderr, ts_res);
        fprintf(stderr, "\n");
        nanocell_buffer_free(ts_res);
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_exec(ts)", err);
    }
    nanocell_buffer_free(ts_res);
    nanocell_buffer_free(err);

    /* L1 Python smoke test */
    const char* py_req = "{\"code\":\"print(6 * 7)\",\"tier\":\"py\"}";
    NanocellBuffer py_res = nanocell_session_exec(
        rt,
        sess,
        (const uint8_t*)py_req,
        strlen(py_req),
        NULL,
        0,
        NULL,
        &err
    );
    if (err.ptr != NULL || !buf_contains(py_res, "\"exitCode\":0") || !buf_contains(py_res, "42")) {
        fprintf(stderr, "[c_smoke] unexpected Python result: ");
        print_buf_snippet(stderr, py_res);
        fprintf(stderr, "\n");
        nanocell_buffer_free(py_res);
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_exec(py)", err);
    }
    nanocell_buffer_free(py_res);
    nanocell_buffer_free(err);

    /* L2 Bash + WASI 0.3 toolbox smoke test (including POSIX 127 on unknown cmd) */
    if (wasm_dir != NULL) {
        const char* bash_req =
            "{\"code\":\"cat /work/input.txt | tr 'a-z' 'A-Z'; no_such_cmd_xyz 2>/dev/null; echo EXIT:$?\",\"tier\":\"bash\"}";
        NanocellBuffer bash_res = nanocell_session_exec(
            rt,
            sess,
            (const uint8_t*)bash_req,
            strlen(bash_req),
            NULL,
            0,
            NULL,
            &err
        );
        if (err.ptr != NULL || !buf_contains(bash_res, "\"exitCode\":0") ||
            !buf_contains(bash_res, "HELLO NANOCELL FFI") ||
            !buf_contains(bash_res, "EXIT:127")) {
            fprintf(stderr, "[c_smoke] unexpected Bash result: ");
            print_buf_snippet(stderr, bash_res);
            fprintf(stderr, "\n");
            nanocell_buffer_free(bash_res);
            nanocell_session_destroy(sess);
            nanocell_runtime_destroy(rt);
            fail_with_buf("nanocell_session_exec(bash)", err);
        }
        nanocell_buffer_free(bash_res);
        nanocell_buffer_free(err);
    }

    NanocellAbortHandle* abort_h = nanocell_abort_create(rt);
    if (abort_h == NULL) {
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_abort_create", err);
    }
    nanocell_abort_trigger(abort_h);
    nanocell_abort_destroy(abort_h);

    nanocell_session_destroy(sess);
    nanocell_runtime_destroy(rt);
    printf("[c_smoke] OK (abi=%u, l1=ts+py+ptc, l2=%s)\n", abi, wasm_dir != NULL ? "bash+toolbox" : "skipped");
    return 0;
}
