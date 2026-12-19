#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nanocell_ffi.h"

static void fail_with_buf(const char* stage, NanocellBuffer err) {
    if (err.ptr != NULL && err.len > 0) {
        fprintf(stderr, "[c_smoke] %s failed: %.*s\n", stage, (int)err.len, (const char*)err.ptr);
    } else {
        fprintf(stderr, "[c_smoke] %s failed\n", stage);
    }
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

int main(int argc, char** argv) {
    const char* wasm_dir = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : NULL;
    const char* aot_cache_dir = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : NULL;

    uint32_t abi = nanocell_ffi_abi_version();
    if (abi != 1) {
        fprintf(stderr, "[c_smoke] unexpected ABI version: %u\n", abi);
        return 1;
    }

    NanocellBuffer caps = nanocell_ffi_capabilities_json();
    if (!buf_contains(caps, "\"abiVersion\":1")) {
        fprintf(stderr, "[c_smoke] capabilities JSON missing abiVersion: %.*s\n", (int)caps.len, (const char*)caps.ptr);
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
            true,
            &err
        ) != 0) {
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
    if (err.ptr != NULL || read_back.len != strlen(content) || memcmp(read_back.ptr, content, read_back.len) != 0) {
        nanocell_buffer_free(read_back);
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_vfs_read", err);
    }
    nanocell_buffer_free(read_back);
    nanocell_buffer_free(err);

    /* L1 TypeScript smoke test */
    const char* ts_req =
        "{\"code\":\"const txt: string = fs.readFile('/work/input.txt').trim(); return txt.length;\",\"tier\":\"ts\"}";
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
    if (err.ptr != NULL || !buf_contains(ts_res, "\"exitCode\":0") || !buf_contains(ts_res, "\"valueJson\":\"18\"")) {
        fprintf(stderr, "[c_smoke] unexpected TS result: %.*s\n", (int)ts_res.len, (const char*)ts_res.ptr);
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
        fprintf(stderr, "[c_smoke] unexpected Python result: %.*s\n", (int)py_res.len, (const char*)py_res.ptr);
        nanocell_buffer_free(py_res);
        nanocell_session_destroy(sess);
        nanocell_runtime_destroy(rt);
        fail_with_buf("nanocell_session_exec(py)", err);
    }
    nanocell_buffer_free(py_res);
    nanocell_buffer_free(err);

    /* L2 Bash + WASI 0.3 toolbox smoke test when wasmDir is provided */
    if (wasm_dir != NULL) {
        const char* bash_req =
            "{\"code\":\"cat /work/input.txt | tr 'a-z' 'A-Z'\",\"tier\":\"bash\"}";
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
        if (err.ptr != NULL || !buf_contains(bash_res, "\"exitCode\":0") || !buf_contains(bash_res, "HELLO NANOCELL FFI")) {
            fprintf(stderr, "[c_smoke] unexpected Bash result: %.*s\n", (int)bash_res.len, (const char*)bash_res.ptr);
            nanocell_buffer_free(bash_res);
            nanocell_session_destroy(sess);
            nanocell_runtime_destroy(rt);
            fail_with_buf("nanocell_session_exec(bash)", err);
        }
        nanocell_buffer_free(bash_res);
        nanocell_buffer_free(err);
    }

    nanocell_session_destroy(sess);
    nanocell_runtime_destroy(rt);
    printf("[c_smoke] OK (abi=%u, l1=ts+py, l2=%s)\n", abi, wasm_dir != NULL ? "bash+toolbox" : "skipped");
    return 0;
}
