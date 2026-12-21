#ifndef NANOCELL_FFI_H
#define NANOCELL_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NANOCELL_FFI_ABI_VERSION 1u

#define NANOCELL_OK 0
#define NANOCELL_ERR (-1)
#define NANOCELL_ERR_PANIC (-2)

/*
 * Owned byte buffer allocated by nanocell-ffi.
 * Empty buffers have `ptr == NULL, len == 0, cap == 0`.
 * Callers MUST free non-null buffers once via `nanocell_buffer_free`.
 * `out_error` parameters are cleared at entry; callers must free any previous
 * non-null error buffer before reusing the same `NanocellBuffer` variable.
 */
typedef struct NanocellBuffer {
    uint8_t* ptr;
    size_t len;
    size_t cap;
} NanocellBuffer;

typedef struct NanocellRuntimeHandle NanocellRuntimeHandle;
typedef struct NanocellSessionHandle NanocellSessionHandle;
typedef struct NanocellAbortHandle NanocellAbortHandle;
typedef struct NanocellCancelToken NanocellCancelToken;
typedef struct NanocellReplySink NanocellReplySink;

/*
 * Host callbacks run synchronously on a worker thread. `reply_sink`, `cancel_token`,
 * and all input slices are valid ONLY for the duration of the callback invocation.
 * `user_data` must be thread-safe and remain valid until the handler is cleared or
 * the session is destroyed (`set_*_handler(NULL)` and `session_destroy` wait for
 * in-flight callbacks to finish).
 */
typedef void (*NanocellPtcCallback)(
    void* user_data,
    const uint8_t* meta_json_ptr,
    size_t meta_json_len,
    const uint8_t* binary_ptr,
    size_t binary_len,
    NanocellReplySink* reply_sink
);

typedef void (*NanocellPtcCallbackEx)(
    void* user_data,
    const uint8_t* meta_json_ptr,
    size_t meta_json_len,
    const uint8_t* binary_ptr,
    size_t binary_len,
    const NanocellCancelToken* cancel_token,
    NanocellReplySink* reply_sink
);

typedef void (*NanocellStagedCallback)(
    void* user_data,
    const uint8_t* invocation_json_ptr,
    size_t invocation_json_len,
    NanocellReplySink* reply_sink
);

typedef void (*NanocellStagedCallbackEx)(
    void* user_data,
    const uint8_t* invocation_json_ptr,
    size_t invocation_json_len,
    const NanocellCancelToken* cancel_token,
    NanocellReplySink* reply_sink
);

uint32_t nanocell_ffi_abi_version(void);
NanocellBuffer nanocell_ffi_capabilities_json(void);
void nanocell_buffer_free(NanocellBuffer buf);

void nanocell_reply_set_json(NanocellReplySink* reply_sink, const uint8_t* json_ptr, size_t json_len);
void nanocell_reply_set_text(NanocellReplySink* reply_sink, const uint8_t* text_ptr, size_t text_len);
void nanocell_reply_set_binary(
    NanocellReplySink* reply_sink,
    const uint8_t* media_type_ptr,
    size_t media_type_len,
    const uint8_t* data_ptr,
    size_t data_len
);
void nanocell_reply_set_error(NanocellReplySink* reply_sink, const uint8_t* err_ptr, size_t err_len);

NanocellRuntimeHandle* nanocell_runtime_create(
    const uint8_t* config_json_ptr,
    size_t config_json_len,
    NanocellBuffer* out_error
);
void nanocell_runtime_destroy(NanocellRuntimeHandle* runtime);

int32_t nanocell_runtime_register_wasip3_file(
    const NanocellRuntimeHandle* runtime,
    const uint8_t* cmd_name_ptr,
    size_t cmd_name_len,
    const uint8_t* wasm_path_ptr,
    size_t wasm_path_len,
    const uint8_t* opts_json_ptr,
    size_t opts_json_len,
    NanocellBuffer* out_error
);

int32_t nanocell_runtime_register_wasip3_bytes(
    const NanocellRuntimeHandle* runtime,
    const uint8_t* cmd_name_ptr,
    size_t cmd_name_len,
    const uint8_t* wasm_bytes_ptr,
    size_t wasm_bytes_len,
    const uint8_t* opts_json_ptr,
    size_t opts_json_len,
    NanocellBuffer* out_error
);

NanocellAbortHandle* nanocell_abort_create(const NanocellRuntimeHandle* runtime);
void nanocell_abort_trigger(const NanocellAbortHandle* abort);
void nanocell_abort_destroy(NanocellAbortHandle* abort);
uint8_t nanocell_cancel_is_requested(const NanocellCancelToken* token);

NanocellSessionHandle* nanocell_session_create(
    const NanocellRuntimeHandle* runtime,
    const uint8_t* config_json_ptr,
    size_t config_json_len,
    NanocellBuffer* out_error
);
void nanocell_session_destroy(NanocellSessionHandle* session);
int32_t nanocell_session_abort_all(const NanocellSessionHandle* session);

int32_t nanocell_session_set_network_policy(
    const NanocellSessionHandle* session,
    const uint8_t* policy_json_ptr,
    size_t policy_json_len,
    NanocellBuffer* out_error
);

int32_t nanocell_session_register_ptc_tools(
    const NanocellSessionHandle* session,
    const uint8_t* specs_json_ptr,
    size_t specs_json_len,
    NanocellBuffer* out_error
);

int32_t nanocell_session_replace_ptc_tools(
    const NanocellSessionHandle* session,
    const uint8_t* specs_json_ptr,
    size_t specs_json_len,
    NanocellBuffer* out_error
);

int32_t nanocell_session_set_ptc_handler(
    const NanocellSessionHandle* session,
    NanocellPtcCallback callback,
    void* user_data
);

int32_t nanocell_session_set_ptc_handler_ex(
    const NanocellSessionHandle* session,
    NanocellPtcCallbackEx callback,
    void* user_data
);

int32_t nanocell_session_register_staged_tools(
    const NanocellSessionHandle* session,
    const uint8_t* specs_json_ptr,
    size_t specs_json_len,
    NanocellBuffer* out_error
);

int32_t nanocell_session_replace_staged_tools(
    const NanocellSessionHandle* session,
    const uint8_t* specs_json_ptr,
    size_t specs_json_len,
    NanocellBuffer* out_error
);

int32_t nanocell_session_set_staged_handler(
    const NanocellSessionHandle* session,
    NanocellStagedCallback callback,
    void* user_data
);

int32_t nanocell_session_set_staged_handler_ex(
    const NanocellSessionHandle* session,
    NanocellStagedCallbackEx callback,
    void* user_data
);

NanocellBuffer nanocell_session_generate_stubs(
    const NanocellSessionHandle* session,
    const uint8_t* lang_ptr,
    size_t lang_len,
    NanocellBuffer* out_error
);

NanocellBuffer nanocell_session_exec(
    const NanocellRuntimeHandle* runtime,
    const NanocellSessionHandle* session,
    const uint8_t* req_json_ptr,
    size_t req_json_len,
    const uint8_t* stdin_ptr,
    size_t stdin_len,
    const NanocellAbortHandle* abort_handle,
    NanocellBuffer* out_error
);

int32_t nanocell_session_vfs_write(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    const uint8_t* data_ptr,
    size_t data_len,
    uint8_t recursive,
    NanocellBuffer* out_error
);

NanocellBuffer nanocell_session_vfs_read(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    NanocellBuffer* out_error
);

NanocellBuffer nanocell_session_vfs_read_range(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint64_t offset,
    size_t max_len,
    NanocellBuffer* out_error
);

NanocellBuffer nanocell_session_vfs_stat(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    NanocellBuffer* out_error
);

NanocellBuffer nanocell_session_vfs_list_dir(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    NanocellBuffer* out_error
);

int32_t nanocell_session_vfs_mkdir(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint8_t recursive,
    NanocellBuffer* out_error
);

int32_t nanocell_session_vfs_rm(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    uint8_t recursive,
    uint8_t force,
    NanocellBuffer* out_error
);

#ifdef __cplusplus
}
#endif

#endif /* NANOCELL_FFI_H */
