#ifndef NANOCELL_FFI_H
#define NANOCELL_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct NanocellBuffer {
    uint8_t* ptr;
    size_t len;
    size_t cap;
} NanocellBuffer;

typedef struct NanocellRuntimeHandle NanocellRuntimeHandle;
typedef struct NanocellSessionHandle NanocellSessionHandle;
typedef struct NanocellAbortHandle NanocellAbortHandle;

typedef void (*NanocellPtcCallback)(
    void* user_data,
    const uint8_t* meta_json_ptr,
    size_t meta_json_len,
    const uint8_t* binary_ptr,
    size_t binary_len,
    void* reply_sink
);

typedef void (*NanocellStagedCallback)(
    void* user_data,
    const uint8_t* invocation_json_ptr,
    size_t invocation_json_len,
    void* reply_sink
);

uint32_t nanocell_ffi_abi_version(void);
NanocellBuffer nanocell_ffi_capabilities_json(void);
void nanocell_buffer_free(NanocellBuffer buf);

void nanocell_reply_set_json(void* reply_sink, const uint8_t* json_ptr, size_t json_len);
void nanocell_reply_set_text(void* reply_sink, const uint8_t* text_ptr, size_t text_len);
void nanocell_reply_set_binary(
    void* reply_sink,
    const uint8_t* media_type_ptr,
    size_t media_type_len,
    const uint8_t* data_ptr,
    size_t data_len
);
void nanocell_reply_set_error(void* reply_sink, const uint8_t* err_ptr, size_t err_len);

NanocellRuntimeHandle* nanocell_runtime_create(
    const uint8_t* config_json_ptr,
    size_t config_json_len,
    NanocellBuffer* out_error
);
void nanocell_runtime_destroy(NanocellRuntimeHandle* runtime);

NanocellAbortHandle* nanocell_abort_create(const NanocellRuntimeHandle* runtime);
void nanocell_abort_trigger(const NanocellAbortHandle* abort);
void nanocell_abort_destroy(NanocellAbortHandle* abort);

NanocellSessionHandle* nanocell_session_create(
    const NanocellRuntimeHandle* runtime,
    const uint8_t* config_json_ptr,
    size_t config_json_len,
    NanocellBuffer* out_error
);
void nanocell_session_destroy(NanocellSessionHandle* session);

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

int32_t nanocell_session_set_ptc_handler(
    const NanocellSessionHandle* session,
    NanocellPtcCallback callback,
    void* user_data
);

int32_t nanocell_session_register_staged_tools(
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
    bool recursive,
    NanocellBuffer* out_error
);

NanocellBuffer nanocell_session_vfs_read(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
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
    bool recursive,
    NanocellBuffer* out_error
);

int32_t nanocell_session_vfs_rm(
    const NanocellSessionHandle* session,
    const uint8_t* path_ptr,
    size_t path_len,
    bool recursive,
    bool force,
    NanocellBuffer* out_error
);

#ifdef __cplusplus
}
#endif

#endif /* NANOCELL_FFI_H */
