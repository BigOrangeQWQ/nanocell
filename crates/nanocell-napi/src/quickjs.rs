use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::ThreadsafeFunctionCallMode;
use napi_derive::napi;
use nanocell_engine::{HostCommandHandler, HostCommandRequest, HostCommandResponse};
use nanocell_vfs::{FileType, VfsError, VfsStat};
use rquickjs::context::EvalOptions;
use rquickjs::function::{Opt, Rest};
use rquickjs::promise::PromiseState;
use rquickjs::{
    ArrayBuffer, Context, Ctx, Error as QjsError, Function, Object, Promise, Runtime, Type,
    TypedArray, Value,
};

use crate::engine::{
    JsChunkTsfn, JsHostCmdTsfn, make_batched_chunk_callback, make_host_handler,
};
use crate::l1_common::{
    JsL1VfsTsfn, L1OutputCapture, L1VfsBackend, NativeL1AbortHandle,
};
use crate::vfs::NativeVfs;

const DEFAULT_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_STACK_BYTES: usize = 512 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;

#[napi(object, object_to_js = false)]
pub struct JsQuickJsExecOptions {
    pub language: Option<String>,
    pub cwd: Option<String>,
    pub filename: Option<String>,
    pub env: Option<HashMap<String, String>>,
    pub stdin: Option<String>,
    pub argv: Option<Vec<String>>,
    pub tool_names: Option<Vec<String>>,
    pub timeout_ms: Option<u32>,
    pub memory_limit_bytes: Option<u32>,
    pub max_stack_size_bytes: Option<u32>,
    pub max_output_bytes: Option<u32>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stdout_chunk: Option<JsChunkTsfn>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stderr_chunk: Option<JsChunkTsfn>,
    #[napi(
        ts_type = "(req: JsHostCommandRequest) => Promise<JsHostCommandResponse | null | undefined>"
    )]
    pub host_handler: Option<JsHostCmdTsfn>,
    #[napi(ts_type = "(req: JsL1VfsRequest) => JsL1VfsResponse")]
    pub vfs_bridge: Option<JsL1VfsTsfn>,
}

#[napi(object)]
pub struct JsQuickJsExecResult {
    pub exit_code: i32,
    pub value_json: Option<String>,
    pub error: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub aborted: bool,
    pub duration_ms: f64,
}

fn format_console_arg<'js>(ctx: &Ctx<'js>, val: &Value<'js>) -> String {
    match val.type_of() {
        Type::String => val
            .as_string()
            .and_then(|s| s.to_string().ok())
            .unwrap_or_default(),
        Type::Undefined => "undefined".to_string(),
        Type::Null => "null".to_string(),
        Type::Bool => val.as_bool().unwrap_or(false).to_string(),
        Type::Int => val.as_int().unwrap_or(0).to_string(),
        Type::Float => {
            let f = val.as_float().unwrap_or(0.0);
            if f.is_nan() {
                "NaN".to_string()
            } else if f.is_infinite() {
                if f.is_sign_positive() {
                    "Infinity".to_string()
                } else {
                    "-Infinity".to_string()
                }
            } else {
                f.to_string()
            }
        }
        _ => ctx
            .json_stringify(val.clone())
            .ok()
            .flatten()
            .and_then(|s| s.to_string().ok())
            .unwrap_or_else(|| "[object Object]".to_string()),
    }
}

fn extract_bytes_arg<'js>(val: &Value<'js>) -> std::result::Result<Vec<u8>, String> {
    if let Some(s) = val.as_string() {
        return s
            .to_string()
            .map(String::into_bytes)
            .map_err(|e| e.to_string());
    }
    if let Some(obj) = val.as_object() {
        if let Ok(ta) = TypedArray::<u8>::from_object(obj.clone()) {
            // SAFETY: QuickJS runs single-threaded on this blocking worker and no JS runs
            // while copying the slice into an owned `Vec<u8>`.
            if let Some(bytes) = unsafe { ta.as_bytes() } {
                return Ok(bytes.to_vec());
            }
        }
        if let Some(ab) = ArrayBuffer::from_object(obj.clone()) {
            // SAFETY: Same single-threaded guarantee as above.
            if let Some(bytes) = unsafe { ab.as_bytes() } {
                return Ok(bytes.to_vec());
            }
        }
        if let Some(arr) = val.as_array() {
            let mut out = Vec::with_capacity(arr.len());
            for i in 0..arr.len() {
                let n: i32 = arr.get(i).unwrap_or(0);
                out.push((n & 0xff) as u8);
            }
            return Ok(out);
        }
    }
    Err("Expected string, ArrayBuffer, Uint8Array, or byte array".to_string())
}

fn throw_vfs_error<'js>(ctx: &Ctx<'js>, err: VfsError) -> QjsError {
    let msg = err.message.clone();
    let code = err.code.as_str();
    let err_ctor: rquickjs::Result<Function<'js>> = ctx.globals().get("Error");
    if let Ok(ctor) = err_ctor {
        if let Ok(err_obj) = ctor.call::<_, Object<'js>>((msg.clone(),)) {
            let _ = err_obj.set("code", code);
            return ctx.throw(err_obj.into_value());
        }
    }
    ctx.throw(Value::from_string(
        rquickjs::String::from_str(ctx.clone(), &msg).unwrap(),
    ))
}

fn throw_type_error<'js>(ctx: &Ctx<'js>, msg: &str) -> QjsError {
    if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("TypeError") {
        if let Ok(err_obj) = ctor.call::<_, Object<'js>>((msg,)) {
            return ctx.throw(err_obj.into_value());
        }
    }
    ctx.throw(Value::from_string(
        rquickjs::String::from_str(ctx.clone(), msg).unwrap(),
    ))
}

fn vfs_stat_to_json(st: &VfsStat) -> serde_json::Value {
    let node_type = match st.file_type {
        FileType::File => "file",
        FileType::Dir => "dir",
        FileType::Symlink => "symlink",
    };
    serde_json::json!({
        "ino": st.ino,
        "type": node_type,
        "mode": st.mode,
        "size": st.size,
        "uid": st.uid,
        "gid": st.gid,
        "nlink": st.nlink,
        "atimeMs": st.atime_ms,
        "mtimeMs": st.mtime_ms,
        "ctimeMs": st.ctime_ms,
        "rev": st.rev,
    })
}

fn format_caught_error<'js>(ctx: &Ctx<'js>) -> String {
    let caught = ctx.catch();
    if let Some(s) = caught.as_string() {
        if let Ok(text) = s.to_string() {
            return text;
        }
    }
    if let Some(exc) = caught.as_exception() {
        let name = exc
            .as_object()
            .get::<_, Option<String>>("name")
            .ok()
            .flatten()
            .unwrap_or_default();
        let message = exc.message().unwrap_or_default();
        if !name.is_empty() && !message.is_empty() {
            return format!("{name}: {message}");
        }
        if !message.is_empty() {
            return message;
        }
        if !name.is_empty() {
            return name;
        }
    }
    if let Some(obj) = caught.as_object() {
        let name = obj
            .get::<_, Option<String>>("name")
            .ok()
            .flatten()
            .unwrap_or_default();
        let message = obj
            .get::<_, Option<String>>("message")
            .ok()
            .flatten()
            .unwrap_or_default();
        if !name.is_empty() && !message.is_empty() {
            return format!("{name}: {message}");
        }
        if !message.is_empty() {
            return message;
        }
        if !name.is_empty() {
            return name;
        }
    }
    ctx.json_stringify(caught)
        .ok()
        .flatten()
        .and_then(|s| s.to_string().ok())
        .unwrap_or_else(|| "JavaScript execution error".to_string())
}

fn value_to_json_opt<'js>(ctx: &Ctx<'js>, val: Value<'js>) -> Option<String> {
    if val.is_undefined() {
        return None;
    }
    ctx.json_stringify(val)
        .ok()
        .flatten()
        .and_then(|s| s.to_string().ok())
}

struct ToolCallReply {
    call_id: u32,
    command: String,
    response: Option<HostCommandResponse>,
}

fn strip_typescript_types_oxc(
    wrapped_source: &str,
    filename: &str,
) -> std::result::Result<String, String> {
    let allocator = oxc_allocator::Allocator::default();
    let source_type = oxc_span::SourceType::ts().with_script(true);
    let parsed = oxc_parser::Parser::new(&allocator, wrapped_source, source_type).parse();
    if !parsed.diagnostics.is_empty() {
        let msg = parsed
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(msg);
    }
    let mut program = parsed.program;
    let semantic_ret = oxc_semantic::SemanticBuilder::new().build(&program);
    let scoping = semantic_ret.semantic.into_scoping();
    let transform_opts = oxc_transformer::TransformOptions::default();
    let tx_ret = oxc_transformer::Transformer::new(
        &allocator,
        std::path::Path::new(filename),
        &transform_opts,
    )
    .build_with_scoping(scoping, &mut program);
    if !tx_ret.diagnostics.is_empty() {
        let msg = tx_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(msg);
    }
    Ok(oxc_codegen::Codegen::new().build(&program).code)
}

struct QuickJsRunParams {
    code: String,
    cwd: String,
    filename: String,
    env_map: BTreeMap<String, String>,
    stdin_text: String,
    argv: Vec<String>,
    tool_names: Vec<String>,
    vfs_backend: L1VfsBackend,
    host_handler: Option<HostCommandHandler>,
    tokio_handle: tokio::runtime::Handle,
    stdout_cap: Arc<Mutex<L1OutputCapture>>,
    stderr_cap: Arc<Mutex<L1OutputCapture>>,
    abort_flag: Arc<AtomicBool>,
    aborted_flag_hit: Arc<AtomicBool>,
    timed_out_flag: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

enum QuickJsPhase1 {
    Done(i32, Option<String>, Option<String>),
    InspectPromise,
}

fn run_quickjs_in_ctx<'js>(
    ctx: Ctx<'js>,
    params: QuickJsRunParams,
) -> QuickJsPhase1 {
    let QuickJsRunParams {
        code,
        cwd,
        filename,
        env_map,
        stdin_text,
        argv,
        tool_names,
        vfs_backend,
        host_handler,
        tokio_handle,
        stdout_cap,
        stderr_cap,
        abort_flag,
        aborted_flag_hit,
        timed_out_flag,
        deadline,
    } = params;

    let globals = ctx.globals();

    // 1. Bind `console`
    let console_obj = match Object::new(ctx.clone()) {
        Ok(o) => o,
        Err(_) => {
            return QuickJsPhase1::Done(1, None, Some("Failed to initialize console".to_string()));
        }
    };
    for (method, cap_arc) in [
        ("log", Arc::clone(&stdout_cap)),
        ("info", Arc::clone(&stdout_cap)),
        ("debug", Arc::clone(&stdout_cap)),
        ("warn", Arc::clone(&stderr_cap)),
        ("error", Arc::clone(&stderr_cap)),
    ] {
        let f = Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<Value<'js>>| {
            let mut line = String::new();
            for (i, arg) in args.0.iter().enumerate() {
                if i > 0 {
                    line.push(' ');
                }
                line.push_str(&format_console_arg(&ctx, arg));
            }
            line.push('\n');
            cap_arc.lock().unwrap().push(line.as_bytes());
        });
        if let Ok(f) = f {
            let _ = console_obj.set(method, f);
        }
    }
    let _ = globals.set("console", console_obj);

    // 2. Bind `fs` -> L1VfsBackend
    let fs_obj = match Object::new(ctx.clone()) {
        Ok(o) => o,
        Err(_) => return QuickJsPhase1::Done(1, None, Some("Failed to initialize fs".to_string())),
    };

    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<String> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                vfs.read_text_file(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("readFile", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<ArrayBuffer<'js>> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                let bytes = vfs.read_file(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                ArrayBuffer::new(ctx, bytes)
            },
        ) {
            let _ = fs_obj.set("readBytes", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, data: Value<'js>| -> rquickjs::Result<()> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                let bytes = extract_bytes_arg(&data).map_err(|m| throw_type_error(&ctx, &m))?;
                vfs.write_file(&full, &bytes)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("writeFile", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, data: Value<'js>| -> rquickjs::Result<()> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                let bytes = extract_bytes_arg(&data).map_err(|m| throw_type_error(&ctx, &m))?;
                vfs.append_file(&full, &bytes)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("appendFile", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<bool> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                vfs.exists(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("exists", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                let st = vfs.stat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                ctx.json_parse(vfs_stat_to_json(&st).to_string())
            },
        ) {
            let _ = fs_obj.set("stat", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                let st = vfs.lstat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                ctx.json_parse(vfs_stat_to_json(&st).to_string())
            },
        ) {
            let _ = fs_obj.set("lstat", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: Opt<String>| -> rquickjs::Result<Value<'js>> {
                let full = L1VfsBackend::resolve_path(&cwd, p.0.as_deref().unwrap_or("."));
                let entries = vfs.readdir(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                let names: Vec<String> = entries.into_iter().map(|e| e.name).collect();
                ctx.json_parse(serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_string()))
            },
        ) {
            let _ = fs_obj.set("readdir", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: Opt<String>| -> rquickjs::Result<Value<'js>> {
                let full = L1VfsBackend::resolve_path(&cwd, p.0.as_deref().unwrap_or("."));
                let entries = vfs.readdir(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                let arr: Vec<serde_json::Value> = entries
                    .into_iter()
                    .map(|e| {
                        let t = match e.file_type {
                            FileType::File => "file",
                            FileType::Dir => "dir",
                            FileType::Symlink => "symlink",
                        };
                        serde_json::json!({ "name": e.name, "type": t, "ino": e.ino })
                    })
                    .collect();
                ctx.json_parse(serde_json::to_string(&arr).unwrap_or_else(|_| "[]".to_string()))
            },
        ) {
            let _ = fs_obj.set("readdirEntries", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, opts: Opt<Object<'js>>| -> rquickjs::Result<()> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                let recursive = opts
                    .0
                    .and_then(|o| o.get::<_, Option<bool>>("recursive").ok().flatten())
                    .unwrap_or(false);
                vfs.mkdir(&full, recursive)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("mkdir", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, opts: Opt<Object<'js>>| -> rquickjs::Result<()> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                let (recursive, force) = match opts.0 {
                    Some(o) => (
                        o.get::<_, Option<bool>>("recursive").ok().flatten().unwrap_or(false),
                        o.get::<_, Option<bool>>("force").ok().flatten().unwrap_or(false),
                    ),
                    None => (false, false),
                };
                vfs.rm(&full, recursive, force)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("rm", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, from: String, to: String| -> rquickjs::Result<()> {
                let f1 = L1VfsBackend::resolve_path(&cwd, &from);
                let f2 = L1VfsBackend::resolve_path(&cwd, &to);
                vfs.rename(&f1, &f2).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("rename", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, target: String, link_path: String| -> rquickjs::Result<()> {
                let lp = L1VfsBackend::resolve_path(&cwd, &link_path);
                vfs.symlink(&target, &lp)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("symlink", f);
        }
    }
    {
        let vfs = vfs_backend.clone();
        let cwd = cwd.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<String> {
                let full = L1VfsBackend::resolve_path(&cwd, &p);
                vfs.readlink(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("readlink", f);
        }
    }
    let _ = globals.set("fs", fs_obj);

    // 3. Bind `tools` -> HostCommandHandler via Promise + mpsc
    let (tool_tx, tool_rx) = mpsc::channel::<ToolCallReply>();
    let pending_promises: Rc<RefCell<HashMap<u32, (Function<'js>, Function<'js>)>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let next_call_id = Rc::new(RefCell::new(1u32));

    let tools_obj = match Object::new(ctx.clone()) {
        Ok(o) => o,
        Err(_) => {
            return QuickJsPhase1::Done(1, None, Some("Failed to initialize tools".to_string()));
        }
    };
    {
        let names_json = serde_json::to_string(&tool_names).unwrap_or_else(|_| "[]".to_string());
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>| -> rquickjs::Result<Value<'js>> {
                ctx.json_parse(names_json.as_str())
            },
        ) {
            let _ = tools_obj.set("list", f);
        }
    }
    {
        let pending_map = Rc::clone(&pending_promises);
        let id_gen = Rc::clone(&next_call_id);
        let tx = tool_tx.clone();
        let handler = host_handler.clone();
        let cwd_for_tools = cwd.clone();
        let env_for_tools = env_map.clone();
        let handle = tokio_handle.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>,
                  command: String,
                  args_val: Opt<Value<'js>>,
                  stdin_val: Opt<Value<'js>>|
                  -> rquickjs::Result<Promise<'js>> {
                let args: Vec<String> = match args_val.0 {
                    Some(v) if !v.is_undefined() && !v.is_null() => {
                        if let Some(arr) = v.as_array() {
                            (0..arr.len())
                                .map(|i| {
                                    arr.get::<Value<'js>>(i)
                                        .map(|el| format_console_arg(&ctx, &el))
                                        .unwrap_or_default()
                                })
                                .collect()
                        } else {
                            Vec::new()
                        }
                    }
                    _ => Vec::new(),
                };
                let stdin_bytes = match stdin_val.0 {
                    Some(v) if !v.is_undefined() && !v.is_null() => {
                        extract_bytes_arg(&v).map_err(|m| throw_type_error(&ctx, &m))?
                    }
                    _ => Vec::new(),
                };

                let (promise, resolve, reject) = ctx.promise()?;
                let mut id_ref = id_gen.borrow_mut();
                let call_id = *id_ref;
                *id_ref = id_ref.wrapping_add(1);
                drop(id_ref);

                pending_map.borrow_mut().insert(call_id, (resolve, reject));

                let tx_clone = tx.clone();
                let cmd_name = command.clone();
                let req = HostCommandRequest {
                    command,
                    args,
                    env: env_for_tools
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                    cwd: cwd_for_tools.clone(),
                    stdin: stdin_bytes,
                };
                let h_opt = handler.clone();
                handle.spawn(async move {
                    let response = match h_opt {
                        Some(h) => h(req).await,
                        None => None,
                    };
                    let _ = tx_clone.send(ToolCallReply {
                        call_id,
                        command: cmd_name,
                        response,
                    });
                });

                Ok(promise)
            },
        ) {
            let _ = tools_obj.set("call", f);
        }
    }
    let _ = globals.set("tools", tools_obj);

    // 4. Bind `env`, `cwd`, `argv`, `stdin`
    let mut full_env = BTreeMap::new();
    full_env.insert("HOME".to_string(), "/".to_string());
    full_env.insert("PWD".to_string(), cwd.clone());
    for (k, v) in &env_map {
        full_env.insert(k.clone(), v.clone());
    }
    if let Ok(env_val) =
        ctx.json_parse(serde_json::to_string(&full_env).unwrap_or_else(|_| "{}".to_string()))
    {
        let _ = globals.set("env", env_val);
    }
    let _ = globals.set("cwd", cwd.as_str());
    if let Ok(argv_val) =
        ctx.json_parse(serde_json::to_string(&argv).unwrap_or_else(|_| "[]".to_string()))
    {
        let _ = globals.set("argv", argv_val);
    }
    let _ = globals.set("stdin", stdin_text.as_str());

    // 5. Evaluate wrapped async IIFE
    let mut eval_opts = EvalOptions::default();
    eval_opts.global = true;
    eval_opts.filename = Some(filename.clone());

    let top_val: Value<'js> = match ctx.eval_with_options(code.as_bytes().to_vec(), eval_opts) {
        Ok(v) => v,
        Err(_) => {
            if abort_flag.load(Ordering::Relaxed) {
                aborted_flag_hit.store(true, Ordering::Relaxed);
                return QuickJsPhase1::Done(1, None, None);
            }
            if timed_out_flag.load(Ordering::Relaxed) {
                return QuickJsPhase1::Done(1, None, None);
            }
            let msg = format_caught_error(&ctx);
            stderr_cap.lock().unwrap().push(format!("{msg}\n").as_bytes());
            return QuickJsPhase1::Done(1, None, Some(msg));
        }
    };

    let Some(top_promise) = top_val.into_promise() else {
        return QuickJsPhase1::Done(0, None, None);
    };
    let _ = globals.set("__nanocell_top__", top_promise.clone());

    // 6. Drive QuickJS microtasks interleaved with async host `tools.call` replies
    let settle_reply = |ctx: &Ctx<'js>, reply: ToolCallReply| {
        let entry = pending_promises.borrow_mut().remove(&reply.call_id);
        let Some((resolve, reject)) = entry else {
            return;
        };
        match reply.response {
            None => {
                let msg = format!("Tool not found: {}", reply.command);
                if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("Error") {
                    if let Ok(err_obj) = ctor.call::<_, Value<'js>>((msg.as_str(),)) {
                        let _ = reject.call::<_, ()>((err_obj,));
                        return;
                    }
                }
                let _ = reject.call::<_, ()>((msg,));
            }
            Some(resp) => {
                let payload = serde_json::json!({
                    "exitCode": resp.exit_code,
                    "stdout": String::from_utf8_lossy(&resp.stdout),
                    "stderr": String::from_utf8_lossy(&resp.stderr),
                });
                match ctx.json_parse(payload.to_string()) {
                    Ok(val) => {
                        let _ = resolve.call::<_, ()>((val,));
                    }
                    Err(_) => {
                        let _ = reject.call::<_, ()>(("Failed to serialize tool response",));
                    }
                }
            }
        }
    };

    loop {
        if let Err(job_err) = ctx.drain_jobs() {
            let _ = job_err.into_value(&ctx);
        }

        if abort_flag.load(Ordering::Relaxed) {
            aborted_flag_hit.store(true, Ordering::Relaxed);
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                timed_out_flag.store(true, Ordering::Relaxed);
            }
        }

        if aborted_flag_hit.load(Ordering::Relaxed) || timed_out_flag.load(Ordering::Relaxed) {
            return QuickJsPhase1::Done(1, None, None);
        }

        if top_promise.state() != PromiseState::Pending {
            break;
        }

        let mut got_any = false;
        while let Ok(reply) = tool_rx.try_recv() {
            settle_reply(&ctx, reply);
            got_any = true;
        }
        if got_any {
            continue;
        }

        if pending_promises.borrow().is_empty() {
            break;
        }

        let wait_dur = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    timed_out_flag.store(true, Ordering::Relaxed);
                    return QuickJsPhase1::Done(1, None, None);
                }
                (dl - now).min(Duration::from_millis(20))
            }
            None => Duration::from_millis(20),
        };

        match tool_rx.recv_timeout(wait_dur) {
            Ok(reply) => settle_reply(&ctx, reply),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if abort_flag.load(Ordering::Relaxed) {
                    aborted_flag_hit.store(true, Ordering::Relaxed);
                    return QuickJsPhase1::Done(1, None, None);
                }
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        timed_out_flag.store(true, Ordering::Relaxed);
                        return QuickJsPhase1::Done(1, None, None);
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    QuickJsPhase1::InspectPromise
}

/// Execute JavaScript code inside native QuickJS-NG (`rquickjs`) on a Tokio blocking worker.
/// Never blocks the Node.js event loop and accesses `NativeVfs` directly in Rust with zero copies.
#[napi]
pub async fn exec_quickjs(
    code: String,
    opts: Option<JsQuickJsExecOptions>,
    native_vfs: Option<&NativeVfs>,
    abort_handle: Option<&NativeL1AbortHandle>,
) -> Result<JsQuickJsExecResult> {
    let start = Instant::now();
    let opts = opts.unwrap_or(JsQuickJsExecOptions {
        language: None,
        cwd: None,
        filename: None,
        env: None,
        stdin: None,
        argv: None,
        tool_names: None,
        timeout_ms: None,
        memory_limit_bytes: None,
        max_stack_size_bytes: None,
        max_output_bytes: None,
        on_stdout_chunk: None,
        on_stderr_chunk: None,
        host_handler: None,
        vfs_bridge: None,
    });

    let language = opts.language.unwrap_or_else(|| "js".to_string());

    let vfs_backend = if let Some(nv) = native_vfs {
        L1VfsBackend::Native(nv.shared())
    } else if let Some(bridge) = opts.vfs_bridge {
        L1VfsBackend::JsBridge(Arc::new(bridge))
    } else {
        return Err(Error::new(
            Status::InvalidArg,
            "execQuickJs requires either a NativeVfs handle or a vfsBridge callback",
        ));
    };

    let cwd = opts.cwd.unwrap_or_else(|| "/".to_string());
    let filename = opts.filename.unwrap_or_else(|| "agent-tool.js".to_string());
    let env_map: BTreeMap<String, String> = opts
        .env
        .unwrap_or_default()
        .into_iter()
        .collect();
    let stdin_text = opts.stdin.unwrap_or_default();
    let argv = opts.argv.unwrap_or_else(|| vec![filename.clone()]);
    let tool_names = opts.tool_names.unwrap_or_default();
    let timeout_ms = opts.timeout_ms.map(u64::from);
    let memory_limit_bytes = opts
        .memory_limit_bytes
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MEMORY_LIMIT_BYTES);
    let max_stack_size_bytes = opts
        .max_stack_size_bytes
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MAX_STACK_BYTES);
    let max_output_bytes = opts
        .max_output_bytes
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);

    let (stdout_cb, stdout_batcher) = make_batched_chunk_callback(opts.on_stdout_chunk);
    let (stderr_cb, stderr_batcher) = make_batched_chunk_callback(opts.on_stderr_chunk);
    let host_handler: Option<HostCommandHandler> = make_host_handler(opts.host_handler);

    let abort_flag = abort_handle
        .map(|h| h.flag())
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));

    let tokio_handle = tokio::runtime::Handle::current();

    let res = tokio::task::spawn_blocking(move || -> Result<JsQuickJsExecResult> {
        let eval_code = if language == "ts" {
            match strip_typescript_types_oxc(&code, &filename) {
                Ok(stripped) => stripped,
                Err(err_msg) => {
                    // If the user wrote ESM `import`/`export` syntax inside the wrapped async IIFE,
                    // fall through to QuickJS so it emits its standard module error (used by L3 fallback).
                    let lower = err_msg.to_ascii_lowercase();
                    if lower.contains("import") || lower.contains("export") {
                        code
                    } else {
                        let stderr_text = format!("{err_msg}\n");
                        if let Some(cb) = &stdout_cb {
                            let _ = cb;
                        }
                        if let Some(cb) = &stderr_cb {
                            cb(stderr_text.as_bytes());
                        }
                        return Ok(JsQuickJsExecResult {
                            exit_code: 1,
                            value_json: None,
                            error: Some(err_msg),
                            stdout: String::new(),
                            stderr: stderr_text,
                            stdout_truncated: false,
                            stderr_truncated: false,
                            timed_out: false,
                            aborted: abort_flag.load(Ordering::Relaxed),
                            duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                        });
                    }
                }
            }
        } else {
            code
        };

        let deadline = timeout_ms
            .filter(|&ms| ms > 0)
            .map(|ms| Instant::now() + Duration::from_millis(ms));
        let timed_out_flag = Arc::new(AtomicBool::new(false));
        let aborted_flag_hit = Arc::new(AtomicBool::new(false));

        let rt = Runtime::new()
            .map_err(|e| Error::new(Status::GenericFailure, format!("QuickJS init failed: {e}")))?;
        rt.set_memory_limit(memory_limit_bytes);
        rt.set_max_stack_size(max_stack_size_bytes);

        {
            let abort_int = Arc::clone(&abort_flag);
            let aborted_hit = Arc::clone(&aborted_flag_hit);
            let timed_hit = Arc::clone(&timed_out_flag);
            rt.set_interrupt_handler(Some(Box::new(move || {
                if abort_int.load(Ordering::Relaxed) {
                    aborted_hit.store(true, Ordering::Relaxed);
                    return true;
                }
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        timed_hit.store(true, Ordering::Relaxed);
                        return true;
                    }
                }
                false
            })));
        }

        let ctx = Context::full(&rt)
            .map_err(|e| Error::new(Status::GenericFailure, format!("QuickJS ctx failed: {e}")))?;

        let stdout_cap = Arc::new(Mutex::new(L1OutputCapture::new(max_output_bytes, stdout_cb)));
        let stderr_cap = Arc::new(Mutex::new(L1OutputCapture::new(max_output_bytes, stderr_cb)));

        let phase1 = ctx.with(|ctx| {
            run_quickjs_in_ctx(
                ctx,
                QuickJsRunParams {
                    code: eval_code,
                    cwd,
                    filename,
                    env_map,
                    stdin_text,
                    argv,
                    tool_names,
                    vfs_backend,
                    host_handler,
                    tokio_handle,
                    stdout_cap: Arc::clone(&stdout_cap),
                    stderr_cap: Arc::clone(&stderr_cap),
                    abort_flag: Arc::clone(&abort_flag),
                    aborted_flag_hit: Arc::clone(&aborted_flag_hit),
                    timed_out_flag: Arc::clone(&timed_out_flag),
                    deadline,
                },
            )
        });

        // Relax memory limit safely outside `ctx.with` before serializing result or OOM error.
        rt.set_memory_limit(usize::MAX);

        let (exit_code, value_json, error_msg) = match phase1 {
            QuickJsPhase1::Done(code, val, err) => (code, val, err),
            QuickJsPhase1::InspectPromise => ctx.with(|ctx| {
                let top_val: rquickjs::Result<Value<'_>> = ctx.globals().get("__nanocell_top__");
                let Some(top_promise) = top_val.ok().and_then(|v| v.into_promise()) else {
                    return (0, None, None);
                };
                match top_promise.result::<Value<'_>>() {
                    Some(Ok(val)) => (0, value_to_json_opt(&ctx, val), None),
                    Some(Err(_)) => {
                        if abort_flag.load(Ordering::Relaxed) {
                            aborted_flag_hit.store(true, Ordering::Relaxed);
                            return (1, None, None);
                        }
                        if timed_out_flag.load(Ordering::Relaxed) {
                            return (1, None, None);
                        }
                        let msg = format_caught_error(&ctx);
                        stderr_cap.lock().unwrap().push(format!("{msg}\n").as_bytes());
                        (1, None, Some(msg))
                    }
                    None => (0, None, None),
                }
            }),
        };

        drop(ctx);
        drop(rt);

        let (stdout, stdout_truncated) = Arc::try_unwrap(stdout_cap)
            .ok()
            .map(|m| m.into_inner().unwrap().into_parts())
            .unwrap_or_default();
        let (stderr, stderr_truncated) = Arc::try_unwrap(stderr_cap)
            .ok()
            .map(|m| m.into_inner().unwrap().into_parts())
            .unwrap_or_default();

        Ok(JsQuickJsExecResult {
            exit_code,
            value_json,
            error: error_msg,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            timed_out: timed_out_flag.load(Ordering::Relaxed),
            aborted: aborted_flag_hit.load(Ordering::Relaxed) || abort_flag.load(Ordering::Relaxed),
            duration_ms: start.elapsed().as_secs_f64() * 1000.0,
        })
    })
    .await
    .map_err(|e| Error::new(Status::GenericFailure, format!("QuickJS worker panicked: {e}")))??;

    // Flush any remaining micro-batched streaming chunks before resolving the JS Promise
    for batcher_opt in [stdout_batcher, stderr_batcher] {
        if let Some(b) = batcher_opt {
            if let Some((tsfn, data)) = b.lock().unwrap().take_flush() {
                let _ = tsfn.call(Buffer::from(data), ThreadsafeFunctionCallMode::Blocking);
            }
        }
    }

    Ok(res)
}
