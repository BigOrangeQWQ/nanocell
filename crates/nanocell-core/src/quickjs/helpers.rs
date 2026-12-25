use std::sync::{Arc, Mutex};

use nanocell_vfs::{FileType, VfsError, VfsStat};
use rquickjs::{ArrayBuffer, Ctx, Error as QjsError, Function, Object, Type, TypedArray, Value};

use crate::in_process::ScriptOutputCapture;

pub(super) fn format_console_arg<'js>(ctx: &Ctx<'js>, val: &Value<'js>) -> String {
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
        _ => match ctx.json_stringify(val.clone()) {
            Ok(Some(s)) => s.to_string().unwrap_or_else(|_| "[object Object]".to_string()),
            Ok(None) => "[object Object]".to_string(),
            Err(_) => {
                let _ = ctx.catch();
                "[object Object]".to_string()
            }
        },
    }
}

pub(super) fn extract_bytes_arg<'js>(val: &Value<'js>, max_bytes: usize) -> Result<Vec<u8>, String> {
    if let Some(s) = val.as_string() {
        let bytes = s
            .to_string()
            .map(String::into_bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > max_bytes {
            return Err(format!(
                "Byte payload length ({}) exceeds limit ({max_bytes} bytes)",
                bytes.len()
            ));
        }
        return Ok(bytes);
    }
    if let Some(obj) = val.as_object() {
        if let Ok(ta) = TypedArray::<u8>::from_object(obj.clone()) {
            // SAFETY: QuickJS runs single-threaded on this blocking worker and no JS runs
            // while copying the slice into an owned `Vec<u8>`.
            if let Some(bytes) = unsafe { ta.as_bytes() } {
                if bytes.len() > max_bytes {
                    return Err(format!(
                        "Byte payload length ({}) exceeds limit ({max_bytes} bytes)",
                        bytes.len()
                    ));
                }
                return Ok(bytes.to_vec());
            }
        }
        if let Some(ab) = ArrayBuffer::from_object(obj.clone()) {
            // SAFETY: Same single-threaded guarantee as above.
            if let Some(bytes) = unsafe { ab.as_bytes() } {
                if bytes.len() > max_bytes {
                    return Err(format!(
                        "Byte payload length ({}) exceeds limit ({max_bytes} bytes)",
                        bytes.len()
                    ));
                }
                return Ok(bytes.to_vec());
            }
        }
        if let Some(arr) = val.as_array() {
            let len = arr.len();
            if len > max_bytes {
                return Err(format!(
                    "Byte array length ({len}) exceeds limit ({max_bytes} bytes)"
                ));
            }
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                let n: i32 = arr.get(i).unwrap_or(0);
                out.push((n & 0xff) as u8);
            }
            return Ok(out);
        }
    }
    Err("Expected string, ArrayBuffer, Uint8Array, or byte array".to_string())
}

pub(super) fn throw_vfs_error<'js>(ctx: &Ctx<'js>, err: VfsError) -> QjsError {
    let msg = err.message.clone();
    let code = err.code.as_str();
    if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("Error")
        && let Ok(err_obj) = ctor.call::<_, Object<'js>>((msg.clone(),))
    {
        let _ = err_obj.set("code", code);
        return ctx.throw(err_obj.into_value());
    }
    if let Ok(s) = rquickjs::String::from_str(ctx.clone(), &msg) {
        return ctx.throw(Value::from_string(s));
    }
    QjsError::Unknown
}

pub(super) fn throw_module_not_found<'js>(ctx: &Ctx<'js>, spec: &str) -> QjsError {
    let msg = format!("Cannot find module '{spec}'");
    if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("Error")
        && let Ok(err_obj) = ctor.call::<_, Object<'js>>((msg.clone(),))
    {
        let _ = err_obj.set("code", "MODULE_NOT_FOUND");
        return ctx.throw(err_obj.into_value());
    }
    if let Ok(s) = rquickjs::String::from_str(ctx.clone(), &msg) {
        return ctx.throw(Value::from_string(s));
    }
    QjsError::Unknown
}

pub(super) fn throw_type_error<'js>(ctx: &Ctx<'js>, msg: &str) -> QjsError {
    if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("TypeError")
        && let Ok(err_obj) = ctor.call::<_, Object<'js>>((msg,))
    {
        return ctx.throw(err_obj.into_value());
    }
    if let Ok(s) = rquickjs::String::from_str(ctx.clone(), msg) {
        return ctx.throw(Value::from_string(s));
    }
    QjsError::Unknown
}

pub(super) fn vfs_stat_to_js_object<'js>(ctx: &Ctx<'js>, st: &VfsStat) -> rquickjs::Result<Value<'js>> {
    let node_type = match st.file_type {
        FileType::File => "file",
        FileType::Dir => "dir",
        FileType::Symlink => "symlink",
    };
    let obj = Object::new(ctx.clone())?;
    obj.set("ino", st.ino)?;
    obj.set("type", node_type)?;
    obj.set("mode", st.mode)?;
    obj.set("size", st.size)?;
    obj.set("uid", st.uid)?;
    obj.set("gid", st.gid)?;
    obj.set("nlink", st.nlink)?;
    obj.set("atimeMs", st.atime_ms)?;
    obj.set("mtimeMs", st.mtime_ms)?;
    obj.set("ctimeMs", st.ctime_ms)?;
    obj.set("rev", st.rev)?;
    Ok(obj.into_value())
}

pub(super) fn format_caught_error<'js>(ctx: &Ctx<'js>) -> String {
    let caught = ctx.catch();
    if let Some(s) = caught.as_string()
        && let Ok(text) = s.to_string()
    {
        return text;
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
    match ctx.json_stringify(caught) {
        Ok(Some(s)) => s
            .to_string()
            .unwrap_or_else(|_| "JavaScript execution error".to_string()),
        Ok(None) => "JavaScript execution error".to_string(),
        Err(_) => {
            let _ = ctx.catch();
            "JavaScript execution error".to_string()
        }
    }
}

pub(super) fn value_to_json_opt<'js>(ctx: &Ctx<'js>, val: Value<'js>) -> Result<Option<String>, String> {
    if val.is_undefined() {
        return Ok(None);
    }
    match ctx.json_stringify(val) {
        Ok(Some(s)) => s.to_string().map(Some).map_err(|e| e.to_string()),
        Ok(None) => Ok(None),
        Err(_) => Err(format_caught_error(ctx)),
    }
}

pub(super) fn make_uint8_array<'js>(ctx: &Ctx<'js>, bytes: Vec<u8>) -> rquickjs::Result<Value<'js>> {
    let ta = TypedArray::<u8>::new(ctx.clone(), bytes)?;
    Ok(ta.into_value())
}

pub(super) fn push_capture(cap: &Arc<Mutex<ScriptOutputCapture>>, bytes: &[u8]) {
    if let Ok(mut guard) = cap.lock() {
        guard.push(bytes);
    }
}

pub(super) fn reject_with_error<'js>(ctx: &Ctx<'js>, reject: &Function<'js>, msg: &str) {
    if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("Error")
        && let Ok(err_obj) = ctor.call::<_, Value<'js>>((msg,))
    {
        let _ = reject.call::<_, ()>((err_obj,));
        return;
    }
    let _ = reject.call::<_, ()>((msg,));
}
