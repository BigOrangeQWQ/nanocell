//! Binary-safe Programmatic Tool Calling (PTC) protocol, stub generators, and L2 Bash bridge.
//!
//! Unlike CLI-oriented `HostCommandBus` (which passes string `args` and lossy-UTF-8 `stdout`),
//! PTC passes structured JSON arguments and optional binary buffers, returning structured JSON,
//! UTF-8 text, or raw binary payloads directly to L1 QuickJS (`Uint8Array`) and L1 Monty (`bytes`).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use nanocell_engine::{HostCommandHandler, HostCommandRequest, HostCommandResponse};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::l1_common::CancelToken;

/// Default maximum concurrent in-flight PTC host tool calls per session.
pub const DEFAULT_MAX_CONCURRENT_PTC: usize = 8;
/// Default maximum `binary_input` payload size (16 MiB) when a tool spec does not override it.
pub const DEFAULT_MAX_PTC_BINARY_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Declarative metadata describing a host tool exposed to PTC sandboxes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtcToolSpec {
    /// Unique tool name (e.g. `fetch_chat_media`, `ffmpeg_transcode`).
    pub name: String,
    /// Human / model readable tool description.
    #[serde(default)]
    pub description: String,
    /// JSON Schema (`type: "object"`) describing tool parameters.
    #[serde(default = "default_object_schema")]
    pub parameters_schema: Value,
    /// Hint indicating whether the tool commonly returns binary bytes instead of JSON/text.
    #[serde(default)]
    pub returns_binary: bool,
    /// Optional per-tool cap on `binary_input` bytes. `None` inherits the session default;
    /// `Some(0)` rejects any non-empty binary input before dispatching to the host callback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_binary_input_bytes: Option<usize>,
}

fn default_object_schema() -> Value {
    serde_json::json!({ "type": "object", "properties": {} })
}

/// Binary-safe return payload from a PTC tool invocation.
#[derive(Debug, Clone)]
pub enum PtcPayload {
    Json(Value),
    Text(String),
    Binary { media_type: String, data: Vec<u8> },
}

/// Request delivered from sandbox code to a registered PTC tool handler.
#[derive(Debug, Clone)]
pub struct PtcToolRequest {
    pub tool: String,
    pub args: Value,
    pub binary_input: Option<Vec<u8>>,
    pub cwd: String,
    pub cancel_token: CancelToken,
}

/// Structured response returned from a host PTC tool back into the sandbox.
#[derive(Debug, Clone)]
pub struct PtcToolResponse {
    pub ok: bool,
    pub payload: PtcPayload,
    pub error: Option<String>,
}

impl PtcToolResponse {
    pub fn ok_json(value: Value) -> Self {
        Self {
            ok: true,
            payload: PtcPayload::Json(value),
            error: None,
        }
    }

    pub fn ok_text(text: impl Into<String>) -> Self {
        Self {
            ok: true,
            payload: PtcPayload::Text(text.into()),
            error: None,
        }
    }

    pub fn ok_binary(media_type: impl Into<String>, data: Vec<u8>) -> Self {
        Self {
            ok: true,
            payload: PtcPayload::Binary {
                media_type: media_type.into(),
                data,
            },
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            ok: false,
            payload: PtcPayload::Text(msg.clone()),
            error: Some(msg),
        }
    }
}

pub type PtcToolFuture = Pin<Box<dyn Future<Output = Option<PtcToolResponse>> + Send>>;
pub type PtcToolHandler = Arc<dyn Fn(PtcToolRequest) -> PtcToolFuture + Send + Sync>;

/// Registry storing PTC tool specifications, dispatch handler, and concurrency limiter.
pub struct PtcRegistry {
    specs: RwLock<Vec<PtcToolSpec>>,
    handler: RwLock<Option<PtcToolHandler>>,
    semaphore: Arc<Semaphore>,
    default_max_binary_input_bytes: usize,
}

impl Default for PtcRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PtcRegistry {
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_MAX_CONCURRENT_PTC,
            DEFAULT_MAX_PTC_BINARY_INPUT_BYTES,
        )
    }

    pub fn with_max_concurrent(max_concurrent: usize) -> Self {
        Self::with_limits(max_concurrent, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES)
    }

    pub fn with_limits(max_concurrent: usize, default_max_binary_input_bytes: usize) -> Self {
        Self {
            specs: RwLock::new(Vec::new()),
            handler: RwLock::new(None),
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            default_max_binary_input_bytes,
        }
    }

    /// Replace or append tool specifications (deduplicating by tool name).
    pub fn upsert_specs(&self, new_specs: Vec<PtcToolSpec>) {
        if let Ok(mut guard) = self.specs.write() {
            for spec in new_specs {
                if let Some(existing) = guard.iter_mut().find(|s| s.name == spec.name) {
                    *existing = spec;
                } else {
                    guard.push(spec);
                }
            }
        }
    }

    /// Atomically replace the entire registered PTC tool table (pass an empty `Vec` to clear).
    pub fn replace_specs(&self, new_specs: Vec<PtcToolSpec>) {
        let mut deduped: Vec<PtcToolSpec> = Vec::with_capacity(new_specs.len());
        for spec in new_specs {
            if let Some(existing) = deduped.iter_mut().find(|s| s.name == spec.name) {
                *existing = spec;
            } else {
                deduped.push(spec);
            }
        }
        if let Ok(mut guard) = self.specs.write() {
            *guard = deduped;
        }
    }

    pub fn has_tool(&self, name: &str) -> bool {
        self.specs
            .read()
            .map(|g| g.iter().any(|s| s.name == name))
            .unwrap_or(false)
    }

    pub fn list_specs(&self) -> Vec<PtcToolSpec> {
        self.specs
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn set_handler(&self, handler: Option<PtcToolHandler>) {
        if let Ok(mut guard) = self.handler.write() {
            *guard = handler;
        }
    }

    pub fn handler(&self) -> Option<PtcToolHandler> {
        self.handler.read().ok().and_then(|g| g.clone())
    }

    /// Invoke a registered PTC tool under the registry's binary input limit and concurrency gate.
    /// Returns `None` if `req.tool` is not registered.
    pub async fn invoke(&self, req: PtcToolRequest) -> Option<PtcToolResponse> {
        let spec = self
            .specs
            .read()
            .ok()
            .and_then(|g| g.iter().find(|s| s.name == req.tool).cloned())?;
        if let Some(bin) = req.binary_input.as_ref()
            && !bin.is_empty()
        {
            let max_bytes = spec
                .max_binary_input_bytes
                .unwrap_or(self.default_max_binary_input_bytes);
            if max_bytes == 0 {
                return Some(PtcToolResponse::err(format!(
                    "PTC tool '{}' does not accept binary input",
                    req.tool
                )));
            }
            if bin.len() > max_bytes {
                return Some(PtcToolResponse::err(format!(
                    "PTC tool '{}' binary input ({} bytes) exceeds limit ({max_bytes} bytes)",
                    req.tool,
                    bin.len()
                )));
            }
        }
        if req.cancel_token.is_cancelled() {
            return Some(PtcToolResponse::err(format!(
                "PTC tool '{}' cancelled before dispatch",
                req.tool
            )));
        }
        let handler = match self.handler() {
            Some(h) => h,
            None => {
                return Some(PtcToolResponse::err(format!(
                    "PTC tool '{}' has no registered host handler",
                    req.tool
                )));
            }
        };
        let permit = match Arc::clone(&self.semaphore).acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return Some(PtcToolResponse::err(format!(
                    "PTC tool '{}' concurrency gate closed",
                    req.tool
                )));
            }
        };
        if req.cancel_token.is_cancelled() {
            return Some(PtcToolResponse::err(format!(
                "PTC tool '{}' cancelled while queued",
                req.tool
            )));
        }
        // Keep `permit` alive in a non-aborted task until `handler(req)` actually finishes
        // so caller timeout/abort cannot bypass `max_concurrent_ptc` while blocking work drains.
        let tool_name = req.tool.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _permit = permit;
            let resp = handler(req).await;
            let _ = done_tx.send(resp);
        });
        done_rx.await.unwrap_or_else(|_| {
            Some(PtcToolResponse::err(format!(
                "PTC tool '{tool_name}' handler terminated unexpectedly"
            )))
        })
    }
}

/// Check whether `name` is a valid JavaScript/Python identifier safe for direct binding.
pub fn is_valid_identifier(name: &str) -> bool {
    const RESERVED: &[&str] = &[
        "__proto__",
        "prototype",
        "constructor",
        "arguments",
        "eval",
        // Shared JS & Python keywords / literals
        "and",
        "as",
        "assert",
        "async",
        "await",
        "break",
        "case",
        "catch",
        "class",
        "const",
        "continue",
        "debugger",
        "def",
        "default",
        "del",
        "delete",
        "do",
        "elif",
        "else",
        "enum",
        "except",
        "export",
        "extends",
        "false",
        "False",
        "finally",
        "for",
        "from",
        "function",
        "global",
        "if",
        "import",
        "in",
        "instanceof",
        "is",
        "lambda",
        "let",
        "new",
        "None",
        "nonlocal",
        "not",
        "null",
        "or",
        "pass",
        "raise",
        "return",
        "super",
        "switch",
        "this",
        "throw",
        "true",
        "True",
        "try",
        "typeof",
        "var",
        "void",
        "while",
        "with",
        "yield",
    ];
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_') && !RESERVED.contains(&name)
}

/// Generate TypeScript ambient declarations (`declare namespace ptc`) from [`PtcToolSpec`]s.
pub fn generate_typescript_stubs(specs: &[PtcToolSpec]) -> String {
    let mut out = String::new();
    out.push_str("// Auto-generated Nanocell PTC TypeScript declarations\n");
    out.push_str("interface PtcResult<T = unknown> {\n");
    out.push_str("  ok: boolean;\n");
    out.push_str("  data?: T;\n");
    out.push_str("  binary?: Uint8Array;\n");
    out.push_str("  mediaType?: string;\n");
    out.push_str("  error?: string;\n");
    out.push_str("}\n\n");
    out.push_str("declare namespace ptc {\n");
    out.push_str("  function list(): string[];\n");
    out.push_str("  function call<T = unknown>(name: string, args?: Record<string, unknown>, binaryInput?: Uint8Array): Promise<PtcResult<T>>;\n");

    for spec in specs {
        if !spec.description.is_empty() {
            let desc = spec.description.replace("*/", "* /").replace('\n', " ");
            out.push_str(&format!("  /** {desc} */\n"));
        }
        let param_ts = schema_to_ts_type(&spec.parameters_schema);
        let ret_ts = if spec.returns_binary {
            "Promise<PtcResult<Uint8Array>>"
        } else {
            "Promise<PtcResult<unknown>>"
        };
        if is_valid_identifier(&spec.name) {
            out.push_str(&format!(
                "  function {}(args?: {}, binaryInput?: Uint8Array): {};\n",
                spec.name, param_ts, ret_ts
            ));
        } else {
            out.push_str(&format!(
                "  // Callable via ptc.call(\"{}\", args): {}\n",
                spec.name, param_ts
            ));
        }
    }
    out.push_str("}\n");
    out
}

/// Generate Python `.pyi`-style stubs for Monty L1 scripts from [`PtcToolSpec`]s.
pub fn generate_python_stubs(specs: &[PtcToolSpec]) -> String {
    let mut out = String::new();
    out.push_str("# Auto-generated Nanocell PTC Python stubs\n");
    out.push_str("from typing import Any\n\n");
    out.push_str("def ptc_list() -> list[str]: ...\n");
    out.push_str(
        "async def ptc_call(name: str, args: dict[str, Any] | None = None, binary_input: bytes | None = None) -> dict[str, Any]: ...\n\n",
    );

    for spec in specs {
        let params = schema_to_py_params(&spec.parameters_schema);
        let doc = spec.description.replace("\"\"\"", "'''").replace('\n', " ");
        if is_valid_identifier(&spec.name) {
            out.push_str(&format!(
                "async def {}({}) -> dict[str, Any]:\n",
                spec.name, params
            ));
            if !doc.is_empty() {
                out.push_str(&format!("    \"\"\"{doc}\"\"\"\n"));
            }
            out.push_str("    ...\n\n");
        } else {
            out.push_str(&format!(
                "# Callable via await ptc_call(\"{}\", {{...}}): {}\n",
                spec.name, doc
            ));
        }
    }
    out
}

fn schema_to_ts_type(schema: &Value) -> String {
    let Some(obj) = schema.as_object() else {
        return "Record<string, unknown>".to_string();
    };
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return "Record<string, unknown>".to_string();
    };
    if props.is_empty() {
        return "Record<string, never>".to_string();
    }
    let required: Vec<&str> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let mut fields = Vec::with_capacity(props.len());
    for (k, v) in props {
        let opt = if required.iter().any(|r| r == k) {
            ""
        } else {
            "?"
        };
        let ts_ty = json_schema_field_to_ts(v);
        fields.push(format!("{k}{opt}: {ts_ty}"));
    }
    format!("{{ {} }}", fields.join("; "))
}

fn json_schema_field_to_ts(schema: &Value) -> String {
    let Some(obj) = schema.as_object() else {
        return "unknown".to_string();
    };
    if let Some(enum_vals) = obj.get("enum").and_then(Value::as_array) {
        let parts: Vec<String> = enum_vals.iter().map(|v| v.to_string()).collect();
        if !parts.is_empty() {
            return parts.join(" | ");
        }
    }
    match obj.get("type").and_then(Value::as_str) {
        Some("string") => "string".to_string(),
        Some("integer" | "number") => "number".to_string(),
        Some("boolean") => "boolean".to_string(),
        Some("array") => {
            let item = obj
                .get("items")
                .map(json_schema_field_to_ts)
                .unwrap_or_else(|| "unknown".to_string());
            format!("Array<{item}>")
        }
        Some("object") => schema_to_ts_type(schema),
        _ => "unknown".to_string(),
    }
}

fn schema_to_py_params(schema: &Value) -> String {
    let Some(obj) = schema.as_object() else {
        return "**kwargs: Any".to_string();
    };
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return "**kwargs: Any".to_string();
    };
    if props.is_empty() {
        return String::new();
    }
    let required: Vec<&str> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let mut req_parts = Vec::new();
    let mut opt_parts = Vec::new();
    for (k, v) in props {
        if !is_valid_identifier(k) {
            continue;
        }
        let py_ty = json_schema_field_to_py(v);
        if required.iter().any(|r| r == k) {
            req_parts.push(format!("{k}: {py_ty}"));
        } else {
            opt_parts.push(format!("{k}: {py_ty} | None = None"));
        }
    }
    if req_parts.is_empty() && opt_parts.is_empty() {
        return String::new();
    }
    // Monty direct PTC bindings dispatch by keyword arguments (or a single dict),
    // so emit keyword-only signatures to prevent silent positional-arg mismatches.
    let mut all = Vec::with_capacity(1 + req_parts.len() + opt_parts.len());
    all.push("*".to_string());
    all.extend(req_parts);
    all.extend(opt_parts);
    all.join(", ")
}

fn json_schema_field_to_py(schema: &Value) -> String {
    let Some(obj) = schema.as_object() else {
        return "Any".to_string();
    };
    match obj.get("type").and_then(Value::as_str) {
        Some("string") => "str".to_string(),
        Some("integer") => "int".to_string(),
        Some("number") => "float".to_string(),
        Some("boolean") => "bool".to_string(),
        Some("array") => {
            let item = obj
                .get("items")
                .map(json_schema_field_to_py)
                .unwrap_or_else(|| "Any".to_string());
            format!("list[{item}]")
        }
        Some("object") => "dict[str, Any]".to_string(),
        _ => "Any".to_string(),
    }
}

/// Build an L2 `HostCommandHandler` that forwards registered PTC tool invocations from Bash.
///
/// Convention inside L2 Bash:
/// - `<tool_name> '{"param": 1}'` or piping JSON via stdin invokes the PTC tool.
/// - Binary payloads are written raw to stdout (0 corruption); JSON/text payloads are written as UTF-8.
/// - Errors exit with code 1 and write the error message to stderr.
pub fn build_bash_ptc_bridge(
    ptc_handler: PtcToolHandler,
    fallback_cli_handler: Option<HostCommandHandler>,
) -> HostCommandHandler {
    Arc::new(move |req: HostCommandRequest| {
        let ptc = Arc::clone(&ptc_handler);
        let fallback = fallback_cli_handler.clone();
        Box::pin(async move {
            let (args_json, binary_input) = parse_cli_ptc_args(&req);
            let ptc_req = PtcToolRequest {
                tool: req.command.clone(),
                args: args_json,
                binary_input,
                cwd: req.cwd.clone(),
                cancel_token: CancelToken::new(),
            };
            if let Some(resp) = ptc(ptc_req).await {
                if !resp.ok {
                    let err_msg = resp.error.unwrap_or_else(|| "PTC tool error".to_string());
                    return Some(HostCommandResponse {
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: format!("{err_msg}\n").into_bytes(),
                    });
                }
                let stdout = match resp.payload {
                    PtcPayload::Json(v) => serde_json::to_vec(&v).unwrap_or_default(),
                    PtcPayload::Text(s) => s.into_bytes(),
                    PtcPayload::Binary { data, .. } => data,
                };
                return Some(HostCommandResponse {
                    exit_code: 0,
                    stdout,
                    stderr: Vec::new(),
                });
            }
            match fallback {
                Some(h) => h(req).await,
                None => None,
            }
        })
    })
}

fn parse_cli_ptc_args(req: &HostCommandRequest) -> (Value, Option<Vec<u8>>) {
    // 1. Single JSON object positional arg: `tool '{"a":1}'`
    if req.args.len() == 1
        && let Ok(val) = serde_json::from_str::<Value>(&req.args[0])
    {
        let bin = if req.stdin.is_empty() {
            None
        } else {
            Some(req.stdin.clone())
        };
        return (val, bin);
    }
    // 2. `--json <payload>` flag
    if req.args.len() == 2
        && req.args[0] == "--json"
        && let Ok(val) = serde_json::from_str::<Value>(&req.args[1])
    {
        let bin = if req.stdin.is_empty() {
            None
        } else {
            Some(req.stdin.clone())
        };
        return (val, bin);
    }
    // 3. No args + JSON on stdin
    if req.args.is_empty() && !req.stdin.is_empty() {
        if let Ok(val) = serde_json::from_slice::<Value>(&req.stdin) {
            return (val, None);
        }
        return (Value::Object(Default::default()), Some(req.stdin.clone()));
    }
    // 4. Fallback: pass raw args array inside `{ "args": [...] }`
    let map = serde_json::json!({ "args": req.args });
    let bin = if req.stdin.is_empty() {
        None
    } else {
        Some(req.stdin.clone())
    };
    (map, bin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ts_and_py_stubs() {
        let specs = vec![PtcToolSpec {
            name: "fetch_media".to_string(),
            description: "Fetch chat media by ID".to_string(),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "media_id": { "type": "integer" },
                    "mode": { "type": "string", "enum": ["model", "sandbox"] }
                },
                "required": ["media_id"]
            }),
            returns_binary: true,
            max_binary_input_bytes: None,
        }];

        let ts = generate_typescript_stubs(&specs);
        assert!(ts.contains("function fetch_media(args?: {"));
        assert!(ts.contains("media_id: number"));
        assert!(ts.contains("mode?: \"model\" | \"sandbox\""));
        assert!(ts.contains("Promise<PtcResult<Uint8Array>>"));

        let py = generate_python_stubs(&specs);
        assert!(py.contains(
            "async def fetch_media(*, media_id: int, mode: str | None = None) -> dict[str, Any]:"
        ));

        assert!(!is_valid_identifier("__proto__"));
        assert!(!is_valid_identifier("import"));
        assert!(!is_valid_identifier("return"));
        assert!(is_valid_identifier("fetch_media"));
    }
}
