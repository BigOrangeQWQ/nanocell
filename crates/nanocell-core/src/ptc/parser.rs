use serde_json::Value;

use super::{PtcToolSpec, default_object_schema};

/// Options controlling default namespace assignment and preset status when parsing JSON tool definitions.
#[derive(Debug, Clone, Default)]
pub struct PtcJsonParseOptions {
    /// Default explicit namespace applied to tools that do not specify one.
    pub default_namespace: Option<String>,
    /// Optional description for `default_namespace` (or for the fallback namespace).
    pub default_namespace_description: Option<String>,
    /// Mark parsed tools as initial pre-registered tools (`preset: true`) unless explicitly overridden.
    pub preset: bool,
}

/// Parse JSON tool and MCP server definitions into [`PtcToolSpec`]s.
///
/// Automatically recognizes:
/// - **MCP Server bundles**: `{ "serverName" | "namespace" | "server" | "name": "github", "description"?: "...", "tools": [...] }`
/// - **MCP Server maps**: `{ "mcpServers": { "github": { "description"?: "...", "tools": [...] } } }`
/// - **MCP `tools/list` items**: `{ "name": "...", "description"?: "...", "inputSchema": {...}, "outputSchema"?: {...} }`
/// - **OpenAI function tools**: `{ "type": "function", "function": { "name": "...", "description"?: "...", "parameters"?: {...} } }`
/// - **Anthropic tools**: `{ "name": "...", "description"?: "...", "input_schema": {...} }`
/// - **Nanocell `PtcToolSpec`** objects or arrays mixing any of the above formats.
pub fn parse_ptc_tools_json(
    raw_json: &str,
    opts: &PtcJsonParseOptions,
) -> Result<Vec<PtcToolSpec>, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid PTC tools JSON: {e}"))?;
    parse_ptc_tools_value(&val, opts)
}

/// Parse an already-deserialized [`serde_json::Value`] containing tool / MCP definitions.
pub fn parse_ptc_tools_value(
    value: &Value,
    opts: &PtcJsonParseOptions,
) -> Result<Vec<PtcToolSpec>, String> {
    let mut out = Vec::new();
    collect_ptc_specs_from_value(value, opts, &mut out)?;
    Ok(out)
}

fn non_empty_str<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = obj
            .get(*k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s);
        }
    }
    None
}

fn collect_ptc_specs_from_value(
    value: &Value,
    ctx: &PtcJsonParseOptions,
    out: &mut Vec<PtcToolSpec>,
) -> Result<(), String> {
    match value {
        Value::Null => Ok(()),
        Value::Array(items) => {
            for item in items {
                collect_ptc_specs_from_value(item, ctx, out)?;
            }
            Ok(())
        }
        Value::Object(obj) => {
            // Case 1: `{ "mcpServers": { "<server>": ... } }` or `{ "servers": { "<server>": ... } }`
            if let Some(servers_map) = obj
                .get("mcpServers")
                .or_else(|| obj.get("mcp_servers"))
                .or_else(|| obj.get("servers"))
                .and_then(Value::as_object)
            {
                for (server_name, server_val) in servers_map {
                    let mut child_ctx = ctx.clone();
                    let clean_ns = server_name.trim();
                    if !clean_ns.is_empty() {
                        child_ctx.default_namespace = Some(clean_ns.to_string());
                    }
                    if let Some(s_obj) = server_val.as_object()
                        && let Some(desc) =
                            non_empty_str(s_obj, &["description", "serverDescription"])
                    {
                        child_ctx.default_namespace_description = Some(desc.to_string());
                    }
                    collect_ptc_specs_from_value(server_val, &child_ctx, out)?;
                }
                if let Some(extra_tools) = obj.get("tools") {
                    collect_ptc_specs_from_value(extra_tools, ctx, out)?;
                }
                return Ok(());
            }

            // Case 2: MCP server / namespace bundle `{ "tools": [...], "serverName" | "namespace" | "name"?: "...", "description"?: "..." }`
            if let Some(tools_val) = obj.get("tools")
                && tools_val.is_array()
            {
                let mut child_ctx = ctx.clone();
                if let Some(ns) = non_empty_str(
                    obj,
                    &[
                        "namespace",
                        "serverName",
                        "server_name",
                        "mcpServer",
                        "mcp_server",
                        "server",
                        "tag",
                        "name",
                    ],
                ) {
                    child_ctx.default_namespace = Some(ns.to_string());
                }
                if let Some(desc) = non_empty_str(
                    obj,
                    &[
                        "namespaceDescription",
                        "namespace_description",
                        "serverDescription",
                        "server_description",
                        "description",
                    ],
                ) {
                    child_ctx.default_namespace_description = Some(desc.to_string());
                }
                if let Some(preset) = obj
                    .get("preset")
                    .or_else(|| obj.get("isPreset"))
                    .or_else(|| obj.get("is_preset"))
                    .and_then(Value::as_bool)
                {
                    child_ctx.preset = preset;
                }
                return collect_ptc_specs_from_value(tools_val, &child_ctx, out);
            }

            // Case 3: OpenAI Chat Completions wrapper `{ "type": "function", "function": { "name": "...", ... } }`
            if let Some(fn_obj) = obj.get("function").and_then(Value::as_object) {
                let spec = parse_single_tool_object(fn_obj, Some(obj), ctx)?;
                out.push(spec);
                return Ok(());
            }

            // Case 4: Single tool object (MCP tool, Anthropic tool, OpenAI flat function tool, or PtcToolSpec)
            if obj.contains_key("name") {
                let spec = parse_single_tool_object(obj, None, ctx)?;
                out.push(spec);
                return Ok(());
            }

            // Case 5: Map of namespace -> tool array or server bundle `{ "github": { "tools": [...] }, "docs": [...] }`
            if !obj.is_empty()
                && obj
                    .values()
                    .all(|v| v.is_array() || v.as_object().is_some_and(|m| m.contains_key("tools")))
            {
                for (ns_key, ns_val) in obj {
                    let mut child_ctx = ctx.clone();
                    let clean_ns = ns_key.trim();
                    if !clean_ns.is_empty() {
                        child_ctx.default_namespace = Some(clean_ns.to_string());
                    }
                    collect_ptc_specs_from_value(ns_val, &child_ctx, out)?;
                }
                return Ok(());
            }

            Err("unrecognized PTC tool JSON object (expected tool `name` or MCP `tools` array)"
                .to_string())
        }
        _ => Err("expected JSON object or array for PTC tool definitions".to_string()),
    }
}

fn normalize_parameters_schema(raw: Option<&Value>) -> Value {
    match raw {
        Some(Value::Object(map)) => {
            let mut cloned = map.clone();
            if !cloned.contains_key("type") && cloned.contains_key("properties") {
                cloned.insert("type".to_string(), Value::String("object".to_string()));
            }
            Value::Object(cloned)
        }
        _ => default_object_schema(),
    }
}

fn parse_single_tool_object(
    tool_obj: &serde_json::Map<String, Value>,
    outer_obj: Option<&serde_json::Map<String, Value>>,
    ctx: &PtcJsonParseOptions,
) -> Result<PtcToolSpec, String> {
    let name = non_empty_str(tool_obj, &["name"])
        .or_else(|| outer_obj.and_then(|o| non_empty_str(o, &["name"])))
        .ok_or_else(|| "PTC tool definition missing non-empty `name`".to_string())?
        .to_string();

    let ns_keys = &[
        "namespace",
        "serverName",
        "server_name",
        "mcpServer",
        "mcp_server",
        "server",
        "tag",
    ];
    let namespace = non_empty_str(tool_obj, ns_keys)
        .or_else(|| outer_obj.and_then(|o| non_empty_str(o, ns_keys)))
        .map(str::to_string)
        .or_else(|| ctx.default_namespace.clone());

    let ns_desc_keys = &[
        "namespaceDescription",
        "namespace_description",
        "serverDescription",
        "server_description",
    ];
    let namespace_description = non_empty_str(tool_obj, ns_desc_keys)
        .or_else(|| outer_obj.and_then(|o| non_empty_str(o, ns_desc_keys)))
        .map(str::to_string)
        .or_else(|| ctx.default_namespace_description.clone());

    let description = non_empty_str(tool_obj, &["description", "title"])
        .or_else(|| outer_obj.and_then(|o| non_empty_str(o, &["description", "title"])))
        .unwrap_or("")
        .to_string();

    let raw_params = tool_obj
        .get("parametersSchema")
        .or_else(|| tool_obj.get("parameters_schema"))
        .or_else(|| tool_obj.get("parameters"))
        .or_else(|| tool_obj.get("inputSchema"))
        .or_else(|| tool_obj.get("input_schema"))
        .or_else(|| {
            outer_obj.and_then(|o| {
                o.get("parametersSchema")
                    .or_else(|| o.get("parameters"))
                    .or_else(|| o.get("inputSchema"))
                    .or_else(|| o.get("input_schema"))
            })
        });
    let parameters_schema = normalize_parameters_schema(raw_params);

    let output_schema = tool_obj
        .get("outputSchema")
        .or_else(|| tool_obj.get("output_schema"))
        .or_else(|| tool_obj.get("returns"))
        .or_else(|| {
            outer_obj.and_then(|o| o.get("outputSchema").or_else(|| o.get("output_schema")))
        })
        .filter(|v| v.is_object())
        .cloned();

    let returns_binary = tool_obj
        .get("returnsBinary")
        .or_else(|| tool_obj.get("returns_binary"))
        .or_else(|| {
            outer_obj.and_then(|o| o.get("returnsBinary").or_else(|| o.get("returns_binary")))
        })
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let max_binary_input_bytes = tool_obj
        .get("maxBinaryInputBytes")
        .or_else(|| tool_obj.get("max_binary_input_bytes"))
        .or_else(|| {
            outer_obj.and_then(|o| {
                o.get("maxBinaryInputBytes")
                    .or_else(|| o.get("max_binary_input_bytes"))
            })
        })
        .and_then(Value::as_u64)
        .map(|v| v as usize);

    let preset = tool_obj
        .get("preset")
        .or_else(|| tool_obj.get("isPreset"))
        .or_else(|| tool_obj.get("is_preset"))
        .or_else(|| {
            outer_obj.and_then(|o| {
                o.get("preset")
                    .or_else(|| o.get("isPreset"))
                    .or_else(|| o.get("is_preset"))
            })
        })
        .and_then(Value::as_bool)
        .unwrap_or(ctx.preset);

    Ok(PtcToolSpec {
        name,
        namespace,
        namespace_description,
        description,
        parameters_schema,
        output_schema,
        returns_binary,
        max_binary_input_bytes,
        preset,
    })
}
