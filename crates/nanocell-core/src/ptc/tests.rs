use super::*;

#[test]
fn parses_mcp_openai_anthropic_and_nanocell_json_definitions() {
    let raw = r#"[
        {
            "type": "function",
            "function": {
                "name": "openai_weather",
                "description": "Get current weather",
                "parameters": {
                    "type": "object",
                    "properties": { "city": { "type": "string" } },
                    "required": ["city"]
                }
            }
        },
        {
            "name": "claude_search",
            "description": "Anthropic search tool",
            "input_schema": {
                "type": "object",
                "properties": { "query": { "type": "string" } },
                "required": ["query"]
            }
        },
        {
            "serverName": "github",
            "description": "GitHub MCP server for issues and pull requests",
            "tools": [
                {
                    "name": "create_issue",
                    "description": "Create a GitHub issue",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "title": { "type": "string" },
                            "labels": { "type": "array", "items": { "type": "string" } }
                        },
                        "required": ["title"]
                    },
                    "outputSchema": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    }
                }
            ]
        }
    ]"#;

    let specs = parse_ptc_tools_json(raw, &PtcJsonParseOptions::default()).unwrap();
    assert_eq!(specs.len(), 3);
    assert_eq!(specs[0].effective_namespace(), "default");
    assert_eq!(specs[1].effective_namespace(), "default");
    assert_eq!(specs[2].effective_namespace(), "github");
    assert_eq!(
        specs[2].namespace_description.as_deref(),
        Some("GitHub MCP server for issues and pull requests")
    );

    let catalog = PtcRenderedCatalog::build(&specs, "~/nanocell/tools");
    // No single-tool `.pyi` files — only `__init__.pyi`, `index.d.ts`, `default.{pyi,d.ts}`, `github.{pyi,d.ts}`
    let file_names: Vec<&str> = catalog.files.keys().map(String::as_str).collect();
    assert_eq!(
        file_names,
        vec![
            "__init__.pyi",
            "default.d.ts",
            "default.pyi",
            "github.d.ts",
            "github.pyi",
            "index.d.ts"
        ]
    );

    let usage = PtcUsageSnapshot::default();
    let py_gh = catalog.lookup_py_list(Some("github"), &usage);
    assert!(py_gh.contains("class github:"));
    assert!(py_gh.contains("GitHub MCP server for issues and pull requests"));
    assert!(py_gh.contains("path: ~/nanocell/tools/github.pyi"));
    assert!(py_gh.contains(
        "async def create_issue(title: str, labels: list[str] | None = None) -> PtcResult[dict[str, str]]:"
    ));

    let ts_gh = catalog.lookup_ts_list(Some("github"), &usage);
    assert!(ts_gh.contains("path: ~/nanocell/tools/github.d.ts"));
    assert!(ts_gh.contains("declare namespace ptc.github {"));
    assert!(ts_gh.contains("Promise<PtcResult<Record<string, string>>>"));

    // Under 50 tools: `all()` expands all namespaces completely
    let py_all = catalog.render_py_all(&usage);
    assert!(py_all.contains("async def openai_weather(city: str)"));
    assert!(py_all.contains("async def claude_search(query: str)"));
    assert!(py_all.contains("async def create_issue(title: str"));
}

#[test]
fn progressive_disclosure_caps_at_50_total_and_0_to_5_per_dynamic_namespace() {
    let mut specs = Vec::new();
    // 3 pre-registered tools (`preset: true`, not counted, always shown)
    for i in 0..3 {
        specs.push(PtcToolSpec {
            name: format!("preset_fn_{i}"),
            namespace: None,
            namespace_description: Some("Core preset tools".to_string()),
            description: format!("Preset tool {i}"),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": { "x": { "type": "integer" } },
                "required": ["x"]
            }),
            preset: true,
            ..PtcToolSpec::default()
        });
    }
    // 60 dynamic MCP tools across 6 servers (10 tools each -> 63 total > 50!)
    for ns_idx in 0..6 {
        for t_idx in 0..10 {
            specs.push(PtcToolSpec {
                name: format!("tool_{ns_idx}_{t_idx}"),
                namespace: Some(format!("mcp_{ns_idx}")),
                namespace_description: Some(format!("MCP server {ns_idx}")),
                description: format!("Tool {t_idx} in server {ns_idx}"),
                parameters_schema: serde_json::json!({
                    "type": "object",
                    "properties": { "arg": { "type": "string" } },
                    "required": ["arg"]
                }),
                preset: false,
                ..PtcToolSpec::default()
            });
        }
    }

    let catalog = PtcRenderedCatalog::build(&specs, "~/nanocell/tools");
    let mut usage = PtcUsageSnapshot::default();

    // Cold start (0 dynamic calls): preset shows all 3 tools; all 6 MCP namespaces show 0 tools (docstring + path only)!
    let cold_py = catalog.render_py_all(&usage);
    assert!(cold_py.contains("async def preset_fn_0"));
    assert!(cold_py.contains("async def preset_fn_2"));
    assert!(cold_py.contains("class mcp_0:"));
    assert!(cold_py.contains("path: ~/nanocell/tools/mcp_0.pyi"));
    assert!(!cold_py.contains("async def tool_0_0"));

    // Historical heavy calls in mcp_0 (5 hot tools called 50..10 times + 2 one-off tools -> capped at MAX 5!)
    let hist_counts = [50, 40, 30, 20, 10, 1, 1];
    for (t_idx, &cnt) in hist_counts.iter().enumerate() {
        for _ in 0..cnt {
            usage.record_call(&format!("mcp_0.tool_0_{t_idx}"));
        }
    }
    // Push 60 intermediate calls in mcp_1..mcp_4 to age mcp_0's recency
    for _ in 0..15 {
        for ns_idx in 1..5 {
            usage.record_call(&format!("mcp_{ns_idx}.tool_{ns_idx}_0"));
        }
    }
    // Recent burst in mcp_5 (`tool_5_9` called 3 times right now!)
    for _ in 0..3 {
        usage.record_call("mcp_5.tool_5_9");
    }

    let selected = select_tools_for_all(&specs, &usage);
    // Preset shows all 3
    assert_eq!(selected["preset"].len(), 3);
    // mcp_0 had 7 called tools, capped at MAX = 5!
    assert_eq!(selected["mcp_0"].len(), 5);
    // mcp_5's recent hot tool_5_9 is surfaced!
    assert_eq!(selected["mcp_5"].len(), 1);
    assert_eq!(specs[selected["mcp_5"][0]].name, "tool_5_9");

    let warm_py = catalog.render_py_all(&usage);
    assert!(warm_py.contains("async def tool_0_0"));
    assert!(!warm_py.contains("async def tool_0_6"));
    assert!(warm_py.contains("async def tool_5_9"));

    // `full = true` expands ALL namespaces + ALL 63 tools with zero truncation comments!
    let full_py = catalog.render_py_all_full();
    let full_ts = catalog.render_ts_all_full();
    assert!(!full_py.contains("call ptc.list("));
    assert!(!full_ts.contains("call ptc.list("));
    for i in 0..3 {
        assert!(full_py.contains(&format!("async def preset_fn_{i}")));
        assert!(full_ts.contains(&format!("function preset_fn_{i}")));
    }
    for ns_idx in 0..6 {
        assert!(full_py.contains(&format!("class mcp_{ns_idx}:")));
        assert!(full_ts.contains(&format!("declare namespace ptc.mcp_{ns_idx}")));
        for t_idx in 0..10 {
            assert!(full_py.contains(&format!("async def tool_{ns_idx}_{t_idx}")));
            assert!(full_ts.contains(&format!("function tool_{ns_idx}_{t_idx}")));
        }
    }
}
