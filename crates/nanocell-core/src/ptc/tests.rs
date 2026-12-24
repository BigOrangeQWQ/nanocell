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

    // Under 16 tools: `all()` expands all namespaces completely with no compact directory
    let py_all = catalog.render_py_all(&usage);
    assert!(py_all.contains("async def openai_weather(city: str)"));
    assert!(py_all.contains("async def claude_search(query: str)"));
    assert!(py_all.contains("async def create_issue(title: str"));
    assert!(!py_all.contains("Other namespaces"));
}

#[test]
fn progressive_disclosure_uses_lightweight_directory_and_small_hot_set() {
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
    // 60 dynamic MCP tools across 6 servers (10 tools each -> 63 total > 16!)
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

    // Cold start (0 dynamic calls): preset expands all 3 tools; all 6 MCP namespaces appear in
    // the compact 1-line directory with tool-name previews and stub paths (zero expanded defs).
    let cold_py = catalog.render_py_all(&usage);
    assert!(cold_py.contains("Showing 3 of 63 tools (3 preset)"));
    assert!(cold_py.contains("ptc.search("));
    assert!(cold_py.contains("async def preset_fn_0"));
    assert!(cold_py.contains("async def preset_fn_2"));
    assert!(cold_py.contains("# Other namespaces"));
    assert!(cold_py.contains("# - mcp_0 (10 tools): MCP server 0 — tool_0_0, tool_0_1, tool_0_2, tool_0_3, tool_0_4, tool_0_5, +4 more (~/nanocell/tools/mcp_0.pyi)"));
    assert!(!cold_py.contains("class mcp_0:"));
    assert!(!cold_py.contains("async def tool_0_0"));

    // Historical heavy calls in mcp_0 (5 hot tools called 50..10 times + 2 one-off tools -> capped at MAX 4!)
    let hist_counts = [50, 40, 30, 20, 10, 1, 1];
    for (t_idx, &cnt) in hist_counts.iter().enumerate() {
        for _ in 0..cnt {
            usage.record_call(&format!("mcp_0.tool_0_{t_idx}"));
        }
    }
    // Push intermediate calls in mcp_1..mcp_4 to age mcp_0's recency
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
    // mcp_0 had 7 called tools, capped at PTC_ALL_MAX_TOOLS_PER_NAMESPACE = 4!
    assert_eq!(selected["mcp_0"].len(), PTC_ALL_MAX_TOOLS_PER_NAMESPACE);
    // mcp_5's recent hot tool_5_9 is surfaced!
    assert_eq!(selected["mcp_5"].len(), 1);
    assert_eq!(specs[selected["mcp_5"][0]].name, "tool_5_9");
    // Total hot non-preset tools <= PTC_ALL_MAX_TOOLS (12)
    let hot_total: usize = selected
        .iter()
        .filter(|(ns, _)| ns.as_str() != "preset")
        .map(|(_, idxs)| idxs.len())
        .sum();
    assert!(hot_total <= PTC_ALL_MAX_TOOLS);

    let warm_py = catalog.render_py_all(&usage);
    assert!(warm_py.contains("async def tool_0_0"));
    assert!(warm_py.contains("async def tool_0_3"));
    assert!(!warm_py.contains("async def tool_0_4"));
    assert!(!warm_py.contains("async def tool_0_6"));
    assert!(warm_py.contains("async def tool_5_9"));
    assert!(warm_py.contains("ptc.search(query)"));

    // `full = true` expands ALL namespaces + ALL 63 tools with zero truncation comments!
    let full_py = catalog.render_py_all_full();
    let full_ts = catalog.render_ts_all_full();
    assert!(!full_py.contains("call ptc.list("));
    assert!(!full_ts.contains("call ptc.list("));
    assert!(!full_py.contains("Other namespaces"));
    assert!(!full_ts.contains("Other namespaces"));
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

#[test]
fn ptc_all_is_loop_resilient_fair_across_namespaces_and_cache_stable() {
    // 10 namespaces x 5 tools = 50 tools (> 16 threshold)
    let mut specs = Vec::new();
    for ns_idx in 0..10 {
        for t_idx in 0..5 {
            specs.push(PtcToolSpec {
                name: format!("t_{t_idx}"),
                namespace: Some(format!("ns_{ns_idx}")),
                description: format!("Tool {t_idx} in ns_{ns_idx}"),
                ..PtcToolSpec::default()
            });
        }
    }

    // 1. Consecutive repeat calls (PTC `for` loop) must NOT advance `seq` or wipe out other tools.
    let mut usage = PtcUsageSnapshot::default();
    usage.record_call("ns_1.t_0");
    for _ in 0..100 {
        usage.record_call("ns_0.t_4");
    }
    assert_eq!(usage.seq, 2);
    assert_eq!(usage.entries["ns_0.t_4"].total_calls, 100);
    assert!(usage.decayed_recent("ns_1.t_0") >= 0.89);

    // 2. Call remaining tools in ns_0 (in reverse registration order) and 1 tool in ns_2..ns_9
    //    so 10 namespaces are active simultaneously (exceeding the per-ns cap and testing fairness).
    for t_idx in [3, 2, 1, 0] {
        usage.record_call(&format!("ns_0.t_{t_idx}"));
    }
    for ns_idx in 2..10 {
        usage.record_call(&format!("ns_{ns_idx}.t_0"));
    }

    let selected = select_tools_for_all(&specs, &usage);
    // Pass 1 fairness: every one of the 10 active namespaces gets at least 1 tool!
    for ns_idx in 0..10 {
        let key = format!("ns_{ns_idx}");
        assert!(
            !selected[&key].is_empty(),
            "expected active namespace {key} to get at least 1 hot slot"
        );
    }
    // Global hot cap respected
    let total_hot: usize = selected.values().map(Vec::len).sum();
    assert_eq!(total_hot, PTC_ALL_MAX_TOOLS);

    // 3. Prompt-cache stability: within any namespace with multiple selected tools, indices are
    //    always sorted in registration order (`idx` ascending), NOT dynamic score order.
    let ns0_idxs = &selected["ns_0"];
    assert!(ns0_idxs.len() >= 2);
    assert!(ns0_idxs.windows(2).all(|w| w[0] < w[1]));

    // 4. Preset tools never starve dynamic hot budget even when > PTC_ALL_MAX_TOOLS presets exist.
    let mut preset_heavy = Vec::new();
    for i in 0..15 {
        preset_heavy.push(PtcToolSpec {
            name: format!("p_{i}"),
            preset: true,
            ..PtcToolSpec::default()
        });
    }
    for i in 0..10 {
        preset_heavy.push(PtcToolSpec {
            name: format!("d_{i}"),
            namespace: Some("dyn".to_string()),
            ..PtcToolSpec::default()
        });
    }
    let mut dyn_usage = PtcUsageSnapshot::default();
    dyn_usage.record_call("dyn.d_0");
    let sel_heavy = select_tools_for_all(&preset_heavy, &dyn_usage);
    assert_eq!(sel_heavy["preset"].len(), 15);
    assert_eq!(sel_heavy["dyn"].len(), 1);
}

#[tokio::test]
async fn ptc_registry_skips_usage_on_rejected_calls_and_caches_rendered_catalog() {
    let reg = PtcRegistry::with_limits(4, 16);
    reg.upsert_specs(vec![
        PtcToolSpec {
            name: "upload".to_string(),
            namespace: Some("files".to_string()),
            description: "Upload bytes".to_string(),
            max_binary_input_bytes: Some(8),
            ..PtcToolSpec::default()
        },
        PtcToolSpec {
            name: "ping".to_string(),
            namespace: Some("preset".to_string()),
            description: "Preset ping".to_string(),
            preset: true,
            ..PtcToolSpec::default()
        },
    ]);

    // 1. Rendered catalog is cached in O(1) until specs mutate.
    let c1 = reg.rendered_catalog("~/nanocell/tools");
    let c2 = reg.rendered_catalog("~/nanocell/tools");
    assert!(std::sync::Arc::ptr_eq(&c1, &c2), "catalog should be cached");

    // 2. Rejected due to binary size limit -> usage MUST NOT be recorded.
    let r_big = reg
        .invoke(PtcToolRequest::new(
            "files.upload",
            serde_json::json!({}),
            Some(vec![0u8; 32]),
            "/work",
        ))
        .await
        .unwrap();
    assert!(!r_big.ok);
    assert_eq!(reg.usage_snapshot().seq, 0);

    // 3. Rejected due to cancelled token -> usage MUST NOT be recorded.
    let cancelled_req = PtcToolRequest::new("files.upload", serde_json::json!({}), None, "/work");
    cancelled_req.cancel_token.cancel();
    let r_cancel = reg.invoke(cancelled_req).await.unwrap();
    assert!(!r_cancel.ok);
    assert_eq!(reg.usage_snapshot().seq, 0);

    // 4. Rejected due to missing handler -> usage MUST NOT be recorded.
    let r_no_handler = reg
        .invoke(PtcToolRequest::new("files.upload", serde_json::json!({}), None, "/work"))
        .await
        .unwrap();
    assert!(!r_no_handler.ok);
    assert_eq!(reg.usage_snapshot().seq, 0);

    // 5. Once handler is installed, non-preset call records usage while preset call does not.
    reg.set_handler(Some(std::sync::Arc::new(|_| {
        Box::pin(async { Some(PtcToolResponse::ok_json(serde_json::json!({"ok": true}))) })
    })));
    let r_preset = reg
        .invoke(PtcToolRequest::new("ping", serde_json::json!({}), None, "/work"))
        .await
        .unwrap();
    assert!(r_preset.ok);
    assert_eq!(reg.usage_snapshot().seq, 0, "preset tool must not record usage");

    let r_ok = reg
        .invoke(PtcToolRequest::new("files__upload", serde_json::json!({}), Some(vec![1, 2]), "/work"))
        .await
        .unwrap();
    assert!(r_ok.ok);
    assert_eq!(reg.usage_snapshot().seq, 1);

    // 6. Spec mutation invalidates catalog cache.
    reg.upsert_specs(vec![PtcToolSpec {
        name: "extra".to_string(),
        namespace: Some("files".to_string()),
        ..PtcToolSpec::default()
    }]);
    let c3 = reg.rendered_catalog("~/nanocell/tools");
    assert!(!std::sync::Arc::ptr_eq(&c1, &c3), "upsert_specs must invalidate catalog cache");
}
