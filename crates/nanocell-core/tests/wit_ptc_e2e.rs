//! End-to-end integration tests proving Core Sandbox QuickJS (TS/JS) and Monty (Python) can
//! directly invoke dual-export WASI 0.3 `.wasm` components (`pdf.wasm`) via typed WIT
//! interfaces through `NanocellSession::register_wasip3_ptc_file`, with auto-generated
//! `~/nanocell/tools/*.{d.ts,pyi}` stubs, `ptc.all()` / `ptc.list()`, zero-boxing
//! `stream<u8>` / `stream<string>` payloads, usage tracking, and `PolicyVfs` enforcement.

use std::path::PathBuf;

use nanocell_core::{
    ExecRuntime, FsPolicyConfig, NanocellRuntime, RuntimeConfig, SessionConfig, SessionExecRequest,
    WitPtcRegisterOptions,
};
use nanocell_vfs::{FsAccessLevel, FsPolicyRule};

fn pdf_wasm_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("packages/toolbox-office/wasm/pdf.wasm")
}

fn make_runtime() -> NanocellRuntime {
    NanocellRuntime::new(RuntimeConfig {
        wasm_dir: None,
        aot_cache: true,
        aot_cache_dir: Some(std::env::temp_dir().join("nanocell-core-wit-ptc-test-aot")),
        ..Default::default()
    })
    .expect("create NanocellRuntime")
}

#[test]
fn quickjs_ts_invokes_wit_pdf_tools_streams_and_reads_generated_dts() {
    let rt = make_runtime();
    let session = rt
        .create_session(SessionConfig::default())
        .expect("create session");

    let (specs, _stats) = session
        .register_wasip3_ptc_file(&pdf_wasm_path(), WitPtcRegisterOptions::default())
        .expect("register pdf.wasm WIT PTC tools");
    assert_eq!(specs.len(), 9);

    // Verify virtual ~/nanocell/tools/pdf.d.ts and ptc.list("pdf") are auto-populated
    let ts_catalog = session.ptc_list(Some("pdf"), "ts");
    assert!(ts_catalog.contains("extract_text"));
    assert!(ts_catalog.contains("Inspect metadata"));
    let dts_bytes = session
        .vfs_read_file("/root/nanocell/tools/pdf.d.ts")
        .expect("pdf.d.ts should be mounted in virtual tools dir");
    let dts_text = String::from_utf8(dts_bytes).unwrap();
    assert!(dts_text.contains("create_pdf_stream"));
    assert!(dts_text.contains("Uint8Array"));

    // Run QuickJS TypeScript code calling WIT PTC tools directly!
    let code = r##"
        import * as fs from 'node:fs';

        // 1. Generate a PDF via zero-boxing `stream<u8>` -> returns { ok: true, binary: Uint8Array }
        const r1 = await ptc.pdf.create_pdf_stream({
            markdown: "# QuickJS Report\n\nGenerated directly from Core Sandbox TS via WIT stream.",
            title: "TS Stream PDF",
        });
        if (!r1.ok || !(r1.binary instanceof Uint8Array) || r1.binary.length < 100) {
            throw new Error("Expected ok Uint8Array PDF bytes, got " + JSON.stringify(r1));
        }

        // 2. Inspect those bytes directly via zero-boxing `stream<u8>` INPUT (no VFS write!)
        const rStreamInfo = await ptc.pdf.info_from_stream({}, r1.binary);
        if (!rStreamInfo.ok) {
            throw new Error("info_from_stream failed: " + rStreamInfo.error);
        }

        // 3. Write two PDFs to VFS, merge via WIT, and read pages via `stream<string>` + `extract_text`
        fs.writeFileSync("/work/p1.pdf", r1.binary);
        const r2 = await ptc.pdf.create_bytes({
            markdown: "# Second Page\n\nMerged from QuickJS.",
            title: "Page 2",
        });
        if (!r2.ok || !(r2.binary instanceof Uint8Array)) {
            throw new Error("create_bytes failed: " + r2.error);
        }
        fs.writeFileSync("/work/p2.pdf", r2.binary);

        const rMerge = await ptc.pdf.merge({
            inputs: ["p1.pdf", "p2.pdf"],
            output: "/work/combined.pdf",
        });
        const rInfo = await ptc.pdf.info({ path: "combined.pdf" });
        const rPageStream = await ptc.pdf.stream_pages({ path: "/work/combined.pdf" });
        const rPage2 = await ptc.pdf.extract_text({ path: "/work/combined.pdf", pages: "2" });

        console.log(JSON.stringify({
            streamTitle: rStreamInfo.data.title,
            streamPages: rStreamInfo.data.pages,
            totalPages: rMerge.data,
            mergedPages: rInfo.data.pages,
            streamedCount: rPageStream.data.length,
            page1HasText: rPageStream.data[0].includes("Generated directly from Core Sandbox TS"),
            page2Text: rPage2.data[0].text,
            allHasPdf: ptc.all().includes("pdf"),
        }));
    "##;

    let res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: code.to_string(),
                runtime: ExecRuntime::Ts,
                ..Default::default()
            },
            Vec::new(),
            None,
        ))
        .expect("exec QuickJS");
    assert_eq!(res.exit_code, 0, "stderr: {}, error: {:?}", res.stderr, res.error);

    let parsed: serde_json::Value =
        serde_json::from_str(res.stdout.trim()).expect("parse JSON stdout");
    assert_eq!(parsed["streamTitle"], "TS Stream PDF");
    assert_eq!(parsed["streamPages"], 1);
    assert_eq!(parsed["totalPages"], 2);
    assert_eq!(parsed["mergedPages"], 2);
    assert_eq!(parsed["streamedCount"], 2);
    assert_eq!(parsed["page1HasText"], true);
    assert!(
        parsed["page2Text"]
            .as_str()
            .unwrap()
            .contains("Merged from QuickJS.")
    );
    assert_eq!(parsed["allHasPdf"], true);

    // Usage tracker recorded calls cleanly
    let usage = session.ptc_usage_snapshot();
    assert!(usage.seq >= 5);
    assert!(usage.entries.contains_key("pdf.create_pdf_stream"));
}

#[test]
fn monty_python_invokes_wit_pdf_tools_and_reads_generated_pyi() {
    let rt = make_runtime();
    let session = rt
        .create_session(SessionConfig::default())
        .expect("create session");

    session
        .register_wasip3_ptc_file(&pdf_wasm_path(), WitPtcRegisterOptions::default())
        .expect("register pdf.wasm WIT PTC tools");

    // Verify virtual ~/nanocell/tools/pdf.pyi is auto-generated
    let pyi_bytes = session
        .vfs_read_file("/root/nanocell/tools/pdf.pyi")
        .expect("pdf.pyi should be mounted in virtual tools dir");
    let pyi_text = String::from_utf8(pyi_bytes).unwrap();
    assert!(pyi_text.contains("async def extract_text("));
    assert!(pyi_text.contains("async def create_pdf_stream("));

    let py_code = r##"
import ptc

r_pdf = await ptc.pdf.create_pdf_stream(
    markdown="# Python WIT Report\n\nCalled from Monty Python via WIT!",
    title="Monty PDF",
)
assert r_pdf["ok"] is True
pdf_bytes = r_pdf["binary"]
assert isinstance(pdf_bytes, bytes)
assert pdf_bytes.startswith(b"%PDF-")

with open("/work/from_py.pdf", "wb") as f:
    f.write(pdf_bytes)

r_info = await ptc.pdf.info(path="from_py.pdf")
assert r_info["ok"] is True
info = r_info["data"]

r_pages = await ptc.pdf.extract_text(path="/work/from_py.pdf", pages="1")
assert r_pages["ok"] is True
pages = r_pages["data"]

r_streamed = await ptc.pdf.stream_pages(path="from_py.pdf")
assert r_streamed["ok"] is True
streamed = r_streamed["data"]

print(f"TITLE={info['title']}")
print(f"PAGES={info['pages']}")
print(f"TEXT={pages[0]['text']}")
print(f"STREAM_LEN={len(streamed)}")
"##;

    let res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: py_code.to_string(),
                runtime: ExecRuntime::Py,
                ..Default::default()
            },
            Vec::new(),
            None,
        ))
        .expect("exec Monty Python");
    assert_eq!(res.exit_code, 0, "stderr: {}, error: {:?}", res.stderr, res.error);
    assert!(res.stdout.contains("TITLE=Monty PDF"));
    assert!(res.stdout.contains("PAGES=1"));
    assert!(res.stdout.contains("Called from Monty Python via WIT!"));
    assert!(res.stdout.contains("STREAM_LEN=1"));
}

#[test]
fn wit_ptc_enforces_session_policy_vfs_and_unregister() {
    let rt = make_runtime();
    let session = rt
        .create_session(SessionConfig {
            fs_policy: Some(FsPolicyConfig {
                rules: vec![FsPolicyRule {
                    prefix: "/work/secret".to_string(),
                    access: FsAccessLevel::Deny,
                }],
                ..Default::default()
            }),
            ..Default::default()
        })
        .expect("create session with PolicyVfs");

    session
        .register_wasip3_ptc_file(&pdf_wasm_path(), WitPtcRegisterOptions::default())
        .expect("register pdf.wasm WIT PTC tools");

    // Attempting to read /work/secret/file.pdf via WIT PTC from QuickJS must fail cleanly with ok=false
    let denied_res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r#"
                    const res = await ptc.pdf.info({ path: "/work/secret/file.pdf" });
                    console.log(JSON.stringify({ ok: res.ok, hasError: Boolean(res.error) }));
                "#
                .to_string(),
                runtime: ExecRuntime::Ts,
                ..Default::default()
            },
            Vec::new(),
            None,
        ))
        .unwrap();
    assert_eq!(denied_res.exit_code, 0, "stderr: {}", denied_res.stderr);
    let parsed: serde_json::Value = serde_json::from_str(denied_res.stdout.trim()).unwrap();
    assert_eq!(parsed["ok"], false, "PolicyVfs deny must reject WIT PTC call");
    assert_eq!(parsed["hasError"], true);

    // Unregistering component cleans up specs and virtual ~/nanocell/tools/pdf.d.ts
    let removed = session.unregister_wasip3_ptc_component("pdf");
    assert_eq!(removed, 9);
    assert!(session.all_tool_specs().is_empty());
}

#[test]
fn wit_ptc_supports_dunder_schema_name_call_and_skips_usage_when_preset() {
    let rt = make_runtime();
    let session = rt
        .create_session(SessionConfig::default())
        .expect("create session");

    session
        .register_wasip3_ptc_file(
            &pdf_wasm_path(),
            WitPtcRegisterOptions {
                preset: true,
                ..Default::default()
            },
        )
        .expect("register preset pdf.wasm WIT PTC tools");

    let res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: r##"
                    const r = await ptc.call("pdf__create_pdf_stream", {
                        markdown: "# Preset Dunder Test",
                        title: "Dunder",
                    });
                    return { ok: r.ok, len: r.binary ? r.binary.length : 0 };
                "##
                .to_string(),
                runtime: ExecRuntime::Ts,
                ..Default::default()
            },
            Vec::new(),
            None,
        ))
        .expect("exec QuickJS");
    assert_eq!(res.exit_code, 0, "stderr: {} err: {:?}", res.stderr, res.error);
    let val: serde_json::Value =
        serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
    assert_eq!(val["ok"], true);
    assert!(val["len"].as_u64().unwrap() > 100);

    // Preset WIT tools must NOT be recorded in usage_tracker!
    let usage = session.ptc_usage_snapshot();
    assert_eq!(
        usage.seq, 0,
        "preset WIT tool must not record usage, got {usage:?}"
    );
}
