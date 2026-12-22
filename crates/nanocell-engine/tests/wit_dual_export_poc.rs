//! End-to-end tests for `NanocellEngine` generic WIT PTC reflection, dynamic `Val`
//! invocation, zero-boxing `stream<u8>` / `stream<string>` I/O, embedded `///` docstrings,
//! `PolicyVfs` enforcement, and `ExecAbortHandle` cancellation against dual-export `pdf.wasm`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use nanocell_engine::{
    EngineOptions, NanocellEngine, SharedVfs, WitPtcInvokeOptions, WitPtcLoadOptions, WitPtcValue,
};
use nanocell_vfs::{
    FsAccessLevel, FsPolicyRule, MkdirOptions, PolicyVfs, PolicyVfsOptions, SqliteVfs, Vfs,
    WriteFileOptions,
};
use serde_json::json;
use wasmtime::component::Val;

fn pdf_wasm_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("packages/toolbox-office/wasm/pdf.wasm")
}

fn make_engine() -> NanocellEngine {
    NanocellEngine::new(EngineOptions {
        wasm_dir: None,
        aot_cache: true,
        aot_cache_dir: Some(std::env::temp_dir().join("nanocell-wit-ptc-test-aot")),
        ..Default::default()
    })
    .expect("create NanocellEngine")
}

#[tokio::test]
async fn wit_ptc_reflects_embedded_docs_and_invokes_values_and_streams() {
    let engine = make_engine();

    // 1. Load & reflect dual-export pdf.wasm (no external .wit file supplied — docstrings come
    //    straight from the embedded `nanocell:wit-source` custom section!)
    let (comp, _stats) = engine
        .load_wit_ptc_file(&pdf_wasm_path(), WitPtcLoadOptions::default())
        .expect("load_wit_ptc_file");

    let funcs = comp.functions();
    assert_eq!(funcs.len(), 9, "expected all 9 exported pdf WIT functions");
    assert!(comp.get_function("pdf", "watermark").is_some());
    assert!(comp.get_function("pdf", "stamp").is_some());

    let info_spec = comp.get_function("pdf", "info").expect("pdf.info");
    assert_eq!(info_spec.namespace, "pdf");
    assert!(
        info_spec
            .namespace_description
            .as_deref()
            .unwrap_or("")
            .contains("PDF inspection"),
        "embedded interface docstring should be reflected"
    );
    assert!(
        info_spec.description.contains("Inspect metadata"),
        "embedded func docstring should be reflected: {}",
        info_spec.description
    );

    let stream_create_spec = comp
        .get_function("pdf", "create_pdf_stream")
        .expect("pdf.create_pdf_stream");
    assert!(stream_create_spec.returns_binary);
    assert!(stream_create_spec.returns_stream);

    let info_stream_spec = comp
        .get_function("pdf", "info_from_stream")
        .expect("pdf.info_from_stream");
    assert!(info_stream_spec.params[0].is_binary);
    assert!(info_stream_spec.params[0].is_stream);

    // Prepare VFS
    let mut vfs_inner = SqliteVfs::in_memory().expect("open sqlite vfs");
    vfs_inner
        .mkdir("/work", MkdirOptions { recursive: true, ..Default::default() })
        .unwrap();
    let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(vfs_inner)));

    let base_opts = WitPtcInvokeOptions {
        cwd: "/work".to_string(),
        ..Default::default()
    };

    // 2. Test zero-boxing `stream<u8>` OUTPUT (`create_pdf_stream`)
    let stream_res = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "pdf",
            "create_pdf_stream",
            &json!({
                "markdown": "# Page One\n\nStreamed PDF body text.",
                "title": "Streamed Doc"
            }),
            base_opts.clone(),
        )
        .await
        .expect("invoke create_pdf_stream");
    assert!(stream_res.ok, "error: {:?}", stream_res.error);
    let pdf1_bytes = match stream_res.value {
        Some(WitPtcValue::Binary(b)) => b,
        other => panic!("expected Binary from stream<u8>, got {other:?}"),
    };
    assert!(pdf1_bytes.starts_with(b"%PDF-"));

    // 3. Test zero-boxing `stream<u8>` INPUT (`info_from_stream` via binary_input, zero VFS writes!)
    let mut stream_in_opts = base_opts.clone();
    stream_in_opts.binary_input = Some(pdf1_bytes.clone());
    let info_from_stream_res = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "pdf",
            "info_from_stream",
            &json!({}),
            stream_in_opts,
        )
        .await
        .expect("invoke info_from_stream");
    assert!(
        info_from_stream_res.ok,
        "error: {:?}",
        info_from_stream_res.error
    );
    match info_from_stream_res.value {
        Some(WitPtcValue::Json(v)) => {
            assert_eq!(v["pages"], json!(1));
            assert_eq!(v["title"], json!("Streamed Doc"));
        }
        other => panic!("expected Json record, got {other:?}"),
    }

    // 4. Write 2 PDFs into VFS, merge via WIT, then test `stream<string>` (`stream_pages`)
    let pdf2_res = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "pdf",
            "create_bytes",
            &json!({ "markdown": "# Page Two\n\nSecond page content.", "title": "Second" }),
            base_opts.clone(),
        )
        .await
        .unwrap();
    let pdf2_bytes = match pdf2_res.value {
        Some(WitPtcValue::Binary(b)) => b,
        other => panic!("expected Binary from create_bytes, got {other:?}"),
    };
    {
        let mut g = vfs.lock().unwrap();
        g.write_file("/work/a.pdf", &pdf1_bytes, WriteFileOptions::default())
            .unwrap();
        g.write_file("/work/b.pdf", &pdf2_bytes, WriteFileOptions::default())
            .unwrap();
    }

    let merge_res = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "pdf",
            "merge",
            &json!({ "inputs": ["a.pdf", "b.pdf"], "output": "/work/merged.pdf" }),
            base_opts.clone(),
        )
        .await
        .unwrap();
    assert!(merge_res.ok, "merge error: {:?}", merge_res.error);
    assert_eq!(merge_res.value, Some(WitPtcValue::Json(json!(2))));

    let pages_stream_res = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "pdf",
            "stream_pages",
            &json!({ "path": "merged.pdf" }),
            base_opts.clone(),
        )
        .await
        .unwrap();
    assert!(
        pages_stream_res.ok,
        "stream_pages error: {:?}",
        pages_stream_res.error
    );
    match pages_stream_res.value {
        Some(WitPtcValue::Json(Value::Array(pages))) => {
            assert_eq!(pages.len(), 2);
            assert!(pages[0].as_str().unwrap().contains("Streamed PDF body text."));
            assert!(pages[1].as_str().unwrap().contains("Second page content."));
        }
        other => panic!("expected Json array of strings from stream<string>, got {other:?}"),
    }

    // 5. Test zero-JSON raw `Val` fast path (`invoke_wit_ptc_vals`)
    let raw_out = engine
        .invoke_wit_ptc_vals(
            &comp,
            Arc::clone(&vfs),
            "pdf",
            "info",
            vec![Val::String("merged.pdf".to_string())],
            base_opts.clone(),
        )
        .await
        .expect("invoke_wit_ptc_vals");
    assert!(!raw_out.timed_out && !raw_out.aborted);
    let raw_dbg = format!("{:?}", raw_out.results[0]);
    assert!(raw_dbg.contains("(\"pages\", U32(2))"));

    // 6. Test structured WIT `Err(string)` propagation
    let missing_res = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "pdf",
            "info",
            &json!({ "path": "/work/does-not-exist.pdf" }),
            base_opts,
        )
        .await
        .unwrap();
    assert!(!missing_res.ok);
    assert!(missing_res.error.is_some());
}

#[tokio::test]
async fn wit_ptc_enforces_policy_vfs_and_abort_handle() {
    let engine = make_engine();
    let (comp, _) = engine
        .load_wit_ptc_file(&pdf_wasm_path(), WitPtcLoadOptions::default())
        .unwrap();

    // Seed a real PDF under /work/secret/top.pdf and wrap in PolicyVfs denying /work/secret
    let mut base_vfs = SqliteVfs::in_memory().unwrap();
    base_vfs
        .mkdir(
            "/work/secret",
            MkdirOptions { recursive: true, ..Default::default() },
        )
        .unwrap();
    let tmp_vfs: SharedVfs = Arc::new(Mutex::new(Box::new(SqliteVfs::in_memory().unwrap())));
    let pdf_res = engine
        .invoke_wit_ptc(
            &comp,
            tmp_vfs,
            "pdf",
            "create_bytes",
            &json!({ "markdown": "Classified" }),
            WitPtcInvokeOptions::default(),
        )
        .await
        .unwrap();
    let bytes = match pdf_res.value {
        Some(WitPtcValue::Binary(b)) => b,
        _ => panic!("expected binary"),
    };
    base_vfs
        .write_file("/work/secret/top.pdf", &bytes, WriteFileOptions::default())
        .unwrap();

    let policy_vfs = PolicyVfs::new(
        base_vfs,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![FsPolicyRule {
                prefix: "/work/secret".to_string(),
                access: FsAccessLevel::Deny,
            }],
            ..Default::default()
        },
    )
    .unwrap();
    let shared_policy_vfs: SharedVfs = Arc::new(Mutex::new(Box::new(policy_vfs)));

    let denied = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&shared_policy_vfs),
            "pdf",
            "info",
            &json!({ "path": "/work/secret/top.pdf" }),
            WitPtcInvokeOptions {
                cwd: "/work".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!denied.ok, "PolicyVfs deny must block WIT PTC read");

    // Pre-aborted ExecAbortHandle should fail immediately with aborted = true
    let abort = engine.create_abort_handle();
    abort.abort();
    let aborted = engine
        .invoke_wit_ptc(
            &comp,
            shared_policy_vfs,
            "pdf",
            "create_bytes",
            &json!({ "markdown": "Never runs" }),
            WitPtcInvokeOptions {
                abort_handle: Some(abort),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(aborted.aborted);
    assert!(!aborted.ok);
}

use serde_json::Value;
