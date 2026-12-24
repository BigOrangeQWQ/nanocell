//! End-to-end tests for generalized typed WASI 0.3 `stream<T>` reflection & true
//! incremental async guest streaming across `office` (`pdf`, `excel`, `render`,
//! `image`, `diagram`) and `typst` components.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use nanocell_engine::{
    EngineOptions, NanocellEngine, SharedVfs, WitPtcInvokeOptions, WitPtcLoadOptions, WitPtcValue,
};
use nanocell_vfs::{MkdirOptions, SqliteVfs, Vfs};
use serde_json::{Value, json};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn office_wasm(name: &str) -> PathBuf {
    repo_root()
        .join("packages/toolbox-office/wasm")
        .join(format!("{name}.wasm"))
}

fn typst_wasm() -> PathBuf {
    repo_root().join("packages/toolbox-typst/wasm/typst.wasm")
}

fn make_engine() -> NanocellEngine {
    NanocellEngine::new(EngineOptions {
        wasm_dir: None,
        aot_cache: true,
        aot_cache_dir: Some(std::env::temp_dir().join("nanocell-wit-stream-e2e-aot")),
        ..Default::default()
    })
    .expect("create NanocellEngine")
}

fn make_vfs() -> SharedVfs {
    let mut vfs = SqliteVfs::in_memory().expect("open sqlite vfs");
    vfs.mkdir(
        "/work",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .expect("mkdir /work");
    Arc::new(Mutex::new(Box::new(vfs)))
}

#[tokio::test]
async fn excel_stream_rows_streams_typed_list_string_batches() {
    let wasm = office_wasm("excel");
    if !wasm.exists() {
        eprintln!("skipping: {} not present", wasm.display());
        return;
    }
    let engine = make_engine();
    let (comp, _) = engine
        .load_wit_ptc_file(&wasm, WitPtcLoadOptions::default())
        .expect("load excel.wasm");

    let spec = comp
        .get_function("excel", "stream_rows")
        .expect("excel.stream_rows should be reflected");
    assert!(spec.returns_stream);
    assert!(!spec.returns_binary);

    let vfs = make_vfs();
    let opts = WitPtcInvokeOptions {
        cwd: "/work".to_string(),
        ..Default::default()
    };

    // Build an .xlsx with 150 rows (> 2 async batches of 64 rows)
    let mut csv = String::from("id,name,score\n");
    for i in 1..=150 {
        csv.push_str(&format!("{i},row_{i},{}\n", i * 10));
    }
    let create_res = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "excel",
            "create_from_csv",
            &json!({
                "output": "/work/data.xlsx",
                "csv_text": csv,
                "header_bold": true
            }),
            opts.clone(),
        )
        .await
        .expect("create_from_csv");
    assert!(create_res.ok, "create_from_csv error: {:?}", create_res.error);

    // Stream all 151 rows (header + 150 data rows) via `stream<list<string>>`
    let stream_res = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "excel",
            "stream_rows",
            &json!({ "path": "data.xlsx" }),
            opts.clone(),
        )
        .await
        .expect("stream_rows");
    assert!(stream_res.ok, "stream_rows error: {:?}", stream_res.error);
    match stream_res.value {
        Some(WitPtcValue::Json(Value::Array(rows))) => {
            assert_eq!(rows.len(), 151);
            assert_eq!(rows[0], json!(["id", "name", "score"]));
            assert_eq!(rows[1], json!(["1", "row_1", "10"]));
            assert_eq!(rows[150], json!(["150", "row_150", "1500"]));
        }
        other => panic!("expected Json array of string arrays, got {other:?}"),
    }

    // Stream with `limit: 5`
    let limited = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "excel",
            "stream_rows",
            &json!({ "path": "data.xlsx", "limit": 5 }),
            opts,
        )
        .await
        .expect("stream_rows limited");
    assert!(limited.ok);
    match limited.value {
        Some(WitPtcValue::Json(Value::Array(rows))) => assert_eq!(rows.len(), 5),
        other => panic!("expected 5 rows, got {other:?}"),
    }
}

#[tokio::test]
async fn image_render_and_diagram_stream_roundtrips_without_vfs_writes() {
    let image_path = office_wasm("image");
    let render_path = office_wasm("render");
    let diagram_path = office_wasm("diagram");
    if !image_path.exists() || !render_path.exists() || !diagram_path.exists() {
        eprintln!("skipping: office stream wasm components not present");
        return;
    }

    let engine = make_engine();
    let vfs = make_vfs();
    let opts = WitPtcInvokeOptions {
        cwd: "/work".to_string(),
        ..Default::default()
    };

    // 1. image: generate_qr_stream (PNG stream<u8>) -> info_from_stream (stream<u8>)
    let (img_comp, _) = engine
        .load_wit_ptc_file(&image_path, WitPtcLoadOptions::default())
        .expect("load image.wasm");
    let qr_res = engine
        .invoke_wit_ptc(
            &img_comp,
            Arc::clone(&vfs),
            "image",
            "generate_qr_stream",
            &json!({ "text": "https://nanocell.dev", "format": "png", "size": 128 }),
            opts.clone(),
        )
        .await
        .expect("generate_qr_stream");
    assert!(qr_res.ok, "qr error: {:?}", qr_res.error);
    let png_bytes = match qr_res.value {
        Some(WitPtcValue::Binary(b)) => b,
        other => panic!("expected Binary PNG, got {other:?}"),
    };
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let mut info_opts = opts.clone();
    info_opts.binary_input = Some(png_bytes);
    let info_res = engine
        .invoke_wit_ptc(
            &img_comp,
            Arc::clone(&vfs),
            "image",
            "info_from_stream",
            &json!({}),
            info_opts,
        )
        .await
        .expect("info_from_stream");
    assert!(info_res.ok, "info_from_stream error: {:?}", info_res.error);
    match info_res.value {
        Some(WitPtcValue::Json(v)) => {
            assert_eq!(v["format"], json!("png"));
            assert!(v["width"].as_u64().unwrap_or(0) >= 64);
        }
        other => panic!("expected Json image-info, got {other:?}"),
    }

    // 2. render: render_svg_from_stream (full-duplex stream<u8> -> stream<u8>)
    let (render_comp, _) = engine
        .load_wit_ptc_file(&render_path, WitPtcLoadOptions::default())
        .expect("load render.wasm");
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect width="64" height="64" fill="red"/></svg>"#;
    let mut svg_opts = opts.clone();
    svg_opts.binary_input = Some(svg.to_vec());
    let render_res = engine
        .invoke_wit_ptc(
            &render_comp,
            Arc::clone(&vfs),
            "render",
            "render_svg_from_stream",
            &json!({}),
            svg_opts,
        )
        .await
        .expect("render_svg_from_stream");
    assert!(
        render_res.ok,
        "render_svg_from_stream error: {:?}",
        render_res.error
    );
    match render_res.value {
        Some(WitPtcValue::Binary(b)) => assert!(b.starts_with(b"\x89PNG\r\n\x1a\n")),
        other => panic!("expected Binary PNG, got {other:?}"),
    }

    // 3. diagram: render_mermaid_png_stream & render_dot_png_stream
    let (diag_comp, _) = engine
        .load_wit_ptc_file(&diagram_path, WitPtcLoadOptions::default())
        .expect("load diagram.wasm");
    let mmd_res = engine
        .invoke_wit_ptc(
            &diag_comp,
            Arc::clone(&vfs),
            "diagram",
            "render_mermaid_png_stream",
            &json!({ "source": "graph LR\n  A --> B" }),
            opts.clone(),
        )
        .await
        .expect("render_mermaid_png_stream");
    assert!(mmd_res.ok, "mermaid png stream error: {:?}", mmd_res.error);
    match mmd_res.value {
        Some(WitPtcValue::Binary(b)) => assert!(b.starts_with(b"\x89PNG\r\n\x1a\n")),
        other => panic!("expected Binary PNG, got {other:?}"),
    }

    let dot_res = engine
        .invoke_wit_ptc(
            &diag_comp,
            Arc::clone(&vfs),
            "diagram",
            "render_dot_png_stream",
            &json!({ "source": "digraph G { a -> b; }" }),
            opts,
        )
        .await
        .expect("render_dot_png_stream");
    assert!(dot_res.ok, "dot png stream error: {:?}", dot_res.error);
    match dot_res.value {
        Some(WitPtcValue::Binary(b)) => assert!(b.starts_with(b"\x89PNG\r\n\x1a\n")),
        other => panic!("expected Binary PNG, got {other:?}"),
    }
}

#[tokio::test]
async fn typst_compile_svg_stream_and_pdf_stream_backpressure() {
    let wasm = typst_wasm();
    if !wasm.exists() {
        eprintln!("skipping: {} not present", wasm.display());
        return;
    }
    let engine = make_engine();
    let (comp, _) = engine
        .load_wit_ptc_file(&wasm, WitPtcLoadOptions::default())
        .expect("load typst.wasm");

    let spec = comp
        .get_function("typst", "compile_svg_stream")
        .expect("typst.compile_svg_stream");
    assert!(spec.returns_stream);

    let vfs = make_vfs();
    let opts = WitPtcInvokeOptions {
        cwd: "/work".to_string(),
        ..Default::default()
    };

    let src = "= Page 1\nHello\n#pagebreak()\n= Page 2\nWorld\n#pagebreak()\n= Page 3\nDone";
    let svg_res = engine
        .invoke_wit_ptc(
            &comp,
            Arc::clone(&vfs),
            "typst",
            "compile_svg_stream",
            &json!({ "source": src, "font_dirs": [] }),
            opts.clone(),
        )
        .await
        .expect("compile_svg_stream");
    assert!(svg_res.ok, "compile_svg_stream error: {:?}", svg_res.error);
    match svg_res.value {
        Some(WitPtcValue::Json(Value::Array(pages))) => {
            assert_eq!(pages.len(), 3);
            for p in &pages {
                assert!(p.as_str().unwrap_or("").contains("<svg"));
            }
        }
        other => panic!("expected 3 SVG strings, got {other:?}"),
    }

    // Verify `max_stream_bytes` triggers `StreamResult::Dropped` backpressure cleanly
    let mut capped_opts = opts;
    capped_opts.max_stream_bytes = 256;
    let pdf_res = engine
        .invoke_wit_ptc(
            &comp,
            vfs,
            "typst",
            "compile_pdf_stream",
            &json!({ "source": src, "font_dirs": [] }),
            capped_opts,
        )
        .await
        .expect("compile_pdf_stream capped");
    assert!(pdf_res.ok);
    match pdf_res.value {
        Some(WitPtcValue::Binary(b)) => {
            assert_eq!(b.len(), 256);
            assert!(b.starts_with(b"%PDF-"));
        }
        other => panic!("expected capped 256-byte binary, got {other:?}"),
    }
}
