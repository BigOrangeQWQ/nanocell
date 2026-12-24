crate::define_wit_component!(
    EMBEDDED_DIAGRAM_WIT_SOURCE,
    DiagramWitComponent,
    "diagram-exports",
    "wit/diagram.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::diagram as wit;
#[cfg(target_os = "wasi")]
use crate::util::{wit_read, wit_write_len};

#[cfg(target_os = "wasi")]
impl wit::Guest for DiagramWitComponent {
    async fn render_mermaid_svg(
        source: String,
        theme: Option<String>,
        background: Option<String>,
    ) -> Result<String, String> {
        nanocell_wasi_init_cwd::init_cwd();
        crate::diagram::render_mermaid_to_svg(&source, theme.as_deref(), background.as_deref())
    }

    async fn render_mermaid_file(
        input_path: String,
        output_path: String,
        theme: Option<String>,
        background: Option<String>,
        width: Option<u32>,
        height: Option<u32>,
        scale: Option<f32>,
        font_paths: Option<Vec<String>>,
    ) -> Result<u64, String> {
        let raw = wit_read(&input_path)?;
        let source = String::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
        let want_png = output_path.to_ascii_lowercase().ends_with(".png");
        let bytes = crate::diagram::render_mermaid_to_bytes(
            &source,
            want_png,
            theme.as_deref(),
            background.as_deref(),
            width,
            height,
            scale,
            &font_paths.unwrap_or_default(),
        )?;
        wit_write_len(&output_path, &bytes)
    }

    async fn render_mermaid_png_stream(
        source: String,
        theme: Option<String>,
        background: Option<String>,
        width: Option<u32>,
        height: Option<u32>,
        scale: Option<f32>,
        font_paths: Option<Vec<String>>,
    ) -> Result<wit_bindgen::StreamReader<u8>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::diagram::render_mermaid_to_bytes(
            &source,
            true,
            theme.as_deref(),
            background.as_deref(),
            width,
            height,
            scale,
            &font_paths.unwrap_or_default(),
        )?;
        Ok(crate::spawn_wit_byte_stream!(bindings, bytes))
    }

    async fn render_dot_svg(
        source: String,
        engine: Option<String>,
        format: Option<String>,
    ) -> Result<String, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let eng = engine.as_deref().unwrap_or("dot");
        let fmt = format.as_deref().unwrap_or("svg");
        crate::diagram::render_dot_to_text(
            &source,
            eng,
            fmt,
            &graphviz_pure::GlobalAttrs::default(),
        )
    }

    async fn render_dot_file(
        input_path: String,
        output_path: String,
        engine: Option<String>,
        format: Option<String>,
        dpi: Option<f32>,
        font_paths: Option<Vec<String>>,
    ) -> Result<u64, String> {
        let raw = wit_read(&input_path)?;
        let source = String::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
        let eng = engine.as_deref().unwrap_or("dot");
        let fmt = format.unwrap_or_else(|| {
            if output_path.to_ascii_lowercase().ends_with(".png") {
                "png".to_string()
            } else if output_path.to_ascii_lowercase().ends_with(".json") {
                "json".to_string()
            } else {
                "svg".to_string()
            }
        });
        let bytes = crate::diagram::render_dot_to_bytes(
            &source,
            eng,
            &fmt,
            &graphviz_pure::GlobalAttrs::default(),
            dpi,
            &font_paths.unwrap_or_default(),
        )?;
        wit_write_len(&output_path, &bytes)
    }

    async fn render_dot_png_stream(
        source: String,
        engine: Option<String>,
        dpi: Option<f32>,
        font_paths: Option<Vec<String>>,
    ) -> Result<wit_bindgen::StreamReader<u8>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let eng = engine.as_deref().unwrap_or("dot");
        let bytes = crate::diagram::render_dot_to_bytes(
            &source,
            eng,
            "png",
            &graphviz_pure::GlobalAttrs::default(),
            dpi,
            &font_paths.unwrap_or_default(),
        )?;
        Ok(crate::spawn_wit_byte_stream!(bindings, bytes))
    }
}
