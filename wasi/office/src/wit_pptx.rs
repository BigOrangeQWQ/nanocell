#[cfg(target_os = "wasi")]
#[unsafe(link_section = "nanocell:wit-source")]
#[used]
static EMBEDDED_PPTX_WIT_SOURCE: [u8; include_bytes!("../wit/pptx.wit").len()] =
    *include_bytes!("../wit/pptx.wit");

#[cfg(target_os = "wasi")]
pub mod bindings {
    wit_bindgen::generate!({
        world: "pptx-exports",
        path: "wit/pptx.wit",
        pub_export_macro: true,
    });
}

#[cfg(target_os = "wasi")]
pub struct PptxWitComponent;

#[cfg(target_os = "wasi")]
impl bindings::exports::nanocell::office::pptx::Guest for PptxWitComponent {
    async fn info(
        path: String,
    ) -> Result<bindings::exports::nanocell::office::pptx::PptxInfo, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let info = crate::pptx::inspect_pptx(&bytes)?;
        Ok(bindings::exports::nanocell::office::pptx::PptxInfo {
            format: info.format.to_string(),
            title: info.metadata.title,
            author: info.metadata.creator,
            slide_count: info.slide_count as u32,
            slides: info
                .slides
                .into_iter()
                .map(|s| bindings::exports::nanocell::office::pptx::SlideSummary {
                    index: s.index as u32,
                    title: s.title,
                    has_notes: s.has_notes,
                    table_count: s.table_count as u32,
                })
                .collect(),
            media_files: info.media_files,
        })
    }

    async fn to_markdown(
        path: String,
        slides: Option<String>,
        include_notes: bool,
    ) -> Result<String, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let fmt = crate::detect::detect_format(&bytes, Some(&path));
        if fmt == crate::detect::OfficeFormat::Ppt {
            return crate::legacy::ppt_to_markdown(&bytes, slides.as_deref());
        }
        let doc = crate::pptx::parse_pptx(&bytes, slides.as_deref())?;
        Ok(crate::pptx::render_pptx_markdown(&doc, include_notes))
    }

    async fn create_from_markdown(output: String, markdown: String) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::pptx::create_pptx_from_input(markdown.as_bytes(), "input.md")?;
        crate::util::write_bytes_output(Some(&output), &bytes)?;
        Ok(bytes.len() as u64)
    }

    async fn render_template(
        template_path: String,
        output: String,
        vars: Vec<bindings::exports::nanocell::office::pptx::TemplateVar>,
        keep_slides: Option<String>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let tpl = crate::util::read_input_bytes(&template_path)?;
        let map: std::collections::BTreeMap<String, String> =
            vars.into_iter().map(|v| (v.key, v.value)).collect();
        let rendered = crate::pptx::apply_pptx_template(&tpl, &map, keep_slides.as_deref())?;
        crate::util::write_bytes_output(Some(&output), &rendered)?;
        Ok(rendered.len() as u64)
    }
}
