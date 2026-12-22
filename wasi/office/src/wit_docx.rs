#[cfg(target_os = "wasi")]
#[unsafe(link_section = "nanocell:wit-source")]
#[used]
static EMBEDDED_DOCX_WIT_SOURCE: [u8; include_bytes!("../wit/docx.wit").len()] =
    *include_bytes!("../wit/docx.wit");

#[cfg(target_os = "wasi")]
pub mod bindings {
    wit_bindgen::generate!({
        world: "docx-exports",
        path: "wit/docx.wit",
        pub_export_macro: true,
    });
}

#[cfg(target_os = "wasi")]
pub struct DocxWitComponent;

#[cfg(target_os = "wasi")]
impl bindings::exports::nanocell::office::docx::Guest for DocxWitComponent {
    async fn info(
        path: String,
    ) -> Result<bindings::exports::nanocell::office::docx::DocxInfo, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let info = crate::docx::inspect_docx(&bytes)?;
        Ok(bindings::exports::nanocell::office::docx::DocxInfo {
            format: info.format.to_string(),
            title: info.metadata.title,
            author: info.metadata.creator,
            headings: info.headings,
            paragraph_count: info.paragraph_count as u32,
            table_count: info.table_count as u32,
            comment_count: info.comment_count as u32,
            media_files: info.media_files,
        })
    }

    async fn to_markdown(path: String, include_comments: bool) -> Result<String, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let fmt = crate::detect::detect_format(&bytes, Some(&path));
        if fmt == crate::detect::OfficeFormat::Doc {
            return crate::legacy::doc_to_markdown(&bytes);
        }
        let doc = crate::docx::parse_docx(&bytes, false)?;
        Ok(crate::docx::render_docx_markdown(&doc, include_comments))
    }

    async fn create_from_markdown(
        output: String,
        markdown: String,
        title: Option<String>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes =
            crate::docx::create_docx_from_input(markdown.as_bytes(), "input.md", title.as_deref())?;
        crate::util::write_bytes_output(Some(&output), &bytes)?;
        Ok(bytes.len() as u64)
    }

    async fn render_template(
        template_path: String,
        output: String,
        vars: Vec<bindings::exports::nanocell::office::docx::TemplateVar>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let tpl = crate::util::read_input_bytes(&template_path)?;
        let map: std::collections::BTreeMap<String, String> =
            vars.into_iter().map(|v| (v.key, v.value)).collect();
        let rendered = crate::docx::apply_docx_template(&tpl, &map)?;
        crate::util::write_bytes_output(Some(&output), &rendered)?;
        Ok(rendered.len() as u64)
    }
}
