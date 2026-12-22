crate::define_wit_component!(
    EMBEDDED_DOCX_WIT_SOURCE,
    DocxWitComponent,
    "docx-exports",
    "wit/docx.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::docx as wit;

#[cfg(target_os = "wasi")]
impl wit::Guest for DocxWitComponent {
    async fn info(path: String) -> Result<wit::DocxInfo, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let info = crate::docx::inspect_docx(&bytes)?;
        Ok(wit::DocxInfo {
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
        if crate::detect::detect_format(&bytes, Some(&path)) == crate::detect::OfficeFormat::Doc {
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
        vars: Vec<wit::TemplateVar>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let tpl = crate::util::read_input_bytes(&template_path)?;
        let map = vars.into_iter().map(|v| (v.key, v.value)).collect();
        let rendered = crate::docx::apply_docx_template(&tpl, &map)?;
        crate::util::write_bytes_output(Some(&output), &rendered)?;
        Ok(rendered.len() as u64)
    }
}
