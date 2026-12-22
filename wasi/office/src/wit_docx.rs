crate::define_wit_component!(
    EMBEDDED_DOCX_WIT_SOURCE,
    DocxWitComponent,
    "docx-exports",
    "wit/docx.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::docx as wit;
#[cfg(target_os = "wasi")]
use crate::util::{wit_read, wit_write_len};

crate::impl_wit_from!(crate::docx::DocxInfo => wit::DocxInfo | i {
    format: i.format.to_string(),
    title: i.metadata.title,
    author: i.metadata.creator,
    headings,
    paragraph_count: i.paragraph_count as u32,
    table_count: i.table_count as u32,
    comment_count: i.comment_count as u32,
    media_files,
});

#[cfg(target_os = "wasi")]
impl wit::Guest for DocxWitComponent {
    async fn info(path: String) -> Result<wit::DocxInfo, String> {
        Ok(crate::docx::inspect_docx(&wit_read(&path)?)?.into())
    }

    async fn to_markdown(path: String, include_comments: bool) -> Result<String, String> {
        let bytes = wit_read(&path)?;
        if crate::detect::detect_format(&bytes, Some(&path)) == crate::detect::OfficeFormat::Doc {
            return crate::legacy::doc_to_markdown(&bytes);
        }
        Ok(crate::docx::render_docx_markdown(
            &crate::docx::parse_docx(&bytes, false)?,
            include_comments,
        ))
    }

    async fn create_from_markdown(
        output: String,
        markdown: String,
        title: Option<String>,
    ) -> Result<u64, String> {
        let bytes =
            crate::docx::create_docx_from_input(markdown.as_bytes(), "input.md", title.as_deref())?;
        wit_write_len(&output, &bytes)
    }

    async fn render_template(
        template_path: String,
        output: String,
        vars: Vec<wit::TemplateVar>,
    ) -> Result<u64, String> {
        let map = vars.into_iter().map(|v| (v.key, v.value)).collect();
        let rendered = crate::docx::apply_docx_template(&wit_read(&template_path)?, &map)?;
        wit_write_len(&output, &rendered)
    }
}
