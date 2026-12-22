crate::define_wit_component!(
    EMBEDDED_PPTX_WIT_SOURCE,
    PptxWitComponent,
    "pptx-exports",
    "wit/pptx.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::pptx as wit;
#[cfg(target_os = "wasi")]
use crate::util::{wit_read, wit_write_len};

crate::impl_wit_from!(crate::pptx::PptxSlideSummary => wit::SlideSummary | s {
    index: s.index as u32, title, has_notes, table_count: s.table_count as u32,
});

crate::impl_wit_from!(crate::pptx::PptxInfo => wit::PptxInfo | i {
    format: i.format.to_string(),
    title: i.metadata.title,
    author: i.metadata.creator,
    slide_count: i.slide_count as u32,
    slides: i.slides.into_iter().map(Into::into).collect(),
    media_files,
});

#[cfg(target_os = "wasi")]
impl wit::Guest for PptxWitComponent {
    async fn info(path: String) -> Result<wit::PptxInfo, String> {
        Ok(crate::pptx::inspect_pptx(&wit_read(&path)?)?.into())
    }

    async fn to_markdown(
        path: String,
        slides: Option<String>,
        include_notes: bool,
    ) -> Result<String, String> {
        let bytes = wit_read(&path)?;
        if crate::detect::detect_format(&bytes, Some(&path)) == crate::detect::OfficeFormat::Ppt {
            return crate::legacy::ppt_to_markdown(&bytes, slides.as_deref());
        }
        Ok(crate::pptx::render_pptx_markdown(
            &crate::pptx::parse_pptx(&bytes, slides.as_deref())?,
            include_notes,
        ))
    }

    async fn create_from_markdown(output: String, markdown: String) -> Result<u64, String> {
        let bytes = crate::pptx::create_pptx_from_input(markdown.as_bytes(), "input.md")?;
        wit_write_len(&output, &bytes)
    }

    async fn render_template(
        template_path: String,
        output: String,
        vars: Vec<wit::TemplateVar>,
        keep_slides: Option<String>,
    ) -> Result<u64, String> {
        let map = vars.into_iter().map(|v| (v.key, v.value)).collect();
        let rendered = crate::pptx::apply_pptx_template(
            &wit_read(&template_path)?,
            &map,
            keep_slides.as_deref(),
        )?;
        wit_write_len(&output, &rendered)
    }
}
