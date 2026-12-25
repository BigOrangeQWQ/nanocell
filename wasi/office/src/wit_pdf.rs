crate::define_wit_component!(
    EMBEDDED_PDF_WIT_SOURCE,
    PdfWitComponent,
    "pdf-exports",
    "wit/pdf.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::pdf as wit;
#[cfg(target_os = "wasi")]
use crate::util::wit_read;

crate::impl_wit_from!(crate::pdf::PdfInfo => wit::PdfInfo | i {
    version,
    pages: i.pages as u32,
    encrypted,
    title: i.metadata.title,
    author: i.metadata.author,
    outlines,
    form_field_count: i.form_field_count as u32,
});

crate::impl_wit_from!(crate::pdf::PdfPageText => wit::PageText | p { page, text });

#[cfg(target_os = "wasi")]
impl wit::Guest for PdfWitComponent {
    async fn info(path: String) -> Result<wit::PdfInfo, String> {
        Ok(crate::pdf::inspect_pdf(&wit_read(&path)?)?.into())
    }

    async fn info_from_stream(data: wit_bindgen::StreamReader<u8>) -> Result<wit::PdfInfo, String> {
        let raw =
            crate::util::collect_stream_bounded(data, crate::util::MAX_WIT_STREAM_INPUT_BYTES)
                .await?;
        let bytes = crate::util::maybe_decompress(raw)?;
        Ok(crate::pdf::inspect_pdf(&bytes)?.into())
    }

    async fn extract_text(
        path: String,
        pages: Option<String>,
    ) -> Result<Vec<wit::PageText>, String> {
        Ok(crate::pdf::extract_pdf_pages(&wit_read(&path)?, pages.as_deref())?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn stream_pages(path: String) -> Result<wit_bindgen::StreamReader<String>, String> {
        let bytes = wit_read(&path)?;
        let (doc, pages) = crate::pdf::prepare_pdf_page_extraction(&bytes, None)?;
        let (mut tx, rx) = bindings::wit_stream::new();
        wit_bindgen::spawn_local(async move {
            for p in pages {
                let text = crate::pdf::extract_single_pdf_page_text(&doc, p);
                if tx.write_one(text).await.is_some() {
                    break;
                }
            }
        });
        Ok(rx)
    }

    async fn merge(inputs: Vec<String>, output: String) -> Result<u32, String> {
        nanocell_wasi_init_cwd::init_cwd();
        crate::pdf::merge_pdf_files_to_path(&inputs, &output)
    }

    async fn create_bytes(markdown: String, title: Option<String>) -> Result<Vec<u8>, String> {
        crate::pdf::create_pdf_from_text(&markdown, title.as_deref())
    }

    async fn create_pdf_stream(
        markdown: String,
        title: Option<String>,
    ) -> Result<wit_bindgen::StreamReader<u8>, String> {
        let bytes = crate::pdf::create_pdf_from_text(&markdown, title.as_deref())?;
        Ok(crate::spawn_wit_byte_stream!(bindings, bytes))
    }

    async fn watermark(
        path: String,
        output: String,
        text: String,
        pages: Option<String>,
        opacity: Option<f32>,
        angle: Option<f32>,
        font_size: Option<f32>,
        color: Option<String>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        crate::pdf::watermark_pdf_to_path(
            &path,
            &output,
            &text,
            pages.as_deref(),
            opacity.unwrap_or(0.25),
            angle.unwrap_or(45.0),
            font_size.unwrap_or(48.0),
            color.as_deref().unwrap_or("#888888"),
        )
    }

    async fn stamp(
        path: String,
        image_path: String,
        output: String,
        pages: Option<String>,
        x: f32,
        y: f32,
        width: Option<f32>,
        height: Option<f32>,
        opacity: Option<f32>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        crate::pdf::stamp_pdf_to_path(
            &path,
            &image_path,
            &output,
            pages.as_deref(),
            x,
            y,
            width,
            height,
            opacity.unwrap_or(0.95),
        )
    }
}
