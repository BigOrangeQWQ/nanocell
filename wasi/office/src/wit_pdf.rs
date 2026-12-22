#[cfg(target_os = "wasi")]
#[unsafe(link_section = "nanocell:wit-source")]
#[used]
static EMBEDDED_PDF_WIT_SOURCE: [u8; include_bytes!("../wit/pdf.wit").len()] =
    *include_bytes!("../wit/pdf.wit");

#[cfg(target_os = "wasi")]
pub mod bindings {
    wit_bindgen::generate!({
        world: "pdf-exports",
        path: "wit/pdf.wit",
        pub_export_macro: true,
    });
}

#[cfg(target_os = "wasi")]
pub struct PdfWitComponent;

#[cfg(target_os = "wasi")]
fn to_wit_info(info: crate::pdf::PdfInfo) -> bindings::exports::nanocell::office::pdf::PdfInfo {
    bindings::exports::nanocell::office::pdf::PdfInfo {
        version: info.version,
        pages: info.pages as u32,
        encrypted: info.encrypted,
        title: info.metadata.title,
        author: info.metadata.author,
        outlines: info.outlines,
        form_field_count: info.form_field_count as u32,
    }
}

#[cfg(target_os = "wasi")]
impl bindings::exports::nanocell::office::pdf::Guest for PdfWitComponent {
    async fn info(
        path: String,
    ) -> Result<bindings::exports::nanocell::office::pdf::PdfInfo, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let info = crate::pdf::inspect_pdf(&bytes)?;
        Ok(to_wit_info(info))
    }

    async fn info_from_stream(
        data: wit_bindgen::StreamReader<u8>,
    ) -> Result<bindings::exports::nanocell::office::pdf::PdfInfo, String> {
        let raw = data.collect().await;
        let bytes = crate::util::maybe_decompress(raw)?;
        let info = crate::pdf::inspect_pdf(&bytes)?;
        Ok(to_wit_info(info))
    }

    async fn extract_text(
        path: String,
        pages: Option<String>,
    ) -> Result<Vec<bindings::exports::nanocell::office::pdf::PageText>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let items = crate::pdf::extract_pdf_pages(&bytes, pages.as_deref())?;
        Ok(items
            .into_iter()
            .map(|p| bindings::exports::nanocell::office::pdf::PageText {
                page: p.page,
                text: p.text,
            })
            .collect())
    }

    async fn stream_pages(path: String) -> Result<wit_bindgen::StreamReader<String>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let items = crate::pdf::extract_pdf_pages(&bytes, None)?;
        let page_texts: Vec<String> = items.into_iter().map(|p| p.text).collect();
        let (mut tx, rx) = bindings::wit_stream::new();
        wit_bindgen::spawn_local(async move {
            let _ = tx.write_all(page_texts).await;
        });
        Ok(rx)
    }

    async fn merge(inputs: Vec<String>, output: String) -> Result<u32, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let mut raw_inputs = Vec::with_capacity(inputs.len());
        for p in &inputs {
            raw_inputs.push(crate::util::read_input_bytes(p)?);
        }
        let merged = crate::pdf::merge_pdfs(&raw_inputs)?;
        let info = crate::pdf::inspect_pdf(&merged)?;
        crate::util::write_bytes_output(Some(&output), &merged)?;
        Ok(info.pages as u32)
    }

    async fn create_bytes(markdown: String, title: Option<String>) -> Result<Vec<u8>, String> {
        crate::pdf::create_pdf_from_text(&markdown, title.as_deref())
    }

    async fn create_pdf_stream(
        markdown: String,
        title: Option<String>,
    ) -> Result<wit_bindgen::StreamReader<u8>, String> {
        let bytes = crate::pdf::create_pdf_from_text(&markdown, title.as_deref())?;
        let (mut tx, rx) = bindings::wit_stream::new();
        wit_bindgen::spawn_local(async move {
            let _ = tx.write_all(bytes).await;
        });
        Ok(rx)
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
        let bytes = crate::util::read_input_bytes(&path)?;
        let out = crate::pdf::watermark_pdf(
            &bytes,
            &text,
            pages.as_deref(),
            opacity.unwrap_or(0.25),
            angle.unwrap_or(45.0),
            font_size.unwrap_or(48.0),
            color.as_deref().unwrap_or("#888888"),
        )?;
        crate::util::write_bytes_output(Some(&output), &out)?;
        Ok(out.len() as u64)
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
        let pdf_bytes = crate::util::read_input_bytes(&path)?;
        let img_bytes = crate::util::read_input_bytes(&image_path)?;
        let out = crate::pdf::stamp_pdf(
            &pdf_bytes,
            &img_bytes,
            pages.as_deref(),
            x,
            y,
            width,
            height,
            opacity.unwrap_or(0.95),
        )?;
        crate::util::write_bytes_output(Some(&output), &out)?;
        Ok(out.len() as u64)
    }
}
