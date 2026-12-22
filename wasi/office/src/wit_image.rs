crate::define_wit_component!(
    EMBEDDED_IMAGE_WIT_SOURCE,
    ImageWitComponent,
    "image-exports",
    "wit/image.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::image as wit;

#[cfg(target_os = "wasi")]
impl wit::Guest for ImageWitComponent {
    async fn info(path: String) -> Result<wit::ImageInfo, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let info = crate::img::inspect_image(&bytes)?;
        Ok(wit::ImageInfo {
            format: info.format,
            width: info.width,
            height: info.height,
            color_type: info.color_type,
            bytes: info.bytes as u64,
        })
    }

    async fn resize(
        path: String,
        output: String,
        width: Option<u32>,
        height: Option<u32>,
        exact: bool,
        quality: Option<u8>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let out = crate::img::resize_image_bytes(
            &bytes,
            &output,
            width,
            height,
            exact,
            quality.unwrap_or(85),
        )?;
        crate::util::write_bytes_output(Some(&output), &out)?;
        Ok(out.len() as u64)
    }

    async fn convert(path: String, output: String, quality: Option<u8>) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let out = crate::img::convert_image_bytes(&bytes, &output, quality.unwrap_or(85))?;
        crate::util::write_bytes_output(Some(&output), &out)?;
        Ok(out.len() as u64)
    }

    async fn images_to_pdf(inputs: Vec<String>, output: String) -> Result<u32, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let raw = crate::util::read_all_inputs(&inputs)?;
        let pdf = crate::img::images_to_pdf_bytes(&raw)?;
        crate::util::write_bytes_output(Some(&output), &pdf)?;
        Ok(inputs.len() as u32)
    }

    async fn generate_qr(text: String, output: String, size: Option<u32>) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let dim = size.unwrap_or(256);
        let len = if output.to_ascii_lowercase().ends_with(".png") {
            let png = crate::img::generate_qr_png(&text, dim)?;
            crate::util::write_bytes_output(Some(&output), &png)?;
            png.len()
        } else {
            let svg = crate::img::generate_qr_svg(&text, dim)?;
            crate::util::write_text_output(Some(&output), &svg)?;
            svg.len()
        };
        Ok(len as u64)
    }
}
