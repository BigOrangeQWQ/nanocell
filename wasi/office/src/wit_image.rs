crate::define_wit_component!(
    EMBEDDED_IMAGE_WIT_SOURCE,
    ImageWitComponent,
    "image-exports",
    "wit/image.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::image as wit;
#[cfg(target_os = "wasi")]
use crate::util::{wit_read, wit_read_all, wit_write_len};

crate::impl_wit_from!(crate::img::ImageInfo => wit::ImageInfo | i {
    format, width, height, color_type, bytes: i.bytes as u64,
});

crate::impl_wit_from!(crate::img::BarcodeResult => wit::BarcodeResult | b {
    format, text,
});

#[cfg(target_os = "wasi")]
impl wit::Guest for ImageWitComponent {
    async fn info(path: String) -> Result<wit::ImageInfo, String> {
        Ok(crate::img::inspect_image(&wit_read(&path)?)?.into())
    }

    async fn resize(
        path: String,
        output: String,
        width: Option<u32>,
        height: Option<u32>,
        exact: bool,
        quality: Option<u8>,
    ) -> Result<u64, String> {
        let out = crate::img::resize_image_bytes(
            &wit_read(&path)?,
            &output,
            width,
            height,
            exact,
            quality.unwrap_or(85),
        )?;
        wit_write_len(&output, &out)
    }

    async fn convert(path: String, output: String, quality: Option<u8>) -> Result<u64, String> {
        let out = crate::img::convert_image_bytes(&wit_read(&path)?, &output, quality.unwrap_or(85))?;
        wit_write_len(&output, &out)
    }

    async fn images_to_pdf(inputs: Vec<String>, output: String) -> Result<u32, String> {
        let pdf = crate::img::images_to_pdf_bytes(&wit_read_all(&inputs)?)?;
        wit_write_len(&output, &pdf)?;
        Ok(inputs.len() as u32)
    }

    async fn generate_qr(text: String, output: String, size: Option<u32>) -> Result<u64, String> {
        let dim = size.unwrap_or(256);
        let bytes = if output.to_ascii_lowercase().ends_with(".png") {
            crate::img::generate_qr_png(&text, dim)?
        } else {
            crate::img::generate_qr_svg(&text, dim)?.into_bytes()
        };
        wit_write_len(&output, &bytes)
    }

    async fn decode_barcodes(path: String) -> Result<Vec<wit::BarcodeResult>, String> {
        let results = crate::img::decode_barcodes_from_bytes(&wit_read(&path)?)?;
        Ok(results.into_iter().map(Into::into).collect())
    }
}
