#[cfg(target_os = "wasi")]
#[unsafe(link_section = "nanocell:wit-source")]
#[used]
static EMBEDDED_IMAGE_WIT_SOURCE: [u8; include_bytes!("../wit/image.wit").len()] =
    *include_bytes!("../wit/image.wit");

#[cfg(target_os = "wasi")]
pub mod bindings {
    wit_bindgen::generate!({
        world: "image-exports",
        path: "wit/image.wit",
        pub_export_macro: true,
    });
}

#[cfg(target_os = "wasi")]
pub struct ImageWitComponent;

#[cfg(target_os = "wasi")]
impl bindings::exports::nanocell::office::image::Guest for ImageWitComponent {
    async fn info(
        path: String,
    ) -> Result<bindings::exports::nanocell::office::image::ImageInfo, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let info = crate::img::inspect_image(&bytes)?;
        Ok(bindings::exports::nanocell::office::image::ImageInfo {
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
        let mut raw = Vec::with_capacity(inputs.len());
        for p in &inputs {
            raw.push(crate::util::read_input_bytes(p)?);
        }
        let pdf = crate::img::images_to_pdf_bytes(&raw)?;
        crate::util::write_bytes_output(Some(&output), &pdf)?;
        Ok(inputs.len() as u32)
    }

    async fn generate_qr(
        text: String,
        output: String,
        size: Option<u32>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let dim = size.unwrap_or(256);
        if output.to_ascii_lowercase().ends_with(".png") {
            let png = crate::img::generate_qr_png(&text, dim)?;
            crate::util::write_bytes_output(Some(&output), &png)?;
            Ok(png.len() as u64)
        } else {
            let svg = crate::img::generate_qr_svg(&text, dim)?;
            crate::util::write_text_output(Some(&output), &svg)?;
            Ok(svg.len() as u64)
        }
    }
}
