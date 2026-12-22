#[cfg(target_os = "wasi")]
#[unsafe(link_section = "nanocell:wit-source")]
#[used]
static EMBEDDED_OFFICE_WIT_SOURCE: [u8; include_bytes!("../wit/office.wit").len()] =
    *include_bytes!("../wit/office.wit");

#[cfg(target_os = "wasi")]
pub mod bindings {
    wit_bindgen::generate!({
        world: "office-exports",
        path: "wit/office.wit",
        pub_export_macro: true,
    });
}

#[cfg(target_os = "wasi")]
pub struct OfficeWitComponent;

#[cfg(target_os = "wasi")]
impl bindings::exports::nanocell::office::office::Guest for OfficeWitComponent {
    async fn detect_format(path: String) -> Result<String, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let fmt = crate::detect::detect_format(&bytes, Some(&path));
        Ok(fmt.as_str().to_string())
    }

    async fn to_markdown(
        path: String,
        pages_or_slides: Option<String>,
        sheet: Option<String>,
    ) -> Result<bindings::exports::nanocell::office::office::ConvertedDoc, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let fmt = crate::detect::detect_format(&bytes, Some(&path));
        let markdown = match fmt {
            crate::detect::OfficeFormat::Pdf => {
                crate::pdf::to_markdown(&bytes, pages_or_slides.as_deref())?
            }
            crate::detect::OfficeFormat::Docx => crate::docx::to_markdown(&bytes)?,
            crate::detect::OfficeFormat::Pptx => {
                crate::pptx::to_markdown(&bytes, pages_or_slides.as_deref())?
            }
            crate::detect::OfficeFormat::Xlsx
            | crate::detect::OfficeFormat::Xls
            | crate::detect::OfficeFormat::Ods => {
                crate::excel::to_markdown(&bytes, sheet.as_deref())?
            }
            crate::detect::OfficeFormat::Doc => crate::legacy::doc_to_markdown(&bytes)?,
            crate::detect::OfficeFormat::Ppt => {
                crate::legacy::ppt_to_markdown(&bytes, pages_or_slides.as_deref())?
            }
            crate::detect::OfficeFormat::Html => crate::docconv::html_to_markdown(&bytes)?,
            crate::detect::OfficeFormat::Rtf => crate::docconv::rtf_to_markdown(&bytes)?,
            crate::detect::OfficeFormat::Odt => crate::docconv::odt_to_markdown(&bytes)?,
            crate::detect::OfficeFormat::Unknown => {
                return Err(format!("unsupported document format for '{path}'"));
            }
        };
        Ok(bindings::exports::nanocell::office::office::ConvertedDoc {
            format: fmt.as_str().to_string(),
            markdown,
        })
    }
}
