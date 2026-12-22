crate::define_wit_component!(
    EMBEDDED_OFFICE_WIT_SOURCE,
    OfficeWitComponent,
    "office-exports",
    "wit/office.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::office as wit;
#[cfg(target_os = "wasi")]
use crate::util::wit_read;

#[cfg(target_os = "wasi")]
impl wit::Guest for OfficeWitComponent {
    async fn detect_format(path: String) -> Result<String, String> {
        let bytes = wit_read(&path)?;
        Ok(crate::detect::detect_format(&bytes, Some(&path))
            .as_str()
            .to_string())
    }

    async fn to_markdown(
        path: String,
        pages_or_slides: Option<String>,
        sheet: Option<String>,
    ) -> Result<wit::ConvertedDoc, String> {
        let bytes = wit_read(&path)?;
        let fmt = crate::detect::detect_format(&bytes, Some(&path));
        let markdown = crate::office::convert_to_markdown(
            fmt,
            &bytes,
            pages_or_slides.as_deref(),
            sheet.as_deref(),
            &path,
        )?;
        Ok(wit::ConvertedDoc {
            format: fmt.as_str().to_string(),
            markdown,
        })
    }
}
