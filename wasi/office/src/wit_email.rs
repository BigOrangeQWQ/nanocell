crate::define_wit_component!(
    EMBEDDED_EMAIL_WIT_SOURCE,
    EmailWitComponent,
    "email-exports",
    "wit/email.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::email as wit;

#[cfg(target_os = "wasi")]
impl wit::Guest for EmailWitComponent {
    async fn parse(path: String) -> Result<wit::EmailSummary, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let parsed = crate::email::parse_email_bytes(&bytes)?;
        Ok(wit::EmailSummary {
            format: parsed.format,
            sender: parsed.from,
            to: parsed.to,
            cc: parsed.cc,
            subject: parsed.subject,
            date: parsed.date,
            body: parsed.text_body,
            attachments: parsed
                .attachments
                .into_iter()
                .map(|a| wit::AttachmentInfo {
                    filename: a.filename,
                    content_type: a.content_type,
                    size: a.size as u64,
                })
                .collect(),
        })
    }

    async fn to_markdown(path: String) -> Result<String, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        Ok(crate::email::email_to_markdown(&crate::email::parse_email_bytes(&bytes)?))
    }

    async fn extract_attachments(path: String, out_dir: String) -> Result<Vec<String>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let parsed = crate::email::parse_email_bytes(&bytes)?;
        crate::email::extract_attachments_to_dir(&parsed, &out_dir)
    }

    async fn create(
        output: String,
        sender: String,
        to: String,
        subject: String,
        body: String,
        attachments: Vec<String>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let loaded = crate::email::load_attachment_files(&attachments)?;
        let eml = crate::email::create_eml_bytes(&sender, &to, None, &subject, &body, &loaded);
        crate::util::write_bytes_output(Some(&output), &eml)?;
        Ok(eml.len() as u64)
    }
}
