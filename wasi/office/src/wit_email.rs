crate::define_wit_component!(
    EMBEDDED_EMAIL_WIT_SOURCE,
    EmailWitComponent,
    "email-exports",
    "wit/email.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::email as wit;
#[cfg(target_os = "wasi")]
use crate::util::{wit_read, wit_write_len};

crate::impl_wit_from!(crate::email::EmailAttachment => wit::AttachmentInfo | a {
    filename, content_type, size: a.size as u64,
});

crate::impl_wit_from!(crate::email::ParsedEmail => wit::EmailSummary | p {
    format,
    sender: p.from,
    to,
    cc,
    subject,
    date,
    body: p.text_body,
    attachments: p.attachments.into_iter().map(Into::into).collect(),
});

#[cfg(target_os = "wasi")]
impl wit::Guest for EmailWitComponent {
    async fn parse(path: String) -> Result<wit::EmailSummary, String> {
        Ok(crate::email::parse_email_bytes(&wit_read(&path)?, false)?.into())
    }

    async fn to_markdown(path: String) -> Result<String, String> {
        Ok(crate::email::email_to_markdown(
            &crate::email::parse_email_bytes(&wit_read(&path)?, false)?,
        ))
    }

    async fn extract_attachments(path: String, out_dir: String) -> Result<Vec<String>, String> {
        let parsed = crate::email::parse_email_bytes(&wit_read(&path)?, true)?;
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
        wit_write_len(&output, &eml)
    }
}
