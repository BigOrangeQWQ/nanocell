#[cfg(target_os = "wasi")]
#[unsafe(link_section = "nanocell:wit-source")]
#[used]
static EMBEDDED_EMAIL_WIT_SOURCE: [u8; include_bytes!("../wit/email.wit").len()] =
    *include_bytes!("../wit/email.wit");

#[cfg(target_os = "wasi")]
pub mod bindings {
    wit_bindgen::generate!({
        world: "email-exports",
        path: "wit/email.wit",
        pub_export_macro: true,
    });
}

#[cfg(target_os = "wasi")]
pub struct EmailWitComponent;

#[cfg(target_os = "wasi")]
impl bindings::exports::nanocell::office::email::Guest for EmailWitComponent {
    async fn parse(
        path: String,
    ) -> Result<bindings::exports::nanocell::office::email::EmailSummary, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let parsed = crate::email::parse_email_bytes(&bytes)?;
        Ok(bindings::exports::nanocell::office::email::EmailSummary {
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
                .map(|a| bindings::exports::nanocell::office::email::AttachmentInfo {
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
        let parsed = crate::email::parse_email_bytes(&bytes)?;
        Ok(crate::email::email_to_markdown(&parsed))
    }

    async fn extract_attachments(path: String, out_dir: String) -> Result<Vec<String>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let parsed = crate::email::parse_email_bytes(&bytes)?;
        std::fs::create_dir_all(&out_dir).map_err(|e| format!("mkdir '{out_dir}': {e}"))?;
        let mut written = Vec::new();
        for att in &parsed.attachments {
            let safe = std::path::Path::new(&att.filename)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("attachment.bin");
            let dest = format!("{}/{safe}", out_dir.trim_end_matches('/'));
            crate::util::write_bytes_output(Some(&dest), &att.data)?;
            written.push(dest);
        }
        Ok(written)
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
        let mut loaded = Vec::with_capacity(attachments.len());
        for ap in &attachments {
            let data = crate::util::read_input_bytes(ap)?;
            let fname = std::path::Path::new(ap)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("attachment.bin")
                .to_string();
            loaded.push((fname, data));
        }
        let eml = crate::email::create_eml_bytes(&sender, &to, None, &subject, &body, &loaded);
        crate::util::write_bytes_output(Some(&output), &eml)?;
        Ok(eml.len() as u64)
    }
}
