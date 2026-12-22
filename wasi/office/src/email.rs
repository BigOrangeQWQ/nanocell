use std::io::{Cursor, Read};

use base64::Engine as _;
use lexopt::prelude::*;
use mail_parser::{AddressList, MessageParser, PartKind};
use serde::Serialize;

use crate::docconv::html_to_markdown;
use crate::util::{
    lexopt_next_str, lexopt_val_str, read_input_bytes, write_bytes_output, write_text_output,
};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailAttachment {
    pub filename: String,
    pub content_type: String,
    pub size: usize,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedEmail {
    pub format: String,
    pub from: String,
    pub to: String,
    pub cc: Option<String>,
    pub subject: String,
    pub date: Option<String>,
    pub message_id: Option<String>,
    pub text_body: String,
    pub html_body: Option<String>,
    pub attachments: Vec<EmailAttachment>,
}

fn format_address_list(list: Option<AddressList<'_>>) -> String {
    let Some(list) = list else {
        return String::new();
    };
    let mut parts = Vec::new();
    for mb in list.mailboxes() {
        match (mb.name(), mb.address()) {
            (Some(name), Some(addr)) if !name.is_empty() && !addr.is_empty() => {
                parts.push(format!("{name} <{addr}>"));
            }
            (Some(name), _) if !name.is_empty() => parts.push(name.to_string()),
            (_, Some(addr)) if !addr.is_empty() => parts.push(addr.to_string()),
            _ => {}
        }
    }
    parts.join(", ")
}

fn parse_eml(bytes: &[u8]) -> Result<ParsedEmail, String> {
    let msg = MessageParser::default()
        .parse(bytes)
        .ok_or_else(|| "failed to parse .eml message".to_string())?;

    let mut text_body = String::new();
    for part in msg.text_body() {
        if matches!(part.kind(), PartKind::Text)
            && let Some(txt) = part.text()
        {
            if !text_body.is_empty() {
                text_body.push('\n');
            }
            text_body.push_str(&txt);
        }
    }

    let mut html_body: Option<String> = None;
    for part in msg.html_body() {
        if matches!(part.kind(), PartKind::Html)
            && let Some(html) = part.text()
        {
            match html_body.as_mut() {
                Some(existing) => {
                    existing.push('\n');
                    existing.push_str(&html);
                }
                None => html_body = Some(html.into_owned()),
            }
        }
    }

    if text_body.trim().is_empty()
        && let Some(ref html) = html_body
    {
        text_body = html_to_markdown(html.as_bytes()).unwrap_or_default();
    }

    let mut attachments = Vec::new();
    for part in msg.attachments() {
        let data = part.decoded().into_owned();
        let content_type = part
            .content_type()
            .map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{sub}", ct.ctype()),
                None => ct.ctype().to_string(),
            })
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let filename = part
            .attachment_name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("attachment_{}", attachments.len() + 1));
        attachments.push(EmailAttachment {
            filename,
            content_type,
            size: data.len(),
            data,
        });
    }

    let cc_str = format_address_list(msg.cc());
    let cc = (!cc_str.is_empty()).then_some(cc_str);

    Ok(ParsedEmail {
        format: "eml".to_string(),
        from: format_address_list(msg.from()),
        to: format_address_list(msg.to()),
        cc,
        subject: msg.subject().unwrap_or_default().to_string(),
        date: msg.date().map(|d| d.to_rfc822()),
        message_id: msg.message_id().map(|s| s.to_string()),
        text_body: text_body.trim().to_string(),
        html_body,
        attachments,
    })
}

fn decode_charset(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        s.to_string()
    } else {
        encoding_rs::GB18030.decode(bytes).0.into_owned()
    }
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    String::from_utf16_lossy(&u16s)
        .trim_end_matches('\0')
        .to_string()
}

fn read_cfb_prop_str(comp: &mut cfb::CompoundFile<Cursor<&[u8]>>, prop_hex: &str) -> Option<String> {
    let unicode_name = format!("__substg1.0_{prop_hex}001F");
    if let Ok(mut s) = comp.open_stream(&unicode_name) {
        let mut buf = Vec::new();
        if s.read_to_end(&mut buf).is_ok() {
            return Some(decode_utf16le(&buf));
        }
    }
    let ansi_name = format!("__substg1.0_{prop_hex}001E");
    if let Ok(mut s) = comp.open_stream(&ansi_name) {
        let mut buf = Vec::new();
        if s.read_to_end(&mut buf).is_ok() {
            return Some(decode_charset(&buf).trim_end_matches('\0').to_string());
        }
    }
    None
}

fn parse_msg(bytes: &[u8]) -> Result<ParsedEmail, String> {
    let mut comp = cfb::CompoundFile::open(Cursor::new(bytes))
        .map_err(|e| format!("invalid Outlook .msg file: {e}"))?;

    let subject = read_cfb_prop_str(&mut comp, "0037").unwrap_or_default();
    let sender_name = read_cfb_prop_str(&mut comp, "0C1A").unwrap_or_default();
    let sender_email = read_cfb_prop_str(&mut comp, "0C1F")
        .or_else(|| read_cfb_prop_str(&mut comp, "0065"))
        .unwrap_or_default();
    let from = match (sender_name.is_empty(), sender_email.is_empty()) {
        (false, false) => format!("{sender_name} <{sender_email}>"),
        (false, true) => sender_name,
        (true, false) => sender_email,
        (true, true) => String::new(),
    };
    let to = read_cfb_prop_str(&mut comp, "0E04").unwrap_or_default();
    let cc = read_cfb_prop_str(&mut comp, "0E03").filter(|s| !s.is_empty());
    let mut text_body = read_cfb_prop_str(&mut comp, "1000").unwrap_or_default();
    let html_body = read_cfb_prop_str(&mut comp, "1013");
    if text_body.trim().is_empty()
        && let Some(ref html) = html_body
    {
        text_body = html_to_markdown(html.as_bytes()).unwrap_or_default();
    }

    // Collect attachments under `__attach_version1.0_#XXXXXXXX`
    let attach_dirs: Vec<String> = comp
        .walk()
        .filter(|e| e.is_storage() && e.name().starts_with("__attach_version1.0_"))
        .map(|e| e.path().to_string_lossy().into_owned())
        .collect();
    let mut attachments = Vec::new();
    for dir in attach_dirs {
        let base = dir.trim_end_matches('/');
        let fname = read_cfb_prop_str(&mut comp, &format!("{base}/__substg1.0_3707")[12..])
            .or_else(|| {
                let p1 = format!("{base}/__substg1.0_3707001F");
                let p2 = format!("{base}/__substg1.0_3704001F");
                for p in [p1, p2] {
                    if let Ok(mut s) = comp.open_stream(&p) {
                        let mut b = Vec::new();
                        if s.read_to_end(&mut b).is_ok() {
                            return Some(decode_utf16le(&b));
                        }
                    }
                }
                None
            })
            .unwrap_or_else(|| format!("attachment_{}.bin", attachments.len() + 1));
        let data_path = format!("{base}/__substg1.0_37010102");
        if let Ok(mut s) = comp.open_stream(&data_path) {
            let mut data = Vec::new();
            if s.read_to_end(&mut data).is_ok() {
                attachments.push(EmailAttachment {
                    filename: fname,
                    content_type: "application/octet-stream".to_string(),
                    size: data.len(),
                    data,
                });
            }
        }
    }

    Ok(ParsedEmail {
        format: "msg".to_string(),
        from,
        to,
        cc,
        subject,
        date: None,
        message_id: read_cfb_prop_str(&mut comp, "1035"),
        text_body: text_body.trim().to_string(),
        html_body,
        attachments,
    })
}

pub fn parse_email_bytes(bytes: &[u8]) -> Result<ParsedEmail, String> {
    if bytes.len() >= 8 && bytes[..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        parse_msg(bytes)
    } else {
        parse_eml(bytes)
    }
}

pub fn email_to_markdown(email: &ParsedEmail) -> String {
    let mut md = String::new();
    let title = if email.subject.is_empty() {
        "(No Subject)"
    } else {
        email.subject.as_str()
    };
    md.push_str(&format!("# {title}\n\n"));
    if !email.from.is_empty() {
        md.push_str(&format!("- **From:** {}\n", email.from));
    }
    if !email.to.is_empty() {
        md.push_str(&format!("- **To:** {}\n", email.to));
    }
    if let Some(ref cc) = email.cc {
        md.push_str(&format!("- **Cc:** {cc}\n"));
    }
    if let Some(ref date) = email.date {
        md.push_str(&format!("- **Date:** {date}\n"));
    }
    if !email.attachments.is_empty() {
        let names: Vec<String> = email
            .attachments
            .iter()
            .map(|a| format!("{} ({} bytes)", a.filename, a.size))
            .collect();
        md.push_str(&format!("- **Attachments:** {}\n", names.join(", ")));
    }
    md.push_str("\n---\n\n");
    md.push_str(&email.text_body);
    if !md.ends_with('\n') {
        md.push('\n');
    }
    md
}

pub fn create_eml_bytes(
    from: &str,
    to: &str,
    cc: Option<&str>,
    subject: &str,
    body: &str,
    attachments: &[(String, Vec<u8>)],
) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(&format!("From: {from}\r\n"));
    out.push_str(&format!("To: {to}\r\n"));
    if let Some(c) = cc {
        out.push_str(&format!("Cc: {c}\r\n"));
    }
    out.push_str(&format!("Subject: {subject}\r\n"));
    out.push_str("MIME-Version: 1.0\r\n");

    if attachments.is_empty() {
        out.push_str("Content-Type: text/plain; charset=\"utf-8\"\r\n");
        out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
        out.push_str(body);
        if !body.ends_with('\n') {
            out.push_str("\r\n");
        }
    } else {
        let boundary = "----NanocellEmailBoundary0123456789";
        out.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
        ));
        out.push_str(&format!("--{boundary}\r\n"));
        out.push_str("Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n");
        out.push_str(body);
        out.push_str("\r\n");
        for (fname, data) in attachments {
            out.push_str(&format!("--{boundary}\r\n"));
            out.push_str(&format!(
                "Content-Type: application/octet-stream; name=\"{fname}\"\r\n"
            ));
            out.push_str(&format!(
                "Content-Disposition: attachment; filename=\"{fname}\"\r\n"
            ));
            out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            let b64 = base64::engine::general_purpose::STANDARD.encode(data);
            for chunk in b64.as_bytes().chunks(76) {
                out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
                out.push_str("\r\n");
            }
        }
        out.push_str(&format!("--{boundary}--\r\n"));
    }
    out.into_bytes()
}

pub fn print_help() {
    let _ = write_text_output(
        None,
        "Usage: email <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info        <file.eml|file.msg> [--json]\n\
         \x20 read        <file.eml|file.msg> [--format md|text|json] [-o <out>]\n\
         \x20 attachments <file.eml|file.msg> -o <out_dir>\n\
         \x20 create      <out.eml> --from <addr> --to <addr> [--cc <addr>] --subject <text> [--body <text> | --body-file <file>] [--attach <file>...]\n",
    );
}

pub fn run_email(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "info" => run_info(&args[1..]),
        "read" => run_read(&args[1..]),
        "attachments" | "extract" => run_attachments(&args[1..]),
        "create" => run_create(&args[1..]),
        other => Err(format!(
            "email: unknown subcommand '{other}' (try 'email --help')"
        )),
    }
}

fn run_info(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut json = false;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser
        .next()
        .map_err(|e| format!("email info: {e}"))?
    {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Long("json") => json = true,
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("email info: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "email info: missing input file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let parsed = parse_email_bytes(&bytes)?;
    if json {
        let s = serde_json::to_string_pretty(&parsed).map_err(|e| e.to_string())?;
        write_text_output(None, &format!("{s}\n"))?;
    } else {
        write_text_output(
            None,
            &format!(
                "Format: {}\nFrom: {}\nTo: {}\nSubject: {}\nAttachments: {}\n",
                parsed.format,
                parsed.from,
                parsed.to,
                parsed.subject,
                parsed.attachments.len()
            ),
        )?;
    }
    Ok(0)
}

fn run_read(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut fmt = "md".to_string();
    let mut out: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser
        .next()
        .map_err(|e| format!("email read: {e}"))?
    {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Short('f') | Long("format") => fmt = lexopt_next_str(&mut parser)?.to_ascii_lowercase(),
            Short('o') | Long("output") => out = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("email read: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "email read: missing input file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let parsed = parse_email_bytes(&bytes)?;
    let rendered = match fmt.as_str() {
        "md" | "markdown" => email_to_markdown(&parsed),
        "text" | "txt" => format!("{}\n", parsed.text_body),
        "json" => format!(
            "{}\n",
            serde_json::to_string_pretty(&parsed).map_err(|e| e.to_string())?
        ),
        other => return Err(format!("email read: unsupported format '{other}'")),
    };
    write_text_output(out.as_deref(), &rendered)?;
    Ok(0)
}

fn run_attachments(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser
        .next()
        .map_err(|e| format!("email attachments: {e}"))?
    {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Short('o') | Long("output") => out_dir = Some(lexopt_next_str(&mut parser)?),
            Value(val) => file = Some(lexopt_val_str(val)?),
            other => return Err(format!("email attachments: {}", other.unexpected())),
        }
    }
    let path = file.ok_or_else(|| "email attachments: missing input file".to_string())?;
    let dir = out_dir.ok_or_else(|| "email attachments: missing -o <out_dir>".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let parsed = parse_email_bytes(&bytes)?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir '{dir}': {e}"))?;
    let mut listing = String::new();
    for att in &parsed.attachments {
        let safe_name = std::path::Path::new(&att.filename)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment.bin");
        let dest = format!("{}/{safe_name}", dir.trim_end_matches('/'));
        write_bytes_output(Some(&dest), &att.data)?;
        listing.push_str(&dest);
        listing.push('\n');
    }
    write_text_output(None, &listing)?;
    Ok(0)
}

fn run_create(args: &[String]) -> Result<i32, String> {
    let mut out_path: Option<String> = None;
    let mut from = String::new();
    let mut to = String::new();
    let mut cc: Option<String> = None;
    let mut subject = String::new();
    let mut body = String::new();
    let mut body_file: Option<String> = None;
    let mut attach_paths: Vec<String> = Vec::new();
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = parser
        .next()
        .map_err(|e| format!("email create: {e}"))?
    {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Long("from") => from = lexopt_next_str(&mut parser)?,
            Long("to") => to = lexopt_next_str(&mut parser)?,
            Long("cc") => cc = Some(lexopt_next_str(&mut parser)?),
            Long("subject") => subject = lexopt_next_str(&mut parser)?,
            Long("body") => body = lexopt_next_str(&mut parser)?,
            Long("body-file") => body_file = Some(lexopt_next_str(&mut parser)?),
            Long("attach") => attach_paths.push(lexopt_next_str(&mut parser)?),
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Value(val) => out_path = Some(lexopt_val_str(val)?),
            other => return Err(format!("email create: {}", other.unexpected())),
        }
    }
    let dest = out_path.ok_or_else(|| "email create: missing output .eml path".to_string())?;
    if let Some(bf) = body_file {
        let raw = read_input_bytes(&bf)?;
        body = String::from_utf8_lossy(&raw).into_owned();
    }
    let mut attachments = Vec::new();
    for ap in &attach_paths {
        let raw = read_input_bytes(ap)?;
        let fname = std::path::Path::new(ap)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        attachments.push((fname, raw));
    }
    let eml = create_eml_bytes(&from, &to, cc.as_deref(), &subject, &body, &attachments);
    write_bytes_output(Some(&dest), &eml)?;
    Ok(0)
}
