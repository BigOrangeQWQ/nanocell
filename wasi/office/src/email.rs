use std::io::{Cursor, Read};

use lexopt::prelude::*;
use mail_builder::MessageBuilder;
use mail_builder::headers::address::Address;
use mail_parser::{AddressList, MessageParser, PartKind};
use serde::Serialize;

use crate::docconv::html_to_markdown;
use crate::util::{
    decode_utf16le, read_input_bytes, write_bytes_output, write_json_output, write_text_output,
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

fn parse_eml(bytes: &[u8], include_attachment_data: bool) -> Result<ParsedEmail, String> {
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
        let (size, data) = if include_attachment_data {
            let decoded = part.decoded().into_owned();
            (decoded.len(), decoded)
        } else {
            (part.decoded_len(), Vec::new())
        };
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
            size,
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

fn read_cfb_stream(comp: &mut cfb::CompoundFile<Cursor<&[u8]>>, path: &str) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    comp.open_stream(path).ok()?.read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn read_cfb_prop_str(
    comp: &mut cfb::CompoundFile<Cursor<&[u8]>>,
    prefix: &str,
    prop_hex: &str,
) -> Option<String> {
    if let Some(buf) = read_cfb_stream(comp, &format!("{prefix}__substg1.0_{prop_hex}001F")) {
        return Some(decode_utf16le(&buf).trim_end_matches('\0').to_string());
    }
    if let Some(buf) = read_cfb_stream(comp, &format!("{prefix}__substg1.0_{prop_hex}001E")) {
        return Some(decode_charset(&buf).trim_end_matches('\0').to_string());
    }
    None
}

fn parse_msg(bytes: &[u8], include_attachment_data: bool) -> Result<ParsedEmail, String> {
    let mut comp = cfb::CompoundFile::open(Cursor::new(bytes))
        .map_err(|e| format!("invalid Outlook .msg file: {e}"))?;

    let subject = read_cfb_prop_str(&mut comp, "", "0037").unwrap_or_default();
    let sender_name = read_cfb_prop_str(&mut comp, "", "0C1A").unwrap_or_default();
    let sender_email = read_cfb_prop_str(&mut comp, "", "0C1F")
        .or_else(|| read_cfb_prop_str(&mut comp, "", "0065"))
        .unwrap_or_default();
    let from = match (sender_name.is_empty(), sender_email.is_empty()) {
        (false, false) => format!("{sender_name} <{sender_email}>"),
        (false, true) => sender_name,
        (true, false) => sender_email,
        (true, true) => String::new(),
    };
    let to = read_cfb_prop_str(&mut comp, "", "0E04").unwrap_or_default();
    let cc = read_cfb_prop_str(&mut comp, "", "0E03").filter(|s| !s.is_empty());
    let mut text_body = read_cfb_prop_str(&mut comp, "", "1000").unwrap_or_default();
    let html_body = read_cfb_prop_str(&mut comp, "", "1013");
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
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        let fname = read_cfb_prop_str(&mut comp, &prefix, "3707")
            .or_else(|| read_cfb_prop_str(&mut comp, &prefix, "3704"))
            .unwrap_or_else(|| format!("attachment_{}.bin", attachments.len() + 1));
        let stream_path = format!("{prefix}__substg1.0_37010102");
        if include_attachment_data {
            if let Some(data) = read_cfb_stream(&mut comp, &stream_path) {
                attachments.push(EmailAttachment {
                    filename: fname,
                    content_type: "application/octet-stream".to_string(),
                    size: data.len(),
                    data,
                });
            }
        } else if let Ok(entry) = comp.entry(&stream_path) {
            attachments.push(EmailAttachment {
                filename: fname,
                content_type: "application/octet-stream".to_string(),
                size: entry.len() as usize,
                data: Vec::new(),
            });
        }
    }

    Ok(ParsedEmail {
        format: "msg".to_string(),
        from,
        to,
        cc,
        subject,
        date: None,
        message_id: read_cfb_prop_str(&mut comp, "", "1035"),
        text_body: text_body.trim().to_string(),
        html_body,
        attachments,
    })
}

pub fn parse_email_bytes(
    bytes: &[u8],
    include_attachment_data: bool,
) -> Result<ParsedEmail, String> {
    if bytes.len() >= 8 && bytes[..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        parse_msg(bytes, include_attachment_data)
    } else {
        parse_eml(bytes, include_attachment_data)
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

fn parse_mail_address(raw: &str) -> Address<'_> {
    let mut list: Vec<Address<'_>> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|item| {
            if let (Some(lt), Some(gt)) = (item.find('<'), item.rfind('>'))
                && lt < gt
            {
                let name = item[..lt].trim().trim_matches('"');
                let addr = item[lt + 1..gt].trim();
                Address::new_address((!name.is_empty()).then_some(name), addr)
            } else {
                Address::new_address(None::<&str>, item)
            }
        })
        .collect();
    if list.len() == 1 {
        list.pop().unwrap()
    } else {
        Address::new_list(list)
    }
}

pub fn create_eml_bytes(
    from: &str,
    to: &str,
    cc: Option<&str>,
    subject: &str,
    body: &str,
    attachments: &[(String, Vec<u8>)],
) -> Vec<u8> {
    let mut builder = MessageBuilder::new().subject(subject).text_body(body);
    if !from.trim().is_empty() {
        builder = builder.from(parse_mail_address(from));
    }
    if !to.trim().is_empty() {
        builder = builder.to(parse_mail_address(to));
    }
    if let Some(c) = cc.filter(|s| !s.trim().is_empty()) {
        builder = builder.cc(parse_mail_address(c));
    }
    for (fname, data) in attachments {
        builder = builder.attachment("application/octet-stream", fname.as_str(), data.as_slice());
    }
    builder.write_to_vec().unwrap_or_default()
}

const HELP_TEXT: &str = "Usage: email <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info        <file.eml|file.msg> [--json]\n\
         \x20 read        <file.eml|file.msg> [--format md|text|json] [-o <out>]\n\
         \x20 attachments <file.eml|file.msg> -o <out_dir>\n\
         \x20 create      <out.eml> --from <addr> --to <addr> [--cc <addr>] --subject <text> [--body <text> | --body-file <file>] [--attach <file>...]\n";

pub fn print_help() {
    let _ = write_text_output(None, HELP_TEXT);
}

pub(crate) fn extract_attachments_to_dir(
    parsed: &ParsedEmail,
    out_dir: &str,
) -> Result<Vec<String>, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("mkdir '{out_dir}': {e}"))?;
    let mut written = Vec::with_capacity(parsed.attachments.len());
    for att in &parsed.attachments {
        let safe_name = std::path::Path::new(&att.filename)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment.bin");
        let dest = format!("{}/{safe_name}", out_dir.trim_end_matches('/'));
        write_bytes_output(Some(&dest), &att.data)?;
        written.push(dest);
    }
    Ok(written)
}

pub(crate) fn load_attachment_files(paths: &[String]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut loaded = Vec::with_capacity(paths.len());
    for ap in paths {
        let raw = read_input_bytes(ap)?;
        let fname = std::path::Path::new(ap)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        loaded.push((fname, raw));
    }
    Ok(loaded)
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
    crate::parse_cli!(args, "email info", help: HELP_TEXT,
        pos path: req("missing input file"),
        flag Long("json") => json,
    );
    let parsed = parse_email_bytes(&read_input_bytes(&path)?, false)?;
    if json {
        write_json_output(None, &parsed)?;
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
    crate::parse_cli!(args, "email read", help: HELP_TEXT,
        pos path: req("missing input file"),
        opt Short('f') | Long("format") => fmt: lower = "md",
        opt Short('o') | Long("output") => out: opt,
    );
    let parsed = parse_email_bytes(&read_input_bytes(&path)?, false)?;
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
    crate::parse_cli!(args, "email attachments", help: HELP_TEXT,
        pos path: req("missing input file"),
        opt Short('o') | Long("output") => dir: req("missing -o <output>"),
    );
    let parsed = parse_email_bytes(&read_input_bytes(&path)?, true)?;
    let written = extract_attachments_to_dir(&parsed, &dir)?;
    let listing = written.iter().map(|p| format!("{p}\n")).collect::<String>();
    write_text_output(None, &listing)?;
    Ok(0)
}

fn run_create(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "email create", help: HELP_TEXT,
        pos_or Short('o') | Long("output") => dest: req("missing output .eml path"),
        opt Long("from") => from: str = "",
        opt Long("to") => to: str = "",
        opt Long("cc") => cc: opt,
        opt Long("subject") => subject: str = "",
        opt Long("body") => body: str = "",
        opt Long("body-file") => body_file: opt,
        opt Long("attach") => attach_paths: multi,
    );
    if let Some(bf) = body_file {
        let raw = read_input_bytes(&bf)?;
        body = String::from_utf8_lossy(&raw).into_owned();
    }
    let attachments = load_attachment_files(&attach_paths)?;
    let eml = create_eml_bytes(&from, &to, cc.as_deref(), &subject, &body, &attachments);
    write_bytes_output(Some(&dest), &eml)?;
    Ok(0)
}
