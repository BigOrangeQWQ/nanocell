use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use base64::Engine as _;
use serde::Serialize;

use crate::docconv::html_to_markdown;
use crate::util::{next_arg, read_input_bytes, write_bytes_output, write_text_output};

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

fn decode_charset(bytes: &[u8], charset: Option<&str>) -> String {
    if let Some(cs) = charset {
        let lower = cs.trim().trim_matches('"').to_ascii_lowercase();
        if let Some(enc) = match lower.as_str() {
            "utf-8" | "utf8" => Some(encoding_rs::UTF_8),
            "gbk" | "gb2312" | "gb18030" => Some(encoding_rs::GB18030),
            "big5" => Some(encoding_rs::BIG5),
            "shift_jis" | "shift-jis" | "sjis" => Some(encoding_rs::SHIFT_JIS),
            "iso-8859-1" | "latin1" | "windows-1252" => Some(encoding_rs::WINDOWS_1252),
            _ => encoding_rs::Encoding::for_label(lower.as_bytes()),
        } {
            return enc.decode(bytes).0.into_owned();
        }
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        s.to_string()
    } else {
        encoding_rs::GB18030.decode(bytes).0.into_owned()
    }
}

fn decode_quoted_printable(input: &[u8], header_mode: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if header_mode && input[i] == b'_' {
            out.push(b' ');
            i += 1;
        } else if input[i] == b'=' {
            if !header_mode && i + 1 < input.len() && input[i + 1] == b'\n' {
                i += 2;
            } else if !header_mode && i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                i += 3;
            } else if i + 2 < input.len() {
                let h = std::str::from_utf8(&input[i + 1..i + 3]).unwrap_or("");
                if let Ok(b) = u8::from_str_radix(h, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(b'=');
                i += 1;
            } else {
                out.push(b'=');
                i += 1;
            }
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

/// Decode RFC 2047 encoded words (`=?UTF-8?B?...?=` / `=?GBK?Q?...?=`).
fn decode_rfc2047(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("?=") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let token = &after[..end];
        let parts: Vec<&str> = token.splitn(3, '?').collect();
        if parts.len() == 3 {
            let charset = parts[0];
            let enc = parts[1].to_ascii_uppercase();
            let payload = parts[2];
            let decoded_bytes = match enc.as_str() {
                "B" => base64::engine::general_purpose::STANDARD
                    .decode(payload.as_bytes())
                    .unwrap_or_else(|_| payload.as_bytes().to_vec()),
                "Q" => decode_quoted_printable(payload.as_bytes(), true),
                _ => payload.as_bytes().to_vec(),
            };
            out.push_str(&decode_charset(&decoded_bytes, Some(charset)));
        } else {
            out.push_str(&rest[start..start + 2 + end + 2]);
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

fn split_headers_body(raw: &[u8]) -> (&[u8], &[u8]) {
    for i in 0..raw.len() {
        if i + 3 < raw.len() && &raw[i..i + 4] == b"\r\n\r\n" {
            return (&raw[..i], &raw[i + 4..]);
        }
        if i + 1 < raw.len() && &raw[i..i + 2] == b"\n\n" {
            return (&raw[..i], &raw[i + 2..]);
        }
    }
    (raw, &[])
}

fn parse_headers(raw_hdr: &[u8]) -> BTreeMap<String, String> {
    let text = String::from_utf8_lossy(raw_hdr);
    let mut map = BTreeMap::new();
    let mut cur_key: Option<String> = None;
    let mut cur_val = String::new();

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && cur_key.is_some() {
            cur_val.push(' ');
            cur_val.push_str(line.trim());
        } else if let Some((k, v)) = line.split_once(':') {
            if let Some(prev_k) = cur_key.take() {
                map.entry(prev_k).or_insert_with(|| decode_rfc2047(cur_val.trim()));
            }
            cur_key = Some(k.trim().to_ascii_lowercase());
            cur_val = v.trim().to_string();
        }
    }
    if let Some(prev_k) = cur_key {
        map.entry(prev_k).or_insert_with(|| decode_rfc2047(cur_val.trim()));
    }
    map
}

fn extract_header_param(header_val: &str, param: &str) -> Option<String> {
    let target = format!("{}=", param.to_ascii_lowercase());
    for seg in header_val.split(';').skip(1) {
        let trimmed = seg.trim();
        if trimmed.to_ascii_lowercase().starts_with(&target) {
            let val = trimmed[target.len()..].trim().trim_matches('"');
            return Some(decode_rfc2047(val));
        }
    }
    None
}

fn decode_transfer_body(raw: &[u8], encoding: Option<&str>) -> Vec<u8> {
    match encoding.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("base64") => {
            let cleaned: Vec<u8> = raw
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .unwrap_or_else(|_| raw.to_vec())
        }
        Some("quoted-printable") => decode_quoted_printable(raw, false),
        _ => raw.to_vec(),
    }
}

fn parse_mime_entity(
    raw: &[u8],
    text_out: &mut String,
    html_out: &mut Option<String>,
    attachments: &mut Vec<EmailAttachment>,
) {
    let (hdr_bytes, body_bytes) = split_headers_body(raw);
    let headers = parse_headers(hdr_bytes);
    let ct_full = headers
        .get("content-type")
        .map(|s| s.as_str())
        .unwrap_or("text/plain; charset=utf-8");
    let ct_main = ct_full
        .split(';')
        .next()
        .unwrap_or("text/plain")
        .trim()
        .to_ascii_lowercase();
    let charset = extract_header_param(ct_full, "charset");
    let cte = headers.get("content-transfer-encoding").map(|s| s.as_str());
    let disp = headers.get("content-disposition").map(|s| s.as_str());

    if ct_main.starts_with("multipart/") {
        if let Some(boundary) = extract_header_param(ct_full, "boundary") {
            let marker = format!("--{boundary}");
            let body_str = String::from_utf8_lossy(body_bytes);
            for part in body_str.split(&marker).skip(1) {
                let p = part.trim_start_matches('\r').trim_start_matches('\n');
                if p.starts_with("--") || p.trim().is_empty() {
                    continue;
                }
                parse_mime_entity(p.as_bytes(), text_out, html_out, attachments);
            }
            return;
        }
    }

    let decoded = decode_transfer_body(body_bytes, cte);
    let filename = disp
        .and_then(|d| extract_header_param(d, "filename"))
        .or_else(|| extract_header_param(ct_full, "name"));
    let is_attachment = disp
        .map(|d| d.to_ascii_lowercase().starts_with("attachment"))
        .unwrap_or(false)
        || (filename.is_some() && !ct_main.starts_with("text/"));

    if is_attachment {
        let name = filename.unwrap_or_else(|| format!("attachment_{}", attachments.len() + 1));
        attachments.push(EmailAttachment {
            filename: name,
            content_type: ct_main,
            size: decoded.len(),
            data: decoded,
        });
    } else if ct_main == "text/html" {
        let html = decode_charset(&decoded, charset.as_deref());
        *html_out = Some(html);
    } else if ct_main.starts_with("text/") {
        let txt = decode_charset(&decoded, charset.as_deref());
        if !text_out.is_empty() {
            text_out.push('\n');
        }
        text_out.push_str(&txt);
    } else if !decoded.is_empty() {
        let name = filename.unwrap_or_else(|| format!("part_{}.bin", attachments.len() + 1));
        attachments.push(EmailAttachment {
            filename: name,
            content_type: ct_main,
            size: decoded.len(),
            data: decoded,
        });
    }
}

fn parse_eml(bytes: &[u8]) -> Result<ParsedEmail, String> {
    let (hdr_bytes, _) = split_headers_body(bytes);
    let headers = parse_headers(hdr_bytes);
    let mut text_body = String::new();
    let mut html_body = None;
    let mut attachments = Vec::new();
    parse_mime_entity(bytes, &mut text_body, &mut html_body, &mut attachments);

    if text_body.trim().is_empty()
        && let Some(ref html) = html_body
    {
        text_body = html_to_markdown(html.as_bytes()).unwrap_or_default();
    }

    Ok(ParsedEmail {
        format: "eml".to_string(),
        from: headers.get("from").cloned().unwrap_or_default(),
        to: headers.get("to").cloned().unwrap_or_default(),
        cc: headers.get("cc").cloned(),
        subject: headers.get("subject").cloned().unwrap_or_default(),
        date: headers.get("date").cloned(),
        message_id: headers.get("message-id").cloned(),
        text_body: text_body.trim().to_string(),
        html_body,
        attachments,
    })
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
            return Some(decode_charset(&buf, None).trim_end_matches('\0').to_string());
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
        other => Err(format!("email: unknown subcommand '{other}' (try 'email --help')")),
    }
}

fn run_info(args: &[String]) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut json = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(0);
            }
            "--json" => json = true,
            s if !s.starts_with('-') || s == "-" => file = Some(s.to_string()),
            other => return Err(format!("email info: unknown option '{other}'")),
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
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(0);
            }
            "-f" | "--format" => fmt = next_arg(args, &mut i)?.to_ascii_lowercase(),
            "-o" | "--output" => out = Some(next_arg(args, &mut i)?.to_string()),
            s if !s.starts_with('-') || s == "-" => file = Some(s.to_string()),
            other => return Err(format!("email read: unknown option '{other}'")),
        }
        i += 1;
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
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(0);
            }
            "-o" | "--output" => out_dir = Some(next_arg(args, &mut i)?.to_string()),
            s if !s.starts_with('-') => file = Some(s.to_string()),
            other => return Err(format!("email attachments: unknown option '{other}'")),
        }
        i += 1;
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
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(0);
            }
            "--from" => from = next_arg(args, &mut i)?.to_string(),
            "--to" => to = next_arg(args, &mut i)?.to_string(),
            "--cc" => cc = Some(next_arg(args, &mut i)?.to_string()),
            "--subject" => subject = next_arg(args, &mut i)?.to_string(),
            "--body" => body = next_arg(args, &mut i)?.to_string(),
            "--body-file" => body_file = Some(next_arg(args, &mut i)?.to_string()),
            "--attach" => attach_paths.push(next_arg(args, &mut i)?.to_string()),
            "-o" | "--output" => out_path = Some(next_arg(args, &mut i)?.to_string()),
            s if !s.starts_with('-') => out_path = Some(s.to_string()),
            other => return Err(format!("email create: unknown option '{other}'")),
        }
        i += 1;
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
