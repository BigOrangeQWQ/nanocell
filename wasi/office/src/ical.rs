use std::collections::HashSet;

use serde::Serialize;

use crate::util::{next_arg, read_input_bytes, write_text_output};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CalendarEvent {
    pub uid: String,
    pub summary: String,
    pub start: String,
    pub end: Option<String>,
    pub location: Option<String>,
    pub description: Option<String>,
    pub rrule: Option<String>,
    pub attendees: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventConflict {
    pub first_summary: String,
    pub first_start: String,
    pub second_summary: String,
    pub second_start: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VCardContact {
    pub full_name: String,
    pub org: Option<String>,
    pub title: Option<String>,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
}

/// Unfold RFC 5545 / RFC 6350 continuation lines (CRLF/LF followed by space or tab).
fn unfold_rfc_lines(input: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in input.lines() {
        let line = raw.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            lines.last_mut().unwrap().push_str(&line[1..]);
        } else {
            lines.push(line.to_string());
        }
    }
    lines
}

fn unescape_ics_text(s: &str) -> String {
    s.replace("\\n", "\n")
        .replace("\\N", "\n")
        .replace("\\,", ",")
        .replace("\\;", ";")
        .replace("\\\\", "\\")
}

fn escape_ics_text(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace('\n', "\\n")
}

/// Normalize an iCalendar timestamp like `20261222T093000Z` or `20261222` to sortable `YYYYMMDDTHHMMSS`.
fn sortable_dt(raw: &str) -> String {
    let digits: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == 'T')
        .collect();
    if digits.len() >= 15 {
        digits[..15].to_string()
    } else if digits.len() == 8 {
        format!("{digits}T000000")
    } else {
        digits
    }
}

pub fn parse_ics(bytes: &[u8]) -> Result<Vec<CalendarEvent>, String> {
    let text = String::from_utf8_lossy(bytes);
    let lines = unfold_rfc_lines(&text);
    let mut events = Vec::new();
    let mut in_event = false;
    let mut cur = CalendarEvent {
        uid: String::new(),
        summary: String::new(),
        start: String::new(),
        end: None,
        location: None,
        description: None,
        rrule: None,
        attendees: Vec::new(),
    };

    for line in lines {
        if line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            in_event = true;
            cur = CalendarEvent {
                uid: String::new(),
                summary: String::new(),
                start: String::new(),
                end: None,
                location: None,
                description: None,
                rrule: None,
                attendees: Vec::new(),
            };
            continue;
        }
        if line.eq_ignore_ascii_case("END:VEVENT") {
            if in_event {
                events.push(cur.clone());
                in_event = false;
            }
            continue;
        }
        if !in_event {
            continue;
        }
        let Some((lhs, val)) = line.split_once(':') else {
            continue;
        };
        let prop = lhs.split(';').next().unwrap_or("").to_ascii_uppercase();
        match prop.as_str() {
            "UID" => cur.uid = val.trim().to_string(),
            "SUMMARY" => cur.summary = unescape_ics_text(val.trim()),
            "DTSTART" => cur.start = val.trim().to_string(),
            "DTEND" => cur.end = Some(val.trim().to_string()),
            "LOCATION" => cur.location = Some(unescape_ics_text(val.trim())),
            "DESCRIPTION" => cur.description = Some(unescape_ics_text(val.trim())),
            "RRULE" => cur.rrule = Some(val.trim().to_string()),
            "ATTENDEE" => {
                let addr = val
                    .trim()
                    .strip_prefix("mailto:")
                    .or_else(|| val.trim().strip_prefix("MAILTO:"))
                    .unwrap_or(val.trim());
                cur.attendees.push(addr.to_string());
            }
            _ => {}
        }
    }
    events.sort_by_key(|e| sortable_dt(&e.start));
    Ok(events)
}

pub fn detect_conflicts(events: &[CalendarEvent]) -> Vec<EventConflict> {
    let mut sorted = events.to_vec();
    sorted.sort_by_key(|e| sortable_dt(&e.start));
    let mut conflicts = Vec::new();
    for i in 0..sorted.len() {
        let a_start = sortable_dt(&sorted[i].start);
        let Some(ref a_end_raw) = sorted[i].end else {
            continue;
        };
        let a_end = sortable_dt(a_end_raw);
        for b in &sorted[i + 1..] {
            let b_start = sortable_dt(&b.start);
            if b_start >= a_end {
                break;
            }
            if b_start >= a_start && b_start < a_end {
                conflicts.push(EventConflict {
                    first_summary: sorted[i].summary.clone(),
                    first_start: sorted[i].start.clone(),
                    second_summary: b.summary.clone(),
                    second_start: b.start.clone(),
                });
            }
        }
    }
    conflicts
}

pub fn create_ics_event(
    summary: &str,
    start: &str,
    end: Option<&str>,
    location: Option<&str>,
    description: Option<&str>,
    attendees: &[String],
) -> String {
    let norm_dt = |s: &str| -> String {
        let clean = s.trim().replace(['-', ':'], "");
        if clean.len() == 8 {
            clean
        } else {
            clean
        }
    };
    let mut out = String::new();
    out.push_str("BEGIN:VCALENDAR\r\n");
    out.push_str("VERSION:2.0\r\n");
    out.push_str("PRODID:-//Nanocell//Office Toolbox//EN\r\n");
    out.push_str("BEGIN:VEVENT\r\n");
    out.push_str(&format!("UID:nanocell-{}@local\r\n", norm_dt(start)));
    out.push_str(&format!("SUMMARY:{}\r\n", escape_ics_text(summary)));
    out.push_str(&format!("DTSTART:{}\r\n", norm_dt(start)));
    if let Some(e) = end {
        out.push_str(&format!("DTEND:{}\r\n", norm_dt(e)));
    }
    if let Some(loc) = location {
        out.push_str(&format!("LOCATION:{}\r\n", escape_ics_text(loc)));
    }
    if let Some(desc) = description {
        out.push_str(&format!("DESCRIPTION:{}\r\n", escape_ics_text(desc)));
    }
    for att in attendees {
        out.push_str(&format!("ATTENDEE:mailto:{att}\r\n"));
    }
    out.push_str("END:VEVENT\r\n");
    out.push_str("END:VCALENDAR\r\n");
    out
}

// ==================== vCard (.vcf) ====================

pub fn parse_vcf(bytes: &[u8]) -> Result<Vec<VCardContact>, String> {
    let text = String::from_utf8_lossy(bytes);
    let lines = unfold_rfc_lines(&text);
    let mut contacts = Vec::new();
    let mut in_card = false;
    let mut cur = VCardContact {
        full_name: String::new(),
        org: None,
        title: None,
        emails: Vec::new(),
        phones: Vec::new(),
    };

    for line in lines {
        if line.eq_ignore_ascii_case("BEGIN:VCARD") {
            in_card = true;
            cur = VCardContact {
                full_name: String::new(),
                org: None,
                title: None,
                emails: Vec::new(),
                phones: Vec::new(),
            };
            continue;
        }
        if line.eq_ignore_ascii_case("END:VCARD") {
            if in_card {
                contacts.push(cur.clone());
                in_card = false;
            }
            continue;
        }
        if !in_card {
            continue;
        }
        let Some((lhs, val)) = line.split_once(':') else {
            continue;
        };
        let prop = lhs
            .split(';')
            .next()
            .unwrap_or("")
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let clean = val.trim().to_string();
        match prop.as_str() {
            "FN" => cur.full_name = unescape_ics_text(&clean),
            "ORG" => cur.org = Some(clean.trim_end_matches(';').to_string()),
            "TITLE" => cur.title = Some(unescape_ics_text(&clean)),
            "EMAIL" if !clean.is_empty() => cur.emails.push(clean),
            "TEL" if !clean.is_empty() => cur.phones.push(clean),
            _ => {}
        }
    }
    Ok(contacts)
}

pub fn dedup_vcards(contacts: Vec<VCardContact>) -> Vec<VCardContact> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for c in contacts {
        let key = if let Some(e) = c.emails.first() {
            format!("email:{}", e.to_ascii_lowercase())
        } else if let Some(p) = c.phones.first() {
            let digits: String = p.chars().filter(|ch| ch.is_ascii_digit()).collect();
            format!("tel:{digits}")
        } else {
            format!("fn:{}", c.full_name.to_ascii_lowercase())
        };
        if seen.insert(key) {
            out.push(c);
        }
    }
    out
}

pub fn vcards_to_csv(contacts: &[VCardContact]) -> Result<String, String> {
    let mut wtr = csv::Writer::from_writer(Vec::new());
    wtr.write_record(["Name", "Org", "Title", "Emails", "Phones"])
        .map_err(|e| e.to_string())?;
    for c in contacts {
        wtr.write_record([
            c.full_name.as_str(),
            c.org.as_deref().unwrap_or(""),
            c.title.as_deref().unwrap_or(""),
            &c.emails.join("; "),
            &c.phones.join("; "),
        ])
        .map_err(|e| e.to_string())?;
    }
    let data = wtr.into_inner().map_err(|e| e.to_string())?;
    String::from_utf8(data).map_err(|e| e.to_string())
}

pub fn print_ical_help() {
    let _ = write_text_output(
        None,
        "Usage: ical <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 events    <file.ics> [--json]\n\
         \x20 conflicts <file.ics> [--json]\n\
         \x20 create    <out.ics> --summary \"...\" --start <YYYYMMDDTHHMMSSZ> [--end ...] [--location ...] [--description ...] [--attendee ...]\n",
    );
}

pub fn print_vcf_help() {
    let _ = write_text_output(
        None,
        "Usage: vcf <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 list   <file.vcf> [--dedup] [--format csv|json|text] [-o <out>]\n",
    );
}

pub fn run_ical(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_ical_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "events" | "list" | "info" => {
            let mut file: Option<String> = None;
            let mut json = false;
            for a in &args[1..] {
                match a.as_str() {
                    "--json" => json = true,
                    s if !s.starts_with('-') || s == "-" => file = Some(s.to_string()),
                    other => return Err(format!("ical events: unknown option '{other}'")),
                }
            }
            let path = file.ok_or_else(|| "ical events: missing input .ics file".to_string())?;
            let bytes = read_input_bytes(&path)?;
            let events = parse_ics(&bytes)?;
            if json {
                write_text_output(
                    None,
                    &format!("{}\n", serde_json::to_string_pretty(&events).unwrap()),
                )?;
            } else {
                let mut out = String::new();
                for ev in &events {
                    let end_s = ev
                        .end
                        .as_deref()
                        .map(|e| format!(" -> {e}"))
                        .unwrap_or_default();
                    out.push_str(&format!("- {} ({}{end_s})\n", ev.summary, ev.start));
                }
                write_text_output(None, &out)?;
            }
            Ok(0)
        }
        "conflicts" => {
            let mut file: Option<String> = None;
            let mut json = false;
            for a in &args[1..] {
                match a.as_str() {
                    "--json" => json = true,
                    s if !s.starts_with('-') || s == "-" => file = Some(s.to_string()),
                    other => return Err(format!("ical conflicts: unknown option '{other}'")),
                }
            }
            let path = file.ok_or_else(|| "ical conflicts: missing input .ics file".to_string())?;
            let bytes = read_input_bytes(&path)?;
            let events = parse_ics(&bytes)?;
            let conflicts = detect_conflicts(&events);
            if json {
                write_text_output(
                    None,
                    &format!("{}\n", serde_json::to_string_pretty(&conflicts).unwrap()),
                )?;
            } else if conflicts.is_empty() {
                write_text_output(None, "No conflicts detected.\n")?;
            } else {
                let mut out = String::new();
                for c in &conflicts {
                    out.push_str(&format!(
                        "CONFLICT: '{}' ({}) overlaps '{}' ({})\n",
                        c.first_summary, c.first_start, c.second_summary, c.second_start
                    ));
                }
                write_text_output(None, &out)?;
            }
            Ok(0)
        }
        "create" => {
            let mut out_path: Option<String> = None;
            let mut summary = String::new();
            let mut start = String::new();
            let mut end: Option<String> = None;
            let mut location: Option<String> = None;
            let mut description: Option<String> = None;
            let mut attendees: Vec<String> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--summary" => summary = next_arg(args, &mut i)?.to_string(),
                    "--start" => start = next_arg(args, &mut i)?.to_string(),
                    "--end" => end = Some(next_arg(args, &mut i)?.to_string()),
                    "--location" => location = Some(next_arg(args, &mut i)?.to_string()),
                    "--description" => description = Some(next_arg(args, &mut i)?.to_string()),
                    "--attendee" => attendees.push(next_arg(args, &mut i)?.to_string()),
                    "-o" | "--output" => out_path = Some(next_arg(args, &mut i)?.to_string()),
                    s if !s.starts_with('-') => out_path = Some(s.to_string()),
                    other => return Err(format!("ical create: unknown option '{other}'")),
                }
                i += 1;
            }
            let dest = out_path.ok_or_else(|| "ical create: missing output .ics path".to_string())?;
            if summary.is_empty() || start.is_empty() {
                return Err("ical create: --summary and --start are required".to_string());
            }
            let ics = create_ics_event(
                &summary,
                &start,
                end.as_deref(),
                location.as_deref(),
                description.as_deref(),
                &attendees,
            );
            write_text_output(Some(&dest), &ics)?;
            Ok(0)
        }
        other => Err(format!("ical: unknown subcommand '{other}'")),
    }
}

pub fn run_vcf(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_vcf_help();
        return Ok(0);
    }
    let sub = args[0].as_str();
    let rest = if matches!(sub, "list" | "read" | "dedup" | "to-csv") {
        &args[1..]
    } else {
        args
    };
    let mut file: Option<String> = None;
    let mut dedup = sub == "dedup";
    let mut fmt = if sub == "to-csv" {
        "csv".to_string()
    } else {
        "text".to_string()
    };
    let mut out: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--dedup" => dedup = true,
            "-f" | "--format" => fmt = next_arg(rest, &mut i)?.to_ascii_lowercase(),
            "--json" => fmt = "json".to_string(),
            "--csv" => fmt = "csv".to_string(),
            "-o" | "--output" => out = Some(next_arg(rest, &mut i)?.to_string()),
            s if !s.starts_with('-') || s == "-" => file = Some(s.to_string()),
            other => return Err(format!("vcf: unknown option '{other}'")),
        }
        i += 1;
    }
    let path = file.ok_or_else(|| "vcf: missing input .vcf file".to_string())?;
    let bytes = read_input_bytes(&path)?;
    let mut contacts = parse_vcf(&bytes)?;
    if dedup {
        contacts = dedup_vcards(contacts);
    }
    let rendered = match fmt.as_str() {
        "csv" => vcards_to_csv(&contacts)?,
        "json" => format!("{}\n", serde_json::to_string_pretty(&contacts).unwrap()),
        _ => {
            let mut s = String::new();
            for c in &contacts {
                s.push_str(&format!(
                    "- {} <{}> {}\n",
                    c.full_name,
                    c.emails.join(", "),
                    c.phones.join(", ")
                ));
            }
            s
        }
    };
    write_text_output(out.as_deref(), &rendered)?;
    Ok(0)
}
