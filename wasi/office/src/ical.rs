use std::collections::HashSet;

use calcard::common::PartialDateTime;
use calcard::icalendar::utils::strip_mailto_scheme;
use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarProperty, ICalendarValue,
    ICalendarValueType, Uri,
};
use calcard::vcard::{VCard, VCardProperty, VCardValue};
use calcard::{Entry, Parser as CalCardParser};
use lexopt::prelude::*;
use serde::Serialize;

use crate::util::{read_input_bytes, write_json_output, write_text_output};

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

fn format_ical_datetime(dt: &PartialDateTime) -> String {
    let mut out = String::new();
    let kind = if dt.hour.is_some() {
        ICalendarValueType::DateTime
    } else {
        ICalendarValueType::Date
    };
    let _ = dt.format_as_ical(&mut out, &kind);
    out
}

fn format_ical_value(val: &ICalendarValue) -> Option<String> {
    match val {
        ICalendarValue::PartialDateTime(dt) => Some(format_ical_datetime(dt)),
        ICalendarValue::RecurrenceRule(rule) => Some(rule.to_string()),
        ICalendarValue::Text(s) => Some(s.clone()),
        ICalendarValue::Uri(u) => u.as_str().map(|s| s.to_string()),
        other => other.as_text().map(|s| s.to_string()),
    }
}

fn component_to_event(comp: &ICalendarComponent) -> CalendarEvent {
    let mut ev = CalendarEvent {
        uid: String::new(),
        summary: String::new(),
        start: String::new(),
        end: None,
        location: None,
        description: None,
        rrule: None,
        attendees: Vec::new(),
    };
    for entry in &comp.entries {
        let Some(first) = entry.values.first() else {
            continue;
        };
        match entry.name {
            ICalendarProperty::Uid => {
                if let Some(v) = format_ical_value(first) {
                    ev.uid = v;
                }
            }
            ICalendarProperty::Summary => {
                if let Some(v) = format_ical_value(first) {
                    ev.summary = v;
                }
            }
            ICalendarProperty::Dtstart => {
                if let Some(v) = format_ical_value(first) {
                    ev.start = v;
                }
            }
            ICalendarProperty::Dtend => {
                ev.end = format_ical_value(first);
            }
            ICalendarProperty::Location => {
                ev.location = format_ical_value(first);
            }
            ICalendarProperty::Description => {
                ev.description = format_ical_value(first);
            }
            ICalendarProperty::Rrule => {
                ev.rrule = format_ical_value(first);
            }
            ICalendarProperty::Attendee => {
                if let Some(v) = format_ical_value(first) {
                    ev.attendees
                        .push(strip_mailto_scheme(v.trim()).to_string());
                }
            }
            _ => {}
        }
    }
    ev
}

pub fn parse_ics(bytes: &[u8]) -> Result<Vec<CalendarEvent>, String> {
    let text = String::from_utf8_lossy(bytes);
    let mut parser = CalCardParser::new(&text);
    let mut events = Vec::new();
    loop {
        match parser.entry() {
            Entry::ICalendar(ical) => {
                for comp in &ical.components {
                    if comp.component_type == ICalendarComponentType::VEvent {
                        events.push(component_to_event(comp));
                    }
                }
            }
            Entry::Eof => break,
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
    let norm_dt = |s: &str| s.trim().replace(['-', ':'], "");
    let mut cal = ICalendarComponent::new(ICalendarComponentType::VCalendar);
    cal.add_property(ICalendarProperty::Version, ICalendarValue::Text("2.0".into()));
    cal.add_property(
        ICalendarProperty::Prodid,
        ICalendarValue::Text("-//Nanocell//Office Toolbox//EN".into()),
    );
    cal.component_ids.push(1);

    let mut ev = ICalendarComponent::new(ICalendarComponentType::VEvent);
    let start_norm = norm_dt(start);
    ev.add_uid(&format!("nanocell-{start_norm}@local"));
    ev.add_property(ICalendarProperty::Summary, ICalendarValue::Text(summary.into()));
    ev.add_property(ICalendarProperty::Dtstart, ICalendarValue::Text(start_norm));
    if let Some(e) = end {
        ev.add_property(ICalendarProperty::Dtend, ICalendarValue::Text(norm_dt(e)));
    }
    if let Some(loc) = location {
        ev.add_property(ICalendarProperty::Location, ICalendarValue::Text(loc.into()));
    }
    if let Some(desc) = description {
        ev.add_property(ICalendarProperty::Description, ICalendarValue::Text(desc.into()));
    }
    for att in attendees {
        ev.add_property(
            ICalendarProperty::Attendee,
            ICalendarValue::Uri(Uri::Location(format!("mailto:{att}"))),
        );
    }
    ICalendar {
        components: vec![cal, ev],
    }
    .to_string()
}

// ==================== vCard (.vcf) ====================

fn vcard_to_contact(card: &VCard) -> VCardContact {
    let mut contact = VCardContact {
        full_name: String::new(),
        org: None,
        title: None,
        emails: Vec::new(),
        phones: Vec::new(),
    };
    for entry in &card.entries {
        match entry.name {
            VCardProperty::Fn => {
                if let Some(v) = entry.values.first().and_then(|v| v.as_text()) {
                    contact.full_name = v.trim().to_string();
                }
            }
            VCardProperty::Org => {
                let parts: Vec<&str> = entry
                    .values
                    .iter()
                    .flat_map(|v| match v {
                        VCardValue::Component(items) => items.iter().map(String::as_str).collect(),
                        other => other.as_text().into_iter().collect::<Vec<_>>(),
                    })
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !parts.is_empty() {
                    contact.org = Some(parts.join("; "));
                }
            }
            VCardProperty::Title => {
                if let Some(v) = entry.values.first().and_then(|v| v.as_text()) {
                    let t = v.trim();
                    if !t.is_empty() {
                        contact.title = Some(t.to_string());
                    }
                }
            }
            VCardProperty::Email | VCardProperty::Tel => {
                let dest = if entry.name == VCardProperty::Email {
                    &mut contact.emails
                } else {
                    &mut contact.phones
                };
                dest.extend(
                    entry
                        .values
                        .iter()
                        .filter_map(|v| v.as_text())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                );
            }
            _ => {}
        }
    }
    contact
}

pub fn parse_vcf(bytes: &[u8]) -> Result<Vec<VCardContact>, String> {
    let text = String::from_utf8_lossy(bytes);
    let mut parser = CalCardParser::new(&text);
    let mut contacts = Vec::new();
    loop {
        match parser.entry() {
            Entry::VCard(card) => contacts.push(vcard_to_contact(&card)),
            Entry::Eof => break,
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

const ICAL_HELP: &str = "Usage: ical <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 events    <file.ics> [--json]\n\
         \x20 conflicts <file.ics> [--json]\n\
         \x20 create    <out.ics> --summary \"...\" --start <YYYYMMDDTHHMMSSZ> [--end ...] [--location ...] [--description ...] [--attendee ...]\n";

pub fn print_ical_help() {
    let _ = write_text_output(None, ICAL_HELP);
}

const VCF_HELP: &str = "Usage: vcf <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 list   <file.vcf> [--dedup] [--format csv|json|text] [-o <out>]\n";

pub fn print_vcf_help() {
    let _ = write_text_output(None, VCF_HELP);
}

pub fn run_ical(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_ical_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "events" | "list" | "info" => {
            crate::parse_cli!(&args[1..], "ical events", help: ICAL_HELP,
                pos path: req("missing input file"),
                flag Long("json") => json,
            );
            let events = parse_ics(&read_input_bytes(&path)?)?;
            if json {
                write_json_output(None, &events)?;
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
            crate::parse_cli!(&args[1..], "ical conflicts", help: ICAL_HELP,
                pos path: req("missing input file"),
                flag Long("json") => json,
            );
            let events = parse_ics(&read_input_bytes(&path)?)?;
            let conflicts = detect_conflicts(&events);
            if json {
                write_json_output(None, &conflicts)?;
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
            crate::parse_cli!(&args[1..], "ical create", help: ICAL_HELP,
                pos_or Short('o') | Long("output") => dest: req("missing output .ics path"),
                opt Long("summary") => summary: str = "",
                opt Long("start") => start: str = "",
                opt Long("end") => end: opt,
                opt Long("location") => location: opt,
                opt Long("description") => description: opt,
                opt Long("attendee") => attendees: multi,
            );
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
    let default_fmt = if sub == "to-csv" { "csv" } else { "text" };
    crate::parse_cli!(rest, "vcf", help: VCF_HELP,
        pos path: req("missing input .vcf file"),
        flag Long("dedup") => dedup = sub == "dedup",
        opt Short('f') | Long("format") => fmt: lower = default_fmt,
        on Long("json") => fmt = "json".to_string(),
        on Long("csv") => fmt = "csv".to_string(),
        opt Short('o') | Long("output") => out: opt,
    );
    let mut contacts = parse_vcf(&read_input_bytes(&path)?)?;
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
