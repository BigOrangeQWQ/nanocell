use std::fmt::Write as _;

use jiff::civil::{Date, DateTime, Time, Weekday};
use jiff::fmt::rfc2822;
use jiff::tz::{Offset, TimeZone};
use jiff::{SignedDuration, Timestamp, ToSpan, ZonedDateTime};
use lexopt::prelude::*;
use nanocell_vfs::{join_path, normalize_path};
use serde::Serialize;

use crate::builtins::{lexopt_next_str, lexopt_val_str};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

fn env_get<'a>(ctx: &'a ChildRunContext, key: &str) -> Option<&'a str> {
    ctx.env
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn parse_fixed_offset(spec: &str) -> Option<TimeZone> {
    let s = spec.trim();
    let rest = s
        .strip_prefix("UTC")
        .or_else(|| s.strip_prefix("GMT"))
        .or_else(|| s.strip_prefix("utc"))
        .or_else(|| s.strip_prefix("gmt"))
        .unwrap_or(s);
    if rest.is_empty() && (s.eq_ignore_ascii_case("UTC") || s.eq_ignore_ascii_case("GMT")) {
        return Some(TimeZone::UTC);
    }
    let (sign, digits) = if let Some(r) = rest.strip_prefix('+') {
        (1i32, r)
    } else if let Some(r) = rest.strip_prefix('-') {
        (-1i32, r)
    } else {
        return None;
    };
    let (h_str, m_str) = if let Some((h, m)) = digits.split_once(':') {
        (h, m)
    } else if digits.len() == 4 && digits.chars().all(|c| c.is_ascii_digit()) {
        (&digits[..2], &digits[2..])
    } else if !digits.is_empty() && digits.len() <= 2 && digits.chars().all(|c| c.is_ascii_digit())
    {
        (digits, "0")
    } else {
        return None;
    };
    let hours: i32 = h_str.parse().ok()?;
    let mins: i32 = m_str.parse().ok()?;
    if hours > 23 || mins > 59 {
        return None;
    }
    let total_secs = sign * (hours * 3600 + mins * 60);
    Offset::from_seconds(total_secs).ok().map(TimeZone::fixed)
}

pub fn parse_timezone_spec(spec: &str) -> Result<TimeZone, String> {
    let trimmed = spec.trim().trim_start_matches(':');
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("UTC")
        || trimmed.eq_ignore_ascii_case("GMT")
        || trimmed.eq_ignore_ascii_case("Z")
    {
        return Ok(TimeZone::UTC);
    }
    if trimmed.eq_ignore_ascii_case("local") || trimmed.eq_ignore_ascii_case("system") {
        return Ok(TimeZone::system());
    }
    if let Ok(tz) = TimeZone::get(trimmed) {
        return Ok(tz);
    }
    if let Some(tz) = parse_fixed_offset(trimmed) {
        return Ok(tz);
    }
    if let Ok(tz) = TimeZone::posix(trimmed) {
        return Ok(tz);
    }
    Err(format!("unknown timezone '{spec}'"))
}

fn resolve_timezone(ctx: &ChildRunContext, force_utc: bool, explicit_tz: Option<&str>) -> Result<TimeZone, String> {
    if force_utc {
        return Ok(TimeZone::UTC);
    }
    if let Some(tz_str) = explicit_tz {
        return parse_timezone_spec(tz_str);
    }
    if let Some(env_tz) = env_get(ctx, "TZ") {
        return parse_timezone_spec(env_tz);
    }
    Ok(TimeZone::system())
}

fn current_zdt(tz: &TimeZone) -> ZonedDateTime {
    Timestamp::now().to_zoned_datetime(tz.clone())
}

fn timezone_label(zdt: &ZonedDateTime) -> String {
    if let Some(name) = zdt.time_zone().iana_name() {
        name.to_string()
    } else {
        zdt.offset().to_string()
    }
}

fn excel_serial_to_zdt(serial: f64, tz: &TimeZone) -> Result<ZonedDateTime, String> {
    // Excel 1900 date system: serial 1 = 1900-01-01, serial 60 is Lotus 1-2-3's phantom 1900-02-29,
    // so serial 0 = 1899-12-30 for dates >= 61 (and 1899-12-31 for 1..=59).
    let whole_days = serial.floor() as i64;
    let frac = serial - (whole_days as f64);
    let base = if whole_days >= 60 {
        Date::constant(1899, 12, 30)
    } else {
        Date::constant(1899, 12, 31)
    };
    let date = base
        .checked_add(whole_days.days())
        .map_err(|e| format!("excel serial out of range: {e}"))?;
    let total_ms = (frac * 86_400_000.0).round() as i64;
    let secs = (total_ms / 1000).clamp(0, 86_399);
    let ms = (total_ms % 1000).clamp(0, 999);
    let h = (secs / 3600) as i8;
    let m = ((secs % 3600) / 60) as i8;
    let s = (secs % 60) as i8;
    let dt = DateTime::new(
        date.year(),
        date.month(),
        date.day(),
        h,
        m,
        s,
        (ms * 1_000_000) as i32,
    )
    .map_err(|e| format!("invalid excel time: {e}"))?;
    dt.to_zoned_datetime(tz.clone())
        .map_err(|e| format!("timezone conversion failed: {e}"))
}

fn zdt_to_excel_serial(zdt: &ZonedDateTime) -> f64 {
    let d = zdt.date();
    let base = Date::constant(1899, 12, 30);
    let days = (d - base).get_days() as f64;
    let t = zdt.time();
    let day_secs = (t.hour() as f64) * 3600.0
        + (t.minute() as f64) * 60.0
        + (t.second() as f64)
        + (t.subsec_nanosecond() as f64) / 1e9;
    let raw = days + day_secs / 86_400.0;
    (raw * 1_000_000.0).round() / 1_000_000.0
}

fn parse_weekday_name(s: &str) -> Option<Weekday> {
    match s.to_ascii_lowercase().as_str() {
        "mon" | "monday" => Some(Weekday::Monday),
        "tue" | "tues" | "tuesday" => Some(Weekday::Tuesday),
        "wed" | "wednesday" => Some(Weekday::Wednesday),
        "thu" | "thur" | "thurs" | "thursday" => Some(Weekday::Thursday),
        "fri" | "friday" => Some(Weekday::Friday),
        "sat" | "saturday" => Some(Weekday::Saturday),
        "sun" | "sunday" => Some(Weekday::Sunday),
        _ => None,
    }
}

fn is_business_day(d: Date) -> bool {
    !matches!(d.weekday(), Weekday::Saturday | Weekday::Sunday)
}

fn add_business_days(mut date: Date, delta: i64) -> Result<Date, String> {
    if delta == 0 {
        return Ok(date);
    }
    let step: i64 = if delta > 0 { 1 } else { -1 };
    let mut remaining = delta.abs();
    while remaining > 0 {
        date = date
            .checked_add(step.days())
            .map_err(|e| format!("date overflow: {e}"))?;
        if is_business_day(date) {
            remaining -= 1;
        }
    }
    Ok(date)
}

fn count_business_days(from: Date, to: Date) -> i64 {
    if from == to {
        return 0;
    }
    let sign = if to > from { 1i64 } else { -1i64 };
    let (mut cur, end) = if to > from { (from, to) } else { (to, from) };
    let mut count = 0i64;
    while cur < end {
        if let Ok(next) = cur.checked_add(1.day()) {
            cur = next;
        } else {
            break;
        }
        if is_business_day(cur) {
            count += 1;
        }
    }
    count * sign
}

fn apply_duration_token(zdt: ZonedDateTime, token: &str) -> Result<ZonedDateTime, String> {
    let t = token.trim();
    if t.is_empty() {
        return Ok(zdt);
    }
    let (sign, rest) = if let Some(r) = t.strip_prefix('+') {
        (1i64, r)
    } else if let Some(r) = t.strip_prefix('-') {
        (-1i64, r)
    } else {
        (1i64, t)
    };
    let split_idx = rest
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("invalid duration token '{token}'"))?;
    let amount: i64 = rest[..split_idx]
        .parse()
        .map_err(|_| format!("invalid number in duration '{token}'"))?;
    let unit = rest[split_idx..].trim();
    let signed = sign * amount;

    match unit {
        "y" | "yr" | "yrs" | "year" | "years" => zdt
            .checked_add(signed.years())
            .map_err(|e| format!("date overflow: {e}")),
        "mo" | "mon" | "month" | "months" | "m" => zdt
            .checked_add(signed.months())
            .map_err(|e| format!("date overflow: {e}")),
        "w" | "wk" | "wks" | "week" | "weeks" => zdt
            .checked_add(signed.weeks())
            .map_err(|e| format!("date overflow: {e}")),
        "d" | "day" | "days" => zdt
            .checked_add(signed.days())
            .map_err(|e| format!("date overflow: {e}")),
        "b" | "bd" | "bus" | "business" | "workday" | "workdays" => {
            let target_date = add_business_days(zdt.date(), signed)?;
            target_date
                .to_datetime(zdt.time())
                .to_zoned_datetime(zdt.time_zone().clone())
                .map_err(|e| format!("timezone error: {e}"))
        }
        "h" | "hr" | "hrs" | "hour" | "hours" => zdt
            .checked_add(signed.hours())
            .map_err(|e| format!("date overflow: {e}")),
        "M" | "min" | "mins" | "minute" | "minutes" => zdt
            .checked_add(signed.minutes())
            .map_err(|e| format!("date overflow: {e}")),
        "s" | "S" | "sec" | "secs" | "second" | "seconds" => zdt
            .checked_add(signed.seconds())
            .map_err(|e| format!("date overflow: {e}")),
        other => Err(format!("unsupported duration unit '{other}' in '{token}'")),
    }
}

fn parse_relative_words(base: ZonedDateTime, expr: &str) -> Option<Result<ZonedDateTime, String>> {
    let lower = expr.trim().to_ascii_lowercase();
    let words: Vec<&str> = lower.split_whitespace().collect();
    if words.is_empty() {
        return None;
    }

    match lower.as_str() {
        "now" => return Some(Ok(base)),
        "today" => {
            return Some(
                base.date()
                    .to_datetime(Time::midnight())
                    .to_zoned_datetime(base.time_zone().clone())
                    .map_err(|e| e.to_string()),
            );
        }
        "yesterday" => return Some(base.checked_sub(1.day()).map_err(|e| e.to_string())),
        "tomorrow" => return Some(base.checked_add(1.day()).map_err(|e| e.to_string())),
        "start of month" | "month start" => {
            let d = Date::new(base.year(), base.month(), 1).unwrap();
            return Some(
                d.to_datetime(Time::midnight())
                    .to_zoned_datetime(base.time_zone().clone())
                    .map_err(|e| e.to_string()),
            );
        }
        "end of month" | "month end" => {
            let d = Date::new(base.year(), base.month(), base.days_in_month()).unwrap();
            return Some(
                d.to_datetime(Time::midnight())
                    .to_zoned_datetime(base.time_zone().clone())
                    .map_err(|e| e.to_string()),
            );
        }
        "start of quarter" | "quarter start" => {
            let qm = ((base.month() - 1) / 3) * 3 + 1;
            let d = Date::new(base.year(), qm, 1).unwrap();
            return Some(
                d.to_datetime(Time::midnight())
                    .to_zoned_datetime(base.time_zone().clone())
                    .map_err(|e| e.to_string()),
            );
        }
        "end of quarter" | "quarter end" => {
            let qm = ((base.month() - 1) / 3) * 3 + 3;
            let tmp = Date::new(base.year(), qm, 1).unwrap();
            let d = Date::new(base.year(), qm, tmp.days_in_month()).unwrap();
            return Some(
                d.to_datetime(Time::midnight())
                    .to_zoned_datetime(base.time_zone().clone())
                    .map_err(|e| e.to_string()),
            );
        }
        "start of year" | "year start" => {
            let d = Date::new(base.year(), 1, 1).unwrap();
            return Some(
                d.to_datetime(Time::midnight())
                    .to_zoned_datetime(base.time_zone().clone())
                    .map_err(|e| e.to_string()),
            );
        }
        "end of year" | "year end" => {
            let d = Date::new(base.year(), 12, 31).unwrap();
            return Some(
                d.to_datetime(Time::midnight())
                    .to_zoned_datetime(base.time_zone().clone())
                    .map_err(|e| e.to_string()),
            );
        }
        _ => {}
    }

    // `next friday`, `last monday`, `this wednesday`
    if words.len() == 2 && matches!(words[0], "next" | "last" | "this") {
        if let Some(target_wd) = parse_weekday_name(words[1]) {
            let cur = base.weekday().to_monday_zero_offset() as i64;
            let tgt = target_wd.to_monday_zero_offset() as i64;
            let delta = match words[0] {
                "next" => {
                    let d = (tgt - cur).rem_euclid(7);
                    if d == 0 { 7 } else { d }
                }
                "last" => {
                    let d = (cur - tgt).rem_euclid(7);
                    -(if d == 0 { 7 } else { d })
                }
                _ => tgt - cur,
            };
            return Some(base.checked_add(delta.days()).map_err(|e| e.to_string()));
        }
        // `next week`, `last month`, `next year`
        let sign = if words[0] == "last" { -1i64 } else { 1i64 };
        match words[1] {
            "day" => return Some(base.checked_add(sign.days()).map_err(|e| e.to_string())),
            "week" => return Some(base.checked_add(sign.weeks()).map_err(|e| e.to_string())),
            "month" => return Some(base.checked_add(sign.months()).map_err(|e| e.to_string())),
            "year" => return Some(base.checked_add(sign.years()).map_err(|e| e.to_string())),
            _ => {}
        }
    }

    // Relative offset phrases:
    // `+5 days`, `-2 hours`, `3 weeks ago`, `5 business days`, `2 business days ago`, `+5d`
    if words.len() == 1 && (words[0].starts_with('+') || words[0].starts_with('-')) {
        if words[0].len() >= 3 && words[0][1..].chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            return Some(apply_duration_token(base, words[0]));
        }
    }

    let is_ago = words.last().copied() == Some("ago");
    let core = if is_ago {
        &words[..words.len() - 1]
    } else {
        &words[..]
    };

    if core.len() == 2 || (core.len() == 3 && core[1] == "business" && matches!(core[2], "day" | "days")) {
        if let Ok(mut n) = core[0].parse::<i64>() {
            if is_ago {
                n = -n;
            }
            let unit = if core.len() == 3 { "bd" } else { core[1] };
            let tok = if n >= 0 {
                format!("+{n}{unit}")
            } else {
                format!("{n}{unit}")
            };
            return Some(apply_duration_token(base, &tok));
        }
    }

    None
}

pub fn parse_date_input(input: &str, tz: &TimeZone) -> Result<ZonedDateTime, String> {
    let s = input.trim();
    if s.is_empty() {
        return Ok(current_zdt(tz));
    }

    // `@<unix_seconds>` (supports optional fractional seconds)
    if let Some(rest) = s.strip_prefix('@') {
        let rest = rest.trim();
        if let Ok(secs) = rest.parse::<i64>() {
            let ts = Timestamp::from_second(secs)
                .map_err(|e| format!("invalid unix timestamp '{s}': {e}"))?;
            return Ok(ts.to_zoned_datetime(tz.clone()));
        }
        if let Ok(fsecs) = rest.parse::<f64>() {
            let whole = fsecs.floor() as i64;
            let nanos = ((fsecs - whole as f64) * 1_000_000_000.0).round() as i32;
            let ts = Timestamp::new(whole, nanos)
                .map_err(|e| format!("invalid unix timestamp '{s}': {e}"))?;
            return Ok(ts.to_zoned_datetime(tz.clone()));
        }
        return Err(format!("invalid epoch timestamp '{s}'"));
    }

    // `excel:<serial>`
    if let Some(rest) = s
        .strip_prefix("excel:")
        .or_else(|| s.strip_prefix("EXCEL:"))
    {
        let serial: f64 = rest
            .trim()
            .parse()
            .map_err(|_| format!("invalid excel serial date '{s}'"))?;
        return excel_serial_to_zdt(serial, tz);
    }

    // Relative / natural expressions against current time in `tz`
    let now = current_zdt(tz);
    if let Some(res) = parse_relative_words(now.clone(), s) {
        return res;
    }

    // Full ZonedDateTime (e.g. `2026-12-22T16:30:00+08:00[Asia/Shanghai]`)
    if let Ok(z) = s.parse::<ZonedDateTime>() {
        return Ok(z.with_time_zone(tz.clone()));
    }
    // RFC 3339 / ISO 8601 Timestamp with offset or `Z`
    if let Ok(ts) = s.parse::<Timestamp>() {
        return Ok(ts.to_zoned_datetime(tz.clone()));
    }
    // RFC 2822 email date (e.g. `Tue, 22 Dec 2026 16:30:00 +0800`)
    if let Ok(z) = rfc2822::parse(s) {
        return Ok(z.with_time_zone(tz.clone()));
    }
    // Civil DateTime (`2026-12-22 16:30:00` or `2026-12-22T16:30:00`)
    if let Ok(dt) = s.parse::<DateTime>() {
        return dt
            .to_zoned_datetime(tz.clone())
            .map_err(|e| format!("timezone conversion failed: {e}"));
    }
    // Civil Date (`2026-12-22`)
    if let Ok(d) = s.parse::<Date>() {
        return d
            .to_datetime(Time::midnight())
            .to_zoned_datetime(tz.clone())
            .map_err(|e| format!("timezone conversion failed: {e}"));
    }
    // Slash date `YYYY/MM/DD` or `YYYY/MM/DD HH:MM:SS`
    if s.len() >= 8 && s.contains('/') {
        let dashed = s.replacen('/', "-", 2);
        if let Ok(dt) = dashed.parse::<DateTime>() {
            return dt
                .to_zoned_datetime(tz.clone())
                .map_err(|e| format!("timezone conversion failed: {e}"));
        }
        if let Ok(d) = dashed.parse::<Date>() {
            return d
                .to_datetime(Time::midnight())
                .to_zoned_datetime(tz.clone())
                .map_err(|e| format!("timezone conversion failed: {e}"));
        }
    }

    // Compound `<date> <relative>` e.g. `2026-01-31 +1 month` or `2026-12-22 +5 days`
    if let Some((head, tail)) = s.split_once(' ') {
        if let Ok(base_d) = head.parse::<Date>() {
            let base_z = base_d
                .to_datetime(Time::midnight())
                .to_zoned_datetime(tz.clone())
                .map_err(|e| e.to_string())?;
            if let Some(res) = parse_relative_words(base_z, tail) {
                return res;
            }
        }
    }

    Err(format!("invalid date '{input}'"))
}

fn format_zdt_strftime(zdt: &ZonedDateTime, fmt: &str) -> Result<String, String> {
    // Pre-expand GNU-specific `%3N` / `%6N` / `%N` nanosecond specifiers cleanly before delegating
    // the rest to jiff's `strftime`.
    let nanos = zdt.subsec_nanosecond();
    let mut expanded = String::with_capacity(fmt.len() + 16);
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'%' {
                expanded.push_str("%%");
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'N' {
                let _ = write!(expanded, "{nanos:09}");
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 2] == b'N' && bytes[i + 1].is_ascii_digit() {
                let width = (bytes[i + 1] - b'0') as usize;
                let full = format!("{nanos:09}");
                let take = width.clamp(1, 9);
                expanded.push_str(&full[..take]);
                i += 3;
                continue;
            }
        }
        let ch = fmt[i..].chars().next().unwrap();
        expanded.push(ch);
        i += ch.len_utf8();
    }

    let formatted = zdt.strftime(&expanded).to_string();
    Ok(formatted)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DateJsonSnapshot {
    iso: String,
    date: String,
    time: String,
    utc: String,
    timezone: String,
    offset: String,
    unix: i64,
    unix_ms: i64,
    excel_serial: f64,
    year: i16,
    month: i8,
    day: i8,
    weekday: String,
    weekday_number: i8,
    iso_week: i8,
    iso_week_year: i16,
    quarter: i8,
    day_of_year: i16,
    days_in_month: i8,
    is_weekend: bool,
    is_workday: bool,
}

fn build_date_json(zdt: &ZonedDateTime) -> DateJsonSnapshot {
    let wd = zdt.weekday();
    let iso_wk = zdt.iso_week_date();
    let is_weekend = matches!(wd, Weekday::Saturday | Weekday::Sunday);
    let quarter = ((zdt.month() - 1) / 3) + 1;
    let ts = zdt.timestamp();
    DateJsonSnapshot {
        iso: zdt.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
        date: zdt.strftime("%Y-%m-%d").to_string(),
        time: zdt.strftime("%H:%M:%S").to_string(),
        utc: ts.to_string(),
        timezone: timezone_label(zdt),
        offset: zdt.offset().to_string(),
        unix: ts.as_second(),
        unix_ms: ts.as_millisecond(),
        excel_serial: zdt_to_excel_serial(zdt),
        year: zdt.year(),
        month: zdt.month(),
        day: zdt.day(),
        weekday: format!("{wd:?}"),
        weekday_number: wd.to_monday_one_offset(),
        iso_week: iso_wk.week(),
        iso_week_year: iso_wk.year(),
        quarter,
        day_of_year: zdt.day_of_year(),
        days_in_month: zdt.days_in_month(),
        is_weekend,
        is_workday: !is_weekend,
    }
}

// ==================== `date` ====================

pub async fn run_date(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut force_utc = false;
    let mut explicit_tz: Option<String> = None;
    let mut date_expr: Option<String> = None;
    let mut ref_file: Option<String> = None;
    let mut iso_spec: Option<String> = None;
    let mut rfc2822_mode = false;
    let mut rfc3339_spec: Option<String> = None;
    let mut json_mode = false;
    let mut format_str: Option<String> = None;

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let help = "Usage: date [OPTION]... [+FORMAT]\n\n\
                    Options:\n\
                    \x20 -d, --date=STRING      display time described by STRING (ISO, @epoch, excel:<n>, relative)\n\
                    \x20 -I, --iso-8601[=FMT]   output date/time in ISO 8601 format (date|hours|minutes|seconds|ns)\n\
                    \x20 -R, --rfc-email        output date and time in RFC 2822/5322 format\n\
                    \x20 --rfc-3339=FMT         output date/time in RFC 3339 format (date|seconds|ns)\n\
                    \x20 -r, --reference=FILE   display the last modification time of FILE\n\
                    \x20 -u, --utc              print Coordinated Universal Time (UTC)\n\
                    \x20 --tz=ZONE              override timezone (e.g. Asia/Shanghai, America/New_York, +08:00)\n\
                    \x20 --json                 output structured JSON time snapshot\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            Ok(Some(Short('u') | Long("utc") | Long("universal"))) => force_utc = true,
            Ok(Some(Short('R') | Long("rfc-email") | Long("rfc-2822"))) => rfc2822_mode = true,
            Ok(Some(Long("json"))) => json_mode = true,
            Ok(Some(Short('I') | Long("iso-8601"))) => {
                let spec = match parser.optional_value() {
                    Some(v) => match lexopt_val_str(v) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = stderr_pipe
                                .write_all_async(format!("date: {e}\n").as_bytes())
                                .await;
                            return 1;
                        }
                    },
                    None => "date".to_string(),
                };
                iso_spec = Some(spec);
            }
            Ok(Some(Long("rfc-3339"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => rfc3339_spec = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("date: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Short('d') | Long("date"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => date_expr = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("date: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Short('r') | Long("reference"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => ref_file = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("date: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Long("tz"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => explicit_tz = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("date: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => {
                    if let Some(fmt) = s.strip_prefix('+') {
                        format_str = Some(fmt.to_string());
                    } else {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("date: unrecognized operand '{s}'\n").as_bytes(),
                            )
                            .await;
                        return 1;
                    }
                }
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("date: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("date: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("date: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    let tz = match resolve_timezone(ctx, force_utc, explicit_tz.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("date: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };

    let zdt = if let Some(ref f) = ref_file {
        let full = resolve_path(&ctx.cwd, f);
        let stat_res = ctx.vfs.lock().unwrap().stat(&full);
        match stat_res {
            Ok(st) => {
                let ms = st.mtime_ms as i64;
                match Timestamp::from_millisecond(ms) {
                    Ok(ts) => ts.to_zoned_datetime(tz),
                    Err(e) => {
                        let _ = stderr_pipe
                            .write_all_async(format!("date: invalid mtime: {e}\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
            }
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("date: {f}: {}\n", e.message).as_bytes())
                    .await;
                return 1;
            }
        }
    } else if let Some(ref expr) = date_expr {
        match parse_date_input(expr, &tz) {
            Ok(z) => z,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("date: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    } else {
        current_zdt(&tz)
    };

    let output = if json_mode {
        let snap = build_date_json(&zdt);
        serde_json::to_string_pretty(&snap).unwrap_or_default()
    } else if let Some(ref fmt) = format_str {
        match format_zdt_strftime(&zdt, fmt) {
            Ok(s) => s,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("date: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    } else if let Some(ref spec) = iso_spec {
        match spec.as_str() {
            "" | "date" => zdt.strftime("%Y-%m-%d").to_string(),
            "hours" => zdt.strftime("%Y-%m-%dT%H%:z").to_string(),
            "minutes" => zdt.strftime("%Y-%m-%dT%H:%M%:z").to_string(),
            "seconds" => zdt.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            "ns" => format!(
                "{},{:09}{}",
                zdt.strftime("%Y-%m-%dT%H:%M:%S"),
                zdt.subsec_nanosecond(),
                zdt.strftime("%:z")
            ),
            other => {
                let _ = stderr_pipe
                    .write_all_async(
                        format!("date: invalid --iso-8601 specifier '{other}'\n").as_bytes(),
                    )
                    .await;
                return 1;
            }
        }
    } else if let Some(ref spec) = rfc3339_spec {
        match spec.as_str() {
            "date" => zdt.strftime("%Y-%m-%d").to_string(),
            "seconds" => zdt.strftime("%Y-%m-%d %H:%M:%S%:z").to_string(),
            "ns" => format!(
                "{}.{:09}{}",
                zdt.strftime("%Y-%m-%d %H:%M:%S"),
                zdt.subsec_nanosecond(),
                zdt.strftime("%:z")
            ),
            other => {
                let _ = stderr_pipe
                    .write_all_async(
                        format!("date: invalid --rfc-3339 specifier '{other}'\n").as_bytes(),
                    )
                    .await;
                return 1;
            }
        }
    } else if rfc2822_mode {
        rfc2822::to_string(&zdt).unwrap_or_else(|_| zdt.to_string())
    } else {
        zdt.strftime("%a %b %e %H:%M:%S %Z %Y").to_string()
    };

    let _ = stdout_pipe
        .write_all_async(format!("{output}\n").as_bytes())
        .await;
    0
}

// ==================== `cal` ====================

const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn parse_month_arg(s: &str) -> Option<i8> {
    if let Ok(n) = s.parse::<i8>() {
        if (1..=12).contains(&n) {
            return Some(n);
        }
    }
    let lower = s.to_ascii_lowercase();
    for (idx, name) in MONTH_NAMES.iter().enumerate() {
        let nl = name.to_ascii_lowercase();
        if nl == lower || (lower.len() >= 3 && nl.starts_with(&lower)) {
            return Some((idx + 1) as i8);
        }
    }
    None
}

fn render_month_lines(
    year: i16,
    month: i8,
    monday_first: bool,
    show_weeks: bool,
    include_year_in_title: bool,
) -> Vec<String> {
    let first = Date::new(year, month, 1).unwrap();
    let days = first.days_in_month();
    let title = if include_year_in_title {
        format!("{} {}", MONTH_NAMES[(month - 1) as usize], year)
    } else {
        MONTH_NAMES[(month - 1) as usize].to_string()
    };
    let width: usize = if show_weeks { 23 } else { 20 };
    let pad_left = width.saturating_sub(title.len()) / 2;
    let mut lines = Vec::with_capacity(8);
    lines.push(format!("{:>w$}", title, w = pad_left + title.len()));
    let header = match (monday_first, show_weeks) {
        (false, false) => "Su Mo Tu We Th Fr Sa".to_string(),
        (true, false) => "Mo Tu We Th Fr Sa Su".to_string(),
        (false, true) => "Wk Su Mo Tu We Th Fr Sa".to_string(),
        (true, true) => "Wk Mo Tu We Th Fr Sa Su".to_string(),
    };
    lines.push(header);

    let first_col = if monday_first {
        first.weekday().to_monday_zero_offset() as usize
    } else {
        first.weekday().to_sunday_zero_offset() as usize
    };

    let mut day: i8 = 1;
    let mut row = 0;
    while day <= days || row < 6 {
        let mut line = String::new();
        if day > days {
            lines.push(String::new());
            row += 1;
            continue;
        }
        if show_weeks {
            let row_date = Date::new(year, month, day).unwrap();
            let wk = row_date.iso_week_date().week();
            let _ = write!(line, "{wk:>2} ");
        }
        for col in 0..7 {
            if col > 0 {
                line.push(' ');
            }
            if (row == 0 && col < first_col) || day > days {
                line.push_str("  ");
            } else {
                let _ = write!(line, "{day:>2}");
                day += 1;
            }
        }
        lines.push(line.trim_end().to_string());
        row += 1;
    }
    lines
}

fn render_three_months_row(
    months: &[(i16, i8)],
    monday_first: bool,
    show_weeks: bool,
    include_year: bool,
) -> String {
    let col_width = if show_weeks { 23 } else { 20 };
    let blocks: Vec<Vec<String>> = months
        .iter()
        .map(|&(y, m)| render_month_lines(y, m, monday_first, show_weeks, include_year))
        .collect();
    let max_rows = blocks.iter().map(|b| b.len()).max().unwrap_or(0);
    let mut out = String::new();
    for r in 0..max_rows {
        let mut line = String::new();
        for (bi, block) in blocks.iter().enumerate() {
            if bi > 0 {
                line.push_str("  ");
            }
            let cell = block.get(r).map(|s| s.as_str()).unwrap_or("");
            if bi + 1 < blocks.len() {
                let _ = write!(line, "{cell:<col_width$}");
            } else {
                line.push_str(cell);
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CalMonthJson {
    year: i16,
    month: i8,
    month_name: String,
    days_in_month: i8,
    first_weekday: String,
    monday_first: bool,
    weeks: Vec<Vec<Option<i8>>>,
}

fn build_cal_month_json(year: i16, month: i8, monday_first: bool) -> CalMonthJson {
    let first = Date::new(year, month, 1).unwrap();
    let days = first.days_in_month();
    let first_col = if monday_first {
        first.weekday().to_monday_zero_offset() as usize
    } else {
        first.weekday().to_sunday_zero_offset() as usize
    };
    let mut weeks = Vec::new();
    let mut day: i8 = 1;
    let mut row = 0;
    while day <= days {
        let mut wk = Vec::with_capacity(7);
        for col in 0..7 {
            if (row == 0 && col < first_col) || day > days {
                wk.push(None);
            } else {
                wk.push(Some(day));
                day += 1;
            }
        }
        weeks.push(wk);
        row += 1;
    }
    CalMonthJson {
        year,
        month,
        month_name: MONTH_NAMES[(month - 1) as usize].to_string(),
        days_in_month: days,
        first_weekday: format!("{:?}", first.weekday()),
        monday_first,
        weeks,
    }
}

pub async fn run_cal(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut monday_first = false;
    let mut show_weeks = false;
    let mut three_months = false;
    let mut full_year = false;
    let mut json_mode = false;
    let mut explicit_tz: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let help = "Usage: cal [OPTION]... [[MONTH] YEAR]\n\n\
                    Options:\n\
                    \x20 -1            show single month (default)\n\
                    \x20 -3            show previous, current, and next month\n\
                    \x20 -y, --year    show whole year\n\
                    \x20 -m, --monday  Monday as first day of week\n\
                    \x20 -s, --sunday  Sunday as first day of week (default)\n\
                    \x20 -w, --week    show ISO week numbers\n\
                    \x20 --tz=ZONE     override timezone\n\
                    \x20 --json        output structured JSON calendar\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            Ok(Some(Short('1'))) => three_months = false,
            Ok(Some(Short('3'))) => three_months = true,
            Ok(Some(Short('y') | Long("year"))) => full_year = true,
            Ok(Some(Short('m') | Long("monday"))) => monday_first = true,
            Ok(Some(Short('s') | Long("sunday"))) => monday_first = false,
            Ok(Some(Short('w') | Long("week"))) => show_weeks = true,
            Ok(Some(Long("json"))) => json_mode = true,
            Ok(Some(Long("tz"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => explicit_tz = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("cal: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => positional.push(s),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("cal: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("cal: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("cal: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    let tz = match resolve_timezone(ctx, false, explicit_tz.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("cal: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };
    let now = current_zdt(&tz);
    let mut year = now.year();
    let mut month = now.month();

    match positional.len() {
        0 => {}
        1 => {
            if let Ok(y) = positional[0].parse::<i16>() {
                if (1..=9999).contains(&y) {
                    year = y;
                    full_year = true;
                } else {
                    let _ = stderr_pipe
                        .write_all_async(format!("cal: invalid year '{}'\n", positional[0]).as_bytes())
                        .await;
                    return 1;
                }
            } else if let Some(m) = parse_month_arg(&positional[0]) {
                month = m;
            } else {
                let _ = stderr_pipe
                    .write_all_async(
                        format!("cal: invalid argument '{}'\n", positional[0]).as_bytes(),
                    )
                    .await;
                return 1;
            }
        }
        2 => {
            let Some(m) = parse_month_arg(&positional[0]) else {
                let _ = stderr_pipe
                    .write_all_async(
                        format!("cal: invalid month '{}'\n", positional[0]).as_bytes(),
                    )
                    .await;
                return 1;
            };
            let Ok(y) = positional[1].parse::<i16>() else {
                let _ = stderr_pipe
                    .write_all_async(format!("cal: invalid year '{}'\n", positional[1]).as_bytes())
                    .await;
                return 1;
            };
            if !(1..=9999).contains(&y) {
                let _ = stderr_pipe
                    .write_all_async(format!("cal: year {y} out of range\n").as_bytes())
                    .await;
                return 1;
            }
            month = m;
            year = y;
            full_year = false;
        }
        _ => {
            let _ = stderr_pipe
                .write_all_async(b"cal: too many arguments\n")
                .await;
            return 1;
        }
    }

    if json_mode {
        let months_list: Vec<(i16, i8)> = if full_year {
            (1..=12).map(|m| (year, m)).collect()
        } else if three_months {
            let prev = if month == 1 { (year - 1, 12) } else { (year, month - 1) };
            let next = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
            vec![prev, (year, month), next]
        } else {
            vec![(year, month)]
        };
        let payload = if months_list.len() == 1 {
            serde_json::to_value(build_cal_month_json(months_list[0].0, months_list[0].1, monday_first))
                .unwrap()
        } else {
            serde_json::json!({
                "timezone": timezone_label(&now),
                "today": now.strftime("%Y-%m-%d").to_string(),
                "months": months_list
                    .into_iter()
                    .map(|(y, m)| build_cal_month_json(y, m, monday_first))
                    .collect::<Vec<_>>(),
            })
        };
        let s = serde_json::to_string_pretty(&payload).unwrap_or_default();
        let _ = stdout_pipe
            .write_all_async(format!("{s}\n").as_bytes())
            .await;
        return 0;
    }

    let mut out = String::new();
    if full_year {
        let _ = writeln!(out, "{year:^64}\n");
        for quarter in 0..4 {
            let base = (quarter * 3 + 1) as i8;
            let row = [(year, base), (year, base + 1), (year, base + 2)];
            out.push_str(&render_three_months_row(&row, monday_first, show_weeks, false));
            if quarter < 3 {
                out.push('\n');
            }
        }
    } else if three_months {
        let prev = if month == 1 { (year - 1, 12) } else { (year, month - 1) };
        let next = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
        out.push_str(&render_three_months_row(
            &[prev, (year, month), next],
            monday_first,
            show_weeks,
            true,
        ));
    } else {
        for line in render_month_lines(year, month, monday_first, show_weeks, true) {
            out.push_str(&line);
            out.push('\n');
        }
    }

    let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    0
}

// ==================== `dadd` ====================

pub async fn run_dadd(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut format_str: Option<String> = None;
    let mut explicit_tz: Option<String> = None;
    let mut json_mode = false;
    let mut positional: Vec<String> = Vec::new();

    // Preserve negative duration operands (e.g. `-1m`, `-5d`, `-2b`) as positional values
    // before `--`, while delegating all flag parsing to `lexopt`.
    let mut normalized: Vec<String> = Vec::with_capacity(args.len());
    let mut past_dd = false;
    let mut expect_val = false;
    for a in args {
        if expect_val {
            expect_val = false;
            normalized.push(a.clone());
            continue;
        }
        if !past_dd && a == "--" {
            past_dd = true;
            normalized.push(a.clone());
        } else if !past_dd && matches!(a.as_str(), "-f" | "--format" | "--tz") {
            expect_val = true;
            normalized.push(a.clone());
        } else if !past_dd
            && a.as_bytes().len() >= 2
            && a.as_bytes()[0] == b'-'
            && a.as_bytes()[1].is_ascii_digit()
        {
            normalized.push(format!("\0{a}"));
        } else {
            normalized.push(a.clone());
        }
    }

    let mut parser = lexopt::Parser::from_args(normalized.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let help = "Usage: dadd [OPTION]... <DATE|now|today> <DURATION>...\n\n\
                    Duration units: y (years), m/mo (months), w (weeks), d (days),\n\
                    \x20               b/bd (business days, Mon-Fri), h (hours), M/min (minutes), s (seconds)\n\n\
                    Options:\n\
                    \x20 -f, --format=FMT  strftime output format (default: %Y-%m-%d or ISO8601)\n\
                    \x20 --tz=ZONE         override timezone\n\
                    \x20 --json            output structured JSON snapshot\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            Ok(Some(Short('f') | Long("format"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => format_str = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("dadd: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Long("tz"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => explicit_tz = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("dadd: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Long("json"))) => json_mode = true,
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => positional.push(s.strip_prefix('\0').unwrap_or(&s).to_string()),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("dadd: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("dadd: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("dadd: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    let tz = match resolve_timezone(ctx, false, explicit_tz.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("dadd: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };

    let (base_raw, dur_tokens): (String, &[String]) = if positional.is_empty() {
        let _ = stderr_pipe
            .write_all_async(b"Usage: dadd <DATE|now|today> <DURATION>...\n")
            .await;
        return 1;
    } else if positional[0] == "-" {
        let raw_in = String::from_utf8_lossy(&stdin_pipe.drain_all_async().await)
            .trim()
            .to_string();
        (raw_in, &positional[1..])
    } else {
        (positional[0].clone(), &positional[1..])
    };

    if dur_tokens.is_empty() {
        let _ = stderr_pipe
            .write_all_async(b"dadd: missing duration operand (e.g. +5d, +5b, -1m)\n")
            .await;
        return 1;
    }

    let has_time_component = base_raw.contains(':')
        || base_raw.eq_ignore_ascii_case("now")
        || base_raw.starts_with('@')
        || dur_tokens.iter().any(|t| {
            t.ends_with('h')
                || t.ends_with('M')
                || t.ends_with("min")
                || t.ends_with('s')
                || t.ends_with("sec")
        });

    let mut zdt = match parse_date_input(&base_raw, &tz) {
        Ok(z) => z,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("dadd: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };

    for tok in dur_tokens {
        zdt = match apply_duration_token(zdt, tok) {
            Ok(next) => next,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("dadd: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        };
    }

    let out = if json_mode {
        serde_json::to_string_pretty(&build_date_json(&zdt)).unwrap_or_default()
    } else if let Some(ref fmt) = format_str {
        match format_zdt_strftime(&zdt, fmt) {
            Ok(s) => s,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("dadd: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    } else if has_time_component {
        zdt.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()
    } else {
        zdt.strftime("%Y-%m-%d").to_string()
    };

    let _ = stdout_pipe
        .write_all_async(format!("{out}\n").as_bytes())
        .await;
    0
}

// ==================== `ddiff` ====================

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DateDiffJson {
    from: String,
    to: String,
    days: i64,
    business_days: i64,
    weeks: i64,
    hours: i64,
    minutes: i64,
    seconds: i64,
}

pub async fn run_ddiff(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut format_str: Option<String> = None;
    let mut explicit_tz: Option<String> = None;
    let mut json_mode = false;
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let help = "Usage: ddiff [OPTION]... <DATE1> <DATE2>\n\n\
                    Options:\n\
                    \x20 -f, --format=FMT  output specifier: %d (days, default), %b (business days),\n\
                    \x20                   %w (weeks), %H (hours), %M (minutes), %S (seconds)\n\
                    \x20 --tz=ZONE         override timezone\n\
                    \x20 --json            output full structured JSON breakdown\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            Ok(Some(Short('f') | Long("format"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => format_str = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("ddiff: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Long("tz"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => explicit_tz = Some(v),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("ddiff: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(Long("json"))) => json_mode = true,
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => positional.push(s),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("ddiff: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("ddiff: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("ddiff: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    if positional.len() != 2 {
        let _ = stderr_pipe
            .write_all_async(b"Usage: ddiff [-f FMT] [--json] <DATE1> <DATE2>\n")
            .await;
        return 1;
    }

    let tz = match resolve_timezone(ctx, false, explicit_tz.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("ddiff: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };

    let z1 = match parse_date_input(&positional[0], &tz) {
        Ok(z) => z,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("ddiff: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };
    let z2 = match parse_date_input(&positional[1], &tz) {
        Ok(z) => z,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("ddiff: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };

    let dur: SignedDuration = z2.timestamp() - z1.timestamp();
    let total_secs = dur.as_secs();
    let total_mins = total_secs / 60;
    let total_hours = total_secs / 3600;
    let calendar_days = (z2.date() - z1.date()).get_days() as i64;
    let bdays = count_business_days(z1.date(), z2.date());
    let weeks = calendar_days / 7;

    let out = if json_mode {
        let payload = DateDiffJson {
            from: z1.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            to: z2.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            days: calendar_days,
            business_days: bdays,
            weeks,
            hours: total_hours,
            minutes: total_mins,
            seconds: total_secs,
        };
        serde_json::to_string_pretty(&payload).unwrap_or_default()
    } else {
        let fmt = format_str.as_deref().unwrap_or("%d");
        fmt.replace("%d", &calendar_days.to_string())
            .replace("%b", &bdays.to_string())
            .replace("%w", &weeks.to_string())
            .replace("%H", &total_hours.to_string())
            .replace("%M", &total_mins.to_string())
            .replace("%S", &total_secs.to_string())
    };

    let _ = stdout_pipe
        .write_all_async(format!("{out}\n").as_bytes())
        .await;
    0
}
