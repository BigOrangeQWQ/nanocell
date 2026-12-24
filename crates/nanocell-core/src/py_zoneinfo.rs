//! Native Rust IANA timezone bridge (`_nanocell_zoneinfo`) for Monty backed by `jiff`'s
//! bundled IANA tzdb, plus `TZ` -> `SandboxTimeZone` resolution for Monty `OsPolicy`.

use jiff::civil::{self, DateTime as CivilDateTime};
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::{SignedDuration, Timestamp};
use monty_types::{
    ExcType, ExtFunctionResult, MontyException, MontyObject, MontyUuid, ObjectRef,
    SandboxTimeZone,
    unstable::{self as monty_unstable, MontyNode},
};

const ZONEINFO_BRIDGE_UUID: MontyUuid =
    MontyUuid::from_u128(0x4e414e4f_43454c4c_5a4f4e45_494e4601);

/// Maximum binary TZif payload accepted by `ZoneInfo.from_file()` (real TZif files are ~2-5 KiB).
const MAX_TZIF_BYTES: usize = 256 * 1024;

/// Build the native `_nanocell_zoneinfo` host-bridge module.
pub fn build_native_py_zoneinfo_bridge_module() -> ExtFunctionResult {
    let m = MontyObject::module(
        "_nanocell_zoneinfo",
        ZONEINFO_BRIDGE_UUID,
        [
            (
                MontyObject::string("validate"),
                MontyObject::function("_nanocell_zi_validate", None),
            ),
            (
                MontyObject::string("validate_tzif"),
                MontyObject::function("_nanocell_zi_validate_tzif", None),
            ),
            (
                MontyObject::string("available"),
                MontyObject::function("_nanocell_zi_available", None),
            ),
            (
                MontyObject::string("info_local"),
                MontyObject::function("_nanocell_zi_info_local", None),
            ),
            (
                MontyObject::string("info_utc"),
                MontyObject::function("_nanocell_zi_info_utc", None),
            ),
            (
                MontyObject::string("info_now"),
                MontyObject::function("_nanocell_zi_info_now", None),
            ),
            (
                MontyObject::string("info_ts"),
                MontyObject::function("_nanocell_zi_info_ts", None),
            ),
        ],
    );
    m.into()
}

/// Resolve an optional `TZ` env string into Monty's `SandboxTimeZone`.
///
/// Mirrors `nanocell-engine`'s `builtins_time::parse_timezone_spec`: supports IANA zone names
/// (e.g. `"Asia/Shanghai"`, `"America/New_York"`), `"UTC"` / `"GMT"` / `"Z"`, fixed offsets
/// (`"+08:00"`, `"-05:00"`, `"UTC+8"`), and falls back to the host's local timezone when `TZ`
/// is unset (or UTC if the host timezone cannot be determined).
pub fn resolve_monty_sandbox_timezone(tz_env: Option<&str>) -> SandboxTimeZone {
    let Some(raw) = tz_env else {
        return host_system_sandbox_timezone();
    };
    let trimmed = raw.trim().trim_start_matches(':');
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("UTC")
        || trimmed.eq_ignore_ascii_case("GMT")
        || trimmed.eq_ignore_ascii_case("Z")
    {
        return SandboxTimeZone::utc();
    }
    if trimmed.eq_ignore_ascii_case("local") || trimmed.eq_ignore_ascii_case("system") {
        return host_system_sandbox_timezone();
    }
    if let Ok(named) = SandboxTimeZone::named(trimmed) {
        return named;
    }
    if let Some((offset_seconds, name)) = parse_fixed_offset_seconds(trimmed) {
        return SandboxTimeZone::Fixed {
            offset_seconds,
            name,
        };
    }
    if let Ok(tz) = TimeZone::posix(trimmed) {
        let info = tz.to_offset_info(Timestamp::now());
        return SandboxTimeZone::Fixed {
            offset_seconds: info.offset().seconds(),
            name: Some(info.abbreviation().to_string()),
        };
    }
    SandboxTimeZone::utc()
}

fn host_system_sandbox_timezone() -> SandboxTimeZone {
    let sys = TimeZone::system();
    if let Some(iana) = sys.iana_name()
        && let Ok(named) = SandboxTimeZone::named(iana)
    {
        return named;
    }
    let info = sys.to_offset_info(Timestamp::now());
    SandboxTimeZone::Fixed {
        offset_seconds: info.offset().seconds(),
        name: Some(info.abbreviation().to_string()),
    }
}

fn parse_fixed_offset_seconds(spec: &str) -> Option<(i32, Option<String>)> {
    let s = spec.trim();
    let rest = s
        .strip_prefix("UTC")
        .or_else(|| s.strip_prefix("GMT"))
        .or_else(|| s.strip_prefix("utc"))
        .or_else(|| s.strip_prefix("gmt"))
        .unwrap_or(s);
    if rest.is_empty() && (s.eq_ignore_ascii_case("UTC") || s.eq_ignore_ascii_case("GMT")) {
        return Some((0, Some("UTC".to_string())));
    }
    let (sign, digits) = if let Some(r) = rest.strip_prefix('+') {
        (1i32, r)
    } else {
        let r = rest.strip_prefix('-')?;
        (-1i32, r)
    };
    let (h_str, m_str) = if let Some((h, m)) = digits.split_once(':') {
        (h, m)
    } else if digits.len() == 4 && digits.chars().all(|c| c.is_ascii_digit()) {
        (&digits[..2], &digits[2..])
    } else if !digits.is_empty()
        && digits.len() <= 2
        && digits.chars().all(|c| c.is_ascii_digit())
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
    Some((total_secs, None))
}

fn validate_key_syntax(key: &str) -> Result<(), MontyException> {
    if key.is_empty()
        || key.starts_with('/')
        || key.starts_with('\\')
        || key.contains('\0')
        || key.contains('\\')
        || key.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(MontyException::new(
            ExcType::ValueError,
            Some(format!("ZoneInfo keys may not be absolute paths or contain '..': {key:?}")),
        ));
    }
    Ok(())
}

fn resolve_tz_from_arg(arg: ObjectRef<'_>) -> Result<TimeZone, MontyException> {
    if let MontyNode::Bytes(data) = monty_unstable::node(arg) {
        if data.len() > MAX_TZIF_BYTES {
            return Err(MontyException::new(
                ExcType::ValueError,
                Some(format!("TZif data exceeds maximum size ({MAX_TZIF_BYTES} bytes)")),
            ));
        }
        return TimeZone::tzif("custom", data).map_err(|e| {
            MontyException::new(ExcType::ValueError, Some(format!("Invalid TZif data: {e}")))
        });
    }
    let Some(key) = arg.as_str() else {
        return Err(MontyException::new(
            ExcType::TypeError,
            Some("timezone key must be str or bytes".to_string()),
        ));
    };
    validate_key_syntax(key)?;
    TimeZone::get(key).map_err(|_| {
        MontyException::new(
            ExcType::KeyError,
            Some(format!("No time zone found with key {key}")),
        )
    })
}

fn dst_seconds_at(tz: &TimeZone, ts: Timestamp) -> i32 {
    let info = tz.to_offset_info(ts);
    if !info.dst().is_dst() {
        return 0;
    }
    let cur = info.offset().seconds();
    // Look at surrounding transitions to find the adjacent standard-time offset
    // (handles non-1h DST like Australia/Lord_Howe's +30m accurately).
    for tr in tz.preceding(ts).take(4) {
        if !tr.dst().is_dst() {
            let diff = cur - tr.offset().seconds();
            if diff > 0 {
                return diff;
            }
        }
    }
    for tr in tz.following(ts).take(4) {
        if !tr.dst().is_dst() {
            let diff = cur - tr.offset().seconds();
            if diff > 0 {
                return diff;
            }
        }
    }
    3600
}

fn fold_for_instant(tz: &TimeZone, civil: CivilDateTime, offset_secs: i32) -> i64 {
    match tz.to_ambiguous_timestamp(civil).offset() {
        AmbiguousOffset::Fold { after, .. } if after.seconds() == offset_secs => 1,
        _ => 0,
    }
}

fn build_zoned_tuple(tz: &TimeZone, ts: Timestamp) -> MontyObject {
    let info = tz.to_offset_info(ts);
    let offset_sec = info.offset().seconds();
    let dst_sec = dst_seconds_at(tz, ts);
    let abbrev = info.abbreviation().to_string();
    let zdt = ts.to_zoned_datetime(tz.clone());
    let civil = zdt.datetime();
    let fold = fold_for_instant(tz, civil, offset_sec);
    MontyObject::tuple([
        MontyObject::int(i64::from(offset_sec)),
        MontyObject::int(i64::from(dst_sec)),
        MontyObject::string(abbrev),
        MontyObject::int(i64::from(civil.year())),
        MontyObject::int(i64::from(civil.month())),
        MontyObject::int(i64::from(civil.day())),
        MontyObject::int(i64::from(civil.hour())),
        MontyObject::int(i64::from(civil.minute())),
        MontyObject::int(i64::from(civil.second())),
        MontyObject::int(i64::from(civil.subsec_nanosecond() / 1_000)),
        MontyObject::int(fold),
    ])
}

/// `_nanocell_zi_validate(key)` -> canonical key `str` if found, `None` if absent, `ValueError` if invalid syntax.
pub fn execute_py_zi_validate(key: &str) -> ExtFunctionResult {
    if let Err(exc) = validate_key_syntax(key) {
        return exc.into();
    }
    match TimeZone::get(key) {
        Ok(tz) => {
            if tz.iana_name().is_some() {
                MontyObject::string(key.to_string()).into()
            } else {
                MontyObject::none().into()
            }
        }
        Err(_) => MontyObject::none().into(),
    }
}

/// `_nanocell_zi_validate_tzif(data: bytes)` -> `True` or raises `ValueError`.
pub fn execute_py_zi_validate_tzif(arg: ObjectRef<'_>) -> ExtFunctionResult {
    if let MontyNode::Bytes(data) = monty_unstable::node(arg) {
        if data.len() > MAX_TZIF_BYTES {
            return MontyException::new(
                ExcType::ValueError,
                Some(format!("TZif data exceeds maximum size ({MAX_TZIF_BYTES} bytes)")),
            )
            .into();
        }
        match TimeZone::tzif("custom", data) {
            Ok(_) => MontyObject::bool(true).into(),
            Err(e) => {
                MontyException::new(ExcType::ValueError, Some(format!("Invalid TZif file: {e}")))
                    .into()
            }
        }
    } else {
        MontyException::new(
            ExcType::TypeError,
            Some("TZif data must be bytes".to_string()),
        )
        .into()
    }
}

/// `_nanocell_zi_available()` -> `list[str]` of all IANA keys in bundled tzdb.
pub fn execute_py_zi_available() -> ExtFunctionResult {
    let names: Vec<MontyObject> = jiff::tz::db()
        .available()
        .map(|name| MontyObject::string(name.as_str().to_string()))
        .collect();
    MontyObject::list(names).into()
}

fn make_civil(
    y: i64,
    m: i64,
    d: i64,
    hh: i64,
    mm: i64,
    ss: i64,
    us: i64,
) -> Result<CivilDateTime, MontyException> {
    let year = i16::try_from(y).map_err(|_| {
        MontyException::new(ExcType::ValueError, Some(format!("year out of range: {y}")))
    })?;
    let month = i8::try_from(m).map_err(|_| {
        MontyException::new(ExcType::ValueError, Some(format!("month out of range: {m}")))
    })?;
    let day = i8::try_from(d).map_err(|_| {
        MontyException::new(ExcType::ValueError, Some(format!("day out of range: {d}")))
    })?;
    let hour = if (0..=23).contains(&hh) {
        hh as i8
    } else {
        return Err(MontyException::new(
            ExcType::ValueError,
            Some(format!("hour must be in 0..23: {hh}")),
        ));
    };
    let minute = if (0..=59).contains(&mm) {
        mm as i8
    } else {
        return Err(MontyException::new(
            ExcType::ValueError,
            Some(format!("minute must be in 0..59: {mm}")),
        ));
    };
    let second = if (0..=59).contains(&ss) {
        ss as i8
    } else {
        return Err(MontyException::new(
            ExcType::ValueError,
            Some(format!("second must be in 0..59: {ss}")),
        ));
    };
    let nano = if (0..=999_999).contains(&us) {
        (us * 1_000) as i32
    } else {
        return Err(MontyException::new(
            ExcType::ValueError,
            Some(format!("microsecond must be in 0..999999: {us}")),
        ));
    };
    civil::DateTime::new(year, month, day, hour, minute, second, nano)
        .map_err(|e| MontyException::new(ExcType::ValueError, Some(format!("invalid datetime: {e}"))))
}

/// `_nanocell_zi_info_local(key_or_tzif, y, m, d, H, M, S, us, fold)`
/// -> `(offset_seconds, dst_seconds, tzname)`.
#[allow(clippy::too_many_arguments)]
pub fn execute_py_zi_info_local(
    key_arg: ObjectRef<'_>,
    y: i64,
    m: i64,
    d: i64,
    hh: i64,
    mm: i64,
    ss: i64,
    us: i64,
    fold: i64,
) -> ExtFunctionResult {
    let tz = match resolve_tz_from_arg(key_arg) {
        Ok(tz) => tz,
        Err(exc) => return exc.into(),
    };
    let civil = match make_civil(y, m, d, hh, mm, ss, us) {
        Ok(c) => c,
        Err(exc) => return exc.into(),
    };
    let amb = tz.to_ambiguous_timestamp(civil);
    let ts = match if fold == 1 { amb.later() } else { amb.earlier() } {
        Ok(ts) => ts,
        Err(_) => {
            // Clamp outside jiff timestamp range (years near 1 or 9999)
            if y < 1970 { Timestamp::MIN } else { Timestamp::MAX }
        }
    };
    let info = tz.to_offset_info(ts);
    let offset_sec = info.offset().seconds();
    let dst_sec = dst_seconds_at(&tz, ts);
    let abbrev = info.abbreviation().to_string();
    MontyObject::tuple([
        MontyObject::int(i64::from(offset_sec)),
        MontyObject::int(i64::from(dst_sec)),
        MontyObject::string(abbrev),
    ])
    .into()
}

/// `_nanocell_zi_info_utc(key_or_tzif, y, m, d, H, M, S, us)`
/// -> `(offset_sec, dst_sec, abbrev, ly, lm, ld, lH, lM, lS, lus, fold)`.
#[allow(clippy::too_many_arguments)]
pub fn execute_py_zi_info_utc(
    key_arg: ObjectRef<'_>,
    y: i64,
    m: i64,
    d: i64,
    hh: i64,
    mm: i64,
    ss: i64,
    us: i64,
) -> ExtFunctionResult {
    let tz = match resolve_tz_from_arg(key_arg) {
        Ok(tz) => tz,
        Err(exc) => return exc.into(),
    };
    let civil = match make_civil(y, m, d, hh, mm, ss, us) {
        Ok(c) => c,
        Err(exc) => return exc.into(),
    };
    let dur = civil.duration_since(civil::date(1970, 1, 1).at(0, 0, 0, 0));
    let ts = Timestamp::new(dur.as_secs(), dur.subsec_nanos()).unwrap_or(if dur.is_negative() {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    });
    build_zoned_tuple(&tz, ts).into()
}

/// `_nanocell_zi_info_now(key_or_tzif)`
/// -> `(offset_sec, dst_sec, abbrev, ly, lm, ld, lH, lM, lS, lus, fold)`.
pub fn execute_py_zi_info_now(key_arg: ObjectRef<'_>) -> ExtFunctionResult {
    let tz = match resolve_tz_from_arg(key_arg) {
        Ok(tz) => tz,
        Err(exc) => return exc.into(),
    };
    build_zoned_tuple(&tz, Timestamp::now()).into()
}

/// `_nanocell_zi_info_ts(key_or_tzif, ts_secs)`
/// -> `(offset_sec, dst_sec, abbrev, ly, lm, ld, lH, lM, lS, lus, fold)`.
pub fn execute_py_zi_info_ts(key_arg: ObjectRef<'_>, ts_secs: f64) -> ExtFunctionResult {
    if !ts_secs.is_finite() {
        return MontyException::new(
            ExcType::ValueError,
            Some("timestamp must be finite".to_string()),
        )
        .into();
    }
    let tz = match resolve_tz_from_arg(key_arg) {
        Ok(tz) => tz,
        Err(exc) => return exc.into(),
    };
    let min_secs = Timestamp::MIN.as_second() as f64 - 1.0;
    let max_secs = Timestamp::MAX.as_second() as f64 + 1.0;
    if ts_secs < min_secs || ts_secs > max_secs {
        return MontyException::new(
            ExcType::OverflowError,
            Some(format!("timestamp out of range: {ts_secs}")),
        )
        .into();
    }
    let whole = ts_secs.floor();
    let frac_us = ((ts_secs - whole) * 1_000_000.0).round() as i64;
    let mut secs = whole as i64;
    let mut micros = frac_us;
    if micros >= 1_000_000 {
        secs = match secs.checked_add(1) {
            Some(s) => s,
            None => {
                return MontyException::new(
                    ExcType::OverflowError,
                    Some("timestamp out of range".to_string()),
                )
                .into();
            }
        };
        micros -= 1_000_000;
    } else if micros < 0 {
        secs = match secs.checked_sub(1) {
            Some(s) => s,
            None => {
                return MontyException::new(
                    ExcType::OverflowError,
                    Some("timestamp out of range".to_string()),
                )
                .into();
            }
        };
        micros += 1_000_000;
    }
    let dur = SignedDuration::new(secs, (micros * 1_000) as i32);
    let ts = match Timestamp::new(dur.as_secs(), dur.subsec_nanos()) {
        Ok(t) => t,
        Err(e) => {
            return MontyException::new(
                ExcType::OverflowError,
                Some(format!("timestamp out of range: {e}")),
            )
            .into();
        }
    };
    build_zoned_tuple(&tz, ts).into()
}
