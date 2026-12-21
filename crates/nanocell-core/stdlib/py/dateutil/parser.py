"""python-dateutil.parser compatible flexible date/time string parser for Monty."""

import datetime as _dt
import re as _re

__all__ = ["ParserError", "isoparse", "parse"]

ParserError = ValueError

_MONTHS = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}

_ISO_RE = _re.compile(
    r"^(\d{4})-(\d{1,2})-(\d{1,2})"
    r"(?:[T ](\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?)?"
    r"(?:\s*(Z|[+-]\d{2}:?\d{2}|UTC|GMT))?$",
    _re.IGNORECASE,
)

_SLASH_YMD_RE = _re.compile(
    r"^(\d{4})/(\d{1,2})/(\d{1,2})"
    r"(?:[T ](\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?)?"
    r"(?:\s*(Z|[+-]\d{2}:?\d{2}|UTC|GMT))?$",
    _re.IGNORECASE,
)

_MDY_SLASH_RE = _re.compile(
    r"^(\d{1,2})[/-](\d{1,2})[/-](\d{4})"
    r"(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s*(AM|PM))?)?$",
    _re.IGNORECASE,
)

_MONTH_FIRST_RE = _re.compile(
    r"^(?:[A-Za-z]{3,9},?\s+)?([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})"
    r"(?:[,\s]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s*(AM|PM))?)?"
    r"(?:\s*(Z|[+-]\d{2}:?\d{2}|UTC|GMT))?$",
    _re.IGNORECASE,
)

_DAY_FIRST_RE = _re.compile(
    r"^(?:[A-Za-z]{3,9},?\s+)?(\d{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})"
    r"(?:[,\s]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s*(AM|PM))?)?"
    r"(?:\s*(Z|[+-]\d{2}:?\d{2}|UTC|GMT))?$",
    _re.IGNORECASE,
)


def _parse_tz(tz_str):
    if not tz_str:
        return None
    up = tz_str.upper()
    if up in ("Z", "UTC", "GMT"):
        return _dt.timezone.utc  # noqa: UP017
    sign = 1 if up[0] == "+" else -1
    digits = up[1:].replace(":", "")
    hours = int(digits[:2])
    mins = int(digits[2:4])
    return _dt.timezone(_dt.timedelta(hours=sign * hours, minutes=sign * mins))


def _parse_microsecond(frac):
    if not frac:
        return 0
    padded = (frac + "000000")[:6]
    return int(padded)


def _apply_ampm(hour, ampm):
    if not ampm:
        return hour
    up = ampm.upper()
    if up == "AM":
        return 0 if hour == 12 else hour
    if up == "PM":
        return hour if hour == 12 else hour + 12
    return hour


def isoparse(dt_str):
    s = str(dt_str).strip()
    m = _ISO_RE.match(s)
    if not m:
        raise ParserError(f"Unknown ISO string format: {dt_str!r}")
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    hour = int(m.group(4)) if m.group(4) else 0
    minute = int(m.group(5)) if m.group(5) else 0
    second = int(m.group(6)) if m.group(6) else 0
    micro = _parse_microsecond(m.group(7))
    tz = _parse_tz(m.group(8))
    return _dt.datetime(year, month, day, hour, minute, second, micro, tzinfo=tz)


def parse(timestr, default=None, ignoretz=False, dayfirst=False):
    _ = default
    s = str(timestr).strip()
    if not s:
        raise ParserError("String does not contain a date")

    for rx in (_ISO_RE, _SLASH_YMD_RE):
        m = rx.match(s)
        if m:
            year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
            hour = int(m.group(4)) if m.group(4) else 0
            minute = int(m.group(5)) if m.group(5) else 0
            second = int(m.group(6)) if m.group(6) else 0
            micro = _parse_microsecond(m.group(7))
            tz = None if ignoretz else _parse_tz(m.group(8))
            return _dt.datetime(year, month, day, hour, minute, second, micro, tzinfo=tz)

    m = _MONTH_FIRST_RE.match(s)
    if m:
        mon = _MONTHS.get(m.group(1).lower())
        if mon is not None:
            day = int(m.group(2))
            year = int(m.group(3))
            hour = _apply_ampm(int(m.group(4)) if m.group(4) else 0, m.group(7))
            minute = int(m.group(5)) if m.group(5) else 0
            second = int(m.group(6)) if m.group(6) else 0
            tz = None if ignoretz else _parse_tz(m.group(8))
            return _dt.datetime(year, mon, day, hour, minute, second, tzinfo=tz)

    m = _DAY_FIRST_RE.match(s)
    if m:
        mon = _MONTHS.get(m.group(2).lower())
        if mon is not None:
            day = int(m.group(1))
            year = int(m.group(3))
            hour = _apply_ampm(int(m.group(4)) if m.group(4) else 0, m.group(7))
            minute = int(m.group(5)) if m.group(5) else 0
            second = int(m.group(6)) if m.group(6) else 0
            tz = None if ignoretz else _parse_tz(m.group(8))
            return _dt.datetime(year, mon, day, hour, minute, second, tzinfo=tz)

    m = _MDY_SLASH_RE.match(s)
    if m:
        a, b, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if dayfirst or a > 12:
            day, month = a, b
        else:
            month, day = a, b
        hour = _apply_ampm(int(m.group(4)) if m.group(4) else 0, m.group(7))
        minute = int(m.group(5)) if m.group(5) else 0
        second = int(m.group(6)) if m.group(6) else 0
        return _dt.datetime(year, month, day, hour, minute, second)

    raise ParserError(f"Unknown string format: {timestr!r}")
