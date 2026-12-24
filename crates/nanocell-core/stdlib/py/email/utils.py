"""Miscellaneous utilities for the email package (RFC 2822 dates, addresses, message IDs)."""

import datetime as _dt
import os as _os
import re as _re
import time as _time
from email.header import Header as _Header
from urllib.parse import quote as _url_quote, unquote as _url_unquote

__all__ = [
    "collapse_rfc2231_value",
    "decode_params",
    "decode_rfc2231",
    "encode_rfc2231",
    "format_datetime",
    "formataddr",
    "formatdate",
    "getaddresses",
    "localtime",
    "make_msgid",
    "mktime_tz",
    "parseaddr",
    "parsedate",
    "parsedate_to_datetime",
    "parsedate_tz",
    "quote",
    "unquote",
]

_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_MONTH_MAP = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_TZ_ABBREV = {
    "UT": 0, "UTC": 0, "GMT": 0, "Z": 0,
    "EST": -5 * 3600, "EDT": -4 * 3600,
    "CST": -6 * 3600, "CDT": -5 * 3600,
    "MST": -7 * 3600, "MDT": -6 * 3600,
    "PST": -8 * 3600, "PDT": -7 * 3600,
}


def quote(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"')


def unquote(s):
    s = str(s)
    if len(s) > 1:
        if s.startswith('"') and s.endswith('"'):
            return s[1:-1].replace("\\\\", "\\").replace('\\"', '"')
        if s.startswith("<") and s.endswith(">"):
            return s[1:-1]
    return s


def _strip_comments(s):
    out = []
    depth = 0
    in_quote = False
    esc = False
    for ch in s:
        if esc:
            if depth == 0:
                out.append(ch)
            esc = False
            continue
        if ch == "\\":
            esc = True
            if depth == 0:
                out.append(ch)
            continue
        if ch == '"' and depth == 0:
            in_quote = not in_quote
            out.append(ch)
            continue
        if not in_quote:
            if ch == "(":
                depth += 1
                continue
            if ch == ")" and depth > 0:
                depth -= 1
                continue
        if depth == 0:
            out.append(ch)
    return "".join(out)


def parseaddr(addr):
    """Parse a single RFC 2822 address into `(realname, email_address)`."""
    if not addr:
        return ("", "")
    s = _strip_comments(str(addr)).strip()
    if not s:
        return ("", "")
    # Angle-bracket form: Display Name <user@example.com>
    lt = s.rfind("<")
    gt = s.rfind(">")
    if lt != -1 and gt > lt:
        name = s[:lt].strip()
        email_addr = s[lt + 1 : gt].strip()
        return (unquote(name), email_addr)
    # Bare email address
    if "@" in s:
        return ("", s.strip())
    return ("", s)


def _split_address_list(text):
    items = []
    cur = []
    in_quote = False
    angle = 0
    paren = 0
    esc = False
    for ch in text:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\":
            cur.append(ch)
            esc = True
            continue
        if ch == '"' and paren == 0:
            in_quote = not in_quote
            cur.append(ch)
        elif not in_quote:
            if ch == "(":
                paren += 1
                cur.append(ch)
            elif ch == ")" and paren > 0:
                paren -= 1
                cur.append(ch)
            elif ch == "<" and paren == 0:
                angle += 1
                cur.append(ch)
            elif ch == ">" and paren == 0 and angle > 0:
                angle -= 1
                cur.append(ch)
            elif ch == "," and paren == 0 and angle == 0:
                item = "".join(cur).strip()
                if item:
                    items.append(item)
                cur = []
            else:
                cur.append(ch)
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def getaddresses(fieldvalues):
    """Return a list of `(realname, email_address)` pairs from header strings."""
    all_str = ", ".join(str(v) for v in fieldvalues if v is not None)
    return [parseaddr(part) for part in _split_address_list(all_str)]


def formataddr(pair, charset="utf-8"):
    """Format a `(realname, email_address)` pair as an RFC 2822 address string."""
    name, address = pair
    address = str(address)
    if not name:
        return address
    name_str = str(name)
    if not name_str.isascii():
        encoded = _Header(name_str, charset).encode()
        return f"{encoded} <{address}>"
    needs_quote = any(c in name_str for c in '()<>@,;:\\".[]')
    if needs_quote:
        return f'"{quote(name_str)}" <{address}>'
    return f"{name_str} <{address}>"


def parsedate_tz(data):
    """Convert an RFC 2822 date string to a 10-tuple `(Y, M, D, H, m, s, 0, 1, -1, tz_offset)`."""
    if not data:
        return None
    s = str(data).strip()
    # Strip optional weekday prefix "Mon, "
    if "," in s:
        _, s = s.split(",", 1)
        s = s.strip()
    # Strip trailing parenthesized timezone comment like "(UTC)"
    s = _re.sub(r"\s*\([^)]*\)\s*$", "", s).strip()
    parts = s.split()
    if len(parts) < 4:
        return None
    try:
        # Either "DD Mon YYYY HH:MM[:SS] [TZ]" or "Mon DD HH:MM:SS YYYY [TZ]"
        if parts[0].isdigit():
            day = int(parts[0])
            month = _MONTH_MAP.get(parts[1][:3].lower())
            year = int(parts[2])
            time_str = parts[3]
            tz_str = parts[4] if len(parts) > 4 else None
        else:
            month = _MONTH_MAP.get(parts[0][:3].lower())
            day = int(parts[1])
            time_str = parts[2]
            year = int(parts[3])
            tz_str = parts[4] if len(parts) > 4 else None
        if month is None:
            return None
        if year < 100:
            year += 1900 if year >= 69 else 2000
        t_parts = time_str.split(":")
        hh = int(t_parts[0])
        mm = int(t_parts[1]) if len(t_parts) > 1 else 0
        ss = int(t_parts[2]) if len(t_parts) > 2 else 0
    except (ValueError, IndexError):
        return None

    tz_offset = None
    if tz_str:
        tz_u = tz_str.upper()
        if tz_u in _TZ_ABBREV:
            tz_offset = _TZ_ABBREV[tz_u]
        else:
            m = _re.match(r"^([+-])(\d{2}):?(\d{2})$", tz_str)
            if m:
                sign = 1 if m.group(1) == "+" else -1
                tz_offset = sign * (int(m.group(2)) * 3600 + int(m.group(3)) * 60)
    return (year, month, day, hh, mm, ss, 0, 1, -1, tz_offset)


def parsedate(data):
    """Convert an RFC 2822 date string to a 9-tuple."""
    t = parsedate_tz(data)
    return t[:9] if t is not None else None


def mktime_tz(data):
    """Turn a 10-tuple as returned by `parsedate_tz()` into a UTC timestamp."""
    if data[9] is None:
        return _time.mktime(data[:9])
    dt = _dt.datetime(data[0], data[1], data[2], data[3], data[4], data[5], tzinfo=_dt.timezone.utc)
    return dt.timestamp() - data[9]


def parsedate_to_datetime(data):
    """Parse an RFC 2822 date string into a `datetime.datetime` object."""
    parsed = parsedate_tz(data)
    if parsed is None:
        raise ValueError(f"Invalid RFC 2822 date: {data!r}")
    y, mo, d, hh, mm, ss, _, _, _, tz_off = parsed
    if tz_off is None:
        return _dt.datetime(y, mo, d, hh, mm, ss)
    tz = _dt.timezone.utc if tz_off == 0 else _dt.timezone(_dt.timedelta(seconds=tz_off))
    return _dt.datetime(y, mo, d, hh, mm, ss, tzinfo=tz)


def localtime(dt=None):
    """Return local time as an aware datetime object."""
    if dt is None:
        return _dt.datetime.now().astimezone()
    return dt.astimezone()


def format_datetime(dt, usegmt=False):
    """Format a `datetime` object as an RFC 2822 date string."""
    wd = _DAYS[dt.weekday()]
    mo = _MONTHS[dt.month]
    if dt.tzinfo is None:
        zone = "-0000"
    else:
        off = dt.utcoffset()
        secs = int(off.total_seconds()) if off is not None else 0
        if usegmt and secs == 0:
            zone = "GMT"
        else:
            sign = "+" if secs >= 0 else "-"
            abs_s = abs(secs)
            zone = f"{sign}{abs_s // 3600:02d}{(abs_s % 3600) // 60:02d}"
    return f"{wd}, {dt.day:02d} {mo} {dt.year:04d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d} {zone}"


def formatdate(timeval=None, localtime=False, usegmt=False):
    """Format a Unix timestamp (or current time) as an RFC 2822 date string."""
    if timeval is None:
        timeval = _time.time()
    if localtime:
        dt = _dt.datetime.fromtimestamp(timeval).astimezone()
    else:
        dt = _dt.datetime.fromtimestamp(timeval, tz=_dt.timezone.utc)
    return format_datetime(dt, usegmt=usegmt)


def make_msgid(idstring=None, domain=None):
    """Return a RFC 2822 compliant Message-ID string."""
    timeval = int(_time.time() * 100)
    rand_hex = _os.urandom(8).hex()
    id_part = f".{idstring}" if idstring is not None else ""
    dom = domain or "nanocell.local"
    return f"<{timeval}.{rand_hex}{id_part}@{dom}>"


def decode_rfc2231(s):
    parts = str(s).split("'", 2)
    if len(parts) <= 2:
        return (None, None, s)
    return (parts[0], parts[1], parts[2])


def encode_rfc2231(s, charset=None, language=None):
    encoded = _url_quote(str(s), safe="", encoding=charset or "ascii")
    if charset is None and language is None:
        return encoded
    return f"{charset or ''}'{language or ''}'{encoded}"


def collapse_rfc2231_value(value, errors="replace", fallback_charset="us-ascii"):
    if not isinstance(value, tuple) or len(value) != 3:
        return unquote(str(value))
    charset, _lang, text = value
    cs = charset or fallback_charset
    return _url_unquote(text, encoding=cs, errors=errors)


def decode_params(params):
    return [(k, unquote(v)) for k, v in params]
