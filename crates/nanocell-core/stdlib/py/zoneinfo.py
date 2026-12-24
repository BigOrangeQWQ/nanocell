"""PEP 615 IANA time zone support (`zoneinfo`) backed by Nanocell's bundled Rust tzdb."""

import datetime as _dt
import os as _os

import _nanocell_zoneinfo as _zi

__all__ = [
    "InvalidTZPathWarning",
    "TZPATH",
    "ZoneInfo",
    "ZoneInfoNotFoundError",
    "available_timezones",
    "reset_tzpath",
]


ZoneInfoNotFoundError = KeyError
InvalidTZPathWarning = Exception


TZPATH = ()
_ZONE_CACHE = {}


def _is_zoneinfo(obj):
    return isinstance(obj, ZoneInfo)


def _to_fixed_tz_from_info(offset_sec, abbrev):
    if offset_sec == 0 and (abbrev == "UTC" or not abbrev):
        return _dt.timezone.utc
    return _dt.timezone(_dt.timedelta(seconds=offset_sec), abbrev)


class ZoneInfo:
    """Concrete IANA time zone implementation backed by Nanocell's Rust `jiff` tzdb."""

    def __new__(cls, key):
        if not isinstance(key, str):
            raise TypeError(f"ZoneInfo key must be str, not {type(key).__name__}")
        cached = _ZONE_CACHE.get((cls.__name__, id(cls), key))
        if cached is not None:
            return cached
        obj = object.__new__(cls)
        obj._initialized = False
        return obj

    def __init__(self, key):
        if getattr(self, "_initialized", False):
            return
        if not isinstance(key, str):
            raise TypeError(f"ZoneInfo key must be str, not {type(key).__name__}")
        validated = _zi.validate(key)
        if validated is None:
            raise ZoneInfoNotFoundError(f"No time zone found with key {key}")
        self.key = key
        self._tzif_bytes = None
        self._initialized = True
        cls = type(self)
        _ZONE_CACHE[(cls.__name__, id(cls), key)] = self

    def no_cache(key):
        if not isinstance(key, str):
            raise TypeError(f"ZoneInfo key must be str, not {type(key).__name__}")
        validated = _zi.validate(key)
        if validated is None:
            raise ZoneInfoNotFoundError(f"No time zone found with key {key}")
        obj = object.__new__(ZoneInfo)
        obj.key = key
        obj._tzif_bytes = None
        obj._initialized = True
        return obj

    def from_file(fobj, key=None):
        data = fobj.read()
        if not isinstance(data, bytes):
            raise TypeError("from_file() requires a binary file-like object returning bytes")
        _zi.validate_tzif(data)
        obj = object.__new__(ZoneInfo)
        obj.key = key
        obj._tzif_bytes = data
        obj._initialized = True
        return obj

    def clear_cache(only_keys=None):
        if only_keys is None:
            _ZONE_CACHE.clear()
        else:
            key_set = set(only_keys)
            to_remove = [ck for ck in _ZONE_CACHE if ck[2] in key_set]
            for ck in to_remove:
                _ZONE_CACHE.pop(ck, None)

    def _source(self):
        if self._tzif_bytes is not None:
            return self._tzif_bytes
        return self.key

    def _info_for_dt(self, dt):
        if dt is None:
            return None
        if not isinstance(dt, _dt.datetime):
            raise TypeError(
                f"utcoffset(dt) argument must be a datetime instance or None, not {type(dt).__name__}"
            )
        fold = getattr(dt, "fold", 0)
        return _zi.info_local(
            self._source(),
            dt.year,
            dt.month,
            dt.day,
            dt.hour,
            dt.minute,
            dt.second,
            dt.microsecond,
            fold,
        )

    def utcoffset(self, dt):
        info = self._info_for_dt(dt)
        if info is None:
            return None
        return _dt.timedelta(seconds=info[0])

    def dst(self, dt):
        info = self._info_for_dt(dt)
        if info is None:
            return None
        return _dt.timedelta(seconds=info[1])

    def tzname(self, dt):
        info = self._info_for_dt(dt)
        if info is None:
            return None
        return info[2]

    def fromutc(self, dt):
        if not isinstance(dt, _dt.datetime):
            raise TypeError("fromutc() requires a datetime argument")
        res = _zi.info_utc(
            self._source(),
            dt.year,
            dt.month,
            dt.day,
            dt.hour,
            dt.minute,
            dt.second,
            dt.microsecond,
        )
        offset_sec, _dst_sec, abbrev, ly, lm, ld, lh, lmin, lsec, lus, lfold = res
        fixed_tz = _to_fixed_tz_from_info(offset_sec, abbrev)
        return _dt.datetime(ly, lm, ld, lh, lmin, lsec, lus, tzinfo=fixed_tz, fold=lfold)

    def _to_fixed_tz_local(self, y, m, d, hh=0, mm=0, ss=0, us=0, fold=0):
        offset_sec, _dst_sec, abbrev = _zi.info_local(
            self._source(), y, m, d, hh, mm, ss, us, fold
        )
        return _to_fixed_tz_from_info(offset_sec, abbrev)

    def _now_datetime(self):
        res = _zi.info_now(self._source())
        offset_sec, _dst_sec, abbrev, ly, lm, ld, lh, lmin, lsec, lus, lfold = res
        fixed_tz = _to_fixed_tz_from_info(offset_sec, abbrev)
        return _dt.datetime(ly, lm, ld, lh, lmin, lsec, lus, tzinfo=fixed_tz, fold=lfold)

    def _fromtimestamp_datetime(self, ts):
        res = _zi.info_ts(self._source(), float(ts))
        offset_sec, _dst_sec, abbrev, ly, lm, ld, lh, lmin, lsec, lus, lfold = res
        fixed_tz = _to_fixed_tz_from_info(offset_sec, abbrev)
        return _dt.datetime(ly, lm, ld, lh, lmin, lsec, lus, tzinfo=fixed_tz, fold=lfold)

    def _convert_datetime(self, dt):
        utc_dt = dt.astimezone(_dt.timezone.utc)
        return self.fromutc(utc_dt)

    def __str__(self):
        if self.key is not None:
            return self.key
        return repr(self)

    def __repr__(self):
        if self.key is not None:
            return f"zoneinfo.ZoneInfo(key={self.key!r})"
        return "zoneinfo.ZoneInfo.from_file(...)"

    def __eq__(self, other):
        if isinstance(other, ZoneInfo):
            if self.key is not None and other.key is not None:
                return self.key == other.key
            return self is other
        return False

    def __hash__(self):
        if self.key is not None:
            return hash(("ZoneInfo", self.key))
        return id(self)


def available_timezones():
    """Return a set of all available IANA time zone keys."""
    return set(_zi.available())


def reset_tzpath(to=None):
    """Update TZPATH (Nanocell always serves the bundled IANA tzdb directly)."""
    global TZPATH
    if to is None:
        env_path = _os.getenv("PYTHONTZPATH")
        if env_path:
            parts = [p for p in env_path.split(":") if p]
            TZPATH = tuple(parts)
        else:
            TZPATH = ()
        return
    if isinstance(to, (str, bytes)):
        raise TypeError("to must be a sequence of paths, not str or bytes")
    TZPATH = tuple(str(p) for p in to)


# ---------------------------------------------------------------------------
# Internal Monty `datetime` / `time` interoperability shims (invoked lazily
# by Nanocell's AST rewrite when `ZoneInfo` is passed into `datetime` APIs).
# ---------------------------------------------------------------------------


def _nc_zi_call(callee, *args, **kwargs):
    if callee is _dt.datetime:
        tz = kwargs.get("tzinfo")
        if tz is None and len(args) >= 8:
            tz = args[7]
        if _is_zoneinfo(tz):
            y = args[0] if len(args) > 0 else kwargs.get("year")
            m = args[1] if len(args) > 1 else kwargs.get("month")
            d = args[2] if len(args) > 2 else kwargs.get("day")
            hh = args[3] if len(args) > 3 else kwargs.get("hour", 0)
            mm = args[4] if len(args) > 4 else kwargs.get("minute", 0)
            ss = args[5] if len(args) > 5 else kwargs.get("second", 0)
            us = args[6] if len(args) > 6 else kwargs.get("microsecond", 0)
            fold = kwargs.get("fold", 0)
            fixed_tz = tz._to_fixed_tz_local(y, m, d, hh, mm, ss, us, fold)
            if len(args) >= 8:
                new_args = list(args)
                new_args[7] = fixed_tz
                return _dt.datetime(*new_args, **kwargs)
            new_kwargs = dict(kwargs)
            new_kwargs["tzinfo"] = fixed_tz
            return _dt.datetime(*args, **new_kwargs)
        return callee(*args, **kwargs)

    if callee is _dt.time:
        tz = kwargs.get("tzinfo")
        if tz is None and len(args) >= 5:
            tz = args[4]
        if _is_zoneinfo(tz):
            now = _dt.datetime.now(_dt.timezone.utc)
            fixed_tz = tz._to_fixed_tz_local(now.year, now.month, now.day, 0, 0, 0, 0, 0)
            if len(args) >= 5:
                new_args = list(args)
                new_args[4] = fixed_tz
                return _dt.time(*new_args, **kwargs)
            new_kwargs = dict(kwargs)
            new_kwargs["tzinfo"] = fixed_tz
            return _dt.time(*args, **new_kwargs)
        return callee(*args, **kwargs)

    return callee(*args, **kwargs)


def _nc_zi_now(recv, *args, **kwargs):
    if recv is _dt.datetime:
        tz = args[0] if len(args) >= 1 else kwargs.get("tz")
        if _is_zoneinfo(tz):
            return tz._now_datetime()
    return recv.now(*args, **kwargs)


def _nc_zi_fromtimestamp(recv, *args, **kwargs):
    if recv is _dt.datetime:
        tz = args[1] if len(args) >= 2 else kwargs.get("tz")
        if _is_zoneinfo(tz):
            ts = args[0] if len(args) >= 1 else kwargs.get("timestamp")
            return tz._fromtimestamp_datetime(ts)
    return recv.fromtimestamp(*args, **kwargs)


def _nc_zi_combine(recv, *args, **kwargs):
    if recv is _dt.datetime:
        tz = args[2] if len(args) >= 3 else kwargs.get("tzinfo")
        if _is_zoneinfo(tz):
            d = args[0] if len(args) >= 1 else kwargs.get("date")
            t = args[1] if len(args) >= 2 else kwargs.get("time")
            fixed_tz = tz._to_fixed_tz_local(
                d.year,
                d.month,
                d.day,
                t.hour,
                t.minute,
                t.second,
                t.microsecond,
                getattr(t, "fold", 0),
            )
            return _dt.datetime.combine(d, t, fixed_tz)
    return recv.combine(*args, **kwargs)


def _nc_zi_astimezone(recv, *args, **kwargs):
    if isinstance(recv, _dt.datetime):
        tz = args[0] if len(args) >= 1 else kwargs.get("tz")
        if _is_zoneinfo(tz):
            return tz._convert_datetime(recv)
    return recv.astimezone(*args, **kwargs)


def _nc_zi_replace(recv, *args, **kwargs):
    tz = kwargs.get("tzinfo")
    if _is_zoneinfo(tz):
        if isinstance(recv, _dt.datetime):
            y = kwargs.get("year", recv.year)
            m = kwargs.get("month", recv.month)
            d = kwargs.get("day", recv.day)
            hh = kwargs.get("hour", recv.hour)
            mm = kwargs.get("minute", recv.minute)
            ss = kwargs.get("second", recv.second)
            us = kwargs.get("microsecond", recv.microsecond)
            fold = kwargs.get("fold", getattr(recv, "fold", 0))
            fixed_tz = tz._to_fixed_tz_local(y, m, d, hh, mm, ss, us, fold)
            new_kwargs = dict(kwargs)
            new_kwargs["tzinfo"] = fixed_tz
            return recv.replace(*args, **new_kwargs)
        if isinstance(recv, _dt.time):
            now = _dt.datetime.now(_dt.timezone.utc)
            fixed_tz = tz._to_fixed_tz_local(now.year, now.month, now.day, 0, 0, 0, 0, 0)
            new_kwargs = dict(kwargs)
            new_kwargs["tzinfo"] = fixed_tz
            return recv.replace(*args, **new_kwargs)
    return recv.replace(*args, **kwargs)
