"""TOML 1.0 module: uses native Monty `tomllib` for parsing and pure Python for dumping."""

import datetime as _datetime
import json as _json
import math as _math
import re as _re
import tomllib as _tomllib

__all__ = ["TomlDecodeError", "dump", "dumps", "load", "loads"]

TomlDecodeError = _tomllib.TOMLDecodeError

_BARE_KEY_RE = _re.compile(r"^[A-Za-z0-9_-]+$")


def loads(s):
    if isinstance(s, bytes):
        s = s.decode("utf-8")
    return _tomllib.loads(s)


def load(f):
    if isinstance(f, str):
        with open(f, encoding="utf-8") as fp:
            return loads(fp.read())
    data = f.read()
    return loads(data)


def _format_key(k):
    s = str(k)
    if _BARE_KEY_RE.match(s):
        return s
    return _json.dumps(s, ensure_ascii=False)


def _is_plain_dict(v):
    return isinstance(v, dict)


def _format_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if _math.isnan(v):
            return "nan"
        if _math.isinf(v):
            return "inf" if v > 0 else "-inf"
        return repr(v)
    if isinstance(v, str):
        return _json.dumps(v, ensure_ascii=False)
    if isinstance(v, (_datetime.datetime, _datetime.date, _datetime.time)):
        return v.isoformat()
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_format_value(item) for item in v) + "]"
    if isinstance(v, dict):
        pairs = [f"{_format_key(k)} = {_format_value(val)}" for k, val in v.items() if val is not None]
        return "{ " + ", ".join(pairs) + " }"
    raise TypeError(f"Unsupported TOML value type: {type(v)}")


def _emit_table(obj, prefix, out):
    scalars = []
    tables = []
    array_tables = []

    for k, v in obj.items():
        if v is None:
            continue
        if _is_plain_dict(v):
            tables.append((k, v))
        elif isinstance(v, list) and len(v) > 0 and all(_is_plain_dict(item) for item in v):
            array_tables.append((k, v))
        else:
            scalars.append((k, v))

    for k, v in scalars:
        out.append(f"{_format_key(k)} = {_format_value(v)}")

    for k, v in tables:
        section = f"{prefix}.{_format_key(k)}" if prefix else _format_key(k)
        if out:
            out.append("")
        out.append(f"[{section}]")
        _emit_table(v, section, out)

    for k, items in array_tables:
        section = f"{prefix}.{_format_key(k)}" if prefix else _format_key(k)
        for item in items:
            if out:
                out.append("")
            out.append(f"[[{section}]]")
            _emit_table(item, section, out)


def dumps(o):
    if not isinstance(o, dict):
        raise TypeError("toml.dumps expects a dict")
    out = []
    _emit_table(o, "", out)
    return ("\n".join(out) + "\n") if out else ""


def dump(o, f):
    rendered = dumps(o)
    if hasattr(f, "write"):
        f.write(rendered)
    return rendered
