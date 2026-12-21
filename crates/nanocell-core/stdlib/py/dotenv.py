"""python-dotenv compatible .env parser & VFS loader."""

import os as _os
from pathlib import Path as _Path

__all__ = ["dotenv_values", "find_dotenv", "load_dotenv"]


def _parse_dotenv_text(text):
    result = {}
    length = len(text)
    i = 0

    while i < length:
        while i < length and text[i] in " \t\r\n":
            i += 1
        if i >= length:
            break
        if text[i] == "#":
            while i < length and text[i] != "\n":
                i += 1
            continue

        if text.startswith("export", i) and i + 6 < length and text[i + 6] in " \t":
            i += 6
            while i < length and text[i] in " \t":
                i += 1

        key_start = i
        while i < length and text[i] not in "=\r\n":
            i += 1
        if i >= length or text[i] != "=":
            while i < length and text[i] != "\n":
                i += 1
            continue

        key = text[key_start:i].strip()
        i += 1  # skip '='
        while i < length and text[i] in " \t":
            i += 1

        val = ""
        if i < length and text[i] in ('"', "'"):
            quote = text[i]
            i += 1
            chars = []
            while i < length:
                ch = text[i]
                i += 1
                if quote == '"' and ch == "\\" and i < length:
                    nxt = text[i]
                    i += 1
                    if nxt == "n":
                        chars.append("\n")
                    elif nxt == "r":
                        chars.append("\r")
                    elif nxt == "t":
                        chars.append("\t")
                    elif nxt == '"':
                        chars.append('"')
                    elif nxt == "\\":
                        chars.append("\\")
                    else:
                        chars.append("\\" + nxt)
                elif ch == quote:
                    break
                else:
                    chars.append(ch)
            val = "".join(chars)
            while i < length and text[i] != "\n":
                i += 1
        else:
            val_start = i
            while i < length and text[i] not in "\r\n":
                if text[i] == "#" and (i == val_start or text[i - 1] in " \t"):
                    break
                i += 1
            val = text[val_start:i].strip()
            while i < length and text[i] != "\n":
                i += 1

        if key:
            result[key] = val

    return result


def find_dotenv(filename=".env", raise_error_if_not_found=False, usecwd=True):
    _ = usecwd
    cur = _Path.cwd()
    while True:
        cand = cur / filename
        if cand.is_file():
            return str(cand)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    if raise_error_if_not_found:
        raise OSError(f"File not found: {filename}")
    return ""


def dotenv_values(dotenv_path=None, stream=None, verbose=False, interpolate=True, encoding="utf-8"):
    _ = (verbose, interpolate)
    if stream is not None:
        raw = stream.read()
        text = raw.decode(encoding) if isinstance(raw, bytes) else str(raw)
        return _parse_dotenv_text(text)

    target = str(dotenv_path) if dotenv_path is not None else find_dotenv()
    if not target:
        return {}
    p = _Path(target)
    if not p.is_file():
        return {}
    return _parse_dotenv_text(p.read_bytes().decode(encoding))


def load_dotenv(dotenv_path=None, stream=None, verbose=False, override=False, interpolate=True, encoding="utf-8"):
    values = dotenv_values(
        dotenv_path=dotenv_path,
        stream=stream,
        verbose=verbose,
        interpolate=interpolate,
        encoding=encoding,
    )
    if not values:
        return False
    for k, v in values.items():
        if v is None:
            continue
        if override or k not in _os.environ:
            _os.environ[k] = v
    return True
