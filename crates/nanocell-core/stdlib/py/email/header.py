"""RFC 2047 email header encoding and decoding (`Header`, `decode_header`, `make_header`)."""

import base64 as _base64
import re as _re
from email.encoders import _quopri_decode_bytes, _quopri_encode_bytes

__all__ = [
    "Header",
    "decode_header",
    "make_header",
]

_ECRE = _re.compile(r"=\?([^?]+)\?([bBqQ])\?([^?]*)\?=")


def _decode_charset(raw, charset="utf-8", errors="replace"):
    low = str(charset or "utf-8").strip().lower()
    if low in ("iso-8859-1", "iso8859-1", "latin1", "latin-1"):
        return "".join(chr(b) for b in raw)
    if low in ("us-ascii", "ascii"):
        return raw.decode("ascii", errors)
    return raw.decode("utf-8", errors)


def _encode_charset(text, charset="utf-8", errors="strict"):
    low = str(charset or "utf-8").strip().lower()
    if low in ("iso-8859-1", "iso8859-1", "latin1", "latin-1"):
        return bytes(ord(c) & 0xFF for c in text)
    if low in ("us-ascii", "ascii"):
        return text.encode("ascii", errors)
    return text.encode("utf-8", errors)


def decode_header(header):
    """Decode a message header value without converting charset.

    Returns a list of `(decoded_bytes_or_str, charset)` pairs matching CPython's
    `email.header.decode_header`.
    """
    if isinstance(header, Header):
        return [(_encode_charset(s, cs or "utf-8", "replace") if isinstance(s, str) else s, cs) for s, cs in header._chunks]
    text = str(header)
    if "=?" not in text:
        return [(text, None)]

    parts = []
    pos = 0
    for m in _ECRE.finditer(text):
        before = text[pos : m.start()]
        if before:
            # RFC 2047: whitespace between two adjacent encoded words is ignored.
            if not (parts and parts[-1][1] is not None and before.strip() == ""):
                parts.append((before.encode("ascii", "surrogateescape") if not before.isascii() else before.encode("ascii"), None))
        charset = m.group(1).lower()
        encoding = m.group(2).lower()
        encoded_text = m.group(3)
        if encoding == "b":
            # Add padding if omitted
            pad = (-len(encoded_text)) % 4
            raw = _base64.b64decode(encoded_text + ("=" * pad))
        else:
            raw = _quopri_decode_bytes(encoded_text, header=True)
        parts.append((raw, charset))
        pos = m.end()

    tail = text[pos:]
    if tail:
        parts.append((tail.encode("utf-8") if not tail.isascii() else tail.encode("ascii"), None))

    if not parts:
        return [(text, None)]

    # Merge adjacent chunks with identical charset
    merged = []
    for data, cs in parts:
        if merged and merged[-1][1] == cs and isinstance(merged[-1][0], bytes) and isinstance(data, bytes):
            merged[-1] = (merged[-1][0] + data, cs)
        else:
            merged.append((data, cs))
    return merged


class Header:
    """RFC 2047 internationalized email header builder."""

    def __init__(self, s=None, charset=None, maxlinelen=None, header_name=None, continuation_ws=" ", errors="strict"):
        self._chunks = []
        self._maxlinelen = maxlinelen
        self._header_name = header_name
        self._continuation_ws = continuation_ws
        if s is not None:
            self.append(s, charset=charset, errors=errors)

    def append(self, s, charset=None, errors="strict"):
        if isinstance(s, bytes):
            cs = charset or "utf-8"
            s = _decode_charset(s, cs, errors)
        else:
            s = str(s)
            if charset is None:
                charset = None if s.isascii() else "utf-8"
        self._chunks.append((s, charset))

    def encode(self, splitchars=";, \t", maxlinelen=None, linesep="\n"):
        pieces = []
        for text, cs in self._chunks:
            if cs is None or (cs.lower() in ("us-ascii", "ascii") and text.isascii()):
                pieces.append(text)
            else:
                raw = _encode_charset(text, cs, "replace")
                b64 = _base64.b64encode(raw).decode("ascii")
                pieces.append(f"=?{cs}?b?{b64}?=")
        return " ".join(pieces)

    def __str__(self):
        return "".join(text for text, _ in self._chunks)

    def __repr__(self):
        return f"Header({str(self)!r})"

    def __eq__(self, other):
        return str(self) == str(other)


def make_header(decoded_seq, maxlinelen=None, header_name=None, continuation_ws=" "):
    """Create a Header from a sequence of `(bytes_or_str, charset)` pairs."""
    h = Header(maxlinelen=maxlinelen, header_name=header_name, continuation_ws=continuation_ws)
    for item, charset in decoded_seq:
        if isinstance(item, bytes):
            cs = charset or "utf-8"
            h.append(_decode_charset(item, cs, "replace"), charset=charset)
        else:
            h.append(item, charset=charset)
    return h
