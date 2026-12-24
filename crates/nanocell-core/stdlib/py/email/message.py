"""Core `email.message` classes (`Message`, `MIMEPart`, `EmailMessage`)."""

import base64 as _base64
import os as _os
from email import policy as _policy
from email.encoders import _encode_base64_lines, _quopri_decode_bytes, _quopri_encode_bytes
from email.errors import MultipartConversionError
from email.utils import quote as _quote, unquote as _unquote

__all__ = [
    "EmailMessage",
    "MIMEPart",
    "Message",
]


def _decode_bytes(raw, charset="utf-8", errors="replace"):
    low = str(charset or "utf-8").strip().lower()
    if low in ("iso-8859-1", "iso8859-1", "latin1", "latin-1"):
        return "".join(chr(b) for b in raw)
    if low in ("us-ascii", "ascii"):
        return raw.decode("ascii", errors)
    return raw.decode("utf-8", errors)


def _encode_str(text, charset="utf-8", errors="replace"):
    low = str(charset or "utf-8").strip().lower()
    if low in ("iso-8859-1", "iso8859-1", "latin1", "latin-1"):
        return bytes(ord(c) & 0xFF for c in text)
    if low in ("us-ascii", "ascii"):
        return text.encode("ascii", errors)
    return text.encode("utf-8", errors)


def _format_param(param, value=None, requote=True):
    if value is None or value == "":
        return param
    val_str = str(value)
    if requote and any(c in val_str for c in ' ()<>@,;:\\"/[]?='):
        val_str = f'"{_quote(val_str)}"'
    return f"{param}={val_str}"


def _parse_header_params(raw):
    """Split `value; k1=v1; k2="v2"` into `[('value', ''), ('k1', 'v1'), ...]`."""
    if raw is None:
        return []
    parts = []
    cur = []
    in_quote = False
    esc = False
    for ch in str(raw):
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\":
            cur.append(ch)
            esc = True
            continue
        if ch == '"':
            in_quote = not in_quote
            cur.append(ch)
        elif ch == ";" and not in_quote:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)

    if not parts:
        return []
    out = [(parts[0].lower(), "")]
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            out.append((k.strip().lower(), _unquote(v.strip())))
        elif p:
            out.append((p.strip().lower(), ""))
    return out


class Message:
    """Basic message object representing an RFC 5322 / MIME email message."""

    def __init__(self, policy=_policy.compat32):
        self.policy = policy
        self._headers = []
        self._unixfrom = None
        self._payload = None
        self._charset = None
        self.preamble = None
        self.epilogue = None
        self.defects = []
        self._default_type = "text/plain"

    # --- Header mapping interface ---

    def __len__(self):
        return len(self._headers)

    def __getitem__(self, name):
        return self.get(name)

    def __setitem__(self, name, val):
        self._headers.append((str(name), str(val)))

    def __delitem__(self, name):
        target = str(name).lower()
        self._headers = [(k, v) for k, v in self._headers if k.lower() != target]

    def __contains__(self, name):
        target = str(name).lower()
        return any(k.lower() == target for k, _ in self._headers)

    def __iter__(self):
        return iter(self.keys())

    def keys(self):
        return [k for k, _ in self._headers]

    def values(self):
        return [v for _, v in self._headers]

    def items(self):
        return list(self._headers)

    def get(self, name, failobj=None):
        target = str(name).lower()
        for k, v in self._headers:
            if k.lower() == target:
                return v
        return failobj

    def get_all(self, name, failobj=None):
        target = str(name).lower()
        vals = [v for k, v in self._headers if k.lower() == target]
        return vals if vals else failobj

    def add_header(self, _name, _value, **_params):
        parts = []
        if _value is not None:
            parts.append(str(_value))
        for k, v in _params.items():
            param_name = k.replace("_", "-")
            if v is None:
                parts.append(param_name)
            else:
                parts.append(_format_param(param_name, v))
        self._headers.append((str(_name), "; ".join(parts)))

    def replace_header(self, _name, _value):
        target = str(_name).lower()
        for idx, (k, _) in enumerate(self._headers):
            if k.lower() == target:
                self._headers[idx] = (str(_name), str(_value))
                return
        raise KeyError(_name)

    def get_unixfrom(self):
        return self._unixfrom

    def set_unixfrom(self, unixfrom):
        self._unixfrom = unixfrom

    # --- Content-Type & parameter helpers ---

    def get_default_type(self):
        return self._default_type

    def set_default_type(self, ctype):
        self._default_type = ctype

    def get_params(self, failobj=None, header="content-type", unquote=True):
        raw = self.get(header)
        if raw is None:
            return failobj
        return _parse_header_params(raw)

    def get_param(self, param, failobj=None, header="content-type", unquote=True):
        params = self.get_params(None, header=header, unquote=unquote)
        if not params:
            return failobj
        target = str(param).lower()
        for k, v in params:
            if k.lower() == target:
                return v
        return failobj

    def set_param(self, param, value, header="Content-Type", requote=True, charset=None, language="", replace=False):
        raw = self.get(header)
        if raw is None:
            if header.lower() == "content-type":
                ctype = self.get_default_type()
            else:
                ctype = ""
            params = [(ctype, "")] if ctype else []
        else:
            params = _parse_header_params(raw)
        target = str(param).lower()
        updated = False
        new_params = []
        for idx, (k, v) in enumerate(params):
            if idx > 0 and k.lower() == target:
                new_params.append((param, value))
                updated = True
            else:
                new_params.append((k, v))
        if not updated:
            new_params.append((param, value))
        pieces = []
        for idx, (k, v) in enumerate(new_params):
            if idx == 0 and v == "":
                pieces.append(k)
            else:
                pieces.append(_format_param(k, v, requote=requote))
        rendered = "; ".join(pieces)
        if header in self:
            self.replace_header(header, rendered)
        else:
            self[header] = rendered

    def del_param(self, param, header="content-type", requote=True):
        if header not in self:
            return
        params = _parse_header_params(self.get(header))
        target = str(param).lower()
        kept = [params[0]] + [(k, v) for k, v in params[1:] if k.lower() != target]
        pieces = [kept[0][0]] + [_format_param(k, v, requote=requote) for k, v in kept[1:]]
        self.replace_header(header, "; ".join(pieces))

    def set_type(self, type, header="Content-Type", requote=True):
        if "/" not in type:
            raise ValueError("Invalid MIME type")
        if header not in self:
            self[header] = type
            return
        params = _parse_header_params(self.get(header))
        pieces = [type] + [_format_param(k, v, requote=requote) for k, v in params[1:]]
        self.replace_header(header, "; ".join(pieces))

    def get_content_type(self):
        raw = self.get("content-type")
        if raw is None:
            return self.get_default_type()
        params = _parse_header_params(raw)
        if not params or "/" not in params[0][0]:
            return "text/plain"
        return params[0][0].lower()

    def get_content_maintype(self):
        return self.get_content_type().split("/", 1)[0]

    def get_content_subtype(self):
        return self.get_content_type().split("/", 1)[1]

    def get_content_charset(self, failobj=None):
        cs = self.get_param("charset")
        if cs is None:
            return failobj
        return str(cs).lower()

    def get_content_disposition(self):
        raw = self.get("content-disposition")
        if raw is None:
            return None
        params = _parse_header_params(raw)
        return params[0][0].lower() if params else None

    def get_filename(self, failobj=None):
        fn = self.get_param("filename", None, "content-disposition")
        if fn is None:
            fn = self.get_param("name", None, "content-type")
        return fn if fn is not None else failobj

    def get_boundary(self, failobj=None):
        b = self.get_param("boundary")
        return b if b is not None else failobj

    def set_boundary(self, boundary):
        self.set_param("boundary", boundary)

    # --- Payload & multipart operations ---

    def is_multipart(self):
        return isinstance(self._payload, list)

    def attach(self, payload):
        if self._payload is None:
            self._payload = [payload]
        elif isinstance(self._payload, list):
            self._payload.append(payload)
        else:
            raise MultipartConversionError("Cannot attach additional subparts to non-multipart/*")

    def set_payload(self, payload, charset=None):
        self._payload = payload
        if charset is not None:
            self._charset = str(charset)
            if "Content-Type" not in self:
                self["Content-Type"] = f'text/plain; charset="{self._charset}"'
            else:
                self.set_param("charset", self._charset)

    def get_payload(self, i=None, decode=False):
        if self.is_multipart():
            if decode:
                return None
            if i is None:
                return self._payload
            return self._payload[i]
        if i is not None:
            raise TypeError(f"Expected list, got {type(self._payload)}")
        payload = self._payload
        if not decode:
            return payload
        if payload is None:
            return None
        cte = (self.get("content-transfer-encoding") or "").strip().lower()
        if cte == "base64":
            raw_bytes = bytes(ord(c) & 0xFF for c in payload) if isinstance(payload, str) else bytes(payload)
            cleaned = b"".join(raw_bytes.split())
            pad = (-len(cleaned)) % 4
            return _base64.b64decode(cleaned + (b"=" * pad))
        if cte == "quoted-printable":
            raw_bytes = bytes(ord(c) & 0xFF for c in payload) if isinstance(payload, str) else bytes(payload)
            return _quopri_decode_bytes(raw_bytes, header=False)
        if isinstance(payload, str):
            return _encode_str(payload, self.get_content_charset("utf-8"), "replace")
        return bytes(payload)

    def walk(self):
        """Depth-first walk over this message and all its subparts."""
        result = [self]
        if self.is_multipart():
            for subpart in self._payload:
                result.extend(subpart.walk())
        return iter(result)

    def iter_parts(self):
        if self.is_multipart():
            return iter(self._payload)
        return iter(())

    def iter_attachments(self):
        parts = []
        if self.is_multipart():
            for part in self._payload:
                if part.get_content_disposition() == "attachment":
                    parts.append(part)
        return iter(parts)

    def is_attachment(self):
        return self.get_content_disposition() == "attachment"

    # --- Serialization ---

    def _ensure_boundary(self):
        b = self.get_boundary()
        if b is None:
            b = "================" + _os.urandom(8).hex() + "=="
            if "Content-Type" not in self:
                self["Content-Type"] = f'multipart/mixed; boundary="{b}"'
            else:
                self.set_boundary(b)
        return b

    def as_string(self, unixfrom=False, maxheaderlen=None, policy=None):
        pol = policy or self.policy
        nl = pol.linesep if pol is not None else "\n"
        lines = []
        if unixfrom and self._unixfrom:
            lines.append(self._unixfrom)
        if self.is_multipart():
            boundary = self._ensure_boundary()
            for k, v in self._headers:
                lines.append(f"{k}: {v}")
            lines.append("")
            if self.preamble:
                lines.append(str(self.preamble))
            for part in self._payload:
                lines.append(f"--{boundary}")
                rendered = part.as_string(unixfrom=False, policy=pol)
                if rendered.endswith(nl):
                    rendered = rendered[: -len(nl)]
                lines.append(rendered)
            lines.append(f"--{boundary}--")
            if self.epilogue:
                lines.append(str(self.epilogue))
            else:
                lines.append("")
            return nl.join(lines)
        for k, v in self._headers:
            lines.append(f"{k}: {v}")
        lines.append("")
        if self._payload is None:
            body = ""
        elif isinstance(self._payload, bytes):
            body = "".join(chr(b) for b in self._payload)
        else:
            body = str(self._payload)
        return nl.join(lines) + nl + body

    def as_bytes(self, unixfrom=False, policy=None):
        return self.as_string(unixfrom=unixfrom, policy=policy).encode("utf-8")

    def __str__(self):
        return self.as_string()

    def __bytes__(self):
        return self.as_bytes()


class MIMEPart(Message):
    """Modern EmailMessage / MIMEPart API (PEP 5322 / Python 3.6+)."""

    def __init__(self, policy=_policy.default):
        Message.__init__(self, policy=policy)

    def get_body(self, preferencelist=("related", "html", "plain")):
        if not self.is_multipart():
            return self if not self.is_attachment() else None
        candidates = []
        for part in self.walk():
            if not part.is_multipart() and not part.is_attachment():
                candidates.append(part)
        for pref in preferencelist:
            for part in candidates:
                if part.get_content_subtype() == pref:
                    return part
        return candidates[0] if candidates else None

    def get_content(self):
        raw = self.get_payload(decode=True)
        if raw is None:
            return ""
        if self.get_content_maintype() == "text":
            return _decode_bytes(raw, self.get_content_charset("utf-8"), "replace")
        return raw

    def set_content(
        self,
        content,
        *args,
        maintype=None,
        subtype=None,
        charset="utf-8",
        cte=None,
        disposition=None,
        filename=None,
        cid=None,
        params=None,
        headers=None,
    ):
        self._payload = None
        for hdr in ("Content-Type", "Content-Transfer-Encoding", "Content-Disposition", "Content-ID"):
            if hdr in self:
                self.__delitem__(hdr)
        if isinstance(content, str):
            mt = maintype or "text"
            st = subtype or "plain"
            self["Content-Type"] = f'{mt}/{st}; charset="{charset}"'
            if cte is None:
                cte = "7bit" if content.isascii() else "base64"
            if cte == "base64":
                self._payload = _encode_base64_lines(_encode_str(content, charset, "replace"))
            elif cte == "quoted-printable":
                self._payload = _quopri_encode_bytes(_encode_str(content, charset, "replace"))
            else:
                self._payload = content
            self["Content-Transfer-Encoding"] = cte
        elif isinstance(content, bytes):
            if maintype is None or subtype is None:
                raise TypeError("maintype and subtype are required for bytes content")
            self["Content-Type"] = f"{maintype}/{subtype}"
            cte = cte or "base64"
            if cte == "base64":
                self._payload = _encode_base64_lines(content)
            elif cte == "quoted-printable":
                self._payload = _quopri_encode_bytes(content)
            else:
                self._payload = content
            self["Content-Transfer-Encoding"] = cte
        else:
            raise TypeError(f"Unsupported content type: {type(content).__name__}")

        if params:
            for k, v in params.items():
                self.set_param(k, v)
        if filename is not None:
            disp = disposition or "attachment"
            self.add_header("Content-Disposition", disp, filename=filename)
        elif disposition is not None:
            self["Content-Disposition"] = disposition
        if cid is not None:
            self["Content-ID"] = cid
        if headers:
            for h in headers:
                if isinstance(h, tuple):
                    self[h[0]] = h[1]
                elif ":" in str(h):
                    k, v = str(h).split(":", 1)
                    self[k.strip()] = v.strip()
        if "MIME-Version" not in self:
            self["MIME-Version"] = "1.0"

    def _make_multipart(self, subtype):
        if self.is_multipart() and self.get_content_subtype() == subtype:
            return
        if self._payload is not None:
            existing = MIMEPart(policy=self.policy)
            for k, v in list(self._headers):
                if k.lower().startswith("content-"):
                    existing[k] = v
                    self.__delitem__(k)
            existing._payload = self._payload
            existing.preamble = self.preamble
            existing.epilogue = self.epilogue
            self.preamble = None
            self.epilogue = None
            self._payload = [existing]
        else:
            self._payload = []
        b = "================" + _os.urandom(8).hex() + "=="
        if "Content-Type" in self:
            self.replace_header("Content-Type", f'multipart/{subtype}; boundary="{b}"')
        else:
            self["Content-Type"] = f'multipart/{subtype}; boundary="{b}"'
        if "MIME-Version" not in self:
            self["MIME-Version"] = "1.0"

    def add_alternative(self, content, **kw):
        self._make_multipart("alternative")
        part = MIMEPart(policy=self.policy)
        part.set_content(content, **kw)
        self.attach(part)

    def add_attachment(self, content, **kw):
        self._make_multipart("mixed")
        kw.setdefault("disposition", "attachment")
        part = MIMEPart(policy=self.policy)
        part.set_content(content, **kw)
        self.attach(part)

    def add_related(self, content, **kw):
        self._make_multipart("related")
        part = MIMEPart(policy=self.policy)
        part.set_content(content, **kw)
        self.attach(part)


class EmailMessage(MIMEPart):
    """Top-level modern email message object."""

    pass
