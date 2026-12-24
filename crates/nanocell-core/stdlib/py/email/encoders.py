"""Encoders for email payloads (`base64`, `quoted-printable`, `7bit`/`8bit`)."""

import base64 as _base64

__all__ = [
    "encode_7or8bit",
    "encode_base64",
    "encode_noop",
    "encode_quopri",
]


def _quopri_encode_bytes(data, header=False):
    if isinstance(data, str):
        data = data.encode("utf-8")
    out = []
    line_len = 0
    for b in data:
        if not header and b == 10:  # \n
            out.append("\n")
            line_len = 0
            continue
        if not header and b == 13:  # \r
            out.append("\r")
            continue
        if header and b == 32:
            token = "_"
        elif (33 <= b <= 126 and b != 61) or (not header and b in (9, 32)):
            if header and b in (63, 95):  # '?' or '_'
                token = f"={b:02X}"
            else:
                token = chr(b)
        else:
            token = f"={b:02X}"
        if not header and line_len + len(token) > 75:
            out.append("=\n")
            line_len = 0
        out.append(token)
        line_len += len(token)
    return "".join(out)


def _quopri_decode_bytes(data, header=False):
    if isinstance(data, str):
        raw = bytes(ord(c) & 0xFF for c in data)
    else:
        raw = bytes(data)
    out = []
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if header and b == 95:  # '_'
            out.append(32)
            i += 1
        elif b == 61:  # '='
            if i + 1 < n and raw[i + 1] == 10:
                i += 2
                continue
            if i + 2 < n and raw[i + 1] == 13 and raw[i + 2] == 10:
                i += 3
                continue
            if i + 2 < n:
                hx = raw[i + 1 : i + 3].decode("ascii", "ignore")
                if len(hx) == 2 and all(c in "0123456789abcdefABCDEF" for c in hx):
                    out.append(int(hx, 16))
                    i += 3
                    continue
            out.append(b)
            i += 1
        else:
            out.append(b)
            i += 1
    return bytes(out)


def _encode_base64_lines(raw):
    b64 = _base64.b64encode(raw).decode("ascii")
    lines = [b64[i : i + 76] for i in range(0, len(b64), 76)]
    return "\n".join(lines) + ("\n" if lines else "")


def encode_base64(msg):
    """Encode the message's payload in Base64."""
    orig = msg.get_payload(decode=True)
    if orig is None:
        raw = msg.get_payload()
        if isinstance(raw, str):
            orig = raw.encode("utf-8")
        elif isinstance(raw, bytes):
            orig = raw
        else:
            return
    enc = _encode_base64_lines(orig)
    msg.set_payload(enc)
    if "Content-Transfer-Encoding" in msg:
        msg.replace_header("Content-Transfer-Encoding", "base64")
    else:
        msg["Content-Transfer-Encoding"] = "base64"


def encode_quopri(msg):
    """Encode the message's payload in quoted-printable."""
    orig = msg.get_payload(decode=True)
    if orig is None:
        raw = msg.get_payload()
        if isinstance(raw, str):
            orig = raw.encode("utf-8")
        elif isinstance(raw, bytes):
            orig = raw
        else:
            return
    enc = _quopri_encode_bytes(orig, header=False)
    msg.set_payload(enc)
    if "Content-Transfer-Encoding" in msg:
        msg.replace_header("Content-Transfer-Encoding", "quoted-printable")
    else:
        msg["Content-Transfer-Encoding"] = "quoted-printable"


def encode_7or8bit(msg):
    """Set the Content-Transfer-Encoding header to 7bit or 8bit."""
    orig = msg.get_payload()
    if orig is None:
        msg["Content-Transfer-Encoding"] = "7bit"
        return
    if isinstance(orig, str):
        try:
            orig.encode("ascii")
            cte = "7bit"
        except UnicodeEncodeError:
            cte = "8bit"
    elif isinstance(orig, bytes):
        cte = "7bit" if all(b < 128 for b in orig) else "8bit"
    else:
        cte = "7bit"
    if "Content-Transfer-Encoding" in msg:
        msg.replace_header("Content-Transfer-Encoding", cte)
    else:
        msg["Content-Transfer-Encoding"] = cte


def encode_noop(msg):
    """Do nothing."""
    pass
