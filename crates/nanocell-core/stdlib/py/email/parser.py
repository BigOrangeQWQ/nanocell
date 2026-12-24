"""RFC 5322 & MIME recursive email parsers (`Parser`, `BytesParser`, `HeaderParser`, `BytesHeaderParser`)."""

from email import policy as _policy
from email.message import EmailMessage, Message

__all__ = [
    "BytesHeaderParser",
    "BytesParser",
    "HeaderParser",
    "Parser",
]


def _default_factory(policy):
    if policy is not None and policy.message_factory is not None:
        return policy.message_factory
    if isinstance(policy, _policy.EmailPolicy):
        return EmailMessage
    return Message


def _split_headers_body(text):
    # Normalize CRLF -> LF for clean parsing while preserving body content
    norm = text.replace("\r\n", "\n")
    sep_idx = norm.find("\n\n")
    if sep_idx == -1:
        # Check if the whole text is headers or starts with blank line
        if norm.startswith("\n"):
            return "", norm[1:]
        # Heuristic: if first line has ':', treat as headers only
        first_line = norm.split("\n", 1)[0]
        if ":" in first_line:
            return norm, ""
        return "", norm
    return norm[:sep_idx], norm[sep_idx + 2 :]


def _parse_headers(header_block, msg):
    if not header_block:
        return
    raw_lines = header_block.split("\n")
    unfolded = []
    idx = 0
    if raw_lines and raw_lines[0].startswith("From "):
        msg.set_unixfrom(raw_lines[0])
        idx = 1
    for line in raw_lines[idx:]:
        if line and line[0] in (" ", "\t") and unfolded:
            unfolded[-1] = unfolded[-1] + " " + line.strip()
        elif line:
            unfolded.append(line)
    for line in unfolded:
        if ":" in line:
            k, v = line.split(":", 1)
            msg[k.strip()] = v.strip()


def _split_multipart(body, boundary):
    marker = "--" + boundary
    end_marker = marker + "--"
    lines = body.split("\n")
    preamble_lines = []
    epilogue_lines = []
    parts = []
    current = None
    in_epilogue = False

    for line in lines:
        stripped = line.rstrip(" \t\r")
        if in_epilogue:
            epilogue_lines.append(line)
            continue
        if stripped == end_marker:
            if current is not None:
                parts.append("\n".join(current))
                current = None
            in_epilogue = True
            continue
        if stripped == marker:
            if current is not None:
                parts.append("\n".join(current))
            current = []
            continue
        if current is None:
            preamble_lines.append(line)
        else:
            current.append(line)

    if current is not None and not in_epilogue:
        parts.append("\n".join(current))

    preamble = "\n".join(preamble_lines).strip() or None
    epilogue = "\n".join(epilogue_lines).strip() or None
    return preamble, parts, epilogue


def _parse_message_str(text, factory, policy, headersonly=False):
    msg = factory(policy=policy)
    header_block, body = _split_headers_body(text)
    _parse_headers(header_block, msg)
    if headersonly:
        msg._payload = body
        return msg

    if msg.get_content_maintype() == "multipart":
        boundary = msg.get_boundary()
        if boundary:
            preamble, raw_parts, epilogue = _split_multipart(body, boundary)
            msg.preamble = preamble
            msg.epilogue = epilogue
            msg._payload = [
                _parse_message_str(part_text, factory, policy, headersonly=False)
                for part_text in raw_parts
            ]
            return msg

    msg._payload = body
    return msg


class Parser:
    """Parse RFC 5322 email messages from strings or text files."""

    def __init__(self, _class=None, *, policy=_policy.compat32):
        self._class = _class
        self.policy = policy

    def parse(self, fp, headersonly=False):
        return self.parsestr(fp.read(), headersonly=headersonly)

    def parsestr(self, text, headersonly=False):
        factory = self._class if self._class is not None else _default_factory(self.policy)
        return _parse_message_str(str(text), factory, self.policy, headersonly=headersonly)


class HeaderParser(Parser):
    def parse(self, fp, headersonly=True):
        return Parser.parse(self, fp, headersonly=True)

    def parsestr(self, text, headersonly=True):
        return Parser.parsestr(self, text, headersonly=True)


class BytesParser:
    """Parse RFC 5322 email messages from bytes or binary files."""

    def __init__(self, _class=None, *, policy=_policy.compat32):
        self._class = _class
        self.policy = policy

    def parse(self, fp, headersonly=False):
        return self.parsebytes(fp.read(), headersonly=headersonly)

    def parsebytes(self, text, headersonly=False):
        if isinstance(text, bytes):
            decoded = "".join(chr(b) for b in text)
        else:
            decoded = str(text)
        factory = self._class if self._class is not None else _default_factory(self.policy)
        return _parse_message_str(decoded, factory, self.policy, headersonly=headersonly)


class BytesHeaderParser(BytesParser):
    def parse(self, fp, headersonly=True):
        return BytesParser.parse(self, fp, headersonly=True)

    def parsebytes(self, text, headersonly=True):
        return BytesParser.parsebytes(self, text, headersonly=True)
