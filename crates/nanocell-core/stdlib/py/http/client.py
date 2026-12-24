"""Python stdlib `http.client` implementation backed by Nanocell's `_nanocell_http` bridge."""

import json as _json
from email.message import Message as _EmailMessage
from http import HTTPStatus as _HTTPStatus

import _nanocell_http

__all__ = [
    "BadStatusLine",
    "CannotSendHeader",
    "CannotSendRequest",
    "HTTPConnection",
    "HTTPException",
    "HTTPMessage",
    "HTTPResponse",
    "HTTPSConnection",
    "HTTPS_PORT",
    "HTTP_PORT",
    "ImproperConnectionState",
    "IncompleteRead",
    "InvalidURL",
    "LineTooLong",
    "NotConnected",
    "RemoteDisconnected",
    "ResponseNotReady",
    "UnimplementedFileMode",
    "UnknownProtocol",
    "UnknownTransferEncoding",
    "parse_headers",
    "responses",
]

HTTP_PORT = 80
HTTPS_PORT = 443

responses = {int(v.value): v.phrase for v in _HTTPStatus}

# Standard status code constants exposed at module level by CPython's http.client
CONTINUE = 100
SWITCHING_PROTOCOLS = 101
PROCESSING = 102
EARLY_HINTS = 103
OK = 200
CREATED = 201
ACCEPTED = 202
NON_AUTHORITATIVE_INFORMATION = 203
NO_CONTENT = 204
RESET_CONTENT = 205
PARTIAL_CONTENT = 206
MULTI_STATUS = 207
ALREADY_REPORTED = 208
IM_USED = 226
MULTIPLE_CHOICES = 300
MOVED_PERMANENTLY = 301
FOUND = 302
SEE_OTHER = 303
NOT_MODIFIED = 304
USE_PROXY = 305
TEMPORARY_REDIRECT = 307
PERMANENT_REDIRECT = 308
BAD_REQUEST = 400
UNAUTHORIZED = 401
PAYMENT_REQUIRED = 402
FORBIDDEN = 403
NOT_FOUND = 404
METHOD_NOT_ALLOWED = 405
NOT_ACCEPTABLE = 406
PROXY_AUTHENTICATION_REQUIRED = 407
REQUEST_TIMEOUT = 408
CONFLICT = 409
GONE = 410
LENGTH_REQUIRED = 411
PRECONDITION_FAILED = 412
CONTENT_TOO_LARGE = 413
REQUEST_ENTITY_TOO_LARGE = 413
URI_TOO_LONG = 414
REQUEST_URI_TOO_LONG = 414
UNSUPPORTED_MEDIA_TYPE = 415
RANGE_NOT_SATISFIABLE = 416
EXPECTATION_FAILED = 417
IM_A_TEAPOT = 418
MISDIRECTED_REQUEST = 421
UNPROCESSABLE_CONTENT = 422
UNPROCESSABLE_ENTITY = 422
LOCKED = 423
FAILED_DEPENDENCY = 424
TOO_EARLY = 425
UPGRADE_REQUIRED = 426
PRECONDITION_REQUIRED = 428
TOO_MANY_REQUESTS = 429
REQUEST_HEADER_FIELDS_TOO_LARGE = 431
UNAVAILABLE_FOR_LEGAL_REASONS = 451
INTERNAL_SERVER_ERROR = 500
NOT_IMPLEMENTED = 501
BAD_GATEWAY = 502
SERVICE_UNAVAILABLE = 503
GATEWAY_TIMEOUT = 504
HTTP_VERSION_NOT_SUPPORTED = 505
VARIANT_ALSO_NEGOTIATES = 506
INSUFFICIENT_STORAGE = 507
LOOP_DETECTED = 508
NOT_EXTENDED = 510
NETWORK_AUTHENTICATION_REQUIRED = 511


HTTPException = OSError
NotConnected = HTTPException
InvalidURL = ValueError
UnknownProtocol = HTTPException
UnknownTransferEncoding = HTTPException
UnimplementedFileMode = HTTPException
IncompleteRead = HTTPException
ImproperConnectionState = HTTPException
CannotSendRequest = ImproperConnectionState
CannotSendHeader = ImproperConnectionState
ResponseNotReady = ImproperConnectionState
BadStatusLine = HTTPException
LineTooLong = HTTPException
RemoteDisconnected = HTTPException


class HTTPMessage(_EmailMessage):
    """Case-insensitive HTTP header container compatible with `email.message.Message`."""

    def __init__(self, pairs=None):
        _EmailMessage.__init__(self)
        if pairs:
            for k, v in pairs:
                self.add_header(str(k), str(v))

    def getallmatchingheaders(self, name):
        target = str(name).lower()
        return [f"{k}: {v}\r\n" for k, v in self._headers if k.lower() == target]


def parse_headers(fp, _class=HTTPMessage):
    """Parse HTTP headers from a binary file-like object up to the blank line."""
    msg = _class()
    lines = []
    while True:
        line = fp.readline()
        if not line or line in (b"\r\n", b"\n", b""):
            break
        if isinstance(line, bytes):
            line = "".join(chr(b) for b in line)
        line = line.rstrip("\r\n")
        if line and line[0] in (" ", "\t") and lines:
            lines[-1] = lines[-1] + " " + line.strip()
        else:
            lines.append(line)
    for line in lines:
        if ":" in line:
            k, v = line.split(":", 1)
            msg.add_header(k.strip(), v.strip())
    return msg


class HTTPResponse:
    """HTTP response returned by `HTTPConnection.getresponse()`."""

    def __init__(self, status, reason, headers, body, method="GET", url=""):
        self.status = int(status)
        self.code = self.status
        self.reason = str(reason) if reason else responses.get(self.status, "")
        self.version = 11
        self.headers = HTTPMessage(headers)
        self.msg = self.headers
        self._method = method
        self.url = url
        self._body = body if isinstance(body, bytes) else bytes(body)
        self._pos = 0
        self.closed = False
        cl = self.headers.get("Content-Length")
        self.length = int(cl) if (cl is not None and cl.isdigit()) else len(self._body)
        self.chunked = "chunked" in (self.headers.get("Transfer-Encoding") or "").lower()
        self.will_close = True

    def read(self, amt=None):
        if self.closed:
            return b""
        if amt is None or amt < 0:
            data = self._body[self._pos :]
            self._pos = len(self._body)
            self.length = 0
            return data
        data = self._body[self._pos : self._pos + amt]
        self._pos += len(data)
        self.length = max(0, len(self._body) - self._pos)
        return data

    def read1(self, n=-1):
        return self.read(n)

    def readinto(self, b):
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def readline(self, limit=-1):
        if self.closed or self._pos >= len(self._body):
            return b""
        nl = self._body.find(b"\n", self._pos)
        end = len(self._body) if nl == -1 else nl + 1
        if limit is not None and limit >= 0 and end - self._pos > limit:
            end = self._pos + limit
        data = self._body[self._pos : end]
        self._pos = end
        self.length = max(0, len(self._body) - self._pos)
        return data

    def readlines(self, hint=-1):
        out = []
        total = 0
        while True:
            line = self.readline()
            if not line:
                break
            out.append(line)
            total += len(line)
            if hint is not None and hint > 0 and total >= hint:
                break
        return out

    def getheader(self, name, default=None):
        vals = self.headers.get_all(name)
        if not vals:
            return default
        return ", ".join(vals)

    def getheaders(self):
        return self.headers.items()

    def getcode(self):
        return self.status

    def geturl(self):
        return self.url

    def info(self):
        return self.headers

    def isclosed(self):
        return self.closed or self._pos >= len(self._body)

    def close(self):
        self.closed = True

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False


def _split_host_port(host, port, default_port):
    host = str(host)
    if port is not None:
        return host, int(port)
    if host.startswith("["):
        end_bracket = host.find("]")
        if end_bracket == -1:
            raise InvalidURL(f"Invalid IPv6 URL: {host!r}")
        if end_bracket + 1 < len(host) and host[end_bracket + 1] == ":":
            port_str = host[end_bracket + 2 :]
            if not port_str.isdigit():
                raise InvalidURL(f"nonnumeric port: {port_str!r}")
            return host[1:end_bracket], int(port_str)
        return host[1:end_bracket], default_port
    if ":" in host:
        h, p = host.rsplit(":", 1)
        if not p:
            return h, default_port
        if not p.isdigit():
            raise InvalidURL(f"nonnumeric port: {p!r}")
        return h, int(p)
    return host, default_port


def _coerce_body(body):
    if body is None:
        return b""
    if isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode("utf-8")
    if isinstance(body, (list, tuple)):
        chunks = []
        for item in body:
            chunks.append(_coerce_body(item))
        return b"".join(chunks)
    try:
        data = body.read()
    except AttributeError:
        return bytes(body)
    if isinstance(data, str):
        return data.encode("utf-8")
    return bytes(data)


class HTTPConnection:
    """HTTP/1.1 client connection backed by Nanocell's network-policy-enforced bridge."""

    default_port = HTTP_PORT
    _scheme = "http"

    def __init__(self, host, port=None, timeout=None, source_address=None, blocksize=8192):
        self.host, self.port = _split_host_port(host, port, self.default_port)
        self.timeout = timeout
        self.source_address = source_address
        self.blocksize = blocksize
        self.debuglevel = 0
        self._state = "IDLE"
        self._pending_method = None
        self._pending_url = None
        self._pending_headers = []
        self._pending_body = b""
        self._tunnel_host = None
        self._tunnel_port = None
        self._tunnel_headers = None

    def set_debuglevel(self, level):
        self.debuglevel = level

    def set_tunnel(self, host, port=None, headers=None):
        self._tunnel_host = host
        self._tunnel_port = port
        self._tunnel_headers = headers

    def connect(self):
        pass

    def close(self):
        self._state = "IDLE"
        self._pending_method = None
        self._pending_url = None
        self._pending_headers = []
        self._pending_body = b""

    def _build_full_url(self, path):
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not path:
            path = "/"
        elif not path.startswith("/"):
            path = "/" + path
        host_fmt = f"[{self.host}]" if ":" in self.host else self.host
        if self.port == self.default_port:
            return f"{self._scheme}://{host_fmt}{path}"
        return f"{self._scheme}://{host_fmt}:{self.port}{path}"

    def putrequest(self, method, url, skip_host=False, skip_accept_encoding=False):
        if self._state != "IDLE":
            raise CannotSendRequest(self._state)
        self._state = "REQ_STARTED"
        self._pending_method = str(method).upper()
        self._pending_url = str(url)
        self._pending_headers = []
        self._pending_body = b""

    def putheader(self, header, *values):
        if self._state != "REQ_STARTED":
            raise CannotSendHeader()
        val = "\r\n\t".join("".join(chr(b) for b in v) if isinstance(v, bytes) else str(v) for v in values)
        h_name = "".join(chr(b) for b in header) if isinstance(header, bytes) else str(header)
        self._pending_headers.append((h_name, val))

    def endheaders(self, message_body=None, *, encode_chunked=False):
        if self._state != "REQ_STARTED":
            raise CannotSendHeader()
        if message_body is not None:
            self._pending_body += _coerce_body(message_body)
        self._state = "REQ_SENT"

    def send(self, data):
        if self._state == "IDLE":
            raise NotConnected()
        self._pending_body += _coerce_body(data)

    def request(self, method, url, body=None, headers=None, *, encode_chunked=False):
        self.putrequest(method, url)
        if headers:
            items = headers.items() if (isinstance(headers, dict) or hasattr(headers, "items")) else list(headers)
            for k, v in items:
                self.putheader(k, v)
        self.endheaders(message_body=body, encode_chunked=encode_chunked)

    def getresponse(self):
        if self._state != "REQ_SENT":
            raise ResponseNotReady(self._state)
        method = self._pending_method
        full_url = self._build_full_url(self._pending_url)
        headers = list(self._pending_headers)
        body = self._pending_body
        self._state = "IDLE"
        self._pending_method = None
        self._pending_url = None
        self._pending_headers = []
        self._pending_body = b""

        meta = {
            "method": method,
            "url": full_url,
            "headers": headers,
            "follow_redirects": False,
            "max_redirects": 0,
            "decompress": False,
        }
        if self.timeout is not None:
            meta["timeout_ms"] = max(1, int(float(self.timeout) * 1000))

        raw = _nanocell_http.request(_json.dumps(meta), body)
        if not raw.get("ok"):
            kind = raw.get("kind") or "connection"
            msg = raw.get("message") or "HTTP request failed"
            if kind == "timeout":
                raise TimeoutError(msg)
            raise OSError(msg)

        return HTTPResponse(
            status=int(raw.get("status", 0)),
            reason=str(raw.get("status_text") or ""),
            headers=raw.get("headers") or [],
            body=raw.get("body") or b"",
            method=method,
            url=raw.get("url") or full_url,
        )


class HTTPSConnection(HTTPConnection):
    """HTTPS/1.1 client connection backed by Nanocell's network-policy-enforced bridge."""

    default_port = HTTPS_PORT
    _scheme = "https"

    def __init__(
        self,
        host,
        port=None,
        *,
        timeout=None,
        source_address=None,
        context=None,
        blocksize=8192,
    ):
        HTTPConnection.__init__(
            self,
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            blocksize=blocksize,
        )
        self._context = context
