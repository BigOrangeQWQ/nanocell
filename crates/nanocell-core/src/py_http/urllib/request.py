"""Nanocell built-in urllib.request implementation backed by Nanocell NetworkPolicy."""
import json as _json
import _nanocell_http
from urllib.error import HTTPError, URLError, make_http_error, make_url_error
from urllib.parse import urlparse


class HTTPMessage:
    def __init__(self, pairs):
        self._pairs = [(str(k), str(v)) for k, v in (pairs or [])]

    def get(self, name, failobj=None):
        target = str(name).lower()
        for k, v in self._pairs:
            if k.lower() == target:
                return v
        return failobj

    def get_all(self, name, failobj=None):
        target = str(name).lower()
        vals = [v for k, v in self._pairs if k.lower() == target]
        return vals if vals else failobj

    def items(self):
        return list(self._pairs)

    def keys(self):
        return [k for k, _ in self._pairs]

    def values(self):
        return [v for _, v in self._pairs]

    def __getitem__(self, name):
        return self.get(name)

    def __contains__(self, name):
        return self.get(name) is not None

    def __len__(self):
        return len(self._pairs)

    def __iter__(self):
        return iter(self.keys())

    def __repr__(self):
        return f"HTTPMessage({self._pairs!r})"


class Request:
    def __init__(self, url, data=None, headers=None, origin_req_host=None, unverifiable=False, method=None):
        self.full_url = str(url)
        self.data = data
        self.headers = {}
        if headers:
            for k, v in headers.items():
                self.headers[str(k)] = str(v)
        self.origin_req_host = origin_req_host
        self.unverifiable = unverifiable
        self.method = method.upper() if method else None
        parsed = urlparse(self.full_url)
        self.type = parsed.scheme
        self.host = parsed.netloc

    def get_method(self):
        if self.method:
            return self.method
        return "POST" if self.data is not None else "GET"

    def add_header(self, key, val):
        self.headers[str(key)] = str(val)

    def get_header(self, header_name, default=None):
        target = str(header_name).lower()
        for k, v in self.headers.items():
            if k.lower() == target:
                return v
        return default

    def has_header(self, header_name):
        return self.get_header(header_name) is not None

    def remove_header(self, header_name):
        target = str(header_name).lower()
        for k in list(self.headers.keys()):
            if k.lower() == target:
                self.headers.pop(k, None)

    def header_items(self):
        return list(self.headers.items())


class HTTPResponse:
    def __init__(self, url, status, reason, headers, body):
        self.url = url
        self.status = status
        self.code = status
        self.reason = reason
        self.headers = HTTPMessage(headers)
        self._body = body if isinstance(body, bytes) else bytes(body)
        self._pos = 0
        self.closed = False

    def read(self, amt=None):
        if amt is None or amt < 0:
            chunk = self._body[self._pos :]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos : self._pos + amt]
        self._pos += len(chunk)
        return chunk

    def readline(self):
        if self._pos >= len(self._body):
            return b""
        nl = self._body.find(b"\n", self._pos)
        if nl == -1:
            return self.read()
        end = nl + 1
        chunk = self._body[self._pos : end]
        self._pos = end
        return chunk

    def readlines(self):
        lines = []
        while True:
            line = self.readline()
            if not line:
                break
            lines.append(line)
        return lines

    def getcode(self):
        return self.status

    def geturl(self):
        return self.url

    def info(self):
        return self.headers

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def __iter__(self):
        return iter(self.readlines())


def urlopen(url, data=None, timeout=None):
    if isinstance(url, Request):
        req = url
        if data is not None:
            req.data = data
    else:
        req = Request(str(url), data=data)

    method = req.get_method()
    body = b""
    headers = list(req.header_items())
    if req.data is not None:
        if isinstance(req.data, bytes):
            body = req.data
        elif isinstance(req.data, str):
            body = req.data.encode("utf-8")
        else:
            body = str(req.data).encode("utf-8")
        if not any(k.lower() == "content-type" for k, _ in headers):
            headers.append(("Content-Type", "application/x-www-form-urlencoded"))

    meta = {
        "method": method,
        "url": req.full_url,
        "headers": headers,
        "follow_redirects": True,
        "max_redirects": 20,
        "decompress": True,
    }
    if timeout is not None:
        meta["timeout_ms"] = max(1, int(float(timeout) * 1000))

    raw = _nanocell_http.request(_json.dumps(meta), body)
    if not raw.get("ok"):
        raise make_url_error(raw.get("message") or "HTTP request failed")

    resp = HTTPResponse(
        url=raw.get("url") or req.full_url,
        status=int(raw.get("status", 0)),
        reason=str(raw.get("status_text") or ""),
        headers=raw.get("headers") or [],
        body=raw.get("body") or b"",
    )
    if resp.status >= 400:
        raise make_http_error(resp.url, resp.status, resp.reason, resp.headers, resp)
    return resp


def urlretrieve(url, filename=None):
    resp = urlopen(url)
    data = resp.read()
    target = filename or "download"
    with open(target, "wb") as f:
        f.write(data)
    return (target, resp.headers)
