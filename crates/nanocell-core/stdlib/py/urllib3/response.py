"""Nanocell built-in urllib3.response implementation."""
import json as _json


class HTTPHeaderDict:
    def __init__(self, headers=None):
        self._pairs = []
        if headers is None:
            return
        if isinstance(headers, HTTPHeaderDict):
            self._pairs = list(headers._pairs)
        elif isinstance(headers, dict):
            for k, v in headers.items():
                self.add(k, v)
        else:
            for k, v in headers:
                self.add(k, v)

    def add(self, key, val):
        self._pairs.append((str(key), str(val)))

    def get(self, key, default=None):
        target = str(key).lower()
        vals = [v for k, v in self._pairs if k.lower() == target]
        if not vals:
            return default
        return ", ".join(vals)

    def getlist(self, key):
        target = str(key).lower()
        return [v for k, v in self._pairs if k.lower() == target]

    def __getitem__(self, key):
        v = self.get(key)
        if v is None:
            raise KeyError(key)
        return v

    def __setitem__(self, key, val):
        target = str(key).lower()
        self._pairs = [(k, v) for k, v in self._pairs if k.lower() != target]
        self._pairs.append((str(key), str(val)))

    def __contains__(self, key):
        return self.get(key) is not None

    def items(self):
        seen = []
        out = []
        for k, _ in self._pairs:
            kl = k.lower()
            if kl not in seen:
                seen.append(kl)
                out.append((k, self.get(k)))
        return out

    def keys(self):
        return [k for k, _ in self.items()]

    def values(self):
        return [v for _, v in self.items()]

    def copy(self):
        return HTTPHeaderDict(self._pairs)

    def __len__(self):
        return len(self.keys())

    def __iter__(self):
        return iter(self.keys())

    def __repr__(self):
        return f"HTTPHeaderDict({dict(self.items())!r})"


class HTTPResponse:
    def __init__(self, body=b"", headers=None, status=0, reason=None, request_url=None):
        self._body = body if isinstance(body, bytes) else bytes(body)
        self.data = self._body
        self._pos = 0
        self.headers = HTTPHeaderDict(headers)
        self.status = int(status)
        self.reason = reason or ""
        self._request_url = request_url
        self.closed = False

    def geturl(self):
        return self._request_url

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def getheaders(self):
        return self.headers

    def read(self, amt=None, decode_content=None):
        if amt is None or amt < 0:
            chunk = self._body[self._pos :]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos : self._pos + amt]
        self._pos += len(chunk)
        return chunk

    def json(self):
        return _json.loads(self._body.decode("utf-8"))

    def release_conn(self):
        self.closed = True

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False
