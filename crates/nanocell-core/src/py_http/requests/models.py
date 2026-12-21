"""Nanocell built-in requests.models implementation."""
import json as _json
from requests.exceptions import HTTPError, JSONDecodeError, make_request_exception


class CaseInsensitiveDict:
    def __init__(self, data=None):
        self._store = {}
        if data:
            self.update(data)

    def __setitem__(self, key, value):
        self._store[str(key).lower()] = (str(key), str(value))

    def __getitem__(self, key):
        return self._store[str(key).lower()][1]

    def __delitem__(self, key):
        self._store.pop(str(key).lower())

    def __contains__(self, key):
        return str(key).lower() in self._store

    def __len__(self):
        return len(self._store)

    def __iter__(self):
        return iter([orig for orig, _ in self._store.values()])

    def get(self, key, default=None):
        pair = self._store.get(str(key).lower())
        return pair[1] if pair is not None else default

    def items(self):
        return [(orig, val) for orig, val in self._store.values()]

    def keys(self):
        return [orig for orig, _ in self._store.values()]

    def values(self):
        return [val for _, val in self._store.values()]

    def update(self, other):
        if isinstance(other, CaseInsensitiveDict):
            for k, v in other.items():
                self[k] = v
        elif isinstance(other, dict):
            for k, v in other.items():
                self[k] = v
        else:
            for k, v in other:
                self[k] = v

    def copy(self):
        return CaseInsensitiveDict(self.items())

    def __eq__(self, other):
        if isinstance(other, CaseInsensitiveDict):
            return {k: v for k, (_, v) in self._store.items()} == {k: v for k, (_, v) in other._store.items()}
        if isinstance(other, dict):
            return {k: v for k, (_, v) in self._store.items()} == {str(k).lower(): str(v) for k, v in other.items()}
        return False

    def __repr__(self):
        return repr({orig: val for orig, val in self._store.values()})


class PreparedRequest:
    def __init__(self, method="GET", url="", headers=None, body=b""):
        self.method = method
        self.url = url
        self.headers = CaseInsensitiveDict(headers)
        self.body = body


class Response:
    def __init__(self, status_code=0, reason="", url="", headers=None, content=b"", request=None):
        self.status_code = int(status_code)
        self.reason = reason or ""
        self.url = url or ""
        self.headers = CaseInsensitiveDict()
        self.cookies = {}
        for k, v in (headers or []):
            kl = str(k).lower()
            if kl == "set-cookie":
                first = str(v).split(";", 1)[0]
                if "=" in first:
                    ck, cv = first.split("=", 1)
                    self.cookies[ck.strip()] = cv.strip()
            if k in self.headers:
                self.headers[k] = self.headers[k] + ", " + str(v)
            else:
                self.headers[k] = str(v)
        self.content = content if isinstance(content, bytes) else bytes(content)
        self.encoding = self._detect_encoding()
        self.ok = self.status_code < 400
        self.is_redirect = ("location" in self.headers) and (self.status_code in (301, 302, 303, 307, 308))
        try:
            self.text = self.content.decode(self.encoding or "utf-8", "replace")
        except Exception:
            self.text = self.content.decode("utf-8", "replace")
        self.request = request
        self.history = []

    def _detect_encoding(self):
        ctype = self.headers.get("content-type", "")
        if "charset=" in ctype.lower():
            for part in ctype.split(";"):
                p = part.strip()
                if p.lower().startswith("charset="):
                    return p.split("=", 1)[1].strip().strip('"').strip("'")
        return "utf-8"

    def json(self):
        try:
            return _json.loads(self.text)
        except Exception as e:
            raise make_request_exception(JSONDecodeError, str(e), response=self, request=self.request)

    def raise_for_status(self):
        if 400 <= self.status_code < 500:
            raise make_request_exception(
                HTTPError,
                f"{self.status_code} Client Error: {self.reason} for url: {self.url}",
                response=self,
                request=self.request,
            )
        if 500 <= self.status_code < 600:
            raise make_request_exception(
                HTTPError,
                f"{self.status_code} Server Error: {self.reason} for url: {self.url}",
                response=self,
                request=self.request,
            )

    def iter_content(self, chunk_size=1, decode_unicode=False):
        data = self.text if decode_unicode else self.content
        step = max(1, int(chunk_size or 1))
        return [data[i : i + step] for i in range(0, len(data), step)]

    def iter_lines(self, decode_unicode=False):
        data = self.text if decode_unicode else self.content
        return data.splitlines()

    def close(self):
        pass

    def __bool__(self):
        return self.ok

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def __repr__(self):
        return f"<Response [{self.status_code}]>"
