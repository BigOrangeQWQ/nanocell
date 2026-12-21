"""Nanocell built-in urllib3.poolmanager implementation."""
import json as _json
import _nanocell_http
from urllib.parse import urlencode, urljoin
from urllib3.exceptions import (
    LocationValueError,
    MaxRetryError,
    ProtocolError,
    ReadTimeoutError,
    make_max_retry_error,
)
from urllib3.response import HTTPHeaderDict, HTTPResponse


def _timeout_to_ms(timeout):
    if timeout is None:
        return None
    if isinstance(timeout, (int, float)):
        return max(1, int(float(timeout) * 1000))
    if isinstance(timeout, (tuple, list)) and len(timeout) >= 1:
        vals = [float(x) for x in timeout if x is not None]
        if vals:
            return max(1, int(max(vals) * 1000))
    if hasattr(timeout, "total") and timeout.total is not None:
        return max(1, int(float(timeout.total) * 1000))
    return None


def _build_multipart(fields):
    boundary = "----NanocellUrllib3Boundary7MA4YWxkTrZu0gW"
    chunks = []
    items = fields.items() if isinstance(fields, dict) else list(fields)
    for key, val in items:
        chunks.append(f"--{boundary}\r\n".encode("ascii"))
        if isinstance(val, tuple):
            filename = str(val[0])
            content = val[1] if isinstance(val[1], bytes) else str(val[1]).encode("utf-8")
            ctype = str(val[2]) if len(val) > 2 else "application/octet-stream"
            chunks.append(
                f'Content-Disposition: form-data; name="{key}"; filename="{filename}"\r\n'
                f"Content-Type: {ctype}\r\n\r\n".encode("utf-8")
            )
            chunks.append(content)
            chunks.append(b"\r\n")
        else:
            content = val if isinstance(val, bytes) else str(val).encode("utf-8")
            chunks.append(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
            chunks.append(content)
            chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("ascii"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


class Timeout:
    def __init__(self, total=None, connect=None, read=None):
        self.total = total
        self.connect = connect
        self.read = read


class PoolManager:
    def __init__(self, num_pools=10, headers=None, **connection_pool_kw):
        self.headers = dict(headers) if headers else {}
        self.connection_pool_kw = connection_pool_kw
        self._base_url = None

    def _resolve_url(self, url):
        if self._base_url and not (url.startswith("http://") or url.startswith("https://")):
            return urljoin(self._base_url, url)
        return url

    def request(
        self,
        method,
        url,
        fields=None,
        headers=None,
        body=None,
        json=None,
        timeout=None,
        redirect=True,
        retries=None,
        encode_multipart=True,
        preload_content=True,
        decode_content=True,
        **kw,
    ):
        method_up = str(method).upper()
        full_url = self._resolve_url(str(url))
        if not full_url:
            raise LocationValueError("No host specified.")

        hdr_dict = HTTPHeaderDict(self.headers)
        if headers:
            if isinstance(headers, dict):
                for k, v in headers.items():
                    hdr_dict[k] = v
            else:
                for k, v in headers:
                    hdr_dict.add(k, v)

        req_body = b""
        if json is not None:
            req_body = _json.dumps(json).encode("utf-8")
            if "content-type" not in hdr_dict:
                hdr_dict["Content-Type"] = "application/json"
        elif body is not None:
            if isinstance(body, bytes):
                req_body = body
            elif isinstance(body, str):
                req_body = body.encode("utf-8")
            else:
                req_body = str(body).encode("utf-8")
        elif fields is not None:
            if method_up in ("GET", "HEAD", "DELETE", "OPTIONS"):
                qs = urlencode(fields, doseq=True)
                if qs:
                    sep = "&" if "?" in full_url else "?"
                    full_url = full_url + sep + qs
            elif encode_multipart:
                req_body, ctype = _build_multipart(fields)
                if "content-type" not in hdr_dict:
                    hdr_dict["Content-Type"] = ctype
            else:
                req_body = urlencode(fields, doseq=True).encode("utf-8")
                if "content-type" not in hdr_dict:
                    hdr_dict["Content-Type"] = "application/x-www-form-urlencoded"

        merged_headers = list(hdr_dict._pairs)

        follow = bool(redirect)
        max_redirects = 20
        if retries is False:
            follow = False
            max_redirects = 0
        elif isinstance(retries, int):
            max_redirects = max(0, retries)
            if max_redirects == 0:
                follow = False

        meta = {
            "method": method_up,
            "url": full_url,
            "headers": merged_headers,
            "follow_redirects": follow,
            "max_redirects": max_redirects,
            "decompress": bool(decode_content),
        }
        t_ms = _timeout_to_ms(timeout if timeout is not None else self.connection_pool_kw.get("timeout"))
        if t_ms is not None:
            meta["timeout_ms"] = t_ms

        raw = _nanocell_http.request(_json.dumps(meta), req_body)
        if not raw.get("ok"):
            kind = raw.get("kind") or "connection"
            msg = raw.get("message") or "HTTP request failed"
            if kind == "timeout":
                raise ReadTimeoutError(msg)
            if kind == "invalid_url":
                raise LocationValueError(msg)
            if kind in ("too_many_redirects", "policy_denied", "connection"):
                raise make_max_retry_error(self, full_url, msg)
            raise ProtocolError(msg)

        return HTTPResponse(
            body=raw.get("body") or b"",
            headers=raw.get("headers") or [],
            status=int(raw.get("status", 0)),
            reason=str(raw.get("status_text") or ""),
            request_url=raw.get("url") or full_url,
        )

    def urlopen(self, method, url, body=None, headers=None, retries=None, redirect=True, timeout=None, **kw):
        return self.request(
            method,
            url,
            body=body,
            headers=headers,
            retries=retries,
            redirect=redirect,
            timeout=timeout,
            **kw,
        )

    def clear(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.clear()
        return False


class HTTPConnectionPool(PoolManager):
    scheme = "http"

    def __init__(self, host, port=None, **kw):
        PoolManager.__init__(self, **kw)
        if port is not None:
            self._base_url = f"{self.scheme}://{host}:{port}"
        else:
            self._base_url = f"{self.scheme}://{host}"


class HTTPSConnectionPool(HTTPConnectionPool):
    scheme = "https"


class ProxyManager(PoolManager):
    def __init__(self, proxy_url, **kw):
        PoolManager.__init__(self, **kw)
        self.proxy_url = proxy_url
