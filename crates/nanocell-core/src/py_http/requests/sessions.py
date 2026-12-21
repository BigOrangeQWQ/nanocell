"""Nanocell built-in requests.sessions implementation."""
import json as _json
import _nanocell_http
from urllib.parse import urlencode
from requests.auth import HTTPBasicAuth
from requests.exceptions import (
    ConnectionError,
    InvalidURL,
    RequestException,
    Timeout,
    TooManyRedirects,
    URLRequired,
    make_request_exception,
)
from requests.models import CaseInsensitiveDict, PreparedRequest, Response


def _encode_multipart(data_fields, files):
    boundary = "----NanocellRequestsBoundary9f3a2c8b"
    parts = []
    if data_fields:
        items = data_fields.items() if isinstance(data_fields, dict) else list(data_fields)
        for k, v in items:
            parts.append(f"--{boundary}\r\n".encode("ascii"))
            parts.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode("utf-8"))
            parts.append(v if isinstance(v, bytes) else str(v).encode("utf-8"))
            parts.append(b"\r\n")
    file_items = files.items() if isinstance(files, dict) else list(files)
    for field_name, file_spec in file_items:
        filename = str(field_name)
        ctype = "application/octet-stream"
        if isinstance(file_spec, tuple):
            filename = str(file_spec[0])
            raw_val = file_spec[1]
            if len(file_spec) > 2 and file_spec[2]:
                ctype = str(file_spec[2])
        else:
            raw_val = file_spec
        if hasattr(raw_val, "read"):
            raw_val = raw_val.read()
        content = raw_val if isinstance(raw_val, bytes) else str(raw_val).encode("utf-8")
        parts.append(f"--{boundary}\r\n".encode("ascii"))
        parts.append(
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
            f"Content-Type: {ctype}\r\n\r\n".encode("utf-8")
        )
        parts.append(content)
        parts.append(b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("ascii"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _timeout_to_ms(timeout):
    if timeout is None:
        return None
    if isinstance(timeout, (int, float)):
        return max(1, int(float(timeout) * 1000))
    if isinstance(timeout, (tuple, list)):
        vals = [float(x) for x in timeout if x is not None]
        if vals:
            return max(1, int(max(vals) * 1000))
    return None


class Session:
    def __init__(self):
        self.headers = CaseInsensitiveDict(
            {
                "User-Agent": "nanocell-requests/0.3",
                "Accept-Encoding": "gzip, deflate",
                "Accept": "*/*",
            }
        )
        self.cookies = {}
        self.auth = None
        self.params = {}
        self.verify = True
        self.max_redirects = 20

    def request(
        self,
        method,
        url,
        params=None,
        data=None,
        headers=None,
        cookies=None,
        files=None,
        auth=None,
        timeout=None,
        allow_redirects=True,
        json=None,
        stream=False,
        verify=None,
    ):
        if not url:
            raise URLRequired("A valid URL is required to make a request.")

        full_url = str(url).strip()
        merged_params = []
        if self.params:
            merged_params.extend(self.params.items() if isinstance(self.params, dict) else list(self.params))
        if params:
            merged_params.extend(params.items() if isinstance(params, dict) else list(params))
        if merged_params:
            qs = urlencode(merged_params, doseq=True)
            if qs:
                if "#" in full_url:
                    base_part, frag = full_url.split("#", 1)
                    sep = "&" if "?" in base_part else "?"
                    full_url = base_part + sep + qs + "#" + frag
                else:
                    sep = "&" if "?" in full_url else "?"
                    full_url = full_url + sep + qs

        merged_headers = self.headers.copy()
        if headers:
            merged_headers.update(headers)

        merged_cookies = dict(self.cookies)
        if cookies:
            merged_cookies.update(cookies)
        if merged_cookies and "Cookie" not in merged_headers:
            merged_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in merged_cookies.items())

        body = b""
        if files is not None:
            body, ctype = _encode_multipart(data, files)
            if "Content-Type" not in merged_headers:
                merged_headers["Content-Type"] = ctype
        elif json is not None:
            body = _json.dumps(json).encode("utf-8")
            if "Content-Type" not in merged_headers:
                merged_headers["Content-Type"] = "application/json"
        elif data is not None:
            if isinstance(data, bytes):
                body = data
            elif isinstance(data, str):
                body = data.encode("utf-8")
            elif isinstance(data, (dict, list, tuple)):
                body = urlencode(data, doseq=True).encode("utf-8")
                if "Content-Type" not in merged_headers:
                    merged_headers["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                body = str(data).encode("utf-8")

        prep = PreparedRequest(method=str(method).upper(), url=full_url, headers=merged_headers, body=body)

        eff_auth = auth if auth is not None else self.auth
        if eff_auth is not None:
            if isinstance(eff_auth, tuple) and len(eff_auth) == 2:
                HTTPBasicAuth(eff_auth[0], eff_auth[1])(prep)
            elif callable(eff_auth):
                eff_auth(prep)

        meta = {
            "method": prep.method,
            "url": prep.url,
            "headers": prep.headers.items(),
            "follow_redirects": bool(allow_redirects),
            "max_redirects": int(self.max_redirects),
            "decompress": True,
        }
        t_ms = _timeout_to_ms(timeout)
        if t_ms is not None:
            meta["timeout_ms"] = t_ms

        raw = _nanocell_http.request(_json.dumps(meta), prep.body)
        if not raw.get("ok"):
            kind = raw.get("kind") or "connection"
            msg = raw.get("message") or "HTTP request failed"
            if kind == "timeout":
                raise make_request_exception(Timeout, msg, request=prep)
            if kind == "too_many_redirects":
                raise make_request_exception(TooManyRedirects, msg, request=prep)
            if kind == "invalid_url":
                raise make_request_exception(InvalidURL, msg, request=prep)
            if kind in ("policy_denied", "connection"):
                raise make_request_exception(ConnectionError, msg, request=prep)
            raise make_request_exception(RequestException, msg, request=prep)

        resp = Response(
            status_code=int(raw.get("status", 0)),
            reason=str(raw.get("status_text") or ""),
            url=raw.get("url") or prep.url,
            headers=raw.get("headers") or [],
            content=raw.get("body") or b"",
            request=prep,
        )
        if resp.cookies:
            self.cookies.update(resp.cookies)
        return resp

    def get(self, url, **kwargs):
        kwargs.setdefault("allow_redirects", True)
        return self.request("GET", url, **kwargs)

    def options(self, url, **kwargs):
        kwargs.setdefault("allow_redirects", True)
        return self.request("OPTIONS", url, **kwargs)

    def head(self, url, **kwargs):
        kwargs.setdefault("allow_redirects", False)
        return self.request("HEAD", url, **kwargs)

    def post(self, url, data=None, json=None, **kwargs):
        return self.request("POST", url, data=data, json=json, **kwargs)

    def put(self, url, data=None, **kwargs):
        return self.request("PUT", url, data=data, **kwargs)

    def patch(self, url, data=None, **kwargs):
        return self.request("PATCH", url, data=data, **kwargs)

    def delete(self, url, **kwargs):
        return self.request("DELETE", url, **kwargs)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False


def session():
    return Session()
