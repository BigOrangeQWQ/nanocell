"""Nanocell built-in requests.auth implementation."""
import base64 as _base64


class AuthBase:
    def __call__(self, r):
        raise NotImplementedError("Auth hooks must be callable.")


class HTTPBasicAuth(AuthBase):
    def __init__(self, username, password):
        self.username = username
        self.password = password

    def __call__(self, r):
        token = _base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
        r.headers["Authorization"] = "Basic " + token
        return r
