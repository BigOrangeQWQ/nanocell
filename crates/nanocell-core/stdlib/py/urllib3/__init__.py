"""Nanocell built-in urllib3 package."""

from urllib3 import exceptions, poolmanager, response
from urllib3.poolmanager import (
    HTTPConnectionPool,
    HTTPSConnectionPool,
    PoolManager,
    ProxyManager,
    Timeout,
)
from urllib3.response import HTTPHeaderDict, HTTPResponse

__all__ = [
    "HTTPConnectionPool",
    "HTTPHeaderDict",
    "HTTPResponse",
    "HTTPSConnectionPool",
    "PoolManager",
    "ProxyManager",
    "Timeout",
    "disable_warnings",
    "exceptions",
    "poolmanager",
    "request",
    "response",
]

_default_pool = PoolManager()


def request(method, url, **kw):
    return _default_pool.request(method, url, **kw)


def disable_warnings(category=None):
    pass
