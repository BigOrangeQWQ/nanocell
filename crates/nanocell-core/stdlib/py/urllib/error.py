"""Nanocell built-in urllib.error implementation (Monty-compatible exception aliases)."""

URLError = OSError
HTTPError = OSError


def make_url_error(reason):
    err = URLError(f"<urlopen error {reason}>")
    try:
        err.reason = reason
    except (AttributeError, TypeError):
        pass
    return err


def make_http_error(url, code, msg, hdrs, fp=None):
    err = HTTPError(f"HTTP Error {code}: {msg} ({url})")
    try:
        err.url = url
        err.code = code
        err.status = code
        err.msg = msg
        err.reason = msg
        err.hdrs = hdrs
        err.headers = hdrs
        err.fp = fp
    except (AttributeError, TypeError):
        pass
    return err
