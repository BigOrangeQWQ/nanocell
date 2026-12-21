"""Nanocell built-in requests.exceptions implementation (Monty-compatible exception aliases)."""

RequestException = OSError
HTTPError = OSError
ConnectionError = OSError
ProxyError = OSError
SSLError = OSError
Timeout = TimeoutError
ConnectTimeout = TimeoutError
ReadTimeout = TimeoutError
URLRequired = ValueError
TooManyRedirects = OSError
MissingSchema = ValueError
InvalidSchema = ValueError
InvalidURL = ValueError
InvalidHeader = ValueError
JSONDecodeError = ValueError


def make_request_exception(exc_cls, message, response=None, request=None):
    err = exc_cls(message)
    try:
        err.response = response
        err.request = request
    except (AttributeError, TypeError):
        pass
    return err
