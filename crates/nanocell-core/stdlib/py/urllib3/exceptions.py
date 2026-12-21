"""Nanocell built-in urllib3.exceptions implementation (Monty-compatible exception aliases)."""

HTTPError = OSError
HTTPWarning = RuntimeError
PoolError = OSError
RequestError = OSError
MaxRetryError = OSError
ConnectTimeoutError = TimeoutError
ReadTimeoutError = TimeoutError
ProtocolError = OSError
NewConnectionError = OSError
LocationValueError = ValueError
InsecureRequestWarning = RuntimeError


def make_max_retry_error(pool, url, reason=None):
    msg = f"Max retries exceeded with url: {url}"
    if reason is not None:
        msg += f" (Caused by {reason})"
    err = MaxRetryError(msg)
    try:
        err.pool = pool
        err.url = url
        err.reason = reason
    except (AttributeError, TypeError):
        pass
    return err
