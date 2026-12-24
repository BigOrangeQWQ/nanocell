"""Base class for MIME specializations (`MIMEBase`)."""

from email import message as _message
from email import policy as _policy

__all__ = ["MIMEBase"]


class MIMEBase(_message.Message):
    """Base class for MIME specializations."""

    def __init__(self, _maintype, _subtype, *, policy=None, **_params):
        if policy is None:
            policy = _policy.compat32
        _message.Message.__init__(self, policy=policy)
        ctype = f"{_maintype}/{_subtype}"
        self.add_header("Content-Type", ctype, **_params)
        self["MIME-Version"] = "1.0"
