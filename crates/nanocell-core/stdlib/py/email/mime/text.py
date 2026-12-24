"""Class representing text/* type MIME documents (`MIMEText`)."""

from email import encoders as _encoders
from email.mime.nonmultipart import MIMENonMultipart

__all__ = ["MIMEText"]


class MIMEText(MIMENonMultipart):
    """Class for generating text/* type MIME documents."""

    def __init__(self, _text, _subtype="plain", _charset=None, *, policy=None):
        if _charset is None:
            _charset = "us-ascii" if str(_text).isascii() else "utf-8"
        MIMENonMultipart.__init__(self, "text", _subtype, policy=policy, charset=_charset)
        if _charset.lower() in ("us-ascii", "ascii"):
            self.set_payload(str(_text))
            self["Content-Transfer-Encoding"] = "7bit"
        else:
            self.set_payload(str(_text).encode(_charset))
            _encoders.encode_base64(self)
