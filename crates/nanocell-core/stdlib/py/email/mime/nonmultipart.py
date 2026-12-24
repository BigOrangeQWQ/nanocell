"""Base class for MIME non-multipart type messages (`MIMENonMultipart`)."""

from email.errors import MultipartConversionError
from email.mime.base import MIMEBase

__all__ = ["MIMENonMultipart"]


class MIMENonMultipart(MIMEBase):
    """Base class for MIME non-multipart type messages."""

    def attach(self, payload):
        raise MultipartConversionError("Cannot attach additional subparts to non-multipart/*")
