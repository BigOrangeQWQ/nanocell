"""Python stdlib `email` package for Nanocell's Monty runtime."""

from email.parser import BytesParser, Parser

__all__ = [
    "message_from_binary_file",
    "message_from_bytes",
    "message_from_file",
    "message_from_string",
]


def message_from_string(s, *args, **kws):
    """Parse a string into a Message object model."""
    return Parser(*args, **kws).parsestr(s)


def message_from_bytes(s, *args, **kws):
    """Parse a bytes string into a Message object model."""
    return BytesParser(*args, **kws).parsebytes(s)


def message_from_file(fp, *args, **kws):
    """Read a file and parse its contents into a Message object model."""
    return Parser(*args, **kws).parse(fp)


def message_from_binary_file(fp, *args, **kws):
    """Read a binary file and parse its contents into a Message object model."""
    return BytesParser(*args, **kws).parse(fp)
