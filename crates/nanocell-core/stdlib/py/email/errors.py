"""email package exception classes."""

__all__ = [
    "BoundaryError",
    "CharsetError",
    "CloseBoundaryNotFoundDefect",
    "FirstHeaderLineIsContinuationDefect",
    "HeaderDefect",
    "HeaderParseError",
    "InvalidHeaderDefect",
    "MessageDefect",
    "MessageError",
    "MessageParseError",
    "MisplacedEnvelopeHeaderDefect",
    "MissingHeaderBodySeparatorDefect",
    "MultipartConversionError",
    "MultipartInvariantViolationDefect",
    "NoBoundaryInMultipartDefect",
    "StartBoundaryNotFoundDefect",
]

MessageError = Exception
MessageParseError = ValueError
HeaderParseError = ValueError
BoundaryError = ValueError
MultipartConversionError = TypeError
CharsetError = ValueError
MessageDefect = ValueError
NoBoundaryInMultipartDefect = ValueError
StartBoundaryNotFoundDefect = ValueError
CloseBoundaryNotFoundDefect = ValueError
FirstHeaderLineIsContinuationDefect = ValueError
MisplacedEnvelopeHeaderDefect = ValueError
MissingHeaderBodySeparatorDefect = ValueError
MultipartInvariantViolationDefect = ValueError
HeaderDefect = ValueError
InvalidHeaderDefect = ValueError
