"""Python stdlib `http` package (`HTTPStatus`, `HTTPMethod`)."""

from enum import IntEnum, StrEnum

__all__ = ["HTTPMethod", "HTTPStatus"]


class HTTPStatus(IntEnum):
    """HTTP status codes and reason phrases."""

    def __new__(cls, value, phrase, description=""):
        obj = object.__new__(cls)
        obj._value_ = value
        obj.phrase = phrase
        obj.description = description
        obj.is_informational = 100 <= value <= 199
        obj.is_success = 200 <= value <= 299
        obj.is_redirection = 300 <= value <= 399
        obj.is_client_error = 400 <= value <= 499
        obj.is_server_error = 500 <= value <= 599
        return obj

    # 1xx Informational
    CONTINUE = (100, "Continue", "Request received, please continue")
    SWITCHING_PROTOCOLS = (101, "Switching Protocols", "Switching to new protocol")
    PROCESSING = (102, "Processing")
    EARLY_HINTS = (103, "Early Hints")

    # 2xx Success
    OK = (200, "OK", "Request fulfilled, document follows")
    CREATED = (201, "Created", "Document created, URL follows")
    ACCEPTED = (202, "Accepted", "Request accepted, processing continues off-line")
    NON_AUTHORITATIVE_INFORMATION = (203, "Non-Authoritative Information", "Request fulfilled from cache")
    NO_CONTENT = (204, "No Content", "Request fulfilled, nothing follows")
    RESET_CONTENT = (205, "Reset Content", "Clear input form for further input")
    PARTIAL_CONTENT = (206, "Partial Content", "Partial content follows")
    MULTI_STATUS = (207, "Multi-Status")
    ALREADY_REPORTED = (208, "Already Reported")
    IM_USED = (226, "IM Used")

    # 3xx Redirection
    MULTIPLE_CHOICES = (300, "Multiple Choices", "Object has several resources")
    MOVED_PERMANENTLY = (301, "Moved Permanently", "Object moved permanently")
    FOUND = (302, "Found", "Object moved temporarily")
    SEE_OTHER = (303, "See Other", "Object moved")
    NOT_MODIFIED = (304, "Not Modified", "Document has not changed since given time")
    USE_PROXY = (305, "Use Proxy", "You must use proxy specified in Location")
    TEMPORARY_REDIRECT = (307, "Temporary Redirect", "Object moved temporarily")
    PERMANENT_REDIRECT = (308, "Permanent Redirect", "Object moved permanently")

    # 4xx Client Error
    BAD_REQUEST = (400, "Bad Request", "Bad request syntax or unsupported method")
    UNAUTHORIZED = (401, "Unauthorized", "No permission -- see authorization schemes")
    PAYMENT_REQUIRED = (402, "Payment Required", "No payment -- see charging schemes")
    FORBIDDEN = (403, "Forbidden", "Request forbidden -- authorization will not help")
    NOT_FOUND = (404, "Not Found", "Nothing matches the given URI")
    METHOD_NOT_ALLOWED = (405, "Method Not Allowed", "Specified method is invalid for this resource")
    NOT_ACCEPTABLE = (406, "Not Acceptable", "URI not available in preferred format")
    PROXY_AUTHENTICATION_REQUIRED = (407, "Proxy Authentication Required")
    REQUEST_TIMEOUT = (408, "Request Timeout", "Request timed out; try again later")
    CONFLICT = (409, "Conflict", "Request conflict")
    GONE = (410, "Gone", "URI no longer exists and has been permanently removed")
    LENGTH_REQUIRED = (411, "Length Required", "Client must specify Content-Length")
    PRECONDITION_FAILED = (412, "Precondition Failed", "Precondition in headers is false")
    CONTENT_TOO_LARGE = (413, "Content Too Large", "Content is too large")
    REQUEST_ENTITY_TOO_LARGE = (413, "Content Too Large", "Content is too large")
    URI_TOO_LONG = (414, "URI Too Long", "URI is too long")
    REQUEST_URI_TOO_LONG = (414, "URI Too Long", "URI is too long")
    UNSUPPORTED_MEDIA_TYPE = (415, "Unsupported Media Type", "Entity body in unsupported format")
    RANGE_NOT_SATISFIABLE = (416, "Range Not Satisfiable", "Cannot satisfy request range")
    EXPECTATION_FAILED = (417, "Expectation Failed", "Expect condition could not be satisfied")
    IM_A_TEAPOT = (418, "I'm a Teapot")
    MISDIRECTED_REQUEST = (421, "Misdirected Request")
    UNPROCESSABLE_CONTENT = (422, "Unprocessable Content")
    UNPROCESSABLE_ENTITY = (422, "Unprocessable Content")
    LOCKED = (423, "Locked")
    FAILED_DEPENDENCY = (424, "Failed Dependency")
    TOO_EARLY = (425, "Too Early")
    UPGRADE_REQUIRED = (426, "Upgrade Required")
    PRECONDITION_REQUIRED = (428, "Precondition Required")
    TOO_MANY_REQUESTS = (429, "Too Many Requests")
    REQUEST_HEADER_FIELDS_TOO_LARGE = (431, "Request Header Fields Too Large")
    UNAVAILABLE_FOR_LEGAL_REASONS = (451, "Unavailable For Legal Reasons")

    # 5xx Server Error
    INTERNAL_SERVER_ERROR = (500, "Internal Server Error", "Server got itself in trouble")
    NOT_IMPLEMENTED = (501, "Not Implemented", "Server does not support this operation")
    BAD_GATEWAY = (502, "Bad Gateway", "Invalid responses from another server/proxy")
    SERVICE_UNAVAILABLE = (503, "Service Unavailable", "The server cannot process the request due to a high load")
    GATEWAY_TIMEOUT = (504, "Gateway Timeout", "The gateway server did not receive a timely response")
    HTTP_VERSION_NOT_SUPPORTED = (505, "HTTP Version Not Supported", "Cannot fulfill request")
    VARIANT_ALSO_NEGOTIATES = (506, "Variant Also Negotiates")
    INSUFFICIENT_STORAGE = (507, "Insufficient Storage")
    LOOP_DETECTED = (508, "Loop Detected")
    NOT_EXTENDED = (510, "Not Extended")
    NETWORK_AUTHENTICATION_REQUIRED = (511, "Network Authentication Required")


class HTTPMethod(StrEnum):
    """HTTP methods and descriptions."""

    CONNECT = "CONNECT"
    DELETE = "DELETE"
    GET = "GET"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"
    PATCH = "PATCH"
    POST = "POST"
    PUT = "PUT"
    TRACE = "TRACE"
