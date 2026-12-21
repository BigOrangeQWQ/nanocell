"""Python stdlib `io` compatible in-memory streams (`StringIO`, `BytesIO`) for Monty."""

__all__ = [
    "SEEK_CUR",
    "SEEK_END",
    "SEEK_SET",
    "BufferedIOBase",
    "BytesIO",
    "IOBase",
    "StringIO",
    "TextIOBase",
    "UnsupportedOperation",
]

SEEK_SET = 0
SEEK_CUR = 1
SEEK_END = 2

UnsupportedOperation = OSError


class IOBase:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    def flush(self):
        self._check_closed()

    def _check_closed(self):
        if self.closed:
            raise ValueError("I/O operation on closed file.")

    def readable(self):
        return True

    def writable(self):
        return True

    def seekable(self):
        return True

    def __enter__(self):
        self._check_closed()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False


class TextIOBase(IOBase):
    pass


class BufferedIOBase(IOBase):
    pass


class StringIO(TextIOBase):
    def __init__(self, initial_value="", newline="\n"):
        IOBase.__init__(self)
        if initial_value is None:
            initial_value = ""
        if not isinstance(initial_value, str):
            raise TypeError(f"initial_value must be str or None, not {type(initial_value)}")
        self._buf = initial_value
        self._pos = 0
        self._newline = newline

    def getvalue(self):
        self._check_closed()
        return self._buf

    def tell(self):
        self._check_closed()
        return self._pos

    def seek(self, offset, whence=SEEK_SET):
        self._check_closed()
        if whence == SEEK_SET:
            if offset < 0:
                raise ValueError(f"Negative seek position {offset}")
            self._pos = offset
        elif whence == SEEK_CUR:
            if offset != 0:
                raise OSError("Can't do nonzero cur-relative seeks")
        elif whence == SEEK_END:
            if offset != 0:
                raise OSError("Can't do nonzero end-relative seeks")
            self._pos = len(self._buf)
        else:
            raise ValueError(f"Invalid whence ({whence}, should be 0, 1 or 2)")
        return self._pos

    def write(self, s):
        self._check_closed()
        if not isinstance(s, str):
            raise TypeError(f"string argument expected, got {type(s)}")
        if not s:
            return 0
        end_pos = self._pos + len(s)
        if self._pos > len(self._buf):
            self._buf = self._buf + ("\x00" * (self._pos - len(self._buf))) + s
        elif self._pos == len(self._buf):
            self._buf = self._buf + s
        else:
            self._buf = self._buf[: self._pos] + s + self._buf[end_pos:]
        self._pos = end_pos
        return len(s)

    def writelines(self, lines):
        self._check_closed()
        for line in lines:
            self.write(line)

    def read(self, size=-1):
        self._check_closed()
        if size is None or size < 0:
            out = self._buf[self._pos :]
            self._pos = len(self._buf)
            return out
        out = self._buf[self._pos : self._pos + size]
        self._pos += len(out)
        return out

    def readline(self, size=-1):
        self._check_closed()
        if self._pos >= len(self._buf):
            return ""
        nl = self._buf.find("\n", self._pos)
        end = len(self._buf) if nl == -1 else nl + 1
        if size is not None and size >= 0 and end - self._pos > size:
            end = self._pos + size
        out = self._buf[self._pos : end]
        self._pos = end
        return out

    def readlines(self, hint=-1):
        self._check_closed()
        out = []
        total = 0
        while True:
            line = self.readline()
            if not line:
                break
            out.append(line)
            total += len(line)
            if hint is not None and hint > 0 and total >= hint:
                break
        return out

    def truncate(self, size=None):
        self._check_closed()
        pos = self._pos if size is None else size
        if pos < 0:
            raise ValueError(f"Negative size value {pos}")
        self._buf = self._buf[:pos]
        return pos

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line


class BytesIO(BufferedIOBase):
    def __init__(self, initial_bytes=b""):
        IOBase.__init__(self)
        if initial_bytes is None:
            initial_bytes = b""
        if not isinstance(initial_bytes, bytes):
            initial_bytes = bytes(initial_bytes)
        self._buf = initial_bytes
        self._pos = 0

    def getvalue(self):
        self._check_closed()
        return self._buf

    def tell(self):
        self._check_closed()
        return self._pos

    def seek(self, offset, whence=SEEK_SET):
        self._check_closed()
        if whence == SEEK_SET:
            new_pos = offset
        elif whence == SEEK_CUR:
            new_pos = self._pos + offset
        elif whence == SEEK_END:
            new_pos = len(self._buf) + offset
        else:
            raise ValueError(f"Invalid whence ({whence}, should be 0, 1 or 2)")
        if new_pos < 0:
            raise ValueError(f"Negative seek position {new_pos}")
        self._pos = new_pos
        return self._pos

    def write(self, b):
        self._check_closed()
        if not isinstance(b, bytes):
            b = bytes(b)
        if not b:
            return 0
        end_pos = self._pos + len(b)
        if self._pos > len(self._buf):
            self._buf = self._buf + (b"\x00" * (self._pos - len(self._buf))) + b
        elif self._pos == len(self._buf):
            self._buf = self._buf + b
        else:
            self._buf = self._buf[: self._pos] + b + self._buf[end_pos:]
        self._pos = end_pos
        return len(b)

    def writelines(self, lines):
        self._check_closed()
        for line in lines:
            self.write(line)

    def read(self, size=-1):
        self._check_closed()
        if size is None or size < 0:
            out = self._buf[self._pos :]
            self._pos = len(self._buf)
            return out
        out = self._buf[self._pos : self._pos + size]
        self._pos += len(out)
        return out

    def readline(self, size=-1):
        self._check_closed()
        if self._pos >= len(self._buf):
            return b""
        nl = self._buf.find(b"\n", self._pos)
        end = len(self._buf) if nl == -1 else nl + 1
        if size is not None and size >= 0 and end - self._pos > size:
            end = self._pos + size
        out = self._buf[self._pos : end]
        self._pos = end
        return out

    def readlines(self, hint=-1):
        self._check_closed()
        out = []
        total = 0
        while True:
            line = self.readline()
            if not line:
                break
            out.append(line)
            total += len(line)
            if hint is not None and hint > 0 and total >= hint:
                break
        return out

    def truncate(self, size=None):
        self._check_closed()
        pos = self._pos if size is None else size
        if pos < 0:
            raise ValueError(f"Negative size value {pos}")
        self._buf = self._buf[:pos]
        return pos

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line
