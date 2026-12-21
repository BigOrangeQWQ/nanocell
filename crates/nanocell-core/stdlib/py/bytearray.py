"""Built-in Python polyfills missing from Monty (currently `bytearray`)."""

__all__ = ["bytearray"]


def _check_byte(v):
    if isinstance(v, bool):
        return 1 if v else 0
    if not isinstance(v, int):
        raise TypeError(f"'{type(v).__name__}' object cannot be interpreted as an integer")
    if v < 0 or v > 255:
        raise ValueError("byte must be in range(0, 256)")
    return v


def _to_byte_list(source, encoding=None, errors=None):
    if source is None:
        if encoding is not None or errors is not None:
            raise TypeError("encoding or errors without a string argument")
        return []
    if isinstance(source, str):
        if encoding is None:
            raise TypeError("string argument without an encoding")
        err_mode = "strict" if errors is None else errors
        return list(source.encode(encoding, err_mode))
    if encoding is not None or errors is not None:
        raise TypeError("encoding or errors without a string argument")
    if isinstance(source, int) and not isinstance(source, bool):
        if source < 0:
            raise ValueError("negative count")
        return [0] * source
    if isinstance(source, bytearray):
        return list(source._buf)
    if isinstance(source, bytes):
        return list(source)
    return [_check_byte(x) for x in source]


def _coerce_bytes(obj):
    if isinstance(obj, bytes):
        return obj
    if isinstance(obj, bytearray):
        return bytes(obj._buf)
    raise TypeError(f"a bytes-like object is required, not '{type(obj).__name__}'")


class bytearray:
    """Mutable sequence of integers in range(0, 256), compatible with CPython bytearray."""

    def __init__(self, source=None, encoding=None, errors=None):
        self._buf = _to_byte_list(source, encoding, errors)

    def __len__(self):
        return len(self._buf)

    def __bool__(self):
        return len(self._buf) > 0

    def __iter__(self):
        return iter(self._buf)

    def __getitem__(self, key):
        if isinstance(key, slice):
            return bytearray(self._buf[key])
        return self._buf[key]

    def __setitem__(self, key, value):
        if isinstance(key, slice):
            if isinstance(value, bytearray):
                items = list(value._buf)
            elif isinstance(value, bytes):
                items = list(value)
            else:
                items = [_check_byte(x) for x in value]
            self._buf[key] = items
        else:
            self._buf[key] = _check_byte(value)

    def __delitem__(self, key):
        if isinstance(key, slice):
            self._buf[key] = []
        else:
            self._buf.pop(key)

    def __contains__(self, item):
        if isinstance(item, int):
            return _check_byte(item) in self._buf
        sub = _coerce_bytes(item)
        return sub in bytes(self._buf)

    def __eq__(self, other):
        if isinstance(other, bytearray):
            return self._buf == other._buf
        if isinstance(other, bytes):
            return bytes(self._buf) == other
        return False

    def __ne__(self, other):
        return not self.__eq__(other)

    def __lt__(self, other):
        return bytes(self._buf) < _coerce_bytes(other)

    def __le__(self, other):
        return bytes(self._buf) <= _coerce_bytes(other)

    def __gt__(self, other):
        return bytes(self._buf) > _coerce_bytes(other)

    def __ge__(self, other):
        return bytes(self._buf) >= _coerce_bytes(other)

    def __add__(self, other):
        return bytearray(self._buf + list(_coerce_bytes(other)))

    def __radd__(self, other):
        return bytearray(list(_coerce_bytes(other)) + self._buf)

    def __iadd__(self, other):
        self._buf.extend(_coerce_bytes(other))
        return self

    def __mul__(self, n):
        if not isinstance(n, int):
            raise TypeError(f"can't multiply sequence by non-int of type '{type(n).__name__}'")
        return bytearray(self._buf * n)

    def __rmul__(self, n):
        return self.__mul__(n)

    def __imul__(self, n):
        if not isinstance(n, int):
            raise TypeError(f"can't multiply sequence by non-int of type '{type(n).__name__}'")
        self._buf = self._buf * n if n > 0 else []
        return self

    def __repr__(self):
        return f"bytearray({bytes(self._buf)!r})"

    def append(self, item):
        self._buf.append(_check_byte(item))

    def extend(self, iterable):
        if isinstance(iterable, bytearray):
            self._buf.extend(iterable._buf)
        elif isinstance(iterable, bytes):
            self._buf.extend(iterable)
        else:
            for x in iterable:
                self._buf.append(_check_byte(x))

    def insert(self, index, item):
        self._buf.insert(index, _check_byte(item))

    def pop(self, index=-1):
        return self._buf.pop(index)

    def remove(self, value):
        self._buf.remove(_check_byte(value))

    def clear(self):
        self._buf.clear()

    def copy(self):
        return bytearray(self._buf)

    def reverse(self):
        self._buf.reverse()

    def decode(self, encoding="utf-8", errors="strict"):
        return bytes(self._buf).decode(encoding, errors)

    def hex(self, *args):
        return bytes(self._buf).hex(*args)

    def fromhex(string):
        return bytearray(bytes.fromhex(string))

    def count(self, sub, *args):
        if isinstance(sub, int):
            sub = bytes([_check_byte(sub)])
        else:
            sub = _coerce_bytes(sub)
        return bytes(self._buf).count(sub, *args)

    def find(self, sub, *args):
        if isinstance(sub, int):
            sub = bytes([_check_byte(sub)])
        else:
            sub = _coerce_bytes(sub)
        return bytes(self._buf).find(sub, *args)

    def rfind(self, sub, *args):
        if isinstance(sub, int):
            sub = bytes([_check_byte(sub)])
        else:
            sub = _coerce_bytes(sub)
        return bytes(self._buf).rfind(sub, *args)

    def index(self, sub, *args):
        if isinstance(sub, int):
            sub = bytes([_check_byte(sub)])
        else:
            sub = _coerce_bytes(sub)
        return bytes(self._buf).index(sub, *args)

    def rindex(self, sub, *args):
        if isinstance(sub, int):
            sub = bytes([_check_byte(sub)])
        else:
            sub = _coerce_bytes(sub)
        return bytes(self._buf).rindex(sub, *args)

    def startswith(self, prefix, *args):
        if isinstance(prefix, tuple):
            prefix = tuple(_coerce_bytes(p) for p in prefix)
        else:
            prefix = _coerce_bytes(prefix)
        return bytes(self._buf).startswith(prefix, *args)

    def endswith(self, suffix, *args):
        if isinstance(suffix, tuple):
            suffix = tuple(_coerce_bytes(s) for s in suffix)
        else:
            suffix = _coerce_bytes(suffix)
        return bytes(self._buf).endswith(suffix, *args)

    def replace(self, old, new, count=-1):
        return bytearray(bytes(self._buf).replace(_coerce_bytes(old), _coerce_bytes(new), count))

    def split(self, sep=None, maxsplit=-1):
        raw_sep = None if sep is None else _coerce_bytes(sep)
        return [bytearray(p) for p in bytes(self._buf).split(raw_sep, maxsplit)]

    def rsplit(self, sep=None, maxsplit=-1):
        raw_sep = None if sep is None else _coerce_bytes(sep)
        return [bytearray(p) for p in bytes(self._buf).rsplit(raw_sep, maxsplit)]

    def strip(self, chars=None):
        raw = None if chars is None else _coerce_bytes(chars)
        return bytearray(bytes(self._buf).strip(raw))

    def lstrip(self, chars=None):
        raw = None if chars is None else _coerce_bytes(chars)
        return bytearray(bytes(self._buf).lstrip(raw))

    def rstrip(self, chars=None):
        raw = None if chars is None else _coerce_bytes(chars)
        return bytearray(bytes(self._buf).rstrip(raw))

    def lower(self):
        return bytearray(bytes(self._buf).lower())

    def upper(self):
        return bytearray(bytes(self._buf).upper())

    def removeprefix(self, prefix):
        return bytearray(bytes(self._buf).removeprefix(_coerce_bytes(prefix)))

    def removesuffix(self, suffix):
        return bytearray(bytes(self._buf).removesuffix(_coerce_bytes(suffix)))

    def join(self, iterable):
        sep = bytes(self._buf)
        parts = [_coerce_bytes(p) for p in iterable]
        return bytearray(sep.join(parts))
