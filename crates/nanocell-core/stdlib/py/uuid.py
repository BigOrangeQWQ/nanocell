"""Python stdlib `uuid` compatible RFC 4122 UUIDs backed by Monty `os.urandom` and `hashlib`."""

import hashlib as _hashlib
import os as _os

__all__ = [
    "NAMESPACE_DNS",
    "NAMESPACE_OID",
    "NAMESPACE_URL",
    "NAMESPACE_X500",
    "NIL",
    "UUID",
    "uuid3",
    "uuid4",
    "uuid5",
]


def _int_to_bytes16(n):
    out = []
    for shift in range(120, -1, -8):
        out.append((n >> shift) & 0xFF)
    return bytes(out)


def _bytes16_to_int(b):
    n = 0
    for byte in b:
        n = (n << 8) | byte
    return n


class UUID:
    def __init__(self, hex=None, bytes=None, int=None, version=None):
        provided = (hex is not None) + (bytes is not None) + (int is not None)
        if provided != 1:
            raise TypeError("one of hex, bytes, or int arguments must be given")

        if hex is not None:
            clean = str(hex).strip()
            clean = clean.removeprefix("urn:")
            clean = clean.removeprefix("uuid:")
            clean = clean.strip("{}").replace("-", "")
            if len(clean) != 32:
                raise ValueError("badly formed hexadecimal UUID string")
            val = int_from_hex(clean)
        elif bytes is not None:
            if len(bytes) != 16:
                raise ValueError("bytes is not a 16-char string")
            val = _bytes16_to_int(bytes)
        else:
            if not 0 <= int < (1 << 128):
                raise ValueError("int is out of range (need a 128-bit value)")
            val = int

        if version is not None:
            if not 1 <= version <= 8:
                raise ValueError("illegal version number")
            val &= ~(0xC000 << 48)
            val |= 0x8000 << 48
            val &= ~(0xF000 << 64)
            val |= version << 76

        self.int = val
        self.bytes = _int_to_bytes16(val)
        self.hex = f"{val:032x}"
        self.urn = "urn:uuid:" + str(self)
        self.version = (val >> 76) & 0xF if ((val >> 62) & 0x3) == 0x2 else None

    def __str__(self):
        h = self.hex
        return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"

    def __repr__(self):
        return f"UUID('{self}')"

    def __eq__(self, other):
        if isinstance(other, UUID):
            return self.int == other.int
        return False

    def __hash__(self):
        return hash(self.int)

    def __lt__(self, other):
        if isinstance(other, UUID):
            return self.int < other.int
        return NotImplemented


def int_from_hex(h):
    return int(h, 16)


NIL = UUID("00000000-0000-0000-0000-000000000000")
NAMESPACE_DNS = UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
NAMESPACE_URL = UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")
NAMESPACE_OID = UUID("6ba7b812-9dad-11d1-80b4-00c04fd430c8")
NAMESPACE_X500 = UUID("6ba7b814-9dad-11d1-80b4-00c04fd430c8")


def uuid4():
    return UUID(bytes=_os.urandom(16), version=4)


def uuid3(namespace, name):
    name_bytes = name if isinstance(name, bytes) else str(name).encode("utf-8")
    digest = _hashlib.md5(namespace.bytes + name_bytes).digest()
    return UUID(bytes=digest[:16], version=3)


def uuid5(namespace, name):
    name_bytes = name if isinstance(name, bytes) else str(name).encode("utf-8")
    digest = _hashlib.sha1(namespace.bytes + name_bytes).digest()
    return UUID(bytes=digest[:16], version=5)
