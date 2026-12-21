"""Python stdlib `string` constants, `capwords`, and `Template`."""

import re as _re

__all__ = [
    "Template",
    "ascii_letters",
    "ascii_lowercase",
    "ascii_uppercase",
    "capwords",
    "digits",
    "hexdigits",
    "octdigits",
    "printable",
    "punctuation",
    "whitespace",
]

whitespace = " \t\n\r\x0b\x0c"
ascii_lowercase = "abcdefghijklmnopqrstuvwxyz"
ascii_uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ascii_letters = ascii_lowercase + ascii_uppercase
digits = "0123456789"
hexdigits = digits + "abcdef" + "ABCDEF"
octdigits = "01234567"
punctuation = r"""!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"""
printable = digits + ascii_letters + punctuation + whitespace


def capwords(s, sep=None):
    return (sep or " ").join(x.capitalize() for x in s.split(sep))


def _sub_callable(pattern, fn, text):
    out = []
    pos = 0
    n = len(text)
    while pos <= n:
        mo = pattern.search(text[pos:])
        if mo is None:
            out.append(text[pos:])
            break
        start = pos + mo.start()
        end = pos + mo.end()
        out.append(text[pos:start])
        out.append(fn(mo))
        if end == start:
            if start >= n:
                break
            out.append(text[start])
            pos = start + 1
        else:
            pos = end
    return "".join(out)


def _iter_matches(pattern, text):
    matches = []
    pos = 0
    n = len(text)
    while pos <= n:
        mo = pattern.search(text[pos:])
        if mo is None:
            break
        matches.append(mo)
        start = pos + mo.start()
        end = pos + mo.end()
        if end == start:
            if start >= n:
                break
            pos = start + 1
        else:
            pos = end
    return matches


class Template:
    delimiter = "$"
    idpattern = r"[_a-zA-Z][_a-zA-Z0-9]*"

    def __init__(self, template):
        self.template = template
        d = _re.escape(self.delimiter)
        self._pattern = _re.compile(
            f"{d}(?:(?P<escaped>{d})|(?P<named>{self.idpattern})|\\{{(?P<braced>{self.idpattern})\\}}|(?P<invalid>))"
        )

    def _merge_mapping(self, mapping, kwds):
        merged = {}
        if mapping is not None:
            for k, v in mapping.items():
                merged[k] = v
        for k, v in kwds.items():
            merged[k] = v
        return merged

    def substitute(self, mapping=None, **kwds):
        data = self._merge_mapping(mapping, kwds)

        def _convert(mo):
            named = mo.group("named") or mo.group("braced")
            if named is not None:
                return str(data[named])
            if mo.group("escaped") is not None:
                return self.delimiter
            raise ValueError(f"Invalid placeholder in string: {mo.group(0)!r}")

        return _sub_callable(self._pattern, _convert, self.template)

    def safe_substitute(self, mapping=None, **kwds):
        data = self._merge_mapping(mapping, kwds)

        def _convert(mo):
            named = mo.group("named") or mo.group("braced")
            if named is not None:
                if named in data:
                    return str(data[named])
                return mo.group(0)
            if mo.group("escaped") is not None:
                return self.delimiter
            return mo.group(0)

        return _sub_callable(self._pattern, _convert, self.template)

    def is_valid(self):
        for mo in _iter_matches(self._pattern, self.template):
            if mo.group("invalid") is not None:
                return False
        return True

    def get_identifiers(self):
        ids = []
        for mo in _iter_matches(self._pattern, self.template):
            name = mo.group("named") or mo.group("braced")
            if name is not None and name not in ids:
                ids.append(name)
        return ids
