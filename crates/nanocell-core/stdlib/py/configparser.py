"""Python stdlib `configparser` compatible INI parser (Monty-compatible)."""

import re as _re
from pathlib import Path as _Path

__all__ = [
    "DEFAULTSECT",
    "ConfigParser",
    "DuplicateOptionError",
    "DuplicateSectionError",
    "Error",
    "NoOptionError",
    "NoSectionError",
    "ParsingError",
    "RawConfigParser",
]

DEFAULTSECT = "DEFAULT"

Error = ValueError
NoSectionError = KeyError
NoOptionError = KeyError
DuplicateSectionError = ValueError
DuplicateOptionError = ValueError
ParsingError = ValueError

_INTERP_RE = _re.compile(r"%\(([^)]+)\)s")
_BOOL_STATES = {
    "1": True,
    "yes": True,
    "true": True,
    "on": True,
    "0": False,
    "no": False,
    "false": False,
    "off": False,
}


class RawConfigParser:
    def __init__(
        self,
        defaults=None,
        delimiters=("=", ":"),
        comment_prefixes=("#", ";"),
        inline_comment_prefixes=None,
        default_section=DEFAULTSECT,
        interpolation=None,
    ):
        self._delimiters = delimiters
        self._comment_prefixes = comment_prefixes
        self._inline_comment_prefixes = inline_comment_prefixes or ()
        self.default_section = default_section
        self._interpolate = interpolation
        self._defaults = {}
        self._sections = {}
        if defaults:
            for k, v in defaults.items():
                self._defaults[self.optionxform(k)] = str(v)

    def optionxform(self, optionstr):
        return str(optionstr).lower()

    def defaults(self):
        return dict(self._defaults)

    def sections(self):
        return list(self._sections.keys())

    def add_section(self, section):
        if section == self.default_section:
            raise ValueError(f"Invalid section name: {section!r}")
        if section in self._sections:
            raise DuplicateSectionError(f"Section {section!r} already exists")
        self._sections[section] = {}

    def has_section(self, section):
        return section in self._sections

    def options(self, section):
        if section == self.default_section:
            return list(self._defaults.keys())
        if section not in self._sections:
            raise NoSectionError(f"No section: {section!r}")
        seen = {}
        for k in self._sections[section]:
            seen[k] = True
        for k in self._defaults:
            seen[k] = True
        return list(seen.keys())

    def has_option(self, section, option):
        opt = self.optionxform(option)
        if section == self.default_section:
            return opt in self._defaults
        if section not in self._sections:
            return False
        return opt in self._sections[section] or opt in self._defaults

    def read(self, filenames, encoding="utf-8"):
        if isinstance(filenames, (str, _Path)):
            filenames = [filenames]
        read_ok = []
        for fn in filenames:
            p = _Path(str(fn))
            if p.is_file():
                self.read_string(p.read_bytes().decode(encoding))
                read_ok.append(str(fn))
        return read_ok

    def read_file(self, f):
        self.read_string(f.read())

    def read_dict(self, dictionary):
        for section, keys in dictionary.items():
            if section != self.default_section and not self.has_section(section):
                self.add_section(section)
            for k, v in keys.items():
                self.set(section, str(k), None if v is None else str(v))

    def read_string(self, string):
        cur_section = None
        cur_opt = None
        for raw_line in string.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            if any(stripped.startswith(p) for p in self._comment_prefixes):
                continue

            # Continuation line (indented)
            if raw_line[0] in " \t" and cur_section is not None and cur_opt is not None:
                target = self._defaults if cur_section == self.default_section else self._sections[cur_section]
                prev = target.get(cur_opt, "")
                target[cur_opt] = (prev + "\n" + stripped) if prev else stripped
                continue

            if stripped.startswith("[") and stripped.endswith("]"):
                sec_name = stripped[1:-1].strip()
                cur_section = sec_name
                cur_opt = None
                if sec_name != self.default_section and sec_name not in self._sections:
                    self._sections[sec_name] = {}
                continue

            if cur_section is None:
                raise ParsingError(f"File contains no section headers: {raw_line!r}")

            split_idx = -1
            for delim in self._delimiters:
                idx = raw_line.find(delim)
                if idx != -1 and (split_idx == -1 or idx < split_idx):
                    split_idx = idx
            if split_idx == -1:
                raise ParsingError(f"Could not parse line: {raw_line!r}")

            key = self.optionxform(raw_line[:split_idx].strip())
            val = raw_line[split_idx + 1 :].strip()
            for cp in self._inline_comment_prefixes:
                ci = val.find(cp)
                if ci != -1:
                    val = val[:ci].strip()

            target = self._defaults if cur_section == self.default_section else self._sections[cur_section]
            target[key] = val
            cur_opt = key

    def _get_raw(self, section, option):
        opt = self.optionxform(option)
        if section == self.default_section:
            if opt in self._defaults:
                return self._defaults[opt]
            raise NoOptionError(f"No option {option!r} in section {section!r}")
        if section not in self._sections:
            raise NoSectionError(f"No section: {section!r}")
        if opt in self._sections[section]:
            return self._sections[section][opt]
        if opt in self._defaults:
            return self._defaults[opt]
        raise NoOptionError(f"No option {option!r} in section {section!r}")

    def _expand(self, section, value, depth=0):
        if not self._interpolate or not isinstance(value, str) or "%(" not in value:
            return value
        if depth > 10:
            raise ValueError("Interpolation depth exceeded")

        out = []
        pos = 0
        while pos < len(value):
            match = _INTERP_RE.search(value[pos:])
            if match is None:
                out.append(value[pos:])
                break
            start = pos + match.start()
            end = pos + match.end()
            out.append(value[pos:start])
            key = self.optionxform(match.group(1))
            out.append(self._expand(section, self._get_raw(section, key), depth + 1))
            pos = end
        return "".join(out)

    def get(self, section, option, raw=False, fallback=None):
        try:
            val = self._get_raw(section, option)
        except KeyError:
            if fallback is not None:
                return fallback
            raise
        return val if raw else self._expand(section, val)

    def getint(self, section, option, raw=False, fallback=None):
        try:
            return int(self.get(section, option, raw=raw))
        except KeyError:
            if fallback is not None:
                return fallback
            raise

    def getfloat(self, section, option, raw=False, fallback=None):
        try:
            return float(self.get(section, option, raw=raw))
        except KeyError:
            if fallback is not None:
                return fallback
            raise

    def getboolean(self, section, option, raw=False, fallback=None):
        try:
            v = self.get(section, option, raw=raw)
        except KeyError:
            if fallback is not None:
                return fallback
            raise
        key = str(v).strip().lower()
        if key not in _BOOL_STATES:
            raise ValueError(f"Not a boolean: {v!r}")
        return _BOOL_STATES[key]

    def items(self, section=None, raw=False):
        if section is None:
            res = [(self.default_section, self.defaults())]
            for sec in self._sections:
                res.append((sec, dict(self.items(sec, raw=raw))))
            return res
        return [(opt, self.get(section, opt, raw=raw)) for opt in self.options(section)]

    def set(self, section, option, value=None):
        opt = self.optionxform(option)
        str_val = "" if value is None else str(value)
        if section == self.default_section:
            self._defaults[opt] = str_val
            return
        if section not in self._sections:
            raise NoSectionError(f"No section: {section!r}")
        self._sections[section][opt] = str_val

    def remove_option(self, section, option):
        opt = self.optionxform(option)
        if section == self.default_section:
            return self._defaults.pop(opt, None) is not None
        if section not in self._sections:
            raise NoSectionError(f"No section: {section!r}")
        return self._sections[section].pop(opt, None) is not None

    def remove_section(self, section):
        return self._sections.pop(section, None) is not None

    def write(self, fp, space_around_delimiters=True):
        delim = " = " if space_around_delimiters else "="
        lines = []
        if self._defaults:
            lines.append(f"[{self.default_section}]")
            for k, v in self._defaults.items():
                lines.append(f"{k}{delim}{v}")
            lines.append("")
        for sec, opts in self._sections.items():
            lines.append(f"[{sec}]")
            for k, v in opts.items():
                lines.append(f"{k}{delim}{v}")
            lines.append("")
        fp.write("\n".join(lines))

    def __getitem__(self, key):
        if key == self.default_section:
            return self._defaults
        if key not in self._sections:
            raise KeyError(key)
        merged = dict(self._defaults)
        for k, v in self._sections[key].items():
            merged[k] = self._expand(key, v)
        return merged

    def __contains__(self, key):
        return key == self.default_section or key in self._sections


class ConfigParser(RawConfigParser):
    def __init__(self, defaults=None, **kwargs):
        kwargs.setdefault("interpolation", True)
        RawConfigParser.__init__(self, defaults=defaults, **kwargs)
