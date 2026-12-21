"""Python stdlib `textwrap` compatible text wrapping & indentation helpers."""

import re as _re

__all__ = ["TextWrapper", "dedent", "fill", "indent", "shorten", "wrap"]

_WHITESPACE_ONLY_RE = _re.compile(r"^[ \t]+$", _re.MULTILINE)
_LEADING_WS_RE = _re.compile(r"(^[ \t]*)(?:[^ \t\n])", _re.MULTILINE)


def dedent(text):
    margin = None
    cleaned = _WHITESPACE_ONLY_RE.sub("", text)
    for indent_str in _LEADING_WS_RE.findall(cleaned):
        if margin is None:
            margin = indent_str
        elif indent_str.startswith(margin):
            pass
        elif margin.startswith(indent_str):
            margin = indent_str
        else:
            common = 0
            limit = min(len(margin), len(indent_str))
            while common < limit and margin[common] == indent_str[common]:
                common += 1
            margin = margin[:common]
    if margin:
        out_lines = []
        for line in cleaned.splitlines(True):
            if line.startswith(margin):
                out_lines.append(line[len(margin) :])
            else:
                out_lines.append(line)
        return "".join(out_lines)
    return cleaned


def indent(text, prefix, predicate=None):
    if predicate is None:
        predicate = lambda line: bool(line.strip())
    out = []
    for line in text.splitlines(True):
        out.append((prefix + line) if predicate(line) else line)
    return "".join(out)


class TextWrapper:
    def __init__(
        self,
        width=70,
        initial_indent="",
        subsequent_indent="",
        expand_tabs=True,
        replace_whitespace=True,
        break_long_words=True,
        drop_whitespace=True,
        max_lines=None,
        placeholder=" [...]",
    ):
        self.width = width
        self.initial_indent = initial_indent
        self.subsequent_indent = subsequent_indent
        self.expand_tabs = expand_tabs
        self.replace_whitespace = replace_whitespace
        self.break_long_words = break_long_words
        self.drop_whitespace = drop_whitespace
        self.max_lines = max_lines
        self.placeholder = placeholder

    def _munge(self, text):
        if self.expand_tabs:
            text = text.replace("\t", "        ")
        if self.replace_whitespace:
            text = _re.sub(r"[\t\n\x0b\x0c\r]", " ", text)
        return text

    def wrap(self, text):
        if self.width <= 0:
            raise ValueError(f"invalid width {self.width!r} (must be > 0)")
        words = self._munge(text).split()
        if not words:
            return []

        lines = []
        cur_words = []
        cur_len = 0

        def _line_indent():
            return self.initial_indent if len(lines) == 0 else self.subsequent_indent

        for word in words:
            ind = _line_indent()
            avail = max(1, self.width - len(ind))
            if not cur_words:
                if len(word) <= avail or not self.break_long_words:
                    cur_words.append(word)
                    cur_len = len(word)
                else:
                    idx = 0
                    while idx < len(word):
                        chunk = word[idx : idx + avail]
                        idx += avail
                        if idx < len(word):
                            lines.append(_line_indent() + chunk)
                            avail = max(1, self.width - len(_line_indent()))
                        else:
                            cur_words = [chunk]
                            cur_len = len(chunk)
            elif cur_len + 1 + len(word) <= avail:
                cur_words.append(word)
                cur_len += 1 + len(word)
            else:
                lines.append(ind + " ".join(cur_words))
                cur_words = []
                cur_len = 0
                ind = _line_indent()
                avail = max(1, self.width - len(ind))
                if len(word) <= avail or not self.break_long_words:
                    cur_words.append(word)
                    cur_len = len(word)
                else:
                    idx = 0
                    while idx < len(word):
                        chunk = word[idx : idx + avail]
                        idx += avail
                        if idx < len(word):
                            lines.append(_line_indent() + chunk)
                            avail = max(1, self.width - len(_line_indent()))
                        else:
                            cur_words = [chunk]
                            cur_len = len(chunk)

        if cur_words:
            lines.append(_line_indent() + " ".join(cur_words))

        if self.max_lines is not None and len(lines) > self.max_lines:
            kept = lines[: self.max_lines]
            last = kept[-1]
            ph = self.placeholder.lstrip()
            ind = self.initial_indent if len(kept) == 1 else self.subsequent_indent
            body = last[len(ind) :]
            tokens = body.split()
            while tokens and len(ind) + len(" ".join(tokens)) + len(self.placeholder) > self.width:
                tokens.pop()
            if tokens:
                kept[-1] = ind + " ".join(tokens) + self.placeholder
            else:
                kept[-1] = ind + ph
            return kept
        return lines

    def fill(self, text):
        return "\n".join(self.wrap(text))


def wrap(text, width=70, **kwargs):
    return TextWrapper(width=width, **kwargs).wrap(text)


def fill(text, width=70, **kwargs):
    return TextWrapper(width=width, **kwargs).fill(text)


def shorten(text, width, placeholder=" [...]", **kwargs):
    collapsed = " ".join(text.strip().split())
    return TextWrapper(width=width, max_lines=1, placeholder=placeholder, **kwargs).fill(collapsed)
