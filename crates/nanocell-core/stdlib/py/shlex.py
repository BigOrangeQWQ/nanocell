"""Python stdlib `shlex` compatible POSIX shell lexer & quoting utilities."""

import re as _re

__all__ = ["join", "quote", "split"]

_UNSAFE_RE = _re.compile(r"[^\w@%+=:,./-]", _re.ASCII)


def quote(s):
    if not s:
        return "''"
    if _UNSAFE_RE.search(s) is None:
        return s
    return "'" + s.replace("'", "'\"'\"'") + "'"


def join(split_command):
    return " ".join(quote(str(arg)) for arg in split_command)


def split(s, comments=False, posix=True):
    if s is None:
        raise ValueError("s argument must not be None")
    tokens = []
    cur = []
    has_token = False
    state = "normal"  # "normal", "single", "double"
    i = 0
    length = len(s)

    while i < length:
        ch = s[i]
        if state == "normal":
            if ch in " \t\r\n":
                if has_token:
                    tokens.append("".join(cur))
                    cur = []
                    has_token = False
                i += 1
            elif comments and ch == "#" and not has_token:
                while i < length and s[i] != "\n":
                    i += 1
            elif ch == "'" and posix:
                state = "single"
                has_token = True
                i += 1
            elif ch == '"' and posix:
                state = "double"
                has_token = True
                i += 1
            elif ch == "\\" and posix:
                has_token = True
                if i + 1 < length:
                    nxt = s[i + 1]
                    if nxt != "\n":
                        cur.append(nxt)
                    i += 2
                else:
                    raise ValueError("No escaped character")
            else:
                cur.append(ch)
                has_token = True
                i += 1
        elif state == "single":
            if ch == "'":
                state = "normal"
            else:
                cur.append(ch)
            i += 1
        elif state == "double":
            if ch == '"':
                state = "normal"
                i += 1
            elif ch == "\\" and i + 1 < length and s[i + 1] in ('"', "\\", "$", "`", "\n"):
                if s[i + 1] != "\n":
                    cur.append(s[i + 1])
                i += 2
            else:
                cur.append(ch)
                i += 1

    if state != "normal":
        raise ValueError("No closing quotation")
    if has_token:
        tokens.append("".join(cur))
    return tokens
