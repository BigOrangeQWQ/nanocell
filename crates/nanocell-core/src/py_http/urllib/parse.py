"""Nanocell built-in urllib.parse implementation."""

_ALWAYS_SAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-~"
_HEX = "0123456789ABCDEF"


def quote(string, safe="/", encoding="utf-8"):
    if isinstance(string, bytes):
        raw = string
    else:
        raw = str(string).encode(encoding)
    safe_bytes = set(_ALWAYS_SAFE.encode("ascii"))
    if isinstance(safe, bytes):
        for b in safe:
            safe_bytes.add(b)
    else:
        for b in str(safe).encode("ascii", "ignore"):
            safe_bytes.add(b)
    out = []
    for b in raw:
        if b in safe_bytes:
            out.append(chr(b))
        else:
            out.append("%" + _HEX[(b >> 4) & 0xF] + _HEX[b & 0xF])
    return "".join(out)


def quote_plus(string, safe="", encoding="utf-8"):
    s = str(string) if not isinstance(string, bytes) else string.decode(encoding)
    if " " not in s:
        return quote(s, safe=safe, encoding=encoding)
    space_safe = (safe.decode("ascii") if isinstance(safe, bytes) else str(safe)) + " "
    return quote(s, safe=space_safe, encoding=encoding).replace(" ", "+")


def unquote_to_bytes(string):
    if isinstance(string, bytes):
        raw = string
    else:
        raw = str(string).encode("utf-8")
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 37 and i + 2 < n:
            h1 = chr(raw[i + 1])
            h2 = chr(raw[i + 2])
            if h1 in "0123456789abcdefABCDEF" and h2 in "0123456789abcdefABCDEF":
                out.append(int(h1 + h2, 16))
                i += 3
                continue
        out.append(b)
        i += 1
    return bytes(out)


def unquote(string, encoding="utf-8", errors="replace"):
    if isinstance(string, bytes):
        return unquote_to_bytes(string).decode(encoding, errors)
    if "%" not in string:
        return string
    return unquote_to_bytes(string).decode(encoding, errors)


def unquote_plus(string, encoding="utf-8", errors="replace"):
    s = string.decode("latin-1") if isinstance(string, bytes) else str(string)
    return unquote(s.replace("+", " "), encoding=encoding, errors=errors)


def urlencode(query, doseq=False, safe="", encoding="utf-8"):
    pairs = []
    if isinstance(query, dict):
        items = list(query.items())
    else:
        items = list(query)
    for k, v in items:
        if v is None:
            continue
        ks = quote_plus(str(k), safe=safe, encoding=encoding)
        if doseq and isinstance(v, (list, tuple)):
            for elem in v:
                if elem is None:
                    continue
                vs = quote_plus(str(elem), safe=safe, encoding=encoding)
                pairs.append(ks + "=" + vs)
        else:
            vs = quote_plus(str(v), safe=safe, encoding=encoding)
            pairs.append(ks + "=" + vs)
    return "&".join(pairs)


def parse_qsl(qs, keep_blank_values=False, encoding="utf-8"):
    if isinstance(qs, bytes):
        qs = qs.decode(encoding)
    s = str(qs)
    if s.startswith("?"):
        s = s[1:]
    if not s:
        return []
    res = []
    for part in s.split("&"):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
        else:
            if not keep_blank_values:
                continue
            k, v = part, ""
        if v or keep_blank_values:
            res.append((unquote_plus(k, encoding=encoding), unquote_plus(v, encoding=encoding)))
    return res


def parse_qs(qs, keep_blank_values=False, encoding="utf-8"):
    out = {}
    for k, v in parse_qsl(qs, keep_blank_values=keep_blank_values, encoding=encoding):
        if k in out:
            out[k].append(v)
        else:
            out[k] = [v]
    return out


class ParseResult:
    def __init__(self, scheme, netloc, path, params, query, fragment):
        self.scheme = scheme
        self.netloc = netloc
        self.path = path
        self.params = params
        self.query = query
        self.fragment = fragment

        if "@" in netloc:
            userinfo, hostport = netloc.rsplit("@", 1)
        else:
            userinfo, hostport = None, netloc

        if userinfo is None:
            self.username = None
            self.password = None
        elif ":" in userinfo:
            self.username, self.password = userinfo.split(":", 1)
        else:
            self.username = userinfo
            self.password = None

        if not hostport:
            self.hostname = None
            self.port = None
        elif hostport.startswith("["):
            end = hostport.find("]")
            if end != -1:
                self.hostname = hostport[1:end].lower()
                if end + 1 < len(hostport) and hostport[end + 1] == ":":
                    p = hostport[end + 2 :]
                    self.port = int(p) if p.isdigit() else None
                else:
                    self.port = None
            else:
                self.hostname = hostport.lower()
                self.port = None
        elif ":" in hostport:
            h, p = hostport.rsplit(":", 1)
            self.hostname = h.lower()
            self.port = int(p) if p.isdigit() else None
        else:
            self.hostname = hostport.lower()
            self.port = None

    def geturl(self):
        return urlunparse((self.scheme, self.netloc, self.path, self.params, self.query, self.fragment))

    def __iter__(self):
        return iter((self.scheme, self.netloc, self.path, self.params, self.query, self.fragment))

    def __getitem__(self, idx):
        return (self.scheme, self.netloc, self.path, self.params, self.query, self.fragment)[idx]

    def __repr__(self):
        return (
            f"ParseResult(scheme={self.scheme!r}, netloc={self.netloc!r}, path={self.path!r}, "
            f"params={self.params!r}, query={self.query!r}, fragment={self.fragment!r})"
        )


def urlparse(url, scheme="", allow_fragments=True):
    s = str(url).strip()
    fragment = ""
    query = ""
    params = ""
    netloc = ""
    if allow_fragments and "#" in s:
        s, fragment = s.split("#", 1)
    if "?" in s:
        s, query = s.split("?", 1)
    colon = s.find(":")
    if colon > 0:
        cand = s[:colon]
        valid = cand[0].isalpha() and all(c.isalnum() or c in "+-." for c in cand)
        if valid:
            scheme = cand.lower()
            s = s[colon + 1 :]
    if s.startswith("//"):
        rest = s[2:]
        slash = rest.find("/")
        if slash == -1:
            netloc = rest
            s = ""
        else:
            netloc = rest[:slash]
            s = rest[slash:]
    if ";" in s:
        s, params = s.split(";", 1)
    return ParseResult(scheme, netloc, s, params, query, fragment)


def urlsplit(url, scheme="", allow_fragments=True):
    return urlparse(url, scheme=scheme, allow_fragments=allow_fragments)


def urlunparse(components):
    scheme, netloc, path, params, query, fragment = components
    out = ""
    if scheme:
        out += scheme + ":"
    if netloc or scheme in ("http", "https", "ws", "wss", "ftp"):
        out += "//" + netloc
    if path:
        if netloc and not path.startswith("/"):
            out += "/" + path
        else:
            out += path
    if params:
        out += ";" + params
    if query:
        out += "?" + query
    if fragment:
        out += "#" + fragment
    return out


def _normalize_path(path):
    parts = path.split("/")
    stack = []
    for seg in parts:
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if stack:
                stack.pop()
        else:
            stack.append(seg)
    res = "/" + "/".join(stack)
    if (path.endswith("/") or path.endswith("/.") or path.endswith("/..")) and res != "/":
        res += "/"
    return res


def urljoin(base, url):
    if not url:
        return base
    if not base:
        return url
    b = urlparse(base)
    u = urlparse(url)
    if u.scheme:
        return u.geturl()
    if u.netloc:
        return urlunparse((b.scheme, u.netloc, u.path or "/", u.params, u.query, u.fragment))
    if not u.path:
        q = u.query if u.query else b.query
        return urlunparse((b.scheme, b.netloc, b.path, b.params, q, u.fragment))
    if u.path.startswith("/"):
        new_path = _normalize_path(u.path)
    else:
        base_dir = b.path[: b.path.rfind("/") + 1] if "/" in b.path else "/"
        new_path = _normalize_path(base_dir + u.path)
    return urlunparse((b.scheme, b.netloc, new_path, u.params, u.query, u.fragment))
