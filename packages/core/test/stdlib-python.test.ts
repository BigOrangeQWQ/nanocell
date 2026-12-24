import * as http from 'node:http';
import { describe, expect, it } from 'vitest';
import { createNanocell } from '../src/index.js';

describe('Python (Monty) built-in stdlib conformance & edge cases (/usr/lib/nanocell/py)', () => {
  it(
    'tests yaml, toml, dotenv, and configparser with nested structures, escaping, and error cases',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const res = await cell.execPy(`
import yaml, toml, dotenv, configparser
from pathlib import Path
from io import StringIO

# 1. yaml: anchors/aliases, multi-doc safe_load_all/safe_dump_all, block scalars, unicode, errors
multi_yaml = """
defaults: &def
  retries: 3
  timeout: 1.5
svc:
  <<: *def
  name: "服务-α"
  notes: |
    line1
    line2
---
- true
- null
- 42
"""
docs = yaml.safe_load_all(multi_yaml)
assert len(docs) == 2
assert docs[0]["svc"]["name"] == "服务-α"
assert docs[0]["svc"]["notes"] == "line1\\nline2\\n"
assert docs[1] == [True, None, 42]
assert yaml.safe_load("") is None
dumped = yaml.safe_dump({"k": [1, 2, {"nested": "v"}]})
assert yaml.safe_load(dumped) == {"k": [1, 2, {"nested": "v"}]}
dumped_all = yaml.safe_dump_all([{"a": 1}, {"b": 2}])
assert yaml.safe_load_all(dumped_all) == [{"a": 1}, {"b": 2}]
yaml_err = False
try:
    yaml.safe_load("a: [1, 2")
except yaml.YAMLError:
    yaml_err = True
assert yaml_err

# 2. toml: nested tables, array of tables, inline tables, dotted keys, round-trip, decode error
raw_toml = '''
title = "Nanocell"
a.b.c = 99
inline = { x = 1, y = "hi" }
nums = [1, 2, 3]
[[items]]
name = "first"
enabled = true
[[items]]
name = "second"
enabled = false
'''
parsed_toml = toml.loads(raw_toml)
assert parsed_toml["title"] == "Nanocell"
assert parsed_toml["a"]["b"]["c"] == 99
assert parsed_toml["inline"] == {"x": 1, "y": "hi"}
assert len(parsed_toml["items"]) == 2
rt_toml = toml.loads(toml.dumps(parsed_toml))
assert rt_toml == parsed_toml
Path("/work/cfg.toml").write_text(toml.dumps({"app": {"port": 8080}}))
assert toml.load("/work/cfg.toml") == {"app": {"port": 8080}}
toml_err = False
try:
    toml.loads("bad = [1, 2")
except toml.TomlDecodeError:
    toml_err = True
assert toml_err

# 3. dotenv: quotes, export prefix, comments, empty values, load_dotenv with override
Path("/work/.env").write_text(
    '# comment\\n'
    'export HOST="127.0.0.1"\\n'
    "SINGLE='a#b'\\n"
    'PLAIN=hello # inline comment\\n'
    'EMPTY=\\n'
)
vals = dotenv.dotenv_values("/work/.env")
assert vals["HOST"] == "127.0.0.1"
assert vals["SINGLE"] == "a#b"
assert vals["PLAIN"] == "hello"
assert vals["EMPTY"] == ""

# 4. configparser: DEFAULT inheritance, %(key)s interpolation, getint/getfloat/getboolean, write & errors
cp = configparser.ConfigParser()
cp.read_string("""
[DEFAULT]
base = /srv
debug = no

[web]
port = 8443
ratio = 0.75
enabled = yes
root = %(base)s/web
""")
assert cp.sections() == ["web"]
assert cp.getint("web", "port") == 8443
assert cp.getfloat("web", "ratio") == 0.75
assert cp.getboolean("web", "enabled") is True
assert cp.getboolean("web", "debug") is False
assert cp.get("web", "root") == "/srv/web"
buf = StringIO()
cp.write(buf)
assert "[web]" in buf.getvalue()
no_sec = False
try:
    cp.options("missing")
except configparser.NoSectionError:
    no_sec = True
assert no_sec

"ok"
`);
      expect(res.exitCode, res.error ?? res.stderr).toBe(0);
      expect(res.value).toBe('ok');
    }
  );

  it(
    'tests difflib, textwrap, shlex, pprint, and string.Template edge cases',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const res = await cell.execPy(`
import difflib, textwrap, shlex, pprint, string

# 1. difflib: SequenceMatcher, unified_diff, context_diff, ndiff/restore, get_close_matches
sm = difflib.SequenceMatcher(None, "abcd", "bcde")
assert sm.find_longest_match(0, 4, 0, 4) == (1, 0, 3)
assert sm.ratio() == 0.75
blocks = sm.get_matching_blocks()
assert blocks[-1] == (4, 4, 0)
a_lines = ["one\\n", "two\\n", "three\\n"]
b_lines = ["one\\n", "TWO\\n", "three\\n", "four\\n"]
ud = list(difflib.unified_diff(a_lines, b_lines, fromfile="a.txt", tofile="b.txt"))
assert any(line.startswith("--- a.txt") for line in ud)
assert any(line == "-two\\n" for line in ud)
assert any(line == "+TWO\\n" for line in ud)
assert any(line == "+four\\n" for line in ud)
nd = list(difflib.ndiff(["a\\n", "b\\n"], ["a\\n", "c\\n"]))
assert list(difflib.restore(nd, 1)) == ["a\\n", "b\\n"]
assert list(difflib.restore(nd, 2)) == ["a\\n", "c\\n"]
matches = difflib.get_close_matches("appel", ["ape", "apple", "peach", "puppy"])
assert matches[0] == "apple"

# 2. textwrap: dedent with blank/whitespace lines, indent with predicate, wrap/fill/shorten
indented = "    line1\\n      \\n      line2\\n    line3\\n"
assert textwrap.dedent(indented) == "line1\\n\\n  line2\\nline3\\n"
assert textwrap.indent("a\\n\\nb\\n", "> ") == "> a\\n\\n> b\\n"
assert textwrap.indent("a\\n\\nb\\n", "> ", lambda _: True) == "> a\\n> \\n> b\\n"
wrapped = textwrap.wrap("alpha beta gamma delta", width=11, initial_indent="- ", subsequent_indent="  ")
assert wrapped[0].startswith("- ")
assert all(len(l) <= 11 for l in wrapped)
assert textwrap.wrap("superlongword", width=5, break_long_words=False) == ["superlongword"]
assert textwrap.shorten("hello   world   again", width=15, placeholder="...") == "hello world..."

# 3. shlex: POSIX quoting, escapes, comments, unclosed quote error, quote & join round-trip
assert shlex.split("cmd 'a b' \\"c\\\\\\"d\\" e\\\\ f") == ["cmd", "a b", 'c"d', "e f"]
assert shlex.split("a b # comment here\\nc", comments=True) == ["a", "b", "c"]
assert shlex.quote("") == "''"
assert shlex.quote("safe_123/path.txt") == "safe_123/path.txt"
argv_rt = ["echo", "it's a test", "$HOME", "a b", ""]
assert shlex.split(shlex.join(argv_rt)) == argv_rt
unclosed = False
try:
    shlex.split("echo 'unterminated")
except ValueError:
    unclosed = True
assert unclosed

# 4. pprint: nested formatting with sort_dicts and width
pf = pprint.pformat({"b": [1, 2, 3], "a": {"z": 9, "y": 8}}, width=25, sort_dicts=True)
assert pf.index("'a'") < pf.index("'b'")

# 5. string: constants, Template substitute / safe_substitute / $$ escape, capwords
assert "a" in string.ascii_lowercase and "9" in string.digits
tpl = string.Template("Hello $name, cost=$$$amount, opt=\${missing}")
assert tpl.safe_substitute(name="Nanocell", amount=5) == "Hello Nanocell, cost=$5, opt=\${missing}"
missing_key = False
try:
    tpl.substitute(name="Nanocell", amount=5)
except KeyError:
    missing_key = True
assert missing_key
assert string.capwords("  foo   bar\\tbaz ") == "Foo Bar Baz"

"ok"
`);
      expect(res.exitCode, res.error ?? res.stderr).toBe(0);
      expect(res.value).toBe('ok');
    }
  );

  it(
    'tests heapq, io (StringIO/BytesIO), operator, uuid, dateutil.parser, and urllib.parse edge cases',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const res = await cell.execPy(`
import heapq, io, operator, uuid
import dateutil.parser as dp
import urllib.parse as up

# 1. heapq: heapify, push/pop, replace, pushpop, nlargest/nsmallest with key, merge, empty IndexError
h = [5, 1, 9, 3, 7]
heapq.heapify(h)
assert heapq.heappop(h) == 1
heapq.heappush(h, 0)
assert heapq.heapreplace(h, 4) == 0
assert heapq.heappushpop(h, 2) == 2
assert heapq.nlargest(2, ["a", "bbb", "cc"], key=len) == ["bbb", "cc"]
assert heapq.nsmallest(2, ["a", "bbb", "cc"], key=len) == ["a", "cc"]
assert list(heapq.merge([1, 4, 7], [2, 3, 8], [0, 9])) == [0, 1, 2, 3, 4, 7, 8, 9]
empty_err = False
try:
    heapq.heappop([])
except IndexError:
    empty_err = True
assert empty_err

# 2. io: StringIO & BytesIO read/readline/seek/tell/truncate/context manager/closed error
with io.StringIO("line1\\nline2\\nline3") as sio:
    assert sio.readline() == "line1\\n"
    assert sio.tell() == 6
    assert sio.read(5) == "line2"
    sio.seek(0)
    sio.truncate(5)
    assert sio.getvalue() == "line1"
closed_err = False
try:
    sio.getvalue()
except ValueError:
    closed_err = True
assert closed_err

bio = io.BytesIO(b"\\x00\\x01\\x02\\x03")
assert bio.read(2) == b"\\x00\\x01"
bio.write(b"\\xff\\xfe")
assert bio.getvalue() == b"\\x00\\x01\\xff\\xfe"
bio.close()

# 3. operator: itemgetter, attrgetter, methodcaller, arithmetic/comparison/truth/contains
rows = [{"k": 3, "v": "c"}, {"k": 1, "v": "a"}, {"k": 2, "v": "b"}]
rows.sort(key=operator.itemgetter("k"))
assert [r["v"] for r in rows] == ["a", "b", "c"]
assert operator.itemgetter(0, 2)(["x", "y", "z"]) == ("x", "z")
class Box:
    def __init__(self, label, n):
        self.label = label
        self.n = n
    def scale(self, factor):
        return f"{self.label}:{self.n * factor}"
box = Box("ok", 7)
assert operator.attrgetter("label", "n")(box) == ("ok", 7)
assert operator.methodcaller("scale", 6)(box) == "ok:42"
assert operator.add(10, 5) == 15
assert operator.contains([1, 2, 3], 2) is True

# 4. uuid: uuid4 uniqueness, version, UUID parsing & invalid error
u1 = uuid.uuid4()
u2 = uuid.uuid4()
assert str(u1) != str(u2)
assert u1.version == 4
u_parsed = uuid.UUID(u1.hex)
assert u_parsed == u1
assert u_parsed.urn == "urn:uuid:" + str(u1)
bad_uuid = False
try:
    uuid.UUID("not-a-uuid")
except ValueError:
    bad_uuid = True
assert bad_uuid

# 5. dateutil.parser: isoparse, Z/offsets, month names, dayfirst, AM/PM, ParserError
dt1 = dp.isoparse("2026-06-15T14:30:45.123456Z")
assert (dt1.year, dt1.month, dt1.day, dt1.hour, dt1.minute, dt1.second, dt1.microsecond) == (2026, 6, 15, 14, 30, 45, 123456)
dt2 = dp.parse("15 Jun 2026 2:30 PM +08:00")
assert (dt2.year, dt2.month, dt2.day, dt2.hour, dt2.minute) == (2026, 6, 15, 14, 30)
dt3 = dp.parse("04/05/2026", dayfirst=True)
assert (dt3.month, dt3.day) == (5, 4)
bad_dt = False
try:
    dp.parse("totally-not-a-date")
except dp.ParserError:
    bad_dt = True
assert bad_dt

# 6. urllib.parse: urlparse/urlunparse, urljoin, urlencode/parse_qs, quote/unquote unicode (backed by bytearray!)
parsed = up.urlparse("https://example.com:8443/a/b?k=1&k=2#frag")
assert (parsed.scheme, parsed.hostname, parsed.port, parsed.path, parsed.fragment) == ("https", "example.com", 8443, "/a/b", "frag")
assert up.urlunparse(parsed) == "https://example.com:8443/a/b?k=1&k=2#frag"
assert up.urljoin("https://example.com/dir/page.html", "../other?x=1") == "https://example.com/other?x=1"
assert up.parse_qs("a=1&a=2&b=hello+world") == {"a": ["1", "2"], "b": ["hello world"]}
assert up.urlencode([("q", "a b"), ("t", "1")], doseq=True) == "q=a+b&t=1"
assert up.unquote(up.quote("你好/世界 100%")) == "你好/世界 100%"

# 7. Builtin bytearray polyfill: constructors, mutation, slicing, bytes() interop, methods & validation
ba = bytearray(b"hello")
assert isinstance(ba, bytearray)
assert ba.__len__() == 5 and len(bytes(ba)) == 5
assert ba == b"hello"
assert ba[0] == 104 and ba[-1] == 111
ba[0] = 72
ba.append(33)
ba.extend(b" world")
assert bytes(ba) == b"Hello! world"
assert ba.decode("utf-8") == "Hello! world"
assert ba[0:5] == bytearray(b"Hello")
ba[5:6] = b","
assert ba.decode() == "Hello, world"
assert ba.startswith(b"Hello") and ba.endswith(b"world")
assert ba.find(b"world") == 7
assert ba.replace(b"world", b"Monty") == b"Hello, Monty"
assert ba.split(b", ") == [bytearray(b"Hello"), bytearray(b"world")]
assert bytearray(3) == b"\\x00\\x00\\x00"
assert bytearray("你好", "utf-8").decode("utf-8") == "你好"
assert bytearray.fromhex("dead beef").hex() == "deadbeef"
assert bytearray([65, 66]) + b"C" == b"ABC"
assert b"0" + bytearray(b"12") == b"012"
ba_oob = False
try:
    ba.append(256)
except ValueError:
    ba_oob = True
assert ba_oob
ba_str_no_enc = False
try:
    bytearray("oops")
except TypeError:
    ba_str_no_enc = True
assert ba_str_no_enc

"ok"
`);
      expect(res.exitCode, res.error ?? res.stderr).toBe(0);
      expect(res.value).toBe('ok');
    }
  );

  it(
    'tests requests, urllib3, and urllib.request against a local HTTP server (redirects, auth, sessions, and allowNetwork: false)',
    { timeout: 60_000 },
    async () => {
      const server = http.createServer((req, res) => {
        if (req.url === '/redirect') {
          res.writeHead(302, { Location: '/final' }).end();
          return;
        }
        if (req.url === '/final') {
          res.writeHead(200, { 'Content-Type': 'application/json' }).end(
            JSON.stringify({ arrived: true })
          );
          return;
        }
        if (req.url === '/set-cookie') {
          res.writeHead(200, { 'Set-Cookie': 'sid=abc123; Path=/' }).end('cookie-set');
          return;
        }
        if (req.url === '/check-cookie') {
          res.writeHead(200, { 'Content-Type': 'application/json' }).end(
            JSON.stringify({ cookie: req.headers.cookie ?? '', auth: req.headers.authorization ?? '' })
          );
          return;
        }
        if (req.url === '/not-found') {
          res.writeHead(404).end('missing');
          return;
        }
        if (req.method === 'POST') {
          let body = '';
          req.on('data', (c) => (body += c));
          req.on('end', () => {
            res.writeHead(200, { 'Content-Type': 'application/json' }).end(
              JSON.stringify({ method: req.method, url: req.url, body, xTest: req.headers['x-test'] ?? '' })
            );
          });
          return;
        }
        res.writeHead(200, { 'Content-Type': 'text/plain' }).end(`OK:${req.url}`);
      });

      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const port = (server.address() as { port: number }).port;
      const base = `http://127.0.0.1:${port}`;

      try {
        await using cell = createNanocell({ os: false });

        const pyHttp = await cell.execPy(`
import json, requests, urllib3
import urllib.request

base = ${JSON.stringify(base)}

# 1. requests: POST JSON + query params + headers + redirect + 404 raise_for_status + Session cookies & auth
r_post = requests.post(base + "/echo", params={"q": "1"}, json={"hello": "world"}, headers={"X-Test": "yes"})
assert r_post.status_code == 200
post_data = r_post.json()
assert post_data["method"] == "POST"
assert "q=1" in post_data["url"]
assert post_data["xTest"] == "yes"
assert json.loads(post_data["body"]) == {"hello": "world"}

r_redir = requests.get(base + "/redirect")
assert r_redir.status_code == 200
assert r_redir.json() == {"arrived": True}

r_404 = requests.get(base + "/not-found")
assert r_404.status_code == 404
raised_http = False
try:
    r_404.raise_for_status()
except requests.HTTPError:
    raised_http = True
assert raised_http

sess = requests.Session()
sess.get(base + "/set-cookie")
r_ck = sess.get(base + "/check-cookie", auth=("alice", "secret"))
ck_data = r_ck.json()
assert "sid=abc123" in ck_data["cookie"]
assert ck_data["auth"].startswith("Basic ")

# 2. urllib3 PoolManager
pm = urllib3.PoolManager()
u3 = pm.request("GET", base + "/u3?x=2")
assert u3.status == 200
assert u3.data.decode("utf-8") == "OK:/u3?x=2"

# 3. urllib.request
with urllib.request.urlopen(base + "/ur") as resp:
    assert resp.status == 200
    assert resp.read().decode("utf-8") == "OK:/ur"

"ok"
`,
          { networkPolicy: { blockPrivateNetworks: false } }
        );
        expect(pyHttp.exitCode, pyHttp.error ?? pyHttp.stderr).toBe(0);
        expect(pyHttp.value).toBe('ok');

        // 4. allowNetwork: false blocks outbound HTTP cleanly in both execPy and Bash python3
        const blockedPy = await cell.execPy(`import requests\nrequests.get(${JSON.stringify(base + '/blocked')})`, {
          allowNetwork: false,
        });
        expect(blockedPy.exitCode).toBe(1);

        const blockedBashPy = await cell.exec(
          `python3 -c 'import requests; requests.get(${JSON.stringify(base + '/blocked')})'`,
          { runtime: 'bash', allowNetwork: false }
        );
        expect(blockedBashPy.exitCode).not.toBe(0);
      } finally {
        server.close();
      }
    }
  );

  it(
    'tests zoneinfo (bundled IANA tzdb + DST + session timezone), enum, argparse (incl. Bash python3 CLI), logging, tempfile, email, and http.client',
    { timeout: 60_000 },
    async () => {
      const server = http.createServer((req, res) => {
        if (req.url === '/redir') {
          res.writeHead(302, { Location: '/target' }).end();
          return;
        }
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          res.writeHead(200, { 'Content-Type': 'application/json', 'X-Reply': 'ok' }).end(
            JSON.stringify({ method: req.method, url: req.url, body, custom: req.headers['x-custom'] ?? '' })
          );
        });
      });

      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const port = (server.address() as { port: number }).port;

      try {
        await using cell = createNanocell({ os: false, timezone: 'Asia/Tokyo' });

        // 1. zoneinfo + session timezone + enum + logging + tempfile + email + http.client
        const pyRes = await cell.execPy(`
import argparse
import email
import email.header
import email.message
import email.mime.multipart
import email.mime.text
import email.policy
import email.utils
import http
import http.client
import io
import json
import logging
import logging.handlers
import os
import tempfile
import time
from datetime import datetime, timedelta
from enum import Enum, IntEnum, IntFlag, StrEnum, auto, unique
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

# zoneinfo + session timezone (Asia/Tokyo)
assert time.tzname[0] == "JST"
ny = ZoneInfo("America/New_York")
sh = ZoneInfo("Asia/Shanghai")
assert ny is ZoneInfo("America/New_York")
assert "Asia/Shanghai" in available_timezones()
winter = datetime(2026, 1, 15, 12, 0, tzinfo=ny)
summer = datetime(2026, 7, 15, 12, 0, tzinfo=ny)
assert winter.isoformat() == "2026-01-15T12:00:00-05:00" and winter.tzname() == "EST"
assert summer.isoformat() == "2026-07-15T12:00:00-04:00" and summer.tzname() == "EDT"
assert summer.astimezone(sh).isoformat() == "2026-07-16T00:00:00+08:00"
assert ny.dst(datetime(2026, 7, 15, 12, 0)) == timedelta(hours=1)
assert ny.dst(datetime(2026, 1, 15, 12, 0)) == timedelta(0)
assert datetime.now(sh).utcoffset() == timedelta(hours=8)

# enum
@unique
class Role(StrEnum):
    ADMIN = auto()
    GUEST = auto()

class Perm(IntFlag):
    READ = 4
    WRITE = 2
    EXEC = 1

assert Role.ADMIN == "admin" and Role["GUEST"] is Role.GUEST
assert isinstance(Role.ADMIN, Role) and issubclass(Role, StrEnum)
assert list(Perm.READ | Perm.EXEC) == [Perm.READ, Perm.EXEC]

# logging (StreamHandler + FileHandler + RotatingFileHandler)
buf = io.StringIO()
lg = logging.getLogger("nanocell.test")
lg.setLevel(logging.DEBUG)
lg.propagate = False
h = logging.StreamHandler(buf)
h.setFormatter(logging.Formatter("%(levelname)s|%(name)s|%(message)s"))
lg.addHandler(h)
fh = logging.FileHandler("/work/app.log", mode="w")
fh.setFormatter(logging.Formatter("%(levelname)s:%(message)s"))
lg.addHandler(fh)
lg.info("started %d", 1)
fh.close()
assert buf.getvalue() == "INFO|nanocell.test|started 1\\n"
assert open("/work/app.log").read() == "INFO:started 1\\n"

# tempfile
with tempfile.NamedTemporaryFile(mode="w+", suffix=".json", delete=True) as tf:
    tf_name = tf.name
    tf.write('{"ok": true}')
    tf.seek(0)
    assert json.loads(tf.read()) == {"ok": True}
    assert os.path.exists(tf_name)
assert not os.path.exists(tf_name)

with tempfile.TemporaryDirectory() as td:
    p = os.path.join(td, "note.txt")
    open(p, "w").write("hi")
    assert os.path.isfile(p)
assert not os.path.exists(td)

# email
m = email.message.EmailMessage()
m["From"] = email.utils.formataddr(("Alice", "alice@example.com"))
m["To"] = "bob@example.com"
m["Subject"] = email.header.Header("通知 Alert", "utf-8").encode()
m.set_content("plain body")
m.add_alternative("<p>html body</p>", subtype="html")
m.add_attachment(b"PDFDATA", maintype="application", subtype="pdf", filename="doc.pdf")
parsed = email.message_from_string(m.as_string(), policy=email.policy.default)
assert str(email.header.make_header(email.header.decode_header(parsed["Subject"]))) == "通知 Alert"
assert parsed.get_body(preferencelist=("html",)).get_content().strip() == "<p>html body</p>"
atts = list(parsed.iter_attachments())
assert len(atts) == 1 and atts[0].get_filename() == "doc.pdf" and atts[0].get_payload(decode=True) == b"PDFDATA"

# http & http.client
assert http.HTTPStatus.CREATED == 201 and http.HTTPStatus.CREATED.phrase == "Created"
conn = http.client.HTTPConnection("127.0.0.1", ${port})
conn.request("POST", "/api/items", body=b'{"x":7}', headers={"X-Custom": "nanocell"})
resp = conn.getresponse()
assert resp.status == 200 and resp.getheader("X-Reply") == "ok"
payload = json.loads(resp.read().decode("utf-8"))
assert payload["method"] == "POST" and payload["custom"] == "nanocell" and json.loads(payload["body"]) == {"x": 7}

conn.request("GET", "/redir")
redir = conn.getresponse()
assert redir.status == 302 and redir.getheader("Location") == "/target"
conn.close()

"ok"
`,
          { networkPolicy: { blockPrivateNetworks: false } }
        );
        expect(pyRes.exitCode, pyRes.error ?? pyRes.stderr).toBe(0);
        expect(pyRes.value).toBe('ok');

        // 2. Bash `python3 cli.py ...` with argparse reading real argv + --help exit 0 + error exit 2
        await cell.seedFiles({
          '/work/cli.py': `import argparse, json
p = argparse.ArgumentParser(prog="cli")
p.add_argument("-v", "--verbose", action="count", default=0)
p.add_argument("--name", required=True)
p.add_argument("items", nargs="+")
args = p.parse_args()
print(json.dumps({"v": args.verbose, "name": args.name, "items": args.items}))
`,
        });

        const cliOk = await cell.exec('python3 /work/cli.py -vv --name alice one two', {
          runtime: 'bash',
        });
        expect(cliOk.exitCode, cliOk.stderr).toBe(0);
        expect(JSON.parse(cliOk.stdout.trim())).toEqual({
          v: 2,
          name: 'alice',
          items: ['one', 'two'],
        });

        const cliHelp = await cell.exec('python3 /work/cli.py --help', { runtime: 'bash' });
        expect(cliHelp.exitCode, cliHelp.stderr).toBe(0);
        expect(cliHelp.stdout).toContain('usage: cli');
        expect(cliHelp.stdout).toContain('--name');

        const cliErr = await cell.exec('python3 /work/cli.py one', { runtime: 'bash' });
        expect(cliErr.exitCode).toBe(2);
        expect(cliErr.stderr).toContain('--name');

        // 3. http.client respects allowNetwork: false
        const blockedHttpClient = await cell.execPy(
          `import http.client\nc = http.client.HTTPConnection("127.0.0.1", ${port})\nc.request("GET", "/")\nc.getresponse()`,
          { allowNetwork: false }
        );
        expect(blockedHttpClient.exitCode).toBe(1);

        // 4. Sandboxed subprocess (execPy -> WASI Bash/tools/nested python3 & Bash python3 -> subprocess)
        const subRes = await cell.execPy(`
import os, subprocess

os.makedirs("/work/sub", exist_ok=True)
r = subprocess.run(
    ["sh", "-c", "printf '%s|%s' \\"$PWD\\" \\"$TAG\\""],
    cwd="/work/sub",
    env={"TAG": "v3"},
    capture_output=True,
    text=True,
    check=True,
)
assert r.stdout == "/work/sub|v3"

# shell=True + input + stderr=STDOUT
r2 = subprocess.run(
    "tr a-z A-Z; echo warn >&2",
    input="hello\\n",
    shell=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
)
assert "HELLO" in r2.stdout and "warn" in r2.stdout

# Popen + binary communicate
with subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
    out, _ = p.communicate(b"\\x00abc\\xff")
    assert p.returncode == 0 and out == b"\\x00abc\\xff"

# Nested python3 shares VFS
r3 = subprocess.check_output(
    ["python3", "-c", "open('/work/sub_child.txt','w').write('yes'); print('ok')"],
    text=True,
)
assert r3.strip() == "ok" and open("/work/sub_child.txt").read() == "yes"

# Missing command -> FileNotFoundError
missing = False
try:
    subprocess.run(["no_such_sandbox_cmd_999"])
except FileNotFoundError:
    missing = True
assert missing

# Timeout -> TimeoutExpired
timed = False
try:
    subprocess.run(["sleep", "5"], timeout=0.1)
except subprocess.TimeoutExpired:
    timed = True
assert timed

"ok"
`);
        expect(subRes.exitCode, subRes.error ?? subRes.stderr).toBe(0);
        expect(subRes.value).toBe('ok');

        // 5. Bash python3 -> subprocess works too!
        const bashSub = await cell.exec(
          `python3 -c 'import subprocess; print(subprocess.check_output(["echo", "from-bash-py"], text=True).strip())'`,
          { runtime: 'bash' }
        );
        expect(bashSub.exitCode, bashSub.stderr).toBe(0);
        expect(bashSub.stdout.trim()).toBe('from-bash-py');

        // 6. Edge-case parity checks across optimized stdlib modules
        const optRes = await cell.execPy(`
import argparse, email, email.header, email.message, email.policy, http.client, io, logging, os, subprocess, tempfile
from datetime import datetime as DT
from enum import Enum
from zoneinfo import ZoneInfo

# Aliased datetime + ZoneInfo
assert DT(2026, 7, 1, 12, 0, tzinfo=ZoneInfo("America/New_York")).isoformat() == "2026-07-01T12:00:00-04:00"

# Enum bool/int separation
class M(Enum):
    A = 1
    B = True
assert M(1) is M.A and M(True) is M.B

# argparse greedy nargs='+' before required positional + str default conversion
p = argparse.ArgumentParser(prog="cp")
p.add_argument("--port", type=int, default="9000")
p.add_argument("srcs", nargs="+")
p.add_argument("dst")
ns = p.parse_args(["a", "b", "out"])
assert ns.port == 9000 and ns.srcs == ["a", "b"] and ns.dst == "out"

# logging.exception does not append literal "True"
lb = io.StringIO()
lg = logging.getLogger("e2e.opt")
lg.setLevel(logging.DEBUG)
lg.propagate = False
lh = logging.StreamHandler(lb)
lh.setFormatter(logging.Formatter("%(levelname)s:%(message)s"))
lg.addHandler(lh)
lg.exception("oops")
assert lb.getvalue() == "ERROR:oops\\n"

# email multipart/mixed wrapping multipart/alternative + iso-8859-1 header
em = email.message.EmailMessage()
em.set_content("plain")
em.add_alternative("<b>html</b>", subtype="html")
em.add_attachment(b"DATA", maintype="application", subtype="octet-stream", filename="x.bin")
assert em.get_content_type() == "multipart/mixed"
assert list(em.iter_parts())[0].get_content_type() == "multipart/alternative"
assert str(email.header.make_header(email.header.decode_header("=?iso-8859-1?Q?caf=E9?="))) == "café"

# http.client native open() file handle upload
open("/work/up.txt", "wb").write(b"upload-bytes")
c = http.client.HTTPConnection("127.0.0.1", ${port})
with open("/work/up.txt", "rb") as uf:
    c.request("POST", "/up", body=uf)
r = c.getresponse()
assert r.status == 200 and '"body":"upload-bytes"' in r.read().decode("utf-8").replace(" ", "")
c.close()

# subprocess Popen pipe streaming + native open() stdin
ps = subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
ps.stdin.write("piped-ok")
ps.stdin.close()
assert ps.stdout.read() == "piped-ok" and ps.wait() == 0

with open("/work/up.txt", "rb") as inf:
    rfh = subprocess.run(["cat"], stdin=inf, capture_output=True, check=True)
assert rfh.stdout == b"upload-bytes"

"ok"
`,
          { networkPolicy: { blockPrivateNetworks: false } }
        );
        expect(optRes.exitCode, optRes.error ?? optRes.stderr).toBe(0);
        expect(optRes.value).toBe('ok');
      } finally {
        server.close();
      }
    }
  );
});
