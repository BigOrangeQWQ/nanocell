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
`);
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
});
