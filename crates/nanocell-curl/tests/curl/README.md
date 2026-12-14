# Vendored curl test data

`tests/curl/data/testN` contains test *data* files copied verbatim from the
official curl test suite. They are used by `tests/curl_suite.rs` to check the
nanocell `curl` binary against curl's own expectations.

## Source

- Upstream repository: <https://github.com/curl/curl>
- Commit: `b7510ab5051a901ee2797db102a230d8955ba19b`
- Path in upstream: `tests/data/testN`
- Test file format: `docs/tests/FILEFORMAT.md` in the same commit

Only `tests/data/testN` files were copied. No curl source code, no test
server, and no other part of the curl repository is vendored here. The files
were selected for plain-HTTP cases (plus a handful of deliberately skipped
cases, see below); they are byte-for-byte copies of the upstream data. The
curl license text is reproduced in `tests/curl/LICENSE`.

## License

curl and its test suite are licensed under the curl license:

> COPYRIGHT AND PERMISSION NOTICE
>
> Copyright (c) 1996 - 2024, Daniel Stenberg, <daniel@haxx.se>, and many
> contributors, see the THANKS file.
>
> All rights reserved.
>
> Permission to use, copy, modify, and distribute this software for any
> purpose with or without fee is hereby granted, provided that the above
> copyright notice and this permission notice appear in all copies.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF THIRD PARTY RIGHTS.
> IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
> DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
> OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
> USE OR OTHER DEALINGS IN THE SOFTWARE.
>
> Except as contained in this notice, the name of a copyright holder shall
> not be used in advertising or otherwise to promote the sale, use or other
> dealings in this Software without prior written authorization of the
> copyright holder.

## How the harness uses the data

`tests/curl_suite.rs` runs each vendored case as its own `#[test]`. The
harness in `tests/support/`:

- preprocesses the file like curl's `runtests.pl` (`%if`/`%else` conditionals,
  `%HOSTIP`, `%HTTPPORT`, `%TESTNUMBER`, `%VERSION`, `%LOGDIR`, `%PWD`,
  `%b64[...]b64%`, `%hex[...]hex%`, `%repeat[N x str]%`, `%SP`, `%CR`, ...);
- starts a per-test HTTP server on `127.0.0.1:0` and serves `<reply><dataN>`
  the way curl's `sws` does (reply part chosen from the last URL path segment,
  `swsclose`, `swsbounce`, empty replies, `Expect: 100-continue`);
- runs the built binary with curl's default harness arguments: `-q`,
  `--include`, and `--output $LOGDIR/curlN.out` when the test has no
  `<verify><stdout>` (all of them can be disabled by the test's
  `<command option="...">` attribute);
- redirects the client's stderr to `$LOGDIR/stderrN` before verification and
  checks `<verify><stderr>`, `<verify><errorcode>`, `<verify><protocol>`,
  `<verify><stdout>`, `<verify><file>`, `<verify><upload>`, plus curl's
  default received-data check against `<reply><datacheck>` or
  `<reply><data>`.

Comparison notes:

- Request headers are compared as an unordered set; header names are
  case-insensitive.
- `Content-Length: 0` is ignored when the expected request has no body.
- Expected `Transfer-Encoding: chunked` request bodies are de-chunked before
  the body comparison.
- When the expected bytes are LF-only (curl's test server sends bare LF
  unless the case asks for `crlf=`), CRLF from the client is compared as
  equivalent. Cases that explicitly expect CRLF stay exact.

## Selection

The suite is intentionally a curated subset, not the whole curl test corpus:
149 data files. 107 of them pass today; the remaining 42 are kept as skip
cases so the skip reasons (unsupported feature/option, unit-test tools, stdin
tests, URL globbing, strip verification, timing, server commands, ...) stay
visible in the summary. Cases that need HTTPS, proxies, multipart, HTTP/2,
netrc, digest/NTLM, config files or other unsupported functionality are
skipped by the harness (`<server>` is `http`, `<features>` are checked against
a fixed supported list, and every command-line option is validated).

To update the data, copy additional `tests/data/testN` files from the curl
commit above, add the number to `VENDORED` in `tests/curl_suite.rs`, and add a
`testNNNN => N` entry to the `vendored_cases!` list.
