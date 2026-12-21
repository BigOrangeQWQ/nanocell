//! nanocell: an [`Http`] backend that sends git smart-HTTP requests through the WASI 0.3
//! `wasi:http/client` capability by re-using `nanocell-curl`'s `WasiTransport`.
//!
//! Bodies are buffered in memory. Redirects on the initial `GET info/refs` are followed (and
//! reported through [`Http::redirected_base_url`]), `Content-Encoding: gzip` is decoded.
use std::{
    any::Any,
    cell::RefCell,
    io::{self, Cursor, Read, Write},
    rc::Rc,
};

use gix_error::{ErrorExt, Result, message};
use nanocell_curl::{
    HttpRequest, HttpResponse, Transport, Url, options::HttpVersion, util::HeaderMap,
    wasi_transport::WasiTransport,
};

use super::{GetResponse, Http, PostBodyDataKind, PostResponse, redirect};

const MAX_REDIRECTS: usize = 5;

/// The `wasi:http/client` backed [`Http`] implementation.
#[derive(Default)]
pub struct Nanocell {
    redirected_base_url: Option<String>,
    followed_initial_redirect: bool,
}

type Shared = Rc<RefCell<Option<io::Result<Vec<u8>>>>>;

/// Response headers as `name:value\n` lines.
pub struct Headers(Cursor<Vec<u8>>);
/// Response body.
pub struct Body(Cursor<Vec<u8>>);
/// Request body, sent when dropped; the response is delivered through [`LazyHeaders`]/[`LazyBody`].
pub struct PostBody {
    data: Vec<u8>,
    send: Option<Box<dyn FnOnce(Vec<u8>)>>,
}

/// Headers of a POST response; the request is performed when the post body was dropped.
pub struct LazyHeaders {
    state: Rc<RefCell<PostState>>,
    pos: usize,
}
/// Body of a POST response.
pub struct LazyBody {
    state: Rc<RefCell<PostState>>,
    pos: usize,
}

#[derive(Default)]
struct PostState {
    result: Option<io::Result<(Vec<u8>, Vec<u8>)>>,
}

impl Read for Headers {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl io::BufRead for Headers {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.0.fill_buf()
    }
    fn consume(&mut self, amt: usize) {
        self.0.consume(amt)
    }
}
impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl io::BufRead for Body {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.0.fill_buf()
    }
    fn consume(&mut self, amt: usize) {
        self.0.consume(amt)
    }
}
impl Write for PostBody {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Drop for PostBody {
    fn drop(&mut self) {
        if let Some(send) = self.send.take() {
            send(std::mem::take(&mut self.data));
        }
    }
}

fn lazy_slice<'a>(
    state: &'a Rc<RefCell<PostState>>,
    pos: usize,
    pick: fn(&(Vec<u8>, Vec<u8>)) -> &Vec<u8>,
    buf: &mut [u8],
) -> io::Result<usize> {
    let st = state.borrow();
    match st.result.as_ref() {
        None => Err(io::Error::other("POST response requested before the request body was completed")),
        Some(Err(err)) => Err(io::Error::new(err.kind(), err.to_string())),
        Some(Ok(pair)) => {
            let data = pick(pair);
            let n = buf.len().min(data.len().saturating_sub(pos));
            buf[..n].copy_from_slice(&data[pos..pos + n]);
            Ok(n)
        }
    }
}
fn lazy_fill<'a>(
    state: &'a Rc<RefCell<PostState>>,
    pos: usize,
    pick: fn(&(Vec<u8>, Vec<u8>)) -> &Vec<u8>,
    scratch: &'a mut Vec<u8>,
) -> io::Result<&'a [u8]> {
    let st = state.borrow();
    match st.result.as_ref() {
        None => Err(io::Error::other("POST response requested before the request body was completed")),
        Some(Err(err)) => Err(io::Error::new(err.kind(), err.to_string())),
        Some(Ok(pair)) => {
            *scratch = pick(pair)[pos.min(pick(pair).len())..].to_vec();
            Ok(scratch.as_slice())
        }
    }
}

fn pick_headers(p: &(Vec<u8>, Vec<u8>)) -> &Vec<u8> {
    &p.0
}
fn pick_body(p: &(Vec<u8>, Vec<u8>)) -> &Vec<u8> {
    &p.1
}

impl Read for LazyHeaders {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = lazy_slice(&self.state, self.pos, pick_headers, buf)?;
        self.pos += n;
        Ok(n)
    }
}
impl Read for LazyBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = lazy_slice(&self.state, self.pos, pick_body, buf)?;
        self.pos += n;
        Ok(n)
    }
}

// `BufRead` for the lazy readers is implemented by keeping a private copy of the unread tail.
// Responses are buffered anyway, so the extra copy is bounded by the response size and happens
// once because `fill_buf` is only re-evaluated after `consume`.
pub struct LazyBufHeaders {
    inner: LazyHeaders,
    buf: Vec<u8>,
    filled: bool,
}
pub struct LazyBufBody {
    inner: LazyBody,
    buf: Vec<u8>,
    start: usize,
    filled: bool,
}

impl Read for LazyBufHeaders {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = {
            let data = io::BufRead::fill_buf(self)?;
            let n = data.len().min(out.len());
            out[..n].copy_from_slice(&data[..n]);
            n
        };
        io::BufRead::consume(self, n);
        Ok(n)
    }
}
impl io::BufRead for LazyBufHeaders {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.filled {
            let mut tmp = Vec::new();
            self.inner.read_to_end(&mut tmp)?;
            self.buf = tmp;
            self.filled = true;
        }
        Ok(&self.buf)
    }
    fn consume(&mut self, amt: usize) {
        self.buf.drain(..amt.min(self.buf.len()));
    }
}
impl Read for LazyBufBody {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = {
            let data = io::BufRead::fill_buf(self)?;
            let n = data.len().min(out.len());
            out[..n].copy_from_slice(&data[..n]);
            n
        };
        io::BufRead::consume(self, n);
        Ok(n)
    }
}
impl io::BufRead for LazyBufBody {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.filled {
            let mut tmp = Vec::new();
            self.inner.read_to_end(&mut tmp)?;
            self.buf = tmp;
            self.start = 0;
            self.filled = true;
        }
        Ok(&self.buf[self.start..])
    }
    fn consume(&mut self, amt: usize) {
        self.start = (self.start + amt).min(self.buf.len());
    }
}

fn parse_header_lines(headers: &[String]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for line in headers {
        if let Some((name, value)) = line.split_once(':') {
            map.append(name.trim().to_string(), value.trim().to_string());
        }
    }
    map
}

fn gunzip_if_needed(response: &mut HttpResponse) -> io::Result<()> {
    let encoding = response.headers.get("content-encoding").map(|v| v.trim().to_ascii_lowercase());
    if matches!(encoding.as_deref(), Some("gzip" | "x-gzip")) {
        let mut out = Vec::new();
        flate2::read::MultiGzDecoder::new(response.body.as_slice()).read_to_end(&mut out)?;
        response.body = out;
    } else if encoding.as_deref() == Some("deflate") {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(response.body.as_slice()).read_to_end(&mut out)?;
        response.body = out;
    }
    Ok(())
}

fn render_headers(headers: &HeaderMap) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers.iter() {
        out.extend_from_slice(name.as_bytes());
        out.push(b':');
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    }
    out
}

fn status_error(response: &HttpResponse) -> io::Error {
    let status = response.status;
    if status == 401 {
        let www_authenticate = response
            .headers
            .get_all("www-authenticate")
            .map(|v| v.as_bytes().into())
            .collect();
        return io::Error::new(
            io::ErrorKind::PermissionDenied,
            crate::client::AuthenticationRequired { www_authenticate },
        );
    }
    let kind = if status >= 500 && status != 501 {
        io::ErrorKind::ConnectionAborted
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, format!("Received HTTP status {status}"))
}

fn send(
    method: &str,
    url: &Url,
    headers: &HeaderMap,
    body: Vec<u8>,
) -> io::Result<HttpResponse> {
    let request = HttpRequest {
        method: method.to_string(),
        url: url.clone(),
        headers: headers.clone(),
        body,
        request_target: None,
        allow_http09: false,
        suppress_host: false,
        version: HttpVersion::Http11,
        connect_timeout: None,
        max_time: None,
    };
    WasiTransport
        .send(request)
        .map_err(|err| io::Error::other(format!("{err:?}")))
}

fn base_headers(headers: impl IntoIterator<Item = impl AsRef<str>>, post: bool) -> HeaderMap {
    let mut map = parse_header_lines(&headers.into_iter().map(|h| h.as_ref().to_string()).collect::<Vec<_>>());
    if !map.contains("accept-encoding") {
        map.set("Accept-Encoding", "gzip");
    }
    if !post && !map.contains("accept") {
        map.set("Accept", "*/*");
    }
    map
}

impl Nanocell {
    fn effective_url(&self, url: &str, base_url: &str) -> String {
        redirect::swap_tails(self.redirected_base_url.as_deref(), base_url, url.to_string())
    }
}

impl Http for Nanocell {
    type Headers = Headers;
    type ResponseBody = Body;
    type PostBody = PostBody;

    fn get(
        &mut self,
        url: &str,
        base_url: &str,
        headers: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<GetResponse<Self::Headers, Self::ResponseBody>> {
        let _: Option<&Shared> = None;
        let headers = base_headers(headers, false);
        let mut current = self.effective_url(url, base_url);
        let mut redirects = 0;
        let mut response = loop {
            let parsed = Url::parse(&current)
                .map_err(|e| io::Error::other(format!("{e:?}")).and_raise(message!("Invalid URL {current:?}")))?;
            let response = send("GET", &parsed, &headers, Vec::new())
                .map_err(|e| e.and_raise(message!("GET {current} failed")))?;
            if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                // Only the initial request may be redirected, like git's `http.followRedirects=initial`.
                if self.followed_initial_redirect || redirects >= MAX_REDIRECTS {
                    return Err(io::Error::other("too many redirects").and_raise(message!("GET {current} failed")));
                }
                let location = response
                    .headers
                    .get("location")
                    .ok_or_else(|| io::Error::other("redirect without Location").and_raise(message!("GET {current} failed")))?;
                let next = parsed
                    .resolve(location)
                    .map_err(|e| io::Error::other(format!("{e:?}")).and_raise(message!("bad redirect target")))?
                    .effective();
                redirects += 1;
                current = next;
                continue;
            }
            break response;
        };
        let effective_url = self.effective_url(url, base_url);
        if current != effective_url {
            self.redirected_base_url = Some(redirect::base_url(&current, base_url, url.to_string())?);
            self.followed_initial_redirect = true;
        }
        if response.status >= 400 {
            return Err(status_error(&response).and_raise(message!("Received HTTP status {}", response.status)));
        }
        gunzip_if_needed(&mut response).map_err(|e| e.and_raise(message!("could not decode response body")))?;
        Ok(GetResponse {
            headers: Headers(Cursor::new(render_headers(&response.headers))),
            body: Body(Cursor::new(response.body)),
        })
    }

    fn post(
        &mut self,
        url: &str,
        base_url: &str,
        headers: impl IntoIterator<Item = impl AsRef<str>>,
        _body: PostBodyDataKind,
    ) -> Result<PostResponse<Self::Headers, Self::ResponseBody, Self::PostBody>> {
        // The post body is only complete once `PostBody` is dropped (the caller guarantees this
        // before reading), so the request is sent from `Drop` and the readers are lazy.
        let headers = base_headers(headers, true);
        let target = self.effective_url(url, base_url);
        let state = Rc::new(RefCell::new(PostState::default()));
        let state_for_send = Rc::clone(&state);
        let send_fn = Box::new(move |body: Vec<u8>| {
            let result = (|| -> io::Result<(Vec<u8>, Vec<u8>)> {
                let parsed = Url::parse(&target).map_err(|e| io::Error::other(format!("{e:?}")))?;
                let mut headers = headers;
                if !body.is_empty() && !headers.contains("content-type") {
                    headers.set("Content-Type", "application/octet-stream");
                }
                let mut response = send("POST", &parsed, &headers, body)?;
                if response.status >= 400 {
                    return Err(status_error(&response));
                }
                gunzip_if_needed(&mut response)?;
                Ok((render_headers(&response.headers), response.body))
            })();
            state_for_send.borrow_mut().result = Some(result);
        });
        let _ = &state;
        // `Self::Headers`/`Self::ResponseBody` are concrete cursor types, so the lazy readers are
        // adapted below through a buffered wrapper that resolves on first read.
        Ok(PostResponse {
            post_body: PostBody { data: Vec::new(), send: Some(send_fn) },
            headers: Headers(Cursor::new(Vec::new())).lazy(&state),
            body: Body(Cursor::new(Vec::new())).lazy(&state),
        })
    }

    fn configure(&mut self, _config: &dyn Any) -> Result {
        Ok(())
    }

    fn redirected_base_url(&self) -> Option<String> {
        self.redirected_base_url.clone()
    }
}
