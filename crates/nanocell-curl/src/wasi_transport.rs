pub mod bindings {
    wit_bindgen::generate!({
        path: "wit",
        world: "curl",
        generate_all,
    });
}

use std::io::Write;

use bindings::wasi::http::client;
use bindings::wasi::http::types::{
    ErrorCode, Fields, Method, Request, RequestOptions, Response, Scheme,
};

use crate::error::{CurlError, Result};
use crate::transport::{HttpRequest, HttpResponse, Transport};
use crate::util::{has_crlf, status_reason, HeaderMap};

/// Hard cap for buffered (non-streaming) WASI responses when `--max-filesize` is unset,
/// matching `MAX_DECOMPRESSED_BODY_BYTES` so Wasm linear memory cannot grow unboundedly.
const MAX_BUFFERED_WASI_RESPONSE_BYTES: u64 = crate::util::MAX_DECOMPRESSED_BODY_BYTES;

/// WASI 0.3 `wasi:http/client` transport used by the `curl-wasi` component.
///
/// Requests leave the sandbox only through the host-provided `wasi:http`
/// capability; there is no direct socket access from the guest.
#[derive(Debug, Clone, Copy, Default)]
pub struct WasiTransport;

impl Transport for WasiTransport {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        let mut no_sink = |_: &HttpResponse| Ok(None);
        let (resp, _) = wit_bindgen::block_on(send_async(request, &mut no_sink))?;
        Ok(resp)
    }

    fn send_streaming(
        &self,
        request: HttpRequest,
        on_head: &mut dyn FnMut(&HttpResponse) -> Result<Option<Box<dyn Write>>>,
    ) -> Result<(HttpResponse, Option<u64>)> {
        wit_bindgen::block_on(send_async(request, on_head))
    }
}

async fn send_async(
    request: HttpRequest,
    on_head: &mut dyn FnMut(&HttpResponse) -> Result<Option<Box<dyn Write>>>,
) -> Result<(HttpResponse, Option<u64>)> {
    let headers = build_fields(&request)?;
    let options = build_options(&request)?;
    let (body, body_future) = if !request.body.is_empty() {
        let (writer, reader) = bindings::wit_stream::new::<u8>();
        (Some(reader), Some((writer, request.body.to_vec())))
    } else {
        (None, None)
    };

    let (trailer_writer, trailers) = bindings::wit_future::new(|| Ok(None));
    drop(trailer_writer);

    let (outgoing, transmission) = Request::new(headers, body, trailers, options);

    if has_crlf(&request.method) {
        return Err(CurlError::Send(format!("invalid method {}", request.method)));
    }
    outgoing
        .set_method(&method_of(&request.method))
        .map_err(|_| CurlError::Send(format!("invalid method {}", request.method)))?;
    let scheme = if request.url.is_https() {
        Scheme::Https
    } else {
        Scheme::Http
    };
    outgoing
        .set_scheme(Some(&scheme))
        .map_err(|_| CurlError::Send("invalid URL scheme".to_string()))?;
    outgoing
        .set_authority(Some(&request.url.authority()))
        .map_err(|_| CurlError::Send("invalid URL authority".to_string()))?;
    let target = request.url.wire_target();
    outgoing
        .set_path_with_query(Some(&target))
        .map_err(|_| CurlError::Send("invalid request target".to_string()))?;

    // The transmission future reports request-body errors. Dropping it before
    // `send` completes is valid; any error is surfaced by `send` itself.
    drop(transmission);

    let write_body = async move {
        if let Some((mut writer, data)) = body_future {
            let _ = writer.write_all(data).await;
        }
    };
    let (response, ()) = join2(client::send(outgoing), write_body).await;
    let response = response.map_err(map_error)?;

    let status = response.get_status_code();
    let response_headers = response.get_headers();
    let mut headers = HeaderMap::new();
    for (name, value) in response_headers.copy_all() {
        headers.append(name, String::from_utf8_lossy(&value).into_owned());
    }

    let is_redirect = (300..400).contains(&status)
        && headers
            .get("location")
            .is_some_and(|loc| !loc.trim().is_empty());
    let stream_limit = if is_redirect {
        None
    } else {
        request.max_filesize
    };

    if let Some(limit) = stream_limit {
        let header_length = headers
            .get("content-length")
            .and_then(|value| value.trim().parse::<u64>().ok());
        if header_length.is_some_and(|length| length > limit) {
            return Err(CurlError::FileSize(limit));
        }
    }

    let (body_result_writer, body_result) = bindings::wit_future::new(|| Ok(()));
    drop(body_result_writer);
    let (mut body_reader, trailers_reader) = Response::consume_body(response, body_result);
    const CHUNK_SIZE: usize = 64 * 1024;

    let mut head_resp = HttpResponse {
        http_version: "HTTP/1.1".to_string(),
        status,
        reason: status_reason(status).to_string(),
        headers,
        body: Vec::new(),
        remote_ip: None,
        local_ip: None,
        local_port: None,
        informational: Vec::new(),
        newline: "\r\n",
    };

    if let Some(mut sink) = on_head(&head_resp)? {
        // True O(1)-RAM streaming download: reuse a single 64 KiB buffer directly into `sink`.
        let mut chunk = Vec::with_capacity(CHUNK_SIZE);
        let mut total_written = 0u64;
        loop {
            chunk.clear();
            let want = match stream_limit {
                Some(limit) => limit
                    .saturating_sub(total_written)
                    .saturating_add(1)
                    .min(CHUNK_SIZE as u64) as usize,
                None => CHUNK_SIZE,
            };
            if chunk.capacity() > want {
                chunk = Vec::with_capacity(want);
            } else if chunk.capacity() < want {
                chunk.reserve_exact(want - chunk.capacity());
            }
            let (read_status, buf) = body_reader.read(chunk).await;
            chunk = buf;
            if !chunk.is_empty() {
                let next_total = total_written.saturating_add(chunk.len() as u64);
                if let Some(limit) = stream_limit
                    && next_total > limit
                {
                    drop(body_reader);
                    drop(trailers_reader);
                    return Err(CurlError::FileSize(limit));
                }
                sink.write_all(&chunk)
                    .map_err(|e| CurlError::Write(e.to_string()))?;
                total_written = next_total;
            }
            match read_status {
                wit_bindgen::StreamResult::Complete(_) => {}
                wit_bindgen::StreamResult::Dropped | wit_bindgen::StreamResult::Cancelled => break,
            }
        }
        sink.flush().map_err(|e| CurlError::Write(e.to_string()))?;
        let _ = trailers_reader.await;
        return Ok((head_resp, Some(total_written)));
    }

    let effective_limit = stream_limit.unwrap_or(MAX_BUFFERED_WASI_RESPONSE_BYTES);
    let mut body = Vec::new();
    let mut chunk = Vec::with_capacity(CHUNK_SIZE);
    loop {
        let remaining = effective_limit.saturating_sub(body.len() as u64);
        let want = remaining.saturating_add(1).min(CHUNK_SIZE as u64) as usize;
        chunk.clear();
        if chunk.capacity() > want {
            chunk = Vec::with_capacity(want);
        } else if chunk.capacity() < want {
            chunk.reserve_exact(want - chunk.capacity());
        }
        let (read_status, buf) = body_reader.read(chunk).await;
        chunk = buf;
        if !chunk.is_empty() {
            let new_len = (body.len() as u64).saturating_add(chunk.len() as u64);
            if new_len > effective_limit {
                drop(body_reader);
                drop(trailers_reader);
                return Err(if let Some(limit) = stream_limit {
                    CurlError::FileSize(limit)
                } else {
                    CurlError::Recv("response too large".to_string())
                });
            }
            body.extend_from_slice(&chunk);
        }
        match read_status {
            wit_bindgen::StreamResult::Complete(_) => {}
            wit_bindgen::StreamResult::Dropped | wit_bindgen::StreamResult::Cancelled => break,
        }
    }
    let _ = trailers_reader.await;

    head_resp.body = body;
    Ok((head_resp, None))
}

fn build_fields(request: &HttpRequest) -> Result<Fields> {
    let fields = Fields::new();
    for (name, value) in request.headers.iter() {
        if is_forbidden(name) {
            continue;
        }
        if has_crlf(name) || has_crlf(value) {
            return Err(CurlError::Send(format!("invalid header {name}: CR/LF not allowed")));
        }
        fields
            .append(name, value.as_bytes())
            .map_err(|e| CurlError::Send(format!("invalid header {name}: {e:?}")))?;
    }
    if !request.body.is_empty()
        || matches!(
            request.method.as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        )
    {
        fields
            .set(
                "content-length",
                &[request.body.len().to_string().into_bytes()],
            )
            .map_err(|e| CurlError::Send(format!("invalid content-length: {e:?}")))?;
    }
    Ok(fields)
}

fn is_forbidden(name: &str) -> bool {
    const FORBIDDEN: &[&str] = &[
        "host",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "upgrade",
        "trailer",
        "te",
    ];
    FORBIDDEN
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

fn build_options(request: &HttpRequest) -> Result<Option<RequestOptions>> {
    let connect = match (request.connect_timeout, request.max_time) {
        (Some(c), Some(m)) => Some(c.min(m)),
        (c, m) => c.or(m),
    };
    let first_byte = request.max_time;
    let between_bytes = request.max_time;
    if connect.is_none() && first_byte.is_none() && between_bytes.is_none() {
        return Ok(None);
    }
    let options = RequestOptions::new();
    let to_nanos = |d: std::time::Duration| d.as_nanos().min(u64::MAX as u128) as u64;
    if let Some(duration) = connect {
        options
            .set_connect_timeout(Some(to_nanos(duration)))
            .map_err(|e| CurlError::Usage(format!("invalid connect timeout: {e:?}")))?;
    }
    if let Some(duration) = first_byte {
        options
            .set_first_byte_timeout(Some(to_nanos(duration)))
            .map_err(|e| CurlError::Usage(format!("invalid first-byte timeout: {e:?}")))?;
    }
    if let Some(duration) = between_bytes {
        options
            .set_between_bytes_timeout(Some(to_nanos(duration)))
            .map_err(|e| CurlError::Usage(format!("invalid between-bytes timeout: {e:?}")))?;
    }
    Ok(Some(options))
}

fn method_of(method: &str) -> Method {
    match method {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "DELETE" => Method::Delete,
        "CONNECT" => Method::Connect,
        "OPTIONS" => Method::Options,
        "TRACE" => Method::Trace,
        "PATCH" => Method::Patch,
        other => Method::Other(other.to_string()),
    }
}

fn map_error(error: ErrorCode) -> CurlError {
    use ErrorCode::*;
    let message = format!("{error:?}");
    match &error {
        DnsTimeout | ConnectionTimeout | ConnectionReadTimeout | ConnectionWriteTimeout
        | HttpResponseTimeout => CurlError::Timeout(message),
        DnsError(_) | DestinationNotFound => CurlError::Resolve(message),
        ConnectionRefused | DestinationUnavailable | DestinationIpProhibited
        | DestinationIpUnroutable => CurlError::Connect(message),
        TlsProtocolError | TlsCertificateError | TlsAlertReceived(_) => {
            CurlError::Tls(message)
        }
        ConnectionTerminated | ConnectionLimitReached | HttpProtocolError
        | HttpResponseIncomplete | HttpResponseHeaderSectionSize(_)
        | HttpResponseHeaderSize(_) | HttpResponseBodySize(_)
        | HttpResponseTrailerSectionSize(_) | HttpResponseTrailerSize(_)
        | HttpResponseTransferCoding(_) | HttpResponseContentCoding(_)
        | HttpUpgradeFailed | LoopDetected => CurlError::Recv(message),
        HttpRequestDenied | HttpRequestLengthRequired | HttpRequestBodySize(_)
        | HttpRequestMethodInvalid | HttpRequestUriInvalid | HttpRequestUriTooLong
        | HttpRequestHeaderSectionSize(_) | HttpRequestHeaderSize(_)
        | HttpRequestTrailerSectionSize(_) | HttpRequestTrailerSize(_) => {
            CurlError::Send(message)
        }
        ConfigurationError | InternalError(_) => CurlError::Usage(message),
    }
}

/// Minimal two-future join, since `std::future::join!` is still unstable on
/// the `wasm32-wasip3` target.
async fn join2<A, B>(a: A, b: B) -> (A::Output, B::Output)
where
    A: std::future::Future,
    B: std::future::Future,
{
    use std::pin::pin;
    use std::task::Poll;

    let mut a = pin!(a);
    let mut b = pin!(b);
    let mut a_out = None;
    let mut b_out = None;
    std::future::poll_fn(|cx| {
        if a_out.is_none() {
            if let Poll::Ready(value) = a.as_mut().poll(cx) {
                a_out = Some(value);
            }
        }
        if b_out.is_none() {
            if let Poll::Ready(value) = b.as_mut().poll(cx) {
                b_out = Some(value);
            }
        }
        if a_out.is_some() && b_out.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    (
        a_out.expect("join future a completed"),
        b_out.expect("join future b completed"),
    )
}
