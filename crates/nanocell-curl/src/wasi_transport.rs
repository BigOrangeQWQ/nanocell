pub mod bindings {
    wit_bindgen::generate!({
        path: "wit",
        world: "curl",
        generate_all,
    });
}

use bindings::wasi::http::client;
use bindings::wasi::http::types::{
    ErrorCode, Fields, Method, Request, RequestOptions, Response, Scheme,
};

use crate::error::{CurlError, Result};
use crate::transport::{HttpRequest, HttpResponse, Transport};
use crate::util::HeaderMap;

/// WASI 0.3 `wasi:http/client` transport used by the `curl-wasi` component.
///
/// Requests leave the sandbox only through the host-provided `wasi:http`
/// capability; there is no direct socket access from the guest.
#[derive(Debug, Clone, Copy, Default)]
pub struct WasiTransport;

impl Transport for WasiTransport {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        wit_bindgen::block_on(send_async(request))
    }
}

async fn send_async(request: HttpRequest) -> Result<HttpResponse> {
    let headers = build_fields(&request)?;
    let (body_writer, body_reader) = bindings::wit_stream::new::<u8>();
    let has_body = !request.body.is_empty();
    let (body, body_future): (Option<_>, Option<(_, Vec<u8>)>) = if has_body {
        (Some(body_reader), Some((body_writer, request.body.clone())))
    } else {
        drop(body_writer);
        drop(body_reader);
        (None, None)
    };

    let (trailer_writer, trailers) = bindings::wit_future::new(|| Ok(None));
    drop(trailer_writer);

    let options = build_options(&request)?;
    let (outgoing, transmission) =
        Request::new(headers, body, trailers, options);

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
    let target = request
        .request_target
        .clone()
        .unwrap_or_else(|| request.url.wire_target());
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

    let (body_result_writer, body_result) = bindings::wit_future::new(|| Ok(()));
    drop(body_result_writer);
    let (body_reader, trailers_reader) = Response::consume_body(response, body_result);
    let body = body_reader.collect().await;
    let _ = trailers_reader.await;

    Ok(HttpResponse {
        http_version: "HTTP/1.1".to_string(),
        status,
        reason: status_reason(status),
        headers,
        body,
        remote_ip: None,
        local_ip: None,
        local_port: None,
        informational: Vec::new(),
        newline: "\r\n",
    })
}

fn build_fields(request: &HttpRequest) -> Result<Fields> {
    let fields = Fields::new();
    let mut seen = std::collections::HashSet::new();
    for (name, value) in request.headers.iter() {
        if is_forbidden(name) {
            continue;
        }
        let key = name.to_ascii_lowercase();
        if seen.insert(key) {
            fields
                .set(name, &[value.as_bytes().to_vec()])
                .map_err(|e| CurlError::Send(format!("invalid header {name}: {e:?}")))?;
        } else {
            fields
                .append(name, &value.as_bytes().to_vec())
                .map_err(|e| CurlError::Send(format!("invalid header {name}: {e:?}")))?;
        }
    }
    if !request.body.is_empty()
        || matches!(
            request.method.as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        )
    {
        fields
            .set("content-length", &[request.body.len().to_string().into_bytes()])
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
    let connect = request.connect_timeout.or(request.max_time);
    if connect.is_none() {
        return Ok(None);
    }
    let options = RequestOptions::new();
    if let Some(duration) = connect {
        let nanos = duration.as_nanos().min(u64::MAX as u128) as u64;
        options
            .set_connect_timeout(Some(nanos))
            .map_err(|e| CurlError::Usage(format!("invalid connect timeout: {e:?}")))?;
        options
            .set_first_byte_timeout(Some(nanos))
            .map_err(|e| CurlError::Usage(format!("invalid first-byte timeout: {e:?}")))?;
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

fn status_reason(status: u16) -> String {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        410 => "Gone",
        413 => "Content Too Large",
        418 => "I'm a teapot",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
    .to_string()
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
