use super::*;

// ==================== Async HTTPS Downloader (hyper + tokio-rustls) ====================

pub(super) trait AsyncStream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}
impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

/// Minimal adapter bridging Tokio `AsyncRead`/`AsyncWrite` to Hyper 1's `hyper::rt` traits.
pub(super) struct TokioIo<T>(T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        // SAFETY: `ReadBuf::uninit` only writes initialized bytes and advances `filled` via `buf.advance`.
        let filled = unsafe {
            let mut tbuf = ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        // SAFETY: `poll_read` initialized `filled` bytes in `buf.as_mut()`.
        unsafe {
            buf.advance(filled);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

pub(super) fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(super) fn should_bypass_proxy_with_list(host: &str, raw: &str) -> bool {
    if raw.trim().is_empty() {
        return false;
    }
    let h = strip_ipv6_brackets(host.trim()).to_ascii_lowercase();
    for item in raw.split(',') {
        let token = strip_ipv6_brackets(item.trim()).to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        if token == "*" {
            return true;
        }
        let stripped = token.trim_start_matches('.');
        if h == stripped || h.ends_with(&format!(".{stripped}")) {
            return true;
        }
    }
    false
}

pub(super) fn should_bypass_proxy(host: &str) -> bool {
    let raw = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    should_bypass_proxy_with_list(host, &raw)
}

pub(super) fn resolve_proxy_for(url: &url::Url) -> Option<ParsedHttpProxy> {
    let host = url.host_str()?;
    if should_bypass_proxy(host) {
        return None;
    }
    let raw = if url.scheme() == "https" {
        std::env::var("HTTPS_PROXY")
            .or_else(|_| std::env::var("https_proxy"))
            .or_else(|_| std::env::var("HTTP_PROXY"))
            .or_else(|_| std::env::var("http_proxy"))
            .ok()
    } else {
        std::env::var("HTTP_PROXY")
            .or_else(|_| std::env::var("http_proxy"))
            .ok()
    }?;
    parse_http_proxy(raw.trim()).ok()
}

pub(super) async fn open_http_get(raw_url: &str) -> Result<http::Response<hyper::body::Incoming>> {
    let mut current = validate_remote_url(raw_url)?;
    let initial_was_https = current.scheme() == "https";
    for _redirect in 0..=MAX_REDIRECTS {
        let use_tls = current.scheme() == "https";
        let host = current
            .host_str()
            .ok_or_else(|| format_err!("URL missing host: {current}"))?
            .to_string();
        let connect_host = strip_ipv6_brackets(&host);
        let port = current.port_or_known_default().unwrap_or(if use_tls {
            443
        } else {
            80
        });
        let authority = format!("{host}:{port}");
        let proxy = resolve_proxy_for(&current);

        let connect_fut = async {
            let stream: Box<dyn AsyncStream> = match (&proxy, use_tls) {
                (Some(p), true) => {
                    let tcp = establish_http_connect_tunnel(p, &authority)
                        .await
                        .map_err(|e| format_err!("HTTP proxy CONNECT to {authority} failed: {e}"))?;
                    let connector = build_tls_connector()
                        .map_err(|e| format_err!("TLS connector init failed: {e}"))?;
                    let server_name = tls_server_name_from_host(&host)
                        .map_err(|e| format_err!("invalid TLS server name {host:?}: {e}"))?;
                    Box::new(connector.connect(server_name, tcp).await?)
                }
                (Some(p), false) => Box::new(
                    TcpStream::connect((strip_ipv6_brackets(p.host.as_str()), p.port)).await?,
                ),
                (None, true) => {
                    let tcp = TcpStream::connect((connect_host, port)).await?;
                    let connector = build_tls_connector()
                        .map_err(|e| format_err!("TLS connector init failed: {e}"))?;
                    let server_name = tls_server_name_from_host(&host)
                        .map_err(|e| format_err!("invalid TLS server name {host:?}: {e}"))?;
                    Box::new(connector.connect(server_name, tcp).await?)
                }
                (None, false) => Box::new(TcpStream::connect((connect_host, port)).await?),
            };

            let (sender, conn) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo(stream))
                .await?;
            Ok::<_, wasmtime::Error>((sender, conn))
        };

        let (mut sender, conn) = tokio::time::timeout(HTTP_TIMEOUT, connect_fut)
            .await
            .map_err(|_| format_err!("timed out connecting to {current}"))??;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let target_uri = if proxy.is_some() && !use_tls {
            current.as_str().to_string()
        } else {
            match current.query() {
                Some(q) => format!("{}?{q}", current.path()),
                None => current.path().to_string(),
            }
        };
        let host_header = match current.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let mut req_builder = Request::builder()
            .method("GET")
            .uri(target_uri)
            .header("Host", host_header)
            .header("User-Agent", "nanocell-os/0.3")
            .header("Connection", "close");
        if let Some(auth) = proxy.as_ref().filter(|_| !use_tls).and_then(|p| p.basic_auth.as_deref()) {
            req_builder = req_builder.header("Proxy-Authorization", auth);
        }
        let req = req_builder.body(Empty::<Bytes>::new())?;
        let resp = tokio::time::timeout(HTTP_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| format_err!("HTTP request to {current} timed out"))??;

        let status = resp.status();
        if status.is_redirection()
            && let Some(loc) = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
        {
            let next = current
                .join(loc)
                .map_err(|e| format_err!("invalid redirect location {loc:?}: {e}"))?;
            current = validate_redirect_url(initial_was_https, next.as_str())?;
            continue;
        }
        if status != StatusCode::OK {
            bail!("GET {current} failed with HTTP {status}");
        }
        return Ok(resp);
    }
    bail!("too many redirects downloading {raw_url}")
}

pub(super) async fn fetch_text(url: &str) -> Result<String> {
    let mut resp = open_http_get(url).await?;
    let mut buf = Vec::new();
    while let Some(frame) = tokio::time::timeout(HTTP_TIMEOUT, resp.body_mut().frame())
        .await
        .map_err(|_| format_err!("timed out reading {url}"))?
    {
        let frame = frame?;
        if let Some(chunk) = frame.data_ref() {
            if buf.len().saturating_add(chunk.len()) > MAX_INDEX_BYTES {
                bail!("response from {url} exceeded {MAX_INDEX_BYTES} bytes");
            }
            buf.extend_from_slice(chunk);
        }
    }
    String::from_utf8(buf).map_err(|e| format_err!("invalid UTF-8 response from {url}: {e}"))
}

pub(super) async fn download_file_verified(
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_size: Option<u64>,
    max_bytes: u64,
) -> Result<()> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut rand = [0u8; 6];
    fill_random_best_effort(&mut rand);
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".part-{}-{hex}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let limit = expected_size.unwrap_or(max_bytes).min(max_bytes);
    let res = async {
        let mut resp = open_http_get(url).await?;
        let mut out = File::create(&tmp_path)?;
        let mut hasher = Sha256::new();
        let mut written = 0u64;

        while let Some(frame) = tokio::time::timeout(HTTP_TIMEOUT, resp.body_mut().frame())
            .await
            .map_err(|_| format_err!("timed out downloading {url}"))?
        {
            let frame = frame?;
            if let Some(chunk) = frame.data_ref() {
                written = written.saturating_add(chunk.len() as u64);
                if written > limit {
                    bail!("{url}: download exceeded size limit ({limit} bytes)");
                }
                out.write_all(chunk)?;
                hasher.update(chunk);
            }
        }
        out.sync_all()?;
        drop(out);

        if let Some(exp) = expected_size
            && written != exp
        {
            bail!("{url}: downloaded {written} bytes, expected {exp}");
        }
        let got: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if !got.eq_ignore_ascii_case(expected_sha256) {
            bail!("{url}: SHA-256 mismatch (got {got}, expected {expected_sha256})");
        }
        fs::rename(&tmp_path, dest)?;
        Ok(())
    }
    .await;

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

