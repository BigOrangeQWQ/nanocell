use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::error::{format_error, CurlError, Result};
use crate::options::{parse_args, Config, DataPart, FailMode, HeaderAction, OutputTarget};
use crate::transport::{HttpRequest, HttpResponse, Transport};
use crate::url::Url;
use crate::util::{
    basic_auth_header, follow_redirect, guess_mime, percent_encode, remote_name_or_with,
    unique_path, MultipartBuilder,
};
use crate::writeout::{render_to, WriteOutContext};
use crate::{DEFAULT_USER_AGENT, VERSION};

const MAX_REDIRECTS_DEFAULT: u32 = 50;

/// The shared, transport-independent curl client loop.
pub struct Client<T: Transport> {
    transport: T,
    config: Config,
    cookies: CookieJar,
    netrc: Option<netrc::Netrc>,
    reported_error: bool,
}

/// Shared CLI entrypoint for host (`curl`) and WASI (`curl-wasi`) binaries.
pub fn cli_main<T: Transport>(transport: T) -> i32 {
    let config = match parse_args(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(err) => {
            eprint!("{}", format_error(&err));
            return err.exit_code();
        }
    };
    if config.help {
        let _ = write!(io::stdout(), "{}", help_text());
        return 0;
    }
    if config.version {
        let _ = write!(io::stdout(), "{}", version_text());
        return 0;
    }
    if let Some(path) = &config.trace {
        let _ = fs::write(path, b"");
    }

    let mut stdout = io::stdout().lock();
    match &config.stderr_file {
        Some(path) if path.as_os_str() != "-" => match fs::File::create(path) {
            Ok(mut file) => run_with_io(config, transport, &mut stdout, &mut file),
            Err(err) => {
                let _ = writeln!(stdout, "curl: (23) Failed writing stderr: {err}");
                23
            }
        },
        _ => {
            let mut stderr = io::stderr().lock();
            run_with_io(config, transport, &mut stdout, &mut stderr)
        }
    }
}

/// Runs a parsed configuration against `transport`, writing to `stdout` and
/// `stderr`. Returns the process exit code.
pub fn run_with_io<T: Transport>(
    config: Config,
    transport: T,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    run_with_io_and_headers(config, transport, stdout, stderr, None)
}

/// Runs a parsed configuration against `transport`, optionally capturing raw
/// response header blocks into `header_sink` (used by `wget -S`).
pub(crate) fn run_with_io_and_headers<T: Transport>(
    config: Config,
    transport: T,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    header_sink: Option<&mut Vec<u8>>,
) -> i32 {
    let mut client = Client::new(config, transport);
    match client.run_inner(stdout, stderr, header_sink) {
        Ok(()) => 0,
        Err(err) => {
            if !client.reported_error
                && (!client.config.silent || client.config.show_error)
            {
                let _ = stderr.write_all(format_error(&err).as_bytes());
            }
            err.exit_code()
        }
    }
}

impl<T: Transport> Client<T> {
    pub fn new(config: Config, transport: T) -> Self {
        Self {
            transport,
            config,
            cookies: CookieJar::default(),
            netrc: None,
            reported_error: false,
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn run(&mut self, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
        self.run_inner(stdout, stderr, None)
    }

    fn run_inner(
        &mut self,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
        mut header_sink: Option<&mut Vec<u8>>,
    ) -> Result<()> {
        if !self.config.silent {
            for warning in &self.config.warnings {
                let _ = writeln!(stderr, "{warning}");
            }
        }
        if self.config.urls.is_empty() {
            return Err(CurlError::Usage("no URL specified".to_string()));
        }
        if !self.config.globoff {
            self.config.urls = expand_urls(&self.config.urls);
        }
        if self.config.upload_glob {
            if let Some(first) = self.config.urls.first().cloned() {
                self.config.urls = std::iter::repeat_n(first, self.config.upload_files.len())
                    .chain(self.config.urls.iter().skip(1).cloned())
                    .collect();
            }
        }
        for path in &self.config.cookie_files {
            self.cookies.load_netscape(path)?;
        }
        if self.config.netrc {
            self.netrc = self.load_netrc()?;
        }
        let mut first_error = None;
        let mut wrote_any_transfer = false;
        for (index, raw_url) in self.config.urls.clone().iter().enumerate() {
            let result = self.transfer(
                index,
                raw_url,
                stdout,
                stderr,
                header_sink.as_deref_mut(),
                &mut wrote_any_transfer,
            );
            if let Err(err) = &result {
                if first_error.is_none() {
                    first_error = Some(err.clone());
                }
                if !self.config.silent || self.config.show_error {
                    let _ = stderr.write_all(format_error(err).as_bytes());
                    self.reported_error = true;
                }
                if self.config.fail_early {
                    if wrote_any_transfer
                        && let Some(path) = &self.config.cookie_jar
                    {
                        let _ = self.cookies.write_netscape(path);
                    }
                    return Err(first_error.unwrap_or_else(|| err.clone()));
                }
            }
        }
        if wrote_any_transfer
            && let Some(path) = &self.config.cookie_jar
        {
            self.cookies.write_netscape(path)?;
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(())
    }

    fn transfer(
        &mut self,
        index: usize,
        raw_url: &str,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
        header_sink: Option<&mut Vec<u8>>,
        wrote_any_transfer: &mut bool,
    ) -> Result<()> {
        let started = Instant::now();
        let mut url = if self.config.path_as_is {
            Url::parse_path_as_is(raw_url)?
        } else {
            Url::parse(raw_url)?
        };
        let mut redirects = 0u32;
        let upload_path = self.config.upload_files.get(index).cloned();
        let has_upload = upload_path.is_some();
        let mut method = if has_upload {
            self.config
                .method
                .clone()
                .unwrap_or_else(|| "PUT".to_string())
        } else if self.config.upload_files.is_empty() {
            self.config.effective_method().to_string()
        } else {
            self.config
                .method
                .clone()
                .unwrap_or_else(|| "GET".to_string())
        };
        let mut multipart_boundary = None;
        let body_vec = if let Some(path) = &upload_path {
            fs::read(path)
                .map_err(|e| CurlError::Read(format!("{}: {e}", path.display())))?
        } else if !self.config.forms.is_empty() {
            let (multipart_body, boundary) = self.build_multipart()?;
            multipart_boundary = Some(boundary);
            multipart_body
        } else {
            self.request_body_without_upload()?
        };
        let mut body: Arc<[u8]> = Arc::from(body_vec);
        let mut redirect_url = String::new();
        let need_dump = self.config.dump_headers.is_some() || header_sink.is_some();
        let need_include = self.config.include || self.config.show_headers;
        let collect_headers = need_dump || need_include;
        let mut header_blocks = Vec::new();

        if self.config.get && !body.is_empty() {
            let data = String::from_utf8_lossy(&body).into_owned();
            let query = match url.query() {
                Some(q) if !q.is_empty() => format!("{q}&{data}"),
                _ => data,
            };
            url.set_query(Some(query.clone()).filter(|q| !q.is_empty()));
            body = Arc::from([]);
            method = "GET".to_string();
        }
        if !self.config.url_query.is_empty() {
            url.append_query_pairs(&self.config.url_query);
        }
        if !self.config.url_query_raw.is_empty() {
            let mut query = url.query().unwrap_or("").to_string();
            for raw in &self.config.url_query_raw {
                if !query.is_empty() {
                    query.push('&');
                }
                query.push_str(&uppercase_percent(raw));
            }
            url.set_query(Some(query));
        }

        if let Some(path) = &upload_path {
            if url.path().ends_with('/') && url.query().is_none() {
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let encoded = crate::util::percent_encode(name.as_bytes(), false);
                let mut new_path = url.path().to_string();
                new_path.push_str(&encoded);
                url.set_path(&new_path);
            }
        }
        let resume_from = self.resume_offset(index, &url)?;
        let mut headers = self.base_headers(&url);
        let (mut referer, auto_referer) = match self.config.referer.as_deref() {
            Some(value) if value.ends_with(";auto") => {
                let initial = value.trim_end_matches(";auto").to_string();
                (if initial.is_empty() { None } else { Some(initial) }, true)
            }
            Some(value) => (Some(value.to_string()), false),
            None => (None, false),
        };
        if let Some(value) = &referer {
            headers.set("Referer", value);
        }
        if let Some(boundary) = &multipart_boundary {
            let ct = match headers.get("content-type") {
                Some(existing) => format!("{existing}; boundary={boundary}"),
                None => format!("multipart/form-data; boundary={boundary}"),
            };
            headers.set("Content-Type", ct);
        }
        if let Some(offset) = resume_from.filter(|offset| *offset > 0) {
            headers.set("Range", format!("bytes={offset}-"));
        }
        let initial_upload_size = body.len() as u64;
        let target = self.output_target(index);
        let resuming = resume_from.is_some_and(|offset| offset > 0);
        let can_stream_to_file = matches!(target, OutputTarget::File(_) | OutputTarget::RemoteName)
            && !self.config.head
            && !need_include
            && self.config.time_cond.is_none()
            && !self.config.compressed;
        let mut streamed_file_path: Option<PathBuf> = None;

        let (mut response, streamed_bytes_opt) = loop {
            let request = HttpRequest {
                method: method.clone(),
                url: url.clone(),
                headers: headers.clone(),
                body: Arc::clone(&body),
                allow_http09: self.config.allow_http09,
                suppress_host: self.config.suppress_host,
                version: self.config.http_version,
                connect_timeout: self.config.connect_timeout,
                max_time: self.config.max_time,
                max_filesize: self.config.max_filesize,
            };
            self.trace_request(&request);
            self.verbose_request(&request, stderr);

            let (resp, maybe_streamed) = if can_stream_to_file {
                let mut open_sink = |head: &HttpResponse| -> Result<Option<Box<dyn Write>>> {
                    let is_redir = self.config.location
                        && (300..400).contains(&head.status)
                        && head
                            .headers
                            .get("location")
                            .is_some_and(|l| !l.trim().is_empty());
                    if is_redir {
                        return Ok(None);
                    }
                    if resuming && head.status != 206 {
                        return Ok(None);
                    }
                    if self.config.fail == FailMode::Fail && head.status >= 400 {
                        return Ok(None);
                    }
                    if let Some(limit) = self.config.max_filesize {
                        let header_length = head
                            .headers
                            .get("content-length")
                            .and_then(|v| v.trim().parse::<u64>().ok());
                        if header_length.is_some_and(|len| len > limit) {
                            return Err(CurlError::FileSize(limit));
                        }
                    }
                    let Some(mut path) = self.resolve_output_path(&target, index, &url) else {
                        return Err(CurlError::Write("missing output path".to_string()));
                    };
                    let is_append_resume = resuming && head.status == 206;
                    if self.config.no_clobber && !is_append_resume {
                        path = unique_path(&path, '.');
                    }
                    if self.config.create_dirs {
                        ensure_parent_dirs(&path)?;
                    }
                    let file = if is_append_resume {
                        fs::OpenOptions::new().create(true).append(true).open(&path)
                    } else {
                        fs::File::create(&path)
                    }
                    .map_err(|e| CurlError::Write(format!("{}: {e}", path.display())))?;
                    streamed_file_path = Some(path);
                    Ok(Some(Box::new(BufWriter::with_capacity(64 * 1024, file))))
                };
                match self.transport.send_streaming(request, &mut open_sink) {
                    Ok(pair) => pair,
                    Err(error) => {
                        self.emit_error_write_out(&url, index, &error, &method, stdout, stderr)?;
                        return Err(error);
                    }
                }
            } else {
                match self.transport.send(request) {
                    Ok(response) => (response, None),
                    Err(error) => {
                        self.emit_error_write_out(&url, index, &error, &method, stdout, stderr)?;
                        return Err(error);
                    }
                }
            };

            let cookie_host = self.cookie_host(&url);
            self.cookies.store(&cookie_host, &url, &resp);
            self.trace_response(&resp);
            self.verbose_response(&resp, stderr);
            if collect_headers {
                for informational in &resp.informational {
                    header_blocks.extend_from_slice(informational);
                }
                let _ = resp.write_head(&mut header_blocks, "", resp.newline);
                header_blocks.extend_from_slice(resp.newline.as_bytes());
            }

            let downgrade = (resp.status == 303 && !self.config.post303)
                || ((resp.status == 301 && !self.config.post301)
                    || (resp.status == 302 && !self.config.post302))
                    && !has_upload;
            let old_url = url.effective();
            if self.config.location
                && follow_redirect(
                    &mut url,
                    &mut method,
                    &mut headers,
                    &mut body,
                    &resp,
                    redirects,
                    self.config.max_redirs.unwrap_or(MAX_REDIRECTS_DEFAULT),
                    downgrade,
                    self.config.method.is_some(),
                    self.config.location_trusted,
                )?
            {
                streamed_file_path = None;
                redirect_url = url.effective();
                if self.config.verbose {
                    let _ = writeln!(
                        stderr,
                        "* Issue another request to this URL: '{redirect_url}'"
                    );
                }
                if auto_referer {
                    referer = Some(old_url);
                    headers.set("Referer", referer.as_deref().unwrap_or(""));
                }
                redirects += 1;
                headers.remove("cookie");
                if let Some(cookie) = self.cookie_header(&url) {
                    headers.set("cookie", cookie);
                }
                continue;
            }
            if redirect_url.is_empty() {
                if let Some(location) = resp.headers.get("location") {
                    if let Ok(next) = url.resolve(location) {
                        redirect_url = next.effective();
                    }
                }
            }
            break (resp, maybe_streamed);
        };
        let mut output_body = std::mem::take(&mut response.body);
        let decode_limit = self
            .config
            .max_filesize
            .unwrap_or(crate::util::MAX_DECOMPRESSED_BODY_BYTES);
        if streamed_bytes_opt.is_none() && self.config.compressed && !self.config.head {
            if let Some(encoding) = response.headers.get("content-encoding") {
                output_body = decode_body(output_body, encoding, decode_limit).map_err(|e| {
                    if e.kind() == io::ErrorKind::FileTooLarge
                        && let Some(limit) = self.config.max_filesize
                    {
                        CurlError::FileSize(limit)
                    } else {
                        CurlError::BadEncoding(e.to_string())
                    }
                })?;
            }
        }
        let downloaded_size = streamed_bytes_opt.unwrap_or(output_body.len() as u64);
        if let Some(limit) = self.config.max_filesize {
            let header_length = response
                .headers
                .get("content-length")
                .and_then(|value| value.trim().parse::<u64>().ok());
            if header_length.is_some_and(|length| length > limit) || downloaded_size > limit {
                return Err(CurlError::FileSize(limit));
            }
        }

        if streamed_bytes_opt.is_none()
            && let Some(time_cond) = self.config.time_cond.as_deref().filter(|s| !s.starts_with('-'))
        {
            if let (Some(cond), Some(last_modified)) = (
                parse_http_date(time_cond),
                response.headers.get("last-modified").and_then(parse_http_date),
            ) {
                if last_modified <= cond {
                    output_body.clear();
                }
            }
        }

        if resuming && response.status != 206 {
            return Err(CurlError::RangeError);
        }
        let fail = match self.config.fail {
            FailMode::None => false,
            FailMode::Fail | FailMode::FailWithBody => response.status >= 400,
        };

        if let Some(sink) = header_sink {
            sink.extend_from_slice(&header_blocks);
        }
        if let Some(path) = &self.config.dump_headers {
            if path.as_os_str() == "-" {
                stdout
                    .write_all(&header_blocks)
                    .map_err(|e| CurlError::Write(e.to_string()))?;
            } else {
                write_file(path, &header_blocks)?;
            }
        }

        let mut filename_effective = String::new();
        if let Some(path) = streamed_file_path {
            filename_effective = path.display().to_string();
        } else if !(fail && self.config.fail == FailMode::Fail) {
            let write_include = need_include && response.http_version != "HTTP/0.9";
            let write_body = !self.config.head;
            match &target {
                OutputTarget::Stdout => {
                    if write_include && !header_blocks.is_empty() {
                        stdout
                            .write_all(&header_blocks)
                            .map_err(|e| CurlError::Write(e.to_string()))?;
                    }
                    if write_body && !output_body.is_empty() {
                        stdout
                            .write_all(&output_body)
                            .map_err(|e| CurlError::Write(e.to_string()))?;
                    }
                }
                OutputTarget::Null => {}
                OutputTarget::File(_) | OutputTarget::RemoteName => {
                    let Some(mut path) = self.resolve_output_path(&target, index, &url) else {
                        return Err(CurlError::Write("missing output path".to_string()));
                    };
                    let is_append_resume = resuming && response.status == 206;
                    if self.config.no_clobber && !is_append_resume {
                        path = unique_path(&path, '.');
                    }
                    if self.config.create_dirs {
                        ensure_parent_dirs(&path)?;
                    }
                    let mut file = if is_append_resume {
                        fs::OpenOptions::new().create(true).append(true).open(&path)
                    } else {
                        fs::File::create(&path)
                    }
                    .map_err(|e| CurlError::Write(format!("{}: {e}", path.display())))?;
                    if write_include && !header_blocks.is_empty() {
                        file.write_all(&header_blocks)
                            .map_err(|e| CurlError::Write(format!("{}: {e}", path.display())))?;
                    }
                    if write_body && !output_body.is_empty() {
                        file.write_all(&output_body)
                            .map_err(|e| CurlError::Write(format!("{}: {e}", path.display())))?;
                    }
                    filename_effective = path.display().to_string();
                }
            }
        }

        if let Some(template) = &self.config.write_out {
            let elapsed = started.elapsed();
            let (exitcode, errormsg) = if fail {
                let err = CurlError::HttpError(response.status);
                (err.exit_code(), err.to_string())
            } else {
                (0, String::new())
            };
            let size_header = if template.contains("%{size_header}") {
                header_byte_len(&response)
            } else {
                0
            };
            let header_json = if template.contains("%{header_json}") {
                response_header_json(&response)
            } else {
                String::new()
            };
            let ctx = WriteOutContext {
                http_code: response.status,
                url_effective: url.effective(),
                url: raw_url.to_string(),
                method: method.clone(),
                scheme: url.scheme().to_string(),
                size_download: downloaded_size,
                size_upload: if self.config.location {
                    body.len() as u64
                } else {
                    initial_upload_size
                },
                size_header,
                time_total: elapsed,
                num_redirects: redirects,
                num_connects: redirects + 1,
                num_headers: response.headers.len() as u32,
                remote_ip: response.remote_ip.clone().unwrap_or_default(),
                local_ip: response.local_ip.clone().unwrap_or_default(),
                local_port: response.local_port.unwrap_or(0),
                remote_port: url.port(),
                content_type: response.content_type().unwrap_or("").to_string(),
                filename_effective,
                redirect_url,
                header_json,
                http_version: strip_http(&response.http_version),
                urlnum: index,
                referer: referer.clone().unwrap_or_default(),
                exitcode,
                errormsg,
            };
            render_to(template, &ctx, stdout, stderr)?;
        }

        *wrote_any_transfer = true;

        if fail {
            return Err(CurlError::HttpError(response.status));
        }
        Ok(())
    }

    fn emit_error_write_out(
        &self,
        url: &Url,
        index: usize,
        error: &CurlError,
        method: &str,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<()> {
        let Some(template) = &self.config.write_out else {
            return Ok(());
        };
        let ctx = WriteOutContext {
            url_effective: url.effective(),
            url: url.effective(),
            method: method.to_string(),
            scheme: url.scheme().to_string(),
            exitcode: error.exit_code(),
            errormsg: error.to_string(),
            urlnum: index,
            ..Default::default()
        };
        render_to(template, &ctx, stdout, stderr)
    }

    fn build_multipart(&self) -> Result<(Vec<u8>, String)> {
        let mut builder = MultipartBuilder::new();
        for part in &self.config.forms {
            let fname_owned = part.filename.clone().or_else(|| {
                part.file
                    .as_ref()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            });
            let ct_owned = part
                .content_type
                .clone()
                .or_else(|| part.file.as_ref().map(|p| guess_mime(p)));
            if let Some(path) = &part.file {
                let mut file = fs::File::open(path)
                    .map_err(|err| CurlError::Read(format!("{}: {err}", path.display())))?;
                builder
                    .push_reader(
                        part.name.as_str(),
                        fname_owned.as_deref(),
                        ct_owned.as_deref(),
                        &mut file,
                    )
                    .map_err(|err| CurlError::Read(format!("{}: {err}", path.display())))?;
            } else {
                builder.push_bytes(
                    part.name.as_str(),
                    fname_owned.as_deref(),
                    ct_owned.as_deref(),
                    part.text.as_deref().unwrap_or("").as_bytes(),
                );
            }
        }
        Ok(builder.finish())
    }

    fn resolve_output_path(&self, target: &OutputTarget, index: usize, url: &Url) -> Option<PathBuf> {
        match target {
            OutputTarget::File(p) => {
                let path = expand_path(p, index);
                if path.is_relative() {
                    if let Some(dir) = &self.config.output_dir {
                        return Some(dir.join(path));
                    }
                }
                Some(path)
            }
            OutputTarget::RemoteName => {
                let name = remote_name_or_with(url, "curl_response", true);
                let mut comps = Path::new(&name).components();
                let safe_name = match (comps.next(), comps.next()) {
                    (Some(Component::Normal(c)), None) => PathBuf::from(c),
                    _ => PathBuf::from("curl_response"),
                };
                Some(match &self.config.output_dir {
                    Some(dir) => dir.join(safe_name),
                    None => safe_name,
                })
            }
            OutputTarget::Stdout | OutputTarget::Null => None,
        }
    }

    fn resume_offset(&self, index: usize, url: &Url) -> Result<Option<u64>> {
        let Some(value) = &self.config.continue_at else {
            return Ok(None);
        };
        if !self.config.upload_files.is_empty() {
            return Err(CurlError::UploadResume);
        }
        if value == "-" {
            let path = self
                .resolve_output_path(&self.output_target(index), index, url)
                .ok_or_else(|| CurlError::Usage("-C - requires a file output".into()))?;
            Ok(Some(fs::metadata(&path).map_or(0, |m| m.len())))
        } else {
            value
                .parse()
                .map(Some)
                .map_err(|_| CurlError::Usage(format!("invalid --continue-at value: {value}")))
        }
    }

    fn output_target(&self, index: usize) -> OutputTarget {
        if self.config.remote_name || self.config.remote_name_all {
            return OutputTarget::RemoteName;
        }
        self.config
            .outputs
            .get(index)
            .or_else(|| self.config.outputs.first())
            .cloned()
            .unwrap_or(OutputTarget::Stdout)
    }

    fn request_body_without_upload(&self) -> Result<Vec<u8>> {
        if self.config.data.len() == 1 {
            return resolve_data(&self.config.data[0]);
        }
        let mut out = Vec::new();
        for (i, part) in self.config.data.iter().enumerate() {
            if i > 0 { out.push(b'&'); }
            out.extend_from_slice(&resolve_data(part)?);
        }
        Ok(out)
    }

    fn base_headers(&mut self, url: &Url) -> crate::util::HeaderMap {
        let mut headers = crate::util::HeaderMap::new();
        let ua = self.config.user_agent.as_deref().unwrap_or(DEFAULT_USER_AGENT);
        if !ua.is_empty() {
            headers.set("User-Agent", ua);
        }
        headers.set("Accept", if self.config.json { "application/json" } else { "*/*" });
        if self.config.compressed {
            headers.set("Accept-Encoding", "br, zstd, gzip, deflate");
        }
        if let Some(time_cond) = &self.config.time_cond {
            let (name, value) = time_cond
                .strip_prefix('-')
                .map_or(("If-Modified-Since", time_cond.as_str()), |v| ("If-Unmodified-Since", v));
            headers.set(name, normalize_http_date(value));
        }
        if let Some(range) = &self.config.range {
            let suffix = if range.contains('-') { "" } else { "-" };
            headers.set("Range", format!("bytes={range}{suffix}"));
        }
        if !self.config.data.is_empty() && !self.config.get {
            let ct = if self.config.json { "application/json" } else { "application/x-www-form-urlencoded" };
            headers.set("Content-Type", ct);
        }
        if let Some(auth) = self.authorization(url) {
            headers.set("Authorization", auth);
        }
        if let Some(cookie) = self.cookie_header(url) {
            headers.set("Cookie", cookie);
        }
        for action in &self.config.headers {
            match action {
                HeaderAction::Set(name, value) => headers.set(name, value),
                HeaderAction::Remove(name) => headers.remove(name),
            }
        }
        headers
    }

    fn load_netrc(&self) -> Result<Option<netrc::Netrc>> {
        let path = self.config.netrc_file.clone().or_else(|| {
            std::env::var("HOME").ok().map(|h| PathBuf::from(h).join(".netrc"))
        });
        let Some(path) = path else {
            return if self.config.netrc_optional || self.config.netrc_file.is_none() {
                Ok(None)
            } else {
                Err(CurlError::Read("no netrc file path".into()))
            };
        };
        if !path.is_file() {
            return if self.config.netrc_file.is_some() && !self.config.netrc_optional {
                Err(CurlError::Read(format!("{}: netrc file not found", path.display())))
            } else {
                Ok(None)
            };
        }
        let file = fs::File::open(&path)
            .map_err(|err| CurlError::Read(format!("{}: {err}", path.display())))?;
        netrc::Netrc::parse(std::io::BufReader::new(file))
            .map(Some)
            .map_err(|err| CurlError::Read(format!("{}: {err:?}", path.display())))
    }

    fn netrc_machine(&self, host: &str) -> Option<&netrc::Machine> {
        let netrc = self.netrc.as_ref()?;
        netrc
            .hosts
            .iter()
            .find(|(m, _)| m.eq_ignore_ascii_case(host))
            .map(|(_, m)| m)
            .or(netrc.default.as_ref())
    }

    fn authorization(&self, url: &Url) -> Option<String> {
        if self.config.no_basic {
            return None;
        }
        let creds: Cow<'_, str> = if let Some(u) = self.config.user.as_deref() {
            (!u.is_empty()).then_some(Cow::Borrowed(u))?
        } else if let Some(u) = url.user() {
            (!u.is_empty()).then(|| Cow::Owned(format!("{u}:{}", url.password().as_deref().unwrap_or(""))))?
        } else if let Some(m) = self.netrc_machine(url.host()) {
            (!m.login.is_empty()).then(|| Cow::Owned(format!("{}:{}", m.login, m.password.as_deref().unwrap_or(""))))?
        } else {
            return None;
        };
        Some(basic_auth_header(&creds))
    }

    fn cookie_host(&self, url: &Url) -> String {
        self.config
            .headers
            .iter()
            .rev()
            .find_map(|a| match a {
                HeaderAction::Set(n, v) if n.eq_ignore_ascii_case("host") => {
                    Some(v.split(':').next().unwrap_or(v).to_ascii_lowercase())
                }
                _ => None,
            })
            .unwrap_or_else(|| url.host().to_ascii_lowercase())
    }

    fn cookie_header(&self, url: &Url) -> Option<String> {
        let cookie_host = self.cookie_host(url);
        let mut parts = self.cookies.header_for(&cookie_host, url.path(), url.is_https());
        if let Some(explicit) = self.config.cookie_header.as_ref().filter(|s| s.contains('=')) {
            // Preserve the user's literal formatting instead of re-serializing pairs.
            parts.push(explicit.clone());
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    fn verbose_request(&self, request: &HttpRequest, stderr: &mut dyn Write) {
        if !self.config.verbose {
            return;
        }
        let _ = writeln!(
            stderr,
            "*   Trying {}:{}...\n* Connected to {} ({}) port {}",
            request.url.host(),
            request.url.port(),
            request.url.host(),
            request.url.host(),
            request.url.port()
        );
        let _ = request.write_head(stderr, "> ", "\n", false);
        let _ = writeln!(stderr, ">");
        if !request.body.is_empty() {
            let _ = writeln!(stderr, "> [{} bytes data]", request.body.len());
        }
    }

    fn verbose_response(&self, response: &HttpResponse, stderr: &mut dyn Write) {
        if !self.config.verbose {
            return;
        }
        let _ = response.write_head(stderr, "< ", "\n");
        let _ = writeln!(stderr, "<");
    }

    fn trace_request(&self, request: &HttpRequest) {
        let Some(path) = &self.config.trace else {
            return;
        };
        let mut out = Vec::new();
        let _ = writeln!(
            out,
            "== Info: Trying {}:{}...\n=> Send header, {} bytes",
            request.url.host(),
            request.url.port(),
            request.headers.len()
        );
        let _ = request.write_head(&mut out, "=> Send header: ", "\n", false);
        let _ = append_file(path, &out);
    }

    fn trace_response(&self, response: &HttpResponse) {
        let Some(path) = &self.config.trace else {
            return;
        };
        let mut out = Vec::new();
        let _ = response.write_head(&mut out, "<= Recv header: ", "\n");
        let _ = append_file(path, &out);
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn response_header_json(response: &HttpResponse) -> String {
    let mut index_by_key: HashMap<String, usize> = HashMap::with_capacity(response.headers.len());
    let mut groups: Vec<(String, Vec<&str>)> = Vec::with_capacity(response.headers.len());
    for (name, value) in response.headers.iter() {
        let key = name.to_ascii_lowercase();
        if let Some(&idx) = index_by_key.get(&key) {
            groups[idx].1.push(value);
        } else {
            let idx = groups.len();
            index_by_key.insert(key.clone(), idx);
            groups.push((key, vec![value]));
        }
    }
    let mut out = String::from("{");
    for (index, (name, values)) in groups.iter().enumerate() {
        if index > 0 {
            out.push_str(",\n");
        }
        push_json_str(&mut out, name);
        out.push_str(":[");
        for (j, value) in values.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            push_json_str(&mut out, value);
        }
        out.push(']');
    }
    out.push_str("\n}");
    out
}

fn resolve_data(part: &DataPart) -> Result<Vec<u8>> {
    let (name, raw, from_file) = if part.urlencode {
        if let Some((n, r)) = part.value.split_once('=') {
            (n, r, false)
        } else if let Some((n, r)) = part.value.split_once('@') {
            (n, r, true)
        } else {
            ("", part.value.as_str(), false)
        }
    } else if let Some(path) = part.at_file.then(|| part.value.strip_prefix('@')).flatten() {
        ("", path, true)
    } else {
        ("", part.value.as_str(), false)
    };
    let mut bytes = if from_file {
        fs::read(raw).map_err(|e| CurlError::Read(format!("{raw}: {e}")))?
    } else {
        raw.as_bytes().to_vec()
    };
    if !part.binary {
        bytes.retain(|b| *b != b'\r' && *b != b'\n');
    }
    if part.urlencode {
        bytes = percent_encode(&bytes, true).into_bytes();
    }
    if name.is_empty() {
        return Ok(bytes);
    }
    let mut out = Vec::with_capacity(name.len() + 1 + bytes.len());
    out.extend_from_slice(name.as_bytes());
    out.push(b'=');
    out.extend_from_slice(&bytes);
    Ok(out)
}

fn decode_body(body: Vec<u8>, encoding: &str, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    if let Some(res) = crate::util::decode_gzip_deflate_bounded(&body, encoding, max_bytes) {
        return res;
    }
    match encoding.trim().to_ascii_lowercase().as_str() {
        "br" => crate::util::read_bounded(
            brotli::Decompressor::new(body.as_slice(), 4096),
            max_bytes,
        ),
        "zstd" => {
            let dec = ruzstd::decoding::StreamingDecoder::new(body.as_slice())
                .map_err(std::io::Error::other)?;
            crate::util::read_bounded(dec, max_bytes)
        }
        _ => Ok(body),
    }
}

fn header_byte_len(response: &HttpResponse) -> u64 {
    struct CountingWriter(u64);
    impl Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut counter = CountingWriter(0);
    let _ = response.write_head(&mut counter, "", response.newline);
    counter.0 + response.newline.len() as u64
}

fn strip_http(version: &str) -> String {
    version
        .strip_prefix("HTTP/")
        .unwrap_or(version)
        .to_string()
}

fn expand_path(path: &Path, index: usize) -> PathBuf {
    let text = path.to_string_lossy();
    if text.contains("#1") {
        PathBuf::from(text.replace("#1", &(index + 1).to_string()))
    } else {
        path.to_path_buf()
    }
}

fn ensure_parent_dirs(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| CurlError::Write(format!("{}: {e}", path.display())))?;
        }
    }
    Ok(())
}

fn write_file(path: &Path, contents: &[u8]) -> Result<()> {
    fs::write(path, contents)
        .map_err(|e| CurlError::Write(format!("{}: {e}", path.display())))
}

fn append_file(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| CurlError::Write(format!("{}: {e}", path.display())))?;
    file.write_all(contents)
        .map_err(|e| CurlError::Write(format!("{}: {e}", path.display())))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    secure: bool,
    expires: i64,
    host_only: bool,
    created: u64,
}

impl Cookie {
    fn is_expired(&self, now: i64) -> bool {
        self.expires != 0 && self.expires <= now
    }

    fn matches(&self, host: &str, path: &str, secure_ok: bool) -> bool {
        if self.name.is_empty() || (self.secure && !secure_ok) {
            return false;
        }
        let (h, d) = (host.as_bytes(), self.domain.as_bytes());
        let domain_ok = h.eq_ignore_ascii_case(d)
            || (!self.host_only
                && h.len() > d.len()
                && h[h.len() - d.len() - 1] == b'.'
                && h[h.len() - d.len()..].eq_ignore_ascii_case(d));
        let path_ok = path == self.path
            || (path.starts_with(&self.path)
                && (self.path.ends_with('/') || path.as_bytes().get(self.path.len()) == Some(&b'/')));
        domain_ok && path_ok
    }
}

fn domain_matches_request_host(request_host: &str, domain: &str) -> bool {
    if domain.is_empty() || domain.contains("..") || domain.ends_with('.') {
        return false;
    }
    let is_ip = request_host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok();
    if request_host.eq_ignore_ascii_case(domain) {
        return true;
    }
    if is_ip || !domain.contains('.') {
        return false;
    }
    let (h, d) = (request_host.as_bytes(), domain.as_bytes());
    h.len() > d.len()
        && h[h.len() - d.len() - 1] == b'.'
        && h[h.len() - d.len()..].eq_ignore_ascii_case(d)
}

#[derive(Debug, Default, Clone)]
struct CookieJar {
    /// Indexed by lowercased domain -> `(path, name) -> Cookie` for O(1) insert/delete
    /// and O(D_labels + C_host) request matching instead of O(C^2) / O(M * C) linear scans.
    by_domain: std::collections::HashMap<String, std::collections::HashMap<(String, String), Cookie>>,
    next_id: u64,
}

impl CookieJar {
    fn load_netscape(&mut self, path: &Path) -> Result<()> {
        let Ok(text) = fs::read_to_string(path) else {
            return Ok(());
        };
        for line in text.lines().map(str::trim_end).filter(|l| !l.is_empty()) {
            let line = match line.strip_prefix("#HttpOnly_") {
                Some(rest) => rest,
                None if line.starts_with('#') => continue,
                None => line,
            };
            let fields: Vec<&str> = if line.contains('\t') {
                line.split('\t').collect()
            } else {
                line.split_whitespace().collect()
            };
            if fields.len() < 7 {
                continue;
            }
            self.insert(Cookie {
                domain: fields[0].trim_start_matches('.').to_string(),
                host_only: !fields[1].eq_ignore_ascii_case("TRUE"),
                path: fields[2].to_string(),
                secure: fields[3].eq_ignore_ascii_case("TRUE"),
                expires: fields[4].parse().unwrap_or(0),
                name: fields[5].to_string(),
                value: fields[6..].join("\t"),
                created: 0,
            });
        }
        Ok(())
    }

    fn store(&mut self, request_host: &str, url: &Url, response: &HttpResponse) {
        for value in response.headers.get_all("set-cookie") {
            let Ok(c) = cookie::Cookie::parse(value) else {
                continue;
            };
            if c.name().is_empty() {
                continue;
            }
            let explicit_domain = match c.domain().filter(|d| !d.is_empty()) {
                Some(raw) => {
                    if raw.starts_with("..") {
                        continue;
                    }
                    let dom = raw.trim_start_matches('.');
                    if !domain_matches_request_host(request_host, dom) {
                        continue;
                    }
                    Some(dom.to_string())
                }
                None => None,
            };
            let expires = if let Some(max_age) = c.max_age() {
                let ts = now_unix().saturating_add(max_age.whole_seconds());
                if ts == 0 { -1 } else { ts }
            } else if let Some(cookie::Expiration::DateTime(t)) = c.expires() {
                let ts = t.unix_timestamp();
                if ts == 0 { -1 } else { ts }
            } else {
                0
            };
            self.insert(Cookie {
                name: c.name().to_string(),
                value: c.value().to_string(),
                host_only: explicit_domain.is_none(),
                domain: explicit_domain.unwrap_or_else(|| request_host.to_string()),
                path: c.path().map_or_else(|| default_cookie_path(url.path()), str::to_string),
                secure: c.secure().unwrap_or(false),
                expires,
                created: 0,
            });
        }
    }

    fn insert(&mut self, mut cookie: Cookie) {
        let domain_key = cookie.domain.to_ascii_lowercase();
        let entry_key = (cookie.path.clone(), cookie.name.clone());
        if cookie.is_expired(now_unix()) {
            if let Some(bucket) = self.by_domain.get_mut(&domain_key) {
                bucket.remove(&entry_key);
                if bucket.is_empty() {
                    self.by_domain.remove(&domain_key);
                }
            }
            return;
        }
        if cookie.created == 0 {
            self.next_id = self.next_id.wrapping_add(1);
            cookie.created = self.next_id;
        }
        self.by_domain
            .entry(domain_key)
            .or_default()
            .insert(entry_key, cookie);
    }

    fn header_for(&self, host: &str, path: &str, secure_ok: bool) -> Vec<String> {
        if self.by_domain.is_empty() {
            return Vec::new();
        }
        let now = now_unix();
        let host_lower = host.to_ascii_lowercase();
        let mut matching: Vec<&Cookie> = Vec::new();
        let mut cur = host_lower.as_str();
        loop {
            if let Some(bucket) = self.by_domain.get(cur) {
                for c in bucket.values() {
                    if !c.is_expired(now) && c.matches(host, path, secure_ok) {
                        matching.push(c);
                    }
                }
            }
            match cur.find('.') {
                Some(dot) => cur = &cur[dot + 1..],
                None => break,
            }
        }
        matching.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.created.cmp(&b.created)));
        matching.into_iter().map(|c| format!("{}={}", c.name, c.value)).collect()
    }

    fn write_netscape(&self, path: &Path) -> Result<()> {
        use std::fmt::Write as _;
        let mut out = String::from(
            "# Netscape HTTP Cookie File\n\
             # https://curl.se/docs/http-cookies.html\n\
             # This file was generated by libcurl! Edit at your own risk.\n\n",
        );
        let now = now_unix();
        let mut active: Vec<&Cookie> = self
            .by_domain
            .values()
            .flat_map(|bucket| bucket.values())
            .filter(|c| !c.is_expired(now))
            .collect();
        active.sort_by_key(|c| c.created);
        for c in active {
            let dot = if c.host_only { "" } else { "." };
            let _ = writeln!(
                out,
                "{dot}{}\t{}\t{}\t{}\t{}\t{}\t{}",
                c.domain,
                if c.host_only { "FALSE" } else { "TRUE" },
                c.path,
                if c.secure { "TRUE" } else { "FALSE" },
                c.expires,
                c.name,
                c.value
            );
        }
        write_file(path, out.as_bytes())
    }
}

const MAX_EXPANDED_URLS: usize = 10_000;

/// Expands curl-style URL globbing (`{a,b}` and `[1-3]`), unless `-g` was used.
pub(crate) fn expand_urls(urls: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for url in urls {
        if out.len() >= MAX_EXPANDED_URLS {
            break;
        }
        expand_one_parsed(url, &mut out);
    }
    if out.is_empty() { urls.to_vec() } else { out }
}

enum GlobSegment<'a> {
    Literal(&'a str),
    Choices(Vec<String>),
}

/// Precompute matching closing delimiter positions in a single O(L) pass so
/// unclosed `{` / `[` never trigger O(L^2) tail rescans.
fn build_close_map(input: &str) -> std::collections::HashMap<usize, usize> {
    let bytes = input.as_bytes();
    let mut stack: Vec<(usize, u8)> = Vec::new();
    let mut map = std::collections::HashMap::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'{' => stack.push((i, b'}')),
            b'[' => stack.push((i, b']')),
            b'}' | b']' => {
                if let Some(&(open_pos, expected)) = stack.last()
                    && bytes[i] == expected
                {
                    stack.pop();
                    map.insert(open_pos, i);
                } else if let Some(pos) = stack.iter().rposition(|&(_, exp)| exp == bytes[i]) {
                    let (open_pos, _) = stack.remove(pos);
                    map.insert(open_pos, i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    map
}

fn expand_one_parsed(url: &str, out: &mut Vec<String>) {
    if out.len() >= MAX_EXPANDED_URLS {
        return;
    }
    let close_map = build_close_map(url);
    let bytes = url.as_bytes();
    let mut segments: Vec<GlobSegment<'_>> = Vec::new();
    let mut lit_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if (bytes[i] == b'{' || bytes[i] == b'[')
            && let Some(&close_pos) = close_map.get(&i)
        {
            let close_ch = if bytes[i] == b'{' { '}' } else { ']' };
            let expanded = match bytes[i] {
                b'{' => scan_group_bounded(url, i, close_pos, close_ch)
                    .filter(|parts| parts.len() > 1),
                b'[' => scan_group_bounded(url, i, close_pos, close_ch).and_then(|parts| {
                    if parts.len() > 1 {
                        Some(parts.into_iter().map(|s| s.trim().to_string()).collect())
                    } else {
                        expand_range(&parts[0])
                    }
                }),
                _ => None,
            };
            if let Some(values) = expanded {
                if lit_start < i {
                    segments.push(GlobSegment::Literal(&url[lit_start..i]));
                }
                segments.push(GlobSegment::Choices(values));
                i = close_pos + 1;
                lit_start = i;
                continue;
            }
        }
        i += 1;
    }
    if lit_start < url.len() {
        segments.push(GlobSegment::Literal(&url[lit_start..]));
    }
    if segments.iter().all(|s| matches!(s, GlobSegment::Literal(_))) {
        out.push(url.to_string());
        return;
    }
    let mut scratch = String::with_capacity(url.len());
    emit_glob_segments(&segments, 0, &mut scratch, out);
}

fn emit_glob_segments(
    segments: &[GlobSegment<'_>],
    idx: usize,
    scratch: &mut String,
    out: &mut Vec<String>,
) {
    if out.len() >= MAX_EXPANDED_URLS {
        return;
    }
    if idx >= segments.len() {
        out.push(scratch.clone());
        return;
    }
    match &segments[idx] {
        GlobSegment::Literal(lit) => {
            let saved = scratch.len();
            scratch.push_str(lit);
            emit_glob_segments(segments, idx + 1, scratch, out);
            scratch.truncate(saved);
        }
        GlobSegment::Choices(values) => {
            for val in values {
                if out.len() >= MAX_EXPANDED_URLS {
                    return;
                }
                let saved = scratch.len();
                scratch.push_str(val);
                emit_glob_segments(segments, idx + 1, scratch, out);
                scratch.truncate(saved);
            }
        }
    }
}

fn scan_group_bounded(input: &str, start: usize, end: usize, close: char) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut chars = input[start + 1..=end].char_indices();
    while let Some((off, ch)) = chars.next() {
        if ch == '\\' {
            cur.push(ch);
            if let Some((_, next)) = chars.next() {
                cur.push(next);
            }
            continue;
        }
        if start + 1 + off == end && ch == close && depth == 0 {
            parts.push(cur);
            return Some(parts);
        }
        match ch {
            '{' | '[' => {
                depth += 1;
                cur.push(ch);
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if depth == 0 => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    None
}

fn stepped_range(
    a: i64,
    b: i64,
    step: i64,
    mut fmt: impl FnMut(i64) -> Option<String>,
) -> Option<Vec<String>> {
    let delta = if a <= b { step } else { -step };
    let mut out = Vec::new();
    let mut v = a;
    while if delta > 0 { v <= b } else { v >= b } {
        if out.len() >= MAX_EXPANDED_URLS {
            break;
        }
        out.push(fmt(v)?);
        v = match v.checked_add(delta) {
            Some(next) => next,
            None => break,
        };
    }
    Some(out)
}

fn expand_range(body: &str) -> Option<Vec<String>> {
    let (range, step) = match body.split_once(':') {
        Some((range, step)) => (range, step.parse::<i64>().ok()?),
        None => (body, 1),
    };
    let (start, end) = range.split_once('-')?;
    let step = step.max(1);
    let width = start.len().max(end.len());
    if let (Ok(a), Ok(b)) = (start.parse::<i64>(), end.parse::<i64>()) {
        return stepped_range(a, b, step, |v| Some(format!("{v:0width$}")));
    }
    let a = start.chars().next()? as i64;
    let b = end.chars().next()? as i64;
    stepped_range(a, b, step, |v| char::from_u32(v as u32).map(|c| c.to_string()))
}

fn uppercase_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push(b'%');
            out.push(bytes[i + 1].to_ascii_uppercase());
            out.push(bytes[i + 2].to_ascii_uppercase());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).expect("uppercasing ASCII hex preserves UTF-8")
}

fn parse_http_date(value: &str) -> Option<SystemTime> {
    let s = value.trim();
    if let Ok(t) = httpdate::parse_http_date(s) {
        return Some(t);
    }
    // Retry without weekday (handles wrong-weekday Last-Modified headers in curl tests)
    // or curl `-z` weekday-less format like `"dec 12 12:00:00 1999 GMT"`.
    let tail = if let Some((_, rest)) = s.split_once(", ") {
        Cow::Borrowed(rest)
    } else {
        let parts: Vec<&str> = s.split_whitespace().collect();
        let [mon, day, hms, year, tz] = parts.as_slice() else {
            return None;
        };
        if !tz.eq_ignore_ascii_case("GMT") || mon.len() != 3 || !mon.is_ascii() {
            return None;
        }
        let day: u8 = day.parse().ok()?;
        let mon = format!(
            "{}{}",
            mon[..1].to_ascii_uppercase(),
            mon[1..].to_ascii_lowercase()
        );
        Cow::Owned(format!("{day:02} {mon} {year} {hms} GMT"))
    };
    ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
        .into_iter()
        .find_map(|wd| httpdate::parse_http_date(&format!("{wd}, {tail}")).ok())
}

fn normalize_http_date(value: &str) -> String {
    parse_http_date(value)
        .map(httpdate::fmt_http_date)
        .unwrap_or_else(|| value.to_string())
}

fn default_cookie_path(request_path: &str) -> String {
    match request_path.rfind('/') {
        Some(i) if i > 0 => request_path[..i].to_string(),
        _ => "/".to_string(),
    }
}

/// `curl --help` text for the supported subset.
pub fn help_text() -> String {
    format!(
        "Usage: curl [options...] <url>\n\
         nanocell-curl {VERSION} - light curl-compatible HTTP client\n\
         Common options: -d -f -H -i -I -L -o -O -s -u -v -w -X\n\
         --version Show version\n\
         See https://curl.se/docs/manpage.html for the full curl manual.\n"
    )
}

/// `curl --version` text.
pub fn version_text() -> String {
    format!(
        "curl {VERSION} (nanocell-curl) wasi:http/0.3.0\n\
         Release-Date: 2026-12-14\n\
         Protocols: http https\n\
         Features: IPv6\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::parse_args;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct MockTransport {
        responses: Arc<Mutex<Vec<HttpResponse>>>,
        requests: Arc<Mutex<Vec<HttpRequest>>>,
    }

    impl MockTransport {
        fn new(responses: Vec<HttpResponse>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses)),
                requests: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl Transport for MockTransport {
        fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
            self.requests.lock().unwrap().push(request);
            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                return Err(CurlError::EmptyReply);
            }
            Ok(responses.remove(0))
        }
    }

    fn response(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        let mut map = crate::util::HeaderMap::new();
        for (name, value) in headers {
            map.append(*name, *value);
        }
        HttpResponse {
            http_version: "HTTP/1.1".to_string(),
            status,
            reason: "OK".to_string(),
            headers: map,
            body: body.as_bytes().to_vec(),
            remote_ip: Some("127.0.0.1".to_string()),
            local_ip: Some("127.0.0.1".to_string()),
            local_port: Some(12345),
            informational: Vec::new(),
            newline: "\r\n",
        }
    }

    fn run(args: &[&str], responses: Vec<HttpResponse>) -> (i32, String, String, MockTransport) {
        let config = parse_args(args.iter().copied()).unwrap();
        let transport = MockTransport::new(responses);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut client = Client::new(config, transport.clone());
        let code = match client.run(&mut out, &mut err) {
            Ok(()) => 0,
            Err(e) => e.exit_code(),
        };
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
            transport,
        )
    }

    #[test]
    fn get_writes_body() {
        let (code, out, err, t) = run(
            &["http://example.com/x"],
            vec![response(200, &[], "hello")],
        );
        assert_eq!(code, 0);
        assert_eq!(out, "hello");
        assert!(err.is_empty());
        assert_eq!(t.requests.lock().unwrap()[0].method, "GET");
    }

    #[test]
    fn include_writes_headers() {
        let (code, out, _, _) = run(
            &["-i", "http://example.com/x"],
            vec![response(200, &[("X-Test", "yes")], "body")],
        );
        assert_eq!(code, 0);
        assert!(out.starts_with("HTTP/1.1 200 OK\r\nX-Test: yes\r\n\r\nbody"));
    }

    #[test]
    fn head_has_no_body() {
        let (code, out, _, _) = run(
            &["-I", "http://example.com/x"],
            vec![response(200, &[("Content-Length", "10")], "")],
        );
        assert_eq!(code, 0);
        assert!(out.ends_with("\r\n\r\n"));
        assert!(!out.contains("body"));
    }

    #[test]
    fn post_sends_data_and_content_type() {
        let (code, _, _, t) = run(
            &["-d", "a=1", "http://example.com/x"],
            vec![response(200, &[], "")],
        );
        assert_eq!(code, 0);
        let req = t.requests.lock().unwrap()[0].clone();
        assert_eq!(req.method, "POST");
        assert_eq!(req.body.as_ref(), b"a=1");
        assert_eq!(
            req.headers.get("content-type"),
            Some("application/x-www-form-urlencoded")
        );
    }

    #[test]
    fn basic_auth_header_is_sent() {
        let (_, _, _, t) = run(
            &["-u", "user:pass", "http://example.com/x"],
            vec![response(200, &[], "")],
        );
        let req = t.requests.lock().unwrap()[0].clone();
        assert_eq!(
            req.headers.get("authorization"),
            Some("Basic dXNlcjpwYXNz")
        );
    }

    #[test]
    fn follows_redirect_and_switches_post_to_get() {
        let (code, out, _, t) = run(
            &["-L", "-d", "a=1", "http://example.com/x"],
            vec![
                response(302, &[("Location", "/next")], ""),
                response(200, &[], "done"),
            ],
        );
        assert_eq!(code, 0);
        assert_eq!(out, "done");
        let requests = t.requests.lock().unwrap();
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[1].method, "GET");
        assert!(requests[1].body.is_empty());
    }

    #[test]
    fn too_many_redirects_is_an_error() {
        let (code, _, _, _) = run(
            &["-L", "--max-redirs", "0", "http://example.com/x"],
            vec![response(302, &[("Location", "/next")], "")],
        );
        assert_eq!(code, 47);
    }

    #[test]
    fn fail_does_not_write_body() {
        let (code, out, _, _) = run(
            &["-f", "http://example.com/x"],
            vec![response(404, &[], "nope")],
        );
        assert_eq!(code, 22);
        assert!(out.is_empty());
    }

    #[test]
    fn fail_with_body_writes_body() {
        let (code, out, _, _) = run(
            &["--fail-with-body", "http://example.com/x"],
            vec![response(500, &[], "nope")],
        );
        assert_eq!(code, 22);
        assert_eq!(out, "nope");
    }

    #[test]
    fn write_out_after_body() {
        let (code, out, _, _) = run(
            &[
                "-w",
                " [%{http_code} %{size_download} %{num_redirects}]",
                "http://example.com/x",
            ],
            vec![response(200, &[], "hello")],
        );
        assert_eq!(code, 0);
        assert_eq!(out, "hello [200 5 0]");
    }

    #[test]
    fn get_moves_data_to_query() {
        let (code, _, _, t) = run(
            &["-G", "-d", "a=1&b=2", "http://example.com/x"],
            vec![response(200, &[], "")],
        );
        assert_eq!(code, 0);
        let req = t.requests.lock().unwrap()[0].clone();
        assert_eq!(req.method, "GET");
        assert_eq!(req.url.query(), Some("a=1&b=2"));
        assert!(req.body.is_empty());
    }

    #[test]
    fn cookies_are_stored_and_sent() {
        let (_, _, _, t) = run(
            &["-L", "http://example.com/x"],
            vec![
                response(
                    302,
                    &[("Location", "/next"), ("Set-Cookie", "sid=abc; Path=/")],
                    "",
                ),
                response(200, &[], "ok"),
            ],
        );
        let requests = t.requests.lock().unwrap();
        assert_eq!(requests[1].headers.get("cookie"), Some("sid=abc"));
    }

    #[test]
    fn gzip_body_is_decoded() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"hello gzip").unwrap();
        let compressed = encoder.finish().unwrap();
        let mut resp = response(200, &[("Content-Encoding", "gzip")], "");
        resp.body = compressed;
        let (code, out, _, _) = run(
            &["--compressed", "http://example.com/x"],
            vec![resp],
        );
        assert_eq!(code, 0);
        assert_eq!(out, "hello gzip");
    }

    #[test]
    fn headers_from_cli_override_defaults() {
        let (_, _, _, t) = run(
            &[
                "-H",
                "Accept: text/plain",
                "-H",
                "X-Test: yes",
                "http://example.com/x",
            ],
            vec![response(200, &[], "")],
        );
        let req = t.requests.lock().unwrap()[0].clone();
        assert_eq!(req.headers.get("accept"), Some("text/plain"));
        assert_eq!(req.headers.get("x-test"), Some("yes"));
        assert_eq!(req.headers.get_all("accept").count(), 1);
    }

    #[test]
    fn cookie_jar_validates_domains_and_handles_expiry_removal() {
        let mut jar = CookieJar::default();
        let evil = Url::parse("http://evil.com/path").unwrap();
        let resp_bad = response(
            200,
            &[
                ("Set-Cookie", "stolen=1; Domain=victim.com; Path=/"),
                ("Set-Cookie", "tld=1; Domain=.com; Path=/"),
                ("Set-Cookie", "sub=1; Domain=evil.com; Path=/"),
            ],
            "",
        );
        jar.store("evil.com", &evil, &resp_bad);
        assert!(jar.header_for("victim.com", "/", false).is_empty());
        assert!(jar.header_for("other.com", "/", false).is_empty());
        assert_eq!(jar.header_for("evil.com", "/", false), vec!["sub=1"]);

        // IP address must not match partial suffix domain.
        let ip_url = Url::parse("http://127.0.0.1/").unwrap();
        let resp_ip = response(200, &[("Set-Cookie", "p=1; Domain=.0.0.1; Path=/")], "");
        jar.store("127.0.0.1", &ip_url, &resp_ip);
        assert!(jar.header_for("127.0.0.1", "/", false).is_empty());

        // Max-Age=0 expires immediately AND removes the previously stored cookie.
        let resp_del = response(200, &[("Set-Cookie", "sub=; Domain=evil.com; Path=/; Max-Age=0")], "");
        jar.store("evil.com", &evil, &resp_del);
        assert!(jar.header_for("evil.com", "/", false).is_empty());

        // Already-expired cookie in jar is skipped by header_for.
        jar.by_domain
            .entry("evil.com".into())
            .or_default()
            .insert(
                ("/".into(), "old".into()),
                Cookie {
                    name: "old".into(),
                    value: "v".into(),
                    domain: "evil.com".into(),
                    path: "/".into(),
                    secure: false,
                    expires: now_unix(),
                    host_only: true,
                    created: 99,
                },
            );
        assert!(jar.header_for("evil.com", "/", false).is_empty());
    }

    #[test]
    fn uppercase_percent_preserves_utf8() {
        assert_eq!(uppercase_percent("café%2f日本語%ab"), "café%2F日本語%AB");
        assert_eq!(uppercase_percent("%é%zz"), "%é%zz");
    }

    #[test]
    fn post303_preserves_post_on_303() {
        let (code, out, _, t) = run(
            &["-L", "--post303", "-d", "k=v", "http://example.com/a"],
            vec![
                response(303, &[("Location", "/b")], ""),
                response(200, &[], "ok"),
            ],
        );
        assert_eq!(code, 0);
        assert_eq!(out, "ok");
        let reqs = t.requests.lock().unwrap();
        assert_eq!(reqs[1].method, "POST");
        assert_eq!(reqs[1].body.as_ref(), b"k=v");
    }
}
