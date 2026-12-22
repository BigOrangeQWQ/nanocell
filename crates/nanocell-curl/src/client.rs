use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::error::{format_error, CurlError, Result};
use crate::options::{parse_args, Config, DataPart, FailMode, HeaderAction, OutputTarget};
use crate::transport::{HttpRequest, HttpResponse, Transport};
use crate::url::Url;
use crate::util::{
    base64_encode, decode_gzip_deflate, encode_multipart, follow_redirect, guess_mime,
    percent_encode, unique_path, MultipartPart,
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
        print!("{}", help_text());
        return 0;
    }
    if config.version {
        print!("{}", version_text());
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
    let mut client = Client::new(config, transport);
    match client.run(stdout, stderr) {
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
                let mut urls = Vec::new();
                for _ in &self.config.upload_files {
                    urls.push(first.clone());
                }
                urls.extend(self.config.urls.iter().skip(1).cloned());
                self.config.urls = urls;
            }
        }
        for path in &self.config.cookie_files {
            self.cookies.load_netscape(path)?;
        }
        if self.config.netrc {
            self.netrc = self.load_netrc()?;
        }
        let mut first_error = None;
        for (index, raw_url) in self.config.urls.clone().iter().enumerate() {
            let result = self.transfer(index, raw_url, stdout, stderr);
            if let Err(err) = &result {
                if first_error.is_none() {
                    first_error = Some(err.clone());
                }
                if !self.config.silent || self.config.show_error {
                    let _ = stderr.write_all(format_error(err).as_bytes());
                    self.reported_error = true;
                }
                if self.config.fail_early {
                    return Err(first_error.unwrap());
                }
            }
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
        let mut body = if let Some(path) = &upload_path {
            fs::read(path)
                .map_err(|e| CurlError::Read(format!("{}: {e}", path.display())))?
        } else if !self.config.forms.is_empty() {
            let (multipart_body, boundary) = self.build_multipart()?;
            multipart_boundary = Some(boundary);
            multipart_body
        } else {
            self.request_body_without_upload()?
        };
        let mut redirect_url = String::new();
        let mut dump_blocks = Vec::new();
        let mut include_blocks = Vec::new();

        if self.config.get && !body.is_empty() {
            let data = String::from_utf8_lossy(&body).into_owned();
            let query = match url.query() {
                Some(q) if !q.is_empty() => format!("{q}&{data}"),
                _ => data,
            };
            url.set_query(Some(query.clone()).filter(|q| !q.is_empty()));
            body.clear();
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
        let response = loop {
            let request = HttpRequest {
                method: method.clone(),
                url: url.clone(),
                headers: headers.clone(),
                body: body.clone(),
                request_target: self.config.request_target.clone(),
                allow_http09: self.config.allow_http09,
                suppress_host: self.config.suppress_host,
                version: self.config.http_version,
                connect_timeout: self.config.connect_timeout,
                max_time: self.config.max_time,
            };
            self.trace_request(&request);
            self.verbose_request(&request, stderr);
            let resp = match self.transport.send(request) {
                Ok(response) => response,
                Err(error) => {
                    self.emit_error_write_out(&url, index, &error, &method, stdout, stderr)?;
                    return Err(error);
                }
            };
            self.cookies.store(&url, &resp);
            self.trace_response(&resp);
            self.verbose_response(&resp, stderr);
            for informational in &resp.informational {
                dump_blocks.extend_from_slice(informational);
                include_blocks.extend_from_slice(informational);
            }
            let response_headers = render_headers(&resp);
            dump_blocks.extend_from_slice(&response_headers);
            include_blocks.extend_from_slice(&response_headers);

            let downgrade = resp.status == 303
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
            break resp;
        };
        let mut output_body = response.body.clone();
        if self.config.compressed && !self.config.head {
            if let Some(encoding) = response.headers.get("content-encoding") {
                output_body = decode_body(&output_body, encoding)
                    .map_err(|e| CurlError::BadEncoding(e.to_string()))?;
            }
        }
        if let Some(limit) = self.config.max_filesize {
            let header_length = response
                .headers
                .get("content-length")
                .and_then(|value| value.trim().parse::<u64>().ok());
            if header_length.is_some_and(|length| length > limit)
                || output_body.len() as u64 > limit
            {
                return Err(CurlError::FileSize(limit));
            }
        }

        if let Some(time_cond) = &self.config.time_cond {
            if !time_cond.starts_with('-') {
                if let (Some(cond), Some(last_modified)) = (
                    http_date_seconds(&normalize_http_date(time_cond)),
                    response
                        .headers
                        .get("last-modified")
                        .and_then(http_date_seconds),
                ) {
                    if last_modified <= cond {
                        output_body.clear();
                    }
                }
            }
        }

        if resume_from.is_some() && response.status != 206 {
            return Err(CurlError::RangeError);
        }
        let header_block = render_headers(&response);
        let fail = match self.config.fail {
            FailMode::None => false,
            FailMode::Fail | FailMode::FailWithBody => response.status >= 400,
        };

        if let Some(path) = &self.config.dump_headers {
            if path.as_os_str() == "-" {
                stdout
                    .write_all(&dump_blocks)
                    .map_err(|e| CurlError::Write(e.to_string()))?;
            } else {
                write_file(path, &dump_blocks)?;
            }
        }

        let target = self.output_target(index);
        let mut filename_effective = String::new();
        if !(fail && self.config.fail == FailMode::Fail) {
            let mut payload = Vec::new();
            if (self.config.include || self.config.show_headers)
                && response.http_version != "HTTP/0.9"
            {
                payload.extend_from_slice(&include_blocks);
            }
            if !self.config.head {
                payload.extend_from_slice(&output_body);
            }
            match &target {
                OutputTarget::Stdout => {
                    stdout
                        .write_all(&payload)
                        .map_err(|e| CurlError::Write(e.to_string()))?;
                }
                OutputTarget::Null => {}
                OutputTarget::File(_) | OutputTarget::RemoteName => {
                    let mut path = self.resolve_output_path(&target, index, &url).unwrap();
                    if self.config.no_clobber {
                        path = unique_path(&path, '.');
                    }
                    if self.config.create_dirs {
                        ensure_parent_dirs(&path)?;
                    }
                    write_file(&path, &payload)?;
                    filename_effective = path.display().to_string();
                }
            }
        }

        let elapsed = started.elapsed();
        let (exitcode, errormsg) = if fail {
            let err = CurlError::HttpError(response.status);
            (err.exit_code(), err.to_string())
        } else {
            (0, String::new())
        };
        let ctx = WriteOutContext {
            http_code: response.status,
            url_effective: url.effective(),
            url: raw_url.to_string(),
            method: method.clone(),
            scheme: url.scheme().to_string(),
            size_download: output_body.len() as u64,
            size_upload: body.len() as u64,
            size_header: header_block.len() as u64,
            size_delivered: output_body.len() as u64,
            time_total: elapsed,
            time_connect: elapsed,
            time_pretransfer: elapsed,
            time_starttransfer: elapsed,
            time_posttransfer: elapsed,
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
            header_json: response_header_json(&response),
            http_version: strip_http(&response.http_version),
            urlnum: index,
            referer: referer.clone().unwrap_or_default(),
            exitcode,
            errormsg,
        };
        if let Some(template) = &self.config.write_out {
            render_to(template, &ctx, stdout, stderr)?;
        }

        if let Some(path) = &self.config.cookie_jar {
            self.cookies.write_netscape(path)?;
        }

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
        let mut owned: Vec<(String, Option<String>, Option<String>, Vec<u8>)> =
            Vec::with_capacity(self.config.forms.len());
        for part in &self.config.forms {
            let (data, filename, ct) = if let Some(path) = &part.file {
                let data = fs::read(path)
                    .map_err(|err| CurlError::Read(format!("{}: {err}", path.display())))?;
                let filename = part
                    .filename
                    .clone()
                    .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()));
                let ct = part.content_type.clone().or_else(|| Some(guess_mime(path)));
                (data, filename, ct)
            } else {
                (
                    part.text.clone().unwrap_or_default().into_bytes(),
                    part.filename.clone(),
                    part.content_type.clone(),
                )
            };
            owned.push((part.name.clone(), filename, ct, data));
        }
        let parts: Vec<MultipartPart<'_>> = owned
            .iter()
            .map(|(name, filename, ct, data)| MultipartPart {
                name,
                filename: filename.as_deref(),
                content_type: ct.as_deref(),
                data,
            })
            .collect();
        Ok(encode_multipart(&parts))
    }

    fn resolve_output_path(&self, target: &OutputTarget, index: usize, url: &Url) -> Option<PathBuf> {
        let mut path = match target {
            OutputTarget::File(p) => expand_path(p, index),
            OutputTarget::RemoteName => PathBuf::from(url.remote_name()),
            OutputTarget::Stdout | OutputTarget::Null => return None,
        };
        if path.is_relative() {
            if let Some(dir) = &self.config.output_dir {
                path = dir.join(path);
            }
        }
        Some(path)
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
                .ok_or_else(|| CurlError::Usage("-C - requires a file output".to_string()))?;
            let offset = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
            Ok(Some(offset))
        } else {
            let offset = value.parse::<u64>().map_err(|_| {
                CurlError::Usage(format!("invalid --continue-at value: {value}"))
            })?;
            Ok(Some(offset))
        }
    }

    fn output_target(&self, index: usize) -> OutputTarget {
        if self.config.remote_name || self.config.remote_name_all {
            return OutputTarget::RemoteName;
        }
        if let Some(target) = self.config.outputs.get(index) {
            return target.clone();
        }
        if let Some(target) = self.config.outputs.first() {
            return target.clone();
        }
        OutputTarget::Stdout
    }

    fn request_body_without_upload(&self) -> Result<Vec<u8>> {
        if self.config.data.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for (i, part) in self.config.data.iter().enumerate() {
            if i > 0 {
                out.push(b'&');
            }
            out.extend_from_slice(&resolve_data(part)?);
        }
        Ok(out)
    }

    fn base_headers(&mut self, url: &Url) -> crate::util::HeaderMap {
        let mut headers = crate::util::HeaderMap::new();
        let user_agent = match &self.config.user_agent {
            Some(value) => value.clone(),
            None => DEFAULT_USER_AGENT.to_string(),
        };
        if !user_agent.is_empty() {
            headers.set("User-Agent", user_agent);
        }
        headers.set("Accept", "*/*");
        if self.config.compressed {
            headers.set("Accept-Encoding", "br, zstd, gzip, deflate");
        }
        if let Some(time_cond) = &self.config.time_cond {
            let (name, value) = if let Some(value) = time_cond.strip_prefix('-') {
                ("If-Unmodified-Since", value)
            } else {
                ("If-Modified-Since", time_cond.as_str())
            };
            headers.set(name, normalize_http_date(value));
        }
        if let Some(range) = &self.config.range {
            let range = if range.contains('-') {
                range.clone()
            } else {
                format!("{range}-")
            };
            headers.set("Range", format!("bytes={range}"));
        }
        if !self.config.data.is_empty() {
            if !self.config.get {
                if self.config.json {
                    headers.set("Content-Type", "application/json");
                } else {
                    headers.set(
                        "Content-Type",
                        "application/x-www-form-urlencoded",
                    );
                }
            }
        }
        if self.config.json {
            headers.set("Accept", "application/json");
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
            std::env::var("HOME")
                .ok()
                .map(|home| PathBuf::from(home).join(".netrc"))
        });
        let Some(path) = path else {
            return if self.config.netrc_optional || self.config.netrc_file.is_none() {
                Ok(None)
            } else {
                Err(CurlError::Read("no netrc file path".to_string()))
            };
        };
        if !path.is_file() {
            return if self.config.netrc_file.is_some() && !self.config.netrc_optional {
                Err(CurlError::Read(format!(
                    "{}: netrc file not found",
                    path.display()
                )))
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
            .find(|(machine, _)| machine.eq_ignore_ascii_case(host))
            .map(|(_, machine)| machine)
            .or(netrc.default.as_ref())
    }

    fn authorization(&self, url: &Url) -> Option<String> {
        if self.config.no_basic {
            return None;
        }
        let credentials = if let Some(user) = &self.config.user {
            if user.is_empty() {
                return None;
            }
            user.clone()
        } else if let Some(user) = url.user() {
            if user.is_empty() {
                return None;
            }
            format!(
                "{}:{}",
                user,
                url.password().as_deref().unwrap_or("")
            )
        } else if let Some(machine) = self.netrc_machine(url.host()) {
            if machine.login.is_empty() {
                return None;
            }
            format!(
                "{}:{}",
                machine.login,
                machine.password.as_deref().unwrap_or("")
            )
        } else {
            return None;
        };
        let credentials = if credentials.contains(':') {
            credentials
        } else {
            format!("{credentials}:")
        };
        Some(format!(
            "Basic {}",
            base64_encode(credentials.as_bytes())
        ))
    }

    fn cookie_header(&self, url: &Url) -> Option<String> {
        let mut parts = Vec::new();
        let cookie_host = self
            .config
            .headers
            .iter()
            .rev()
            .find_map(|action| match action {
                HeaderAction::Set(name, value) if name.eq_ignore_ascii_case("host") => {
                    Some(value.split(':').next().unwrap_or(value).to_ascii_lowercase())
                }
                _ => None,
            })
            .unwrap_or_else(|| url.host().to_ascii_lowercase());
        parts.extend(self.cookies.header_for(
            &cookie_host,
            url.path(),
            url.is_https(),
        ));
        if let Some(explicit) = &self.config.cookie_header {
            if explicit.contains('=') {
                // Preserve the user's literal formatting (including the space
                // after `;` choices) instead of re-serializing the pairs.
                parts.push(explicit.clone());
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("; "))
        }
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
    let mut groups: Vec<(String, Vec<&str>)> = Vec::new();
    for (name, value) in response.headers.iter() {
        let key = name.to_ascii_lowercase();
        if let Some((_, values)) = groups.iter_mut().find(|(existing, _)| *existing == key) {
            values.push(value);
        } else {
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
    } else if part.at_file {
        match part.value.strip_prefix('@') {
            Some(path) => ("", path, true),
            None => ("", part.value.as_str(), false),
        }
    } else {
        ("", part.value.as_str(), false)
    };

    let bytes = if from_file {
        fs::read(raw).map_err(|e| CurlError::Read(format!("{raw}: {e}")))?
    } else {
        raw.as_bytes().to_vec()
    };
    let bytes = if part.binary {
        bytes
    } else {
        bytes
            .into_iter()
            .filter(|b| *b != b'\r' && *b != b'\n')
            .collect()
    };
    let bytes = if part.urlencode {
        percent_encode(&bytes, true).into_bytes()
    } else {
        bytes
    };
    if name.is_empty() {
        Ok(bytes)
    } else {
        let mut out = Vec::with_capacity(name.len() + 1 + bytes.len());
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        out.extend_from_slice(&bytes);
        Ok(out)
    }
}

fn decode_body(body: &[u8], encoding: &str) -> std::io::Result<Vec<u8>> {
    if let Some(res) = decode_gzip_deflate(body, encoding) {
        return res;
    }
    let mut out = Vec::new();
    match encoding.trim().to_ascii_lowercase().as_str() {
        "br" => brotli::Decompressor::new(body, 4096).read_to_end(&mut out)?,
        "zstd" => ruzstd::decoding::StreamingDecoder::new(body)
            .map_err(std::io::Error::other)?
            .read_to_end(&mut out)?,
        _ => return Ok(body.to_vec()),
    };
    Ok(out)
}

fn render_headers(response: &HttpResponse) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = response.write_head(&mut out, "", response.newline);
    out.extend_from_slice(response.newline.as_bytes());
    out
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

#[derive(Debug, Default, Clone)]
struct CookieJar {
    cookies: Vec<Cookie>,
    next_id: u64,
}

impl CookieJar {
    fn load_netscape(&mut self, path: &Path) -> Result<()> {
        let Ok(text) = fs::read_to_string(path) else {
            return Ok(());
        };
        for line in text.lines() {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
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
            let domain = fields[0].trim_start_matches('.').to_string();
            let include_sub = fields[1].eq_ignore_ascii_case("TRUE");
            let path = fields[2].to_string();
            let secure = fields[3].eq_ignore_ascii_case("TRUE");
            let expires = fields[4].parse::<i64>().unwrap_or(0);
            let name = fields[5].to_string();
            let value = fields[6..].join("\t");
            self.insert(Cookie {
                name,
                value,
                domain,
                path,
                secure,
                expires,
                host_only: !include_sub,
                created: 0,
            });
        }
        Ok(())
    }

    fn store(&mut self, url: &Url, response: &HttpResponse) {
        for value in response.headers.get_all("set-cookie") {
            let Ok(cookie) = cookie::Cookie::parse(value) else {
                continue;
            };
            let name = cookie.name().to_string();
            if name.is_empty() {
                continue;
            }
            let domain = cookie
                .domain()
                .map(|domain| domain.trim_start_matches('.').to_string());
            let host_only = domain.is_none();
            let domain = domain.unwrap_or_else(|| url.host().to_ascii_lowercase());
            let path = cookie
                .path()
                .map(str::to_string)
                .unwrap_or_else(|| default_cookie_path(url.path()));
            let expires = cookie
                .expires()
                .and_then(|expiration| match expiration {
                    cookie::Expiration::DateTime(time) => Some(time.unix_timestamp()),
                    cookie::Expiration::Session => None,
                })
                .or_else(|| {
                    cookie.max_age().map(|age| {
                        cookie::time::OffsetDateTime::now_utc().unix_timestamp()
                            + age.whole_seconds()
                    })
                })
                .unwrap_or(0);
            let secure = cookie.secure().unwrap_or(false);
            self.insert(Cookie {
                name,
                value: cookie.value().to_string(),
                domain,
                path,
                secure,
                expires,
                host_only,
                created: 0,
            });
        }
    }

    fn insert(&mut self, mut cookie: Cookie) {
        if cookie.expires != 0
            && cookie.expires
                < cookie::time::OffsetDateTime::now_utc().unix_timestamp()
        {
            return;
        }
        if cookie.created == 0 {
            self.next_id = self.next_id.wrapping_add(1);
            cookie.created = self.next_id;
        }
        if let Some(existing) = self.cookies.iter_mut().find(|existing| {
            existing.name == cookie.name
                && existing.domain.eq_ignore_ascii_case(&cookie.domain)
                && existing.path == cookie.path
        }) {
            *existing = cookie;
        } else {
            self.cookies.push(cookie);
        }
    }

    fn header_for(&self, host: &str, path: &str, secure_ok: bool) -> Vec<String> {
        let h = host.as_bytes();
        let mut matching: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|cookie| {
                if cookie.name.is_empty() || (cookie.secure && !secure_ok) {
                    return false;
                }
                let d = cookie.domain.as_bytes();
                let domain_ok = h.eq_ignore_ascii_case(d)
                    || (!cookie.host_only
                        && h.len() > d.len()
                        && h[h.len() - d.len() - 1] == b'.'
                        && h[h.len() - d.len()..].eq_ignore_ascii_case(d));
                let path_ok = path == cookie.path
                    || (path.starts_with(&cookie.path)
                        && (cookie.path.ends_with('/')
                            || path.as_bytes().get(cookie.path.len()) == Some(&b'/')));
                domain_ok && path_ok
            })
            .collect();
        matching.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then(a.created.cmp(&b.created))
        });
        matching
            .into_iter()
            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            .collect()
    }

    fn write_netscape(&self, path: &Path) -> Result<()> {
        let mut out = String::new();
        out.push_str("# Netscape HTTP Cookie File\n");
        out.push_str("# https://curl.se/docs/http-cookies.html\n");
        out.push_str("# This file was generated by libcurl! Edit at your own risk.\n\n");
        let now = cookie::time::OffsetDateTime::now_utc().unix_timestamp();
        for cookie in &self.cookies {
            if cookie.expires != 0 && cookie.expires < now {
                continue;
            }
            let domain = if cookie.host_only {
                cookie.domain.clone()
            } else {
                format!(".{}", cookie.domain)
            };
            out.push_str(&format!(
                "{domain}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                if cookie.host_only { "FALSE" } else { "TRUE" },
                cookie.path,
                if cookie.secure { "TRUE" } else { "FALSE" },
                cookie.expires,
                cookie.name,
                cookie.value
            ));
        }
        fs::write(path, out)
            .map_err(|e| CurlError::Write(format!("{}: {e}", path.display())))
    }
}

/// Expands curl-style URL globbing (`{a,b}` and `[1-3]`), unless `-g` was used.
pub(crate) fn expand_urls(urls: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for url in urls {
        expand_one(url, 0, &mut out);
    }
    if out.is_empty() {
        urls.to_vec()
    } else {
        out
    }
}

fn expand_one(url: &str, start: usize, out: &mut Vec<String>) {
    let bytes = url.as_bytes();
    let mut index = start;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        let expanded = match bytes[index] {
            b'{' => matching(url, index, '{', '}').and_then(|end| {
                let parts = split_top_level(&url[index + 1..end], ',');
                (parts.len() > 1).then_some((end, parts))
            }),
            b'[' => matching(url, index, '[', ']')
                .and_then(|end| expand_range(&url[index + 1..end]).map(|v| (end, v))),
            _ => None,
        };
        if let Some((end, values)) = expanded {
            for value in values {
                let mut next = String::with_capacity(url.len());
                next.push_str(&url[..index]);
                next.push_str(&value);
                next.push_str(&url[end + 1..]);
                expand_one(&next, index + value.len(), out);
            }
            return;
        }
        index += 1;
    }
    out.push(url.to_string());
}

fn matching(input: &str, start: usize, open: char, close: char) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut depth = 0usize;
    let mut index = start;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        let ch = bytes[index] as char;
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

fn split_top_level(input: &str, delimiter: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut escaped = false;
    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                current.push(ch);
            }
            '{' | '[' => {
                depth += 1;
                current.push(ch);
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            _ if ch == delimiter && depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    parts.push(current);
    parts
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
        out.push(fmt(v)?);
        v += delta;
    }
    Some(out)
}

fn expand_range(body: &str) -> Option<Vec<String>> {
    if body.contains(',') {
        return Some(
            split_top_level(body, ',')
                .into_iter()
                .map(|piece| piece.trim().to_string())
                .collect(),
        );
    }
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
    let mut out = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            out.push('%');
            out.push((bytes[index + 1] as char).to_ascii_uppercase());
            out.push((bytes[index + 2] as char).to_ascii_uppercase());
            index += 3;
        } else {
            out.push(bytes[index] as char);
            index += 1;
        }
    }
    out
}

fn normalize_http_date(value: &str) -> String {
    let format = time::macros::format_description!(
        "[month repr:short] [day] [hour]:[minute]:[second] [year] GMT"
    );
    let mut normalized = value.trim().to_string();
    if let Some(first) = normalized.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    let Ok(parsed) = time::PrimitiveDateTime::parse(&normalized, &format) else {
        return value.to_string();
    };
    const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[parsed.weekday().number_days_from_monday() as usize],
        parsed.day(),
        MONTHS[parsed.month() as usize - 1],
        parsed.year(),
        parsed.hour(),
        parsed.minute(),
        parsed.second()
    )
}

fn http_date_seconds(value: &str) -> Option<i64> {
    let format = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    let parsed = time::PrimitiveDateTime::parse(value.trim(), &format).ok()?;
    Some(parsed.assume_utc().unix_timestamp())
}

fn default_cookie_path(request_path: &str) -> String {
    if request_path == "/" || request_path.is_empty() {
        return "/".to_string();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(index) => request_path[..index].to_string(),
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
        assert_eq!(req.body, b"a=1");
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
}
