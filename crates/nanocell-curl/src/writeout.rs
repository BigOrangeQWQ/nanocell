use std::io::Write;
use std::time::Duration;

use crate::error::{CurlError, Result};

/// Values exposed to `--write-out` templates.
#[derive(Debug, Clone, Default)]
pub struct WriteOutContext {
    pub http_code: u16,
    pub url_effective: String,
    pub url: String,
    pub method: String,
    pub scheme: String,
    pub size_download: u64,
    pub size_upload: u64,
    pub size_header: u64,
    pub size_delivered: u64,
    pub time_total: Duration,
    pub time_connect: Duration,
    pub time_pretransfer: Duration,
    pub time_starttransfer: Duration,
    pub time_posttransfer: Duration,
    pub num_redirects: u32,
    pub num_connects: u32,
    pub num_headers: u32,
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_ip: String,
    pub local_port: u16,
    pub content_type: String,
    pub filename_effective: String,
    pub redirect_url: String,
    pub http_version: String,
    pub exitcode: i32,
    pub errormsg: String,
    pub urlnum: usize,
    pub referer: String,
    pub header_json: String,
}

/// Expands a `--write-out` template directly to `stdout`/`stderr`, honoring
/// `%{onerror}`, `%{stdout}`, and `%{stderr}` stream directives in one pass.
pub fn render_to(
    template: &str,
    ctx: &WriteOutContext,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<()> {
    if template.contains("%{onerror}") && ctx.exitcode == 0 {
        return Ok(());
    }
    let bytes = template.as_bytes();
    let mut i = 0;
    let mut to_stderr = false;
    let write_err = |e: std::io::Error| CurlError::Write(e.to_string());
    while i < bytes.len() {
        let sink: &mut dyn Write = if to_stderr { stderr } else { stdout };
        if bytes[i] == b'\\' {
            if let Some(&next) = bytes.get(i + 1) {
                match next {
                    b'n' => sink.write_all(b"\n").map_err(write_err)?,
                    b'r' => sink.write_all(b"\r").map_err(write_err)?,
                    b't' => sink.write_all(b"\t").map_err(write_err)?,
                    b'\\' => sink.write_all(b"\\").map_err(write_err)?,
                    other => sink.write_all(&[b'\\', other]).map_err(write_err)?,
                }
                i += 2;
                continue;
            }
        }
        if bytes[i] == b'%' && bytes.get(i + 1) == Some(&b'{') {
            if let Some(close) = template[i + 2..].find('}') {
                let name = &template[i + 2..i + 2 + close];
                match name {
                    "onerror" => {}
                    "stderr" => to_stderr = true,
                    "stdout" => to_stderr = false,
                    _ => write_var(name, ctx, sink)?,
                }
                i += 2 + close + 1;
                continue;
            }
        }
        let start = i;
        i += 1;
        while i < bytes.len() && bytes[i] != b'\\' && bytes[i] != b'%' {
            i += 1;
        }
        sink.write_all(&bytes[start..i]).map_err(write_err)?;
    }
    Ok(())
}

/// Expands a `--write-out` template into a `String`.
///
/// Unknown variables are rejected, matching curl's behaviour of failing with
/// exit code 2 rather than silently producing confusing output.
pub fn render(template: &str, ctx: &WriteOutContext) -> Result<String> {
    let mut out = Vec::with_capacity(template.len() + 32);
    let mut err = Vec::new();
    render_to(template, ctx, &mut out, &mut err)?;
    out.extend_from_slice(&err);
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn write_var(name: &str, ctx: &WriteOutContext, out: &mut dyn Write) -> Result<()> {
    let res = match name {
        "http_code" | "response_code" => write!(out, "{}", ctx.http_code),
        "url_effective" => out.write_all(ctx.url_effective.as_bytes()),
        "url" => out.write_all(ctx.url.as_bytes()),
        "method" => out.write_all(ctx.method.as_bytes()),
        "scheme" => out.write_all(ctx.scheme.as_bytes()),
        "size_download" => write!(out, "{}", ctx.size_download),
        "size_upload" => write!(out, "{}", ctx.size_upload),
        "size_header" => write!(out, "{}", ctx.size_header),
        "size_delivered" => write!(out, "{}", ctx.size_delivered),
        "time_total" => write!(out, "{:.6}", ctx.time_total.as_secs_f64()),
        "time_connect" => write!(out, "{:.6}", ctx.time_connect.as_secs_f64()),
        "time_pretransfer" => write!(out, "{:.6}", ctx.time_pretransfer.as_secs_f64()),
        "time_starttransfer" => write!(out, "{:.6}", ctx.time_starttransfer.as_secs_f64()),
        "time_posttransfer" => write!(out, "{:.6}", ctx.time_posttransfer.as_secs_f64()),
        "num_redirects" => write!(out, "{}", ctx.num_redirects),
        "num_connects" => write!(out, "{}", ctx.num_connects),
        "num_headers" => write!(out, "{}", ctx.num_headers),
        "remote_ip" => out.write_all(ctx.remote_ip.as_bytes()),
        "remote_port" => write!(out, "{}", ctx.remote_port),
        "local_ip" => out.write_all(ctx.local_ip.as_bytes()),
        "local_port" => write!(out, "{}", ctx.local_port),
        "content_type" => out.write_all(ctx.content_type.as_bytes()),
        "filename_effective" => out.write_all(ctx.filename_effective.as_bytes()),
        "redirect_url" => out.write_all(ctx.redirect_url.as_bytes()),
        "http_version" => out.write_all(ctx.http_version.as_bytes()),
        "exitcode" => write!(out, "{}", ctx.exitcode),
        "errormsg" => out.write_all(ctx.errormsg.as_bytes()),
        "urlnum" => write!(out, "{}", ctx.urlnum),
        "referer" => out.write_all(ctx.referer.as_bytes()),
        "header_json" => out.write_all(ctx.header_json.as_bytes()),
        other => {
            return Err(CurlError::Usage(format!(
                "unknown --write-out variable: '{other}'"
            )));
        }
    };
    res.map_err(|e| CurlError::Write(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> WriteOutContext {
        WriteOutContext {
            http_code: 204,
            url_effective: "http://example.com/x".to_string(),
            size_download: 12,
            time_total: Duration::from_millis(1500),
            num_redirects: 2,
            remote_ip: "127.0.0.1".to_string(),
            content_type: "text/plain".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn expands_known_variables_and_escapes() {
        let out = render(
            "%{http_code} %{size_download} %{num_redirects}\\n%{url_effective}\\t%{time_total}",
            &ctx(),
        )
        .unwrap();
        assert_eq!(
            out,
            "204 12 2\nhttp://example.com/x\t1.500000"
        );
    }

    #[test]
    fn unknown_variable_is_an_error() {
        assert!(matches!(
            render("%{nope}", &ctx()),
            Err(CurlError::Usage(_))
        ));
    }

    #[test]
    fn trailing_percent_and_backslash_are_literal() {
        assert_eq!(render("100%", &ctx()).unwrap(), "100%");
        assert_eq!(render("a\\b", &ctx()).unwrap(), "a\\b");
        assert_eq!(render("%{", &ctx()).unwrap(), "%{");
    }
}
