use std::time::Duration;

use crate::error::{CurlError, Result};
use crate::util::format_seconds;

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
    pub num_retries: u32,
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
    pub stderr: String,
    pub stdout: String,
    pub header_json: String,
    pub json: String,
}

/// Expands a `--write-out` template.
///
/// Unknown variables are rejected, matching curl's behaviour of failing with
/// exit code 2 rather than silently producing confusing output.
pub fn render(template: &str, ctx: &WriteOutContext) -> Result<String> {
    let mut out = String::with_capacity(template.len() + 32);
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if let Some(next) = bytes.get(i + 1) {
                match next {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'\\' => out.push('\\'),
                    other => {
                        out.push('\\');
                        out.push(*other as char);
                    }
                }
                i += 2;
                continue;
            }
        }
        if bytes[i] == b'%' && bytes.get(i + 1) == Some(&b'{') {
            if let Some(close) = template[i + 2..].find('}') {
                let name = &template[i + 2..i + 2 + close];
                out.push_str(&lookup(name, ctx)?);
                i += 2 + close + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    Ok(out)
}

fn lookup(name: &str, ctx: &WriteOutContext) -> Result<String> {
    let value = match name {
        "http_code" | "response_code" => ctx.http_code.to_string(),
        "url_effective" => ctx.url_effective.clone(),
        "url" => ctx.url.clone(),
        "method" => ctx.method.clone(),
        "scheme" => ctx.scheme.clone(),
        "size_download" => ctx.size_download.to_string(),
        "size_upload" => ctx.size_upload.to_string(),
        "size_header" => ctx.size_header.to_string(),
        "size_delivered" => ctx.size_delivered.to_string(),
        "time_total" => format_seconds(ctx.time_total),
        "time_connect" => format_seconds(ctx.time_connect),
        "time_pretransfer" => format_seconds(ctx.time_pretransfer),
        "time_starttransfer" => format_seconds(ctx.time_starttransfer),
        "time_posttransfer" => format_seconds(ctx.time_posttransfer),
        "num_redirects" => ctx.num_redirects.to_string(),
        "num_connects" => ctx.num_connects.to_string(),
        "num_headers" => ctx.num_headers.to_string(),
        "remote_ip" => ctx.remote_ip.clone(),
        "remote_port" => ctx.remote_port.to_string(),
        "local_ip" => ctx.local_ip.clone(),
        "local_port" => ctx.local_port.to_string(),
        "content_type" => ctx.content_type.clone(),
        "filename_effective" => ctx.filename_effective.clone(),
        "redirect_url" => ctx.redirect_url.clone(),
        "http_version" => ctx.http_version.clone(),
        "exitcode" => ctx.exitcode.to_string(),
        "errormsg" => ctx.errormsg.clone(),
        "urlnum" => ctx.urlnum.to_string(),
        "referer" => ctx.referer.clone(),
        "header_json" => ctx.header_json.clone(),
        other => {
            return Err(CurlError::Usage(format!(
                "unknown --write-out variable: '{other}'"
            )));
        }
    };
    Ok(value)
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
