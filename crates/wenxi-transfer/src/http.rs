//! Port of the relevant parts of `lib/download/transfer_http.dart`.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::Value;

use wenxi_core::downloads::RemoteIdentity;
use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::models::DownloadSpec;

#[derive(Debug, Clone)]
pub struct Probe {
    pub identity: RemoteIdentity,
    pub hls: bool,
    pub range_supported: bool,
    pub host: Option<String>,
    pub content_type: String,
}

impl Probe {
    pub fn from_response(
        code: u16,
        headers: &HashMap<String, String>,
        hls_path: bool,
        probe_bytes: i64,
        host: Option<String>,
    ) -> AppResult<Self> {
        let get = |k: &str| headers.get(k).cloned().unwrap_or_default();
        if code == 416 && get("content-range") == "bytes */0" {
            return Ok(Self {
                identity: RemoteIdentity::new(0, Some(get("etag")), Some(get("last-modified"))),
                hls: false,
                range_supported: false,
                host,
                content_type: String::new(),
            });
        }
        if !(200..300).contains(&code) {
            return Err(download_http_exception(code, &get("retry-after")));
        }
        let mut total = get("content-length").trim().parse::<i64>().unwrap_or(0);
        if code == 206 {
            let range = get("content-range");
            let re = regex::Regex::new(r"(?i)^bytes 0-(\d+)/(\d+)$").unwrap();
            let caps = re
                .captures(range.trim())
                .ok_or_else(|| AppError::new("服务器返回的文件范围无效"))?;
            let end: i64 = caps[1].parse().unwrap_or(-1);
            total = caps[2].parse().unwrap_or(-1);
            let length = get("content-length").trim().parse::<i64>().ok();
            let expected_end = if total < probe_bytes { total } else { probe_bytes } - 1;
            require(
                probe_bytes > 0
                    && total > 0
                    && end == expected_end
                    && (length.is_none() || length == Some(end + 1)),
                "服务器返回的文件范围无效",
            )?;
        }
        let content_type = get("content-type").to_lowercase();
        Ok(Self {
            identity: RemoteIdentity::new(
                total,
                Some(get("etag")),
                Some(get("last-modified")),
            ),
            hls: hls_path || content_type.contains("mpegurl"),
            range_supported: code == 206,
            host,
            content_type,
        })
    }
}

#[derive(Debug, Clone)]
pub struct DownloadHttpException {
    pub status: u16,
    pub retry_after: Option<Duration>,
    pub exhausted: bool,
}

impl DownloadHttpException {
    pub fn new(status: u16, retry_after: Option<Duration>) -> Self {
        Self { status, retry_after, exhausted: false }
    }

    pub fn message(&self) -> String {
        if self.status == 429 {
            "服务器请求过于频繁，请稍后重试".to_string()
        } else {
            format!("服务器返回 {}", self.status)
        }
    }

    pub fn may_refresh(&self) -> bool {
        matches!(self.status, 401 | 403 | 410)
    }

    pub fn into_app_error(self) -> AppError {
        let mut error = AppError::new(self.message())
            .kind(ErrorKind::HttpStatus)
            .status(self.status);
        error.retryable = !self.exhausted
            && matches!(self.status, 408 | 425 | 429 | 500 | 502 | 503 | 504);
        error
    }
}

pub fn download_http_exception(status: u16, retry_after: &str) -> AppError {
    DownloadHttpException::new(status, parse_retry_after(Some(retry_after))).into_app_error()
}

pub fn parse_retry_after(header: Option<&str>) -> Option<Duration> {
    let header = header?;
    let trimmed = header.trim();
    if let Ok(seconds) = trimmed.parse::<i64>() {
        if seconds >= 0 {
            return Some(Duration::from_secs(seconds as u64));
        }
    }
    httpdate::parse_http_date(trimmed)
        .ok()
        .and_then(|date| date.duration_since(std::time::SystemTime::now()).ok())
        .or(Some(Duration::ZERO))
}

pub fn retryable_download_error(error: &AppError) -> bool {
    error.retryable
        || matches!(error.status, Some(408 | 425 | 429 | 500 | 502 | 503 | 504))
}

pub fn download_retry_delay(attempt: i64, error: &AppError) -> Duration {
    let normal = Duration::from_secs(match attempt.clamp(0, 2) {
        0 => 2,
        1 => 5,
        _ => 10,
    });
    let server = error
        .retry_after
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs);
    match server {
        Some(server) if server > normal => server,
        _ => normal,
    }
}

/// Build a reqwest client suitable for downloads (no automatic decompression,
/// no redirects? redirects are followed and headers preserved by reqwest).
pub fn download_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .read_timeout(Duration::from_secs(45))
        .redirect(reqwest::redirect::Policy::limited(10))
        .user_agent("Dart/3.9 (dart:io)")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Headers from a DownloadSpec, normalized to lower-case keys for lookups.
pub fn spec_headers(spec: &DownloadSpec) -> HashMap<String, String> {
    spec.headers
        .iter()
        .map(|(k, v)| (k.to_lowercase(), v.clone()))
        .collect()
}

/// Fetch a small text resource (HLS playlist, etc.) with the spec headers.
pub async fn text_download(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<String, String>,
) -> AppResult<(String, String)> {
    let mut request = client.get(url);
    for (k, v) in headers {
        request = request.header(k, v);
    }
    let response = request.send().await.map_err(wenxi_http::map_reqwest_error)?;
    let status = response.status().as_u16();
    let final_url = response.url().to_string();
    if !(200..300).contains(&status) {
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        return Err(download_http_exception(status, retry_after));
    }
    let text = response.text().await.map_err(wenxi_http::map_reqwest_error)?;
    Ok((text, final_url))
}

/// Merge headers as JSON object (for diagnostics / download request options).
pub fn headers_json(headers: &HashMap<String, String>) -> Value {
    serde_json::json!(headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_retry_after_seconds() {
        assert_eq!(parse_retry_after(Some("3")), Some(Duration::from_secs(3)));
        assert_eq!(parse_retry_after(None), None);
    }

    #[test]
    fn probe_parses_range_response() {
        let mut headers = HashMap::new();
        headers.insert("content-length".into(), "1".into());
        headers.insert("content-range".into(), "bytes 0-0/100".into());
        headers.insert("etag".into(), "\"abc\"".into());
        let probe = Probe::from_response(206, &headers, false, 1, None).unwrap();
        assert_eq!(probe.identity.total, 100);
        assert!(probe.range_supported);
    }
}
