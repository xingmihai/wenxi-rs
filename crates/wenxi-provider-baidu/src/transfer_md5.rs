//! Port of `lib/data/transfer_md5.dart` (Baidu transfer MD5 probing).

use std::collections::HashMap;

use base64::Engine;
use regex::Regex;

use wenxi_core::error::AppResult;
use wenxi_core::rapid_transfer::content_md5;
use wenxi_http::{HttpResult, JsonHttp};

use crate::http_helpers::form_pairs;

/// Only dedicated whole-content headers qualify. An arbitrary ETag can identify
/// a multipart upload, a preview, or an encrypted object instead of the file.
pub fn md5_from_headers(response: &HttpResult) -> Option<String> {
    for key in ["content-md5", "x-bs-meta-md5", "x-bce-content-md5"] {
        let raw = response.header(key).trim().to_string();
        if let Some(hex) = content_md5(Some(&raw)) {
            return Some(hex);
        }
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(raw.as_bytes()) {
            if bytes.len() == 16 {
                return Some(hex::encode(bytes));
            }
        }
    }
    None
}

fn url_digest(uri: &url::Url) -> Option<String> {
    for (key, value) in uri.query_pairs() {
        if matches!(
            key.as_ref(),
            "md5" | "content-md5" | "content_md5" | "x-bce-content-md5"
        ) {
            if let Some(digest) = content_md5(Some(value.as_ref())) {
                return Some(digest);
            }
        }
    }
    None
}

fn redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Probe a Baidu download URL for a whole-content MD5 without downloading it.
pub async fn probe_transfer_md5(
    http: &JsonHttp,
    url: &str,
    headers: &HashMap<String, String>,
    size: i64,
) -> AppResult<Option<String>> {
    let mut current = url.to_string();
    for _redirects in 0..=4 {
        let Ok(uri) = url::Url::parse(&current) else {
            return Ok(None);
        };
        let host = uri.host_str().unwrap_or("").to_lowercase();
        let allowed = uri.scheme() == "https"
            && uri.username().is_empty()
            && uri.password().is_none()
            && (host == "baidu.com"
                || host.ends_with(".baidu.com")
                || host == "baidupcs.com"
                || host.ends_with(".baidupcs.com"));
        if !allowed {
            return Ok(None);
        }
        let head = http
            .request("HEAD", &current, None, headers, false, None)
            .await?;
        if redirect_status(head.status) {
            let location = head.header("location");
            if location.is_empty() {
                return Ok(None);
            }
            let next = uri.join(&location)?;
            current = next.to_string();
            continue;
        }
        if head.successful() && head.header("content-length").trim() == size.to_string() {
            if let Some(hash) = md5_from_headers(&head).or_else(|| url_digest(&uri)) {
                return Ok(Some(hash));
            }
        }
        // peek is streamed and bounded even if the CDN ignores the Range header.
        let range = http.peek(&current, headers, 256 * 1024, false).await?;
        static TOTAL: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let re = TOTAL.get_or_init(|| Regex::new(r"^bytes 0-\d+/(\d+)$").unwrap());
        let total = re
            .captures(&range.header("content-range"))
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_string());
        let matches = (range.status == 206 && total == Some(size.to_string()))
            || (range.status == 200 && range.header("content-length").trim() == size.to_string());
        if matches {
            return Ok(md5_from_headers(&range).or_else(|| url_digest(&uri)));
        }
        return Ok(None);
    }
    Ok(None)
}

/// Helper used by callers that build a Baidu share transfer cleanup body.
pub fn form_filelist(path: &str) -> String {
    let encoded = serde_json::to_string(&vec![path]).unwrap_or_default();
    form_pairs(&[("filelist".to_string(), encoded)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_from_content_headers() {
        let mut response = HttpResult::new(200, "");
        response.headers.insert(
            "content-md5".to_string(),
            vec!["900150983CD24FB0D6963F7D28E17F72".to_string()],
        );
        assert_eq!(
            md5_from_headers(&response).as_deref(),
            Some("900150983cd24fb0d6963f7d28e17f72")
        );
        let mut base64_response = HttpResult::new(200, "");
        base64_response.headers.insert(
            "x-bs-meta-md5".to_string(),
            vec!["kAFQmDzST7DWlj99KOF/cg==".to_string()],
        );
        assert_eq!(
            md5_from_headers(&base64_response).as_deref(),
            Some("900150983cd24fb0d6963f7d28e17f72")
        );
        let empty = HttpResult::new(200, "");
        assert_eq!(md5_from_headers(&empty), None);
        let mut etag = HttpResult::new(200, "");
        etag.headers
            .insert("etag".to_string(), vec!["abc".to_string()]);
        assert_eq!(md5_from_headers(&etag), None);
    }

    #[test]
    fn digest_from_query_parameters() {
        let uri = url::Url::parse("https://d.pcs.baidu.com/file?md5=ABC&x=1").unwrap();
        assert_eq!(url_digest(&uri), None);
        let uri =
            url::Url::parse("https://d.pcs.baidu.com/file?content_md5=900150983cd24fb0d6963f7d28e17f72")
                .unwrap();
        assert_eq!(
            url_digest(&uri).as_deref(),
            Some("900150983cd24fb0d6963f7d28e17f72")
        );
    }
}
