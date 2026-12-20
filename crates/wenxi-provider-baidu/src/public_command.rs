//! Port of `lib/data/providers/baidu_public_command.dart`.
//!
//! Reads the published document as data; page scripts are never executed.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use regex::Regex;
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::models::now_millis;
use wenxi_http::JsonHttp;

use crate::uc_command::extract;

pub const PAGE_URL: &str = "https://www.yuque.com/xwpzs/fbdtqk/tc7tfdy07d1cerae";
pub const MAXIMUM_BYTES: usize = 1024 * 1024;

const DESKTOP_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

fn unavailable() -> AppError {
    AppError::new("每日口令页面暂不可用")
}

fn redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

pub struct BaiduPublicCommandSource {
    http: JsonHttp,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl BaiduPublicCommandSource {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            clock: Arc::new(now_millis),
        }
    }

    pub fn with_clock(
        http: JsonHttp,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self { http, clock }
    }

    pub fn extract(page: &str) -> AppResult<String> {
        extract(page)
    }

    pub async fn read(&self) -> AppResult<String> {
        match tokio::time::timeout(Duration::from_secs(12), self.read_inner()).await {
            Ok(result) => result,
            Err(_) => Err(unavailable()),
        }
    }

    async fn read_inner(&self) -> AppResult<String> {
        // The public markdown export also carries the full document in appData
        // when Yuque serves an HTML shell instead of a plain markdown response.
        let mut url = format!("{}/markdown?_t={}", PAGE_URL, (self.clock)());
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_USER_AGENT.to_string());
        headers.insert(
            "Accept".to_string(),
            "text/html, text/markdown;q=0.9, text/plain;q=0.8".to_string(),
        );
        headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        headers.insert("Cache-Control".to_string(), "no-cache".to_string());
        let mut response;
        let mut redirects = 0usize;
        loop {
            response = self
                .http
                .peek(&url, &headers, MAXIMUM_BYTES, false)
                .await?;
            if !redirect_status(response.status) {
                break;
            }
            let location = response.header("location");
            require(
                redirects < 3 && !location.is_empty(),
                "每日口令页面跳转异常",
            )?;
            let current = url::Url::parse(&url).map_err(|_| unavailable())?;
            let next = current
                .join(&location)
                .map_err(|_| AppError::new("每日口令页面跳转地址无效"))?;
            let host = next.host_str().unwrap_or("");
            require(
                next.scheme() == "https"
                    && next.username().is_empty()
                    && next.password().is_none()
                    && (host == "www.yuque.com" || host == "yuque.com"),
                "每日口令页面跳转地址无效",
            )?;
            url = next.to_string();
            redirects += 1;
        }
        require(
            matches!(response.status, 200 | 206)
                && response.body.as_bytes().len() < MAXIMUM_BYTES,
            "每日口令页面读取失败",
        )?;
        if response.status == 206 {
            static RANGE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
            let re = RANGE.get_or_init(|| Regex::new(r"^bytes 0-(\d+)/(\d+)$").unwrap());
            let content_range = response.header("content-range");
            let Some(caps) = re.captures(&content_range) else {
                return Err(AppError::new("每日口令页面内容不完整"));
            };
            let last: usize = caps[1].parse().unwrap_or(usize::MAX);
            let total: usize = caps[2].parse().unwrap_or(usize::MAX);
            require(
                last + 1 == total && total < MAXIMUM_BYTES,
                "每日口令页面内容不完整",
            )?;
        }
        extract(&response.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_extract_compat() {
        let command =
            BaiduPublicCommandSource::extract("<article><pre><code>测试口令</code></pre></article>")
                .unwrap();
        assert_eq!(command, "测试口令");
    }
}
