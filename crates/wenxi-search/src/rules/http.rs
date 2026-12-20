//! HTTP transport used by the parser-rule engine.
//!
//! Dart has three transports: `JsonHttp` (shared), `ParserRuleHttp` (fresh,
//! cookie-less `HttpClient` per request, 1 MiB response bound) and
//! `NativeParserRuleHttp` (bundled HTTP/2 runtime with the Dart transport as
//! fallback).  Rust builds use `wenxi_http::JsonHttp` for both, and expose the
//! `RuleTransport` trait so tests (and applications) can inject an offline
//! transport.

use std::collections::HashMap;

use async_trait::async_trait;

use wenxi_core::error::{AppError, AppResult};
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use super::error::{ParserRuleError, RuleResult};

/// Minimal request interface mirroring Dart `JsonHttp.request`.
#[async_trait]
pub trait RuleTransport: Send + Sync {
    async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<RequestBody>,
        headers: &HashMap<String, String>,
        follow_redirects: bool,
        content_type: Option<&str>,
    ) -> AppResult<HttpResult>;
}

#[async_trait]
impl RuleTransport for JsonHttp {
    async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<RequestBody>,
        headers: &HashMap<String, String>,
        follow_redirects: bool,
        content_type: Option<&str>,
    ) -> AppResult<HttpResult> {
        <JsonHttp>::request(
            self,
            method,
            url,
            body,
            headers,
            follow_redirects,
            content_type,
        )
        .await
    }
}

/// Dart `ParserRuleHttp`: an isolated, bounded HTTP transport with no shared
/// cookie jar or account headers.
#[derive(Clone)]
pub struct ParserRuleHttp {
    http: JsonHttp,
    isolated: bool,
}

impl Default for ParserRuleHttp {
    fn default() -> Self {
        Self::new()
    }
}

impl ParserRuleHttp {
    /// Mirrors Dart: a fresh client for every request (no shared cookies).
    pub fn new() -> Self {
        Self { http: JsonHttp::new(), isolated: true }
    }

    /// Reuse an injected client (useful for tests or an app-owned pool).
    pub fn with_http(http: JsonHttp) -> Self {
        Self { http, isolated: false }
    }

    pub async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<String>,
        headers: &HashMap<String, String>,
        _follow_redirects: bool,
        content_type: Option<&str>,
    ) -> RuleResult<HttpResult> {
        // Dart always disables redirects in this transport.
        let http = if self.isolated {
            JsonHttp::new()
        } else {
            self.http.clone()
        };
        let request_body = body.map(RequestBody::Text);
        let result = http
            .request(method, url, request_body, headers, false, content_type)
            .await
            .map_err(|error| map_transport_error(&error))?;
        if result.body.len() > 1_048_576 {
            return Err(ParserRuleError::new("RULE_RESPONSE", "解析服务响应过大"));
        }
        Ok(result)
    }
}

fn map_transport_error(error: &AppError) -> ParserRuleError {
    if error.is_cancelled() {
        ParserRuleError::new("RULE_NETWORK", error.message.clone())
    } else if error.kind == wenxi_core::ErrorKind::HttpTimeout {
        ParserRuleError::new("RULE_NETWORK", "解析服务响应超时，请稍后重试")
    } else {
        ParserRuleError::new("RULE_NETWORK", "解析服务连接失败，请检查网络后重试")
    }
}

/// Dart `NativeParserRuleHttp`.
///
/// The Flutter build shipped a bundled native HTTP/2 runtime and fell back to
/// `ParserRuleHttp` when the runtime did not advertise `parserHttp2` or the
/// request was not an HTTPS/443 GET/POST.  The Rust workspace has no device
/// native runtime, so every request takes that documented fallback path.  App
/// code that wants native HTTP/2 can wrap its own transport and call the same
/// `RuleTransport` API.
pub struct NativeParserRuleHttp {
    pub fallback: ParserRuleHttp,
}

impl Default for NativeParserRuleHttp {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeParserRuleHttp {
    pub fn new() -> Self {
        Self { fallback: ParserRuleHttp::new() }
    }

    pub fn with_fallback(fallback: ParserRuleHttp) -> Self {
        Self { fallback }
    }

    /// The native transport is not available in this runtime.
    pub fn native_available() -> bool {
        false
    }

    /// Explicit error for callers that require the native transport.
    pub fn require_native_transport() -> AppError {
        AppError::new("原生 HTTP/2 解析传输在当前运行时不可用，请使用 JsonHttp 回退")
    }

    pub async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<String>,
        headers: &HashMap<String, String>,
        follow_redirects: bool,
        content_type: Option<&str>,
    ) -> RuleResult<HttpResult> {
        self.fallback
            .request(method, url, body, headers, follow_redirects, content_type)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_transport_reports_fallback_contract() {
        assert!(!NativeParserRuleHttp::native_available());
        assert!(NativeParserRuleHttp::require_native_transport().message.contains("回退"));
        let _ = ParserRuleHttp::new();
    }
}
