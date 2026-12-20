//! Port of `lib/data/parser_rules/password_document.dart`.
//!
//! A one-use, public main document fetched for a blocked Android WebView.
//! Its HTTPS URL stays the browser origin; frames, scripts, POSTs and all
//! verification exchanges continue through the browser itself.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use fancy_regex::Regex as FancyRegex;
use url::Url;


use super::error::{ParserRuleError, RuleResult};
use super::http::RuleTransport;
use super::password_web_flow::ParserPasswordWebFlow;

fn charset_regex() -> &'static FancyRegex {
    static RE: OnceLock<FancyRegex> = OnceLock::new();
    RE.get_or_init(|| {
        FancyRegex::new(r#"charset\s*=\s*["']?(?!utf-8\b|utf8\b)[\w-]+"#).unwrap()
    })
}

#[derive(Debug, Clone)]
pub struct ParserPasswordDocument {
    pub url: String,
    pub data: Vec<u8>,
    pub headers: HashMap<String, String>,
}

impl ParserPasswordDocument {
    pub fn matches(&self, uri: &Url, main_frame: bool, method: &str) -> bool {
        main_frame && method == "GET" && uri.as_str() == self.url
    }

    pub async fn load(
        flow: &ParserPasswordWebFlow,
        transport: &dyn RuleTransport,
        user_agent: &str,
    ) -> RuleResult<ParserPasswordDocument> {
        let invalid = || ParserRuleError::new("RULE_BROWSER", "网页兼容加载参数无效");
        let uri = Url::parse(&flow.url).map_err(|_| invalid())?;
        if !flow.allows(&uri) || user_agent.is_empty() {
            return Err(invalid());
        }
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), user_agent.to_string());
        headers.insert(
            "Accept".to_string(),
            "text/html,application/xhtml+xml".to_string(),
        );
        headers.insert("Accept-Language".to_string(), "zh-CN,zh;q=0.9".to_string());
        headers.insert("Origin".to_string(), uri.origin().ascii_serialization());
        let response = transport
            .request("GET", &flow.url, None, &headers, false, None)
            .await
            .map_err(|error| ParserRuleError::new("RULE_NETWORK", error.message))?;
        let mut values: HashMap<String, Vec<String>> = HashMap::new();
        for (key, value) in &response.headers {
            values.insert(key.to_lowercase(), value.clone());
        }
        let content_type = values
            .get("content-type")
            .and_then(|v| v.first())
            .map(|v| v.to_lowercase())
            .unwrap_or_default();
        let mime = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let bad_charset = charset_regex()
            .is_match(&content_type)
            .unwrap_or(false);
        if response.status != 200
            || mime != "text/html"
            || values.contains_key("set-cookie")
            || values.contains_key("cf-mitigated")
            || bad_charset
        {
            return Err(ParserRuleError::new(
                "RULE_BROWSER",
                "兼容加载未能打开页面，请使用浏览器打开",
            ));
        }
        let data = response.body.into_bytes();
        if data.len() > 1_048_576 {
            return Err(ParserRuleError::new(
                "RULE_RESPONSE",
                "网页响应过大，请使用浏览器打开",
            ));
        }
        let excluded: HashSet<&str> = [
            "content-length",
            "content-encoding",
            "transfer-encoding",
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "upgrade",
            "content-type",
        ]
        .into_iter()
        .collect();
        let mut out_headers: HashMap<String, String> = HashMap::new();
        for (key, value) in &values {
            if !excluded.contains(key.as_str()) {
                out_headers.insert(key.clone(), value.join(", "));
            }
        }
        out_headers.insert(
            "content-type".to_string(),
            "text/html; charset=utf-8".to_string(),
        );
        out_headers.insert("cache-control".to_string(), "no-store".to_string());
        Ok(ParserPasswordDocument {
            url: flow.url.clone(),
            data,
            headers: out_headers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use wenxi_core::error::{AppError, AppResult};
    use wenxi_http::{HttpResult, RequestBody};

    struct Mock {
        result: Result<HttpResult, AppError>,
        seen: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl RuleTransport for Mock {
        async fn request(
            &self,
            method: &str,
            url: &str,
            _body: Option<RequestBody>,
            headers: &HashMap<String, String>,
            _follow_redirects: bool,
            _content_type: Option<&str>,
        ) -> AppResult<HttpResult> {
            self.seen
                .lock()
                .unwrap()
                .push(format!("{method} {url} {}", headers.get("Origin").cloned().unwrap_or_default()));
            self.result.clone()
        }
    }

    fn flow() -> ParserPasswordWebFlow {
        ParserPasswordWebFlow::from_json(&serde_json::json!({
            "schema": 1,
            "url": "https://mmhq.dg22.top/",
            "allowedHosts": ["mmhq.dg22.top"],
            "script": "return {status: 'waiting'};",
            "userAgent": "default"
        }))
        .unwrap()
    }

    fn html_response(status: u16, headers: &[(&str, &str)]) -> HttpResult {
        HttpResult {
            status,
            body: "<html>ok</html>".to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
                .collect(),
        }
    }

    #[tokio::test]
    async fn loads_public_document_and_filters_headers() {
        let mock = Mock {
            result: Ok(html_response(
                200,
                &[
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Content-Length", "123"),
                    ("Set-Cookie", "a=b"),
                ],
            )),
            seen: Default::default(),
        };
        // Set-Cookie must block the document.
        let error = ParserPasswordDocument::load(&flow(), &mock, "UA")
            .await
            .unwrap_err();
        assert_eq!(error.code, "RULE_BROWSER");

        let mock = Mock {
            result: Ok(html_response(
                200,
                &[
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Content-Length", "123"),
                    ("X-Test", "1"),
                ],
            )),
            seen: Default::default(),
        };
        let document = ParserPasswordDocument::load(&flow(), &mock, "UA")
            .await
            .unwrap();
        assert_eq!(document.headers.get("content-type").map(String::as_str), Some("text/html; charset=utf-8"));
        assert_eq!(document.headers.get("cache-control").map(String::as_str), Some("no-store"));
        assert_eq!(document.headers.get("x-test").map(String::as_str), Some("1"));
        assert!(!document.headers.contains_key("content-length"));
        assert_eq!(document.data, b"<html>ok</html>".to_vec());
        assert_eq!(mock.seen.lock().unwrap()[0], "GET https://mmhq.dg22.top/ https://mmhq.dg22.top");
        let uri = Url::parse("https://mmhq.dg22.top/").unwrap();
        assert!(document.matches(&uri, true, "GET"));
        assert!(!document.matches(&uri, false, "GET"));
    }

    #[tokio::test]
    async fn rejects_bad_charset_and_status() {
        let mock = Mock {
            result: Ok(html_response(200, &[("content-type", "text/html; charset=gbk")])),
            seen: Default::default(),
        };
        assert_eq!(
            ParserPasswordDocument::load(&flow(), &mock, "UA").await.unwrap_err().code,
            "RULE_BROWSER"
        );
        let mock = Mock {
            result: Ok(html_response(302, &[("content-type", "text/html")])),
            seen: Default::default(),
        };
        assert_eq!(
            ParserPasswordDocument::load(&flow(), &mock, "UA").await.unwrap_err().code,
            "RULE_BROWSER"
        );
        let mock = Mock {
            result: Ok(html_response(200, &[("content-type", "text/html")])),
            seen: Default::default(),
        };
        assert_eq!(
            ParserPasswordDocument::load(&flow(), &mock, "").await.unwrap_err().code,
            "RULE_BROWSER"
        );
    }
}
