//! Port of `lib/data/parser_rules/site_protection.dart`.

use std::sync::OnceLock;

use regex::Regex;

use wenxi_http::HttpResult;

use super::error::{ParserRuleError, RuleResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserSiteProtection {
    pub code: String,
    pub cf_ray: String,
}

fn html_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^\s*(?:<!doctype\s+html|<html\b)").unwrap())
}

fn blocked_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)sorry,\s*you have been blocked").unwrap())
}

fn ray_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-fA-F0-9]{16,32}(?:-[A-Z0-9]{2,8})?$").unwrap())
}

pub fn header_first(headers: &std::collections::HashMap<String, Vec<String>>, name: &str) -> String {
    for (key, values) in headers {
        if key.eq_ignore_ascii_case(name) {
            return values.first().cloned().unwrap_or_default();
        }
    }
    String::new()
}

impl ParserSiteProtection {
    pub fn new(code: impl Into<String>, cf_ray: impl Into<String>) -> Self {
        Self { code: code.into(), cf_ray: cf_ray.into() }
    }

    pub fn message(&self) -> &'static str {
        if self.code == "CF_BLOCKED" {
            "原站 Cloudflare 拦截了当前请求，请稍后重试或切换通道"
        } else {
            "原站 Cloudflare 要求网页验证，当前接口无法直接解析，请使用网页解析或切换通道"
        }
    }

    pub fn ray_id(value: &str) -> String {
        let trimmed = value.trim();
        if ray_regex().is_match(trimmed) {
            trimmed.to_string()
        } else {
            String::new()
        }
    }

    pub fn detect(response: &HttpResult) -> Option<ParserSiteProtection> {
        let body: String = response.body.chars().take(65536).collect();
        let lower = body.to_lowercase();
        let content_type = header_first(&response.headers, "content-type").to_lowercase();
        let html = content_type.contains("text/html") || html_regex().is_match(&body);
        let ray = Self::ray_id(&header_first(&response.headers, "cf-ray"));
        let edge = header_first(&response.headers, "server")
            .to_lowercase()
            .contains("cloudflare")
            || !ray.is_empty()
            || lower.contains("cf-error-details");
        if html
            && (edge || lower.contains("cloudflare"))
            && blocked_regex().is_match(&strip_tags(&body))
        {
            return Some(Self::new("CF_BLOCKED", ray));
        }
        let mitigated = header_first(&response.headers, "cf-mitigated")
            .trim()
            .to_lowercase();
        if mitigated == "challenge"
            || (html
                && edge
                && !response.successful()
                && (lower.contains("/cdn-cgi/challenge-platform/")
                    || lower.contains("_cf_chl_opt")))
        {
            return Some(Self::new("CF_CHALLENGE", ray));
        }
        None
    }

    pub fn check(
        response: &HttpResult,
        url: &str,
        site_id: &str,
        operation: &str,
        step: &str,
    ) -> RuleResult<()> {
        let Some(protection) = Self::detect(response) else {
            return Ok(());
        };
        tracing::debug!(
            site_id,
            host = url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)),
            operation,
            step,
            status = response.status,
            code = protection.code,
            cf_ray = protection.cf_ray.as_str(),
            "parser.upstream.protection"
        );
        Err(ParserRuleError::new(protection.code.clone(), protection.message()))
    }
}

fn strip_tags(body: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let regex = RE.get_or_init(|| Regex::new(r"<[^>]*>").unwrap());
    regex.replace_all(body, " ").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn response(status: u16, body: &str, headers: &[(&str, &str)]) -> HttpResult {
        let map = headers
            .iter()
            .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
            .collect::<HashMap<_, _>>();
        HttpResult { status, body: body.to_string(), headers: map }
    }

    #[test]
    fn detects_cloudflare_block_and_challenge() {
        let blocked = response(
            403,
            "<html><body>Sorry, you have been blocked</body></html>",
            &[("content-type", "text/html"), ("cf-ray", "8f1234567890abcd-LAX")],
        );
        let protection = ParserSiteProtection::detect(&blocked).unwrap();
        assert_eq!(protection.code, "CF_BLOCKED");
        assert_eq!(protection.cf_ray, "8f1234567890abcd-LAX");
        assert!(protection.message().contains("拦截"));

        let challenge = response(
            403,
            "<html><script>/cdn-cgi/challenge-platform/</script></html>",
            &[("content-type", "text/html"), ("server", "cloudflare")],
        );
        assert_eq!(
            ParserSiteProtection::detect(&challenge).unwrap().code,
            "CF_CHALLENGE"
        );

        let normal = response(
            200,
            "{\"ok\":true}",
            &[("content-type", "application/json"), ("server", "cloudflare")],
        );
        assert!(ParserSiteProtection::detect(&normal).is_none());

        let error = ParserSiteProtection::check(
            &blocked,
            "https://api.example.com/x",
            "site",
            "list",
            "step",
        )
        .unwrap_err();
        assert_eq!(error.code, "CF_BLOCKED");
    }
}
