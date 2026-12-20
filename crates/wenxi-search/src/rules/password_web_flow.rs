//! Port of `lib/data/parser_rules/password_web_flow.dart`.
//!
//! A signed site recipe that is executed only inside the App's own visible
//! WebView.  The Rust port validates the recipe, builds the exact evaluation
//! script, parses results and handles user-agent derivation.  Executing the
//! script needs a WebView; that part is exposed as the `PasswordWebRunner`
//! callback and otherwise returns an explicit `AppError`.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use wenxi_core::error::AppError;
use wenxi_core::json::Json;

use super::crypto;
use super::error::{ParserRuleError, RuleResult};
use super::rule::{control_chars_regex, num_equals, ParserRule};

pub const MAX_SCRIPT_BYTES: usize = 24000;

fn text_control_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]").unwrap())
}

fn line_break_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\r\n\t]").unwrap())
}

fn ray_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-fA-F0-9]{16,32}(?:-[A-Z0-9]{2,8})?$").unwrap())
}

fn android_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bAndroid\b").unwrap())
}

fn engine_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:Chrome|Chromium)/[0-9.]+").unwrap())
}

fn chrome_version_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:Chrome|Chromium)/([0-9.]+)").unwrap())
}

#[derive(Debug, Clone)]
pub struct ParserPasswordWebFlow {
    json: Json,
    pub url: String,
    pub allowed_hosts: Vec<String>,
    pub first_password: String,
    pub first_password_source: String,
    pub share_password: bool,
    pub user_agent: String,
    pub script: String,
    pub poll_interval_ms: i64,
    pub timeout_seconds: i64,
    pub cache_seconds: i64,
    pub fingerprint: String,
}

impl ParserPasswordWebFlow {
    fn bad() -> ParserRuleError {
        ParserRuleError::new("INVALID_WEB_FLOW", "网页取密规则格式不正确")
    }

    pub fn from_json(raw: &Value) -> RuleResult<Self> {
        let Value::Object(raw) = raw else {
            return Err(Self::bad());
        };
        if !num_equals(raw.get("schema"), 1) {
            return Err(Self::bad());
        }
        let hosts_value = raw.get("allowedHosts");
        let hosts: Vec<String> = match hosts_value {
            Some(Value::Array(items))
                if !items.is_empty() && items.len() <= 8 =>
            {
                let mut hosts = Vec::with_capacity(items.len());
                for item in items {
                    let Value::String(text) = item else {
                        return Err(Self::bad());
                    };
                    if !ParserRule::valid_host(text) {
                        return Err(Self::bad());
                    }
                    hosts.push(text.clone());
                }
                let unique: std::collections::HashSet<&String> = hosts.iter().collect();
                if unique.len() != hosts.len() {
                    return Err(Self::bad());
                }
                hosts
            }
            _ => return Err(Self::bad()),
        };
        let text = |key: &str, limit: usize, fallback: &str| -> RuleResult<String> {
            let value = match raw.get(key) {
                None | Some(Value::Null) => Value::String(fallback.to_string()),
                Some(value) => value.clone(),
            };
            let Value::String(text) = value else {
                return Err(Self::bad());
            };
            if text.len() > limit || text_control_regex().is_match(&text) {
                return Err(Self::bad());
            }
            Ok(text)
        };
        let number = |key: &str, fallback: i64, min: i64, max: i64| -> RuleResult<i64> {
            let value = match raw.get(key) {
                None | Some(Value::Null) => json!(fallback),
                Some(value) => value.clone(),
            };
            let Some(parsed) = super::rule::strict_int(Some(&value)) else {
                return Err(Self::bad());
            };
            if parsed < min || parsed > max {
                return Err(Self::bad());
            }
            Ok(parsed)
        };
        let url = text("url", 2048, "")?;
        ParserRule::endpoint(&url, &hosts)?;
        let script = text("script", MAX_SCRIPT_BYTES, "")?;
        if script.trim().is_empty() {
            return Err(Self::bad());
        }
        let user_agent = text("userAgent", 1024, "default")?;
        let first_password = text("firstPassword", 512, "")?;
        let source = text("firstPasswordSource", 32, "fixed")?;
        let share = match raw.get("sharePassword") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(value)) => *value,
            _ => return Err(Self::bad()),
        };
        if !matches!(source.as_str(), "fixed" | "ucCommand")
            || line_break_regex().is_match(&user_agent)
            || line_break_regex().is_match(&first_password)
        {
            return Err(Self::bad());
        }
        let poll_interval_ms = number("pollIntervalMs", 800, 500, 5000)?;
        let timeout_seconds = number("timeoutSeconds", 300, 30, 600)?;
        let cache_seconds = number("cacheSeconds", 86400, 60, 86400)?;

        let mut map = Map::new();
        map.insert("schema".into(), json!(1));
        map.insert("url".into(), Value::String(url.clone()));
        map.insert(
            "allowedHosts".into(),
            Value::Array(hosts.iter().map(|host| Value::String(host.clone())).collect()),
        );
        map.insert("firstPassword".into(), Value::String(first_password.clone()));
        map.insert("firstPasswordSource".into(), Value::String(source.clone()));
        map.insert("sharePassword".into(), Value::Bool(share));
        map.insert("userAgent".into(), Value::String(user_agent.clone()));
        map.insert("script".into(), Value::String(script.clone()));
        map.insert("pollIntervalMs".into(), json!(poll_interval_ms));
        map.insert("timeoutSeconds".into(), json!(timeout_seconds));
        map.insert("cacheSeconds".into(), json!(cache_seconds));
        let normalized = map;
        let fingerprint = crypto::sha256_hex_str(
            &serde_json::to_string(&Value::Object(normalized.clone())).unwrap_or_default(),
        );
        Ok(Self {
            json: normalized,
            url,
            allowed_hosts: hosts,
            first_password,
            first_password_source: source,
            share_password: share,
            user_agent,
            script,
            poll_interval_ms,
            timeout_seconds,
            cache_seconds,
            fingerprint,
        })
    }

    pub fn json(&self) -> &Json {
        &self.json
    }

    pub fn uses_uc_command(&self) -> bool {
        self.first_password_source == "ucCommand"
    }

    pub fn interval_ms(&self) -> i64 {
        self.poll_interval_ms
    }

    pub fn cache_duration_ms(&self) -> i64 {
        self.cache_seconds * 1000
    }

    pub fn allows(&self, uri: &url::Url) -> bool {
        uri.scheme() == "https"
            && uri.port_or_known_default() == Some(443)
            && uri.username().is_empty()
            && uri.password().is_none()
            && uri
                .host_str()
                .map(|host| self.allowed_hosts.iter().any(|allowed| allowed == host))
                .unwrap_or(false)
    }

    pub fn resolve_user_agent(&self, native_agent: &str) -> Option<String> {
        if self.user_agent.is_empty() || self.user_agent == "default" {
            return None;
        }
        if self.user_agent != "uc" {
            return Some(self.user_agent.clone());
        }
        if android_regex().is_match(native_agent) {
            if native_agent.contains("UCBrowser/") {
                return Some(native_agent.to_string());
            }
            if let Some(found) = engine_regex().find(native_agent) {
                let replaced = format!("{} UCBrowser/18.10.4.1530", found.as_str());
                let mut out = String::with_capacity(native_agent.len() + 32);
                out.push_str(&native_agent[..found.start()]);
                out.push_str(&replaced);
                out.push_str(&native_agent[found.end()..]);
                return Some(out);
            }
            return Some(format!("{native_agent} UCBrowser/18.10.4.1530"));
        }
        let chrome = chrome_version_regex()
            .captures(native_agent)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()));
        match chrome {
            None => Some(format!("{native_agent} UCBrowser/18.10.4.1530")),
            Some(version) => Some(format!(
                "Mozilla/5.0 (Linux; U; Android 12; zh-CN) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/{version} UCBrowser/18.10.4.1530 Mobile Safari/537.36"
            )),
        }
    }

    pub fn evaluation_script(&self) -> String {
        self.evaluation("", "", false)
    }

    /// Dart `evaluation({ucCommand, ucPassword, ucCommandSupported})`.
    pub fn evaluation(
        &self,
        uc_command: &str,
        uc_password: &str,
        uc_command_supported: bool,
    ) -> String {
        let hosts_json = serde_json::to_string(&self.allowed_hosts).unwrap_or_else(|_| "[]".into());
        let uses_uc = self.uses_uc_command();
        let config = json!({
            "firstPassword": if uses_uc { uc_password } else { self.first_password.as_str() },
            "firstPasswordSource": if uses_uc { "ucCommand" } else { "fixed" },
            "ucCommand": if uses_uc { uc_command } else { "" },
            "ucCommandSupported": uses_uc && uc_command_supported,
        });
        let config_json = serde_json::to_string(&config).unwrap_or_else(|_| "{}".into());
        format!(
            "\n(function () {{\n  if (window.top !== window || location.protocol !== 'https:' ||\n      (location.port && location.port !== '443') ||\n      {hosts_json}.indexOf(location.hostname) < 0) {{\n    return JSON.stringify({{status: 'waiting'}});\n  }}\n  try {{\n    var result = (function (config) {{\n      'use strict';\n{script}\n    }})(Object.freeze({config_json}));\n    var encoded = JSON.stringify(result || {{status: 'waiting'}});\n    if (encoded.length <= 4096) return encoded;\n  }} catch (_) {{}}\n  return JSON.stringify({{status: 'error', message: '网页取密规则执行失败，请刷新规则后重试'}});\n}})();\n",
            hosts_json = hosts_json,
            script = self.script,
            config_json = config_json,
        )
    }

    /// Run the recipe through an App-injected WebView runner.  Without a
    /// runner, callers must use `webview_required_error()`.
    pub fn run_with<R: PasswordWebRunner>(
        &self,
        runner: &R,
        uc_command: &str,
        uc_password: &str,
        uc_command_supported: bool,
        native_user_agent: &str,
    ) -> RuleResult<ParserPasswordWebResult> {
        let user_agent = self
            .resolve_user_agent(native_user_agent)
            .unwrap_or_else(|| native_user_agent.to_string());
        let script = self.evaluation(uc_command, uc_password, uc_command_supported);
        let raw = runner
            .run_script(self, &script, &self.url, &user_agent)
            .map_err(|error| ParserRuleError::new("RULE_BROWSER", error.message))?;
        Ok(ParserPasswordWebResult::read(Some(&raw)))
    }

    /// Explicit error for the WebView-only part of the flow.
    pub fn webview_required_error() -> AppError {
        AppError::new("网页取密规则需要在 App 内置 WebView 中执行")
    }
}

/// App-injected WebView callback: loads `url` with `user_agent`, evaluates
/// `script` in the main frame and returns the JSON value produced by it.
pub trait PasswordWebRunner: Send + Sync {
    fn run_script(
        &self,
        flow: &ParserPasswordWebFlow,
        script: &str,
        url: &str,
        user_agent: &str,
    ) -> wenxi_core::AppResult<Value>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserPasswordWebResult {
    pub status: String,
    pub password: String,
    pub message: String,
    pub command: String,
    pub code: String,
    pub cf_ray: String,
}

impl ParserPasswordWebResult {
    pub fn new(status: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            password: String::new(),
            message: String::new(),
            command: String::new(),
            code: String::new(),
            cf_ray: String::new(),
        }
    }

    pub fn waiting() -> Self {
        Self::new("waiting")
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self { message: message.into(), ..Self::new("error") }
    }

    pub fn valid_password(value: &str) -> bool {
        if value.trim().is_empty()
            || value.len() > 512
            || control_chars_regex().is_match(value)
        {
            return false;
        }
        // Masked placeholders are not completed results.
        !value.chars().all(|ch| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '\u{2022}' | '\u{00b7}' | '\u{2027}' | '\u{25cf}' | '\u{25cb}'
                        | '*' | '\u{ff65}' | '\u{30fb}'
                )
        })
    }

    /// Dart `ParserPasswordWebResult.read`.
    pub fn read(raw: Option<&Value>) -> ParserPasswordWebResult {
        match Self::read_inner(raw) {
            Ok(result) => result,
            Err(()) => Self::error("网页取密结果格式异常，请刷新规则后重试"),
        }
    }

    fn read_inner(raw: Option<&Value>) -> Result<Self, ()> {
        let Some(raw) = raw else {
            return Ok(Self::waiting());
        };
        let parsed: Value;
        let value = match raw {
            Value::String(text) => {
                if text.chars().count() > 4096 {
                    return Err(());
                }
                parsed = serde_json::from_str::<Value>(text).map_err(|_| ())?;
                &parsed
            }
            other => other,
        };
        let Value::Object(map) = value else {
            return Err(());
        };
        let status = map
            .get("status")
            .and_then(|v| v.as_str())
            .ok_or(())?
            .to_string();
        if !matches!(status.as_str(), "waiting" | "success" | "error" | "ucPassword") {
            return Err(());
        }
        let password = map.get("password");
        let message = map.get("message");
        let command = map.get("command");
        let blocked = status == "error"
            && map.get("code").and_then(|v| v.as_str()) == Some("CF_BLOCKED");
        let ray = map.get("cfRay");
        if status == "ucPassword" {
            let valid = match command {
                Some(Value::String(text)) => {
                    !text.trim().is_empty()
                        && text.chars().count() <= 2000
                        && !text_control_regex().is_match(text)
                }
                _ => false,
            };
            if !valid {
                return Err(());
            }
        }
        if status == "success" {
            let valid = matches!(password, Some(Value::String(text)) if Self::valid_password(text));
            if !valid {
                return Ok(Self {
                    message: "正在等待网页提供密码…".to_string(),
                    ..Self::waiting()
                });
            }
        }
        let password_field = if status == "success" {
            password.and_then(|v| v.as_str()).unwrap_or("").to_string()
        } else {
            String::new()
        };
        let command_field = if status == "ucPassword" {
            command.and_then(|v| v.as_str()).unwrap_or("").to_string()
        } else {
            String::new()
        };
        let cf_ray = if blocked {
            match ray {
                Some(Value::String(text)) if ray_regex().is_match(text) => text.clone(),
                _ => String::new(),
            }
        } else {
            String::new()
        };
        let message_field = match message {
            Some(Value::String(text))
                if text.chars().count() <= 200
                    && !control_chars_regex().is_match(text) =>
            {
                text.clone()
            }
            _ => String::new(),
        };
        Ok(Self {
            status,
            password: password_field,
            message: message_field,
            command: command_field,
            code: if blocked { "CF_BLOCKED".to_string() } else { String::new() },
            cf_ray,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow_json() -> Value {
        json!({
            "schema": 1,
            "url": "https://mmhq.dg22.top/",
            "allowedHosts": ["mmhq.dg22.top"],
            "firstPassword": "测试访问密码",
            "userAgent": "uc",
            "script": "return {status: 'success', password: 'pwd'};",
            "pollIntervalMs": 800,
            "timeoutSeconds": 300,
            "cacheSeconds": 86400
        })
    }

    #[test]
    fn parses_flow_and_builds_script() {
        let flow = ParserPasswordWebFlow::from_json(&flow_json()).unwrap();
        assert_eq!(flow.fingerprint.len(), 64);
        assert!(!flow.uses_uc_command());
        let script = flow.evaluation_script();
        assert!(script.contains("https://mmhq.dg22.top/") == false);
        assert!(script.contains("[\"mmhq.dg22.top\"].indexOf(location.hostname)"));
        assert!(script.contains("return {status: 'success', password: 'pwd'};"));
        assert!(script.contains("\"firstPassword\":\"测试访问密码\""));
        assert!(script.contains("window.top !== window"));
    }

    #[test]
    fn rejects_invalid_flows() {
        let mut raw = flow_json();
        raw["schema"] = json!(2);
        assert!(ParserPasswordWebFlow::from_json(&raw).is_err());
        let mut raw = flow_json();
        raw["script"] = json!("   ");
        assert!(ParserPasswordWebFlow::from_json(&raw).is_err());
        let mut raw = flow_json();
        raw["allowedHosts"] = json!(["a.example.com", "a.example.com"]);
        assert!(ParserPasswordWebFlow::from_json(&raw).is_err());
        let mut raw = flow_json();
        raw["firstPassword"] = json!("bad\nvalue");
        assert!(ParserPasswordWebFlow::from_json(&raw).is_err());
        let mut raw = flow_json();
        raw["url"] = json!("http://mmhq.dg22.top/");
        assert_eq!(
            ParserPasswordWebFlow::from_json(&raw).unwrap_err().code,
            "INVALID_RULE"
        );
    }

    #[test]
    fn resolves_uc_user_agent() {
        let flow = ParserPasswordWebFlow::from_json(&flow_json()).unwrap();
        let agent = flow
            .resolve_user_agent("Mozilla/5.0 (Linux; Android 14; Pixel) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36")
            .unwrap();
        assert!(agent.contains("Chrome/140.0.0.0 UCBrowser/18.10.4.1530"));
        let other = flow.resolve_user_agent("Desktop/1.0").unwrap();
        assert_eq!(other, "Desktop/1.0 UCBrowser/18.10.4.1530");
        let desktop = flow
            .resolve_user_agent("Mozilla/5.0 (Windows NT 10.0) Chrome/139.0.0.0 Safari/537.36")
            .unwrap();
        assert_eq!(
            desktop,
            "Mozilla/5.0 (Linux; U; Android 12; zh-CN) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/139.0.0.0 UCBrowser/18.10.4.1530 Mobile Safari/537.36"
        );
        let already = flow.resolve_user_agent("Android UCBrowser/18.10.4.1530").unwrap();
        assert_eq!(already, "Android UCBrowser/18.10.4.1530");
        let fixed = ParserPasswordWebFlow::from_json(&{
            let mut raw = flow_json();
            raw["userAgent"] = json!("default");
            raw
        })
        .unwrap();
        assert_eq!(fixed.resolve_user_agent("anything"), None);
    }

    #[test]
    fn reads_web_results() {
        let success = ParserPasswordWebResult::read(Some(&json!({
            "status": "success",
            "password": "abc123",
            "message": "完成"
        })));
        assert_eq!(success.status, "success");
        assert_eq!(success.password, "abc123");
        assert_eq!(success.message, "完成");

        let waiting = ParserPasswordWebResult::read(Some(&json!({
            "status": "success",
            "password": "••••••"
        })));
        assert_eq!(waiting.status, "waiting");
        assert!(waiting.message.contains("正在等待"));

        let stringified = ParserPasswordWebResult::read(Some(&json!("{\"status\":\"ucPassword\",\"command\":\"打开UC\"}")));
        assert_eq!(stringified.status, "ucPassword");
        assert_eq!(stringified.command, "打开UC");

        let blocked = ParserPasswordWebResult::read(Some(&json!({
            "status": "error",
            "code": "CF_BLOCKED",
            "cfRay": "8f1234567890abcd"
        })));
        assert_eq!(blocked.code, "CF_BLOCKED");
        assert_eq!(blocked.cf_ray, "8f1234567890abcd");

        let invalid = ParserPasswordWebResult::read(Some(&json!({"status": "weird"})));
        assert_eq!(invalid.status, "error");
        assert!(invalid.message.contains("格式异常"));
        assert_eq!(ParserPasswordWebResult::read(None).status, "waiting");
    }

    #[test]
    fn validates_passwords() {
        assert!(ParserPasswordWebResult::valid_password("abc123"));
        assert!(!ParserPasswordWebResult::valid_password("   "));
        assert!(!ParserPasswordWebResult::valid_password("••••••"));
        assert!(!ParserPasswordWebResult::valid_password("bad\u{0007}"));
        assert!(ParserPasswordWebFlow::webview_required_error().message.contains("WebView"));
    }
}
