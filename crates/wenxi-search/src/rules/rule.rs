//! Port of `lib/data/parser_rules/rule.dart`: rule model, schema validation,
//! result validation and the v3 `RuleExpression` base evaluator.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::CloudPlatform;

use super::error::{ParserRuleError, RuleResult};
use super::expression::{eval_base, Evaluator};

pub const ENGINE: i64 = 4;

pub const OPERATIONS: [&str; 16] = [
    "coalesce",
    "string",
    "int",
    "concat",
    "eq",
    "not",
    "and",
    "or",
    "contains",
    "startsWith",
    "first",
    "map",
    "if",
    "list",
    "hostMatches",
    "cookieMerge",
];

pub const ERROR_CODES: [&str; 5] = [
    "password_rejected",
    "share_rejected",
    "quota_exhausted",
    "interaction_required",
    "upstream_unavailable",
];

pub const FORBIDDEN_HEADERS: [&str; 7] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
];

/// Platforms allowed by `PublicShareRoute.platforms`.
pub const PUBLIC_SHARE_PLATFORMS: [CloudPlatform; 6] = [
    CloudPlatform::Baidu,
    CloudPlatform::Quark,
    CloudPlatform::Uc,
    CloudPlatform::Xunlei,
    CloudPlatform::Pan123,
    CloudPlatform::C139,
];

pub fn id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_-]{1,63}$").unwrap())
}

pub fn step_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_]{0,31}$").unwrap())
}

pub fn function_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_]{0,31}$").unwrap())
}

pub fn host_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
            .unwrap()
    })
}

pub fn forbidden_host_suffix_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\.(?:local|localhost|internal|test|invalid)$").unwrap()
    })
}

pub fn header_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9-]{1,60}$").unwrap())
}

pub fn v3_ref_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(input|steps|secret|device|item|last|page)(?:\.[A-Za-z0-9_-]+){0,16}$",
        )
        .unwrap()
    })
}

pub fn control_chars_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\x00-\x1f\x7f]").unwrap())
}

pub fn expression_control_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\x00-\x08\x0b\x0c\x0e-\x1f]").unwrap())
}

/// Characters forbidden in URLs: whitespace, control characters and backslash.
pub fn has_forbidden_url_chars(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
}

/// Strict JSON integer (Dart `is int`).
pub fn strict_int(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|v| i64::try_from(v).ok())),
        _ => None,
    }
}

/// Integer-like JSON number (Dart `is num` converted with `.toInt()`).
pub fn numeric_int(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|v| i64::try_from(v).ok()))
            .or_else(|| number.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i64)),
        _ => None,
    }
}

/// Dart numeric equality `value == expected`.
pub fn num_equals(value: Option<&Value>, expected: i64) -> bool {
    match value {
        Some(Value::Number(number)) => {
            number.as_i64() == Some(expected)
                || number.as_u64() == Some(expected as u64)
                || number.as_f64() == Some(expected as f64)
        }
        _ => false,
    }
}

/// Dart `CloudPlatform.fromKey` matches both `.key` and `.name`.
pub fn platform_from_key(value: &str) -> Option<CloudPlatform> {
    CloudPlatform::ALL
        .iter()
        .copied()
        .find(|platform| platform.key() == value || platform.name() == value)
}

/// Dart `map[key]?.toString() ?? fallback`.
pub fn text_field(map: &Json, key: &str, fallback: &str) -> String {
    match map.get(key) {
        None | Some(Value::Null) => fallback.to_string(),
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.to_string(),
        Some(Value::Bool(value)) => value.to_string(),
        Some(other) => other.to_string(),
    }
}

fn string_list(value: Option<&Value>) -> Option<Vec<String>> {
    let Value::Array(items) = value? else {
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::String(text) => out.push(text.clone()),
            _ => return None,
        }
    }
    Some(out)
}

#[derive(Debug, Clone)]
pub struct ParserRule {
    json: Json,
}

impl ParserRule {
    fn new(json: Json) -> Self {
        Self { json }
    }

    pub fn json(&self) -> &Json {
        &self.json
    }

    pub fn site_id(&self) -> String {
        self.json.str("siteId")
    }

    pub fn name(&self) -> String {
        self.json.str("name")
    }

    pub fn platform(&self) -> CloudPlatform {
        platform_from_key(&text_field(&self.json, "platform", "baidu"))
            .unwrap_or(CloudPlatform::Baidu)
    }

    pub fn device_group(&self) -> String {
        let value = self.json.str("deviceGroup");
        if value.is_empty() {
            self.site_id()
        } else {
            value
        }
    }

    pub fn runs_on_server(&self) -> bool {
        self.json.obj("execution").str("type") == "server"
    }

    pub fn engine_version(&self) -> i64 {
        numeric_int(self.json.get("engine")).unwrap_or(0)
    }

    pub fn share_timeout(&self) -> Duration {
        let seconds = if self.runs_on_server() {
            390
        } else if self.engine_version() == ENGINE {
            self.operation("list").integer_or("timeout", 120) + 30
        } else {
            90
        };
        Duration::from_secs(seconds.max(0) as u64)
    }

    pub fn requires_password(&self) -> bool {
        !self.runs_on_server()
            && self.json.get("authMode").and_then(|v| v.as_str()) != Some("none")
    }

    pub fn requires_password_for(&self, operation: &str) -> bool {
        self.requires_password()
            && !(operation == "list"
                && self.json.get("passwordStage").and_then(|v| v.as_str()) == Some("download"))
    }

    pub fn allowed_hosts(&self) -> Vec<String> {
        string_list(self.json.get("allowedHosts")).unwrap_or_default()
    }

    pub fn download_hosts(&self) -> Vec<String> {
        string_list(self.json.get("downloadHosts")).unwrap_or_default()
    }

    pub fn operation(&self, name: &str) -> Json {
        self.json.obj("operations").obj(name)
    }

    pub fn valid_host(value: &str) -> bool {
        value.chars().count() <= 253
            && host_regex().is_match(value)
            && !forbidden_host_suffix_regex().is_match(value)
    }

    pub fn valid_header_str(value: &str, limit: usize) -> bool {
        value.len() <= limit && !control_chars_regex().is_match(value)
    }

    pub fn valid_header(value: &Value, limit: usize) -> bool {
        match value {
            Value::String(text) => Self::valid_header_str(text, limit),
            _ => false,
        }
    }

    /// Dart `ParserRule.endpoint(value, hosts)`.
    pub fn endpoint(value: &str, hosts: &[String]) -> RuleResult<()> {
        let invalid = || ParserRuleError::invalid("解析规则请求地址不在允许范围内");
        if value.chars().count() > 2048 || has_forbidden_url_chars(value) {
            return Err(invalid());
        }
        let uri = Url::parse(value).map_err(|_| invalid())?;
        if uri.scheme() != "https" {
            return Err(invalid());
        }
        let host = uri.host_str().unwrap_or("");
        if !hosts.iter().any(|allowed| allowed == host)
            || !uri.username().is_empty()
            || uri.password().is_some()
            || uri.fragment().is_some()
            || uri.port_or_known_default() != Some(443)
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn permits_download(&self, value: &str) -> bool {
        if value.chars().count() > 16000 || has_forbidden_url_chars(value) {
            return false;
        }
        let Ok(uri) = Url::parse(value) else {
            return false;
        };
        if !matches!(uri.scheme(), "http" | "https")
            || !uri.username().is_empty()
            || uri.password().is_some()
            || uri.fragment().is_some()
            || !matches!(uri.port_or_known_default(), Some(80) | Some(443))
        {
            return false;
        }
        let host = uri.host_str().unwrap_or("");
        self.download_hosts()
            .iter()
            .any(|allowed| host == allowed || host.ends_with(&format!(".{allowed}")))
    }

    pub fn from_json(raw: &Json) -> RuleResult<Self> {
        let rule = raw.clone();
        let encoded_len = serde_json::to_string(&Value::Object(rule.clone()))
            .map(|text| text.len())
            .unwrap_or(0);
        if encoded_len > 60000
            || !num_equals(rule.get("schema"), 1)
            || !(1..=4).any(|value| num_equals(rule.get("engine"), value))
        {
            return Err(ParserRuleError::invalid("解析规则需要新版 App 或格式不正确"));
        }
        let engine = numeric_int(rule.get("engine")).unwrap_or(0);
        let platform_value = text_field(&rule, "platform", "baidu");
        let platform = platform_from_key(&platform_value);
        if !platform
            .map(|value| PUBLIC_SHARE_PLATFORMS.contains(&value))
            .unwrap_or(false)
            || (engine < 3 && platform != Some(CloudPlatform::Baidu))
            || (rule.contains_key("deviceGroup")
                && !id_regex().is_match(&rule.str("deviceGroup")))
            || (rule.contains_key("passwordStage")
                && (engine < 3
                    || !matches!(
                        rule.get("passwordStage").and_then(|v| v.as_str()),
                        Some("all") | Some("download")
                    )))
        {
            return Err(ParserRuleError::invalid("解析规则网盘或密码阶段配置无效"));
        }
        let name_ok = matches!(rule.get("name"), Some(Value::String(_)));
        if !id_regex().is_match(&rule.str("siteId"))
            || !name_ok
            || rule.str("name").trim().is_empty()
            || rule.str("name").chars().count() > 60
        {
            return Err(ParserRuleError::invalid("解析规则站点信息无效"));
        }
        for field in ["allowedHosts", "downloadHosts"] {
            let hosts = rule.get(field);
            let valid = match hosts {
                Some(Value::Array(items)) => {
                    !items.is_empty()
                        && items.len() <= 16
                        && items.iter().all(|host| match host {
                            Value::String(text) => Self::valid_host(text),
                            _ => false,
                        })
                }
                _ => false,
            };
            if !valid {
                return Err(ParserRuleError::invalid("解析规则必须声明有效的请求域名"));
            }
        }
        if let Some(download_ua) = rule.get("downloadUserAgent") {
            if !download_ua.is_null() && !Self::valid_header(download_ua, 1024) {
                return Err(ParserRuleError::invalid("解析规则下载参数无效"));
            }
        }
        if rule.contains_key("downloadHeaders") {
            let headers = rule.get("downloadHeaders");
            let headers_valid = matches!(
                headers,
                Some(Value::Array(items))
                    if engine >= 3
                        && items.len() <= 2
                        && items.iter().all(|item| matches!(
                            item.as_str(),
                            Some("Cookie") | Some("Referer")
                        ))
            );
            if !headers_valid {
                return Err(ParserRuleError::invalid("解析下载请求头配置无效"));
            }
            let contains_cookie = headers
                .and_then(|value| value.as_array())
                .map(|items| items.iter().any(|item| item.as_str() == Some("Cookie")))
                .unwrap_or(false);
            if contains_cookie {
                let download_hosts = string_list(rule.get("downloadHosts")).unwrap_or_default();
                let hosts = rule.get("downloadCredentialHosts");
                let valid = match hosts {
                    Some(Value::Array(items)) => {
                        !items.is_empty()
                            && items.len() <= 8
                            && items.iter().all(|item| match item {
                                Value::String(text) => {
                                    Self::valid_host(text) && download_hosts.contains(text)
                                }
                                _ => false,
                            })
                    }
                    _ => false,
                };
                if !valid {
                    return Err(ParserRuleError::invalid("下载凭据必须限定接收域名"));
                }
            }
        }
        if engine == 4 {
            let auth_mode = rule.get("authMode");
            let auth_valid = match auth_mode {
                None | Some(Value::Null) => true,
                Some(Value::String(value)) => value == "none" || value == "password",
                _ => false,
            };
            if rule.contains_key("execution") || !auth_valid {
                return Err(ParserRuleError::invalid("v4 流程必须由 App 本地执行"));
            }
            super::workflow::WorkflowSchema::validate(&rule)?;
            return Ok(Self::new(rule));
        }
        if engine == 2 || rule.contains_key("execution") {
            let execution = rule.obj("execution");
            if execution.str("type") != "server"
                || !id_regex().is_match(&execution.str("adapter"))
                || rule.get("authMode").and_then(|v| v.as_str()) != Some("none")
                || rule.contains_key("operations")
                || !matches!(execution.get("options"), Some(Value::Object(_)))
            {
                return Err(ParserRuleError::invalid("后台解析规则格式不正确"));
            }
            return Ok(Self::new(rule));
        }
        if let Some(auth_mode) = rule.get("authMode") {
            let allowed = auth_mode.as_str() == Some("password")
                || (engine == 3 && auth_mode.as_str() == Some("none"));
            if !allowed {
                return Err(ParserRuleError::invalid("客户端规则不能执行后台操作"));
            }
        }
        let allowed_hosts = string_list(rule.get("allowedHosts")).unwrap_or_default();
        for name in ["list", "download"] {
            let operations = rule.obj("operations");
            let op = operations.obj(name);
            let steps_valid = match op.get("steps") {
                Some(Value::Array(items)) => !items.is_empty() && items.len() <= 8,
                _ => false,
            };
            if !steps_valid || !matches!(op.get("result"), Some(Value::Object(_))) {
                return Err(ParserRuleError::invalid("解析规则缺少列表或下载步骤"));
            }
            let steps = op.get("steps").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let mut seen: HashSet<String> = HashSet::new();
            for value in steps {
                let Value::Object(step_map) = value else {
                    return Err(ParserRuleError::invalid("解析步骤格式错误"));
                };
                let step = as_json(&Value::Object(step_map));
                let id = step.str("id");
                let method = step.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let url_is_string = matches!(step.get("url"), Some(Value::String(_)));
                if !step_id_regex().is_match(&id)
                    || !seen.insert(id)
                    || !matches!(method, "GET" | "POST")
                    || !url_is_string
                {
                    return Err(ParserRuleError::invalid("解析请求步骤无效"));
                }
                Self::endpoint(&step.str("url"), &allowed_hosts)?;
                let codec = text_field(&step, "codec", "json");
                let decode = text_field(&step, "decode", "json");
                if !matches!(
                    codec.as_str(),
                    "json" | "form" | "checkrand" | "kdown_csrf" | "kdown_download"
                ) || !matches!(decode.as_str(), "json" | "text" | "kdown")
                {
                    return Err(ParserRuleError::invalid("解析规则需要新版算法支持"));
                }
                if method == "GET" && codec != "json" {
                    return Err(ParserRuleError::invalid("解析 GET 请求不能使用请求体算法"));
                }
                if let Some(headers) = step.get("headers") {
                    if !headers.is_null() && !matches!(headers, Value::Object(_)) {
                        return Err(ParserRuleError::invalid("解析请求头无效"));
                    }
                }
                for (key, value) in step.obj("headers") {
                    if !header_name_regex().is_match(&key)
                        || FORBIDDEN_HEADERS.contains(&key.to_lowercase().as_str())
                        || matches!(value, Value::String(_)) && !Self::valid_header(&value, 16000)
                    {
                        return Err(ParserRuleError::invalid(
                            "解析规则不能设置账号凭据或连接控制请求头",
                        ));
                    }
                }
                if let Some(optional) = step.get("optional") {
                    let optional_bool = optional.as_bool();
                    if optional_bool.is_none()
                        || (optional_bool == Some(true)
                            && (method != "GET" || decode != "text"))
                    {
                        return Err(ParserRuleError::invalid("仅公钥文本读取步骤可以忽略失败"));
                    }
                }
                let timeout = step.get("timeout").cloned().unwrap_or(json!(15));
                let timeout_value = strict_int(Some(&timeout));
                if timeout_value.map(|v| !(1..=60).contains(&v)).unwrap_or(true) {
                    return Err(ParserRuleError::invalid("解析超时设置无效"));
                }
                let errors_value = step.get("errors").cloned().unwrap_or_else(|| json!([]));
                let errors = match errors_value {
                    Value::Array(items) if items.len() <= 32 => items,
                    _ => return Err(ParserRuleError::invalid("解析错误规则无效")),
                };
                for item in errors {
                    let error = as_json(&item);
                    let code = error.get("code").and_then(|v| v.as_str()).unwrap_or("");
                    if !error.contains_key("when") || !ERROR_CODES.contains(&code) {
                        return Err(ParserRuleError::invalid("解析错误判断无效"));
                    }
                }
            }
            if op.contains_key("pagination") {
                let p = op.obj("pagination");
                let max_value = p.get("maxPages").cloned().unwrap_or(json!(20));
                let max = strict_int(Some(&max_value));
                if name != "list"
                    || !matches!(op.get("pagination"), Some(Value::Object(_)))
                    || max.map(|v| !(1..=20).contains(&v)).unwrap_or(true)
                {
                    return Err(ParserRuleError::invalid("解析分页设置无效"));
                }
            }
        }
        let mut nodes: i64 = 0;
        validate_v3_expression(
            rule.get("operations").unwrap_or(&Value::Null),
            0,
            &mut nodes,
            engine,
        )?;
        Ok(Self::new(rule))
    }

    pub fn download_headers(&self, result: &Json) -> RuleResult<HashMap<String, String>> {
        let invalid = || ParserRuleError::new("RULE_HEADER", "解析站返回的下载参数无效");
        let Some(value) = result.get("headers") else {
            return Ok(HashMap::new());
        };
        if value.is_null() {
            return Ok(HashMap::new());
        }
        let Value::Object(map) = value else {
            return Err(invalid());
        };
        if map.len() > 2 {
            return Err(invalid());
        }
        let allowed = string_list(self.json.get("downloadHeaders")).unwrap_or_default();
        let mut headers = HashMap::new();
        for (key, value) in map {
            let text = match value {
                Value::String(text) => text.clone(),
                _ => return Err(ParserRuleError::new("RULE_HEADER", "解析站返回了未声明的下载参数")),
            };
            if !allowed.contains(key) || !Self::valid_header_str(&text, 16384) {
                return Err(ParserRuleError::new(
                    "RULE_HEADER",
                    "解析站返回了未声明的下载参数",
                ));
            }
            if !text.is_empty() {
                headers.insert(key.clone(), text);
            }
        }
        Ok(headers)
    }

    pub fn validate_result(
        &self,
        operation: &str,
        result: &Json,
        input: &Json,
    ) -> RuleResult<()> {
        if operation == "list" {
            let Some(Value::Array(list)) = result.get("list") else {
                return Err(ParserRuleError::new("RULE_RESPONSE", "解析规则未返回文件列表"));
            };
            if list.len() > 10000 {
                return Err(ParserRuleError::new("RULE_RESPONSE", "解析规则未返回文件列表"));
            }
            for entry in list {
                let file = as_json(entry);
                if file.str("fs_id").is_empty()
                    || file.str("server_filename").is_empty()
                    || (file.integer("isdir") == 1 && !file.str("path").starts_with('/'))
                {
                    return Err(ParserRuleError::new("RULE_RESPONSE", "解析文件信息不完整"));
                }
                if let Some(extra) = file.get("extra") {
                    if !extra.is_null() {
                        let size = serde_json::to_string(extra)
                            .map(|text| text.len())
                            .unwrap_or(0);
                        if !matches!(extra, Value::Object(_)) || size > 16384 {
                            return Err(ParserRuleError::new("RULE_RESPONSE", "文件取链参数过大"));
                        }
                    }
                }
            }
            let state = result.get("state").cloned().unwrap_or_else(|| json!({}));
            let state_size = serde_json::to_string(&state)
                .map(|text| text.len())
                .unwrap_or(0);
            if state_size > 8192 {
                return Err(ParserRuleError::new("RULE_RESPONSE", "解析分享状态信息过大"));
            }
            return Ok(());
        }
        if result.str("fs_id") != input.obj("file").str("fs_id") {
            return Err(ParserRuleError::new(
                "RULE_FILE_MISMATCH",
                "解析返回的文件不一致，请重新解析",
            ));
        }
        let Some(Value::Array(urls)) = result.get("urls") else {
            return Err(ParserRuleError::new(
                "RULE_DOWNLOAD_URL",
                "解析站未返回有效下载地址",
            ));
        };
        let valid_urls: Vec<String> = urls
            .iter()
            .filter_map(|value| value.as_str())
            .filter(|url| self.permits_download(url))
            .map(str::to_string)
            .collect();
        if urls.len() > 32 || valid_urls.is_empty() {
            return Err(ParserRuleError::new(
                "RULE_DOWNLOAD_URL",
                "解析站未返回有效下载地址",
            ));
        }
        let ua = result.get("ua").cloned().unwrap_or_else(|| json!(""));
        if !Self::valid_header(&ua, 1024) {
            return Err(ParserRuleError::new("RULE_HEADER", "解析站返回的下载参数无效"));
        }
        self.download_headers(result)?;
        if !result.obj("headers").str("Cookie").is_empty() {
            let credential_hosts =
                string_list(self.json.get("downloadCredentialHosts")).unwrap_or_default();
            for url in &valid_urls {
                let host = Url::parse(url)
                    .ok()
                    .and_then(|uri| uri.host_str().map(str::to_string))
                    .unwrap_or_default();
                if !credential_hosts
                    .iter()
                    .any(|allowed| host == *allowed || host.ends_with(&format!(".{allowed}")))
                {
                    return Err(ParserRuleError::new(
                        "RULE_HEADER",
                        "下载凭据与文件地址不匹配",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn validate_v3_expression(
    value: &Value,
    depth: i64,
    nodes: &mut i64,
    engine: i64,
) -> RuleResult<()> {
    *nodes += 1;
    if *nodes > 6000 || depth > 20 {
        return Err(ParserRuleError::invalid("解析规则过于复杂"));
    }
    match value {
        Value::String(text) => {
            if text.len() > 8192 || expression_control_regex().is_match(text) {
                return Err(ParserRuleError::invalid("解析规则文本无效"));
            }
        }
        Value::Array(items) => {
            for item in items {
                validate_v3_expression(item, depth + 1, nodes, engine)?;
            }
        }
        Value::Object(map) => {
            if map.contains_key("$ref") {
                let reference = map.get("$ref");
                let valid = map.len() == 1
                    && matches!(reference, Some(Value::String(text)) if v3_ref_regex().is_match(text));
                if !valid {
                    return Err(ParserRuleError::invalid("解析规则引用路径无效"));
                }
                return Ok(());
            }
            if let Some(op) = map.get("$op") {
                let op_name = op.as_str().unwrap_or("");
                let args_valid = matches!(map.get("args"), Some(Value::Array(args)) if args.len() <= 20);
                if !OPERATIONS.contains(&op_name)
                    || (engine != 3 && matches!(op_name, "hostMatches" | "cookieMerge"))
                    || !args_valid
                {
                    return Err(ParserRuleError::invalid("解析规则表达式不受支持"));
                }
            }
            for (key, item) in map {
                if key.starts_with('$') && key != "$op" {
                    return Err(ParserRuleError::invalid("解析规则字段不受支持"));
                }
                validate_v3_expression(item, depth + 1, nodes, engine)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Dart `RuleExpression` (v3 base evaluator).
#[derive(Debug, Clone)]
pub struct RuleExpression {
    pub remaining: i64,
}

impl Default for RuleExpression {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleExpression {
    pub fn new() -> Self {
        Self { remaining: 100000 }
    }

    pub fn eval(&mut self, value: &Value, scope: &Json, depth: usize) -> RuleResult<Value> {
        eval_base(self, value, scope, depth)
    }

    pub fn host_matches(value: &Value, domain: &Value) -> bool {
        let text = Self::text(value);
        let host = Self::text(domain).to_lowercase();
        let Ok(uri) = Url::parse(&text) else {
            return false;
        };
        if !matches!(uri.scheme(), "http" | "https") || !ParserRule::valid_host(&host) {
            return false;
        }
        let uri_host = uri.host_str().unwrap_or("").to_lowercase();
        uri_host == host || uri_host.ends_with(&format!(".{host}"))
    }

    pub fn merge_cookies(account: &Value, sender: &Value, names: &Value) -> RuleResult<String> {
        let account_text = Self::text(account);
        let sender_text = Self::text(sender);
        let invalid = || ParserRuleError::new("RULE_HEADER", "解析下载凭据格式无效");
        let Some(name_list) = names.as_array() else {
            return Err(invalid());
        };
        if !ParserRule::valid_header_str(&account_text, 16000)
            || !ParserRule::valid_header_str(&sender_text, 16000)
            || name_list.len() > 32
            || name_list.iter().any(|name| !matches!(name, Value::String(_)))
        {
            return Err(invalid());
        }
        let overrides: HashSet<String> = name_list
            .iter()
            .filter_map(|name| name.as_str())
            .map(|name| name.to_lowercase())
            .collect();
        let cookie_name = Regex::new(r"^[A-Za-z0-9_.-]+$").unwrap();
        let parse = |value: &str| -> RuleResult<HashMap<String, String>> {
            let mut out = HashMap::new();
            for entry in value.split(';') {
                let part = entry.trim();
                if part.is_empty() {
                    continue;
                }
                let Some(at) = part.find('=') else {
                    return Err(invalid());
                };
                if at == 0 || at > 128 {
                    return Err(invalid());
                }
                let name = part[..at].trim();
                if !cookie_name.is_match(name) {
                    return Err(invalid());
                }
                out.insert(name.to_string(), part[at + 1..].to_string());
            }
            Ok(out)
        };
        let mut cookies = parse(&account_text)?;
        for (key, value) in parse(&sender_text)? {
            if overrides.contains(&key.to_lowercase()) || !cookies.contains_key(&key) {
                cookies.insert(key, value);
            }
        }
        let result = cookies
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !ParserRule::valid_header_str(&result, 16000) {
            return Err(ParserRuleError::new("RULE_HEADER", "解析下载凭据过长"));
        }
        Ok(result)
    }

    /// Dart `RuleExpression.text(value)`.
    pub fn text(value: &Value) -> String {
        match value {
            Value::String(text) => text.clone(),
            Value::Number(number) => number.to_string(),
            Value::Bool(value) => value.to_string(),
            _ => String::new(),
        }
    }

    /// Dart `RuleExpression.path(scope, path)`.
    pub fn path(scope: &Json, path: &str) -> Value {
        let root = Value::Object(scope.clone());
        let mut current = &root;
        for part in path.split('.') {
            match current {
                Value::Object(map) => match map.get(part) {
                    Some(value) => current = value,
                    None => return Value::Null,
                },
                Value::Array(items) => match part.parse::<usize>() {
                    Ok(index) if index < items.len() => current = &items[index],
                    _ => return Value::Null,
                },
                _ => return Value::Null,
            }
        }
        current.clone()
    }
}

impl Evaluator for RuleExpression {
    fn eval(&mut self, value: &Value, scope: &Json, depth: usize) -> RuleResult<Value> {
        eval_base(self, value, scope, depth)
    }

    fn remaining_mut(&mut self) -> &mut i64 {
        &mut self.remaining
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal_v4() -> Json {
        as_json(&json!({
            "schema": 1,
            "engine": 4,
            "siteId": "workflow_test",
            "platform": "baidu",
            "name": "测试",
            "authMode": "none",
            "allowedHosts": ["api.example.com"],
            "downloadHosts": ["files.example.com"],
            "operations": {
                "list": {
                    "steps": [
                        {"id": "load", "method": "GET", "url": "https://api.example.com/list"}
                    ],
                    "result": {"list": {"$ref": "last.files"}}
                },
                "download": {
                    "steps": [
                        {"id": "link", "method": "GET", "url": "https://api.example.com/link"}
                    ],
                    "result": {
                        "fs_id": {"$ref": "input.file.fs_id"},
                        "urls": [{"$ref": "last.url"}]
                    }
                }
            }
        }))
    }

    #[test]
    fn validates_minimal_v4_rule_and_rejects_bad_shapes() {
        let raw = minimal_v4();
        let rule = ParserRule::from_json(&raw).unwrap();
        assert_eq!(rule.site_id(), "workflow_test");
        assert_eq!(rule.platform(), CloudPlatform::Baidu);
        assert!(!rule.runs_on_server());
        assert!(!rule.requires_password());

        let mut bad = minimal_v4();
        bad.get_mut("operations").unwrap()["list"]["steps"][0]["url"] =
            json!("http://api.example.com/list");
        assert_eq!(ParserRule::from_json(&bad).unwrap_err().code, "INVALID_RULE");

        let mut bad = minimal_v4();
        bad.get_mut("operations").unwrap()["list"]["steps"][0]["headers"] =
            json!({"Cookie": "x"});
        assert_eq!(ParserRule::from_json(&bad).unwrap_err().code, "INVALID_RULE");

        let mut bad = minimal_v4();
        bad.insert("execution".into(), json!({"type": "server"}));
        assert_eq!(ParserRule::from_json(&bad).unwrap_err().code, "INVALID_RULE");

        let mut bad = minimal_v4();
        bad.get_mut("operations").unwrap()["list"]["result"] =
            json!({"x": {"$op": "eval", "args": ["1"]}});
        assert_eq!(ParserRule::from_json(&bad).unwrap_err().code, "INVALID_RULE");

        let mut bad = minimal_v4();
        bad.insert("allowedHosts".into(), json!(["127.0.0.1"]));
        assert_eq!(ParserRule::from_json(&bad).unwrap_err().code, "INVALID_RULE");
    }

    #[test]
    fn validates_server_rule() {
        let raw = as_json(&json!({
            "schema": 1,
            "engine": 2,
            "siteId": "mdx_convert",
            "name": "公益通道五",
            "authMode": "none",
            "allowedHosts": ["file.mdx.wang"],
            "downloadHosts": ["baidu.com"],
            "execution": {
                "type": "server",
                "adapter": "mdx_convert",
                "options": {"baseUrl": "https://file.mdx.wang"}
            }
        }));
        let rule = ParserRule::from_json(&raw).unwrap();
        assert!(rule.runs_on_server());
        assert_eq!(rule.share_timeout(), Duration::from_secs(390));
    }

    #[test]
    fn validates_download_result_and_headers() {
        let raw = as_json(&json!({
            "schema": 1,
            "engine": 4,
            "siteId": "workflow_test",
            "platform": "baidu",
            "name": "测试",
            "authMode": "none",
            "allowedHosts": ["api.example.com"],
            "downloadHosts": ["files.example.com"],
            "downloadHeaders": ["Cookie"],
            "downloadCredentialHosts": ["files.example.com"],
            "operations": {
                "list": {
                    "steps": [{"id": "load", "method": "GET", "url": "https://api.example.com/list"}],
                    "result": {}
                },
                "download": {
                    "steps": [{"id": "link", "method": "GET", "url": "https://api.example.com/link"}],
                    "result": {}
                }
            }
        }));
        let rule = ParserRule::from_json(&raw).unwrap();
        let input = as_json(&json!({"file": {"fs_id": "f1", "server_filename": "a.zip"}}));
        let result = as_json(&json!({
            "fs_id": "f1",
            "urls": ["https://files.example.com/a?sign=1"],
            "ua": "ua",
            "headers": {"Cookie": "x=1"}
        }));
        rule.validate_result("download", &result, &input).unwrap();
        assert_eq!(rule.download_headers(&result).unwrap().get("Cookie").map(String::as_str), Some("x=1"));

        let mut wrong = result.clone();
        wrong.insert("fs_id".into(), json!("f2"));
        assert_eq!(
            rule.validate_result("download", &wrong, &input).unwrap_err().code,
            "RULE_FILE_MISMATCH"
        );
        let mut bad_url = result.clone();
        bad_url.insert("urls".into(), json!(["https://evil.example.net/a"]));
        assert_eq!(
            rule.validate_result("download", &bad_url, &input).unwrap_err().code,
            "RULE_DOWNLOAD_URL"
        );
        let mut bad_header = result.clone();
        bad_header.insert("headers".into(), json!({"Referer": "https://x"}));
        assert_eq!(
            rule.download_headers(&bad_header).unwrap_err().code,
            "RULE_HEADER"
        );
    }

    #[test]
    fn base_expression_keeps_large_ids_and_boolean_semantics() {
        let mut expr = RuleExpression::new();
        let scope = Json::new();
        assert_eq!(
            expr.eval(&json!({"$op": "int", "args": ["9007199254740993"]}), &scope, 0).unwrap(),
            json!(9007199254740993i64)
        );
        assert_eq!(
            expr.eval(&json!({"$op": "eq", "args": [true, 1]}), &scope, 0).unwrap(),
            json!(false)
        );
        assert_eq!(
            expr.eval(&json!({"$op": "coalesce", "args": [null, "", 0, 3]}), &scope, 0).unwrap(),
            json!(0)
        );
        assert_eq!(
            expr.eval(&json!({"$op": "map", "args": [null, {"$ref": "item.id"}]}), &scope, 0)
                .unwrap_err()
                .code,
            "RULE_RESPONSE"
        );
    }
}
