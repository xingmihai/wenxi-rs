//! Port of `lib/diagnostics/redaction.dart` and a lightweight version of
//! `lib/diagnostics/diagnostic_summary.dart`.

use std::sync::OnceLock;

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc};
use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use serde_json::Value;

use crate::json::{as_json, Json, JsonExt};

pub const APPLICATION_VERSION: &str = "2.4.5+245";

/// Diagnostics never need account secrets, user filenames, or complete URLs.
/// Apply this at collection time and again when packaging native reports.
pub struct LogRedactor;

impl LogRedactor {
    pub const HIDDEN: &'static str = "[已隐藏]";

    fn secret_key_regex() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| {
            Regex::new(
                r"(?i)cookie|authorization|password|passwd|passcode|token|secret|credential|capability|parserstate|x-parser-job-key|extract|提取码|访问码|密码|口令|skey|signature|sign$|kps$|^vcode$|service_?ticket|headers|body|filename|savedpath|destination|sharetext|bduss|__puus|__pus|^pwd$|access_?code|access_?pass|login_user|sessionkey|^primary$|^secondary$|^epd$|^username$|^passport$|^mobile$|^paramid$|^lt$|^reqid$|validate|^cp$|^pb$",
            )
            .unwrap()
        })
    }

    fn controls_regex() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]").unwrap())
    }

    fn header_regex() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| {
            Regex::new(
                r"(?i)(?:set-cookie|cookie|authorization|proxy-authorization)\s*[=:]\s*[^\r\n]+",
            )
            .unwrap()
        })
    }

    fn url_regex() -> &'static FancyRegex {
        static RE: OnceLock<FancyRegex> = OnceLock::new();
        RE.get_or_init(|| {
            FancyRegex::new(
                r#"(?i)(?<![A-Za-z0-9_])(?:https?|wss?|content|file|magnet|data):[^\s<>"']+"#,
            )
            .unwrap()
        })
    }

    fn nrp_regex() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"\{(?:NRP|RSA)\}[A-Za-z0-9+/=]+").unwrap())
    }

    fn pair_regex() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| {
            Regex::new(
                r#"(?i)((?:[A-Za-z0-9_.-]*(?:token|secret|password|passwd|passcode|credential|capability|parserstate|x-parser-job-key|skey|signature|cookie|access_?pass|kps|service_?ticket)[A-Za-z0-9_.-]*|sign|vcode|BDUSS|STOKEN|__puus|__pus|pwd|access_?code|LOGIN_USER|sessionKey|primary|secondary|epd|username|passport|mobile|paramid|lt|reqid|validate|validateCode|smsValidateCode|cp|pb|提取码|访问码|密码|口令)["']?\s*[=:：]\s*)(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;&}\]\r\n]+)"#,
            )
            .unwrap()
        })
    }

    fn chinese_code_regex() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| {
            Regex::new(r"((?:提取码|访问码|密码|口令)\s+)[A-Za-z0-9_-]+").unwrap()
        })
    }

    fn bearer_regex() -> &'static FancyRegex {
        static RE: OnceLock<FancyRegex> = OnceLock::new();
        RE.get_or_init(|| {
            FancyRegex::new(r"(?i)(?<![A-Za-z0-9_])(?:Bearer|Basic)\s+[A-Za-z0-9+/=_-]+")
                .unwrap()
        })
    }

    fn windows_drive_regex() -> &'static FancyRegex {
        static RE: OnceLock<FancyRegex> = OnceLock::new();
        RE.get_or_init(|| {
            FancyRegex::new(r#"(?<![A-Za-z0-9_])[A-Za-z]:[\\/][^\r\n"'<>]*"#).unwrap()
        })
    }

    fn unc_regex() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r#"\\\\[^\r\n"'<> ]+\\[^\r\n"'<>]*"#).unwrap())
    }

    fn unix_path_regex() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| {
            Regex::new(
                r#"/(?:storage|sdcard|data|home|Users|tmp|mnt|private|var|Volumes)/[^\r\n"'<>]*"#,
            )
            .unwrap()
        })
    }

    fn email_regex() -> &'static FancyRegex {
        static RE: OnceLock<FancyRegex> = OnceLock::new();
        RE.get_or_init(|| {
            FancyRegex::new(
                r"(?<![A-Za-z0-9_])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9_])",
            )
            .unwrap()
        })
    }

    fn phone_regex() -> &'static FancyRegex {
        static RE: OnceLock<FancyRegex> = OnceLock::new();
        RE.get_or_init(|| {
            FancyRegex::new(r"(?<![A-Za-z0-9_])1[3-9][0-9]{9}(?![A-Za-z0-9_])").unwrap()
        })
    }

    fn ip_regex() -> &'static FancyRegex {
        static RE: OnceLock<FancyRegex> = OnceLock::new();
        RE.get_or_init(|| {
            FancyRegex::new(r"(?<![A-Za-z0-9_])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![A-Za-z0-9_])")
                .unwrap()
        })
    }

    pub fn text(value: &str, limit: usize) -> String {
        let input_limit = if limit > 48000 { 64000 } else { 48000 };
        let mut input = value.to_string();
        if input.chars().count() > input_limit {
            input = input.chars().take(input_limit).collect();
        }
        input = Self::controls_regex().replace_all(&input, "").into_owned();
        input = Self::header_regex()
            .replace_all(&input, "凭据: [已隐藏]")
            .into_owned();
        input = Self::url_regex()
            .replace_all(&input, "[链接已隐藏]")
            .into_owned();
        input = Self::nrp_regex()
            .replace_all(&input, Self::HIDDEN)
            .into_owned();
        input = Self::pair_regex()
            .replace_all(&input, |captures: &regex::Captures| {
                format!(
                    "{}[已隐藏]",
                    captures.get(1).map(|m| m.as_str()).unwrap_or("")
                )
            })
            .into_owned();
        input = Self::chinese_code_regex()
            .replace_all(&input, |captures: &regex::Captures| {
                format!(
                    "{}[已隐藏]",
                    captures.get(1).map(|m| m.as_str()).unwrap_or("")
                )
            })
            .into_owned();
        input = Self::bearer_regex()
            .replace_all(&input, Self::HIDDEN)
            .to_string();
        input = Self::windows_drive_regex()
            .replace_all(&input, "[本地路径已隐藏]")
            .to_string();
        input = Self::unc_regex()
            .replace_all(&input, "[本地路径已隐藏]")
            .into_owned();
        input = Self::unix_path_regex()
            .replace_all(&input, "[本地路径已隐藏]")
            .into_owned();
        input = Self::email_regex()
            .replace_all(&input, "[邮箱已隐藏]")
            .to_string();
        input = Self::phone_regex()
            .replace_all(&input, "[手机号已隐藏]")
            .to_string();
        input = Self::ip_regex()
            .replace_all(&input, "[IP 已隐藏]")
            .to_string();
        if input.chars().count() <= limit {
            input
        } else {
            let truncated: String = input.chars().take(limit).collect();
            format!("{truncated}…[已截断]")
        }
    }

    pub fn value(value: &Value, depth: usize, string_limit: usize) -> Value {
        if depth > 5 {
            return Value::String("[层级已截断]".to_string());
        }
        match value {
            Value::Null | Value::Bool(_) => value.clone(),
            Value::Number(number) => {
                if number.as_f64().map(|v| v.is_finite()).unwrap_or(true) {
                    value.clone()
                } else {
                    Value::String(number.to_string())
                }
            }
            Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (key, item) in map.iter().take(64) {
                    let clean_key = Self::text(key, 80);
                    let cleaned = if Self::secret_key_regex().is_match(key) {
                        Value::String(Self::HIDDEN.to_string())
                    } else {
                        let limit = match key.as_str() {
                            "stack" => 12000,
                            "trace" => 64000,
                            _ => 4096,
                        };
                        Self::value(item, depth + 1, limit)
                    };
                    out.insert(clean_key, cleaned);
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .take(100)
                    .map(|item| Self::value(item, depth + 1, 4096))
                    .collect(),
            ),
            Value::String(text) => Value::String(Self::text(text, string_limit)),
        }
    }

    pub fn json(data: &Value) -> String {
        serde_json::to_string(&Self::value(data, 0, 4096)).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct DiagnosticLogEntry {
    pub data: Json,
}

impl DiagnosticLogEntry {
    pub fn new(data: Json) -> Self {
        Self { data }
    }

    pub fn level(&self) -> String {
        self.data
            .get("level")
            .and_then(|value| {
                if value.is_null() {
                    None
                } else {
                    Some(display_value(value))
                }
            })
            .unwrap_or_else(|| "info".to_string())
    }

    pub fn event(&self) -> String {
        self.data
            .get("event")
            .and_then(|value| {
                if value.is_null() {
                    None
                } else {
                    Some(display_value(value))
                }
            })
            .unwrap_or_default()
    }

    pub fn time(&self) -> String {
        self.data
            .get("time")
            .and_then(|value| {
                if value.is_null() {
                    None
                } else {
                    Some(display_value(value))
                }
            })
            .unwrap_or_default()
    }
}

/// Lightweight equivalent of the Flutter `DiagnosticLog` view used by the
/// summary. Higher layers collect entries and pass them here.
#[derive(Debug, Clone)]
pub struct DiagnosticLog {
    pub clock: DateTime<Utc>,
    pub enabled: bool,
    pub storage_error: Option<String>,
    pub previous_session_interrupted: bool,
    pub system_version: String,
    pub entries: Vec<DiagnosticLogEntry>,
}

impl DiagnosticLog {
    pub fn new(clock: DateTime<Utc>) -> Self {
        Self {
            clock,
            enabled: true,
            storage_error: None,
            previous_session_interrupted: false,
            system_version: String::new(),
            entries: Vec::new(),
        }
    }

    pub fn entries(&self, errors_only: bool) -> Vec<&DiagnosticLogEntry> {
        let mut result: Vec<&DiagnosticLogEntry> = self
            .entries
            .iter()
            .filter(|entry| {
                !errors_only
                    || matches!(entry.level().as_str(), "warning" | "error" | "fatal")
            })
            .collect();
        result.sort_by(|a, b| b.time().cmp(&a.time()));
        result.truncate(100);
        result
    }
}

fn display_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        other => other.to_string(),
    }
}

fn clean(value: Option<&Value>, limit: usize) -> String {
    match value {
        None | Some(Value::Null) => LogRedactor::text("", limit),
        Some(Value::String(text)) => LogRedactor::text(text, limit),
        Some(Value::Number(number)) => LogRedactor::text(&number.to_string(), limit),
        Some(Value::Bool(flag)) => LogRedactor::text(if *flag { "true" } else { "false" }, limit),
        Some(other) => LogRedactor::text(&other.to_string(), limit),
    }
}

fn parse_log_time(text: &str) -> Option<DateTime<Utc>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    static ZONE: OnceLock<Regex> = OnceLock::new();
    let zone = ZONE.get_or_init(|| {
        Regex::new(r"(?i)(Z|[+-][0-9]{2}:?[0-9]{2})$").unwrap()
    });
    let mut normalized = if zone.is_match(trimmed) {
        trimmed.to_string()
    } else {
        format!("{trimmed}Z")
    };
    if let Some(space) = normalized.find(' ') {
        if !normalized.contains('T') {
            normalized.replace_range(space..space + 1, "T");
        }
    }
    // Normalize an offset without a colon (`+0800` -> `+08:00`).
    static OFFSET: OnceLock<Regex> = OnceLock::new();
    let offset_re = OFFSET.get_or_init(|| Regex::new(r"([+-][0-9]{2})([0-9]{2})$").unwrap());
    if let Some(captures) = offset_re.captures(&normalized) {
        let whole = captures.get(0).unwrap();
        let replacement = format!(
            "{}:{}",
            captures.get(1).unwrap().as_str(),
            captures.get(2).unwrap().as_str()
        );
        normalized.replace_range(whole.range(), &replacement);
    }
    if let Ok(parsed) = DateTime::parse_from_rfc3339(&normalized) {
        return Some(parsed.with_timezone(&Utc));
    }
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(naive) =
            NaiveDateTime::parse_from_str(trimmed.trim_end_matches('Z'), format)
        {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    NaiveDate::parse_from_str(trimmed.trim_end_matches('Z'), "%Y-%m-%d")
        .ok()
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .map(|naive| Utc.from_utc_datetime(&naive))
}

fn format_beijing_time(value: &DateTime<Utc>) -> String {
    let time = *value + Duration::hours(8);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        time.year(),
        time.month(),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

pub fn beijing_log_time(value: &Value) -> String {
    let parsed = match value {
        Value::Number(number) => {
            let millis = number
                .as_i64()
                .or_else(|| number.as_f64().map(|v| v as i64))
                .unwrap_or(0);
            DateTime::from_timestamp_millis(millis)
        }
        Value::String(text) => parse_log_time(text),
        _ => None,
    };
    match parsed {
        Some(time) => format_beijing_time(&time),
        None => "时间未记录".to_string(),
    }
}

fn timestamp(value: Option<&Value>) -> String {
    match value {
        Some(value) => beijing_log_time(value),
        None => "时间未记录".to_string(),
    }
}

pub fn event_label(event: &str) -> &'static str {
    match event {
        "flutter.framework" => "界面异常",
        "flutter.unhandled_async" => "异步操作异常",
        "app.bootstrap_failed" | "app.services_failed" => "启动失败",
        "player.load_failed" => "播放加载失败",
        "player.terminal_error" => "播放中断",
        "cloud.playback_source_failed" => "播放取源失败",
        "web_login.initialize_failed" => "网页登录初始化失败",
        "webview.environment.attempt_failed" => "网页登录环境恢复记录",
        "web_login.resource_failed" => "网页登录网络错误",
        "web_login.http_failed" => "网页登录 HTTP 错误",
        "web_login.renderer_gone" => "网页登录渲染进程退出",
        "web_login.validation_failed" => "网页登录验证失败",
        "web_login.credential_read_failed" => "网页登录状态读取失败",
        "web_login.browser_state_read_failed" => "网页登录状态读取失败",
        "web_login.page_script_failed" => "登录页面处理失败",
        _ if event.starts_with("download.") => "下载相关记录",
        _ if event.starts_with("player.") => "播放相关记录",
        _ if event.starts_with("logging.") => "日志处理异常",
        _ => "操作异常",
    }
}

pub fn exit_label(reason: &str) -> &'static str {
    match reason {
        "java_crash" => "Java/Kotlin 崩溃",
        "native_crash" => "原生崩溃",
        "anr" => "应用无响应（ANR）",
        "low_memory" => "系统内存回收",
        "user_requested" | "user_stopped" => "用户结束应用",
        "self_exit" => "应用主动退出",
        "initialization_failure" => "初始化失败",
        "signal" => "系统信号结束进程",
        _ => "其他系统退出",
    }
}

fn windows_fault(text: &mut String, report: &Json) {
    let mut details: Vec<String> = Vec::new();
    for (key, label, limit) in [
        ("exceptionCode", "异常代码", 40usize),
        ("faultModule", "模块", 160usize),
        ("faultOffset", "偏移", 40usize),
        ("version", "版本", 40usize),
    ] {
        let value = report.str(key);
        if !value.is_empty() {
            details.push(format!("{label}={}", clean(report.get(key), limit)));
        }
    }
    if !details.is_empty() {
        text.push_str(&format!("  {}\n", details.join(" · ")));
    }
}

/// A small, redacted report suitable for a user-initiated clipboard copy.
/// Full stacks and the original structured records remain in the ZIP.
pub fn diagnostic_summary(log: &DiagnosticLog, native: &Json, note: &str) -> String {
    let mut text = String::new();
    text.push_str("文析助手排查摘要\n");
    text.push_str(&format!("版本：{APPLICATION_VERSION}\n"));
    text.push_str(&format!(
        "生成时间：{}（北京时间 UTC+08:00）\n",
        format_beijing_time(&log.clock)
    ));
    text.push_str(&format!(
        "系统：{}\n",
        clean(Some(&Value::String(log.system_version.clone())), 200)
    ));
    let device = [native.str("manufacturer"), native.str("model")]
        .into_iter()
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if !device.is_empty() {
        text.push_str(&format!(
            "设备：{}\n",
            clean(Some(&Value::String(device)), 160)
        ));
    }
    if matches!(native.get("api"), Some(Value::Number(_))) {
        text.push_str(&format!(
            "Android：{} / API {}\n",
            clean(native.get("android"), 40),
            display_value(native.get("api").unwrap())
        ));
    }
    text.push_str(&format!(
        "自动记录：{}\n",
        if log.enabled {
            "开启"
        } else {
            "关闭，摘要仅使用已有记录"
        }
    ));
    if let Some(storage_error) = &log.storage_error {
        text.push_str(&format!(
            "日志存储：{}\n",
            clean(Some(&Value::String(storage_error.clone())), 400)
        ));
    }
    if log.previous_session_interrupted {
        text.push_str("上次运行缺少正常结束标记，可能是系统回收或异常退出，不能据此认定崩溃。\n");
    }
    text.push('\n');
    let problem = if note.trim().is_empty() {
        "未填写".to_string()
    } else {
        clean(Some(&Value::String(note.to_string())), 1000)
    };
    text.push_str(&format!("问题说明：{problem}\n"));
    text.push('\n');
    text.push_str("最近错误与警告（最多 3 条）：\n");
    let entries = log.entries(true);
    let entries: Vec<&DiagnosticLogEntry> = entries.into_iter().take(3).collect();
    if entries.is_empty() {
        text.push_str("暂无保存的 Flutter 错误或警告。\n");
    }
    for entry in entries {
        let data = &entry.data;
        let event = entry.event();
        let level = entry.level();
        text.push_str(&format!(
            "- {} · {} [{} / {}]\n",
            beijing_log_time(&Value::String(entry.time())),
            event_label(&event),
            clean(Some(&Value::String(event)), 120),
            clean(Some(&Value::String(level)), 20)
        ));
        let fields = data.obj("fields");
        let labels = [
            ("platform", "网盘"),
            ("stage", "阶段"),
            ("route", "路线"),
            ("flow", "流程"),
            ("httpStatus", "HTTP"),
            ("errorCode", "错误码"),
            ("errorType", "错误类型"),
            ("elapsedMs", "耗时(ms)"),
            ("isMainFrame", "主页面"),
            ("didCrash", "渲染进程崩溃"),
        ];
        let mut context: Vec<String> = Vec::new();
        for (key, label) in labels {
            if let Some(value) = fields.get(key) {
                if !value.is_null() {
                    context.push(format!("{label}={}", clean(Some(value), 100)));
                }
            }
        }
        if !context.is_empty() {
            text.push_str(&format!("  {}\n", context.join(" · ")));
        }
        if let Some(message) = data.get("message") {
            if !message.is_null() {
                text.push_str(&format!("  {}\n", clean(Some(message), 400)));
            }
        }
    }

    let mut reports: Vec<Json> = Vec::new();
    for report in native.list("reports").into_iter().take(8) {
        let content = report.str("content");
        if let Ok(parsed) = serde_json::from_str::<Value>(&content) {
            reports.push(as_json(&parsed));
        }
    }
    reports.sort_by(|a, b| b.integer("time").cmp(&a.integer("time")));
    if !reports.is_empty() {
        text.push('\n');
        text.push_str("已保存的原生异常（最多 2 条）：\n");
        for report in reports.iter().take(2) {
            text.push_str(&format!(
                "- {} · {}\n",
                timestamp(report.get("time")),
                clean(Some(&Value::String(report.str("event"))), 120)
            ));
            if let Some(cause) = report.list("causes").first() {
                text.push_str(&format!(
                    "  {}：{}\n",
                    clean(cause.get("type"), 120),
                    clean(cause.get("message"), 400)
                ));
            }
            windows_fault(&mut text, report);
        }
    }
    let mut exits = native.list("exits");
    exits.sort_by(|a, b| b.integer("time").cmp(&a.integer("time")));
    if !exits.is_empty() {
        text.push('\n');
        text.push_str("最近系统退出记录（最多 3 条，不均代表崩溃）：\n");
        for exit in exits.iter().take(3) {
            let reason = exit.str("reason");
            text.push_str(&format!(
                "- {} · {} [{}]\n",
                timestamp(exit.get("time")),
                exit_label(&reason),
                clean(Some(&Value::String(reason.clone())), 80)
            ));
            windows_fault(&mut text, exit);
            let signal = exit.str("signalName");
            if !signal.is_empty() {
                text.push_str(&format!(
                    "  信号={}\n",
                    clean(Some(&Value::String(signal)), 40)
                ));
            }
        }
    }
    if native.boolean("collectionFailed") || native.boolean("exitHistoryUnavailable") {
        text.push_str("部分系统诊断暂时无法读取，摘要保留了可用记录。\n");
    }
    text.push('\n');
    text.push_str("摘要已按日志规则脱敏，完整堆栈与操作线索请查看日志 ZIP。");
    LogRedactor::text(&text, 10000)
}

/// Convenience JSON wrapper matching Dart `LogRedactor.json`.
pub fn redact_json(value: &Value) -> String {
    LogRedactor::json(value)
}

/// Convenience helper for callers that only need a redacted string.
pub fn redact_text(value: &str) -> String {
    LogRedactor::text(value, 12000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_urls_credentials_and_paths() {
        let text = LogRedactor::text(
            "token=abc123 https://pan.baidu.com/s/xyz\ncookie: SID=1\nusername=13800138000 a@b.com /storage/emulated/0/a.txt",
            12000,
        );
        assert!(!text.contains("abc123"));
        assert!(!text.contains("pan.baidu.com"));
        assert!(!text.contains("SID=1"));
        assert!(!text.contains("13800138000"));
        assert!(!text.contains("a@b.com"));
        assert!(!text.contains("/storage/emulated/0/a.txt"));
        assert!(text.contains("[已隐藏]"));
        assert!(text.contains("[邮箱已隐藏]"));
    }

    #[test]
    fn redacts_json_values_by_key() {
        let redacted = LogRedactor::value(
            &json!({
                "password": "secret",
                "message": "token=abcd https://example.com/x",
                "stack": "at foo",
                "items": [1, 2, {"cookie": "c"}]
            }),
            0,
            4096,
        );
        assert_eq!(redacted["password"], "[已隐藏]");
        assert!(!redacted["message"].as_str().unwrap().contains("abcd"));
        assert!(!redacted["message"].as_str().unwrap().contains("example.com"));
        assert_eq!(redacted["items"][2]["cookie"], "[已隐藏]");
    }

    #[test]
    fn summary_contains_expected_sections() {
        let log = DiagnosticLog {
            clock: "2026-10-01T00:00:00Z".parse().unwrap(),
            enabled: true,
            storage_error: None,
            previous_session_interrupted: false,
            system_version: "Android 15".to_string(),
            entries: vec![DiagnosticLogEntry::new(as_json(&json!({
                "level": "error",
                "event": "player.load_failed",
                "time": "2026-10-01T00:00:00Z",
                "message": "token=abc",
                "fields": {"platform": "quark", "httpStatus": 500}
            })))],
        };
        let native = as_json(&json!({
            "manufacturer": "Google",
            "model": "Pixel",
            "api": 35,
            "android": "15",
            "collectionFailed": true
        }));
        let summary = diagnostic_summary(&log, &native, "打不开");
        assert!(summary.contains("文析助手排查摘要"));
        assert!(summary.contains("版本：2.4.5+245"));
        assert!(summary.contains("生成时间：2026-10-01 08:00:00"));
        assert!(summary.contains("设备：Google Pixel"));
        assert!(summary.contains("播放加载失败"));
        assert!(summary.contains("网盘=quark"));
        assert!(summary.contains("问题说明：打不开"));
        assert!(summary.contains("部分系统诊断暂时无法读取"));
        assert!(!summary.contains("abc"));
    }

    #[test]
    fn beijing_time_parsing() {
        assert_eq!(
            beijing_log_time(&json!("2026-10-01T00:00:00Z")),
            "2026-10-01 08:00:00"
        );
        assert_eq!(beijing_log_time(&json!(0)), "1970-01-01 08:00:00");
        assert_eq!(beijing_log_time(&json!("bad")), "时间未记录");
    }
}
