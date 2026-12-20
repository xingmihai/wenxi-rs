//! Port of `lib/domain/remote_control.dart` and
//! `lib/domain/remote_control_parser.dart`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::{AppError, AppResult};
use crate::json::Json;
use crate::models::CloudPlatform;

pub const REMOTE_UPDATE_PLATFORMS: [&str; 4] = ["android", "windows", "ios", "macos"];

/// A format error that remembers the configuration field path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlFormatException {
    pub path: String,
    pub message: String,
}

impl ControlFormatException {
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ControlFormatException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for ControlFormatException {}

impl From<ControlFormatException> for AppError {
    fn from(value: ControlFormatException) -> Self {
        AppError::new(value.message)
    }
}

fn cf(path: impl Into<String>, message: impl Into<String>) -> ControlFormatException {
    ControlFormatException::new(path, message)
}

fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

/// Dart `DateTime.toUtc().toIso8601String()` for the values this module parses.
pub fn dart_iso8601(value: &DateTime<Utc>) -> String {
    let micros = value.timestamp_subsec_micros();
    let millis = micros / 1000;
    let rest = micros % 1000;
    let base = value.format("%Y-%m-%dT%H:%M:%S");
    if rest == 0 {
        format!("{base}.{millis:03}Z")
    } else {
        format!("{base}.{millis:03}{rest:03}Z")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAnnouncement {
    pub id: String,
    pub title: String,
    pub content: String,
    pub button_text: String,
    pub button_url: Option<Url>,
}

impl RemoteAnnouncement {
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            content: content.into(),
            button_text: String::new(),
            button_url: None,
        }
    }

    pub fn with_button(mut self, text: impl Into<String>, url: Option<Url>) -> Self {
        self.button_text = text.into();
        self.button_url = url;
        self
    }

    // Local reminder state follows the displayed content, not a publisher-managed
    // ID. Keep the optional ID only for older configurations and clients.
    pub fn content_key(&self) -> String {
        let value = json!([
            self.title,
            self.content,
            self.button_text,
            self.button_url.as_ref().map(|url| url.to_string()),
        ]);
        sha256_hex(&serde_json::to_string(&value).unwrap_or_default())
    }

    fn to_announcement_json(&self) -> Json {
        let mut map = json!({
            "enabled": true,
            "title": self.title,
            "content": self.content,
        });
        if !self.id.is_empty() {
            map["id"] = json!(self.id);
        }
        if let Some(url) = &self.button_url {
            map["buttonText"] = json!(self.button_text);
            map["buttonUrl"] = json!(url.to_string());
        }
        crate::json::as_json(&map)
    }
}

/// A passive notice on the search home, independent of startup reminders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchAnnouncement {
    pub title: String,
    pub content: String,
    pub button_text: String,
    pub button_url: Option<Url>,
    pub starts_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl SearchAnnouncement {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            content: String::new(),
            button_text: String::new(),
            button_url: None,
            starts_at: None,
            expires_at: None,
        }
    }

    pub fn is_active(&self, now: &DateTime<Utc>) -> bool {
        self.starts_at
            .as_ref()
            .map(|start| now >= start)
            .unwrap_or(true)
            && self
                .expires_at
                .as_ref()
                .map(|end| now < end)
                .unwrap_or(true)
    }

    pub fn to_json(&self) -> Json {
        let mut map = json!({
            "enabled": true,
            "title": self.title,
            "content": self.content,
        });
        if let Some(url) = &self.button_url {
            map["buttonText"] = json!(self.button_text);
            map["buttonUrl"] = json!(url.to_string());
        }
        if let Some(start) = &self.starts_at {
            map["startsAt"] = json!(dart_iso8601(start));
        }
        if let Some(end) = &self.expires_at {
            map["expiresAt"] = json!(dart_iso8601(end));
        }
        crate::json::as_json(&map)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudControl {
    pub enabled: bool,
    pub message: String,
    pub expires_at: Option<DateTime<Utc>>,
}

impl Default for CloudControl {
    fn default() -> Self {
        Self {
            enabled: true,
            message: String::new(),
            expires_at: None,
        }
    }
}

impl CloudControl {
    pub fn reason(&self, platform: CloudPlatform) -> String {
        if !self.message.is_empty() {
            self.message.clone()
        } else {
            format!("{}暂时停用，请稍后再试", platform.label())
        }
    }

    fn to_wire_json(&self) -> Json {
        let mut map = json!({
            "enabled": self.enabled,
            "message": self.message,
        });
        if let Some(expires_at) = &self.expires_at {
            map["expiresAt"] = json!(dart_iso8601(expires_at));
        }
        crate::json::as_json(&map)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteUpdate {
    pub version: String,
    pub build: i64,
    pub download_url: Url,
    pub notes: String,
    pub force: bool,
    pub expires_at: Option<DateTime<Utc>>,
    /// GitHub may provide a version without an Android/Windows build number.
    pub release_key: Option<String>,
    pub in_app_download_url: Option<Url>,
    pub in_app_passcode: String,
    pub package_sha256: String,
    pub package_size: i64,
}

impl RemoteUpdate {
    pub fn new(
        version: impl Into<String>,
        build: i64,
        download_url: Url,
        notes: impl Into<String>,
    ) -> Self {
        Self {
            version: version.into(),
            build,
            download_url,
            notes: notes.into(),
            force: false,
            expires_at: None,
            release_key: None,
            in_app_download_url: None,
            in_app_passcode: String::new(),
            package_sha256: String::new(),
            package_size: 0,
        }
    }

    pub fn app_download_url(&self) -> &Url {
        self.in_app_download_url.as_ref().unwrap_or(&self.download_url)
    }

    pub fn key(&self) -> String {
        self.release_key
            .clone()
            .unwrap_or_else(|| format!("build:{}", self.build))
    }

    pub fn with_force(mut self, force: bool) -> Self {
        self.force = force;
        self
    }

    pub fn with_expires_at(mut self, expires_at: Option<DateTime<Utc>>) -> Self {
        self.expires_at = expires_at;
        self
    }

    pub fn with_release_key(mut self, release_key: Option<String>) -> Self {
        self.release_key = release_key;
        self
    }

    pub fn with_in_app_download_url(mut self, url: Option<Url>) -> Self {
        self.in_app_download_url = url;
        self
    }

    pub fn with_in_app_passcode(mut self, passcode: impl Into<String>) -> Self {
        self.in_app_passcode = passcode.into();
        self
    }

    pub fn with_package_sha256(mut self, digest: impl Into<String>) -> Self {
        self.package_sha256 = digest.into();
        self
    }

    pub fn with_package_size(mut self, size: i64) -> Self {
        self.package_size = size;
        self
    }

    fn to_wire_json(&self) -> Json {
        let mut map = json!({
            "enabled": true,
            "force": self.force,
            "version": self.version,
            "build": self.build,
            "downloadUrl": self.download_url.to_string(),
            "notes": self.notes,
        });
        if let Some(url) = &self.in_app_download_url {
            map["inAppDownloadUrl"] = json!(url.to_string());
        }
        if !self.in_app_passcode.is_empty() {
            map["inAppPasscode"] = json!(self.in_app_passcode);
        }
        if !self.package_sha256.is_empty() {
            map["packageSha256"] = json!(self.package_sha256);
        }
        if self.package_size > 0 {
            map["packageSize"] = json!(self.package_size);
        }
        if let Some(expires_at) = &self.expires_at {
            map["expiresAt"] = json!(dart_iso8601(expires_at));
        }
        crate::json::as_json(&map)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteControlConfig {
    pub revision: i64,
    pub announcement: Option<RemoteAnnouncement>,
    pub search_announcement: Option<SearchAnnouncement>,
    pub clouds: HashMap<CloudPlatform, CloudControl>,
    pub updates: HashMap<String, RemoteUpdate>,
    pub help_url: Option<Url>,
    pub about_description: String,
    pub parser_hub_url: Option<Url>,
}

impl Default for RemoteControlConfig {
    fn default() -> Self {
        Self {
            revision: 0,
            announcement: None,
            search_announcement: None,
            clouds: HashMap::new(),
            updates: HashMap::new(),
            help_url: None,
            about_description: String::new(),
            parser_hub_url: None,
        }
    }
}

impl RemoteControlConfig {
    pub const MAX_BYTES: usize = 256 * 1024;
    pub const DEFAULT_ABOUT_DESCRIPTION: &'static str =
        "网盘文件管理与 Gopeed 下载器\nAndroid · iOS · Windows · macOS";

    pub fn defaults() -> Self {
        Self::default()
    }

    pub fn about_text(&self) -> String {
        if self.about_description.is_empty() {
            Self::DEFAULT_ABOUT_DESCRIPTION.to_string()
        } else {
            self.about_description.clone()
        }
    }

    pub fn cloud(&self, platform: CloudPlatform) -> CloudControl {
        self.clouds.get(&platform).cloned().unwrap_or_default()
    }

    pub fn decode(text: &str) -> AppResult<Self> {
        let document = RemoteControlDocument::decode(text, &Self::defaults())
            .map_err(AppError::from)?;
        document.validated().map_err(AppError::from)
    }

    pub fn from_json(value: &Value) -> AppResult<Self> {
        let document = RemoteControlDocument::parse(value, &Self::defaults())
            .map_err(AppError::from)?;
        document.validated().map_err(AppError::from)
    }

    pub fn to_json(&self) -> Json {
        let mut map = Json::new();
        map.insert("schema".into(), json!(1));
        map.insert("revision".into(), json!(self.revision));
        if let Some(notice) = &self.search_announcement {
            map.insert("searchAnnouncement".into(), Value::Object(notice.to_json()));
        }
        if let Some(notice) = &self.announcement {
            map.insert(
                "announcement".into(),
                Value::Object(notice.to_announcement_json()),
            );
        }
        let mut clouds = Json::new();
        for platform in CloudPlatform::ALL {
            clouds.insert(
                platform.name().to_string(),
                Value::Object(self.cloud(platform).to_wire_json()),
            );
        }
        map.insert("clouds".into(), Value::Object(clouds));
        let mut updates = Json::new();
        for platform in REMOTE_UPDATE_PLATFORMS {
            if let Some(update) = self.updates.get(platform) {
                updates.insert(platform.to_string(), Value::Object(update.to_wire_json()));
            }
        }
        map.insert("updates".into(), Value::Object(updates));
        if let Some(url) = &self.help_url {
            map.insert(
                "help".into(),
                json!({"enabled": true, "url": url.to_string()}),
            );
        }
        if !self.about_description.is_empty() {
            map.insert(
                "about".into(),
                json!({"description": self.about_description}),
            );
        }
        if let Some(url) = &self.parser_hub_url {
            map.insert("parserHub".into(), json!({"url": url.to_string()}));
        }
        map
    }
}

fn has_forbidden_link_chars(value: &str) -> bool {
    value.chars().any(|c| {
        c.is_whitespace() || (c as u32) <= 0x1f || c == '\u{7f}' || c == '\\'
    })
}

pub fn https_uri(value: &str) -> AppResult<Url> {
    let invalid = || AppError::new("链接必须是有效的 HTTPS 地址");
    if value.is_empty()
        || value.chars().count() > 2048
        || has_forbidden_link_chars(value)
    {
        return Err(invalid());
    }
    let uri = Url::parse(value).map_err(|_| invalid())?;
    if uri.scheme() != "https"
        || uri.host_str().map(|host| host.is_empty()).unwrap_or(true)
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.port().map(|port| !(1..=65535).contains(&port)).unwrap_or(false)
    {
        return Err(invalid());
    }
    Ok(uri)
}

fn query_text_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9!#$&'()*+,/:;=?@\-._~%`]*$").unwrap())
}

fn query_text(text: &str, limit: usize) -> bool {
    text.chars().count() <= limit && query_text_regex().is_match(text)
}

/// Only announcement buttons may use WeChat's mini-program protocol. Update,
/// service and image addresses retain their HTTPS-only validation.
pub fn announcement_button_uri(value: &str) -> AppResult<Url> {
    let invalid = || AppError::new("公告按钮需要有效的 HTTPS 地址或微信小程序链接");
    if let Ok(uri) = Url::parse(value) {
        if uri.scheme() == "https" {
            return https_uri(value);
        }
    }
    if value.is_empty()
        || value.chars().count() > 2048
        || has_forbidden_link_chars(value)
    {
        return Err(invalid());
    }
    let uri = Url::parse(value).map_err(|_| invalid())?;
    if uri.scheme() != "weixin"
        || uri.host_str() != Some("dl")
        || uri.path() != "/business/"
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.port().is_some()
        || uri.fragment().is_some()
    {
        return Err(invalid());
    }
    let mut params: HashMap<String, Vec<String>> = HashMap::new();
    for (key, val) in uri.query_pairs() {
        params
            .entry(key.into_owned())
            .or_default()
            .push(val.into_owned());
    }
    if params
        .values()
        .any(|values| values.len() != 1 || has_forbidden_link_chars(&values[0]))
    {
        return Err(invalid());
    }
    let parameter = |name: &str| -> String {
        params
            .get(name)
            .and_then(|values| values.first())
            .cloned()
            .unwrap_or_default()
    };
    let only = |keys: &[&str]| -> bool {
        params.keys().all(|key| keys.contains(&key.as_str()))
    };
    if params.contains_key("t") {
        if !only(&["t", "cq"])
            || parameter("t").is_empty()
            || !query_text(&parameter("cq"), 256)
        {
            return Err(invalid());
        }
    } else {
        static APPID: OnceLock<Regex> = OnceLock::new();
        static PATH: OnceLock<Regex> = OnceLock::new();
        let appid_re = APPID.get_or_init(|| Regex::new(r"^wx[0-9a-fA-F]{16}$").unwrap());
        let path_re = PATH.get_or_init(|| Regex::new(r"^[A-Za-z0-9_./-]+$").unwrap());
        let env_version = parameter("env_version");
        if !only(&["appid", "path", "query", "env_version"])
            || !appid_re.is_match(&parameter("appid"))
            || !path_re.is_match(&parameter("path"))
            || !query_text(&parameter("query"), 512)
            || (!env_version.is_empty()
                && !matches!(env_version.as_str(), "release" | "trial" | "develop"))
        {
            return Err(invalid());
        }
    }
    Ok(uri)
}

pub fn is_wechat_mini_program_link(uri: &Url) -> bool {
    uri.scheme() == "weixin"
        || (uri.scheme() == "https"
            && matches!(
                uri.host_str().map(|host| host.to_lowercase()).as_deref(),
                Some("wxaurl.cn") | Some("wxmpurl.cn")
            ))
}

/// Service roots may include a deployment subdirectory. Public configuration
/// carries only the address; API credentials and rule verification stay local.
pub fn parser_hub_uri(value: &str) -> AppResult<Url> {
    let invalid = || {
        AppError::new("解析后台地址必须是有效的 HTTP/HTTPS 根地址，不能包含账号、查询参数或片段")
    };
    if value.is_empty()
        || value.chars().count() > 2048
        || has_forbidden_link_chars(value)
    {
        return Err(invalid());
    }
    let uri = Url::parse(value).map_err(|_| invalid())?;
    if !matches!(uri.scheme(), "http" | "https")
        || uri.host_str().map(|host| host.is_empty()).unwrap_or(true)
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.query().is_some()
        || uri.fragment().is_some()
        || uri.port().map(|port| !(1..=65535).contains(&port)).unwrap_or(false)
    {
        return Err(invalid());
    }
    let path = uri.path().trim_end_matches('/').to_string();
    let mut result = uri;
    result.set_path(if path.is_empty() { "/" } else { &path });
    Ok(result)
}

struct ControlFields {
    path: String,
    value: Json,
}

impl ControlFields {
    fn new(raw: &Value, path: &str) -> Result<Self, ControlFormatException> {
        match raw {
            Value::Object(map) => Ok(Self {
                path: path.to_string(),
                value: map.clone(),
            }),
            _ => Err(cf(path, "必须是 JSON 对象")),
        }
    }

    fn field(&self, key: &str) -> String {
        if self.path == "control" {
            key.to_string()
        } else {
            format!("{}.{}", self.path, key)
        }
    }

    fn fail<T>(&self, key: &str, reason: &str) -> Result<T, ControlFormatException> {
        Err(cf(self.field(key), reason))
    }

    fn read<T>(
        &self,
        key: &str,
        action: impl FnOnce() -> AppResult<T>,
    ) -> Result<T, ControlFormatException> {
        match action() {
            Ok(value) => Ok(value),
            Err(error) => self.fail(key, &error.message),
        }
    }

    fn boolean(&self, key: &str, fallback: bool) -> Result<bool, ControlFormatException> {
        self.read(key, || {
            if !self.value.contains_key(key) {
                return Ok(fallback);
            }
            match self.value.get(key) {
                Some(Value::Bool(flag)) => Ok(*flag),
                _ => Err(AppError::new(format!("{key} 必须是 true 或 false"))),
            }
        })
    }

    fn string(&self, key: &str, max: usize) -> Result<String, ControlFormatException> {
        self.read(key, || {
            if !self.value.contains_key(key) {
                return Ok(String::new());
            }
            match self.value.get(key) {
                Some(Value::String(text)) if text.chars().count() <= max => {
                    Ok(text.trim().to_string())
                }
                _ => Err(AppError::new(format!("{key} 必须为不超过 {max} 字的文本"))),
            }
        })
    }

    fn integer(&self, key: &str, required: bool) -> Result<i64, ControlFormatException> {
        self.read(key, || {
            if !self.value.contains_key(key) && !required {
                return Ok(0);
            }
            let invalid =
                || AppError::new(format!("{key} 必须为 0–2147483647 之间的整数"));
            match self.value.get(key) {
                Some(Value::Number(number)) => {
                    let value = number
                        .as_i64()
                        .or_else(|| number.as_u64().and_then(|v| i64::try_from(v).ok()))
                        .ok_or_else(invalid)?;
                    if !(0..=2_147_483_647).contains(&value) {
                        return Err(invalid());
                    }
                    Ok(value)
                }
                _ => Err(invalid()),
            }
        })
    }

    fn link(&self, key: &str, text: &str) -> Result<Url, ControlFormatException> {
        self.read(key, || https_uri(text))
    }

    fn expiry(&self) -> Result<Option<DateTime<Utc>>, ControlFormatException> {
        self.date_time("expiresAt")
    }

    fn date_time(&self, key: &str) -> Result<Option<DateTime<Utc>>, ControlFormatException> {
        let text = self.string(key, 32)?;
        if text.is_empty() {
            return Ok(None);
        }
        self.read(key, || parse_control_datetime(&text))
    }
}

fn parse_control_datetime(text: &str) -> AppResult<Option<DateTime<Utc>>> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$",
        )
        .unwrap()
    });
    let Some(captures) = re.captures(text) else {
        return Err(AppError::new(
            "请使用 UTC 时间，例如 2026-10-01T00:00:00Z",
        ));
    };
    let part = |index: usize| -> i64 {
        captures
            .get(index)
            .and_then(|m| m.as_str().parse::<i64>().ok())
            .unwrap_or(0)
    };
    let year = part(1);
    let month = part(2);
    let day = part(3);
    let hour = part(4);
    let minute = part(5);
    let second = part(6);
    let millis = captures
        .get(7)
        .map(|m| {
            let text = format!("{:0<3}", m.as_str());
            text.chars().take(3).collect::<String>().parse::<i64>().unwrap_or(0)
        })
        .unwrap_or(0);
    let invalid = || AppError::new("时间不是有效日期");
    let date = NaiveDate::from_ymd_opt(year as i32, month as u32, day as u32)
        .ok_or_else(invalid)?;
    let time = NaiveTime::from_hms_milli_opt(
        hour as u32,
        minute as u32,
        second as u32,
        millis as u32,
    )
    .ok_or_else(invalid)?;
    Ok(Some(date.and_time(time).and_utc()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlConfigIssue {
    pub section: String,
    pub path: String,
    pub message: String,
}

impl ControlConfigIssue {
    pub fn new(
        section: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            section: section.into(),
            path: path.into(),
            message: message.into(),
        }
    }

    pub fn to_json(&self) -> Json {
        crate::json::as_json(&json!({
            "section": self.section,
            "path": self.path,
            "message": self.message,
        }))
    }

    pub fn is_known_path(path: &str) -> bool {
        if matches!(
            path,
            "searchAnnouncement"
                | "announcement"
                | "clouds"
                | "updates"
                | "help"
                | "about"
                | "parserHub"
        ) {
            return true;
        }
        if let Some(rest) = path.strip_prefix("clouds.") {
            if let Some((platform, field)) = rest.split_once('.') {
                if CloudPlatform::ALL.iter().any(|p| p.name() == platform)
                    && matches!(field, "enabled" | "message" | "expiresAt")
                {
                    return true;
                }
            } else if CloudPlatform::ALL.iter().any(|p| p.name() == rest) {
                return true;
            }
        }
        if let Some(rest) = path.strip_prefix("updates.") {
            if let Some((platform, field)) = rest.split_once('.') {
                if REMOTE_UPDATE_PLATFORMS.contains(&platform)
                    && matches!(
                        field,
                        "enabled"
                            | "version"
                            | "build"
                            | "downloadUrl"
                            | "inAppDownloadUrl"
                            | "inAppPasscode"
                            | "packageSha256"
                            | "packageSize"
                            | "notes"
                            | "force"
                            | "expiresAt"
                    )
                {
                    return true;
                }
            } else if REMOTE_UPDATE_PLATFORMS.contains(&rest) {
                return true;
            }
        }
        if let Some((section, field)) = path.split_once('.') {
            let fields: &[&str] = match section {
                "searchAnnouncement" => &[
                    "enabled",
                    "title",
                    "content",
                    "buttonText",
                    "buttonUrl",
                    "startsAt",
                    "expiresAt",
                ],
                "announcement" => &[
                    "enabled",
                    "id",
                    "title",
                    "content",
                    "buttonText",
                    "buttonUrl",
                ],
                "help" => &["enabled", "url"],
                "about" => &["description"],
                "parserHub" => &["url"],
                _ => &[],
            };
            if fields.contains(&field) {
                return true;
            }
        }
        false
    }
}

/// A complete publication with independent validation for each known section.
/// Invalid sections retain their previous values; absent display sections reset
/// them. The service address survives older publications that omit its field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteControlDocument {
    pub config: RemoteControlConfig,
    pub valid_sections: HashSet<String>,
    pub issues: Vec<ControlConfigIssue>,
    pub fingerprint: String,
}

fn section<T>(
    key: &str,
    source: Value,
    old: T,
    valid: &mut HashSet<String>,
    issues: &mut Vec<ControlConfigIssue>,
    wire: &mut Json,
    read: impl FnOnce() -> Result<T, ControlFormatException>,
    encode: impl FnOnce(&T) -> Value,
) -> T {
    match read() {
        Ok(result) => {
            wire.insert(key.to_string(), json!({"valid": encode(&result)}));
            valid.insert(key.to_string());
            result
        }
        Err(error) => {
            issues.push(ControlConfigIssue::new(key, &error.path, &error.message));
            wire.insert(key.to_string(), json!({"invalid": source}));
            old
        }
    }
}

fn canonical_control(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for key in keys {
                out.insert(key.clone(), canonical_control(&map[key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_control).collect()),
        other => other.clone(),
    }
}

impl RemoteControlDocument {
    pub fn section_names() -> Vec<String> {
        let mut names = vec!["announcement".to_string(), "searchAnnouncement".to_string()];
        for platform in CloudPlatform::ALL {
            names.push(format!("clouds.{}", platform.name()));
        }
        for platform in REMOTE_UPDATE_PLATFORMS {
            names.push(format!("updates.{platform}"));
        }
        names.extend(["help", "about", "parserHub"].map(String::from));
        names
    }

    pub fn validated(&self) -> Result<RemoteControlConfig, ControlFormatException> {
        if let Some(issue) = self.issues.first() {
            return Err(ControlFormatException::new(&issue.path, &issue.message));
        }
        Ok(self.config.clone())
    }

    pub fn decode(
        text: &str,
        previous: &RemoteControlConfig,
    ) -> Result<Self, ControlFormatException> {
        if text.chars().count() > RemoteControlConfig::MAX_BYTES
            || text.as_bytes().len() > RemoteControlConfig::MAX_BYTES
        {
            return Err(cf("control", "配置文件超过 256 KiB"));
        }
        let root: Value = serde_json::from_str(text)
            .map_err(|_| cf("control", "配置不是完整有效的 JSON"))?;
        Self::parse(&root, previous)
    }

    pub fn parse(
        value: &Value,
        previous: &RemoteControlConfig,
    ) -> Result<Self, ControlFormatException> {
        let root = ControlFields::new(value, "control")?;
        let raw = &root.value;
        // Publication metadata is optional. Apply recognized content regardless
        // of missing, reused or older schema/revision values.
        let revision = match raw.get("revision") {
            Some(Value::Number(number)) => number
                .as_i64()
                .or_else(|| number.as_u64().and_then(|v| i64::try_from(v).ok()))
                .unwrap_or(0),
            _ => 0,
        };
        let mut valid: HashSet<String> = HashSet::new();
        let mut issues: Vec<ControlConfigIssue> = Vec::new();
        let mut wire = Json::new();

        let announcement_source = raw
            .get("announcement")
            .cloned()
            .unwrap_or(Value::Null);
        let announcement = section::<Option<RemoteAnnouncement>>(
            "announcement",
            announcement_source,
            previous.announcement.clone(),
            &mut valid,
            &mut issues,
            &mut wire,
            || {
                if !raw.contains_key("announcement") {
                    return Ok(None);
                }
                let f = ControlFields::new(raw.get("announcement").unwrap(), "announcement")?;
                if !f.boolean("enabled", false)? {
                    return Ok(None);
                }
                let title = f.string("title", 80)?;
                let content = f.string("content", 8192)?;
                if title.is_empty() {
                    return f.fail("title", "启用公告需要填写标题");
                }
                if content.is_empty() {
                    return f.fail("content", "启用公告需要填写正文");
                }
                let button = f.string("buttonText", 24)?;
                let url = f.string("buttonUrl", 2048)?;
                if button.is_empty() != url.is_empty() {
                    let key = if button.is_empty() {
                        "buttonText"
                    } else {
                        "buttonUrl"
                    };
                    return f.fail(key, "按钮文字和地址需要同时填写");
                }
                let button_url = if url.is_empty() {
                    None
                } else {
                    Some(f.read("buttonUrl", || announcement_button_uri(&url))?)
                };
                let id = match f.value.get("id") {
                    Some(Value::String(text)) => text.trim().to_string(),
                    _ => String::new(),
                };
                Ok(Some(RemoteAnnouncement {
                    id,
                    title,
                    content,
                    button_text: button,
                    button_url,
                }))
            },
            |value| match value {
                Some(notice) => Value::Object(notice.to_announcement_json()),
                None => Value::Null,
            },
        );

        let search_source = raw
            .get("searchAnnouncement")
            .cloned()
            .unwrap_or(Value::Null);
        let search_announcement = section::<Option<SearchAnnouncement>>(
            "searchAnnouncement",
            search_source,
            previous.search_announcement.clone(),
            &mut valid,
            &mut issues,
            &mut wire,
            || {
                if !raw.contains_key("searchAnnouncement") {
                    return Ok(None);
                }
                let f = ControlFields::new(
                    raw.get("searchAnnouncement").unwrap(),
                    "searchAnnouncement",
                )?;
                if !f.boolean("enabled", false)? {
                    return Ok(None);
                }
                let title = f.string("title", 160)?;
                if title.is_empty() {
                    return f.fail("title", "启用搜索首页公告需要填写简短公告");
                }
                let content = f.string("content", 8192)?;
                let button = f.string("buttonText", 24)?;
                let url = f.string("buttonUrl", 2048)?;
                if button.is_empty() != url.is_empty() {
                    let key = if button.is_empty() {
                        "buttonText"
                    } else {
                        "buttonUrl"
                    };
                    return f.fail(key, "按钮文字和地址需要同时填写");
                }
                let start = f.date_time("startsAt")?;
                let end = f.expiry()?;
                if let (Some(start), Some(end)) = (&start, &end) {
                    if end <= start {
                        return f.fail("expiresAt", "结束时间必须晚于生效时间");
                    }
                }
                let button_url = if url.is_empty() {
                    None
                } else {
                    Some(f.read("buttonUrl", || announcement_button_uri(&url))?)
                };
                Ok(Some(SearchAnnouncement {
                    title,
                    content,
                    button_text: button,
                    button_url,
                    starts_at: start,
                    expires_at: end,
                }))
            },
            |value| match value {
                Some(notice) => Value::Object(notice.to_json()),
                None => Value::Null,
            },
        );

        let mut clouds: HashMap<CloudPlatform, CloudControl> = HashMap::new();
        for platform in CloudPlatform::ALL {
            let key = format!("clouds.{}", platform.name());
            let container = raw.get("clouds");
            let source = match container {
                Some(Value::Object(map)) => {
                    map.get(platform.name()).cloned().unwrap_or(Value::Null)
                }
                Some(other) => other.clone(),
                None => Value::Null,
            };
            let cloud = section::<CloudControl>(
                &key,
                source.clone(),
                previous.cloud(platform),
                &mut valid,
                &mut issues,
                &mut wire,
                || {
                    if !raw.contains_key("clouds") {
                        return Ok(CloudControl::default());
                    }
                    let group = ControlFields::new(raw.get("clouds").unwrap(), "clouds")?;
                    if !group.value.contains_key(platform.name()) {
                        return Ok(CloudControl::default());
                    }
                    let f = ControlFields::new(&source, &key)?;
                    if f.boolean("enabled", true)? {
                        return Ok(CloudControl::default());
                    }
                    let message = f.string("message", 200)?;
                    let expires_at = f.expiry()?;
                    Ok(CloudControl {
                        enabled: false,
                        message,
                        expires_at,
                    })
                },
                |value| Value::Object(value.to_wire_json()),
            );
            clouds.insert(platform, cloud);
        }
        if let Some(Value::Object(entries)) = raw.get("clouds") {
            let mut unknown = Json::new();
            for (name, value) in entries {
                if !CloudPlatform::ALL.iter().any(|p| p.name() == name) {
                    unknown.insert(name.clone(), value.clone());
                }
            }
            if !unknown.is_empty() {
                issues.push(ControlConfigIssue::new(
                    "clouds",
                    "clouds",
                    "已忽略无法识别的网盘名称",
                ));
                wire.insert("clouds.unknown".into(), json!({"invalid": unknown}));
            }
        }

        let mut updates: HashMap<String, RemoteUpdate> = HashMap::new();
        for platform in REMOTE_UPDATE_PLATFORMS {
            let key = format!("updates.{platform}");
            let container = raw.get("updates");
            let source = match container {
                Some(Value::Object(map)) => map.get(platform).cloned().unwrap_or(Value::Null),
                Some(other) => other.clone(),
                None => Value::Null,
            };
            let update = section::<Option<RemoteUpdate>>(
                &key,
                source.clone(),
                previous.updates.get(platform).cloned(),
                &mut valid,
                &mut issues,
                &mut wire,
                || {
                    if !raw.contains_key("updates") {
                        return Ok(None);
                    }
                    let group = ControlFields::new(raw.get("updates").unwrap(), "updates")?;
                    if !group.value.contains_key(platform) {
                        return Ok(None);
                    }
                    let f = ControlFields::new(&source, &key)?;
                    if !f.boolean("enabled", false)? {
                        return Ok(None);
                    }
                    let version = f.string("version", 64)?;
                    let build = f.integer("build", false)?;
                    if version.is_empty() {
                        return f.fail("version", "启用更新需要填写版本号");
                    }
                    if build < 1 {
                        return f.fail("build", "启用更新需要正整数 build");
                    }
                    let download_text = f.string("downloadUrl", 2048)?;
                    let url = f.link("downloadUrl", &download_text)?;
                    let force = f.boolean("force", false)?;
                    let app_url_text = f.string("inAppDownloadUrl", 2048)?;
                    let passcode = f.string("inAppPasscode", 32)?.trim().to_string();
                    let digest = f.string("packageSha256", 64)?.trim().to_lowercase();
                    if !digest.is_empty() && !is_sha256(&digest) {
                        return f.fail("packageSha256", "请填写安装包的 64 位 SHA-256");
                    }
                    let size = f.integer("packageSize", false)?;
                    if size < 0 {
                        return f.fail("packageSize", "安装包大小必须是非负整数（字节）");
                    }
                    let notes = f.string("notes", 8192)?;
                    let expires_at = if force { f.expiry()? } else { None };
                    let in_app_download_url = if app_url_text.is_empty() {
                        None
                    } else {
                        Some(f.link("inAppDownloadUrl", &app_url_text)?)
                    };
                    Ok(Some(RemoteUpdate {
                        version,
                        build,
                        download_url: url,
                        notes,
                        force,
                        expires_at,
                        release_key: None,
                        in_app_download_url,
                        in_app_passcode: passcode,
                        package_sha256: digest,
                        package_size: size,
                    }))
                },
                |value| match value {
                    Some(update) => Value::Object(update.to_wire_json()),
                    None => Value::Null,
                },
            );
            if let Some(update) = update {
                updates.insert(platform.to_string(), update);
            }
        }

        let help_source = raw.get("help").cloned().unwrap_or(Value::Null);
        let help = section::<Option<Url>>(
            "help",
            help_source,
            previous.help_url.clone(),
            &mut valid,
            &mut issues,
            &mut wire,
            || {
                if !raw.contains_key("help") {
                    return Ok(None);
                }
                let f = ControlFields::new(raw.get("help").unwrap(), "help")?;
                if !f.boolean("enabled", false)? {
                    return Ok(None);
                }
                let text = f.string("url", 2048)?;
                Ok(Some(f.link("url", &text)?))
            },
            |value| match value {
                Some(url) => json!(url.to_string()),
                None => Value::Null,
            },
        );

        let about_source = raw.get("about").cloned().unwrap_or(Value::Null);
        let about = section::<String>(
            "about",
            about_source,
            previous.about_description.clone(),
            &mut valid,
            &mut issues,
            &mut wire,
            || {
                if !raw.contains_key("about") {
                    return Ok(String::new());
                }
                let f = ControlFields::new(raw.get("about").unwrap(), "about")?;
                f.string("description", 8192)
            },
            |value| json!(value),
        );

        let parser_source = raw.get("parserHub").cloned().unwrap_or(Value::Null);
        let parser_hub_url = section::<Option<Url>>(
            "parserHub",
            parser_source,
            previous.parser_hub_url.clone(),
            &mut valid,
            &mut issues,
            &mut wire,
            || {
                if !raw.contains_key("parserHub") {
                    return Ok(previous.parser_hub_url.clone());
                }
                let f = ControlFields::new(raw.get("parserHub").unwrap(), "parserHub")?;
                let text = f.string("url", 2048)?;
                Ok(Some(f.read("url", || parser_hub_uri(&text))?))
            },
            |value| match value {
                Some(url) => json!(url.to_string()),
                None => Value::Null,
            },
        );

        let config = RemoteControlConfig {
            revision,
            announcement,
            search_announcement,
            clouds,
            updates,
            help_url: help,
            about_description: about,
            parser_hub_url,
        };
        let canonical = canonical_control(&Value::Object(wire));
        let fingerprint = sha256_hex(&serde_json::to_string(&canonical).unwrap_or_default());
        Ok(Self {
            config,
            valid_sections: valid,
            issues,
            fingerprint,
        })
    }
}

fn is_sha256(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{64}$").unwrap())
        .is_match(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_publication_and_validates_sections() {
        let text = r#"{
            "schema": 1,
            "revision": 7,
            "announcement": {
                "enabled": true,
                "title": " 公告 ",
                "content": "正文",
                "buttonText": "打开",
                "buttonUrl": "https://example.com/a"
            },
            "searchAnnouncement": {
                "enabled": true,
                "title": "搜索公告",
                "startsAt": "2026-10-01T00:00:00Z",
                "expiresAt": "2026-10-02T00:00:00Z"
            },
            "clouds": {
                "quark": {"enabled": false, "message": "维护中"}
            },
            "updates": {
                "android": {
                    "enabled": true,
                    "version": "2.4.5",
                    "build": 245,
                    "downloadUrl": "https://example.com/app.apk",
                    "notes": "更新"
                }
            },
            "help": {"enabled": true, "url": "https://example.com/help"},
            "about": {"description": "说明"},
            "parserHub": {"url": "https://example.com/parser/"}
        }"#;
        let config = RemoteControlConfig::decode(text).unwrap();
        assert_eq!(config.revision, 7);
        let announcement = config.announcement.as_ref().unwrap();
        assert_eq!(announcement.title, "公告");
        assert_eq!(announcement.button_text, "打开");
        let notice = config.search_announcement.as_ref().unwrap();
        assert!(notice.is_active(&"2026-10-01T12:00:00Z".parse().unwrap()));
        assert!(!config.cloud(CloudPlatform::Quark).enabled);
        assert_eq!(
            config.cloud(CloudPlatform::Quark).reason(CloudPlatform::Quark),
            "维护中"
        );
        assert!(config.cloud(CloudPlatform::Baidu).enabled);
        let update = config.updates.get("android").unwrap();
        assert_eq!(update.build, 245);
        assert_eq!(update.key(), "build:245");
        assert_eq!(config.help_url.as_ref().unwrap().as_str(), "https://example.com/help");
        assert_eq!(config.about_text(), "说明");
        assert_eq!(
            config.parser_hub_url.as_ref().unwrap().as_str(),
            "https://example.com/parser"
        );
        let round_trip = RemoteControlConfig::from_json(&Value::Object(config.to_json())).unwrap();
        assert_eq!(config, round_trip);
    }

    #[test]
    fn invalid_section_keeps_previous_and_reports_path() {
        let previous = RemoteControlConfig {
            help_url: Some(Url::parse("https://example.com/old").unwrap()),
            ..Default::default()
        };
        let document = RemoteControlDocument::parse(
            &json!({
                "help": {"enabled": true, "url": "http://example.com/help"},
                "updates": {
                    "android": {
                        "enabled": true,
                        "version": "",
                        "build": 0,
                        "downloadUrl": "https://example.com/app.apk"
                    }
                }
            }),
            &previous,
        )
        .unwrap();
        assert_eq!(document.config.help_url, previous.help_url);
        assert_eq!(document.issues.len(), 2);
        assert_eq!(document.issues[0].path, "updates.android.version");
        assert!(document.issues[0].message.contains("版本号"));
        assert_eq!(document.issues[1].path, "help.url");
        assert!(!document.valid_sections.contains("help"));
        assert!(document.valid_sections.contains("parserHub"));
        assert!(ControlConfigIssue::is_known_path("updates.android.version"));
        assert!(!ControlConfigIssue::is_known_path("updates.unknown.version"));
    }

    #[test]
    fn validates_wechat_button_links() {
        let https = announcement_button_uri("https://example.com/button").unwrap();
        assert_eq!(https.scheme(), "https");
        let mini = announcement_button_uri(
            "weixin://dl/business/?appid=wx1234567890abcdef&path=pages/index&env_version=release",
        )
        .unwrap();
        assert!(is_wechat_mini_program_link(&mini));
        assert!(announcement_button_uri("weixin://dl/business/?appid=bad").is_err());
        assert!(announcement_button_uri("http://example.com").is_err());
    }

    #[test]
    fn announcement_content_key_is_stable() {
        let notice = RemoteAnnouncement::new("id", "标题", "正文");
        assert_eq!(notice.content_key().len(), 64);
        let changed = RemoteAnnouncement::new("id", "标题", "新正文");
        assert_ne!(notice.content_key(), changed.content_key());
    }
}
