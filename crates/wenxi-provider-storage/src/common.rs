//! Shared helpers for the storage providers: cookie jars, token sessions,
//! Dart-compatible query encoding, upload/confirm primitives, XML helpers,
//! AES-ECB (PKCS#7) and OSS signing.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use chrono::{DateTime, Local, Utc};
use futures::StreamExt;
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use regex::Regex;
use serde_json::Value;
use url::Url;

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudFile, CloudPlatform, Credential,
};
use wenxi_core::uploads::{
    UploadFile, UploadPhase, UploadProgress, UploadProgressCallback,
};
use wenxi_http::browser_ua::{DesktopBrowserUa, DesktopBrowserUaPool};
use wenxi_http::{HttpResult, HttpUpload, JsonHttp, RequestBody};

use crate::hash::{hmac_sha1, sha1_hex};

pub const DESKTOP_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Characters left unencoded by Dart `Uri.encodeQueryComponent`, with space
/// encoded as `+` (form encoding).
const QUERY_COMPONENT_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

pub fn encode_query_component(value: &str) -> String {
    utf8_percent_encode(value, QUERY_COMPONENT_SET)
        .to_string()
        .replace("%20", "+")
}

/// Dart `Uri.encodeComponent` (space stays `%20`).
pub fn encode_uri_component(value: &str) -> String {
    utf8_percent_encode(value, QUERY_COMPONENT_SET).to_string()
}

/// Dart `form(Map)` from `lib/core/json.dart`.
pub fn dart_form(values: &[(&str, String)]) -> String {
    values
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                encode_query_component(key),
                encode_query_component(value)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

pub fn dart_form_pairs(values: &[(String, String)]) -> String {
    values
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                encode_query_component(key),
                encode_query_component(value)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Dart `query(base, Map)`.
pub fn dart_query(base: &str, values: &[(&str, String)]) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}{}", dart_form(values))
}

pub fn dart_query_pairs(base: &str, values: &[(String, String)]) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}{}", dart_form_pairs(values))
}

pub fn text_len(value: &str) -> usize {
    value.encode_utf16().count()
}

pub fn if_empty(value: String, fallback: impl Into<String>) -> String {
    if value.is_empty() {
        fallback.into()
    } else {
        value
    }
}

pub fn strip_control_chars(value: &str) -> String {
    value
        .chars()
        .filter(|c| *c > '\u{1f}' && *c != '\u{7f}')
        .collect()
}

pub fn now_millis() -> i64 {
    Utc::now().timestamp_millis()
}

pub fn strip_prefix_ci<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    if value.len() >= prefix.len() && value[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&value[prefix.len()..])
    } else {
        None
    }
}

pub fn origin_of(url: &Url) -> String {
    match url.port() {
        Some(port) => format!("{}://{}:{}", url.scheme(), url.host_str().unwrap_or(""), port),
        None => format!("{}://{}", url.scheme(), url.host_str().unwrap_or("")),
    }
}

pub fn url_with_query_params(base: &str, params: &[(&str, &str)]) -> AppResult<String> {
    let mut url = Url::parse(base)?;
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    for (key, value) in params {
        if let Some(existing) = pairs.iter_mut().find(|(k, _)| k == key) {
            existing.1 = (*value).to_string();
        } else {
            pairs.push(((*key).to_string(), (*value).to_string()));
        }
    }
    if pairs.is_empty() {
        url.set_query(None);
    } else {
        url.set_query(Some(&dart_form_pairs(&pairs)));
    }
    Ok(url.to_string())
}

pub fn checked_cloud_url(value: &str, message: &str) -> AppResult<String> {
    let parsed = Url::parse(value).ok();
    let valid = parsed
        .as_ref()
        .map(|url| {
            matches!(url.scheme(), "http" | "https")
                && !url.host_str().unwrap_or("").is_empty()
                && url.username().is_empty()
                && url.password().is_none()
        })
        .unwrap_or(false)
        && !value.chars().any(|c| c <= ' ' || c == '\u{7f}');
    require(valid, message)?;
    Ok(value.to_string())
}

pub fn cloud_checksum(kind: &str, value: &str) -> (Option<String>, Option<String>) {
    let algorithm = kind.to_lowercase().replace('-', "");
    let length = match algorithm.as_str() {
        "md5" => Some(32),
        "sha1" => Some(40),
        "sha256" => Some(64),
        _ => None,
    };
    if let Some(length) = length {
        let pattern = format!("^[a-fA-F0-9]{{{length}}}$");
        if Regex::new(&pattern).unwrap().is_match(value) {
            return (Some(algorithm), Some(value.to_lowercase()));
        }
    }
    (None, None)
}

pub fn cloud_file_name(name: &str) -> AppResult<()> {
    let trimmed = name.trim();
    let valid = !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c <= '\u{1f}');
    require(valid, "文件名不能包含路径分隔符或控制字符")
}

pub fn personal_guard(session: &BrowseSession, platform: CloudPlatform) -> AppResult<()> {
    require(
        session.platform == platform && session.mode == BrowseMode::Personal,
        format!("请先打开{}个人网盘", platform.short_name()),
    )
}

pub fn new_cloud_file(id: impl Into<String>, name: impl Into<String>) -> CloudFile {
    let name = name.into();
    CloudFile {
        id: id.into(),
        display_name: name.clone(),
        name,
        size: 0,
        is_directory: false,
        parent_id: String::new(),
        token: String::new(),
        modified_at: String::new(),
        hash_type: None,
        hash_value: None,
        thumbnail_url: String::new(),
    }
}

// ---------------------------------------------------------------------------
// Cookie helpers
// ---------------------------------------------------------------------------

pub fn cookie_pairs(raw: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();
    let trimmed = raw.trim();
    let body = strip_prefix_ci(trimmed, "cookie:")
        .map(|v| v.trim_start())
        .unwrap_or(trimmed);
    for part in body.split(';') {
        if let Some(sep) = part.find('=') {
            if sep == 0 {
                continue;
            }
            let name = part[..sep].trim();
            let value = part[sep + 1..].trim();
            if !name.is_empty() && !value.is_empty() {
                result.entry(name.to_string()).or_insert_with(|| value.to_string());
            }
        }
    }
    result
}

pub fn cookie_pairs_ordered(raw: &str) -> Vec<(String, String)> {
    let mut result: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let trimmed = raw.trim();
    let body = strip_prefix_ci(trimmed, "cookie:")
        .map(|v| v.trim_start())
        .unwrap_or(trimmed);
    for part in body.split(';') {
        if let Some(sep) = part.find('=') {
            if sep == 0 {
                continue;
            }
            let name = part[..sep].trim();
            let value = part[sep + 1..].trim();
            if !name.is_empty() && !value.is_empty() && seen.insert(name.to_string()) {
                result.push((name.to_string(), value.to_string()));
            }
        }
    }
    result
}

pub fn merge_cookies(values: &[String]) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in values {
        for (name, value) in cookie_pairs_ordered(raw) {
            if seen.insert(name.clone()) {
                pairs.push((name, value));
            }
        }
    }
    pairs
        .into_iter()
        .map(|(name, value)| format!("{name}={value}; "))
        .collect::<String>()
        .trim_end_matches("; ")
        .to_string()
}

pub fn plausible_lanzou(raw: &str) -> bool {
    if raw.trim().is_empty()
        || raw
            .chars()
            .any(|c| c <= '\u{1f}' || ('\u{7f}'..='\u{9f}').contains(&c))
    {
        return false;
    }
    let pairs = cookie_pairs(raw);
    pairs.contains_key("ylogin") && pairs.contains_key("phpdisk_info")
}

pub fn normalize_lanzou_cookie(raw: &str) -> AppResult<String> {
    let value = strip_prefix_ci(raw.trim(), "cookie:")
        .map(|v| v.trim())
        .unwrap_or_else(|| raw.trim());
    require(
        plausible_lanzou(value),
        "请粘贴蓝奏官网登录后的 Cookie，需包含 ylogin 和 phpdisk_info",
    )?;
    Ok(value.to_string())
}

// ---------------------------------------------------------------------------
// Cookie jar (port of lib/data/login_cookies.dart)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct StoredCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    host_only: bool,
    secure: bool,
    expires: Option<i64>,
}

#[derive(Clone)]
pub struct LoginCookieJar {
    allowed_domains: HashSet<String>,
    cookies: Vec<StoredCookie>,
    now: fn() -> i64,
}

impl LoginCookieJar {
    pub fn new(domains: &[&str]) -> Self {
        Self {
            allowed_domains: domains.iter().map(|d| d.to_lowercase()).collect(),
            cookies: Vec::new(),
            now: now_millis,
        }
    }

    pub fn allow(&mut self, domain: &str) {
        self.allowed_domains.insert(domain.to_lowercase());
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    pub fn absorb(&mut self, source: &Url, headers: &HashMap<String, Vec<String>>) {
        let now = (self.now)();
        let source_host = source.host_str().unwrap_or("").to_lowercase();
        let source_path = source.path();
        for (key, values) in headers.iter() {
            if key.to_lowercase() != "set-cookie" {
                continue;
            }
            for raw in values {
                if raw.len() > 8192 || raw.contains('\r') || raw.contains('\n') || raw.contains('\u{0}') {
                    continue;
                }
                let mut parts = raw.split(';');
                let first = match parts.next() {
                    Some(v) => v,
                    None => continue,
                };
                let sep = match first.find('=') {
                    Some(v) if v > 0 => v,
                    _ => continue,
                };
                let name = first[..sep].trim();
                let value = first[sep + 1..].trim();
                if name.is_empty() {
                    continue;
                }
                let mut domain_attr: Option<String> = None;
                let mut path_attr: Option<String> = None;
                let mut max_age: Option<i64> = None;
                let mut expires_at: Option<i64> = None;
                let mut secure = false;
                for attr in parts {
                    let attr = attr.trim();
                    if attr.eq_ignore_ascii_case("secure") {
                        secure = true;
                        continue;
                    }
                    let Some(eq) = attr.find('=') else { continue };
                    let attr_name = attr[..eq].trim().to_lowercase();
                    let attr_value = attr[eq + 1..].trim();
                    match attr_name.as_str() {
                        "domain" => domain_attr = Some(attr_value.to_string()),
                        "path" => path_attr = Some(attr_value.to_string()),
                        "max-age" => max_age = attr_value.parse::<i64>().ok(),
                        "expires" => expires_at = parse_http_date(attr_value),
                        _ => {}
                    }
                }
                let host_only = domain_attr.as_deref().map(|d| d.is_empty()).unwrap_or(true);
                let domain = if host_only {
                    source_host.clone()
                } else {
                    domain_attr
                        .unwrap_or_default()
                        .to_lowercase()
                        .trim_start_matches('.')
                        .to_string()
                };
                if !self.allowed_domains.contains(&domain)
                    || (source_host != domain && !source_host.ends_with(&format!(".{domain}")))
                {
                    continue;
                }
                let path = if path_attr.as_deref().map(|p| p.starts_with('/')).unwrap_or(false) {
                    path_attr.unwrap()
                } else {
                    match source_path.rfind('/') {
                        Some(pos) if pos > 0 => source_path[..pos].to_string(),
                        _ => "/".to_string(),
                    }
                };
                self.cookies
                    .retain(|c| !(c.name == name && c.domain == domain && c.path == path));
                let expires = if let Some(seconds) = max_age {
                    Some(now + seconds.clamp(-1, 31_536_000) * 1000)
                } else {
                    expires_at
                };
                if value.is_empty() || expires.map(|e| e <= now).unwrap_or(false) {
                    continue;
                }
                if self.cookies.len() >= 64 {
                    continue;
                }
                self.cookies.push(StoredCookie {
                    name: name.to_string(),
                    value: value.to_string(),
                    domain,
                    path,
                    host_only,
                    secure,
                    expires,
                });
            }
        }
    }

    pub fn header(&self, target: &Url) -> String {
        let now = (self.now)();
        let host = target.host_str().unwrap_or("").to_lowercase();
        let path = if target.path().is_empty() { "/" } else { target.path() };
        let mut matches: Vec<&StoredCookie> = self
            .cookies
            .iter()
            .filter(|c| c.expires.map(|e| e > now).unwrap_or(true))
            .filter(|c| {
                (host == c.domain || (!c.host_only && host.ends_with(&format!(".{}", c.domain))))
                    && (!c.secure || target.scheme() == "https")
                    && (path == c.path
                        || path.starts_with(if c.path.ends_with('/') {
                            c.path.clone()
                        } else {
                            format!("{}/", c.path)
                        }.as_str()))
            })
            .collect();
        matches.sort_by(|a, b| b.path.len().cmp(&a.path.len()));
        matches
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Inject one cookie (used for the acw_sc__v2 challenge and down_ip).
    pub fn set_cookie(&mut self, source: &Url, name: &str, value: &str) {
        if let Some(host) = source.host_str() {
            self.allow(host);
        }
        let mut headers: HashMap<String, Vec<String>> = HashMap::new();
        headers.insert(
            "set-cookie".to_string(),
            vec![format!("{name}={value}; Path=/; Secure")],
        );
        self.absorb(source, &headers);
    }
}

fn parse_http_date(value: &str) -> Option<i64> {
    if let Ok(date) = DateTime::parse_from_rfc2822(value) {
        return Some(date.timestamp_millis());
    }
    if let Ok(date) = DateTime::parse_from_rfc3339(value) {
        return Some(date.timestamp_millis());
    }
    None
}

// ---------------------------------------------------------------------------
// Desktop UA identity with rotation (port of DesktopBrowserUaSession)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct UaIdentity {
    pool: Arc<DesktopBrowserUaPool>,
    pub current: DesktopBrowserUa,
    used: HashSet<String>,
}

impl UaIdentity {
    pub fn start() -> Self {
        let pool = Arc::new(DesktopBrowserUaPool::new());
        let current = pool.next(&HashSet::new());
        let mut used = HashSet::new();
        used.insert(current.value.clone());
        Self { pool, current, used }
    }

    pub fn rotate(&mut self) -> bool {
        if self.used.len() >= 3 {
            return false;
        }
        let next = self.pool.next(&self.used);
        self.used.insert(next.value.clone());
        self.current = next;
        true
    }

    pub fn value(&self) -> &str {
        &self.current.value
    }

    pub fn model(&self) -> &str {
        &self.current.model
    }

    pub fn version(&self) -> &str {
        &self.current.version
    }
}

// ---------------------------------------------------------------------------
// Token session helpers (in-memory replacement for Dart CredentialStore +
// TokenSessions). The connector keeps rotated tokens for the lifetime of the
// process; callers still pass their saved credential on every call.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct TokenSession {
    pub credential: Credential,
    pub managed: bool,
    pub source_updated_at: i64,
}

impl TokenSession {
    pub fn field(&self, key: &str) -> String {
        self.credential.field(key)
    }

    pub fn access(&self) -> String {
        self.credential.field("accessToken")
    }

    pub fn refresh(&self) -> String {
        self.credential.field("refreshToken")
    }
}

#[derive(Clone)]
struct StoredToken {
    source_updated_at: i64,
    credential: Credential,
}

pub struct TokenSessions {
    platform: CloudPlatform,
    now: fn() -> i64,
    pub(crate) gate: tokio::sync::Mutex<()>,
    store: Mutex<HashMap<CloudPlatform, StoredToken>>,
}

impl TokenSessions {
    pub fn new(platform: CloudPlatform) -> Self {
        Self {
            platform,
            now: now_millis,
            gate: tokio::sync::Mutex::new(()),
            store: Mutex::new(HashMap::new()),
        }
    }

    pub fn platform(&self) -> CloudPlatform {
        self.platform
    }

    pub fn now(&self) -> i64 {
        (self.now)()
    }

    pub fn open(&self, credential: &Credential, candidate: bool) -> AppResult<TokenSession> {
        if candidate {
            return Ok(TokenSession {
                credential: credential.clone(),
                managed: false,
                source_updated_at: credential.updated_at,
            });
        }
        let mut store = self.store.lock().unwrap();
        let stored = store.get(&self.platform).cloned();
        if let Some(stored) = stored {
            if stored.source_updated_at == credential.updated_at
                && stored.credential.label == credential.label
                && same_user(&stored.credential, credential)
            {
                return Ok(TokenSession {
                    credential: stored.credential,
                    managed: true,
                    source_updated_at: stored.source_updated_at,
                });
            }
        }
        store.insert(
            self.platform,
            StoredToken {
                source_updated_at: credential.updated_at,
                credential: credential.clone(),
            },
        );
        Ok(TokenSession {
            credential: credential.clone(),
            managed: true,
            source_updated_at: credential.updated_at,
        })
    }

    pub fn checkpoint(&self, session: &TokenSession) -> AppResult<()> {
        if !session.managed {
            return Ok(());
        }
        let store = self.store.lock().unwrap();
        let Some(current) = store.get(&self.platform) else {
            return Err(AppError::login_required(format!(
                "{}账号已移除，请重新登录",
                self.platform.short_name()
            )));
        };
        if current.source_updated_at != session.source_updated_at
            || current.credential.label != session.credential.label
            || !same_user(&session.credential, &current.credential)
        {
            return Err(AppError::new(format!(
                "{}账号已变化，请重新打开文件列表",
                self.platform.short_name()
            )));
        }
        Ok(())
    }

    pub fn expired(&self, session: &TokenSession) -> bool {
        let access = session.access();
        let expiry = session
            .credential
            .fields
            .get("expiresAt")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or_else(|| jwt_expiry(&access));
        access.is_empty() || (expiry > 0 && expiry <= self.now() + 60_000)
    }

    pub async fn fresh<F, Fut>(
        &self,
        session: &mut TokenSession,
        renew: F,
        force: bool,
        rejected_access: Option<&str>,
    ) -> AppResult<()>
    where
        F: FnOnce(Credential) -> Fut,
        Fut: Future<Output = AppResult<HashMap<String, String>>>,
    {
        self.checkpoint(session)?;
        if !force && !self.expired(session) {
            return Ok(());
        }
        let _guard = self.gate.lock().await;
        self.checkpoint(session)?;
        if force {
            if let Some(rejected) = rejected_access {
                let access = session.access();
                if access != rejected && !access.is_empty() {
                    return Ok(());
                }
            }
        }
        if !force && !self.expired(session) {
            return Ok(());
        }
        if session.refresh().is_empty() {
            return Err(AppError::login_required(format!(
                "{}登录已过期，请重新网页登录",
                self.platform.short_name()
            )));
        }
        let fields = renew(session.credential.clone()).await?;
        self.update(session, fields).await?;
        self.checkpoint(session)
    }

    pub async fn update(
        &self,
        session: &mut TokenSession,
        fields: HashMap<String, String>,
    ) -> AppResult<()> {
        self.checkpoint(session)?;
        let previous = session.credential.clone();
        let user_id = fields.get("userId").cloned().unwrap_or_default();
        let previous_user = previous.field("userId");
        require(
            user_id.is_empty() || previous_user.is_empty() || user_id == previous_user,
            format!("{}返回的账号不一致，请重新登录", self.platform.short_name()),
        )?;
        let updated = previous.with_fields_preserve(fields);
        if session.managed {
            let mut store = self.store.lock().unwrap();
            if let Some(entry) = store.get_mut(&self.platform) {
                entry.credential = updated.clone();
            }
        }
        session.credential = updated;
        Ok(())
    }

    pub fn refreshed_fields(
        &self,
        session: &TokenSession,
        data: &Json,
    ) -> AppResult<HashMap<String, String>> {
        let access = if_empty(data.str("access_token"), data.str("accessToken"));
        let refresh = if_empty(
            if_empty(data.str("refresh_token"), data.str("refreshToken")),
            session.refresh(),
        );
        require(
            valid_token(&access),
            format!("{}未返回有效登录凭据", self.platform.short_name()),
        )?;
        require(
            refresh.is_empty() || valid_token(&refresh),
            format!("{}返回的续期凭据无效", self.platform.short_name()),
        )?;
        let mut expires = epoch_milliseconds(&if_empty(
            data.str("expire_time"),
            data.str("expires_at"),
        ));
        let seconds = {
            let nested = data.integer_or("expires_in", 0);
            if nested != 0 {
                nested
            } else {
                data.integer_or("expiresIn", 0)
            }
        };
        if expires == 0 && seconds > 0 {
            expires = self.now() + seconds * 1000;
        }
        if expires == 0 {
            expires = jwt_expiry(&access);
        }
        let mut fields = HashMap::new();
        fields.insert("accessToken".to_string(), access.clone());
        fields.insert("refreshToken".to_string(), refresh.clone());
        fields.insert("expiresAt".to_string(), expires.to_string());
        fields.insert(
            "primary".to_string(),
            if matches!(self.platform, CloudPlatform::Aliyun | CloudPlatform::Wopan) {
                refresh
            } else {
                access
            },
        );
        let user_id = if_empty(data.str("user_id"), data.str("sub"));
        if !user_id.is_empty() {
            fields.insert("userId".to_string(), user_id);
        }
        let nickname = if_empty(data.str("nick_name"), data.str("nickname"));
        if !nickname.is_empty() {
            fields.insert("nickname".to_string(), nickname);
        }
        let pairs = [
            ("default_drive_id", "defaultDriveId"),
            ("resource_drive_id", "resourceDriveId"),
            ("backup_drive_id", "backupDriveId"),
        ];
        for (source, target) in pairs {
            let value = data.str(source);
            if !value.is_empty() {
                fields.insert(target.to_string(), value);
            }
        }
        Ok(fields)
    }
}

fn same_user(a: &Credential, b: &Credential) -> bool {
    let au = a.field("userId");
    let bu = b.field("userId");
    au.is_empty() || bu.is_empty() || au == bu
}

pub fn valid_token(value: &str) -> bool {
    value.len() >= 16
        && value.len() <= 16384
        && Regex::new(r"^[A-Za-z0-9._~+/=-]+$").unwrap().is_match(value)
        && value != "null"
        && value != "undefined"
}

pub fn valid_ilanzou_token(value: &str) -> bool {
    value.len() >= 16
        && value.len() <= 16384
        && Regex::new(r"^[A-Za-z0-9._~+/=:!%&?-]+$").unwrap().is_match(value)
}

pub fn epoch_milliseconds(value: &str) -> i64 {
    if let Ok(number) = value.parse::<i64>() {
        if number > 0 {
            return if number < 100_000_000_000 {
                number * 1000
            } else {
                number
            };
        }
    }
    if let Ok(date) = DateTime::parse_from_rfc3339(value) {
        return date.timestamp_millis();
    }
    if let Ok(date) = DateTime::parse_from_rfc2822(value) {
        return date.timestamp_millis();
    }
    0
}

pub fn jwt_expiry(token: &str) -> i64 {
    let Some(part) = token.split('.').nth(1) else {
        return 0;
    };
    let mut padded = part.replace('-', "+").replace('_', "/");
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(padded) else {
        return 0;
    };
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&bytes) else {
        return 0;
    };
    map.get("exp")
        .and_then(|v| match v {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.parse::<i64>().ok(),
            _ => None,
        })
        .unwrap_or(0)
        * 1000
}

// ---------------------------------------------------------------------------
// AES-ECB PKCS#7 (Dart pointycastle ECBBlockCipher(AESEngine()))
// ---------------------------------------------------------------------------

pub fn aes128_ecb_encrypt(key: &[u8], plaintext: &[u8]) -> AppResult<Vec<u8>> {
    use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
    let cipher =
        aes::Aes128::new_from_slice(key).map_err(|_| AppError::new("加密密钥长度无效"))?;
    let mut data = plaintext.to_vec();
    let pad = 16 - (data.len() % 16);
    data.extend(std::iter::repeat(pad as u8).take(pad));
    for chunk in data.chunks_mut(16) {
        let block = GenericArray::from_mut_slice(chunk);
        cipher.encrypt_block(block);
    }
    Ok(data)
}

pub fn aes128_ecb_decrypt(key: &[u8], ciphertext: &[u8]) -> AppResult<Vec<u8>> {
    use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
    let cipher =
        aes::Aes128::new_from_slice(key).map_err(|_| AppError::new("加密密钥长度无效"))?;
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(AppError::new("解密数据长度无效"));
    }
    let mut data = ciphertext.to_vec();
    for chunk in data.chunks_mut(16) {
        let block = GenericArray::from_mut_slice(chunk);
        cipher.decrypt_block(block);
    }
    let pad = *data.last().unwrap() as usize;
    if pad == 0 || pad > 16 || pad > data.len() {
        return Err(AppError::new("解密填充无效"));
    }
    if !data[data.len() - pad..].iter().all(|b| *b as usize == pad) {
        return Err(AppError::new("解密填充无效"));
    }
    data.truncate(data.len() - pad);
    Ok(data)
}

// ---------------------------------------------------------------------------
// Upload helpers
// ---------------------------------------------------------------------------

pub fn report_progress(
    callback: &Option<UploadProgressCallback>,
    phase: UploadPhase,
    sent: i64,
    total: i64,
) {
    if let Some(cb) = callback {
        let sent = if total > 0 { sent.clamp(0, total) } else { sent.max(0) };
        cb(UploadProgress::new(phase, sent, total));
    }
}

pub fn make_http_upload(
    source: &UploadFile,
    start: i64,
    end: i64,
    fields: Option<HashMap<String, String>>,
    field_name: &str,
    file_name: Option<&str>,
    on_progress: Option<wenxi_http::UploadProgress>,
) -> AppResult<HttpUpload> {
    require(start >= 0 && end >= start && end <= source.size, "文件读取范围无效")?;
    let file = source.clone();
    let open: wenxi_http::UploadOpen = Arc::new(move || match file.read_range(start, end) {
        Ok(stream) => stream,
        Err(error) => Box::pin(futures::stream::once(async move { Err(error) })),
    });
    Ok(HttpUpload {
        open,
        length: end - start,
        fields,
        file_name: file_name.unwrap_or(&source.name).to_string(),
        field_name: field_name.to_string(),
        on_progress,
        binary_response: false,
    })
}

pub async fn upload_bytes(source: &UploadFile, start: i64, end: i64) -> AppResult<Vec<u8>> {
    require(start >= 0 && end >= start && end <= source.size, "文件读取范围无效")?;
    let mut out = Vec::new();
    if start == end {
        return Ok(out);
    }
    let mut stream = source.read_range(start, end)?;
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(out)
}

pub async fn upload_hash_md5(source: &UploadFile, start: i64, end: i64) -> AppResult<String> {
    use md5::{Digest, Md5};
    require(start >= 0 && end >= start && end <= source.size, "文件读取范围无效")?;
    let mut hasher = Md5::new();
    if start < end {
        let mut stream = source.read_range(start, end)?;
        while let Some(chunk) = stream.next().await {
            hasher.update(&chunk?);
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

pub async fn upload_hash_sha1(source: &UploadFile, start: i64, end: i64) -> AppResult<String> {
    require(start >= 0 && end >= start && end <= source.size, "文件读取范围无效")?;
    let mut data = Vec::new();
    if start < end {
        let mut stream = source.read_range(start, end)?;
        while let Some(chunk) = stream.next().await {
            data.extend_from_slice(&chunk?);
        }
    }
    Ok(sha1_hex(&data))
}

pub fn transient_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

/// Dart `UploadIO.send`. Returns `Err` for non-success HTTP responses (Dart
/// throws `UploadResponseFailure`).
#[allow(clippy::too_many_arguments)]
pub async fn send_upload(
    http: &JsonHttp,
    url: &str,
    method: &str,
    source: &UploadFile,
    start: i64,
    end: i64,
    headers: &HashMap<String, String>,
    fields: Option<HashMap<String, String>>,
    field_name: &str,
    content_type: Option<&str>,
    commits_file: bool,
    retry: bool,
    on_progress: &Option<UploadProgressCallback>,
) -> AppResult<HttpResult> {
    checked_cloud_url(url, "网盘返回的上传地址无效")?;
    let stop = if end < 0 { source.size } else { end };
    let mut attempt = 0usize;
    loop {
        http.checkpoint()?;
        let progress = on_progress.as_ref().map(|cb| {
            let cb = cb.clone();
            let size = source.size;
            let start = start;
            let stop = stop;
            let cb: wenxi_http::UploadProgress = Arc::new(move |sent: i64, total: i64| {
                let offset = if total > 0 {
                    start + (stop - start) * sent / total
                } else {
                    start
                };
                let sent = if size > 0 { offset.clamp(0, size) } else { offset.max(0) };
                cb(UploadProgress::new(UploadPhase::Uploading, sent, size));
            });
            cb
        });
        let upload = make_http_upload(
            source,
            start,
            stop,
            fields.clone(),
            field_name,
            None,
            progress,
        )?;
        let content_type = if fields.is_some() { None } else { content_type };
        let result = http
            .request(
                method,
                url,
                Some(RequestBody::Upload(upload)),
                headers,
                false,
                content_type,
            )
            .await;
        match result {
            Ok(response) => {
                if response.successful() {
                    report_upload_complete(on_progress, source, stop);
                    return Ok(response);
                }
                if retry
                    && !commits_file
                    && method.eq_ignore_ascii_case("PUT")
                    && attempt < 2
                    && transient_status(response.status)
                {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                    continue;
                }
                return Err(AppError::new(format!(
                    "文件上传失败（HTTP {}）",
                    response.status
                )));
            }
            Err(error) => {
                let retryable = error.retryable
                    || matches!(error.kind, ErrorKind::HttpConnection | ErrorKind::HttpTimeout);
                let safe_retry = method.eq_ignore_ascii_case("PUT") || error.request_not_sent;
                if retry && retryable && safe_retry && attempt < 2 && !error.is_cancelled() {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                    continue;
                }
                return Err(error);
            }
        }
    }
}

fn report_upload_complete(
    on_progress: &Option<UploadProgressCallback>,
    source: &UploadFile,
    stop: i64,
) {
    report_progress(on_progress, UploadPhase::Uploading, stop, source.size);
}

pub async fn confirm_upload<F, Fut>(
    http: &JsonHttp,
    list_fn: F,
    id: &str,
    name: &str,
    size: i64,
    exact_size: bool,
) -> AppResult<CloudFile>
where
    F: Fn() -> Fut,
    Fut: Future<Output = AppResult<Vec<CloudFile>>>,
{
    for attempt in 0..8 {
        http.checkpoint()?;
        match list_fn().await {
            Ok(files) => {
                let matches: Vec<CloudFile> = files
                    .into_iter()
                    .filter(|file| {
                        !file.is_directory
                            && if !id.is_empty() {
                                file.id == id
                            } else {
                                file.name == name
                            }
                    })
                    .collect();
                require(matches.len() <= 1, "上传目录中出现同名文件，请刷新后确认")?;
                if let Some(result) = matches.into_iter().next() {
                    require(
                        !exact_size || result.size == size,
                        "上传后的文件大小不一致，请重新检查",
                    )?;
                    return Ok(result);
                }
            }
            Err(error)
                if attempt < 7
                    && matches!(
                        error.kind,
                        ErrorKind::HttpConnection | ErrorKind::HttpTimeout
                    ) => {}
            Err(error) => return Err(error),
        }
        tokio::time::sleep(Duration::from_millis(750)).await;
    }
    Err(AppError::new(
        "上传已提交，网盘仍在处理，请稍后刷新文件列表",
    ))
}

// ---------------------------------------------------------------------------
// XML and OSS helpers (port of lib/data/uploads/upload_io.dart)
// ---------------------------------------------------------------------------

pub fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn xml_error(body: &str) -> bool {
    Regex::new(r"<(?:[\w-]+:)?Error(?:\s|>)")
        .unwrap()
        .is_match(body)
}

pub fn xml_value(text: &str, tag: &str) -> String {
    let pattern = format!("<{tag}>([\\s\\S]*?)</{tag}>");
    let raw = Regex::new(&pattern)
        .ok()
        .and_then(|re| re.captures(text).map(|c| c[1].to_string()))
        .unwrap_or_default();
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

pub fn complete_xml(etags: &[String]) -> String {
    let mut out = String::from("<CompleteMultipartUpload>");
    for (index, etag) in etags.iter().enumerate() {
        out.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
            index + 1,
            xml_escape(etag)
        ));
    }
    out.push_str("</CompleteMultipartUpload>");
    out
}

/// Dart `UploadIO.oss`: OSS temporary credentials authorize one object.
struct OssContext<'a> {
    http: &'a JsonHttp,
    source: &'a UploadFile,
    on_progress: &'a Option<UploadProgressCallback>,
    base: Url,
    bucket: String,
    object: String,
    access: String,
    secret: String,
    token: String,
    content_type: Option<String>,
}

async fn oss_request(
    ctx: &OssContext<'_>,
    method: &str,
    params: &[(String, String)],
    body: Option<String>,
    start: Option<i64>,
    end: Option<i64>,
) -> AppResult<HttpResult> {
    let date = Utc::now().format("%a, %d %b %H:%M:%S GMT").to_string();
    let kind = ctx
        .content_type
        .clone()
        .unwrap_or_else(|| {
            if start.is_none() {
                "application/xml".to_string()
            } else {
                ctx.source.mime_type.clone()
            }
        });
    let mut sorted = params.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical = sorted
        .iter()
        .map(|(key, value)| {
            if value.is_empty() {
                key.clone()
            } else {
                format!("{key}={value}")
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    let resource = format!(
        "/{}/{}{}",
        ctx.bucket,
        ctx.object,
        if canonical.is_empty() {
            String::new()
        } else {
            format!("?{canonical}")
        }
    );
    let signed = format!(
        "{}\n\n{}\n{}\n{}{}",
        method,
        kind,
        date,
        if ctx.token.is_empty() {
            String::new()
        } else {
            format!("x-oss-security-token:{}\n", ctx.token)
        },
        resource
    );
    let signature = base64::engine::general_purpose::STANDARD
        .encode(hmac_sha1(ctx.secret.as_bytes(), signed.as_bytes()));
    let mut headers: HashMap<String, String> = HashMap::new();
    headers.insert(
        "Authorization".into(),
        format!("OSS {}:{signature}", ctx.access),
    );
    headers.insert("Date".into(), date);
    headers.insert("Content-Type".into(), kind.clone());
    if !ctx.token.is_empty() {
        headers.insert("x-oss-security-token".into(), ctx.token.clone());
    }
    let address = if params.is_empty() {
        ctx.base.to_string()
    } else {
        dart_query_pairs(ctx.base.as_str(), params)
    };
    if let Some(start) = start {
        let has_upload_id = params.iter().any(|(k, _)| k == "uploadId");
        return send_upload(
            ctx.http,
            &address,
            method,
            ctx.source,
            start,
            end.unwrap_or(ctx.source.size),
            &headers,
            None,
            "file",
            Some(&kind),
            !has_upload_id,
            !has_upload_id,
            ctx.on_progress,
        )
        .await;
    }
    let result = ctx
        .http
        .request(
            method,
            &address,
            Some(RequestBody::Text(body.unwrap_or_default())),
            &headers,
            false,
            Some(&kind),
        )
        .await?;
    require(
        result.successful() && !xml_error(&result.body),
        format!("网盘上传服务返回错误（HTTP {}）", result.status),
    )?;
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
pub async fn oss_upload(
    http: &JsonHttp,
    source: &UploadFile,
    on_progress: &Option<UploadProgressCallback>,
    endpoint: &str,
    bucket: &str,
    object: &str,
    access: &str,
    secret: &str,
    token: &str,
    exact_endpoint: bool,
    content_type: Option<&str>,
    abort_on_cancel: bool,
) -> AppResult<()> {
    require(
        !endpoint.is_empty()
            && !bucket.is_empty()
            && !object.is_empty()
            && !access.is_empty()
            && !secret.is_empty(),
        "网盘未返回完整上传凭据",
    )?;
    let endpoint_url = if endpoint.contains("://") {
        endpoint.to_string()
    } else {
        format!("https://{endpoint}")
    };
    let mut base = Url::parse(&endpoint_url)
        .map_err(|_| AppError::new("网盘返回的上传地址无效"))?;
    if !exact_endpoint && !base.host_str().unwrap_or("").starts_with(&format!("{bucket}.")) {
        let host = format!("{bucket}.{}", base.host_str().unwrap_or(""));
        base.set_host(Some(&host))
            .map_err(|_| AppError::new("网盘返回的上传地址无效"))?;
    }
    {
        let segments: Vec<&str> = object.split('/').collect();
        base.set_path(&format!("/{}", segments.join("/")));
        base.set_query(None);
        base.set_fragment(None);
    }
    checked_cloud_url(base.as_str(), "网盘返回的上传地址无效")?;
    let ctx = OssContext {
        http,
        source,
        on_progress,
        base,
        bucket: bucket.to_string(),
        object: object.to_string(),
        access: access.to_string(),
        secret: secret.to_string(),
        token: token.to_string(),
        content_type: content_type.map(|v| v.to_string()),
    };

    if source.size == 0 {
        oss_request(&ctx, "PUT", &[], None, Some(0), Some(0)).await?;
        return Ok(());
    }
    let initiated = oss_request(
        &ctx,
        "POST",
        &[("uploads".to_string(), String::new())],
        None,
        None,
        None,
    )
    .await?;
    let upload_id = xml_value(&initiated.body, "UploadId");
    require(!upload_id.is_empty(), "网盘未创建分段上传任务")?;
    let mut complete = false;
    let outcome: AppResult<()> = async {
        let size = std::cmp::max(8 * 1024 * 1024, (source.size as f64 / 9000.0).ceil() as i64);
        let count = (source.size + size - 1) / size;
        let mut etags = vec![String::new(); count as usize];
        for index in 0..count {
            let start = index * size;
            let end = std::cmp::min(source.size, start + size);
            let params = vec![
                ("partNumber".to_string(), (index + 1).to_string()),
                ("uploadId".to_string(), upload_id.clone()),
            ];
            let mut last_error: Option<AppError> = None;
            let mut response = None;
            for attempt in 0..3 {
                match oss_request(&ctx, "PUT", &params, None, Some(start), Some(end)).await {
                    Ok(result) => {
                        response = Some(result);
                        break;
                    }
                    Err(error) => {
                        if attempt < 2
                            && (error.retryable
                                || matches!(
                                    error.kind,
                                    ErrorKind::HttpConnection | ErrorKind::HttpTimeout
                                ))
                        {
                            last_error = Some(error);
                            tokio::time::sleep(Duration::from_secs(attempt + 1)).await;
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
            let result = match response {
                Some(result) => result,
                None => return Err(last_error.unwrap_or_else(|| AppError::new("网盘上传失败"))),
            };
            let etag = result.header("etag");
            require(!etag.is_empty(), "网盘未确认上传分段")?;
            etags[index as usize] = etag;
        }
        report_progress(on_progress, UploadPhase::Finishing, source.size, source.size);
        let result = oss_request(
            &ctx,
            "POST",
            &[("uploadId".to_string(), upload_id.clone())],
            Some(complete_xml(&etags)),
            None,
            None,
        )
        .await?;
        require(!result.body.contains("<Error>"), "网盘未完成分段合并")?;
        complete = true;
        Ok(())
    }
    .await;
    if outcome.is_err()
        && (abort_on_cancel
            || !http
                .cancel_token()
                .map(|t| t.is_cancelled())
                .unwrap_or(false))
    {
        let _ = oss_request(
            &ctx,
            "DELETE",
            &[("uploadId".to_string(), upload_id)],
            None,
            None,
            None,
        )
        .await;
    }
    outcome
}

pub fn local_date_parts() -> (i32, u32, u32, i64) {
    let now = Local::now();
    use chrono::Datelike;
    (
        now.year(),
        now.month(),
        now.day(),
        now.timestamp_millis(),
    )
}

pub fn local_now_iso() -> String {
    Local::now().format("%Y-%m-%dT%H:%M:%S%.3f").to_string()
}

pub fn parse_json_value(text: &str) -> Option<Json> {
    serde_json::from_str::<Value>(text).ok().map(|v| as_json(&v))
}

pub fn build_credential_fields(credential: &Credential, fields: Vec<(&str, String)>, preserve: bool) -> Credential {
    let mut map: HashMap<String, String> = credential.fields.clone();
    for (key, value) in fields {
        map.insert(key.to_string(), value);
    }
    if preserve {
        credential.with_fields_preserve(map)
    } else {
        credential.with_fields(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wenxi_core::models::Credential;

    #[test]
    fn query_encoding_matches_dart() {
        assert_eq!(encode_query_component("a b:c/"), "a+b%3Ac%2F");
        assert_eq!(encode_uri_component("a b"), "a%20b");
        assert_eq!(dart_form(&[("x", "1 2".to_string())]), "x=1+2");
        assert_eq!(dart_query("https://x.test/a", &[("k", "v".to_string())]), "https://x.test/a?k=v");
        assert_eq!(dart_query("https://x.test/a?z=1", &[("k", "v".to_string())]), "https://x.test/a?z=1&k=v");
    }

    #[test]
    fn cookie_helpers_keep_first_value() {
        let merged = merge_cookies(&[
            "Cookie: a=1; b=2".to_string(),
            "a=3; c=4".to_string(),
        ]);
        assert_eq!(merged, "a=1; b=2; c=4");
        let pairs = cookie_pairs("a=1; a=2; empty=; b=3");
        assert_eq!(pairs.get("a").map(String::as_str), Some("1"));
        assert!(!pairs.contains_key("empty"));
        assert_eq!(pairs.get("b").map(String::as_str), Some("3"));
    }

    #[test]
    fn aes_ecb_matches_reference_vectors() {
        let encrypted = aes128_ecb_encrypt(b"lanZouY-disk-app", b"1700000000000").unwrap();
        assert_eq!(hex::encode(&encrypted), "6e34576a3615fb11ef81f07a050bb9a3");
        assert_eq!(
            aes128_ecb_decrypt(b"lanZouY-disk-app", &encrypted).unwrap(),
            b"1700000000000"
        );
        let encrypted = aes128_ecb_encrypt(b"dingHao-disk-app", b"1700000000000").unwrap();
        assert_eq!(hex::encode(&encrypted), "fff653ea6768a22eab8cea3d83a8693c");
        assert!(aes128_ecb_decrypt(b"dingHao-disk-app", &[0u8; 15]).is_err());
    }

    #[test]
    fn checksums_urls_and_xml() {
        let (kind, value) = cloud_checksum("MD5", "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(kind.as_deref(), Some("md5"));
        assert_eq!(value.as_deref(), Some("d41d8cd98f00b204e9800998ecf8427e"));
        assert_eq!(cloud_checksum("sha1", "xyz"), (None, None));
        assert!(checked_cloud_url("https://example.com/a", "bad").is_ok());
        assert!(checked_cloud_url("file:///etc/passwd", "bad").is_err());
        assert_eq!(
            url_with_query_params("https://x.test/a?d=1&fk=old", &[("d", "2"), ("fk", "new")]).unwrap(),
            "https://x.test/a?d=2&fk=new"
        );
        assert_eq!(xml_value("<R><UploadId>abc&amp;1</UploadId></R>", "UploadId"), "abc&1");
        assert!(xml_error("<Error><Code>X</Code></Error>"));
        assert!(!xml_error("<CompleteMultipartUpload></CompleteMultipartUpload>"));
        assert_eq!(
            complete_xml(&["etag1".to_string()]),
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>etag1</ETag></Part></CompleteMultipartUpload>"
        );
    }

    #[test]
    fn cookie_jar_absorbs_and_removes_cookies() {
        let mut jar = LoginCookieJar::new(&["example.com"]);
        let url = Url::parse("https://example.com/path/page").unwrap();
        let mut headers = HashMap::new();
        headers.insert(
            "set-cookie".to_string(),
            vec![
                "sid=abc; Path=/; Secure".to_string(),
                "evil=1; Domain=evil.com".to_string(),
            ],
        );
        jar.absorb(&url, &headers);
        assert_eq!(jar.header(&url), "sid=abc");
        let mut removal = HashMap::new();
        removal.insert("set-cookie".to_string(), vec!["sid=; Path=/".to_string()]);
        jar.absorb(&url, &removal);
        assert!(jar.header(&url).is_empty());
    }

    #[test]
    fn token_sessions_refresh_fields_and_jwt_expiry() {
        let sessions = TokenSessions::new(CloudPlatform::Pikpak);
        let credential = Credential::new("PikPak网盘", HashMap::new());
        let session = sessions.open(&credential, false).unwrap();
        let token = "a".repeat(16);
        let data = serde_json::from_value::<Json>(json!({
            "access_token": token,
            "refresh_token": "b".repeat(16),
            "expires_in": 3600,
            "sub": "user-1",
            "nickname": "tester",
        }))
        .unwrap();
        let fields = sessions.refreshed_fields(&session, &data).unwrap();
        assert_eq!(fields.get("accessToken"), Some(&token));
        assert_eq!(fields.get("refreshToken"), Some(&"b".repeat(16)));
        assert_eq!(fields.get("userId").map(String::as_str), Some("user-1"));
        assert_eq!(fields.get("nickname").map(String::as_str), Some("tester"));
        assert!(fields.get("expiresAt").unwrap().parse::<i64>().unwrap() > 0);
        // A JWT without signature is enough for the expiry helper.
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"exp": 1700000000}"#);
        assert_eq!(jwt_expiry(&format!("x.{payload}.y")), 1_700_000_000_000);
        assert_eq!(epoch_milliseconds("1700000000"), 1_700_000_000_000);
    }

    #[test]
    fn http_dates_parse_rfc2822() {
        assert!(parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT").is_some());
        assert!(parse_http_date("not a date").is_none());
    }

    #[test]
    fn progress_callback_is_clamped() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let seen = Arc::new(AtomicI64::new(-1));
        let seen_clone = seen.clone();
        let cb: UploadProgressCallback = Arc::new(move |progress| {
            seen_clone.store(progress.sent, Ordering::SeqCst);
        });
        report_progress(&Some(cb), UploadPhase::Uploading, 200, 100);
        assert_eq!(seen.load(Ordering::SeqCst), 100);
    }
}
