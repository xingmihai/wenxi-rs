//! Port of `lib/domain/auth.dart`.
//!
//! Credential parsing/validation helpers, the login service orchestration and
//! web-login metadata used by the Flutter app's authentication flow.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use regex::Regex;
use serde_json::{json, Value};

use crate::error::{require, AppError, AppResult};
use crate::json::JsonExt;
use crate::models::{now_millis, CloudAccount, CloudPlatform, Credential};
use crate::CredentialStore;
use crate::pikpak_web_login::PikPakWebLogin;
use crate::tianyi_web_login::TianyiWebLogin;
use crate::web_tokens::WebTokens;
use crate::weiyun_web_login::WeiyunWebLogin;
use crate::xunlei_web_login::XunleiWebLogin;

pub const UC_TV_AUTHORIZATION_REQUIRED_MESSAGE: &str =
    "请先扫码授权 UC TV 播放，并使用与网页登录相同的 UC 账号";

pub fn account_login_required(message: impl Into<String>) -> AppError {
    AppError::login_required(message)
}

pub fn uc_tv_authorization_required() -> AppError {
    AppError::uc_authorization_required(UC_TV_AUTHORIZATION_REQUIRED_MESSAGE)
}

fn has_control(value: &str) -> bool {
    value.chars().any(|c| {
        let code = c as u32;
        code <= 0x1f || code == 0x7f || (0x80..=0x9f).contains(&code)
    })
}

fn regex_matches(pattern: &str, value: &str) -> bool {
    Regex::new(pattern)
        .map(|re| re.is_match(value))
        .unwrap_or(false)
}

fn decode_component_strict(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[index + 1] as char).to_digit(16)?;
            let lo = (bytes[index + 2] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn base64_normalize(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() + 2);
    let mut index = 0usize;
    let mut padding_started = false;
    let mut padding_count = 0usize;
    while index < bytes.len() {
        let mut ch = bytes[index];
        index += 1;
        if ch == b'%' {
            if index + 2 > bytes.len() {
                return None;
            }
            let hi = (bytes[index] as char).to_digit(16)?;
            let lo = (bytes[index + 1] as char).to_digit(16)?;
            index += 2;
            ch = (hi * 16 + lo) as u8;
            if ch == b'%' || ch > 127 {
                return None;
            }
        }
        if ch.is_ascii_alphanumeric() || ch == b'+' || ch == b'/' {
            if padding_started {
                return None;
            }
            out.push(ch);
        } else if ch == b'-' {
            if padding_started {
                return None;
            }
            out.push(b'+');
        } else if ch == b'_' {
            if padding_started {
                return None;
            }
            out.push(b'/');
        } else if ch == b'=' {
            padding_started = true;
            padding_count += 1;
            if padding_count > 2 {
                return None;
            }
            out.push(b'=');
        } else {
            return None;
        }
    }
    if padding_started {
        if out.len() % 4 != 0 {
            return None;
        }
    } else {
        let remainder = out.len() % 4;
        if remainder == 1 {
            return None;
        }
        if remainder == 2 {
            out.extend_from_slice(b"==");
        } else if remainder == 3 {
            out.push(b'=');
        }
    }
    String::from_utf8(out).ok()
}

fn render_template(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = String::new();
    let mut rest = template;
    while !rest.is_empty() {
        let mut earliest: Option<(usize, &str, &str)> = None;
        for (token, value) in replacements {
            if let Some(index) = rest.find(token) {
                if earliest.map(|(current, _, _)| index < current).unwrap_or(true) {
                    earliest = Some((index, token, value));
                }
            }
        }
        let Some((index, token, value)) = earliest else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..index]);
        out.push_str(value);
        rest = &rest[index + token.len()..];
    }
    out
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value.len() >= prefix.len()
        && value.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn strip_prefix_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> &'a str {
    if starts_with_ignore_ascii_case(value, prefix) {
        &value[prefix.len()..]
    } else {
        value
    }
}

fn cookie_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                        | b'_' | b'`' | b'|' | b'~'
                )
        })
}

fn url_origin(uri: &url::Url) -> String {
    let host = uri.host_str().unwrap_or("");
    match uri.port() {
        Some(port) => format!("{}://{}:{}", uri.scheme(), host, port),
        None => format!("{}://{}", uri.scheme(), host),
    }
}

/// Extension of the core `CredentialStore` used by `AccountLoginService`.
///
/// The Dart interface additionally supports remove/replace; core's existing
/// `CredentialStore` trait only has read/put. Implement this trait (or the
/// default methods can be used for simple stores) to plug the login service
/// into the app state store.
#[async_trait]
pub trait AuthCredentialStore: Send + Sync {
    fn credential(&self, platform: CloudPlatform) -> Option<Credential>;

    async fn put_credential(&self, platform: CloudPlatform, credential: Credential) -> AppResult<()>;

    async fn replace_credential(
        &self,
        platform: CloudPlatform,
        expected: Option<&Credential>,
        replacement: Credential,
        can_commit: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> AppResult<bool> {
        if let Some(check) = can_commit {
            if !check() {
                return Ok(false);
            }
        }
        let current = self.credential(platform);
        let matches = match (expected, current.as_ref()) {
            (None, None) => true,
            (Some(expected), Some(current)) => expected.same_as(current),
            _ => false,
        };
        if !matches {
            return Ok(false);
        }
        self.put_credential(platform, replacement).await?;
        Ok(true)
    }

    async fn remove_credential(&self, platform: CloudPlatform) -> AppResult<()> {
        let _ = platform;
        Err(AppError::new("当前凭据存储不支持移除账号"))
    }
}

/// Minimal adapter for existing `CredentialStore` implementations. Remove is
/// unavailable through the base trait and returns the default error.
pub struct CredentialStoreAuthAdapter {
    pub store: Arc<dyn CredentialStore>,
}

impl CredentialStoreAuthAdapter {
    pub fn new(store: Arc<dyn CredentialStore>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl AuthCredentialStore for CredentialStoreAuthAdapter {
    fn credential(&self, platform: CloudPlatform) -> Option<Credential> {
        self.store.credential(platform)
    }

    async fn put_credential(&self, platform: CloudPlatform, credential: Credential) -> AppResult<()> {
        self.store.put_credential(platform, credential).await
    }
}

/// Matches the Dart `CloudBrowserUa.bindCredential` hook. The browser UA
/// scoping itself lives in `wenxi-http`; core only applies the returned
/// credential fields.
pub trait LoginBrowserIdentity: Send + Sync {
    fn bind_credential(&self, platform: CloudPlatform, credential: Credential) -> Credential;
}

pub struct LoginCredentials;

impl LoginCredentials {
    pub fn same_cookie_session(expected: Option<&Credential>, current: Option<&Credential>) -> bool {
        match (expected, current) {
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
            (Some(expected), Some(current)) => {
                let mut before = expected.fields.clone();
                before.remove("nickname");
                let mut after = current.fields.clone();
                after.remove("nickname");
                expected.updated_at == current.updated_at
                    && expected.label == current.label
                    && before.len() == after.len()
                    && before
                        .iter()
                        .all(|(key, value)| after.get(key) == Some(value))
            }
        }
    }

    pub fn same_web_token_session(expected: Option<&Credential>, current: Option<&Credential>) -> bool {
        match (expected, current) {
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
            (Some(expected), Some(current)) => {
                expected.updated_at == current.updated_at
                    && expected.label == current.label
                    && (expected.field("userId").is_empty()
                        || current.field("userId").is_empty()
                        || expected.field("userId") == current.field("userId"))
            }
        }
    }

    pub fn same_uc_session(expected: Option<&Credential>, current: Option<&Credential>) -> bool {
        match (expected, current) {
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
            (Some(expected), Some(current)) => {
                expected.updated_at == current.updated_at && expected.label == current.label
            }
        }
    }

    // Renewing a 123 token must not change the owner of queued downloads or
    // invalidate an explicit login that is currently replacing this session.
    pub fn same_pan123_session(expected: Option<&Credential>, current: Option<&Credential>) -> bool {
        match (expected, current) {
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
            (Some(expected), Some(current)) => {
                expected.updated_at == current.updated_at
                    && expected.label == current.label
                    && expected.primary() == current.primary()
                    && expected.field("secondary") == current.field("secondary")
                    && expected.field("authType") == current.field("authType")
            }
        }
    }

    // Tianyi rotates its primary Cookie during normal requests and password
    // renewal. The explicit login revision and saved account remain the owner.
    pub fn same_tianyi_session(expected: Option<&Credential>, current: Option<&Credential>) -> bool {
        match (expected, current) {
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
            (Some(expected), Some(current)) => {
                expected.updated_at == current.updated_at
                    && expected.label == current.label
                    && expected.field("username") == current.field("username")
                    && expected.field("password") == current.field("password")
                    && expected.field("authType") == current.field("authType")
            }
        }
    }

    pub fn has_xunlei_password(credential: Option<&Credential>) -> bool {
        match credential {
            Some(credential) => {
                credential.field("authType") == "passwordToken"
                    && !credential.field("username").trim().is_empty()
                    && !credential.field("password").is_empty()
            }
            None => false,
        }
    }

    pub fn same_xunlei_session(expected: Option<&Credential>, current: Option<&Credential>) -> bool {
        match (expected, current) {
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
            (Some(expected), Some(current)) => {
                expected.updated_at == current.updated_at
                    && expected.label == current.label
                    && expected.field("username") == current.field("username")
                    && expected.field("password") == current.field("password")
                    && expected.field("authType") == current.field("authType")
                    && (expected.field("userId").is_empty()
                        || current.field("userId").is_empty()
                        || expected.field("userId") == current.field("userId"))
            }
        }
    }

    fn cookie_pairs_ordered(raw: &str) -> Vec<(String, String)> {
        let trimmed = raw.trim();
        let stripped = strip_prefix_ignore_ascii_case(trimmed, "cookie:");
        let mut result: Vec<(String, String)> = Vec::new();
        for part in stripped.split(';') {
            let Some(separator) = part.find('=') else {
                continue;
            };
            if separator == 0 {
                continue;
            }
            let name = part[..separator].trim();
            let value = part[separator + 1..].trim();
            if !name.is_empty()
                && !value.is_empty()
                && !result.iter().any(|(existing, _)| existing == name)
            {
                result.push((name.to_string(), value.to_string()));
            }
        }
        result
    }

    pub fn cookie_pairs(raw: &str) -> HashMap<String, String> {
        LoginCredentials::cookie_pairs_ordered(raw).into_iter().collect()
    }

    pub fn c139_cookie(raw: &str, key: &str) -> String {
        let value = LoginCredentials::cookie_pairs_ordered(raw)
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value)
            .unwrap_or_default();
        let Some(decoded) = decode_component_strict(&value) else {
            return String::new();
        };
        if has_control(&decoded) {
            return String::new();
        }
        decoded.trim().to_string()
    }

    pub fn c139_authorization(cookie: &str) -> String {
        let explicit = LoginCredentials::c139_cookie(cookie, "authorization");
        if !explicit.is_empty() {
            return explicit;
        }
        let token = LoginCredentials::c139_cookie(cookie, "auth_token");
        let encrypted = LoginCredentials::c139_cookie(cookie, "ORCHES-I-ACCOUNT-ENCRYPT");
        let account = base64_normalize(&encrypted)
            .and_then(|normalized| {
                base64::engine::general_purpose::STANDARD
                    .decode(normalized.as_bytes())
                    .ok()
            })
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default();
        if token.is_empty() || !regex_matches(r"^\+?[0-9]{6,20}$", &account) {
            return String::new();
        }
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(format!("pc:{account}:{token}").as_bytes());
        format!("Basic {encoded}")
    }

    pub fn c139_cloud_ready(cookie: &str) -> bool {
        !LoginCredentials::c139_authorization(cookie).is_empty()
            && !LoginCredentials::c139_cookie(cookie, "skey").is_empty()
            && !LoginCredentials::c139_cookie(cookie, "ud_id").is_empty()
    }

    /// `skey` is optional for current cloud API requests. The web client may
    /// finish login with only the authorization token and user-domain cookie.
    /// Keep the strict legacy predicate above for callers that explicitly need
    /// a complete cookie, but use this predicate while polling web login.
    pub fn c139_web_ready(cookie: &str) -> bool {
        !LoginCredentials::c139_authorization(cookie).is_empty()
            && !LoginCredentials::c139_cookie(cookie, "ud_id").is_empty()
    }

    pub fn stored(p: CloudPlatform, c: Option<&Credential>) -> bool {
        let Some(c) = c else {
            return false;
        };
        if !p.requires_account() {
            return false;
        }
        match p {
            CloudPlatform::Webdav => {
                c.field("authType") == "webdav" && !c.primary().is_empty()
            }
            CloudPlatform::Lanzou => LoginCredentials::plausible(p, &c.primary()),
            CloudPlatform::Aliyun
            | CloudPlatform::Pikpak
            | CloudPlatform::Feijipan
            | CloudPlatform::Guangya
            | CloudPlatform::ILanzou
            | CloudPlatform::Wopan => {
                !c.field("accessToken").is_empty()
                    || !c.field("refreshToken").is_empty()
                    || !c.primary().is_empty()
            }
            CloudPlatform::Pan123 => {
                !c.field("accessToken").is_empty()
                    || (!c.primary().is_empty()
                        && (c.field("authType") == "webToken" || !c.secondary().is_empty()))
            }
            CloudPlatform::Xunlei => {
                !c.field("accessToken").is_empty()
                    || !c.primary().is_empty()
                    || !c.field("refreshToken").is_empty()
                    || LoginCredentials::has_xunlei_password(Some(c))
            }
            CloudPlatform::C139 => {
                !c.primary().is_empty()
                    || !c.field("authorization").is_empty()
                    || !c.secondary().is_empty()
            }
            _ => !c.primary().is_empty(),
        }
    }

    /// Return the saved Cookie header without exporting passwords, token JSON,
    /// browser metadata, or a token-only primary field.
    pub fn saved_cookie(platform: CloudPlatform, credential: Option<&Credential>) -> Option<String> {
        let credential = credential?;
        if platform == CloudPlatform::Github || platform == CloudPlatform::Webdav {
            return None;
        }
        let primary = if WebTokens::supports(platform) || platform == CloudPlatform::Pan123 {
            credential.field("cookie")
        } else {
            match platform {
                CloudPlatform::Tianyi => TianyiWebLogin::cookie(&credential.primary()),
                CloudPlatform::Weiyun => WeiyunWebLogin::cookie(&credential.primary()),
                _ => credential.primary(),
            }
        };
        let decoded_cookie = WebTokens::decode(&credential.primary()).str("cookie");
        for raw in [primary, credential.field("cookie"), decoded_cookie] {
            if let Some(value) = LoginCredentials::saved_cookie_header(platform, &raw) {
                return Some(value);
            }
        }
        None
    }

    fn saved_cookie_header(platform: CloudPlatform, raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        let stripped = strip_prefix_ignore_ascii_case(trimmed, "cookie:");
        let value = stripped.trim().to_string();
        if value.is_empty() || has_control(&value) {
            return None;
        }
        let mut has_cookie = false;
        for part in value.split(';') {
            if part.trim().is_empty() {
                continue;
            }
            let separator = part.find('=');
            match separator {
                Some(index) if index > 0 && cookie_name_valid(part[..index].trim()) => {
                    has_cookie = true;
                }
                _ => return None,
            }
        }
        if platform == CloudPlatform::Ctfile
            && !LoginCredentials::cookie_pairs(&value).contains_key("ctfile_session")
        {
            return None;
        }
        // Keep encoded values, empty cookies, duplicates, and '=' padding intact.
        if has_cookie {
            Some(value)
        } else {
            None
        }
    }

    pub fn merge_cookies(values: &[String]) -> String {
        LoginCredentials::merge_cookie_pairs(values)
            .into_iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn merge_cookie_pairs(values: &[String]) -> Vec<(String, String)> {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for raw in values {
            for (name, value) in LoginCredentials::cookie_pairs_ordered(raw) {
                if !pairs.iter().any(|(existing, _)| *existing == name) {
                    pairs.push((name, value));
                }
            }
        }
        pairs
    }

    fn header_of(pairs: &[(String, String)]) -> String {
        pairs
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn tianyi_browser_cookies(values: &[String]) -> Vec<String> {
        let pairs = LoginCredentials::merge_cookie_pairs(values);
        let mut candidates: Vec<String> = vec![LoginCredentials::header_of(&pairs)];
        // WebView can return two same-name cookies with different paths/domains.
        // Preserve the observed alternatives before generic first-name merging.
        // Only the provider's identity response can choose and save a session.
        for name in ["COOKIE_LOGIN_USER", "LOGIN_USER"] {
            for raw in values {
                for part in raw.split(';') {
                    let entry = LoginCredentials::cookie_pairs(part);
                    let Some(value) = entry.get(name) else {
                        continue;
                    };
                    let existing = pairs
                        .iter()
                        .find(|(key, _)| key == name)
                        .map(|(_, value)| value.clone());
                    if existing.as_deref() == Some(value.as_str()) {
                        continue;
                    }
                    let mut updated = pairs.clone();
                    if let Some((_, slot)) = updated.iter_mut().find(|(key, _)| key == name) {
                        *slot = value.clone();
                    } else {
                        updated.push((name.to_string(), value.clone()));
                    }
                    let header = LoginCredentials::header_of(&updated);
                    if !candidates.contains(&header) {
                        candidates.push(header);
                    }
                    if candidates.len() >= TianyiWebLogin::MAX_COOKIE_CANDIDATES {
                        return candidates;
                    }
                }
            }
        }
        candidates
    }

    pub fn from_browser(
        platform: CloudPlatform,
        storage: Option<&Value>,
        cookies: &[String],
    ) -> String {
        if platform == CloudPlatform::Tianyi {
            let captured = TianyiWebLogin::decode(storage);
            let candidates = LoginCredentials::tianyi_browser_cookies(cookies);
            let raw = TianyiWebLogin::encode(
                &LoginCredentials::merge_cookies(cookies),
                captured.get("browserId"),
                &candidates,
            );
            return if LoginCredentials::plausible(platform, &raw) {
                raw
            } else {
                String::new()
            };
        }
        if platform == CloudPlatform::Weiyun {
            let captured = WeiyunWebLogin::decode(storage);
            let mut all_cookies = cookies.to_vec();
            all_cookies.push(captured.str("cookie"));
            let raw = WeiyunWebLogin::encode(
                &LoginCredentials::merge_cookies(&all_cookies),
                &captured,
            );
            return if LoginCredentials::plausible(platform, &raw) {
                raw
            } else {
                String::new()
            };
        }
        let mut raw = match storage {
            Some(Value::String(value)) => value.clone(),
            Some(value @ Value::Object(_)) => {
                serde_json::to_string(value).unwrap_or_default()
            }
            _ => String::new(),
        };
        if (WebTokens::supports(platform) || platform == CloudPlatform::Pan123)
            && LoginCredentials::plausible(platform, &raw)
        {
            return raw;
        }
        let cookie = LoginCredentials::merge_cookies(cookies);
        let pairs = LoginCredentials::cookie_pairs_ordered(&cookie);
        let token = |names: &[&str]| -> String {
            for name in names {
                let mut value = pairs
                    .iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.clone())
                    .unwrap_or_default();
                let Some(decoded) = decode_component_strict(&value) else {
                    continue;
                };
                value = decoded;
                if value.starts_with('"') {
                    match serde_json::from_str::<Value>(&value) {
                        Ok(Value::String(parsed)) => value = parsed,
                        Ok(_) => {}
                        Err(_) => continue,
                    }
                }
                if !value.is_empty() {
                    return value;
                }
            }
            String::new()
        };
        if platform == CloudPlatform::ILanzou || platform == CloudPlatform::Feijipan {
            let data = WebTokens::decode(&raw);
            raw = json!({
                "appToken": token(&["appToken"]),
                "uuid": data.str("uuid"),
            })
            .to_string();
        } else if platform == CloudPlatform::Wopan {
            let refresh = token(&["refreshToken", "refresh_token"]);
            raw = if refresh.is_empty() {
                String::new()
            } else {
                json!({
                    "access_token": token(&["accessToken", "access_token", "token"]),
                    "refresh_token": refresh,
                })
                .to_string()
            };
        } else if !WebTokens::supports(platform) {
            raw = cookie;
        }
        if LoginCredentials::plausible(platform, &raw) {
            raw
        } else {
            String::new()
        }
    }

    pub fn plausible(platform: CloudPlatform, raw: &str) -> bool {
        if platform == CloudPlatform::Github {
            return regex_matches(r"^[A-Za-z0-9_]{20,255}$", raw.trim());
        }
        if WebTokens::supports(platform) {
            return !WebTokens::fields(platform, raw).is_empty();
        }
        if raw.trim().is_empty() || has_control(raw) {
            return false;
        }
        if platform == CloudPlatform::Pan123 {
            let trimmed = raw.trim();
            if matches!(trimmed, "null" | "undefined" | "\"\"" | "Bearer") {
                return false;
            }
        }
        let cookie = match platform {
            CloudPlatform::Weiyun => WeiyunWebLogin::cookie(raw),
            CloudPlatform::Tianyi => TianyiWebLogin::cookie(raw),
            _ => raw.to_string(),
        };
        if has_control(&cookie) {
            return false;
        }
        let p = LoginCredentials::cookie_pairs(&cookie);
        match platform {
            CloudPlatform::Ctfile => {
                regex_matches(r"^[A-Za-z0-9_-]{16,256}$", raw.trim())
                    || LoginCredentials::cookie_pairs(raw).contains_key("ctfile_session")
            }
            CloudPlatform::Pan115 => ["UID", "CID", "SEID"]
                .iter()
                .all(|name| p.contains_key(*name)),
            CloudPlatform::Baidu => p.contains_key("BDUSS"),
            CloudPlatform::Lanzou => {
                p.contains_key("ylogin") && p.contains_key("phpdisk_info")
            }
            CloudPlatform::Quark | CloudPlatform::Uc => {
                p.contains_key("__pus") && p.contains_key("__puus")
            }
            CloudPlatform::Tianyi => {
                p.contains_key("COOKIE_LOGIN_USER") || p.contains_key("LOGIN_USER")
            }
            CloudPlatform::C139 => {
                !LoginCredentials::c139_authorization(raw).is_empty()
                    || (!LoginCredentials::c139_cookie(raw, "Os_SSo_Sid").is_empty()
                        && !LoginCredentials::c139_cookie(raw, "RMKEY").is_empty())
            }
            CloudPlatform::Weiyun => {
                (p.contains_key("openid")
                    && p.contains_key("access_token")
                    && p.contains_key("wy_appid"))
                    || p.contains_key("weiyun_qq_openid")
                    || p.contains_key("weiyun_wx_openid")
                    || (p.contains_key("p_skey")
                        && (p.contains_key("uin") || p.contains_key("p_uin")))
                    || (!p.is_empty() && LoginCredentials::weiyun_request_ready(raw))
            }
            _ => false,
        }
    }

    fn weiyun_request_ready(raw: &str) -> bool {
        let captured = WeiyunWebLogin::decode_str(raw);
        let info = WeiyunWebLogin::token_info(captured.get("tokenInfo"));
        info.contains_key("token_type")
            && info.contains_key("login_key_type")
            && (!WeiyunWebLogin::csrf(captured.get("csrf")).is_empty()
                || LoginCredentials::cookie_pairs(&captured.str("cookie"))
                    .contains_key("wyctoken"))
    }

    pub fn normalize(p: CloudPlatform, raw: &str) -> AppResult<String> {
        let mut value = raw.trim().to_string();
        if p == CloudPlatform::Github {
            let re = Regex::new(r"(?i)^(?:Bearer|token)\s+").unwrap();
            value = re.replace(&value, "").into_owned();
            if !LoginCredentials::plausible(p, &value) {
                return Err(AppError::new(LoginCredentials::hint(p)));
            }
            return Ok(value);
        }
        if p == CloudPlatform::Tianyi {
            let old = value.clone();
            let cookie = LoginCredentials::merge_cookies(&[TianyiWebLogin::cookie(&old)]);
            let captured = TianyiWebLogin::decode_str(&old);
            let candidates =
                TianyiWebLogin::cookie_candidates(Some(&Value::String(old.clone())));
            value = TianyiWebLogin::encode(&cookie, captured.get("browserId"), &candidates);
            if !LoginCredentials::plausible(p, &value) {
                return Err(AppError::new(LoginCredentials::hint(p)));
            }
            return Ok(value);
        }
        if p == CloudPlatform::Weiyun {
            let old = value.clone();
            let cookie = LoginCredentials::merge_cookies(&[WeiyunWebLogin::cookie(&old)]);
            let captured = WeiyunWebLogin::decode_str(&old);
            value = WeiyunWebLogin::encode(&cookie, &captured);
            if !LoginCredentials::plausible(p, &value) {
                return Err(AppError::new(LoginCredentials::hint(p)));
            }
            return Ok(value);
        }
        if WebTokens::supports(p) {
            if !LoginCredentials::plausible(p, &value) {
                return Err(AppError::new(LoginCredentials::hint(p)));
            }
            return Ok(value);
        }
        if p == CloudPlatform::Pan123 {
            if value.starts_with('"') {
                value = match serde_json::from_str::<Value>(&value) {
                    Ok(Value::String(parsed)) => parsed.trim().to_string(),
                    _ => String::new(),
                };
            }
            let re = Regex::new(r"(?i)^Bearer\s*").unwrap();
            value = re.replace(&value, "").trim().to_string();
        } else {
            value = strip_prefix_ignore_ascii_case(&value, "cookie:")
                .trim()
                .to_string();
        }
        if !LoginCredentials::plausible(p, &value) {
            return Err(AppError::new(LoginCredentials::hint(p)));
        }
        Ok(value)
    }

    pub fn candidate(
        p: CloudPlatform,
        raw: &str,
        existing: Option<&Credential>,
    ) -> AppResult<Credential> {
        let value = LoginCredentials::normalize(p, raw)?;
        let mut fields: HashMap<String, String> = match p {
            CloudPlatform::Github => HashMap::from([
                ("primary".to_string(), value.clone()),
                ("authType".to_string(), "githubToken".to_string()),
            ]),
            CloudPlatform::Feijipan
            | CloudPlatform::Pikpak
            | CloudPlatform::Aliyun
            | CloudPlatform::Guangya
            | CloudPlatform::ILanzou
            | CloudPlatform::Wopan
            | CloudPlatform::Xunlei => WebTokens::fields(p, &value),
            CloudPlatform::Weiyun => WeiyunWebLogin::fields(&value),
            CloudPlatform::Tianyi => TianyiWebLogin::fields(&value),
            CloudPlatform::Pan123 => HashMap::from([
                ("primary".to_string(), value.clone()),
                ("accessToken".to_string(), value.clone()),
                ("authType".to_string(), "webToken".to_string()),
            ]),
            CloudPlatform::C139 => HashMap::from([
                ("primary".to_string(), value.clone()),
                (
                    "authorization".to_string(),
                    LoginCredentials::c139_authorization(&value),
                ),
                (
                    "userDomainId".to_string(),
                    LoginCredentials::c139_cookie(&value, "ud_id"),
                ),
            ]),
            CloudPlatform::Baidu => {
                let app_id = match existing {
                    Some(credential) => {
                        let field = credential.field("appId");
                        if field.is_empty() {
                            credential.secondary()
                        } else {
                            field
                        }
                    }
                    None => String::new(),
                };
                HashMap::from([
                    ("primary".to_string(), value.clone()),
                    ("appId".to_string(), app_id),
                ])
            }
            _ => HashMap::from([("primary".to_string(), value.clone())]),
        };
        fields.retain(|_, field| !field.is_empty());
        Ok(Credential::new(p.label(), fields))
    }

    pub fn hint(p: CloudPlatform) -> &'static str {
        match p {
            CloudPlatform::Webdav => "请在 WebDAV 连接页填写服务器目录地址、用户名和登录密码",
            CloudPlatform::Github => "请粘贴 GitHub 个人访问令牌；管理文件需要所选仓库的 Contents 读写权限",
            CloudPlatform::Pikpak => "请粘贴 PikPak 的登录令牌 JSON（access_token、refresh_token）；也可切换账号密码登录",
            CloudPlatform::Feijipan => "请粘贴小飞机网页登录的 appToken，或包含 appToken 和 uuid 的 JSON",
            CloudPlatform::Ctfile => "请粘贴城通网盘的 Session Token 或含 ctfile_session 的 Cookie；也可使用邮箱密码或网页登录",
            CloudPlatform::Pan115 => "请粘贴 115 登录后的完整 Cookie，需包含 UID、CID 和 SEID",
            CloudPlatform::Baidu => "Cookie 需包含非空的 BDUSS",
            CloudPlatform::Quark | CloudPlatform::Uc => "Cookie 需同时包含非空的 __pus 和 __puus",
            CloudPlatform::C139 => "请在移动云盘首页复制完整 Cookie，需包含云盘 authorization 或 auth_token 与账号信息",
            CloudPlatform::Pan123 => "请粘贴网页登录后的 authorToken",
            CloudPlatform::Tianyi => "请粘贴天翼官网登录后的完整 Cookie，需包含 COOKIE_LOGIN_USER 或 LOGIN_USER",
            CloudPlatform::Xunlei => "请在迅雷网页完成登录，或使用账号密码、短信登录",
            CloudPlatform::Aliyun => "请粘贴阿里云盘网页登录的 token JSON 或 refresh_token",
            CloudPlatform::Guangya => "请粘贴光鸭网页登录的 credentials JSON；仅填写 Access Token 时，过期后需重新登录",
            CloudPlatform::Lanzou => "请粘贴蓝奏官网登录后的 Cookie，需包含 ylogin 和 phpdisk_info",
            CloudPlatform::ILanzou => "请粘贴蓝奏云优享版的 appToken，或包含 appToken 和 uuid 的 JSON",
            CloudPlatform::Weiyun => "请粘贴微云登录后的完整 Cookie，支持 QQ 或微信登录",
            CloudPlatform::Wopan => "请粘贴联通云盘的 refresh_token，或包含 access_token、refresh_token 的 JSON",
        }
    }

    pub fn c139_account(cookie: &str) -> CloudAccount {
        let decode_b64 = |raw: &str| -> String {
            base64_normalize(raw)
                .and_then(|normalized| {
                    base64::engine::general_purpose::STANDARD
                        .decode(normalized.as_bytes())
                        .ok()
                })
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .unwrap_or_default()
        };
        let mut nickname = LoginCredentials::c139_cookie(cookie, "ORCHES-I-ACCOUNT-SIMPLIFY");
        if nickname.is_empty() {
            nickname = decode_b64(&LoginCredentials::c139_cookie(
                cookie,
                "ORCHES-I-ACCOUNT-ENCRYPT",
            ));
        }
        if nickname.is_empty() {
            nickname = LoginCredentials::c139_cookie(cookie, "Login_UserNumber");
        }
        if nickname.is_empty() {
            let authorization = LoginCredentials::c139_authorization(cookie);
            let stripped = authorization.replacen("Basic", "", 1);
            let decoded = decode_b64(stripped.trim());
            nickname = decoded.split(':').nth(1).unwrap_or("").to_string();
        }
        let nickname = if nickname.is_empty() {
            "139 用户".to_string()
        } else {
            nickname
        };
        CloudAccount::new(nickname, 0, 0)
    }
}

#[derive(Debug, Clone)]
pub struct LoginResult {
    pub credential: Credential,
    pub account: CloudAccount,
}

impl LoginResult {
    pub fn new(credential: Credential, account: CloudAccount) -> Self {
        Self { credential, account }
    }
}

pub type ValidateAccountFn = Arc<
    dyn Fn(CloudPlatform, Credential) -> Pin<Box<dyn Future<Output = AppResult<CloudAccount>> + Send>>
        + Send
        + Sync,
>;

pub type WebAuthenticateFn = Arc<
    dyn Fn(Credential) -> Pin<Box<dyn Future<Output = AppResult<LoginResult>> + Send>>
        + Send
        + Sync,
>;

struct RequestEntry {
    id: u64,
    cancel: tokio::sync::watch::Sender<bool>,
}

struct RequestGuard<'a> {
    service: &'a AccountLoginService,
    platform: CloudPlatform,
    request_id: u64,
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        let removed = {
            let mut requests = self.service.requests.lock().unwrap();
            if requests
                .get(&self.platform)
                .map(|entry| entry.id == self.request_id)
                .unwrap_or(false)
            {
                requests.remove(&self.platform);
                true
            } else {
                false
            }
        };
        if removed {
            self.service.busy.lock().unwrap().remove(&self.platform);
        }
    }
}

async fn wait_for_cancel(receiver: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *receiver.borrow() {
            return;
        }
        if receiver.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub struct AccountLoginService {
    store: Arc<dyn AuthCredentialStore>,
    validate: ValidateAccountFn,
    web_authenticators: HashMap<CloudPlatform, WebAuthenticateFn>,
    check_access: Option<Arc<dyn Fn(CloudPlatform) + Send + Sync>>,
    browser_ua: Option<Arc<dyn LoginBrowserIdentity>>,
    busy: Mutex<HashSet<CloudPlatform>>,
    revision: Mutex<HashMap<CloudPlatform, i64>>,
    requests: Mutex<HashMap<CloudPlatform, RequestEntry>>,
    next_request_id: AtomicU64,
}

impl AccountLoginService {
    pub fn new(store: Arc<dyn AuthCredentialStore>, validate: ValidateAccountFn) -> Self {
        Self {
            store,
            validate,
            web_authenticators: HashMap::new(),
            check_access: None,
            browser_ua: None,
            busy: Mutex::new(HashSet::new()),
            revision: Mutex::new(HashMap::new()),
            requests: Mutex::new(HashMap::new()),
            next_request_id: AtomicU64::new(0),
        }
    }

    pub fn with_web_authenticators(
        mut self,
        authenticators: HashMap<CloudPlatform, WebAuthenticateFn>,
    ) -> Self {
        self.web_authenticators = authenticators;
        self
    }

    pub fn with_check_access(
        mut self,
        check: Arc<dyn Fn(CloudPlatform) + Send + Sync>,
    ) -> Self {
        self.check_access = Some(check);
        self
    }

    pub fn with_browser_ua(mut self, browser_ua: Arc<dyn LoginBrowserIdentity>) -> Self {
        self.browser_ua = Some(browser_ua);
        self
    }

    pub fn invalidate(&self, p: CloudPlatform) {
        {
            let mut revision = self.revision.lock().unwrap();
            *revision.entry(p).or_insert(0) += 1;
        }
        let removed = self.requests.lock().unwrap().remove(&p);
        if let Some(entry) = removed {
            let _ = entry.cancel.send(true);
        }
        self.busy.lock().unwrap().remove(&p);
    }

    pub async fn remove(&self, p: CloudPlatform) -> AppResult<()> {
        self.invalidate(p);
        self.store.remove_credential(p).await
    }

    pub async fn submit_web(
        &self,
        p: CloudPlatform,
        raw: &str,
        app_id: Option<&str>,
        account_id: Option<&str>,
        browser_user_agent: Option<&str>,
        validation_timeout: Option<Duration>,
        remembered_login: &HashMap<String, String>,
    ) -> AppResult<LoginResult> {
        let web_authenticators = self.web_authenticators.clone();
        let validate = self.validate.clone();
        let remembered_login = remembered_login.clone();
        let raw = raw.to_string();
        let app_id = app_id.map(|value| value.to_string());
        self.submit(
            p,
            move |existing| {
                let remembered_login = remembered_login.clone();
                async move {
                    let mut candidate =
                        LoginCredentials::candidate(p, &raw, existing.as_ref())?;
                    if p == CloudPlatform::Aliyun
                        && remembered_login
                            .get("loginUsername")
                            .map(|value| !value.is_empty())
                            .unwrap_or(false)
                        && remembered_login
                            .get("loginPassword")
                            .map(|value| !value.is_empty())
                            .unwrap_or(false)
                    {
                        let mut updates = HashMap::new();
                        updates.insert(
                            "loginUsername".to_string(),
                            remembered_login
                                .get("loginUsername")
                                .cloned()
                                .unwrap_or_default(),
                        );
                        updates.insert(
                            "loginPassword".to_string(),
                            remembered_login
                                .get("loginPassword")
                                .cloned()
                                .unwrap_or_default(),
                        );
                        candidate = candidate.with_fields(updates);
                    }
                    if p == CloudPlatform::Baidu {
                        if let Some(app_id) = app_id.as_deref() {
                            let value = app_id.trim();
                            require(
                                value.is_empty() || regex_matches(r"^[0-9]+$", value),
                                "百度应用 ID 格式无效，可清空后使用默认值",
                            )?;
                            let mut updates = HashMap::new();
                            updates.insert("appId".to_string(), value.to_string());
                            candidate = candidate.with_fields(updates);
                        }
                    }
                    if let Some(authenticate) = web_authenticators.get(&p).cloned() {
                        return authenticate(candidate).await;
                    }
                    let account;
                    if p == CloudPlatform::C139 {
                        if candidate.field("authorization").is_empty() {
                            return Err(AppError::login_required(
                                "移动云盘登录尚未完成，请在网页进入网盘首页后重新保存",
                            ));
                        }
                        match validate(p, candidate.clone()).await {
                            Ok(value) => account = value,
                            Err(error) if error.is_login_required() => return Err(error),
                            Err(_) => {
                                account =
                                    LoginCredentials::c139_account(&candidate.primary())
                            }
                        }
                    } else if p == CloudPlatform::Pan123 {
                        account = validate(p, candidate.clone()).await?;
                    } else {
                        match validate(p, candidate.clone()).await {
                            Ok(value) => account = value,
                            Err(error) if error.is_login_required() => return Err(error),
                            Err(_) => {
                                account = CloudAccount::new(
                                    format!("{}用户", p.short_name()),
                                    0,
                                    0,
                                );
                            }
                        }
                    }
                    Ok(LoginResult::new(candidate, account))
                }
            },
            account_id,
            browser_user_agent,
            validation_timeout,
        )
        .await
    }

    pub async fn submit<F, Fut>(
        &self,
        p: CloudPlatform,
        authenticate: F,
        account_id: Option<&str>,
        browser_user_agent: Option<&str>,
        validation_timeout: Option<Duration>,
    ) -> AppResult<LoginResult>
    where
        F: FnOnce(Option<Credential>) -> Fut,
        Fut: Future<Output = AppResult<LoginResult>>,
    {
        // Without the Dart Vault multi-account transaction, accountId is only
        // honored by the state store itself; the generic store path ignores it.
        let _ = account_id;
        self.submit_inner(p, authenticate, browser_user_agent, validation_timeout)
            .await
    }

    async fn submit_inner<F, Fut>(
        &self,
        p: CloudPlatform,
        authenticate: F,
        _browser_user_agent: Option<&str>,
        validation_timeout: Option<Duration>,
    ) -> AppResult<LoginResult>
    where
        F: FnOnce(Option<Credential>) -> Fut,
        Fut: Future<Output = AppResult<LoginResult>>,
    {
        if let Some(check) = &self.check_access {
            check(p);
        }
        {
            let mut busy = self.busy.lock().unwrap();
            require(busy.insert(p), "正在提交登录信息，请稍候")?;
        }
        let revision = *self.revision.lock().unwrap().get(&p).unwrap_or(&0);
        let previous = self.store.credential(p);
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        self.requests.lock().unwrap().insert(
            p,
            RequestEntry {
                id: request_id,
                cancel: cancel_tx.clone(),
            },
        );
        let _guard = RequestGuard {
            service: self,
            platform: p,
            request_id,
        };

        let browser_ua = self.browser_ua.clone();
        let authenticate_future = authenticate(previous.clone());
        let check_tx = cancel_tx.clone();
        let operation = async move {
            let authenticate_bound = async {
                let result = authenticate_future.await?;
                if *check_tx.borrow() {
                    return Err(AppError::cancelled());
                }
                let credential = match browser_ua {
                    Some(update) => update.bind_credential(p, result.credential),
                    None => result.credential,
                };
                Ok(LoginResult::new(credential, result.account))
            };
            tokio::select! {
                result = authenticate_bound => result,
                _ = wait_for_cancel(&mut cancel_rx) => Err(AppError::cancelled()),
            }
        };

        let result = match validation_timeout {
            Some(timeout) => match tokio::time::timeout(timeout, operation).await {
                Ok(result) => result,
                Err(_) => {
                    let _ = cancel_tx.send(true);
                    return Err(AppError::new(
                        "登录验证超时，请检查网络后点击“检测登录”重试",
                    ));
                }
            },
            None => operation.await,
        };
        let result = result?;
        if let Some(check) = &self.check_access {
            check(p);
        }
        let current_revision = *self.revision.lock().unwrap().get(&p).unwrap_or(&0);
        require(current_revision == revision, "登录已取消或账号发生变化")?;

        let timestamp = now_millis();
        let previous_updated = previous.as_ref().map(|c| c.updated_at).unwrap_or(0);
        let updated_at = if timestamp > previous_updated {
            timestamp
        } else {
            previous
                .as_ref()
                .map(|c| c.updated_at + 1)
                .unwrap_or(timestamp + 1)
        };
        let mut fields = result.credential.fields.clone();
        fields.insert("nickname".to_string(), result.account.nickname.clone());
        let credential = Credential {
            label: result.credential.label.clone(),
            fields,
            updated_at,
        };

        let same_session: fn(Option<&Credential>, Option<&Credential>) -> bool = match p {
            CloudPlatform::Pikpak
            | CloudPlatform::Aliyun
            | CloudPlatform::Guangya
            | CloudPlatform::Feijipan
            | CloudPlatform::ILanzou
            | CloudPlatform::Weiyun
            | CloudPlatform::Wopan => LoginCredentials::same_web_token_session,
            CloudPlatform::Pan123 => LoginCredentials::same_pan123_session,
            CloudPlatform::Tianyi => LoginCredentials::same_tianyi_session,
            CloudPlatform::Xunlei => LoginCredentials::same_xunlei_session,
            CloudPlatform::Uc => LoginCredentials::same_uc_session,
            _ => LoginCredentials::same_cookie_session,
        };

        let mut committed = false;
        for _ in 0..2 {
            let current = self.store.credential(p);
            if !same_session(previous.as_ref(), current.as_ref()) {
                break;
            }
            let check_access = &self.check_access;
            let revision_value = &self.revision;
            let allowed = move || {
                if let Some(check) = check_access {
                    check(p);
                }
                *revision_value.lock().unwrap().get(&p).unwrap_or(&0) == revision
            };
            committed = self
                .store
                .replace_credential(p, current.as_ref(), credential.clone(), Some(&allowed))
                .await?;
            if committed {
                break;
            }
        }
        require(committed, "账号已发生变化，请重新登录")?;
        Ok(LoginResult::new(credential, result.account))
    }
}

#[derive(Debug, Clone)]
pub struct WebLoginTarget {
    pub platform: CloudPlatform,
    pub url: String,
    pub cookie_domains: Vec<String>,
    pub clear_cookie_domains: Vec<String>,
    pub storage_origins: Vec<String>,
    pub user_agent: String,
    pub desktop_mode: bool,
    pub local_storage_key: Option<String>,
}

impl WebLoginTarget {
    pub const DESKTOP: &'static str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ";
    pub const DESKTOP_USER_AGENT: &'static str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    pub const MOBILE_USER_AGENT: &'static str =
        "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";

    pub fn new(platform: CloudPlatform, url: &str, cookie_domains: &[&str]) -> Self {
        Self {
            platform,
            url: url.to_string(),
            cookie_domains: cookie_domains.iter().map(|item| item.to_string()).collect(),
            clear_cookie_domains: Vec::new(),
            storage_origins: Vec::new(),
            user_agent: Self::DESKTOP_USER_AGENT.to_string(),
            desktop_mode: true,
            local_storage_key: None,
        }
    }

    pub fn with_user_agent(mut self, user_agent: &str) -> Self {
        self.user_agent = user_agent.to_string();
        self
    }

    pub fn with_desktop_mode(mut self, desktop_mode: bool) -> Self {
        self.desktop_mode = desktop_mode;
        self
    }

    pub fn with_local_storage_key(mut self, key: &str) -> Self {
        self.local_storage_key = Some(key.to_string());
        self
    }

    pub fn with_clear_cookie_domains(mut self, domains: &[&str]) -> Self {
        self.clear_cookie_domains = domains.iter().map(|item| item.to_string()).collect();
        self
    }

    pub fn with_storage_origins(mut self, origins: &[&str]) -> Self {
        self.storage_origins = origins.iter().map(|item| item.to_string()).collect();
        self
    }

    pub fn targets() -> HashMap<CloudPlatform, WebLoginTarget> {
        let mut targets = HashMap::new();
        targets.insert(
            CloudPlatform::Ctfile,
            WebLoginTarget::new(
                CloudPlatform::Ctfile,
                "https://my.ctfile.com/login",
                &[
                    "https://my.ctfile.com",
                    "https://www.ctfile.com",
                    "https://rest.ctfile.com",
                    "https://api.ctfile.com",
                ],
            ),
        );
        targets.insert(
            CloudPlatform::Pan115,
            WebLoginTarget::new(
                CloudPlatform::Pan115,
                "https://115.com/?cid=0&offset=0&tab=&mode=wangpan",
                &["https://115.com", "https://webapi.115.com", "https://passport.115.com"],
            )
            .with_clear_cookie_domains(&[
                "https://passportapi.115.com",
                "https://qrcodeapi.115.com",
                "https://my.115.com",
            ]),
        );
        targets.insert(
            CloudPlatform::Xunlei,
            WebLoginTarget::new(
                CloudPlatform::Xunlei,
                XunleiWebLogin::LOGIN_URL,
                &[XunleiWebLogin::STORAGE_ORIGIN],
            )
            .with_local_storage_key(XunleiWebLogin::STORAGE_KEY)
            .with_storage_origins(&[XunleiWebLogin::STORAGE_ORIGIN])
            .with_clear_cookie_domains(&[
                XunleiWebLogin::ACCOUNT_ORIGIN,
                "https://xluser-ssl.xunlei.com",
            ]),
        );
        targets.insert(
            CloudPlatform::Lanzou,
            WebLoginTarget::new(
                CloudPlatform::Lanzou,
                "https://pc.woozooo.com/account.php?action=login",
                &[
                    "https://pc.woozooo.com",
                    "https://up.woozooo.com",
                    "https://woozooo.com",
                    "https://accounts.woozooo.com",
                ],
            ),
        );
        targets.insert(
            CloudPlatform::Baidu,
            WebLoginTarget::new(CloudPlatform::Baidu, "https://pan.baidu.com/", &["https://pan.baidu.com"])
                .with_user_agent(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                ),
        );
        targets.insert(
            CloudPlatform::Quark,
            WebLoginTarget::new(
                CloudPlatform::Quark,
                "https://pan.quark.cn/?fr=pc&platform=pc",
                &["https://pan.quark.cn"],
            )
            .with_user_agent(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 QuarkPC/6.0.8.649",
            ),
        );
        targets.insert(
            CloudPlatform::Uc,
            WebLoginTarget::new(CloudPlatform::Uc, "https://drive.uc.cn/", &["https://drive.uc.cn"])
                .with_user_agent(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                ),
        );
        targets.insert(
            CloudPlatform::C139,
            WebLoginTarget::new(
                CloudPlatform::C139,
                "https://yun.139.com/w/",
                &[
                    "https://yun.139.com/w/",
                    "https://yun.139.com/m/",
                    "https://yun.139.com",
                    "https://user-njs.yun.139.com/",
                    "https://personal-kd-njs.yun.139.com/",
                    "https://share-kd-njs.yun.139.com/",
                    "https://caiyun.139.com/",
                    "https://mail.10086.cn",
                ],
            ),
        );
        targets.insert(
            CloudPlatform::Pan123,
            WebLoginTarget::new(CloudPlatform::Pan123, "https://yun.123pan.cn/", &["https://yun.123pan.cn"])
                .with_user_agent(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36",
                )
                .with_local_storage_key("authorToken"),
        );
        targets.insert(
            CloudPlatform::Aliyun,
            WebLoginTarget::new(
                CloudPlatform::Aliyun,
                "https://www.alipan.com/drive",
                &["https://www.alipan.com", "https://auth.aliyundrive.com"],
            )
            .with_user_agent(Self::DESKTOP_USER_AGENT)
            .with_local_storage_key("token"),
        );
        targets.insert(
            CloudPlatform::Guangya,
            WebLoginTarget::new(
                CloudPlatform::Guangya,
                "https://www.guangyapan.com/#/oauth/login",
                &["https://www.guangyapan.com", "https://account.guangyapan.com"],
            )
            .with_user_agent(Self::DESKTOP_USER_AGENT)
            .with_local_storage_key("credentials_aMe-8VSlkrbQXpUR"),
        );
        targets.insert(
            CloudPlatform::Tianyi,
            WebLoginTarget::new(
                CloudPlatform::Tianyi,
                TianyiWebLogin::LOGIN_URL,
                &[
                    "https://cloud.189.cn/api/",
                    "https://cloud.189.cn/web/",
                    "https://cloud.189.cn/",
                    "https://m.cloud.189.cn/",
                    "https://h5.cloud.189.cn/",
                    "https://api.cloud.189.cn/",
                ],
            )
            .with_clear_cookie_domains(&["https://open.e.189.cn/"]),
        );
        targets.insert(
            CloudPlatform::ILanzou,
            WebLoginTarget::new(
                CloudPlatform::ILanzou,
                "https://www.ilanzou.com/#/login",
                &["https://www.ilanzou.com", "https://apis.ilanzou.com"],
            )
            .with_local_storage_key("disk-pc-vuex")
            .with_storage_origins(&["https://ilanzou.com"]),
        );
        targets.insert(
            CloudPlatform::Feijipan,
            WebLoginTarget::new(
                CloudPlatform::Feijipan,
                "https://www.feijipan.com/console/files/0",
                &[
                    "https://www.feijipan.com",
                    "https://api.feijipan.com",
                    "https://share.feijipan.com",
                ],
            )
            .with_local_storage_key("vuex")
            .with_storage_origins(&["https://feijipan.com", "https://share.feijipan.com"]),
        );
        targets.insert(
            CloudPlatform::Pikpak,
            WebLoginTarget::new(
                CloudPlatform::Pikpak,
                "https://mypikpak.com/drive/all",
                &[
                    "https://mypikpak.com",
                    "https://user.mypikpak.com",
                    "https://api-drive.mypikpak.com",
                ],
            )
            .with_local_storage_key(PikPakWebLogin::STORAGE_KEY)
            .with_storage_origins(&["https://www.mypikpak.com"]),
        );
        targets.insert(
            CloudPlatform::Weiyun,
            WebLoginTarget::new(
                CloudPlatform::Weiyun,
                "https://www.weiyun.com/disk",
                &[
                    "https://www.weiyun.com/disk",
                    "https://www.weiyun.com/webapp/",
                    "https://www.weiyun.com/qq_connect",
                    "https://www.weiyun.com/web/callback/common_qq_login_ok.html",
                    "https://www.weiyun.com/",
                    "https://user.weiyun.com/login/verify_code",
                    "https://user.weiyun.com/newcgi/",
                    "https://user.weiyun.com/",
                ],
            )
            .with_clear_cookie_domains(&[
                "https://ssl.ptlogin2.weiyun.com",
                "https://open.weixin.qq.com",
            ]),
        );
        targets.insert(
            CloudPlatform::Wopan,
            WebLoginTarget::new(
                CloudPlatform::Wopan,
                "https://panservice.mail.wo.cn/h5/wocloud_ai/login",
                &["https://panservice.mail.wo.cn", "https://pan.wo.cn"],
            )
            .with_local_storage_key("token")
            .with_storage_origins(&["https://pan.wo.cn"]),
        );
        targets
    }

    pub fn read_storage_script(&self) -> String {
        if self.platform == CloudPlatform::Pikpak {
            return PikPakWebLogin::read_script().to_string();
        }
        if self.platform == CloudPlatform::Xunlei {
            return XunleiWebLogin::read_script().to_string();
        }
        let key = serde_json::to_string(&self.local_storage_key).unwrap_or_else(|_| "null".into());
        if self.platform == CloudPlatform::ILanzou || self.platform == CloudPlatform::Feijipan {
            return ILANZOU_READ_SCRIPT.to_string();
        }
        if self.platform == CloudPlatform::Wopan {
            return WOPAN_READ_SCRIPT.to_string();
        }
        if self.platform != CloudPlatform::Guangya {
            return format!("window.localStorage.getItem({key})");
        }
        render_template(GUANGYA_READ_SCRIPT_TEMPLATE, &[("__KEY__", key.as_str())])
    }

    pub fn clear_storage_script(&self) -> String {
        if self.platform == CloudPlatform::Pikpak {
            return PikPakWebLogin::clear_script().to_string();
        }
        if self.platform == CloudPlatform::Xunlei {
            return XunleiWebLogin::clear_script().to_string();
        }
        let key = serde_json::to_string(&self.local_storage_key).unwrap_or_else(|_| "null".into());
        if self.platform == CloudPlatform::ILanzou || self.platform == CloudPlatform::Feijipan {
            return "localStorage.removeItem('disk-pc-vuex');localStorage.removeItem('vuex');localStorage.removeItem('disk-vuex');".to_string();
        }
        if self.platform == CloudPlatform::Wopan {
            return WOPAN_CLEAR_SCRIPT.to_string();
        }
        if self.platform != CloudPlatform::Guangya {
            return format!("window.localStorage.removeItem({key})");
        }
        render_template(GUANGYA_CLEAR_SCRIPT_TEMPLATE, &[("__KEY__", key.as_str())])
    }

    pub fn storage_origin_rules(&self) -> Vec<String> {
        let mut rules: Vec<String> = Vec::new();
        if let Ok(uri) = url::Url::parse(&self.url) {
            let origin = url_origin(&uri);
            if !rules.contains(&origin) {
                rules.push(origin);
            }
        }
        for origin in &self.storage_origins {
            if !rules.contains(origin) {
                rules.push(origin.clone());
            }
        }
        rules
    }

    pub fn prepare_storage_script(&self, session: &str) -> String {
        let rules = serde_json::to_string(&self.storage_origin_rules()).unwrap_or_else(|_| "[]".into());
        let marker = json_string(&format!("__asterlink_login_{}", self.platform.key()));
        let session = json_string(session);
        let clear = self.clear_storage_script();
        render_template(
            PREPARE_STORAGE_SCRIPT_TEMPLATE,
            &[
                ("__JSON_ORIGIN_RULES__", rules.as_str()),
                ("__JSON_MARKER__", marker.as_str()),
                ("__JSON_SESSION__", session.as_str()),
                ("__CLEAR_STORAGE_SCRIPT__", clear.as_str()),
            ],
        )
    }

    pub fn can_prepare_local_storage(&self, value: Option<&str>) -> bool {
        let Some(value) = value else {
            return false;
        };
        let Ok(uri) = url::Url::parse(value) else {
            return false;
        };
        uri.scheme() == "https"
            && self.storage_origin_rules().contains(&url_origin(&uri))
            && uri.username().is_empty()
            && uri.password().is_none()
            && uri.port_or_known_default() == Some(443)
    }

    pub fn can_read_local_storage(&self, value: Option<&str>) -> bool {
        if !self.can_prepare_local_storage(value) {
            return false;
        }
        if self.platform != CloudPlatform::Xunlei {
            return true;
        }
        let Some(value) = value else {
            return false;
        };
        url::Url::parse(value)
            .map(|uri| url_origin(&uri) == XunleiWebLogin::STORAGE_ORIGIN)
            .unwrap_or(false)
    }

    pub fn cookie_urls(&self, page: Option<&str>) -> Vec<String> {
        if self.platform == CloudPlatform::Tianyi {
            return TianyiWebLogin::COOKIE_URLS
                .iter()
                .map(|item| item.to_string())
                .collect();
        }
        let parsed_page = page.and_then(|value| url::Url::parse(value).ok());
        let mut urls: Vec<String> = Vec::new();
        let push = |url: String, urls: &mut Vec<String>| {
            if !urls.contains(&url) {
                urls.push(url);
            }
        };
        if self.platform == CloudPlatform::Lanzou {
            for url in [
                "https://pc.woozooo.com/mydisk.php",
                "https://pc.woozooo.com/doupload.php",
                "https://up.woozooo.com/mydisk.php",
            ] {
                push(url.to_string(), &mut urls);
            }
        }
        if self.platform == CloudPlatform::Ctfile {
            push(
                "https://api.ctfile.com/v4/user/auth/exchange-token".to_string(),
                &mut urls,
            );
        }
        if self.platform == CloudPlatform::Weiyun {
            push(
                "https://www.weiyun.com/webapp/json/weiyunQdiskClient/DiskUserInfoGet".to_string(),
                &mut urls,
            );
        }
        if let Some(uri) = &parsed_page {
            let matches_domain = self.cookie_domains.iter().any(|domain| {
                url::Url::parse(domain)
                    .ok()
                    .and_then(|parsed| parsed.host_str().map(|host| Some(host) == uri.host_str()))
                    .unwrap_or(false)
            });
            if uri.scheme() == "https"
                && uri.port_or_known_default() == Some(443)
                && uri.username().is_empty()
                && uri.password().is_none()
                && matches_domain
            {
                let host = uri.host_str().unwrap_or("");
                let port = uri
                    .port()
                    .map(|port| format!(":{port}"))
                    .unwrap_or_default();
                push(
                    format!("{}://{}{}{}", uri.scheme(), host, port, uri.path()),
                    &mut urls,
                );
            }
        }
        for domain in &self.cookie_domains {
            push(domain.clone(), &mut urls);
        }
        urls
    }
}

#[derive(Debug, Clone, Default)]
pub struct LoginPollingPolicy {
    last: Option<i64>,
    failed_at: Option<i64>,
    failed_value: Option<String>,
}

impl LoginPollingPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn can_attempt(&self, value: &str, monotonic_ms: i64) -> bool {
        let interval_ok = self
            .last
            .map(|last| monotonic_ms - last >= 5000)
            .unwrap_or(true);
        let retry_ok = match (&self.failed_value, self.failed_at) {
            (Some(failed), Some(failed_at)) => {
                failed.as_str() != value || monotonic_ms - failed_at >= 10000
            }
            _ => true,
        };
        interval_ok && retry_ok
    }

    pub fn started(&mut self, now: i64) {
        self.last = Some(now);
    }

    pub fn failed(&mut self, value: &str, now: i64) {
        self.failed_value = Some(value.to_string());
        self.failed_at = Some(now);
    }
}

pub const ILANZOU_READ_SCRIPT: &str = r####"(() => {
        let common = {};
        for (const key of ['disk-pc-vuex', 'vuex', 'disk-vuex']) {
          try {
            const stored = JSON.parse(localStorage.getItem(key) || '{}').common || {};
            if (stored.appToken) { common = stored; break; }
            if (stored.uuid) common = stored;
          } catch (_) {}
        }
        try {
          const raw = document.cookie.split(';').map(s => s.trim()).find(s => s.startsWith('appToken='));
          const appToken = common.appToken || (raw && decodeURIComponent(raw.slice(9))) || '';
          return appToken || common.uuid ? JSON.stringify({appToken, uuid: common.uuid || ''}) : '';
        } catch (_) { return common.appToken || common.uuid ? JSON.stringify({appToken: common.appToken || '', uuid: common.uuid || ''}) : ''; }
      })()"####;

pub const WOPAN_READ_SCRIPT: &str = r####"(() => {
        for (const name of ['sessionStorage', 'localStorage']) {
          try {
            const store = window[name];
            const read = key => {
              const raw = store.getItem(key) || '';
              try { return JSON.parse(raw); } catch (_) { return raw; }
            };
            const token = read('token');
            const object = token && typeof token === 'object' ? (token.data || token) : {};
            const access_token = object.access_token || object.accessToken ||
              read('access_token') || read('accessToken') || (typeof token === 'string' ? token : '');
            const refresh_token = object.refresh_token || object.refreshToken ||
              read('refreshToken') || read('refresh_token');
            if (typeof refresh_token === 'string' && refresh_token) {
              return JSON.stringify({access_token, refresh_token});
            }
          } catch (_) {}
        }
        return '';
      })()"####;

pub const GUANGYA_READ_SCRIPT_TEMPLATE: &str = r####"(() => {
      const prefix = __KEY__;
      const sub = localStorage.getItem('current_sub');
      const raw = (sub && localStorage.getItem(prefix + '@' + sub)) || localStorage.getItem(prefix);
      if (!raw) return '';
      try {
        const data = JSON.parse(raw);
        data.device_id = localStorage.getItem('swangpan_web_device_id') || data.device_id;
        const sign = localStorage.getItem('deviceid');
        if (sign) data.device_sign = sign.replace(/['"]/g, '');
        return JSON.stringify(data);
      } catch (_) { return ''; }
    })()"####;

pub const WOPAN_CLEAR_SCRIPT: &str = r####"(() => {
        for (const name of ['sessionStorage', 'localStorage']) {
          try {
            const store = window[name];
            for (const key of ['token', 'refreshToken', 'accessToken', 'access_token', 'refresh_token']) store.removeItem(key);
          } catch (_) {}
        }
      })()"####;

pub const GUANGYA_CLEAR_SCRIPT_TEMPLATE: &str = r####"(() => {
      const prefix = __KEY__;
      for (const key of Object.keys(localStorage)) {
        if (key === prefix || key.startsWith(prefix + '@') || key === 'current_sub') localStorage.removeItem(key);
      }
    })()"####;

pub const PREPARE_STORAGE_SCRIPT_TEMPLATE: &str = r####"(() => {
    if (window.top !== window || !__JSON_ORIGIN_RULES__.includes(location.origin)) return 'untrusted';
    const marker = __JSON_MARKER__;
    const session = __JSON_SESSION__;
    try {
      if (sessionStorage.getItem(marker) === session) return 'ready';
      __CLEAR_STORAGE_SCRIPT__;
      sessionStorage.setItem(marker, session);
      return 'cleared';
    } catch (_) { return 'unavailable'; }
  })()"####;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;

    use super::{
        AccountLoginService, AuthCredentialStore, LoginCredentials, LoginPollingPolicy,
        LoginResult, WebLoginTarget,
    };
    use crate::error::{AppError, AppResult};
    use crate::models::{CloudAccount, CloudPlatform, Credential};

    struct MemoryStore {
        credential: Mutex<Option<Credential>>,
    }

    impl MemoryStore {
        fn new() -> Self {
            Self {
                credential: Mutex::new(None),
            }
        }
    }

    #[async_trait]
    impl AuthCredentialStore for MemoryStore {
        fn credential(&self, _platform: CloudPlatform) -> Option<Credential> {
            self.credential.lock().unwrap().clone()
        }

        async fn put_credential(
            &self,
            _platform: CloudPlatform,
            credential: Credential,
        ) -> AppResult<()> {
            *self.credential.lock().unwrap() = Some(credential);
            Ok(())
        }
    }

    fn validating(
        account_name: &'static str,
    ) -> Arc<
        dyn Fn(
                CloudPlatform,
                Credential,
            ) -> Pin<Box<dyn Future<Output = AppResult<CloudAccount>> + Send>>
            + Send
            + Sync,
    > {
        Arc::new(move |_platform, _credential| {
            Box::pin(async move { Ok(CloudAccount::new(account_name, 0, 0)) })
        })
    }

    #[test]
    fn c139_cookie_authorization_and_account() {
        let account = "13800138000";
        let encrypted = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            account.as_bytes(),
        );
        let cookie = format!(
            "auth_token=secret; ORCHES-I-ACCOUNT-ENCRYPT={}; ORCHES-I-ACCOUNT-SIMPLIFY=%E6%B5%8B%E8%AF%95",
            encrypted
        );
        let authorization = LoginCredentials::c139_authorization(&cookie);
        let expected_payload = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("pc:{account}:secret").as_bytes(),
        );
        assert_eq!(authorization, format!("Basic {expected_payload}"));
        assert!(LoginCredentials::c139_web_ready(&format!(
            "{cookie}; ud_id=42"
        )));
        assert_eq!(LoginCredentials::c139_account(&cookie).nickname, "测试");
    }

    #[test]
    fn validates_and_normalizes_saved_credentials() {
        assert!(LoginCredentials::plausible(
            CloudPlatform::Baidu,
            "BDUSS=abc; STOKEN=def"
        ));
        assert!(!LoginCredentials::plausible(CloudPlatform::Baidu, "STOKEN=def"));
        let normalized = LoginCredentials::normalize(
            CloudPlatform::Baidu,
            "  Cookie: BDUSS=abc  ",
        )
        .unwrap();
        assert_eq!(normalized, "BDUSS=abc");
        let candidate =
            LoginCredentials::candidate(CloudPlatform::Baidu, "BDUSS=abc", None).unwrap();
        assert_eq!(candidate.primary(), "BDUSS=abc");
        assert!(candidate.field("appId").is_empty());
        let error =
            LoginCredentials::normalize(CloudPlatform::Baidu, "STOKEN=def").unwrap_err();
        assert_eq!(error.message, "Cookie 需包含非空的 BDUSS");
        let cookie = LoginCredentials::merge_cookies(&[
            "a=1; b=2".to_string(),
            "b=3; c=4".to_string(),
        ]);
        assert_eq!(cookie, "a=1; b=2; c=4");
        assert_eq!(
            LoginCredentials::saved_cookie(CloudPlatform::Baidu, Some(&candidate)).unwrap(),
            "BDUSS=abc"
        );
        assert!(LoginCredentials::stored(
            CloudPlatform::Baidu,
            Some(&candidate)
        ));
    }

    #[test]
    fn web_login_targets_cover_all_platforms_and_scripts() {
        let targets = WebLoginTarget::targets();
        assert_eq!(targets.len(), 17);
        let guangya = targets.get(&CloudPlatform::Guangya).unwrap();
        assert!(guangya
            .read_storage_script()
            .contains("const prefix = \"credentials_aMe-8VSlkrbQXpUR\";"));
        assert!(guangya
            .clear_storage_script()
            .contains("const prefix = \"credentials_aMe-8VSlkrbQXpUR\";"));
        assert!(guangya.can_prepare_local_storage(Some(
            "https://www.guangyapan.com/drive"
        )));
        assert!(!guangya.can_prepare_local_storage(Some(
            "https://evil.example.com/drive"
        )));
        let prepared = guangya.prepare_storage_script("session-1");
        assert!(prepared.contains("[\"https://www.guangyapan.com\"]"));
        assert!(prepared.contains("\"__asterlink_login_Guangya\""));
        assert!(prepared.contains("\"session-1\""));
        assert!(!prepared.contains("__CLEAR_STORAGE_SCRIPT__"));
        let xunlei = targets.get(&CloudPlatform::Xunlei).unwrap();
        assert!(xunlei
            .read_storage_script()
            .contains("credentials_Xqp0kJBXWhwaTpB6"));
        assert_eq!(
            xunlei.cookie_urls(Some("https://pan.xunlei.com/drive")),
            vec![
                "https://pan.xunlei.com/drive".to_string(),
                "https://pan.xunlei.com".to_string()
            ]
        );
    }

    #[test]
    fn polling_policy_throttles_attempts() {
        let mut policy = LoginPollingPolicy::new();
        assert!(policy.can_attempt("a", 0));
        policy.started(1000);
        assert!(!policy.can_attempt("a", 5999));
        assert!(policy.can_attempt("a", 6000));
        policy.failed("a", 7000);
        assert!(!policy.can_attempt("a", 16999));
        assert!(policy.can_attempt("a", 17000));
        assert!(policy.can_attempt("b", 8000));
    }

    #[tokio::test]
    async fn submit_web_saves_credential_and_nickname() {
        let store = Arc::new(MemoryStore::new());
        let service = AccountLoginService::new(store.clone(), validating("测试用户"));
        let result = service
            .submit_web(
                CloudPlatform::Baidu,
                "BDUSS=abc",
                Some("12345"),
                None,
                None,
                None,
                &HashMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(result.account.nickname, "测试用户");
        assert_eq!(result.credential.field("appId"), "12345");
        assert_eq!(result.credential.field("nickname"), "测试用户");
        let saved = store.credential(CloudPlatform::Baidu).unwrap();
        assert_eq!(saved.field("nickname"), "测试用户");
        assert_eq!(saved.primary(), "BDUSS=abc");

        let error = service
            .submit_web(
                CloudPlatform::Baidu,
                "BDUSS=abc",
                Some("abc"),
                None,
                None,
                None,
                &HashMap::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.message,
            "百度应用 ID 格式无效，可清空后使用默认值"
        );
    }

    #[tokio::test]
    async fn submit_web_times_out_and_releases_busy_state() {
        let store = Arc::new(MemoryStore::new());
        let hanging: Arc<
            dyn Fn(
                    CloudPlatform,
                    Credential,
                ) -> Pin<Box<dyn Future<Output = AppResult<CloudAccount>> + Send>>
                + Send
                + Sync,
        > = Arc::new(|_platform, _credential| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(CloudAccount::new("late", 0, 0))
            })
        });
        let service = AccountLoginService::new(store.clone(), hanging);
        let error = service
            .submit_web(
                CloudPlatform::Baidu,
                "BDUSS=abc",
                None,
                None,
                None,
                Some(Duration::from_millis(20)),
                &HashMap::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.message,
            "登录验证超时，请检查网络后点击“检测登录”重试"
        );
        assert!(store.credential(CloudPlatform::Baidu).is_none());

        // A subsequent submission must not be blocked by the timed-out one.
        let service = AccountLoginService::new(store.clone(), validating("ok"));
        let result = service
            .submit_web(
                CloudPlatform::Baidu,
                "BDUSS=abc",
                None,
                None,
                None,
                Some(Duration::from_secs(1)),
                &HashMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(result.credential.field("nickname"), "ok");
    }

    #[tokio::test]
    async fn web_authenticator_bypasses_validation() {
        let store = Arc::new(MemoryStore::new());
        let authenticator: super::WebAuthenticateFn = Arc::new(|credential| {
            Box::pin(async move {
                Ok(LoginResult::new(
                    credential,
                    CloudAccount::new("custom", 0, 0),
                ))
            })
        });
        let mut authenticators = HashMap::new();
        authenticators.insert(CloudPlatform::Baidu, authenticator);
        let service = AccountLoginService::new(store.clone(), validating("unused"))
            .with_web_authenticators(authenticators);
        let result = service
            .submit_web(
                CloudPlatform::Baidu,
                "BDUSS=abc",
                None,
                None,
                None,
                None,
                &HashMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(result.account.nickname, "custom");
    }
}
