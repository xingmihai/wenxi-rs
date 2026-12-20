//! Port of `lib/data/providers/baidu_public_password.dart`.
//!
//! A device-wide daily cache shared by startup prefetch and share downloads.
//! The UC-share lookup needs the UC connector (not yet ported); callers can
//! inject `fetch` or rely on the Gitee backup source.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Datelike, Duration, Utc};
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::CredentialStore;
use wenxi_http::JsonHttp;

pub const SOURCE_URL: &str = crate::public_command::PAGE_URL;
pub const LEGACY_SOURCE_COMMAND: &str = "執心急如焚核桃仁生效";
pub const BACKUP_URL: &str = "https://gitee.com/dzys/cs/raw/master/ls.json";
pub const CACHE_KEY: &str = "publicParser.mfDg22.password.v1";
pub const PREFIX_BYTES: usize = 4096;
const RETRY_DELAY_MINUTES: i64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaiduPublicPasswordSource {
    Uc,
    Gitee,
}

impl BaiduPublicPasswordSource {
    pub fn name(self) -> &'static str {
        match self {
            Self::Uc => "uc",
            Self::Gitee => "gitee",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaiduPublicPassword {
    pub value: String,
    pub fetched_at: DateTime<Utc>,
    pub source: BaiduPublicPasswordSource,
}

impl BaiduPublicPassword {
    pub fn new(
        value: impl Into<String>,
        fetched_at: DateTime<Utc>,
        source: BaiduPublicPasswordSource,
    ) -> Self {
        Self {
            value: value.into(),
            fetched_at,
            source,
        }
    }
}

/// Dart `Future<String> Function()` override for the UC-share password source.
pub type PublicPasswordFetch = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = AppResult<String>> + Send>> + Send + Sync,
>;

fn unavailable() -> AppError {
    AppError::new("公益解析密码暂时无法自动更新，请稍后重试或切换为“账号下载”")
}

fn han_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[\u{3400}-\u{4dbf}\u{4e00}-\u{9fff}\u{f900}-\u{faff}\u{20000}-\u{2fa1f}\u{30000}-\u{323af}]")
            .unwrap()
    })
}

fn invalid_first_line_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\x00-\x08\x0b\x0c\x0e-\x1f\u{FFFD}<>]").unwrap())
}

fn first_line(prefix: &str) -> &str {
    let bytes = prefix.as_bytes();
    let mut end = prefix.len();
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            end = if i > 0 && bytes[i - 1] == b'\r' { i - 1 } else { i };
            break;
        }
        if bytes[i] == b'\r' {
            end = i;
            break;
        }
    }
    &prefix[..end]
}

fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

struct PasswordState {
    cached: Option<BaiduPublicPassword>,
    loaded: bool,
    rejected: bool,
    legacy_cache: bool,
    retry_at: Option<DateTime<Utc>>,
    rejected_values: Vec<(String, DateTime<Utc>)>,
}

impl Default for PasswordState {
    fn default() -> Self {
        Self {
            cached: None,
            loaded: false,
            rejected: false,
            legacy_cache: false,
            retry_at: None,
            rejected_values: Vec::new(),
        }
    }
}

pub struct BaiduPublicPasswords {
    http: JsonHttp,
    store: Option<Arc<dyn CredentialStore>>,
    clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    fetch: Option<PublicPasswordFetch>,
    fetch_backup: Option<PublicPasswordFetch>,
    storage_key: String,
    allow_backup: bool,
    allow_previous: bool,
    state: Mutex<PasswordState>,
    gate: tokio::sync::Mutex<()>,
    closed: AtomicBool,
}

impl BaiduPublicPasswords {
    pub fn new(http: JsonHttp, store: Option<Arc<dyn CredentialStore>>) -> Self {
        Self {
            http,
            store,
            clock: Arc::new(Utc::now),
            fetch: None,
            fetch_backup: None,
            storage_key: CACHE_KEY.to_string(),
            allow_backup: true,
            allow_previous: true,
            state: Mutex::new(PasswordState::default()),
            gate: tokio::sync::Mutex::new(()),
            closed: AtomicBool::new(false),
        }
    }

    pub fn with_fetch(mut self, fetch: PublicPasswordFetch) -> Self {
        self.fetch = Some(fetch);
        self
    }

    pub fn with_fetch_backup(mut self, fetch: PublicPasswordFetch) -> Self {
        self.fetch_backup = Some(fetch);
        self
    }

    pub fn with_storage_key(mut self, key: impl Into<String>) -> Self {
        self.storage_key = key.into();
        self
    }

    pub fn with_allow_backup(mut self, value: bool) -> Self {
        self.allow_backup = value;
        self
    }

    pub fn with_allow_previous(mut self, value: bool) -> Self {
        self.allow_previous = value;
        self
    }

    pub fn with_clock(
        mut self,
        clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    ) -> Self {
        self.clock = clock;
        self
    }

    /// The currently cached password (after loading any persisted cache).
    pub fn current(&self) -> Option<BaiduPublicPassword> {
        let mut state = self.state.lock().unwrap();
        self.load(&mut state);
        state.cached.clone()
    }

    pub fn source_url() -> &'static str {
        SOURCE_URL
    }

    pub fn backup_url() -> &'static str {
        BACKUP_URL
    }

    pub fn cache_key() -> &'static str {
        CACHE_KEY
    }

    pub fn prefix_bytes() -> usize {
        PREFIX_BYTES
    }

    /// `_valid`: every character is a CJK ideograph and the value is bounded.
    pub fn valid(value: &str) -> bool {
        !value.is_empty()
            && utf16_len(value) <= PREFIX_BYTES
            && han_re()
                .find_iter(value)
                .map(|m| m.as_str())
                .collect::<String>()
                == value
    }

    /// `extract`: only Han characters from the first line are the password.
    pub fn extract(prefix: &str) -> AppResult<String> {
        let first = first_line(prefix).trim_start_matches('\u{FEFF}');
        require(
            !first.is_empty()
                && utf16_len(first) <= PREFIX_BYTES
                && !invalid_first_line_re().is_match(first),
            "公益解析密码文件的第一行格式异常",
        )?;
        let value = han_re()
            .find_iter(first)
            .map(|m| m.as_str())
            .collect::<String>();
        require(Self::valid(&value), "公益解析密码文件的第一行没有有效中文密码")?;
        Ok(value)
    }

    /// `extractBackup`: JSON wrapper or plain text.
    pub fn extract_backup(text: &str) -> AppResult<String> {
        let content = text.trim_start_matches('\u{FEFF}').trim();
        if content.starts_with('{') || content.starts_with('"') || content.starts_with('[') {
            let parsed: Value = serde_json::from_str(content)
                .map_err(|_| AppError::new("远程备用密码格式异常"))?;
            if let Value::String(value) = &parsed {
                return Self::extract(value);
            }
            let root = as_json(&parsed);
            let data = root.obj("data");
            let mut found: Option<&Value> = None;
            for key in ["password", "parse_password", "密码"] {
                if let Some(value) = root.get(key).filter(|v| !v.is_null()) {
                    found = Some(value);
                    break;
                }
            }
            if found.is_none() {
                for key in ["password", "parse_password"] {
                    if let Some(value) = data.get(key).filter(|v| !v.is_null()) {
                        found = Some(value);
                        break;
                    }
                }
            }
            let Some(Value::String(value)) = found else {
                return Err(AppError::new("远程备用密码格式异常"));
            };
            return Self::extract(value);
        }
        // Plain text is supported even when the repository file ends in .json.
        Self::extract(text)
    }

    fn day(time: DateTime<Utc>) -> i64 {
        let beijing = time + Duration::hours(8);
        i64::from(beijing.year()) * 10000
            + i64::from(beijing.month()) * 100
            + i64::from(beijing.day())
    }

    fn load(&self, state: &mut PasswordState) {
        if state.loaded {
            return;
        }
        state.loaded = true;
        let Some(saved) = self.store.as_ref().and_then(|store| store.secret(&self.storage_key))
        else {
            return;
        };
        if saved.len() > PREFIX_BYTES + 1024 {
            return;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(&saved) else {
            return;
        };
        let data: Json = as_json(&parsed);
        let legacy = data.integer("schema") == 1 && data.str("source") == LEGACY_SOURCE_COMMAND;
        let modern = data.integer("schema") == 2 && data.str("source") == SOURCE_URL;
        let value = data.str("value");
        if !(legacy || modern) || !Self::valid(&value) || data.integer("fetchedAt") <= 0 {
            return;
        }
        let fetched_at = DateTime::<Utc>::from_timestamp_millis(data.integer("fetchedAt"))
            .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).unwrap());
        let source = if data.str("provider") == "gitee" {
            BaiduPublicPasswordSource::Gitee
        } else {
            BaiduPublicPasswordSource::Uc
        };
        state.cached = Some(BaiduPublicPassword::new(value.clone(), fetched_at, source));
        state.legacy_cache = legacy;
        state.rejected = data.boolean("rejected");
        if state.rejected {
            state
                .rejected_values
                .push((value, (self.clock)() + Duration::minutes(RETRY_DELAY_MINUTES)));
        }
    }

    fn fresh(&self, state: &PasswordState, now: DateTime<Utc>) -> Option<BaiduPublicPassword> {
        let cached = state.cached.as_ref()?;
        if state.rejected
            || state.legacy_cache
            || now < cached.fetched_at
            || Self::day(now) != Self::day(cached.fetched_at)
        {
            return None;
        }
        Some(cached.clone())
    }

    fn retry_block(
        &self,
        state: &PasswordState,
        now: DateTime<Utc>,
    ) -> Option<AppResult<BaiduPublicPassword>> {
        let retry_at = state.retry_at?;
        let delay = Duration::minutes(RETRY_DELAY_MINUTES);
        if !(now < retry_at && retry_at - now <= delay) {
            return None;
        }
        if self.allow_previous {
            if let Some(cached) = state.cached.as_ref().filter(|_| !state.rejected) {
                return Some(Ok(cached.clone()));
            }
        }
        Some(Err(unavailable()))
    }

    pub async fn get(&self, backup_only: bool) -> AppResult<BaiduPublicPassword> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(unavailable());
        }
        let now = (self.clock)();
        {
            let mut state = self.state.lock().unwrap();
            self.load(&mut state);
            if let Some(fresh) = self.fresh(&state, now) {
                return Ok(fresh);
            }
            if let Some(blocked) = self.retry_block(&state, now) {
                return blocked;
            }
        }

        let _guard = self.gate.lock().await;
        if self.closed.load(Ordering::SeqCst) {
            return Err(unavailable());
        }
        let now = (self.clock)();
        {
            let mut state = self.state.lock().unwrap();
            self.load(&mut state);
            if let Some(fresh) = self.fresh(&state, now) {
                return Ok(fresh);
            }
            if let Some(blocked) = self.retry_block(&state, now) {
                return blocked;
            }
        }

        match self.lookup(backup_only).await {
            Ok(fresh) => {
                {
                    let mut state = self.state.lock().unwrap();
                    state.cached = Some(fresh.clone());
                    state.legacy_cache = false;
                    state.rejected = false;
                    state.retry_at = None;
                }
                self.persist().await;
                Ok(fresh)
            }
            Err(_) => {
                if self.closed.load(Ordering::SeqCst) {
                    return Err(unavailable());
                }
                let fallback = {
                    let mut state = self.state.lock().unwrap();
                    state.retry_at = Some(now + Duration::minutes(RETRY_DELAY_MINUTES));
                    if self.allow_previous {
                        state.cached.clone().filter(|_| !state.rejected)
                    } else {
                        None
                    }
                };
                match fallback {
                    Some(value) => Ok(value),
                    None => Err(unavailable()),
                }
            }
        }
    }

    /// Background failures must never prevent opening the app or show a dialog.
    pub async fn prefetch(&self) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let _ = self.get(false).await;
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _guard = self.gate.lock().await;
    }

    pub async fn reject(
        &self,
        used: &BaiduPublicPassword,
        defer_retry: bool,
    ) {
        let now = (self.clock)();
        {
            let mut state = self.state.lock().unwrap();
            let Some(cached) = state.cached.as_ref() else {
                return;
            };
            if cached.value != used.value || cached.fetched_at != used.fetched_at {
                return;
            }
            state.rejected = true;
            state.rejected_values.push((
                used.value.clone(),
                now + Duration::minutes(RETRY_DELAY_MINUTES),
            ));
            while state.rejected_values.len() > 8 {
                state.rejected_values.remove(0);
            }
            if defer_retry {
                state.retry_at = Some(now + Duration::minutes(RETRY_DELAY_MINUTES));
            }
        }
        self.persist().await;
    }

    pub async fn refresh_rejected(
        &self,
        used: &BaiduPublicPassword,
        backup_only: bool,
    ) -> AppResult<BaiduPublicPassword> {
        self.reject(used, false).await;
        self.get(backup_only).await
    }

    async fn persist(&self) {
        let (Some(store), false) = (&self.store, self.closed.load(Ordering::SeqCst)) else {
            return;
        };
        let cached = { self.state.lock().unwrap().cached.clone() };
        let Some(cached) = cached else { return };
        let legacy = self.state.lock().unwrap().legacy_cache;
        let rejected = self.state.lock().unwrap().rejected;
        let payload = json!({
            "schema": if legacy { 1 } else { 2 },
            "source": if legacy { LEGACY_SOURCE_COMMAND } else { SOURCE_URL },
            "value": cached.value,
            "fetchedAt": cached.fetched_at.timestamp_millis(),
            "rejected": rejected,
            "provider": cached.source.name(),
        });
        let _ = store
            .put_secret(&self.storage_key, &payload.to_string())
            .await;
    }

    async fn lookup(&self, backup_only: bool) -> AppResult<BaiduPublicPassword> {
        for source in [
            BaiduPublicPasswordSource::Uc,
            BaiduPublicPasswordSource::Gitee,
        ] {
            if !self.allow_backup && source == BaiduPublicPasswordSource::Gitee {
                continue;
            }
            if backup_only && source == BaiduPublicPasswordSource::Uc {
                continue;
            }
            let timeout_secs = if source == BaiduPublicPasswordSource::Uc {
                45
            } else {
                12
            };
            let future: Pin<Box<dyn Future<Output = AppResult<String>> + Send>> =
                match source {
                    BaiduPublicPasswordSource::Uc => match &self.fetch {
                        Some(fetch) => fetch(),
                        // The UC-share source needs the UC provider crate; when
                        // it is unavailable the Gitee backup is tried next.
                        None => Box::pin(async { Err(unavailable()) }),
                    },
                    BaiduPublicPasswordSource::Gitee => match &self.fetch_backup {
                        Some(fetch) => fetch(),
                        None => Box::pin(self.read_backup()),
                    },
                };
            let value = match tokio::time::timeout(
                std::time::Duration::from_secs(timeout_secs),
                future,
            )
            .await
            {
                Ok(Ok(value)) => value,
                _ => continue,
            };
            if !Self::valid(&value) {
                continue;
            }
            let now = (self.clock)();
            let still_rejected = {
                let state = self.state.lock().unwrap();
                state
                    .rejected_values
                    .iter()
                    .any(|(rejected, until)| rejected == &value && now < *until)
            };
            if still_rejected {
                continue;
            }
            return Ok(BaiduPublicPassword::new(value, now, source));
        }
        Err(unavailable())
    }

    async fn read_backup(&self) -> AppResult<String> {
        let mut url = format!("{}?_t={}", BACKUP_URL, (self.clock)().timestamp_millis());
        let mut headers = std::collections::HashMap::new();
        headers.insert(
            "Accept".to_string(),
            "text/plain, application/json;q=0.9".to_string(),
        );
        headers.insert("Cache-Control".to_string(), "no-cache".to_string());
        headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        let mut response;
        let mut redirects = 0usize;
        loop {
            response = self
                .http
                .peek(&url, &headers, PREFIX_BYTES, false)
                .await?;
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                break;
            }
            let location = response.header("location");
            require(
                redirects < 4 && !location.is_empty(),
                "远程备用密码跳转异常",
            )?;
            let current = url::Url::parse(&url).map_err(|_| unavailable())?;
            let next = current
                .join(&location)
                .map_err(|_| AppError::new("远程备用密码跳转地址无效"))?;
            let host = next.host_str().unwrap_or("");
            require(
                next.scheme() == "https"
                    && next.username().is_empty()
                    && next.password().is_none()
                    && (host == "gitee.com"
                        || host == "giteeusercontent.com"
                        || host.ends_with(".giteeusercontent.com")),
                "远程备用密码跳转地址无效",
            )?;
            url = next.to_string();
            redirects += 1;
        }
        require(
            matches!(response.status, 200 | 206)
                && !response.header("content-type").to_lowercase().contains("html")
                && response.body.as_bytes().len() < PREFIX_BYTES,
            "远程备用密码暂不可用",
        )?;
        if response.status == 206 {
            static RANGE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
            let re = RANGE.get_or_init(|| Regex::new(r"^bytes 0-(\d+)/(\d+)$").unwrap());
            let content_range = response.header("content-range");
            let Some(caps) = re.captures(&content_range) else {
                return Err(AppError::new("远程备用密码内容不完整"));
            };
            let total: usize = caps[2].parse().unwrap_or(usize::MAX);
            require(total < PREFIX_BYTES, "远程备用密码内容不完整")?;
        }
        Self::extract_backup(&response.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_keeps_only_han_from_first_line() {
        for separator in ["\r\n", "\n", "\r"] {
            let input = format!("==测试密码=={separator}下文不参与密码");
            assert_eq!(
                BaiduPublicPasswords::extract(&input).unwrap(),
                "测试密码"
            );
        }
        assert_eq!(
            BaiduPublicPasswords::extract("==\u{20000}密码==").unwrap(),
            "\u{20000}密码"
        );
        assert_eq!(
            BaiduPublicPasswords::extract("\u{FEFF}每日更新密码").unwrap(),
            "每日更新密码"
        );
    }

    #[test]
    fn extract_rejects_oversized_and_invalid_first_line() {
        let too_long = "中".repeat(PREFIX_BYTES + 1);
        assert!(BaiduPublicPasswords::extract(&too_long).is_err());
        let invalid = format!("{}密码", "=".repeat(PREFIX_BYTES));
        assert_eq!(
            BaiduPublicPasswords::extract(&invalid).unwrap_err().message,
            "公益解析密码文件的第一行格式异常"
        );
        assert_eq!(
            BaiduPublicPasswords::extract("abc").unwrap_err().message,
            "公益解析密码文件的第一行没有有效中文密码"
        );
        assert_eq!(
            BaiduPublicPasswords::extract("密<码").unwrap_err().message,
            "公益解析密码文件的第一行格式异常"
        );
    }

    #[test]
    fn extract_backup_accepts_json_and_plain_text() {
        assert_eq!(
            BaiduPublicPasswords::extract_backup("{\"password\":\"远程备用密码\"}").unwrap(),
            "远程备用密码"
        );
        assert_eq!(
            BaiduPublicPasswords::extract_backup("{\"data\":{\"parse_password\":\"备用\"}}")
                .unwrap(),
            "备用"
        );
        assert_eq!(
            BaiduPublicPasswords::extract_backup("\"字符串密码\"").unwrap(),
            "字符串密码"
        );
        assert_eq!(
            BaiduPublicPasswords::extract_backup("\u{FEFF}  远程备用密码  ").unwrap(),
            "远程备用密码"
        );
        assert_eq!(
            BaiduPublicPasswords::extract_backup("{broken").unwrap_err().message,
            "远程备用密码格式异常"
        );
        assert_eq!(
            BaiduPublicPasswords::extract_backup("{\"password\":123}")
                .unwrap_err()
                .message,
            "远程备用密码格式异常"
        );
    }

    #[test]
    fn day_uses_beijing_timezone() {
        let utc = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let beijing = utc + Duration::hours(8);
        assert_eq!(
            BaiduPublicPasswords::day(utc),
            i64::from(beijing.year()) * 10000
                + i64::from(beijing.month()) * 100
                + i64::from(beijing.day())
        );
    }
}

#[cfg(test)]
mod async_tests {
    use super::*;
    use crate::public_password::PublicPasswordFetch;

    fn fixed_clock() -> Arc<dyn Fn() -> DateTime<Utc> + Send + Sync> {
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        Arc::new(move || now)
    }

    fn fetch_value(value: &'static str) -> PublicPasswordFetch {
        Arc::new(move || Box::pin(async move { Ok(value.to_string()) }))
    }

    #[tokio::test]
    async fn get_falls_back_to_backup_when_uc_source_is_missing() {
        let passwords = BaiduPublicPasswords::new(JsonHttp::new(), None)
            .with_clock(fixed_clock())
            .with_fetch_backup(fetch_value("备用每日口令"));
        let password = passwords.get(false).await.unwrap();
        assert_eq!(password.value, "备用每日口令");
        assert_eq!(password.source, BaiduPublicPasswordSource::Gitee);
        // Cached for the same Beijing day.
        let again = passwords.get(false).await.unwrap();
        assert_eq!(again.value, "备用每日口令");
        assert!(passwords.get(true).await.is_ok());
    }

    #[tokio::test]
    async fn backup_only_without_backup_fails() {
        let passwords = BaiduPublicPasswords::new(JsonHttp::new(), None)
            .with_clock(fixed_clock())
            .with_allow_backup(false)
            .with_fetch_backup(fetch_value("备用每日口令"));
        let error = passwords.get(true).await.unwrap_err();
        assert_eq!(
            error.message,
            "公益解析密码暂时无法自动更新，请稍后重试或切换为“账号下载”"
        );
    }

    #[tokio::test]
    async fn rejected_password_is_replaced_by_refresh() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = calls.clone();
        let fetch: PublicPasswordFetch = Arc::new(move || {
            let value = if counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                "旧口令"
            } else {
                "新口令"
            };
            Box::pin(async move { Ok(value.to_string()) })
        });
        let passwords = Arc::new(
            BaiduPublicPasswords::new(JsonHttp::new(), None)
                .with_clock(fixed_clock())
                .with_fetch_backup(fetch),
        );
        let first = passwords.get(false).await.unwrap();
        assert_eq!(first.value, "旧口令");
        // A source that keeps returning the rejected value stays unavailable.
        let refreshed = passwords.refresh_rejected(&first, false).await.unwrap();
        assert_eq!(refreshed.value, "新口令");
    }
}
