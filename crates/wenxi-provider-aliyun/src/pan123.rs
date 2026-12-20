//! Port of `lib/data/providers/pan123.dart`.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Timelike, Utc};
use rand::Rng;
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::json::{as_json, encoded, query, Json, JsonExt};
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform, Credential,
    DownloadCleanup, DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::rapid_transfer::{content_md5, RapidTransferFile, RapidTransferResult};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgressCallback};
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use crate::upload::UploadIo;
use crate::util::*;
use crate::LoginResult;

const WEB_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36";
const DART_UA: &str = "Dart/3.12 (dart:io)";
const EXPIRED_CODES: [i64; 2] = [401, 20101];

fn expired_error() -> AppError {
    AppError::login_required("123 登录已失效，请重新登录")
}

fn auto_failed_error() -> AppError {
    AppError::login_required("123 自动登录失败，请重新登录或切换网页登录")
}

fn account_changed_error() -> AppError {
    AppError::login_required("123 账号已退出或发生变化，请重新登录")
}

fn rate_limit_error(retry_after: &str) -> AppError {
    let mut error = AppError::new("123 请求过于频繁，请稍后重试")
        .kind(ErrorKind::HttpStatus)
        .status(429)
        .retryable(true);
    error.retry_after = retry_after.to_string();
    error
}

fn same_pan123_session(expected: &Credential, current: &Credential) -> bool {
    expected.updated_at == current.updated_at
        && expected.label == current.label
        && expected.primary() == current.primary()
        && expected.field("secondary") == current.field("secondary")
        && expected.field("authType") == current.field("authType")
}

fn has_password(credential: &Credential) -> bool {
    !matches!(
        credential.field("authType").as_str(),
        "webToken" | "passwordToken"
    ) && !credential.primary().is_empty()
        && !credential.field("secondary").is_empty()
}

fn token_value(credential: &Credential) -> String {
    let token = credential.field("accessToken");
    if !token.is_empty() {
        return token;
    }
    if matches!(
        credential.field("authType").as_str(),
        "webToken" | "passwordToken"
    ) {
        return credential.primary();
    }
    String::new()
}

fn stored_platform(credential: &Credential) -> bool {
    !credential.field("accessToken").is_empty()
        || (!credential.primary().is_empty()
            && (credential.field("authType") == "webToken"
                || !credential.field("secondary").is_empty()))
}

fn user_id(data: &Json) -> String {
    for key in ["UID", "Uid", "uid", "UserId", "userId"] {
        let value = data.str(key);
        if !value.is_empty() {
            return value;
        }
    }
    String::new()
}

fn parts_json(value: &str) -> Json {
    serde_json::from_str::<Value>(value)
        .map(|parsed| as_json(&parsed))
        .unwrap_or_default()
}

enum ListCall {
    Share {
        key: String,
        password: String,
        parent: String,
        page: i64,
    },
    Personal {
        cursor: String,
        parent: String,
        credential: Credential,
    },
}

enum UploadedOutcome {
    Info(Json),
    Listed(CloudFile),
}

struct ListingState {
    next_at: Option<DateTime<Utc>>,
    interval: Duration,
}

struct Pan123Vault {
    current: Mutex<Option<Credential>>,
    secret_token: Mutex<Option<String>>,
    login_uuid: Mutex<Option<String>>,
}

pub struct Pan123Connector {
    http: JsonHttp,
    vault: Pan123Vault,
    renew_gate: tokio::sync::Mutex<()>,
    listing_gate: tokio::sync::Mutex<()>,
    listing_state: Mutex<ListingState>,
    task_delay: Duration,
}

impl Pan123Connector {
    pub fn new(http: JsonHttp) -> Self {
        let list_delay = Duration::from_millis(600);
        Self {
            http,
            vault: Pan123Vault {
                current: Mutex::new(None),
                secret_token: Mutex::new(None),
                login_uuid: Mutex::new(None),
            },
            renew_gate: tokio::sync::Mutex::new(()),
            listing_gate: tokio::sync::Mutex::new(()),
            listing_state: Mutex::new(ListingState {
                next_at: None,
                interval: list_delay,
            }),
            task_delay: Duration::from_secs(1),
        }
    }

    fn login_uuid(&self) -> String {
        let mut guard = self.vault.login_uuid.lock().unwrap();
        if let Some(value) = guard.as_ref() {
            return value.clone();
        }
        let uuid = wenxi_core::models::new_id().replace('-', "");
        *guard = Some(uuid.clone());
        uuid
    }

    fn check(&self, data: &Json) -> AppResult<()> {
        let code = data.integer_or("code", -1);
        if EXPIRED_CODES.contains(&code) {
            return Err(expired_error());
        }
        if code == 100011 || code == 429 {
            return Err(rate_limit_error(""));
        }
        if code != 0 {
            let message = data.str("message");
            let message = if message.is_empty() {
                format!("123 请求失败（code={code}）")
            } else {
                message
            };
            return Err(AppError::new(message));
        }
        Ok(())
    }

    fn response(&self, result: &HttpResult) -> AppResult<Json> {
        self.http.checkpoint()?;
        if result.status == 401 {
            return Err(expired_error());
        }
        if result.status == 429 {
            return Err(rate_limit_error(&result.header("retry-after")));
        }
        if result.status >= 500 {
            return Err(AppError::new(format!(
                "123 服务暂时不可用（HTTP {}）",
                result.status
            ))
            .kind(ErrorKind::HttpStatus)
            .status(result.status)
            .retryable(true));
        }
        let json = result.json()?;
        if !result.successful() {
            let message = json.str("message");
            let message = if message.is_empty() {
                format!("123 请求失败（HTTP {}）", result.status)
            } else {
                message
            };
            return Err(AppError::new(message));
        }
        Ok(json)
    }

    /// Dart `Pan123Connector.crc32`.
    fn crc32(value: &str) -> String {
        let mut crc: u32 = 0xffff_ffff;
        for byte in value.as_bytes() {
            crc ^= *byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        format!("{:x}", crc ^ 0xffff_ffff)
    }

    /// Dart `Pan123Connector.makeSign`.
    fn make_sign(path: &str, epoch_seconds: Option<i64>, random: Option<u32>) -> (String, String) {
        let seconds = epoch_seconds.unwrap_or_else(|| now_ms() / 1000);
        let stamp = DateTime::<Utc>::from_timestamp(seconds + 57600, 0)
            .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).unwrap());
        let minute = format!(
            "{:04}{:02}{:02}{:02}{:02}",
            stamp.year(),
            stamp.month(),
            stamp.day(),
            stamp.hour(),
            stamp.minute()
        );
        const TABLE: &[u8; 26] = b"adefghlmyijnopkqrstubcvwsz";
        let mapped: String = minute
            .chars()
            .map(|digit| {
                let index = digit.to_digit(10).unwrap_or(0) as usize;
                TABLE[index % TABLE.len()] as char
            })
            .collect();
        let auth_key = Self::crc32(&mapped);
        let nonce = random.unwrap_or_else(|| rand::thread_rng().gen_range(0..10_000_000));
        let auth_value = Self::crc32(&format!(
            "{seconds}|{nonce}|{path}|web|3|{auth_key}"
        ));
        (auth_key, format!("{seconds}-{nonce}-{auth_value}"))
    }

    fn auth_headers(&self, token: &str, path: &str, device: &str, version: &str) -> HashMap<String, String> {
        let (auth_key, auth_value) = Self::make_sign(path, None, None);
        HashMap::from([
            ("platform".to_string(), device.to_string()),
            ("app-version".to_string(), version.to_string()),
            ("authorization".to_string(), format!("Bearer {token}")),
            ("loginuuid".to_string(), self.login_uuid()),
            ("auth-key".to_string(), auth_key),
            ("auth-value".to_string(), auth_value),
            ("User-Agent".to_string(), WEB_UA.to_string()),
            (
                "Accept".to_string(),
                "application/json, text/plain, */*".to_string(),
            ),
            (
                "Content-Type".to_string(),
                "application/json;charset=UTF-8".to_string(),
            ),
        ])
    }

    fn owner(&self, expected: &Credential) -> AppResult<Credential> {
        let current = self.vault.current.lock().unwrap().clone();
        match current {
            Some(current) if same_pan123_session(expected, &current) => Ok(current),
            _ => Err(account_changed_error()),
        }
    }

    fn stored_token(&self, credential: &Credential) -> String {
        let value = token_value(credential);
        if !value.is_empty() {
            return value;
        }
        if has_password(credential) {
            let current = self.vault.current.lock().unwrap().clone();
            if let Some(current) = current {
                if same_pan123_session(credential, &current) {
                    return self
                        .vault
                        .secret_token
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_default();
                }
            }
        }
        String::new()
    }

    fn expires_soon(&self, token: &str) -> bool {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 || token.len() > 16384 {
            return false;
        }
        match jwt_expiry_seconds(token) {
            Some(expiry) => expiry <= now_ms() / 1000 + 60,
            None => false,
        }
    }

    fn checkpoint_authorized(&self, credential: &Credential, stored: bool) -> AppResult<()> {
        self.http.checkpoint()?;
        if stored {
            let current = self.owner(credential)?;
            if current.field("autoLoginBlocked") == "1" {
                return Err(auto_failed_error());
            }
        }
        Ok(())
    }

    async fn attempt<F, Fut>(
        &self,
        token: &str,
        send: &F,
        credential: &Credential,
        stored: bool,
    ) -> AppResult<Json>
    where
        F: Fn(String) -> Fut,
        Fut: std::future::Future<Output = AppResult<HttpResult>>,
    {
        self.checkpoint_authorized(credential, stored)?;
        let result = send(token.to_string()).await?;
        self.checkpoint_authorized(credential, stored)?;
        let json = self.response(&result)?;
        if EXPIRED_CODES.contains(&json.integer_or("code", -1)) {
            return Err(expired_error());
        }
        Ok(json)
    }

    async fn authorized<F, Fut>(&self, credential: &Credential, send: F) -> AppResult<Json>
    where
        F: Fn(String) -> Fut,
        Fut: std::future::Future<Output = AppResult<HttpResult>>,
    {
        self.http.checkpoint()?;
        {
            let mut current = self.vault.current.lock().unwrap();
            if current.is_none() {
                *current = Some(credential.clone());
            }
        }
        let stored = {
            let current = self.vault.current.lock().unwrap().clone();
            current
                .as_ref()
                .map(|current| same_pan123_session(credential, current))
                .unwrap_or(false)
        };
        // Candidate passwords are validated only by authenticate/password.
        if !stored && has_password(credential) {
            return Err(account_changed_error());
        }
        let mut owner = if stored {
            self.owner(credential)?
        } else {
            credential.clone()
        };
        if owner.field("autoLoginBlocked") == "1" {
            return Err(auto_failed_error());
        }
        let mut value = if stored {
            self.stored_token(&owner)
        } else {
            token_value(&owner)
        };
        let mut renewed = false;
        if has_password(&owner) && (value.is_empty() || self.expires_soon(&value)) {
            owner = self.renew(&owner, &value).await?;
            value = token_value(&owner);
            renewed = true;
        }
        if value.is_empty() {
            return Err(expired_error());
        }
        match self
            .attempt(&value, &send, credential, stored)
            .await
        {
            Ok(json) => return Ok(json),
            Err(error) if error.is_login_required() => {
                self.checkpoint_authorized(credential, stored)?;
                if !stored || !has_password(&owner) {
                    return Err(error);
                }
                if renewed {
                    self.block_auto_login(&owner)?;
                    self.checkpoint_authorized(credential, stored)?;
                    return Err(auto_failed_error());
                }
            }
            Err(error) => return Err(error),
        }
        owner = self.renew(&owner, &value).await?;
        self.checkpoint_authorized(credential, stored)?;
        match self
            .attempt(&token_value(&owner), &send, credential, stored)
            .await
        {
            Ok(json) => Ok(json),
            Err(error) if error.is_login_required() => {
                self.checkpoint_authorized(credential, stored)?;
                self.block_auto_login(&owner)?;
                self.checkpoint_authorized(credential, stored)?;
                Err(auto_failed_error())
            }
            Err(error) => Err(error),
        }
    }

    async fn renew(&self, expected: &Credential, rejected_token: &str) -> AppResult<Credential> {
        self.http.checkpoint()?;
        let current = self.owner(expected)?;
        if current.field("autoLoginBlocked") == "1" {
            return Err(auto_failed_error());
        }
        if !has_password(&current) {
            return Err(expired_error());
        }
        let value = self.stored_token(&current);
        if !value.is_empty() && value != rejected_token {
            return Ok(current);
        }
        // Dart shares one in-flight renewal future per credential revision.
        // Serializing through this gate preserves the same single-renewal
        // behavior while keeping the no-vault adaptation simple.
        let _guard = self.renew_gate.lock().await;
        let current = self.owner(expected)?;
        if current.field("autoLoginBlocked") == "1" {
            return Err(auto_failed_error());
        }
        if !has_password(&current) {
            return Err(expired_error());
        }
        let value = self.stored_token(&current);
        if !value.is_empty() && value != rejected_token {
            return Ok(current);
        }
        self.perform_renewal(current).await?;
        self.http.checkpoint()?;
        self.owner(expected)
    }

    async fn perform_renewal(&self, owner: Credential) -> AppResult<Credential> {
        let result: AppResult<Credential> = async {
            self.owner(&owner)?;
            // Preserve leading/trailing password characters.
            let value = self
                .password_token(&owner.primary(), &owner.field("secondary"))
                .await?;
            self.owner(&owner)?;
            let data = self.user_token(&value).await?;
            self.login_account(&data)?;
            self.owner(&owner)?;
            let identity = user_id(&data);
            let previous_id = owner.field("userId");
            require(
                previous_id.is_empty() || identity == previous_id,
                "123 登录账号校验不一致",
            )?;
            let mut fields = HashMap::new();
            fields.insert("accessToken".to_string(), value.clone());
            if !identity.is_empty() {
                fields.insert("userId".to_string(), identity);
            }
            let replacement = owner.with_fields_preserve(fields);
            let mut current = self.vault.current.lock().unwrap();
            match current.as_ref() {
                Some(existing) if !same_pan123_session(&owner, existing) => {
                    if existing.field("autoLoginBlocked") == "1" {
                        Err(auto_failed_error())
                    } else if token_value(existing).is_empty()
                        || token_value(existing) == token_value(&owner)
                    {
                        Err(account_changed_error())
                    } else {
                        Ok(existing.clone())
                    }
                }
                _ => {
                    *current = Some(replacement.clone());
                    *self.vault.secret_token.lock().unwrap() = Some(value);
                    Ok(replacement)
                }
            }
        }
        .await;
        match result {
            Ok(replacement) => Ok(replacement),
            Err(_) => {
                self.owner(&owner)?;
                self.block_auto_login(&owner)?;
                self.owner(&owner)?;
                Err(auto_failed_error())
            }
        }
    }

    fn block_auto_login(&self, owner: &Credential) -> AppResult<()> {
        let mut current = self.vault.current.lock().unwrap();
        if let Some(existing) = current.as_mut() {
            if same_pan123_session(owner, existing) {
                let mut fields = HashMap::new();
                fields.insert("autoLoginBlocked".to_string(), "1".to_string());
                *existing = owner.with_fields_preserve(fields);
            }
        }
        Ok(())
    }

    async fn password_token(&self, username: &str, password: &str) -> AppResult<String> {
        require(
            !username.trim().is_empty() && !password.is_empty(),
            "请输入 123 账号和密码",
        )?;
        require(
            username.trim().len() <= 254 && password.len() <= 256,
            "账号或密码过长",
        )?;
        self.http.checkpoint()?;
        let body = encoded(&json!({
            "passport": username.trim(),
            "password": password,
            "remember": false,
        }));
        let headers = HashMap::from([
            ("platform".to_string(), "web".to_string()),
            ("app-version".to_string(), "132".to_string()),
            ("loginuuid".to_string(), self.login_uuid()),
            ("Origin".to_string(), "https://user.123pan.cn".to_string()),
            ("Referer".to_string(), "https://user.123pan.cn/".to_string()),
            ("User-Agent".to_string(), WEB_UA.to_string()),
        ]);
        let result = self
            .http
            .request(
                "POST",
                "https://user.123pan.cn/api/user/sign_in",
                Some(RequestBody::Text(body)),
                &headers,
                false,
                Some("application/json; charset=utf-8"),
            )
            .await?;
        self.http.checkpoint()?;
        require(
            result.status < 300 || result.status >= 400,
            "123 登录接口发生变化，请稍后重试",
        )?;
        require(
            result.status != 429,
            "123 登录请求过于频繁，请稍后重试",
        )?;
        require(
            result.status < 500,
            "123 登录服务暂时不可用，请稍后重试",
        )?;
        let json = result.json()?;
        if !result.successful() || json.integer_or("code", -1) != 200 {
            let code = json.integer_or("code", -1);
            let message = json.str("message");
            let frequent = Regex::new("频繁|频率|次数|稍后").unwrap();
            let captcha =
                Regex::new(r"(?i)验证码|滑块|安全验证|验证失败|captcha|verify").unwrap();
            let frozen = Regex::new("冻结|封禁|封停|注销|禁用").unwrap();
            let text = if code == 429 || frequent.is_match(&message) {
                "123 登录请求过于频繁，请稍后重试"
            } else if captcha.is_match(&message) {
                "123 要求额外安全验证，请切换网页登录完成验证"
            } else if frozen.is_match(&message) {
                "123 账号暂时不可登录，请先在官方客户端检查账号状态"
            } else {
                "123 登录失败，请检查账号和密码后重试"
            };
            return Err(AppError::new(text));
        }
        let value = json.obj("data").str("token");
        require(
            !value.is_empty() && value.len() <= 16384 && !has_url_control(&value),
            "123 登录未返回有效令牌",
        )?;
        Ok(value)
    }

    pub async fn password(&self, username: &str, password: &str) -> AppResult<LoginResult> {
        let value = self.password_token(username, password).await?;
        let credential = Credential::new(
            CloudPlatform::Pan123.label(),
            HashMap::from([
                ("primary".to_string(), username.trim().to_string()),
                ("secondary".to_string(), password.to_string()),
                ("accessToken".to_string(), value),
                ("authType".to_string(), "password".to_string()),
            ]),
        );
        self.authenticate(&credential).await
    }

    async fn user(&self, credential: &Credential) -> AppResult<Json> {
        let json = self
            .get_auth(
                "https://yun.123pan.cn/b/api/user/info",
                "/b/api/user/info",
                credential,
            )
            .await?;
        self.check(&json)?;
        self.user_data(&json)
    }

    async fn user_token(&self, value: &str) -> AppResult<Json> {
        let headers = self.auth_headers(value, "/b/api/user/info", "web", "3");
        let result = self
            .http
            .request(
                "GET",
                "https://yun.123pan.cn/b/api/user/info",
                None,
                &headers,
                false,
                None,
            )
            .await?;
        let json = self.response(&result)?;
        self.check(&json)?;
        self.user_data(&json)
    }

    fn user_data(&self, json: &Json) -> AppResult<Json> {
        let valid = matches!(json.get("data"), Some(Value::Object(_)))
            && !json.obj("data").is_empty();
        require(valid, "123 用户信息响应不完整")?;
        Ok(json.obj("data"))
    }

    fn quota(&self, data: &Json) -> AppResult<CloudAccount> {
        let used = parse_i64(&data.str("SpaceUsed"));
        let permanent = parse_i64(&data.str("SpacePermanent"));
        let temporary = parse_i64(&data.str_or("SpaceTemp", "0"));
        let valid = matches!((used, permanent, temporary), (Some(u), Some(p), Some(t)) if u >= 0 && p >= 0 && t >= 0 && p + t > 0);
        require(valid, "123 未返回有效容量，请重试")?;
        let (used, permanent, temporary) = (used.unwrap(), permanent.unwrap(), temporary.unwrap());
        let mut nickname = data.str("Nickname");
        if nickname.is_empty() {
            nickname = "123 用户".to_string();
        }
        Ok(CloudAccount::new(nickname, used, permanent + temporary))
    }

    fn login_account(&self, data: &Json) -> AppResult<CloudAccount> {
        match self.quota(data) {
            Ok(account) => Ok(account),
            Err(_) => {
                require(
                    !data.str("Nickname").is_empty(),
                    "123 未返回有效账号信息",
                )?;
                Ok(CloudAccount::new(data.str("Nickname"), 0, 0))
            }
        }
    }

    pub async fn authenticate(&self, credential: &Credential) -> AppResult<LoginResult> {
        let mut credential = credential.clone();
        let mut value = token_value(&credential);
        if value.is_empty() && has_password(&credential) {
            value = self
                .password_token(&credential.primary(), &credential.field("secondary"))
                .await?;
            credential = credential.with_fields(HashMap::from([(
                "accessToken".to_string(),
                value.clone(),
            )]));
        }
        if value.is_empty() {
            return Err(expired_error());
        }
        let data = self.user_token(&value).await?;
        let account = self.login_account(&data)?;
        let identity = user_id(&data);
        if !identity.is_empty() {
            credential = credential.with_fields(HashMap::from([(
                "userId".to_string(),
                identity,
            )]));
        }
        {
            let mut current = self.vault.current.lock().unwrap();
            *current = Some(credential.clone());
            if has_password(&credential) {
                *self.vault.secret_token.lock().unwrap() = Some(token_value(&credential));
            }
        }
        Ok(LoginResult { credential, account })
    }

    fn retry_after_duration(value: &str) -> Option<Duration> {
        if let Ok(seconds) = value.trim().parse::<i64>() {
            if seconds >= 0 {
                return Some(Duration::from_secs(seconds as u64));
            }
        }
        if value.is_empty() {
            return None;
        }
        http_date_millis(value).map(|ms| {
            let remaining = ms - now_ms();
            if remaining > 0 {
                Duration::from_millis(remaining as u64)
            } else {
                Duration::ZERO
            }
        })
    }

    async fn paced_list_call(&self, call: ListCall) -> AppResult<Json> {
        let _guard = self.listing_gate.lock().await;
        for attempt in 0..=2 {
            self.http.checkpoint()?;
            let next = self.listing_state.lock().unwrap().next_at;
            if let Some(next) = next {
                let remaining = next - Utc::now();
                if remaining > chrono::Duration::zero() {
                    if let Ok(delay) = remaining.to_std() {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
            self.http.checkpoint()?;
            let interval = {
                let mut state = self.listing_state.lock().unwrap();
                let interval = state.interval;
                state.next_at = Some(
                    Utc::now()
                        + chrono::Duration::from_std(interval).unwrap_or_default(),
                );
                interval
            };
            let _ = interval;
            let outcome: AppResult<Json> = match &call {
                ListCall::Share {
                    key,
                    password,
                    parent,
                    page,
                } => {
                    let mut params: Vec<(&str, String)> = vec![
                        ("limit", "100".to_string()),
                        ("next", "0".to_string()),
                        ("orderBy", "file_name".to_string()),
                        ("orderDirection", "asc".to_string()),
                        ("shareKey", key.clone()),
                        ("ParentFileId", parent.clone()),
                        ("Page", page.to_string()),
                    ];
                    if !password.is_empty() {
                        params.push(("SharePwd", password.clone()));
                    }
                    let url = query("https://yun.123pan.cn/b/api/share/get", &params);
                    let headers = HashMap::from([(
                        "User-Agent".to_string(),
                        DART_UA.to_string(),
                    )]);
                    match self.http.get(&url, &headers).await {
                        Ok(result) => self.response(&result),
                        Err(error) => Err(error),
                    }
                }
                ListCall::Personal {
                    cursor,
                    parent,
                    credential,
                } => {
                    let params: Vec<(&str, String)> = vec![
                        ("driveId", "0".to_string()),
                        ("limit", "100".to_string()),
                        ("next", cursor.clone()),
                        ("orderBy", "update_time".to_string()),
                        ("orderDirection", "desc".to_string()),
                        ("parentFileId", parent.clone()),
                        ("trashed", "false".to_string()),
                        ("SearchData", String::new()),
                        ("Page", "1".to_string()),
                        ("OnlyLookAbnormalFile", "0".to_string()),
                        ("event", "homeListFile".to_string()),
                        ("operateType", "1".to_string()),
                        ("inDirectSpace", "false".to_string()),
                    ];
                    let url = query("https://yun.123pan.cn/b/api/file/list/new", &params);
                    self.get_auth(&url, "/b/api/file/list/new", credential)
                        .await
                }
            };
            let outcome = match outcome {
                Ok(json) => self.check(&json).map(|_| json),
                Err(error) => Err(error),
            };
            match outcome {
                Ok(json) => return Ok(json),
                Err(error) if error.status == Some(429) => {
                    self.http.checkpoint()?;
                    {
                        let mut state = self.listing_state.lock().unwrap();
                        if state.interval < Duration::from_secs(1) {
                            state.interval = Duration::from_secs(1);
                        }
                    }
                    let delays = [2u64, 5, 10];
                    let mut delay = Duration::from_secs(delays[attempt.min(2)]);
                    if let Some(server) = Self::retry_after_duration(&error.retry_after) {
                        if server > delay {
                            delay = server;
                        }
                    }
                    {
                        let mut state = self.listing_state.lock().unwrap();
                        state.next_at = Some(
                            Utc::now()
                                + chrono::Duration::from_std(delay).unwrap_or_default(),
                        );
                    }
                    if attempt >= 2 {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(rate_limit_error(""))
    }

    async fn share_files(
        &self,
        key: &str,
        password: &str,
        parent: &str,
        page: i64,
    ) -> AppResult<Json> {
        let call = ListCall::Share {
            key: key.to_string(),
            password: password.to_string(),
            parent: parent.to_string(),
            page,
        };
        let json = self.paced_list_call(call).await?;
        let data = json.obj("data");
        require(!data.boolean("Expired"), "123 分享已失效")?;
        Ok(data)
    }

    fn thumbnail(item: &Json) -> String {
        let raw = item.str("DownloadUrl");
        let mut uri = match parse_cloud_url(&raw) {
            Some(uri) => uri,
            None => return String::new(),
        };
        if uri.path().ends_with("_24_24") {
            let new_path = format!(
                "{}_70_70",
                uri.path().strip_suffix("_24_24").unwrap_or(uri.path())
            );
            let existing: Vec<(String, String)> = uri
                .query_pairs()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect();
            let trade = existing
                .iter()
                .find(|(key, _)| key == "trade_key")
                .map(|(_, value)| value.clone())
                .unwrap_or_else(|| "123pan-thumbnail".to_string());
            let mut pairs: Vec<(String, String)> = existing
                .into_iter()
                .filter(|(key, _)| key != "w" && key != "h" && key != "trade_key")
                .collect();
            pairs.push(("w".to_string(), "70".to_string()));
            pairs.push(("h".to_string(), "70".to_string()));
            pairs.push(("trade_key".to_string(), trade));
            uri.set_path(&new_path);
            uri.set_query(None);
            {
                let mut query = uri.query_pairs_mut();
                for (key, value) in pairs {
                    query.append_pair(&key, &value);
                }
            }
            return uri.to_string();
        }
        let trade = uri
            .query_pairs()
            .filter(|(key, _)| key == "trade_key")
            .last()
            .map(|(_, value)| value.to_string())
            .unwrap_or_default();
        if trade == "123pan-thumbnail" {
            uri.to_string()
        } else {
            String::new()
        }
    }

    fn files(data: &Json, parent: &str) -> AppResult<Vec<CloudFile>> {
        let raw: Value = match data.get("InfoList") {
            Some(Value::Object(_)) => data
                .obj("InfoList")
                .get("list")
                .cloned()
                .unwrap_or(Value::Null),
            Some(other) => other.clone(),
            None => data.get("infoList").cloned().unwrap_or(Value::Null),
        };
        let items = match raw {
            Value::Array(items) => items,
            _ => {
                return Err(AppError::new(
                    "123 文件列表响应不完整，请刷新重试",
                ));
            }
        };
        let mut result = Vec::new();
        let md5_re = Regex::new(r"^[A-Fa-f0-9]{32}$").unwrap();
        for value in items {
            if !value.is_object() {
                continue;
            }
            let j = as_json(&value);
            require(
                !j.str("FileId").is_empty(),
                "123 文件标识缺失，请刷新列表",
            )?;
            let etag = j.str("Etag");
            let is_md5 = md5_re.is_match(&etag);
            let mut parent_id = j.str("ParentFileId");
            if parent_id.is_empty() {
                parent_id = parent.to_string();
            }
            let token = encoded(&json!({
                "s3": j.str("S3KeyFlag"),
                "etag": etag,
                "storage": j.str("StorageNode"),
            }));
            result.push(CloudFile {
                id: j.str("FileId"),
                name: j.str("FileName"),
                display_name: j.str("FileName"),
                size: j.integer("Size"),
                is_directory: j.integer("Type") == 1,
                parent_id,
                token,
                modified_at: j.str("UpdateAt"),
                hash_type: if is_md5 {
                    Some("md5".to_string())
                } else {
                    None
                },
                hash_value: if is_md5 { Some(etag) } else { None },
                thumbnail_url: Self::thumbnail(&j),
            });
        }
        Ok(result)
    }

    async fn list_impl(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        let share = session.mode == BrowseMode::Share;
        require(share || credential.is_some(), "请先登录 123 网盘")?;
        let mut all: Vec<CloudFile> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut cursor = "0".to_string();
        for page in 1..=100 {
            let data = if share {
                self.share_files(
                    &session.meta("shareKey"),
                    &session.meta("passcode"),
                    parent,
                    page as i64,
                )
                .await?
            } else {
                let call = ListCall::Personal {
                    cursor: cursor.clone(),
                    parent: parent.to_string(),
                    credential: credential.unwrap().clone(),
                };
                self.paced_list_call(call).await?.obj("data")
            };
            let batch = Self::files(&data, parent)?;
            let batch_empty = batch.is_empty();
            let fresh: Vec<CloudFile> = batch
                .into_iter()
                .filter(|file| seen.insert(file.id.clone()))
                .collect();
            let fresh_empty = fresh.is_empty();
            all.extend(fresh);
            if batch_empty || fresh_empty || data.str("Next") == "-1" {
                break;
            }
            cursor = data.str("Next");
            require(page < 100, "目录文件过多，请缩小范围后重试")?;
        }
        Ok(all)
    }

    fn decode_download_url(value: &str) -> Option<String> {
        let input = value.trim();
        if input.is_empty() {
            return None;
        }
        let raw = if input.contains("://") {
            let uri = Url::parse(input).ok()?;
            uri.query_pairs()
                .filter(|(key, _)| key == "params")
                .last()
                .map(|(_, value)| value.to_string())?
        } else {
            input.to_string()
        };
        if raw.is_empty() {
            return None;
        }
        let bytes = base64_decode_standard(&raw)?;
        let decoded = String::from_utf8(bytes).ok()?;
        parse_cloud_url(&decoded)?;
        Some(decoded)
    }

    async fn follow(&self, initial: &str) -> AppResult<String> {
        let mut current = initial.to_string();
        for _ in 0..5 {
            let uri = Url::parse(&current)
                .map_err(|_| AppError::new("123 返回的下载地址无效"))?;
            require(
                matches!(uri.scheme(), "http" | "https")
                    && !uri.host_str().unwrap_or("").is_empty()
                    && uri.username().is_empty()
                    && uri.password().is_none(),
                "123 返回的下载地址无效",
            )?;
            let headers = HashMap::from([
                ("Referer".to_string(), "https://yun.123pan.cn/".to_string()),
                ("User-Agent".to_string(), DART_UA.to_string()),
            ]);
            match self.http.peek(&current, &headers, 8192, true).await {
                Ok(result) => {
                    if !result.body.trim_start().starts_with('{') {
                        return Ok(current);
                    }
                    let json = match result.json() {
                        Ok(json) => json,
                        Err(_) => return Ok(current),
                    };
                    let next = json.obj("data").str("redirect_url");
                    if next.is_empty() || next == current {
                        return Ok(current);
                    }
                    current = next;
                }
                Err(_) => {
                    self.http.checkpoint()?;
                    return Ok(current);
                }
            }
        }
        Err(AppError::new("123 下载地址跳转过多，请重新获取"))
    }

    async fn temporary_folder(
        &self,
        parent: &str,
        name: &str,
        account: &Credential,
    ) -> AppResult<String> {
        let data = self
            .file_post(
                "upload_request",
                as_json(&json!({
                    "driveId": 0,
                    "parentFileId": parse_i64(parent).unwrap_or(0),
                    "fileName": name,
                    "size": 0,
                    "type": 1,
                    "etag": "",
                    "duplicate": 1,
                    "NotReuse": true,
                    "RequestSource": null,
                })),
                account,
            )
            .await?;
        let mut id = data.obj("Info").str("FileId");
        if id.is_empty() {
            id = data.str("FileId");
        }
        if id.is_empty() {
            id = data.str("fileId");
        }
        require(
            id.parse::<i64>().map(|value| value > 0).unwrap_or(false),
            "123 未返回临时目录 ID",
        )?;
        Ok(id)
    }

    async fn file_post(&self, suffix: &str, body: Json, credential: &Credential) -> AppResult<Json> {
        let path = format!("/b/api/file/{suffix}");
        let url = format!("https://yun.123pan.cn{path}");
        let json = self
            .post_auth(&url, &path, body, credential, "web", "3", false)
            .await?;
        self.check(&json)?;
        Ok(json.obj("data"))
    }

    async fn transfer_download(
        &self,
        share: &BrowseSession,
        file: &CloudFile,
        account: &Credential,
    ) -> AppResult<DownloadSpec> {
        let personal = self.open_personal_impl(account).await?;
        let name = format!("AsterLink临时转存_{}", wenxi_core::models::new_id());
        let directory = self
            .temporary_folder(&personal.root_id, &name, account)
            .await?;
        let mut cleanup = DownloadCleanup::new("");
        cleanup.method = "POST".to_string();
        cleanup.action = Some(as_json(&json!({
            "kind": "temporary-folder",
            "platform": CloudPlatform::Pan123.key(),
            "folderId": directory,
            "name": name,
            "accountRevision": account.updated_at,
        })));
        self.save_share_impl(share, std::slice::from_ref(file), &directory, account)
            .await?;
        let mut transferred: Option<CloudFile> = None;
        for _ in 0..8 {
            self.http.checkpoint()?;
            let entries = self
                .list_impl(&personal, &directory, Some(account))
                .await?;
            let matches: Vec<&CloudFile> = entries
                .iter()
                .filter(|item| {
                    !item.is_directory
                        && item.name == file.name
                        && (file.size <= 0 || item.size == file.size)
                })
                .collect();
            if matches.len() == 1 {
                let candidate = (*matches[0]).clone();
                let hash_ok = file.hash_value.is_none()
                    || candidate.hash_value.is_none()
                    || file.hash_type != candidate.hash_type
                    || file
                        .hash_value
                        .as_deref()
                        .unwrap_or("")
                        .eq_ignore_ascii_case(candidate.hash_value.as_deref().unwrap_or(""));
                require(hash_ok, "转存后的文件校验标识不一致")?;
                transferred = Some(candidate);
                break;
            }
            require(
                matches.len() <= 1,
                "转存目录存在多个同名文件，无法确定下载目标",
            )?;
            tokio::time::sleep(self.task_delay).await;
        }
        let transferred = match transferred {
            Some(file) => file,
            None => {
                return Err(AppError::new(
                    "转存已提交，但目标文件暂不可见，请稍后重试",
                ));
            }
        };
        let mut spec = self
            .download_personal(&transferred, account)
            .await?;
        spec.file_name = file.name.clone();
        spec.cleanup = Some(cleanup);
        Ok(spec)
    }

    async fn download_personal(
        &self,
        file: &CloudFile,
        credential: &Credential,
    ) -> AppResult<DownloadSpec> {
        let parts = parts_json(&file.token);
        let endpoint = "https://yun.123pan.cn/api/file/download_info";
        let body = json!({
            "driveId": 0,
            "type": 0,
            "etag": parts.str("etag"),
            "fileId": parse_i64(&file.id).unwrap_or(0),
            "s3keyFlag": parts.str("s3"),
            "fileName": file.name,
            "size": file.size,
        });
        let json = self
            .post_auth(
                endpoint,
                "/api/file/download_info",
                as_json(&body),
                credential,
                "web",
                "3",
                true,
            )
            .await?;
        self.check(&json)?;
        let data = json.obj("data");
        let wrapped = data.str("DownloadUrl");
        require(!wrapped.is_empty(), "123 没有返回下载信息")?;
        let decoded = Self::decode_download_url(&wrapped);
        if decoded.is_none() {
            let wrapped_uri = Url::parse(&wrapped)
                .map_err(|_| AppError::new("123 返回的下载地址无效"))?;
            require(
                !wrapped_uri.path().contains("download-v2"),
                "123 下载包装地址无法解码，请重新获取",
            )?;
        }
        let direct = self
            .follow(decoded.as_deref().unwrap_or(&wrapped))
            .await?;
        let etag = parts.str("etag");
        let md5_re = Regex::new(r"^[A-Fa-f0-9]{32}$").unwrap();
        let md5 = if md5_re.is_match(&etag) {
            Some(etag)
        } else {
            None
        };
        let mut spec = DownloadSpec::new(direct, file.name.clone());
        spec.expected_size = file.size;
        spec.headers = HashMap::from([
            ("Referer".to_string(), "https://yun.123pan.cn/".to_string()),
            ("User-Agent".to_string(), WEB_UA.to_string()),
        ]);
        if let Some(md5) = md5 {
            spec.checksum_type = Some("md5".to_string());
            spec.checksum_value = Some(md5);
        }
        Ok(spec)
    }

    async fn download_impl(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(!file.is_directory, "文件夹不能直接下载")?;
        if session.mode == BrowseMode::Share {
            let credential = credential
                .ok_or_else(|| AppError::new("分享下载需要先登录网盘账号"))?;
            return self.transfer_download(session, file, credential).await;
        }
        let credential =
            credential.ok_or_else(|| AppError::new("123 下载需要登录账号"))?;
        self.download_personal(file, credential).await
    }

    async fn operation(&self, path: &str, body: Json, credential: &Credential) -> AppResult<()> {
        let url = format!("https://yun.123pan.cn{path}");
        let json = self
            .post_auth(&url, path, body, credential, "web", "3", false)
            .await?;
        self.check(&json)?;
        Ok(())
    }

    fn personal(session: &BrowseSession) -> AppResult<()> {
        require(session.mode == BrowseMode::Personal, "请在个人网盘中执行此操作")?;
        Ok(())
    }

    async fn open_personal_impl(&self, credential: &Credential) -> AppResult<BrowseSession> {
        require(stored_platform(credential), "请先登录 123 网盘")?;
        Ok(BrowseSession::new(
            CloudPlatform::Pan123,
            BrowseMode::Personal,
            "我的123网盘",
            "0",
        ))
    }

    async fn open_share_impl(
        &self,
        link: &ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        let share_id = link.share_id.clone().unwrap_or_default();
        require(!share_id.is_empty(), "123 分享链接缺少分享 Key")?;
        let passcode = link.passcode.clone().unwrap_or_default();
        let data = self
            .share_files(&share_id, &passcode, "0", 1)
            .await?;
        let files = Self::files(&data, "0")?;
        let title = files
            .first()
            .map(|file| file.name.clone())
            .unwrap_or_else(|| "123 分享".to_string());
        let mut session =
            BrowseSession::new(CloudPlatform::Pan123, BrowseMode::Share, title, "0");
        session
            .metadata
            .insert("shareKey".to_string(), share_id);
        session
            .metadata
            .insert("passcode".to_string(), passcode);
        Ok(session.with_link(link.clone()))
    }

    async fn create_folder_impl(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        require(session.can_manage_files(), "请在个人网盘中新建文件夹")?;
        let invalid_name = name.trim().is_empty()
            || name
                .chars()
                .any(|c| c == '/' || c == '\\' || (c as u32) <= 0x1f);
        require(!invalid_name, "文件夹名称无效")?;
        let id = self.temporary_folder(parent, name, credential).await?;
        Ok(CloudFile::new(id, name).directory(true).parent(parent))
    }

    async fn upload_impl(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        require(session.can_manage_files(), "请在个人网盘中上传文件")?;
        let io = UploadIo::new(self.http.clone(), source.clone(), on_progress);
        let etag = io.digest_md5().await?;
        let pre = self
            .file_post(
                "upload_request",
                as_json(&json!({
                    "driveId": 0,
                    "duplicate": 1,
                    "etag": etag,
                    "fileName": source.name,
                    "parentFileId": parse_i64(parent).unwrap_or(0),
                    "size": source.size,
                    "type": 0,
                })),
                credential,
            )
            .await?;
        let reuse = pre.boolean("Reuse");
        let id = if reuse {
            let value = pre.obj("Info").str("FileId");
            if value.is_empty() {
                pre.str("FileId")
            } else {
                value
            }
        } else {
            let value = pre.str("FileId");
            if value.is_empty() {
                pre.obj("Info").str("FileId")
            } else {
                value
            }
        };
        require(
            id.parse::<i64>().map(|value| value > 0).unwrap_or(false),
            "123 未返回上传文件标识",
        )?;
        let completed_file = |info: &Json| -> AppResult<CloudFile> {
            self.uploaded_file(info, &pre, &id, parent, source, &etag)
        };
        if reuse {
            io.progress(UploadPhase::Finishing, source.size);
            return completed_file(&pre.obj("Info"));
        }
        require(!pre.str("Key").is_empty(), "123 未创建上传任务")?;
        let body = json!({
            "StorageNode": pre.get("StorageNode").cloned().unwrap_or(Value::Null),
            "bucket": pre.get("Bucket").cloned().unwrap_or(Value::Null),
            "key": pre.get("Key").cloned().unwrap_or(Value::Null),
            "uploadId": pre.get("UploadId").cloned().unwrap_or(Value::Null),
        });
        let (complete_path, complete_body);
        if !pre.str("AccessKeyId").is_empty() && !pre.str("SecretAccessKey").is_empty() {
            io.s3(
                &pre.str("EndPoint"),
                &pre.str("Bucket"),
                &pre.str("Key"),
                &pre.str("AccessKeyId"),
                &pre.str("SecretAccessKey"),
                &pre.str("SessionToken"),
                "123pan",
                true,
            )
            .await?;
            complete_path = "upload_complete";
            complete_body = json!({"fileId": id});
        } else {
            let chunk_size = 16 * 1024 * 1024i64;
            let count = std::cmp::max(1, (source.size + chunk_size - 1) / chunk_size);
            for index in 0..count {
                let mut attempt = 0usize;
                loop {
                    let path = if count == 1 {
                        "s3_upload_object/auth"
                    } else {
                        "s3_repare_upload_parts_batch"
                    };
                    let mut request_body = as_json(&body);
                    request_body.insert(
                        "partNumberStart".to_string(),
                        json!(index + 1),
                    );
                    request_body.insert(
                        "partNumberEnd".to_string(),
                        json!(index + 2),
                    );
                    let urls = self
                        .file_post(path, request_body, credential)
                        .await?;
                    let url = urls
                        .obj("presignedUrls")
                        .str(&(index + 1).to_string());
                    let start = index * chunk_size;
                    let end = std::cmp::min(source.size, (index + 1) * chunk_size);
                    // Dart's retryPart distinguishes expired presigned URLs by
                    // XML error code; this port retries retryable transport
                    // errors and 403/408/429/5xx responses up to twice.
                    match io
                        .send(
                            &url,
                            "PUT",
                            start,
                            end,
                            &HashMap::new(),
                            None,
                            "file",
                            false,
                            false,
                            true,
                            None,
                        )
                        .await
                    {
                        Ok(_) => break,
                        Err(error) => {
                            self.http.checkpoint()?;
                            let retryable = error.retryable
                                || error
                                    .status
                                    .map(|status| {
                                        matches!(status, 403 | 408 | 429 | 500 | 502 | 503 | 504)
                                    })
                                    .unwrap_or(false);
                            if attempt >= 2 || !retryable {
                                return Err(error);
                            }
                            attempt += 1;
                            tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                        }
                    }
                }
            }
            complete_path = "upload_complete/v2";
            complete_body = json!({
                "StorageNode": body.get("StorageNode").cloned().unwrap_or(Value::Null),
                "bucket": body.get("bucket").cloned().unwrap_or(Value::Null),
                "key": body.get("key").cloned().unwrap_or(Value::Null),
                "uploadId": body.get("uploadId").cloned().unwrap_or(Value::Null),
                "fileId": id,
                "fileSize": source.size,
                "isMultipart": count > 1,
            });
        }
        io.progress(UploadPhase::Finishing, source.size);
        let completed = match self
            .file_post(complete_path, as_json(&complete_body), credential)
            .await
        {
            Ok(data) => data,
            Err(error) => {
                self.http.checkpoint()?;
                if !error.retryable {
                    return Err(error);
                }
                // The server may have committed before the response was lost.
                // Query the same upload; never submit another upload or merge.
                Json::new()
            }
        };
        if completed.obj("file_info").integer("FileId") > 0 {
            return completed_file(&completed.obj("file_info"));
        }
        let wait_body = as_json(&json!({
            "StorageNode": body.get("StorageNode").cloned().unwrap_or(Value::Null),
            "bucket": body.get("bucket").cloned().unwrap_or(Value::Null),
            "key": body.get("key").cloned().unwrap_or(Value::Null),
            "uploadId": body.get("uploadId").cloned().unwrap_or(Value::Null),
            "fileId": id,
            "fileSize": source.size,
            "isMultipart": complete_body.get("isMultipart").cloned().unwrap_or(json!(false)),
        }));
        match self
            .wait_uploaded_file_info(session, parent, credential, &wait_body)
            .await?
        {
            UploadedOutcome::Info(info) => completed_file(&info),
            UploadedOutcome::Listed(file) => {
                let mut info = Json::new();
                info.insert("FileId".to_string(), json!(file.id));
                info.insert("Size".to_string(), json!(file.size));
                info.insert("ParentFileId".to_string(), json!(file.parent_id));
                info.insert(
                    "Etag".to_string(),
                    json!(file.hash_value.clone().unwrap_or_default()),
                );
                let _ = completed_file(&info)?;
                Ok(file)
            }
        }
    }

    fn uploaded_file(
        &self,
        info: &Json,
        pre: &Json,
        id: &str,
        parent: &str,
        source: &UploadFile,
        etag: &str,
    ) -> AppResult<CloudFile> {
        self.http.checkpoint()?;
        let mut result_id = info.str("FileId");
        if result_id.is_empty() {
            result_id = id.to_string();
        }
        require(
            result_id
                .parse::<i64>()
                .map(|value| value > 0)
                .unwrap_or(false),
            "123 上传回执的文件标识无效，请刷新目录确认",
        )?;
        require(
            !info.contains_key("Size") || info.integer_or("Size", -1) == source.size,
            "上传后的文件大小不一致，请重新检查",
        )?;
        require(
            !info.contains_key("Type") || info.integer_or("Type", -1) == 0,
            "123 上传回执不是文件，请刷新目录确认",
        )?;
        require(
            info.str("ParentFileId").is_empty() || info.str("ParentFileId") == parent,
            "123 上传回执的目录不一致，请刷新目录确认",
        )?;
        let remote_hash = info.str("Etag");
        require(
            remote_hash.is_empty() || remote_hash.eq_ignore_ascii_case(etag),
            "上传后的文件校验标识不一致，请重新检查",
        )?;
        let mut entry = json!({
            "FileId": result_id,
            "FileName": source.name,
            "ParentFileId": parent,
            "Size": source.size,
            "Type": 0,
            "Etag": etag,
            "S3KeyFlag": pre.str("S3KeyFlag"),
            "StorageNode": pre.str("StorageNode"),
        });
        if let Value::Object(map) = &mut entry {
            for (key, value) in info {
                map.insert(key.clone(), value.clone());
            }
        }
        let data = json!({"InfoList": [entry]});
        let files = Self::files(&as_json(&data), parent)?;
        files
            .into_iter()
            .next()
            .ok_or_else(|| AppError::new("123 文件列表响应不完整，请刷新重试"))
    }

    async fn wait_uploaded_file_info(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: &Credential,
        body: &Json,
    ) -> AppResult<UploadedOutcome> {
        const PATH: &str = "/b/api/file/upload_complete/result";
        let pairs = json_query_pairs(body);
        let query_pairs: Vec<(&str, String)> = pairs
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        let url = query("https://yun.123pan.cn/b/api/file/upload_complete/result", &query_pairs);
        let deadline = Utc::now() + chrono::Duration::minutes(15);
        let mut failures = 0usize;
        for _ in 0..450 {
            if Utc::now() >= deadline {
                break;
            }
            self.http.checkpoint()?;
            let delay: Duration;
            let outcome: AppResult<Json> = match self.get_auth(&url, PATH, credential).await {
                Ok(json) => self.check(&json).map(|_| json),
                Err(error) => Err(error),
            };
            match outcome {
                Ok(json) => {
                    failures = 0;
                    let data = json.obj("data");
                    let info = data.obj("file_info");
                    if info.integer("FileId") > 0 {
                        return Ok(UploadedOutcome::Info(info));
                    }
                    delay = Duration::from_secs(
                        data.integer_or("duration", 2).clamp(1, 10) as u64,
                    );
                }
                Err(error) => {
                    self.http.checkpoint()?;
                    if !error.retryable {
                        return Err(error);
                    }
                    failures += 1;
                    if failures >= 4 {
                        break;
                    }
                    delay = Duration::from_secs(std::cmp::min(10, failures * 2) as u64);
                }
            }
            tokio::time::sleep(delay).await;
        }
        match self.list_impl(session, parent, Some(credential)).await {
            Ok(files) => {
                let matches: Vec<&CloudFile> = files
                    .iter()
                    .filter(|file| {
                        file.id == body.str("fileId") && !file.is_directory
                    })
                    .collect();
                if matches.len() == 1 {
                    return Ok(UploadedOutcome::Listed((*matches[0]).clone()));
                }
            }
            Err(error) => {
                self.http.checkpoint()?;
                if !error.retryable {
                    return Err(error);
                }
            }
        }
        Err(AppError::new(
            "123 上传已提交，但暂未确认完成，请先刷新目标目录，避免重复上传",
        ))
    }

    async fn rename_impl(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::personal(session)?;
        self.operation(
            "/b/api/file/rename",
            as_json(&json!({
                "driveId": 0,
                "fileId": parse_i64(&file.id).unwrap_or(0),
                "fileName": name,
                "duplicate": 1,
                "event": "fileRename",
                "operatePlace": "right",
                "RequestSource": null,
            })),
            credential,
        )
        .await
    }

    async fn move_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::personal(session)?;
        let ids: Vec<Value> = files
            .iter()
            .map(|file| json!({"FileId": parse_i64(&file.id).unwrap_or(0)}))
            .collect();
        self.operation(
            "/b/api/file/mod_pid",
            as_json(&json!({
                "fileIdList": ids,
                "parentFileId": parse_i64(target).unwrap_or(0),
                "event": "fileMove",
                "operatePlace": 1,
                "RequestSource": null,
            })),
            credential,
        )
        .await
    }

    async fn delete_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        Self::personal(session)?;
        let entries: Vec<Value> = files
            .iter()
            .map(|file| {
                let parts = parts_json(&file.token);
                json!({
                    "FileId": parse_i64(&file.id).unwrap_or(0),
                    "FileName": file.name,
                    "Type": if file.is_directory { 1 } else { 0 },
                    "Size": file.size,
                    "S3KeyFlag": parts.str("s3"),
                    "Etag": parts.str("etag"),
                })
            })
            .collect();
        self.operation(
            "/b/api/file/trash",
            as_json(&json!({
                "driveId": 0,
                "fileTrashInfoList": entries,
                "operation": true,
                "event": "intoRecycle",
                "operatePlace": 1,
                "safeBox": false,
            })),
            credential,
        )
        .await
    }

    async fn save_share_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(session.mode == BrowseMode::Share, "请打开分享链接")?;
        require(!files.is_empty(), "请选择要转存的文件")?;
        for file in files {
            let parts = parts_json(&file.token);
            let node = parts
                .str("s3")
                .split('-')
                .next()
                .unwrap_or("")
                .to_string();
            let node_re = Regex::new(r"^[A-Za-z0-9]+$").unwrap();
            require(node_re.is_match(&node), "无法识别 123 分享节点")?;
            let file_id = parse_i64(&file.id).unwrap_or(0);
            let parent_id = parse_i64(target).unwrap_or(0);
            let body = json!({
                "fileList": [{
                    "fileID": file_id,
                    "fileId": file_id,
                    "size": file.size,
                    "etag": parts.str("etag"),
                    "type": if file.is_directory { 1 } else { 0 },
                    "parentFileID": parent_id,
                    "parentFileId": parent_id,
                    "fileName": file.name,
                    "driveID": 0,
                    "driveId": 0,
                    "s3keyFlag": parts.str("s3"),
                    "S3KeyFlag": parts.str("s3"),
                    "StorageNode": parts.str("storage"),
                }],
                "shareKey": session.meta("shareKey"),
                "sharePwd": session.meta("passcode"),
                "currentLevel": 1,
                "superAdmin": null,
            });
            let http = self.http.clone();
            let uuid = self.login_uuid();
            let node_for_url = node.clone();
            let json = self
                .authorized(credential, move |auth| {
                    let url = format!(
                        "https://{node_for_url}.mshare.123pan.cn/b/api/restful/goapi/v1/file/copy/save"
                    );
                    let headers = HashMap::from([
                        ("Authorization".to_string(), format!("Bearer {auth}")),
                        ("LoginUuid".to_string(), uuid.clone()),
                        ("platform".to_string(), "web".to_string()),
                        ("User-Agent".to_string(), DART_UA.to_string()),
                    ]);
                    let http = http.clone();
                    let body = encoded(&body);
                    async move {
                        http.request(
                            "POST",
                            &url,
                            Some(RequestBody::Text(body)),
                            &headers,
                            false,
                            Some("application/json; charset=utf-8"),
                        )
                        .await
                    }
                })
                .await?;
            self.check(&json)?;
            let task_id = json.obj("data").str("taskID");
            require(
                !task_id.is_empty() && task_id != "0",
                "123 转存未返回任务 ID",
            )?;
            self.poll_copy_save(&node, &task_id, credential).await?;
        }
        Ok(())
    }

    async fn poll_copy_save(
        &self,
        node: &str,
        task_id: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        for _ in 0..15 {
            self.http.checkpoint()?;
            tokio::time::sleep(self.task_delay).await;
            self.http.checkpoint()?;
            let http = self.http.clone();
            let uuid = self.login_uuid();
            let node_owned = node.to_string();
            let task_owned = task_id.to_string();
            let json = self
                .authorized(credential, move |auth| {
                    let url = query(
                        &format!(
                            "https://{node_owned}.mshare.123pan.cn/b/api/restful/goapi/v1/file/copy/save/get"
                        ),
                        &[("taskID", task_owned.clone())],
                    );
                    let headers = HashMap::from([
                        ("Authorization".to_string(), format!("Bearer {auth}")),
                        ("LoginUuid".to_string(), uuid.clone()),
                        ("platform".to_string(), "web".to_string()),
                        ("User-Agent".to_string(), DART_UA.to_string()),
                    ]);
                    let http = http.clone();
                    async move { http.request("GET", &url, None, &headers, false, None).await }
                })
                .await?;
            self.check(&json)?;
            let data = json.obj("data");
            let state = data.str("state").to_lowercase();
            let status = data.integer("status");
            let bad_state = matches!(state.as_str(), "failed" | "error" | "cancelled");
            let bad_status = matches!(status, 4 | 5 | -1);
            if bad_state || bad_status || data.integer("error_code") != 0 {
                let message = data.str("message");
                let message = if message.is_empty() {
                    "123 转存任务失败".to_string()
                } else {
                    message
                };
                return Err(AppError::new(message));
            }
            let done = data.boolean("finished")
                || matches!(status, 2 | 3)
                || matches!(state.as_str(), "success" | "done" | "2")
                || ["newFileId", "FileId", "fileId"]
                    .iter()
                    .any(|key| !data.str(key).is_empty());
            if done {
                return Ok(());
            }
        }
        Err(AppError::new("123 转存任务超时，请稍后刷新网盘确认"))
    }

    async fn create_share_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        Self::personal(session)?;
        require(!files.is_empty(), "请选择文件")?;
        let mut expiration = "2099-12-12T08:00:00+08:00".to_string();
        if let Some(days) = options.expiry_days {
            let date = Utc::now()
                + chrono::Duration::days(days)
                + chrono::Duration::hours(8);
            expiration = format!("{}+08:00", date.format("%Y-%m-%dT%H:%M:%S"));
        }
        let file_id_list = if files.len() == 1 {
            json!(parse_i64(&files[0].id).unwrap_or(0))
        } else {
            json!(files
                .iter()
                .map(|file| parse_i64(&file.id).unwrap_or(0))
                .collect::<Vec<_>>())
        };
        let mut body = json!({
            "driveId": 0,
            "fileIdList": file_id_list,
            "expiration": expiration,
            "shareName": options.title,
            "event": "shareCreate",
            "fileNum": files.len(),
            "shareModality": 4,
            "trafficLimitSwitch": 1,
            "trafficLimit": 0,
            "trafficSwitch": 1,
            "fillPwdSwitch": 0,
        });
        if let Some(passcode) = &options.passcode {
            if !passcode.is_empty() {
                if let Value::Object(map) = &mut body {
                    map.insert("sharePwd".to_string(), json!(passcode));
                }
            }
        }
        let json = self
            .post_auth(
                "https://yun.123pan.cn/b/api/share/create",
                "/b/api/share/create",
                as_json(&body),
                credential,
                "web",
                "3",
                false,
            )
            .await?;
        self.check(&json)?;
        let data = json.obj("data");
        let link_list = data.obj("shareLinkList");
        let first = match link_list.get("list") {
            Some(Value::Array(items)) => items.first().map(value_text).unwrap_or_default(),
            _ => String::new(),
        };
        let mut url = first;
        if url.is_empty() {
            url = link_list.str("standBy");
        }
        if url.is_empty() {
            let key = data.str("ShareKey");
            if !key.is_empty() {
                url = format!("https://www.123pan.com/s/{key}");
            }
        }
        require(!url.is_empty(), "123 没有返回分享链接")?;
        Ok(ShareCreation::new(
            url,
            options.passcode.clone().unwrap_or_default(),
            options.title.clone(),
        ))
    }

    async fn get_auth(&self, url: &str, path: &str, credential: &Credential) -> AppResult<Json> {
        let http = self.http.clone();
        let url_owned = url.to_string();
        let path_owned = path.to_string();
        self.authorized(credential, |token| {
            let headers = self.auth_headers(&token, &path_owned, "web", "3");
            let http = http.clone();
            let url = url_owned.clone();
            async move { http.request("GET", &url, None, &headers, false, None).await }
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn post_auth(
        &self,
        url: &str,
        path: &str,
        body: Json,
        credential: &Credential,
        device: &str,
        version: &str,
        read_only: bool,
    ) -> AppResult<Json> {
        let _ = read_only;
        let http = self.http.clone();
        let url_owned = url.to_string();
        let path_owned = path.to_string();
        let device_owned = device.to_string();
        let version_owned = version.to_string();
        let body_text = encoded(&body);
        self.authorized(credential, |token| {
            let mut headers =
                self.auth_headers(&token, &path_owned, &device_owned, &version_owned);
            // Dart passes `contentType` separately, which replaces the
            // header-map Content-Type; avoid sending two Content-Type headers.
            headers.remove("Content-Type");
            let http = http.clone();
            let url = url_owned.clone();
            let body = body_text.clone();
            async move {
                http.request(
                    "POST",
                    &url,
                    Some(RequestBody::Text(body)),
                    &headers,
                    false,
                    Some("application/json; charset=utf-8"),
                )
                .await
            }
        })
        .await
    }
}

#[async_trait]
impl CloudConnector for Pan123Connector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Pan123
    }

    fn provides_transfer_md5(&self) -> bool {
        true
    }

    fn can_rapid_transfer_to(&self, session: &BrowseSession) -> bool {
        session.can_manage_files()
    }

    async fn rapid_transfer(
        &self,
        session: &BrowseSession,
        parent: &str,
        file: &RapidTransferFile,
        credential: &Credential,
    ) -> AppResult<RapidTransferResult> {
        require(
            session.can_manage_files(),
            "请在个人网盘中执行秒传",
        )?;
        require(
            parse_i64(parent).is_some(),
            "123 目标目录无效",
        )?;
        let pre = self
            .file_post(
                "upload_request",
                as_json(&json!({
                    "driveId": 0,
                    "duplicate": 1,
                    "etag": file.md5,
                    "fileName": file.name,
                    "parentFileId": parse_i64(parent).unwrap_or(0),
                    "size": file.size,
                    "type": 0,
                })),
                credential,
            )
            .await?;
        self.http.checkpoint()?;
        if !pre.boolean("Reuse") {
            return Ok(RapidTransferResult::missed());
        }
        let info = pre.obj("Info");
        let mut id = info.str("FileId");
        if id.is_empty() {
            id = pre.str("FileId");
        }
        require(
            id.parse::<i64>().map(|value| value > 0).unwrap_or(false),
            "123 秒传回执无效，请刷新目标目录确认",
        )?;
        require(
            !info.contains_key("Size") || info.integer_or("Size", -1) == file.size,
            "123 秒传文件大小不一致",
        )?;
        require(
            info.str("Etag").is_empty()
                || content_md5(Some(&info.str("Etag"))) == Some(file.md5.clone()),
            "123 秒传文件校验值不一致",
        )?;
        require(
            info.str("ParentFileId").is_empty() || info.str("ParentFileId") == parent,
            "123 秒传目标目录不一致",
        )?;
        Ok(RapidTransferResult::reused(id))
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let data = self.user(credential).await?;
        self.quota(&data)
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        self.open_share_impl(link, credential).await
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        self.open_personal_impl(credential).await
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        self.list_impl(session, parent_id, credential).await
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        self.download_impl(session, file, credential).await
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        self.create_folder_impl(session, parent, name, credential)
            .await
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        self.upload_impl(session, parent, source, credential, on_progress)
            .await
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.rename_impl(session, file, name, credential).await
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.move_impl(session, files, target, credential).await
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        self.delete_impl(session, files, credential).await
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        self.create_share_impl(session, files, options, credential)
            .await
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.save_share_impl(session, files, target, credential)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(Pan123Connector::crc32("123456789"), "cbf43926");
        assert_eq!(Pan123Connector::crc32(""), "0");
    }

    #[test]
    fn make_sign_matches_reference_vectors() {
        assert_eq!(
            Pan123Connector::make_sign("/b/api/user/info", Some(1700000000), Some(1234567)),
            (
                "f2ac3dd".to_string(),
                "1700000000-1234567-b6459abb".to_string()
            )
        );
        assert_eq!(
            Pan123Connector::make_sign("/a", Some(0), Some(0)),
            ("6b61bf1b".to_string(), "0-0-cd2becbc".to_string())
        );
        assert_eq!(
            Pan123Connector::make_sign("/b/api/file/list/new", Some(1700000000), Some(9999999)),
            (
                "f2ac3dd".to_string(),
                "1700000000-9999999-6a99d4d6".to_string()
            )
        );
    }

    #[test]
    fn decode_download_url_handles_plain_and_wrapped() {
        let plain = "https://example.com/file?x=1";
        let encoded = base64::engine::general_purpose::STANDARD.encode(plain);
        assert_eq!(
            Pan123Connector::decode_download_url(&encoded),
            Some(plain.to_string())
        );
        assert_eq!(
            Pan123Connector::decode_download_url(&format!(
                "https://yun.123pan.cn/download?params={encoded}"
            )),
            Some(plain.to_string())
        );
        assert_eq!(Pan123Connector::decode_download_url(""), None);
        assert_eq!(
            Pan123Connector::decode_download_url(&base64::engine::general_purpose::STANDARD
                .encode("javascript:alert(1)")),
            None
        );
    }

    #[test]
    fn thumbnail_rewrites_small_variant_only() {
        let item = json!({"DownloadUrl": "https://img.example.com/a_24_24?foo=bar"});
        let thumb = Pan123Connector::thumbnail(&as_json(&item));
        assert!(thumb.contains("a_70_70"), "{thumb}");
        assert!(thumb.contains("w=70"), "{thumb}");
        assert!(thumb.contains("h=70"), "{thumb}");
        assert!(thumb.contains("trade_key=123pan-thumbnail"), "{thumb}");
        assert!(thumb.contains("foo=bar"), "{thumb}");

        let original = json!({"DownloadUrl": "https://img.example.com/original"});
        assert_eq!(Pan123Connector::thumbnail(&as_json(&original)), "");
        let flagged = json!({
            "DownloadUrl": "https://img.example.com/original?trade_key=123pan-thumbnail"
        });
        assert!(!Pan123Connector::thumbnail(&as_json(&flagged)).is_empty());
    }

    #[test]
    fn files_parse_md5_and_token() {
        let data = json!({
            "InfoList": {
                "list": [{
                    "FileId": "42",
                    "FileName": "video.mp4",
                    "Size": 123,
                    "Type": 0,
                    "ParentFileId": "7",
                    "Etag": "ABCDEF0123456789ABCDEF0123456789",
                    "S3KeyFlag": "abc-1",
                    "StorageNode": "node1",
                    "UpdateAt": "2024-01-01",
                    "DownloadUrl": "https://img.example.com/x_24_24"
                }]
            }
        });
        let files = Pan123Connector::files(&as_json(&data), "0").unwrap();
        assert_eq!(files.len(), 1);
        let file = &files[0];
        assert_eq!(file.id, "42");
        assert_eq!(file.name, "video.mp4");
        assert_eq!(file.parent_id, "7");
        assert_eq!(file.hash_type.as_deref(), Some("md5"));
        assert_eq!(
            file.hash_value.as_deref(),
            Some("ABCDEF0123456789ABCDEF0123456789")
        );
        let parts = parts_json(&file.token);
        assert_eq!(parts.str("s3"), "abc-1");
        assert_eq!(parts.str("etag"), "ABCDEF0123456789ABCDEF0123456789");
        assert_eq!(parts.str("storage"), "node1");
        assert!(!file.thumbnail_url.is_empty());
    }

    #[test]
    fn files_reject_incomplete_payload() {
        let data = as_json(&json!({"InfoList": {}}));
        let error = Pan123Connector::files(&data, "0").unwrap_err();
        assert_eq!(error.message, "123 文件列表响应不完整，请刷新重试");
    }

    #[test]
    fn check_maps_error_codes() {
        let http = JsonHttp::new();
        let connector = Pan123Connector::new(http);
        let expired = connector
            .check(&as_json(&json!({"code": 20101})))
            .unwrap_err();
        assert!(expired.is_login_required());
        assert_eq!(expired.message, "123 登录已失效，请重新登录");
        let limited = connector
            .check(&as_json(&json!({"code": 100011})))
            .unwrap_err();
        assert_eq!(limited.status, Some(429));
        assert!(limited.retryable);
        assert_eq!(limited.message, "123 请求过于频繁，请稍后重试");
        let other = connector
            .check(&as_json(&json!({"code": 5, "message": "boom"})))
            .unwrap_err();
        assert_eq!(other.message, "boom");
        let other_default = connector
            .check(&as_json(&json!({"code": 7})))
            .unwrap_err();
        assert_eq!(other_default.message, "123 请求失败（code=7）");
    }
}
