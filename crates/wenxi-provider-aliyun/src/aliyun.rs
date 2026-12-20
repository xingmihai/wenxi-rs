//! Port of `lib/data/providers/aliyun.dart` and `aliyun_playback.dart`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use wenxi_core::aliyun_share::AliyunShareLink;
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::file_types::{file_kind, FileKind};
use wenxi_core::json::{as_json, encoded, query, Json, JsonExt};
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform, CloudSpace,
    Credential, DownloadCleanup, DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgressCallback};
use wenxi_http::{headers, HttpResult, JsonHttp, RequestBody};

use crate::aliyun_signature::AliyunSignature;
use crate::upload::UploadIo;
use crate::util::*;
use crate::LoginResult;

pub const API: &str = "https://api.aliyundrive.com";
pub const WEB: &str = "https://www.alipan.com";
pub const DOWNLOAD_CANARY: &str = "client=Android,app=adrive,version=v4.1.0";
pub const DOWNLOAD_REFERER: &str = "https://www.aliyundrive.com/";
pub const USER_AGENT: &str = DESKTOP_USER_AGENT;
const FAST_TRANSFER_CANARY: &str = "client=web,app=adrive,version=v0.0.1";
const FAST_TRANSFER_ERRORS: &[&str] = &[
    "ShareExpired",
    "ShareNotFound",
    "SharePunished",
    "ShareMaxSaveUserCountExceed",
    "ShareNoValidFile",
    "ShareTokenExpired",
    "ShareTokenInvalid",
    "ShareTokenlnvalid",
];
const LIST_RETRY_DELAYS: [u64; 3] = [2, 5, 10];
const AUTH_ERROR_CODES: &[&str] = &[
    "AccessTokenInvalid",
    "AccessTokenExpired",
    "InvalidAccessToken",
];
const DEVICE_ERROR_CODES: &[&str] = &[
    "DeviceSessionSignatureInvalid",
    "UserDeviceOffline",
    "DeviceSessionNotFound",
    "SignatureInvalid",
    "InvalidDeviceSession",
];

/// Internal error carrying the Dart `AliyunApiException` fields.
#[derive(Debug, Clone)]
pub(crate) enum AliyunFailure {
    Login(String),
    Api {
        message: String,
        code: String,
        status: Option<u16>,
        retry_after: String,
    },
    App(AppError),
}

impl From<AppError> for AliyunFailure {
    fn from(value: AppError) -> Self {
        Self::App(value)
    }
}

impl From<AliyunFailure> for AppError {
    fn from(value: AliyunFailure) -> Self {
        match value {
            AliyunFailure::Login(message) => AppError::login_required(message),
            AliyunFailure::Api {
                message,
                status,
                retry_after,
                ..
            } => {
                let mut error = AppError::new(message);
                error.status = status;
                error.retry_after = retry_after;
                error
            }
            AliyunFailure::App(error) => error,
        }
    }
}

type AliResult<T> = Result<T, AliyunFailure>;

fn api_failure(
    message: impl Into<String>,
    code: impl Into<String>,
    status: Option<u16>,
    retry_after: impl Into<String>,
) -> AliyunFailure {
    AliyunFailure::Api {
        message: message.into(),
        code: code.into(),
        status,
        retry_after: retry_after.into(),
    }
}

fn auth_error(response: &HttpResult, data: &Json) -> bool {
    let code = data.str("code");
    (response.status == 401 && !FAST_TRANSFER_ERRORS.contains(&code.as_str()))
        || AUTH_ERROR_CODES.contains(&code.as_str())
}

fn device_error(data: &Json) -> bool {
    DEVICE_ERROR_CODES.contains(&data.str("code").as_str())
}

fn error_message(code: &str, data: &Json, status: u16) -> String {
    let fixed = match code {
        "InvalidResource.SharePwd" => Some("阿里分享提取码错误或缺失"),
        "ShareLink.Cancelled" => Some("阿里分享已取消"),
        "ShareLink.Expired" => Some("阿里分享已过期"),
        "ShareLink.Forbidden" => Some("阿里分享不可访问"),
        "NotFound.ShareLink" => Some("阿里分享不存在或已失效"),
        "ShareExpired" => Some("阿里快传链接已过期，请让分享者重新发送"),
        "ShareNotFound" => Some("阿里快传链接不存在或已取消"),
        "SharePunished" => Some("阿里快传文件暂不可访问"),
        "ShareMaxSaveUserCountExceed" => Some("阿里快传保存人数已达上限"),
        "ShareNoValidFile" => Some("阿里快传中已没有可保存的文件"),
        "ShareTokenExpired" | "ShareTokenInvalid" | "ShareTokenlnvalid" => {
            Some("阿里快传凭据已失效，请刷新链接后重试")
        }
        "NotFound.FileId" => Some("阿里云盘文件已移动或删除"),
        "QuotaExhausted.Drive" => Some("阿里云盘空间不足"),
        "ForbiddenFileInTheRecycleBin" => Some("文件已在回收站中"),
        "DeviceSessionSignatureInvalid" | "UserDeviceOffline" => {
            Some("阿里设备会话已失效，请重新登录")
        }
        _ => None,
    };
    if let Some(message) = fixed {
        return message.to_string();
    }
    let display = data.str("display_message");
    if !display.is_empty() {
        return display;
    }
    let message = data.str("message");
    if !message.is_empty() {
        return message;
    }
    if code.is_empty() {
        format!("阿里云盘请求失败（HTTP {status}）")
    } else {
        format!("阿里云盘请求失败（HTTP {status}，{code}）")
    }
}

fn checked(response: &HttpResult, data: Json, success_codes: &[&str]) -> AliResult<Json> {
    if auth_error(response, &data) {
        return Err(AliyunFailure::Login(
            "阿里云盘登录已过期，请重新网页登录".into(),
        ));
    }
    let code = data.str("code");
    let failed = !response.successful()
        || (!code.is_empty() && !success_codes.contains(&code.as_str()))
        || data.get("success") == Some(&Value::Bool(false));
    if failed {
        return Err(api_failure(
            error_message(&code, &data, response.status),
            code,
            Some(response.status),
            response.header("retry-after"),
        ));
    }
    Ok(data)
}

fn base_headers() -> HashMap<String, String> {
    // `Content-Type: application/json; charset=utf-8` is supplied by
    // `JsonHttp::post_json`; heading it here too would append a duplicate
    // Content-Type header in reqwest.
    headers(&[
        ("User-Agent", USER_AGENT),
        ("Referer", "https://www.alipan.com/"),
        ("Origin", WEB),
        ("X-Canary", "client=web,app=adrive,version=v6.8.12"),
    ])
}

fn headers_for(
    session: Option<&TokenSession>,
    share_token: &str,
    signature: Option<&str>,
    canary: Option<&str>,
) -> HashMap<String, String> {
    let mut map = base_headers();
    if let Some(canary) = canary {
        map.insert("X-Canary".to_string(), canary.to_string());
    }
    map.insert("X-Request-Id".to_string(), wenxi_core::models::new_id());
    if let Some(session) = session {
        map.insert(
            "Authorization".to_string(),
            format!("Bearer {}", session.access()),
        );
        map.insert("X-Device-Id".to_string(), session.field("deviceId"));
        let chosen = match signature {
            Some(value) => value.to_string(),
            None => session.field("signature"),
        };
        if !chosen.is_empty() {
            map.insert("X-Signature".to_string(), chosen);
        }
    }
    if !share_token.is_empty() {
        map.insert("X-Share-Token".to_string(), share_token.to_string());
    }
    map
}

#[derive(Debug, Clone)]
pub(crate) struct TokenSession {
    pub(crate) credential: Credential,
    pub(crate) managed: bool,
    key: String,
}

impl TokenSession {
    pub(crate) fn access(&self) -> String {
        self.credential.field("accessToken")
    }

    pub(crate) fn refresh(&self) -> String {
        self.credential.field("refreshToken")
    }

    pub(crate) fn field(&self, key: &str) -> String {
        self.credential.field(key)
    }
}

fn same_web_token_session(expected: &Credential, current: &Credential) -> bool {
    if expected.updated_at != current.updated_at || expected.label != current.label {
        return false;
    }
    let expected_user = expected.field("userId");
    let current_user = current.field("userId");
    expected_user.is_empty() || current_user.is_empty() || expected_user == current_user
}

fn session_key(credential: &Credential) -> String {
    let user = credential.field("userId");
    if user.is_empty() {
        format!("{}:p:{}", credential.label, credential.primary())
    } else {
        format!("{}:u:{}", credential.label, user)
    }
}

/// In-memory replacement for Dart's `TokenSessions` + `CredentialStore`.
/// The Rust `CloudConnector` trait receives a credential per call, so refreshed
/// tokens are kept in this connector-scoped map and resolved by account owner.
pub(crate) struct AliyunSessions {
    http: JsonHttp,
    entries: Mutex<HashMap<String, Credential>>,
    pub(crate) gate: tokio::sync::Mutex<()>,
}

impl AliyunSessions {
    pub(crate) fn new(http: JsonHttp) -> Self {
        Self {
            http,
            entries: Mutex::new(HashMap::new()),
            gate: tokio::sync::Mutex::new(()),
        }
    }

    fn find_entry(
        entries: &HashMap<String, Credential>,
        credential: &Credential,
    ) -> Option<(String, Credential)> {
        let user = credential.field("userId");
        if !user.is_empty() {
            for (key, value) in entries.iter() {
                if value.label == credential.label && value.field("userId") == user {
                    return Some((key.clone(), value.clone()));
                }
            }
        }
        if !credential.primary().is_empty() {
            for (key, value) in entries.iter() {
                if value.label == credential.label
                    && (value.primary() == credential.primary()
                        || value.field("refreshToken") == credential.field("refreshToken"))
                {
                    return Some((key.clone(), value.clone()));
                }
            }
        }
        let matching: Vec<(&String, &Credential)> = entries
            .iter()
            .filter(|(_, value)| value.label == credential.label)
            .collect();
        if matching.len() == 1 {
            return Some((matching[0].0.clone(), matching[0].1.clone()));
        }
        None
    }

    pub(crate) fn open(
        &self,
        credential: &Credential,
        candidate: bool,
    ) -> AliResult<TokenSession> {
        if candidate {
            return Ok(TokenSession {
                credential: credential.clone(),
                managed: false,
                key: session_key(credential),
            });
        }
        let mut session = {
            let mut entries = self.entries.lock().unwrap();
            let found = Self::find_entry(&entries, credential);
            let (key, stored) = match found {
                Some((old_key, existing)) => {
                    if credential.updated_at > existing.updated_at {
                        let new_key = session_key(credential);
                        entries.remove(&old_key);
                        entries.insert(new_key.clone(), credential.clone());
                        (new_key, credential.clone())
                    } else {
                        (old_key, existing)
                    }
                }
                None => {
                    let key = session_key(credential);
                    entries.insert(key.clone(), credential.clone());
                    (key, credential.clone())
                }
            };
            TokenSession {
                credential: stored,
                managed: true,
                key,
            }
        };
        self.checkpoint(&mut session)?;
        Ok(session)
    }

    pub(crate) fn checkpoint(&self, session: &mut TokenSession) -> AliResult<()> {
        self.http.checkpoint().map_err(AliyunFailure::App)?;
        if !session.managed {
            return Ok(());
        }
        let found = {
            let entries = self.entries.lock().unwrap();
            let any_label = entries
                .values()
                .any(|value| value.label == session.credential.label);
            let matched = entries
                .iter()
                .find(|(_, value)| {
                    value.label == session.credential.label
                        && same_web_token_session(&session.credential, value)
                })
                .map(|(key, value)| (key.clone(), value.clone()));
            (matched, any_label)
        };
        match found {
            (Some((key, current)), _) => {
                session.credential = current;
                session.key = key;
                Ok(())
            }
            (None, true) => Err(AliyunFailure::App(AppError::new(
                "阿里账号已变化，请重新打开文件列表",
            ))),
            (None, false) => Err(AliyunFailure::Login(
                "阿里账号已移除，请重新登录".into(),
            )),
        }
    }

    pub(crate) fn expired(&self, session: &TokenSession) -> bool {
        let expiry = session
            .field("expiresAt")
            .parse::<i64>()
            .ok()
            .unwrap_or_else(|| jwt_expiry_ms(&session.access()));
        let access = session.access();
        access.is_empty() || (expiry > 0 && expiry <= now_ms() + 60_000)
    }

    pub(crate) async fn fresh(
        &self,
        session: &mut TokenSession,
        force: bool,
        rejected_access: Option<&str>,
    ) -> AliResult<()> {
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
            return Err(AliyunFailure::Login(
                "阿里登录已过期，请重新网页登录".into(),
            ));
        }
        self.renew(session).await?;
        self.checkpoint(session)
    }

    pub(crate) async fn renew(&self, session: &mut TokenSession) -> AliResult<()> {
        let body = json!({
            "refresh_token": session.refresh(),
            "grant_type": "refresh_token",
        });
        let response = self
            .http
            .post_json(
                "https://auth.aliyundrive.com/v2/account/token",
                &body,
                &headers_for(None, "", None, None),
            )
            .await
            .map_err(AliyunFailure::App)?;
        self.checkpoint(session)?;
        if response.status == 400 || response.status == 401 {
            return Err(AliyunFailure::Login(
                "阿里云盘登录凭据已失效，请重新网页登录".into(),
            ));
        }
        let data = response.json().map_err(AliyunFailure::App)?;
        if data.str("code") == "InvalidParameter.RefreshToken" {
            return Err(AliyunFailure::Login(
                "阿里云盘登录凭据已失效，请重新网页登录".into(),
            ));
        }
        let data = checked(&response, data, &["0"])?;
        let fields = self.refreshed_fields(session, &data)?;
        self.update(session, fields).await
    }

    fn refreshed_fields(
        &self,
        session: &TokenSession,
        data: &Json,
    ) -> AliResult<HashMap<String, String>> {
        let mut access = data.str("access_token");
        if access.is_empty() {
            access = data.str("accessToken");
        }
        let mut refresh = data.str("refresh_token");
        if refresh.is_empty() {
            refresh = data.str("refreshToken");
        }
        if refresh.is_empty() {
            refresh = session.refresh();
        }
        require(valid_token(&access), "阿里未返回有效登录凭据")?;
        require(
            refresh.is_empty() || valid_token(&refresh),
            "阿里返回的续期凭据无效",
        )?;
        let mut expire_text = data.str("expire_time");
        if expire_text.is_empty() {
            expire_text = data.str("expires_at");
        }
        let mut expires = epoch_milliseconds(&expire_text);
        let mut seconds = data.integer("expires_in");
        if seconds == 0 {
            seconds = data.integer("expiresIn");
        }
        if expires == 0 && seconds > 0 {
            expires = now_ms() + seconds * 1000;
        }
        if expires == 0 {
            expires = jwt_expiry_ms(&access);
        }
        let mut fields = HashMap::new();
        fields.insert("primary".to_string(), refresh.clone());
        fields.insert("accessToken".to_string(), access.clone());
        fields.insert("refreshToken".to_string(), refresh);
        fields.insert("expiresAt".to_string(), expires.to_string());
        let mut user = data.str("user_id");
        if user.is_empty() {
            user = data.str("sub");
        }
        if !user.is_empty() {
            fields.insert("userId".to_string(), user);
        }
        let mut nickname = data.str("nick_name");
        if nickname.is_empty() {
            nickname = data.str("nickname");
        }
        if !nickname.is_empty() {
            fields.insert("nickname".to_string(), nickname);
        }
        for (source, target) in [
            ("default_drive_id", "defaultDriveId"),
            ("resource_drive_id", "resourceDriveId"),
            ("backup_drive_id", "backupDriveId"),
        ] {
            let value = data.str(source);
            if !value.is_empty() {
                fields.insert(target.to_string(), value);
            }
        }
        Ok(fields)
    }

    pub(crate) async fn update(
        &self,
        session: &mut TokenSession,
        fields: HashMap<String, String>,
    ) -> AliResult<()> {
        for _ in 0..3 {
            self.checkpoint(session)?;
            let previous = session.credential.clone();
            if let Some(user) = fields.get("userId") {
                if !user.is_empty()
                    && !previous.field("userId").is_empty()
                    && *user != previous.field("userId")
                {
                    return Err(AliyunFailure::App(AppError::new(
                        "阿里返回的账号不一致，请重新登录",
                    )));
                }
            }
            let updated = previous.with_fields_preserve(fields.clone());
            if !session.managed {
                session.credential = updated;
                return Ok(());
            }
            let old_key = session.key.clone();
            let new_key = session_key(&updated);
            {
                let mut entries = self.entries.lock().unwrap();
                entries.remove(&old_key);
                entries.insert(new_key.clone(), updated.clone());
            }
            session.key = new_key;
            session.credential = updated;
            return Ok(());
        }
        Err(AliyunFailure::App(AppError::new(
            "阿里登录信息保存失败，请重试",
        )))
    }
}

struct ListRead {
    pages: usize,
    items: usize,
    retries: usize,
}

struct ListState {
    idle_at: Option<Instant>,
    pause: Duration,
    cooling_down: bool,
}

pub struct AliyunConnector {
    http: JsonHttp,
    sessions: Arc<AliyunSessions>,
    playback: Arc<AliyunPlaybackApi>,
    task_delay: Duration,
    list_request_interval: Duration,
    album_lookup_timeout: Duration,
    list_gate: tokio::sync::Mutex<()>,
    list_state: Mutex<ListState>,
    album_gate: tokio::sync::Mutex<()>,
    album_retry_after: Mutex<HashMap<String, i64>>,
}

impl AliyunConnector {
    pub fn new(http: JsonHttp) -> Self {
        let sessions = Arc::new(AliyunSessions::new(http.clone()));
        let playback = Arc::new(AliyunPlaybackApi::new(http.clone(), sessions.clone()));
        Self {
            http,
            sessions,
            playback,
            task_delay: Duration::from_millis(750),
            list_request_interval: Duration::from_secs(1),
            album_lookup_timeout: Duration::from_secs(5),
            list_gate: tokio::sync::Mutex::new(()),
            list_state: Mutex::new(ListState {
                idle_at: None,
                pause: Duration::ZERO,
                cooling_down: false,
            }),
            album_gate: tokio::sync::Mutex::new(()),
            album_retry_after: Mutex::new(HashMap::new()),
        }
    }

    fn personal(session: &BrowseSession) -> AliResult<()> {
        require(session.can_manage_files(), "请在个人网盘中执行此操作")?;
        Ok(())
    }

    async fn device(
        &self,
        session: &mut TokenSession,
        rejected: Option<&str>,
    ) -> AliResult<()> {
        let _guard = self.sessions.gate.lock().await;
        self.sessions.checkpoint(session)?;
        if let Some(rejected) = rejected {
            if !session.field("signature").is_empty()
                && rejected != session.field("deviceSessionId")
            {
                return Ok(());
            }
        }
        if rejected.is_none()
            && !session.field("signature").is_empty()
            && session
                .field("sessionExpiresAt")
                .parse::<i64>()
                .map(|value| value > now_ms() + 60_000)
                .unwrap_or(false)
        {
            return Ok(());
        }
        require(
            !session.field("userId").is_empty(),
            "阿里云盘未返回账号标识，请重新登录",
        )?;
        if session.field("deviceId").is_empty()
            || session.field("devicePrivateKey").is_empty()
        {
            let mut fields = HashMap::new();
            if session.field("deviceId").is_empty() {
                fields.insert("deviceId".to_string(), wenxi_core::models::new_id());
            }
            if session.field("devicePrivateKey").is_empty() {
                fields.insert(
                    "devicePrivateKey".to_string(),
                    AliyunSignature::private_key(),
                );
            }
            self.sessions.update(session, fields).await?;
        }
        let (signature, public_key) = AliyunSignature::sign(
            &session.field("devicePrivateKey"),
            &session.field("deviceId"),
            &session.field("userId"),
            0,
        )?;
        for attempt in 0..2 {
            let body = json!({
                "deviceName": "AsterLink",
                "modelName": "Windows网页版",
                "pubKey": public_key,
            });
            let response = self
                .http
                .post_json(
                    &format!("{API}/users/v1/users/device/create_session"),
                    &body,
                    &headers_for(Some(session), "", Some(&signature), None),
                )
                .await
                .map_err(AliyunFailure::App)?;
            self.sessions.checkpoint(session)?;
            let data = match response.json() {
                Ok(data) => data,
                Err(error) => {
                    if response.status != 401 {
                        return Err(AliyunFailure::App(error));
                    }
                    Json::new()
                }
            };
            if auth_error(&response, &data) && attempt == 0 && !session.refresh().is_empty() {
                self.sessions.renew(session).await?;
                continue;
            }
            let data = checked(&response, data, &["0"])?;
            require(
                data.boolean("result"),
                "阿里设备会话创建失败，请在官网检查已登录设备后重新登录",
            )?;
            let mut fields = HashMap::new();
            fields.insert("signature".to_string(), signature.clone());
            fields.insert(
                "deviceSessionId".to_string(),
                wenxi_core::models::new_id(),
            );
            fields.insert(
                "sessionExpiresAt".to_string(),
                (now_ms() + 25 * 60 * 1000).to_string(),
            );
            self.sessions.update(session, fields).await?;
            return Ok(());
        }
        Err(AliyunFailure::App(AppError::new(
            "阿里设备会话创建失败，请在官网检查已登录设备后重新登录",
        )))
    }

    #[allow(clippy::too_many_arguments)]
    async fn post(
        &self,
        path: &str,
        body: Json,
        mut session: Option<&mut TokenSession>,
        read: bool,
        signed: bool,
        share_token: &str,
        canary: Option<&str>,
        success_codes: &[&str],
    ) -> AliResult<Json> {
        let _ = read; // Dart's read/mutation split is a retry-scope hint only.
        if let Some(current) = session.as_deref_mut() {
            self.sessions.fresh(current, false, None).await?;
            if signed {
                self.device(current, None).await?;
            }
        }
        let mut renewed = false;
        let mut device_renewed = false;
        for _ in 0..3 {
            if let Some(current) = session.as_deref_mut() {
                self.sessions.checkpoint(current)?;
            }
            let (access, device_session) = match session.as_deref() {
                Some(current) => (current.access(), current.field("deviceSessionId")),
                None => (String::new(), String::new()),
            };
            let request_headers = headers_for(
                session.as_deref(),
                share_token,
                if signed { None } else { Some("") },
                canary,
            );
            let url = if path.starts_with("https://") {
                path.to_string()
            } else {
                format!("{API}{path}")
            };
            let response = self
                .http
                .post_json(&url, &Value::Object(body.clone()), &request_headers)
                .await
                .map_err(AliyunFailure::App)?;
            if let Some(current) = session.as_deref_mut() {
                self.sessions.checkpoint(current)?;
            }
            let data = match response.json() {
                Ok(data) => data,
                Err(_) => {
                    if response.status != 401 {
                        return Err(api_failure(
                            format!("阿里云盘接口返回异常（HTTP {}）", response.status),
                            "InvalidResponse",
                            Some(response.status),
                            response.header("retry-after"),
                        ));
                    }
                    Json::new()
                }
            };
            if auth_error(&response, &data) && session.is_some() && !renewed {
                renewed = true;
                let current = session.as_deref_mut().unwrap();
                self.sessions
                    .fresh(current, true, Some(&access))
                    .await?;
                continue;
            }
            if device_error(&data) && session.is_some() && signed && !device_renewed {
                device_renewed = true;
                let current = session.as_deref_mut().unwrap();
                self.device(current, Some(&device_session)).await?;
                continue;
            }
            return checked(&response, data, success_codes);
        }
        Err(AliyunFailure::Login(
            "阿里云盘会话失效，请重新网页登录".into(),
        ))
    }

    async fn session(&self, credential: &Credential) -> AliResult<TokenSession> {
        let mut session = self.sessions.open(credential, false)?;
        self.sessions.fresh(&mut session, false, None).await?;
        if session.field("userId").is_empty() {
            self.drive_info(&mut session).await?;
        }
        Ok(session)
    }

    async fn drive_info(&self, session: &mut TokenSession) -> AliResult<Json> {
        let data = self
            .post(
                "https://user.aliyundrive.com/v2/user/get",
                Json::new(),
                Some(session),
                true,
                false,
                "",
                None,
                &["0"],
            )
            .await?;
        require(
            !data.str("user_id").is_empty(),
            "阿里云盘账号信息缺失",
        )?;
        let mut fields = HashMap::new();
        fields.insert("userId".to_string(), data.str("user_id"));
        let mut nickname = data.str("nick_name");
        if nickname.is_empty() {
            nickname = data.str("name");
        }
        if !nickname.is_empty() {
            fields.insert("nickname".to_string(), nickname);
        }
        for (source, target) in [
            ("default_drive_id", "defaultDriveId"),
            ("resource_drive_id", "resourceDriveId"),
            ("backup_drive_id", "backupDriveId"),
        ] {
            let value = data.str(source);
            if !value.is_empty() {
                fields.insert(target.to_string(), value);
            }
        }
        self.sessions.update(session, fields).await?;
        Ok(data)
    }

    async fn account_for(&self, session: &mut TokenSession) -> AliResult<CloudAccount> {
        let info = self.drive_info(session).await?;
        let data = self
            .post(
                "/v2/databox/get_personal_info",
                Json::new(),
                Some(session),
                true,
                true,
                "",
                None,
                &["0"],
            )
            .await?;
        let space = data.obj("personal_space_info");
        require(
            space.contains_key("used_size") && space.contains_key("total_size"),
            "阿里云盘未返回有效容量信息",
        )?;
        let mut nickname = info.str("nick_name");
        if nickname.is_empty() {
            nickname = info.str("name");
        }
        if nickname.is_empty() {
            nickname = session.field("nickname");
        }
        if nickname.is_empty() {
            nickname = "阿里云盘用户".to_string();
        }
        Ok(CloudAccount::new(
            nickname,
            space.integer("used_size"),
            space.integer("total_size"),
        ))
    }

    async fn account_impl(&self, credential: &Credential) -> AliResult<CloudAccount> {
        let mut session = self.session(credential).await?;
        self.account_for(&mut session).await
    }

    pub async fn authenticate(&self, credential: &Credential) -> AppResult<LoginResult> {
        let mut session = self
            .sessions
            .open(credential, true)
            .map_err(AppError::from)?;
        self.sessions
            .fresh(&mut session, false, None)
            .await
            .map_err(AppError::from)?;
        if session.field("userId").is_empty() {
            self.drive_info(&mut session)
                .await
                .map_err(AppError::from)?;
        }
        let account = self
            .account_for(&mut session)
            .await
            .map_err(AppError::from)?;
        Ok(LoginResult {
            credential: session.credential.clone(),
            account,
        })
    }

    async fn album_lookup(&self, session: &mut TokenSession) -> AliResult<()> {
        let data = self
            .post(
                "/adrive/v1/user/albums_info",
                Json::new(),
                Some(session),
                true,
                true,
                "",
                None,
                &["0", "200"],
            )
            .await?;
        let data = data.obj("data");
        require(
            matches!(data.get("driveId"), Some(Value::String(_))),
            "阿里云盘未返回有效相册空间",
        )?;
        let mut fields = HashMap::new();
        fields.insert("albumDriveId".to_string(), data.str("driveId"));
        fields.insert("albumDriveCheckedAt".to_string(), now_ms().to_string());
        self.sessions.update(session, fields).await?;
        let owner = session.field("userId");
        self.album_retry_after.lock().unwrap().remove(&owner);
        Ok(())
    }

    async fn album_info(&self, session: &mut TokenSession) -> AliResult<()> {
        let _guard = self.album_gate.lock().await;
        self.sessions.checkpoint(session)?;
        let now = now_ms();
        let owner = session.field("userId");
        if let Ok(checked) = session.field("albumDriveCheckedAt").parse::<i64>() {
            if now >= checked && now - checked < 300_000 {
                return Ok(());
            }
        }
        if self
            .album_retry_after
            .lock()
            .unwrap()
            .get(&owner)
            .copied()
            .unwrap_or(0)
            > now
        {
            return Ok(());
        }
        let lookup = tokio::time::timeout(self.album_lookup_timeout, self.album_lookup(session));
        match lookup.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                if matches!(error, AliyunFailure::Login(_)) {
                    return Err(error);
                }
                self.sessions.checkpoint(session)?;
                self.album_retry_after
                    .lock()
                    .unwrap()
                    .insert(owner, now_ms() + 30_000);
                Ok(())
            }
            Err(_) => {
                self.sessions.checkpoint(session)?;
                self.album_retry_after
                    .lock()
                    .unwrap()
                    .insert(owner, now_ms() + 30_000);
                Ok(())
            }
        }
    }

    fn spaces(&self, session: &TokenSession) -> AliResult<Vec<CloudSpace>> {
        let backup = {
            let value = session.field("backupDriveId");
            if value.is_empty() {
                session.field("defaultDriveId")
            } else {
                value
            }
        };
        let pairs = [
            (session.field("resourceDriveId"), "资源库"),
            (backup, "备份盘"),
            (session.field("defaultDriveId"), "个人盘"),
            (session.field("albumDriveId"), "相册"),
        ];
        let mut result = Vec::new();
        let mut ids = HashSet::new();
        for (id, name) in pairs {
            if !id.is_empty() && ids.insert(id.clone()) {
                result.push(CloudSpace {
                    id,
                    name: name.to_string(),
                });
            }
        }
        require(!result.is_empty(), "阿里云盘未返回可用存储空间")?;
        Ok(result)
    }

    fn browse(&self, space: &CloudSpace) -> BrowseSession {
        let mut session = BrowseSession::new(
            CloudPlatform::Aliyun,
            BrowseMode::Personal,
            format!("阿里云盘 · {}", space.name),
            "root",
        );
        session
            .metadata
            .insert("driveId".to_string(), space.id.clone());
        session
            .metadata
            .insert("driveName".to_string(), space.name.clone());
        session
    }

    async fn personal_spaces_impl(&self, credential: &Credential) -> AliResult<Vec<CloudSpace>> {
        let mut session = self.session(credential).await?;
        self.drive_info(&mut session).await?;
        self.album_info(&mut session).await?;
        self.spaces(&session)
    }

    fn drive(&self, session: &BrowseSession, token: &TokenSession) -> AliResult<String> {
        let id = session.personal_space_id();
        let valid = !id.is_empty() && self.spaces(token)?.iter().any(|space| space.id == id);
        require(valid, "阿里存储空间不属于当前账号，请重新打开网盘")?;
        Ok(id)
    }

    fn destination(
        &self,
        target: &str,
        token: &TokenSession,
        fallback_drive: Option<&str>,
    ) -> AliResult<(String, String)> {
        let parts: Vec<&str> = target.split(':').collect();
        let (drive, parent) = if parts.len() == 3 && parts[0] == "aliyun" {
            (
                dart_decode_component(parts[1]),
                dart_decode_component(parts[2]),
            )
        } else {
            let fallback = fallback_drive.unwrap_or("");
            let drive = if fallback.is_empty() {
                self.spaces(token)?
                    .first()
                    .map(|space| space.id.clone())
                    .unwrap_or_default()
            } else {
                fallback.to_string()
            };
            (drive, target.to_string())
        };
        require(
            !parent.is_empty() && self.spaces(token)?.iter().any(|space| space.id == drive),
            "阿里目标目录信息无效",
        )?;
        Ok((drive, parent))
    }

    async fn share_token(&self, session: &BrowseSession) -> AliResult<String> {
        let mut id = session.meta("shareId");
        if id.is_empty() {
            if let Some(link) = &session.source_link {
                id = link.share_id.clone().unwrap_or_default();
            }
        }
        require(!id.is_empty(), "阿里分享信息缺失，请重新解析")?;
        let passcode = session
            .source_link
            .as_ref()
            .and_then(|link| link.passcode.clone())
            .unwrap_or_else(|| session.meta("passcode"));
        let data = self
            .post(
                "/v2/share_link/get_share_token",
                as_json(&json!({"share_id": id, "share_pwd": passcode})),
                None,
                true,
                true,
                "",
                None,
                &["0"],
            )
            .await?;
        let token = data.str("share_token");
        require(!token.is_empty(), "阿里未返回分享凭据，请检查提取码")?;
        Ok(token)
    }

    async fn fast_transfer_info(&self, id: &str) -> AliResult<Json> {
        require(!id.is_empty(), "阿里快传信息缺失，请重新解析")?;
        let data = self
            .post(
                "/adrive/v1/share/getByAnonymous",
                as_json(&json!({"share_id": id})),
                None,
                true,
                true,
                "",
                Some(FAST_TRANSFER_CANARY),
                &["0"],
            )
            .await?;
        let valid_items = match data.get("preview_file_list") {
            Some(Value::Array(items)) => {
                !items.is_empty() && items.iter().all(|item| item.is_object())
            }
            _ => false,
        };
        require(
            data.str("share_id") == id && valid_items,
            "阿里快传未返回有效文件信息，请刷新链接后重试",
        )?;
        Ok(data)
    }

    fn file(data: &Json, parent: &str) -> AliResult<CloudFile> {
        let (hash_type, hash_value) = cloud_checksum(
            &data.str_or("content_hash_name", "sha1"),
            &data.str("content_hash"),
        );
        require(
            !data.str("file_id").is_empty() && !data.str("name").is_empty(),
            "阿里云盘返回的文件信息不完整",
        )?;
        let mut modified = data.str("updated_at");
        if modified.is_empty() {
            modified = data.str("created_at");
        }
        let mut parent_id = data.str("parent_file_id");
        if parent_id.is_empty() {
            parent_id = parent.to_string();
        }
        Ok(CloudFile {
            id: data.str("file_id"),
            name: data.str("name"),
            display_name: data.str("name"),
            size: data.integer("size"),
            is_directory: data.str("type") == "folder",
            parent_id,
            token: String::new(),
            modified_at: modified,
            hash_type,
            hash_value,
            thumbnail_url: data.str("thumbnail"),
        })
    }

    async fn open_share_impl(&self, link: &ParsedLink) -> AliResult<BrowseSession> {
        let share_id = link.share_id.clone().unwrap_or_default();
        require(!share_id.is_empty(), "阿里分享链接无效")?;
        let uri = Url::parse(&link.url)
            .map_err(|_| AliyunFailure::App(AppError::new("阿里分享链接无效")))?;
        let route = parse_share_route(&uri);
        let route = match route {
            Some(route) if route.id == share_id => route,
            _ => {
                return Err(AliyunFailure::App(AppError::new("阿里分享链接无效")));
            }
        };
        if route.fast_transfer {
            let data = self.fast_transfer_info(&route.id).await?;
            let mut title = data.str("name");
            if title.is_empty() {
                title = "阿里云盘快传".to_string();
            }
            let mut session = BrowseSession::new(
                CloudPlatform::Aliyun,
                BrowseMode::Share,
                title,
                "root",
            );
            session
                .metadata
                .insert("shareId".to_string(), route.id.clone());
            session
                .metadata
                .insert("aliyunShareType".to_string(), "fastTransfer".to_string());
            return Ok(session.with_link(link.clone()));
        }
        let data = self
            .post(
                "/adrive/v3/share_link/get_share_by_anonymous",
                as_json(&json!({"share_id": share_id})),
                None,
                true,
                true,
                "",
                None,
                &["0"],
            )
            .await?;
        let mut title = data.str("share_name");
        if title.is_empty() {
            title = "阿里云盘分享".to_string();
        }
        let mut session =
            BrowseSession::new(CloudPlatform::Aliyun, BrowseMode::Share, title, "root");
        session
            .metadata
            .insert("shareId".to_string(), share_id.clone());
        session
            .metadata
            .insert("passcode".to_string(), link.passcode.clone().unwrap_or_default());
        let session = session.with_link(link.clone());
        self.share_token(&session).await?;
        Ok(session)
    }

    fn retry_after_duration(value: &str) -> Duration {
        if let Ok(seconds) = value.trim().parse::<i64>() {
            if seconds >= 0 {
                return Duration::from_secs(seconds.clamp(0, 86400) as u64);
            }
        }
        if let Some(ms) = http_date_millis(value) {
            let remaining = ms - now_ms();
            if remaining > 0 {
                return Duration::from_millis(remaining as u64);
            }
        }
        Duration::ZERO
    }

    async fn list_page(
        &self,
        path: &str,
        body: Json,
        read: &mut ListRead,
        mut session: Option<&mut TokenSession>,
        share_token: &str,
    ) -> AliResult<Json> {
        // Dart also honors the caller's shared ReadRetryScope budget here;
        // this port only keeps the provider-local retry loop below.
        let _guard = self.list_gate.lock().await;
        loop {
            self.http.checkpoint().map_err(AliyunFailure::App)?;
            if let Some(current) = session.as_deref_mut() {
                self.sessions.checkpoint(current)?;
            }
            let (remaining, cooling, running) = {
                let state = self.list_state.lock().unwrap();
                let elapsed = state
                    .idle_at
                    .map(|instant| instant.elapsed())
                    .unwrap_or(Duration::ZERO);
                (
                    state.pause.saturating_sub(elapsed),
                    state.cooling_down,
                    state.idle_at.is_some(),
                )
            };
            if cooling && remaining > Duration::from_secs(30) {
                return Err(api_failure(
                    "阿里云盘读取文件列表过于频繁，请稍后再试",
                    "TooManyRequests",
                    None,
                    "",
                ));
            }
            if running && remaining > Duration::ZERO {
                tokio::time::sleep(remaining).await;
            }
            self.http.checkpoint().map_err(AliyunFailure::App)?;
            if let Some(current) = session.as_deref_mut() {
                self.sessions.checkpoint(current)?;
            }
            {
                let mut state = self.list_state.lock().unwrap();
                state.pause = self.list_request_interval;
                state.cooling_down = false;
            }
            let result = self
                .post(
                    path,
                    body.clone(),
                    session.as_deref_mut(),
                    true,
                    true,
                    share_token,
                    None,
                    &["0"],
                )
                .await;
            {
                let mut state = self.list_state.lock().unwrap();
                state.idle_at = Some(Instant::now());
            }
            let error = match result {
                Ok(data) => return Ok(data),
                Err(error) => error,
            };
            let limited = match &error {
                AliyunFailure::Api {
                    message,
                    code,
                    status,
                    retry_after,
                } if is_rate_limited(*status, code, message) => {
                    (message.clone(), *status, retry_after.clone())
                }
                AliyunFailure::App(app) if app.status == Some(429) => (
                    app.message.clone(),
                    app.status,
                    app.retry_after.clone(),
                ),
                _ => return Err(error),
            };
            let (_message, status, retry_after) = limited;
            self.http.checkpoint().map_err(AliyunFailure::App)?;
            let normal =
                Duration::from_secs(LIST_RETRY_DELAYS[read.retries.min(LIST_RETRY_DELAYS.len() - 1)]);
            let server = Self::retry_after_duration(&retry_after);
            let mut pause = if server > normal { server } else { normal };
            if pause < self.list_request_interval {
                pause = self.list_request_interval;
            }
            {
                let mut state = self.list_state.lock().unwrap();
                state.pause = pause;
                state.cooling_down = true;
            }
            let exhausted =
                read.retries >= LIST_RETRY_DELAYS.len() || server > Duration::from_secs(30);
            if exhausted {
                return Err(api_failure(
                    "阿里云盘读取文件列表过于频繁，请稍后再试",
                    "TooManyRequests",
                    status,
                    retry_after,
                ));
            }
            read.retries += 1;
        }
    }

    async fn list_inner(
        &self,
        parent: &str,
        mut session: Option<&mut TokenSession>,
        drive: &str,
        share_id: &str,
        share_token: &str,
    ) -> AliResult<Vec<CloudFile>> {
        let mut result = Vec::new();
        let mut ids = HashSet::new();
        let mut markers = HashSet::new();
        let mut read = ListRead {
            pages: 0,
            items: 0,
            retries: 0,
        };
        let mut marker = String::new();
        for _ in 0..1000 {
            let mut body = Json::new();
            if !share_id.is_empty() {
                body.insert("share_id".to_string(), json!(share_id));
            } else {
                body.insert("drive_id".to_string(), json!(drive));
            }
            body.insert("parent_file_id".to_string(), json!(parent));
            body.insert("limit".to_string(), json!(200));
            body.insert("marker".to_string(), json!(marker));
            body.insert("all".to_string(), json!(false));
            body.insert("fields".to_string(), json!("*"));
            body.insert("url_expire_sec".to_string(), json!(14400));
            body.insert("order_by".to_string(), json!("name"));
            body.insert("order_direction".to_string(), json!("ASC"));
            let path = if !share_id.is_empty() {
                "/adrive/v2/file/list_by_share"
            } else {
                "/adrive/v3/file/list"
            };
            let data = self
                .list_page(path, body, &mut read, session.as_deref_mut(), share_token)
                .await?;
            let valid = match data.get("items") {
                Some(Value::Array(items)) => items.iter().all(|item| item.is_object()),
                _ => false,
            };
            require(valid, "阿里云盘未返回有效文件列表，请重试")?;
            let mut added = 0;
            for raw in data.list("items") {
                let item = Self::file(&raw, parent)?;
                if ids.insert(item.id.clone()) {
                    result.push(item);
                    added += 1;
                }
            }
            self.http.checkpoint().map_err(AliyunFailure::App)?;
            read.pages += 1;
            read.items = result.len();
            marker = data.str("next_marker");
            if marker.is_empty() {
                return Ok(result);
            }
            require(
                added > 0 && markers.insert(marker.clone()),
                "阿里云盘分页重复，请刷新列表重试",
            )?;
        }
        Err(AliyunFailure::App(AppError::new("阿里目录项目过多，请分目录打开")))
    }

    async fn list_impl(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AliResult<Vec<CloudFile>> {
        if AliyunShareLink::is_fast_transfer(session) {
            require(
                parent_id == session.root_id,
                "快传文件需先转存到网盘，再打开查看",
            )?;
            let data = self.fast_transfer_info(&session.meta("shareId")).await?;
            let mut name = data.str("name");
            if name.is_empty() {
                name = "阿里云盘快传".to_string();
            }
            let file = CloudFile::new(
                AliyunShareLink::bundle_id(&session.meta("shareId")),
                name,
            )
            .directory(true)
            .parent(session.root_id.clone());
            return Ok(vec![file]);
        }
        if session.mode == BrowseMode::Share {
            let token = self.share_token(session).await?;
            return self
                .list_inner(parent_id, None, "", &session.meta("shareId"), &token)
                .await;
        }
        let credential = match credential {
            Some(credential) => credential,
            None => {
                return Err(AliyunFailure::Login("请先登录阿里云盘".into()));
            }
        };
        let mut token = self.session(credential).await?;
        let drive = self.drive(session, &token)?;
        self.list_inner(parent_id, Some(&mut token), &drive, "", "")
            .await
    }

    fn download_address(value: &Json, detail: bool) -> String {
        let mut keys = vec!["download_url"];
        if !detail {
            keys.push("cdn_url");
            keys.push("url");
        }
        for key in keys {
            let raw = value.str(key);
            if parse_cloud_url(&raw).is_some() {
                return raw;
            }
        }
        String::new()
    }

    fn validate_download(value: &Json, file: &CloudFile) -> AliResult<()> {
        require(value.str("type") != "folder", "文件夹不能直接下载")?;
        require(
            value.str("file_id").is_empty() || value.str("file_id") == file.id,
            "阿里返回的文件标识不一致，请刷新列表后重试",
        )?;
        let size = value.integer("size");
        require(
            size <= 0 || file.size <= 0 || size == file.size,
            "阿里源文件大小已变化，请刷新列表后重试",
        )?;
        Ok(())
    }

    fn aliyun_spec(url: String, file: &CloudFile, size: i64) -> DownloadSpec {
        let mut spec = DownloadSpec::new(url, file.name.clone());
        spec.expected_size = if file.size > 0 { file.size } else { size };
        spec.checksum_type = file.hash_type.clone();
        spec.checksum_value = file.hash_value.clone();
        spec.headers = HashMap::from([
            ("Referer".to_string(), DOWNLOAD_REFERER.to_string()),
            ("User-Agent".to_string(), USER_AGENT.to_string()),
        ]);
        spec.profile = Some("aliyun".to_string());
        spec
    }

    async fn download_file(
        &self,
        token: &mut TokenSession,
        drive: &str,
        file: &CloudFile,
    ) -> AliResult<DownloadSpec> {
        let mut data = Json::new();
        let request_body = json!({
            "drive_id": drive,
            "file_id": file.id,
            "expire_sec": 14400,
        });
        match self
            .post(
                "/v2/file/get_download_url",
                as_json(&request_body),
                Some(token),
                true,
                true,
                "",
                Some(DOWNLOAD_CANARY),
                &["0"],
            )
            .await
        {
            Ok(value) => data = value,
            Err(error) => {
                let ignored = match &error {
                    AliyunFailure::Api { status, code, .. } => {
                        matches!(status, Some(404) | Some(405) | Some(501))
                            && matches!(
                                code.as_str(),
                                "" | "InvalidResponse"
                                    | "NotFound"
                                    | "NotFound.Api"
                                    | "NotImplemented"
                            )
                    }
                    _ => false,
                };
                if !ignored {
                    return Err(error);
                }
            }
        }
        Self::validate_download(&data, file)?;
        let source_size = data.integer("size");
        let mut url = Self::download_address(&data, false);
        if url.is_empty() {
            data = self
                .post(
                    "/v2/file/get",
                    as_json(&json!({
                        "drive_id": drive,
                        "file_id": file.id,
                        "fields": "*",
                        "url_expire_sec": 14400,
                    })),
                    Some(token),
                    true,
                    true,
                    "",
                    Some(DOWNLOAD_CANARY),
                    &["0"],
                )
                .await?;
            url = Self::download_address(&data, true);
        }
        Self::validate_download(&data, file)?;
        let size = if data.contains_key("size") {
            data.integer("size")
        } else {
            source_size
        };
        let url = checked_cloud_url(&url, "阿里未返回原文件下载地址，请确认文件下载权限")?;
        Ok(Self::aliyun_spec(url, file, size))
    }

    async fn download_impl(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AliResult<DownloadSpec> {
        require(
            !AliyunShareLink::is_fast_transfer(session),
            "快传文件需先转存到网盘，再选择文件下载",
        )?;
        require(
            !file.id.is_empty() && !file.is_directory,
            "请选择要下载的文件",
        )?;
        let credential = match credential {
            Some(credential) => credential,
            None => {
                return Err(AliyunFailure::Login(
                    "阿里分享下载需要先登录阿里云盘".into(),
                ));
            }
        };
        let mut token = self.session(credential).await?;
        if session.mode == BrowseMode::Share {
            return self.share_source(session, file, &mut token, false).await;
        }
        let drive = self.drive(session, &token)?;
        self.download_file(&mut token, &drive, file).await
    }

    async fn playback_impl(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AliResult<DownloadSpec> {
        require(
            !AliyunShareLink::is_fast_transfer(session),
            "快传文件需先转存到网盘，再选择文件播放",
        )?;
        if file_kind(&file.name, false) != FileKind::Video {
            return self.download_impl(session, file, credential).await;
        }
        require(
            !file.id.is_empty() && !file.is_directory,
            "请选择要播放的视频",
        )?;
        let credential = match credential {
            Some(credential) => credential,
            None => {
                return Err(AliyunFailure::Login(
                    "阿里视频播放需要先登录阿里云盘".into(),
                ));
            }
        };
        let mut token = self.session(credential).await?;
        if session.mode == BrowseMode::Share {
            return self.share_source(session, file, &mut token, true).await;
        }
        let drive = self.drive(session, &token)?;
        self.playback_file(&mut token, &drive, file).await
    }

    async fn playback_file(
        &self,
        token: &mut TokenSession,
        drive: &str,
        file: &CloudFile,
    ) -> AliResult<DownloadSpec> {
        self.playback.fresh(token, None).await?;
        let request_body = json!({
            "drive_id": drive,
            "file_id": file.id,
            "category": "live_transcoding",
            "url_expire_sec": "14400",
        });
        let data = match self
            .playback
            .request(
                token,
                "openFile/getVideoPreviewPlayInfo",
                as_json(&request_body),
                true,
            )
            .await
        {
            Ok(data) => data,
            Err(error) => {
                let fallback = match &error {
                    AliyunFailure::Api { code, .. } if playback_file_unavailable(code) => {
                        return Err(error);
                    }
                    AliyunFailure::Api { .. } => true,
                    AliyunFailure::App(app) => {
                        self.http.checkpoint().map_err(AliyunFailure::App)?;
                        if !app.retryable {
                            return Err(error);
                        }
                        true
                    }
                    AliyunFailure::Login(_) => return Err(error),
                };
                if fallback {
                    return self.playback_original(token, drive, file).await;
                }
                return Err(error);
            }
        };
        require(
            (data.str("file_id").is_empty() || data.str("file_id") == file.id)
                && (data.str("drive_id").is_empty() || data.str("drive_id") == drive),
            "阿里返回的视频标识不一致，请刷新列表后重试",
        )?;
        let preview = data.obj("video_preview_play_info");
        let tasks = if preview
            .get("quick_video_list")
            .map(|value| value.is_array())
            .unwrap_or(false)
        {
            preview.list("quick_video_list")
        } else {
            preview.list("live_transcoding_task_list")
        };
        let mut candidates: Vec<(Json, String)> = Vec::new();
        for task in tasks {
            let status = task.str("status").to_lowercase();
            if !status.is_empty() && status != "finished" {
                continue;
            }
            match checked_cloud_url(&task.str("url"), "阿里视频播放地址无效") {
                Ok(url) => candidates.push((task, url)),
                Err(_) => continue,
            }
        }
        fn width(task: &Json) -> i64 {
            let width = task.integer("template_width");
            if width > 0 {
                return width;
            }
            match task.str("template_id").to_uppercase().as_str() {
                "LD" => 640,
                "SD" => 960,
                "HD" => 1280,
                "FHD" => 1920,
                "QHD" => 2560,
                _ => 0,
            }
        }
        candidates.sort_by(|a, b| width(&b.0).cmp(&width(&a.0)));
        let Some((_, url)) = candidates.into_iter().next() else {
            return self.playback_original(token, drive, file).await;
        };
        let mut spec = DownloadSpec::new(url, file.name.clone());
        spec.headers = HashMap::from([
            ("Referer".to_string(), DOWNLOAD_REFERER.to_string()),
            ("User-Agent".to_string(), USER_AGENT.to_string()),
        ]);
        spec.profile = Some("aliyun".to_string());
        Ok(spec)
    }

    async fn playback_original(
        &self,
        token: &mut TokenSession,
        drive: &str,
        file: &CloudFile,
    ) -> AliResult<DownloadSpec> {
        let data = self
            .playback
            .request(
                token,
                "openFile/getDownloadUrl",
                as_json(&json!({"drive_id": drive, "file_id": file.id})),
                true,
            )
            .await?;
        require(
            (data.str("file_id").is_empty() || data.str("file_id") == file.id)
                && (data.str("drive_id").is_empty() || data.str("drive_id") == drive)
                && data.str("type") != "folder",
            "阿里返回的原文件标识不一致，请刷新列表后重试",
        )?;
        let size = data.integer("size");
        require(
            size <= 0 || file.size <= 0 || size == file.size,
            "阿里源文件大小已变化，请刷新列表后重试",
        )?;
        let url = checked_cloud_url(&data.str("url"), "阿里开放接口未返回原画播放地址")?;
        Ok(Self::aliyun_spec(url, file, size))
    }

    async fn playback_resource_drive(&self, token: &mut TokenSession) -> AliResult<String> {
        let data = self
            .playback
            .request(token, "user/getDriveInfo", Json::new(), true)
            .await?;
        require(
            data.str("user_id").is_empty() || data.str("user_id") == token.field("userId"),
            "阿里开放授权账号不一致，请重新登录",
        )?;
        let drive = data.str("resource_drive_id");
        require(
            !drive.is_empty(),
            "阿里开放接口未返回资源库，无法转存分享视频",
        )?;
        let mut fields = HashMap::new();
        fields.insert("resourceDriveId".to_string(), drive.clone());
        if !data.str("backup_drive_id").is_empty() {
            fields.insert("backupDriveId".to_string(), data.str("backup_drive_id"));
        }
        self.sessions.update(token, fields).await?;
        Ok(drive)
    }

    async fn playback_folder(
        &self,
        token: &mut TokenSession,
        drive: &str,
        name: &str,
    ) -> AliResult<CloudFile> {
        let data = self
            .playback
            .request(
                token,
                "openFile/create",
                as_json(&json!({
                    "drive_id": drive,
                    "parent_file_id": "root",
                    "name": name,
                    "type": "folder",
                    "check_name_mode": "refuse",
                })),
                false,
            )
            .await?;
        require(
            !data.str("file_id").is_empty()
                && data.str("type") != "file"
                && !data.boolean("exist"),
            "阿里未创建新的播放临时目录，请稍后重试",
        )?;
        let mut payload = data.clone();
        if payload.str("name").is_empty() {
            payload.insert("name".to_string(), json!(name));
        }
        payload.insert("type".to_string(), json!("folder"));
        Self::file(&payload, "root")
    }

    async fn playback_files(
        &self,
        token: &mut TokenSession,
        drive: &str,
        parent: &str,
    ) -> AliResult<Vec<CloudFile>> {
        let data = self
            .playback
            .request(
                token,
                "openFile/list",
                as_json(&json!({
                    "drive_id": drive,
                    "parent_file_id": parent,
                    "limit": 100,
                })),
                true,
            )
            .await?;
        let valid = matches!(data.get("items"), Some(Value::Array(_)))
            && data.str("next_marker").is_empty();
        require(valid, "阿里播放临时目录返回异常，请稍后重试")?;
        let mut files = Vec::new();
        for item in data.list("items") {
            files.push(Self::file(&item, parent)?);
        }
        Ok(files)
    }

    async fn wait_task(&self, data: &Json, token: &mut TokenSession) -> AliResult<()> {
        let id = data.str("async_task_id");
        if id.is_empty() {
            return Ok(());
        }
        for _ in 0..80 {
            let result = self
                .post(
                    "/v2/async_task/get",
                    as_json(&json!({"async_task_id": id})),
                    Some(token),
                    true,
                    true,
                    "",
                    None,
                    &["0"],
                )
                .await?;
            let state = result.str("state").to_lowercase();
            if state == "succeed" || state == "success" {
                return Ok(());
            }
            let message = {
                let value = result.str("message");
                if value.is_empty() {
                    "阿里文件操作失败".to_string()
                } else {
                    value
                }
            };
            require(
                !matches!(state.as_str(), "failed" | "fail" | "cancelled"),
                message,
            )?;
            require(
                matches!(state.as_str(), "running" | "pending" | "waiting"),
                "阿里返回的任务状态无效，请刷新列表确认",
            )?;
            tokio::time::sleep(self.task_delay).await;
        }
        Err(AliyunFailure::App(AppError::new(
            "阿里操作仍在处理中，请稍后刷新列表确认结果",
        )))
    }

    async fn batch(
        &self,
        path: &str,
        bodies: Vec<Json>,
        token: &mut TokenSession,
        share_token: &str,
    ) -> AliResult<Vec<Json>> {
        let mut result = Vec::new();
        for offset in (0..bodies.len()).step_by(100) {
            let chunk: Vec<Json> = bodies
                .iter()
                .skip(offset)
                .take(100)
                .cloned()
                .collect();
            let requests: Vec<Value> = chunk
                .iter()
                .enumerate()
                .map(|(index, body)| {
                    json!({
                        "id": (offset + index).to_string(),
                        "method": "POST",
                        "url": path,
                        "headers": {"Content-Type": "application/json"},
                        "body": Value::Object(body.clone()),
                    })
                })
                .collect();
            let data = self
                .post(
                    "/adrive/v4/batch",
                    as_json(&json!({"resource": "file", "requests": requests})),
                    Some(token),
                    false,
                    true,
                    share_token,
                    None,
                    &["0"],
                )
                .await?;
            let replies = data.list("responses");
            let expected: HashSet<String> = (0..chunk.len())
                .map(|index| (offset + index).to_string())
                .collect();
            let got: HashSet<String> = replies.iter().map(|reply| reply.str("id")).collect();
            require(
                replies.len() == chunk.len() && expected.iter().all(|id| got.contains(id)),
                "阿里未返回完整操作结果，请刷新列表确认",
            )?;
            for reply in replies {
                let status = reply.integer("status") as u16;
                let response = HttpResult::new(status, "");
                let body = checked(&response, reply.obj("body"), &["0"])?;
                self.wait_task(&body, token).await?;
                result.push(body);
            }
        }
        Ok(result)
    }

    async fn mkdir(
        &self,
        token: &mut TokenSession,
        drive: &str,
        parent: &str,
        name: &str,
    ) -> AliResult<CloudFile> {
        cloud_file_name(name)?;
        let data = self
            .post(
                "/adrive/v2/file/createWithFolders",
                as_json(&json!({
                    "drive_id": drive,
                    "parent_file_id": parent,
                    "name": name,
                    "type": "folder",
                    "check_name_mode": "refuse",
                })),
                Some(token),
                false,
                true,
                "",
                None,
                &["0"],
            )
            .await?;
        require(
            !data.str("file_id").is_empty()
                && data.str("type") != "file"
                && !data.boolean("exist"),
            "阿里未创建新文件夹，请检查同名项目",
        )?;
        let mut payload = data;
        if payload.str("name").is_empty() {
            payload.insert("name".to_string(), json!(name));
        }
        payload.insert("type".to_string(), json!("folder"));
        Self::file(&payload, parent)
    }

    async fn upload_impl(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AliResult<CloudFile> {
        Self::personal(session)?;
        cloud_file_name(&source.name)?;
        let mut token = self.session(credential).await?;
        let drive = self.drive(session, &token)?;
        let io = UploadIo::new(self.http.clone(), source.clone(), on_progress);
        io.progress(UploadPhase::Preparing, 0);
        let chunk_size = std::cmp::max(10 * 1024 * 1024i64, (source.size + 8999) / 9000);
        let count = std::cmp::max(1, (source.size + chunk_size - 1) / chunk_size);
        let part_requests: Vec<Value> = (1..=count)
            .map(|index| json!({"part_number": index}))
            .collect();
        let task = self
            .post(
                "/adrive/v2/file/createWithFolders",
                as_json(&json!({
                    "drive_id": drive,
                    "parent_file_id": parent,
                    "name": source.name,
                    "type": "file",
                    "size": source.size,
                    "check_name_mode": "refuse",
                    "content_hash_name": "none",
                    "proof_version": "v1",
                    "part_info_list": part_requests,
                })),
                Some(&mut token),
                false,
                true,
                "",
                None,
                &["0"],
            )
            .await?;
        require(!task.boolean("exist"), "已有同名文件，请重命名后上传")?;
        let id = task.str("file_id");
        let upload_id = task.str("upload_id");
        require(!id.is_empty(), "阿里未返回上传文件标识")?;
        let mut saved = task.clone();
        if !task.boolean("rapid_upload") {
            let mut parts = task.list("part_info_list");
            parts.sort_by_key(|part| part.integer("part_number"));
            require(
                !upload_id.is_empty() && parts.len() as i64 == count,
                "阿里未返回完整上传分段",
            )?;
            for (index, part) in parts.iter().enumerate() {
                require(
                    part.integer("part_number") == index as i64 + 1,
                    "阿里上传分段序号异常",
                )?;
            }
            for (index, part) in parts.iter().enumerate() {
                self.sessions.checkpoint(&mut token)?;
                let content_type = part.str("content_type");
                let start = index as i64 * chunk_size;
                let end = std::cmp::min(source.size, (index as i64 + 1) * chunk_size);
                io.send(
                    &part.str("upload_url"),
                    "PUT",
                    start,
                    end,
                    &HashMap::new(),
                    None,
                    "file",
                    true,
                    false,
                    !content_type.is_empty(),
                    if content_type.is_empty() {
                        None
                    } else {
                        Some(content_type.as_str())
                    },
                )
                .await
                .map_err(AliyunFailure::App)?;
            }
            io.progress(UploadPhase::Finishing, source.size);
            saved = self
                .post(
                    "/v2/file/complete",
                    as_json(&json!({
                        "drive_id": drive,
                        "file_id": id,
                        "upload_id": upload_id,
                    })),
                    Some(&mut token),
                    false,
                    true,
                    "",
                    None,
                    &["0"],
                )
                .await?;
        }
        let mut receipt: Option<CloudFile> = None;
        if !saved.str("file_id").is_empty()
            && !saved.str("name").is_empty()
            && saved.contains_key("size")
            && saved.str("type") == "file"
            && (task.boolean("rapid_upload") || saved.str("status") == "available")
        {
            require(
                saved.integer_or("size", -1) >= 0,
                "阿里上传回执的文件大小无效，请刷新后确认",
            )?;
            let folder = saved.str("parent_file_id");
            require(
                folder.is_empty() || folder == parent,
                "阿里上传回执的目录不一致，请刷新后确认",
            )?;
            receipt = Some(Self::file(&saved, parent)?);
        }
        io.progress(UploadPhase::Finishing, source.size);
        if let Some(receipt) = receipt {
            require(
                !receipt.id.is_empty()
                    && (id.is_empty() || receipt.id == id)
                    && !receipt.is_directory
                    && receipt.name == source.name,
                "上传回执与文件信息不一致，请刷新目录确认",
            )?;
            require(
                receipt.size == source.size,
                "上传后的文件大小不一致，请重新检查",
            )?;
            if let Some(algorithm) = receipt.hash_type.as_deref() {
                if matches!(algorithm, "md5" | "sha1" | "sha256") {
                    if let Some(expected) = source.verified_hashes.get(algorithm) {
                        require(
                            receipt
                                .hash_value
                                .as_deref()
                                .map(|value| value.eq_ignore_ascii_case(expected))
                                .unwrap_or(false),
                            "上传后的文件校验标识不一致，请重新检查",
                        )?;
                    }
                }
            }
            return Ok(receipt);
        }
        for attempt in 0..8 {
            self.http.checkpoint().map_err(AliyunFailure::App)?;
            let files = match self.list_impl(session, parent, Some(credential)).await {
                Ok(files) => files,
                Err(error) => {
                    if let AliyunFailure::App(app) = &error {
                        if app.retryable && attempt < 7 {
                            tokio::time::sleep(Duration::from_millis(750)).await;
                            continue;
                        }
                    }
                    return Err(error);
                }
            };
            let matches: Vec<&CloudFile> = files
                .iter()
                .filter(|file| {
                    !file.is_directory
                        && if !id.is_empty() {
                            file.id == id
                        } else {
                            file.name == source.name
                        }
                })
                .collect();
            require(
                matches.len() <= 1,
                "上传目录中出现同名文件，请刷新后确认",
            )?;
            if let Some(result) = matches.first() {
                require(
                    result.size == source.size,
                    "上传后的文件大小不一致，请重新检查",
                )?;
                return Ok((*result).clone());
            }
            tokio::time::sleep(Duration::from_millis(750)).await;
        }
        Err(AliyunFailure::App(AppError::new(
            "上传已提交，网盘仍在处理，请稍后刷新文件列表",
        )))
    }

    async fn create_folder_impl(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AliResult<CloudFile> {
        Self::personal(session)?;
        let mut token = self.session(credential).await?;
        let drive = self.drive(session, &token)?;
        self.mkdir(&mut token, &drive, parent, name).await
    }

    async fn rename_impl(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AliResult<()> {
        Self::personal(session)?;
        cloud_file_name(name)?;
        let mut token = self.session(credential).await?;
        let drive = self.drive(session, &token)?;
        self.batch(
            "/file/update",
            vec![as_json(&json!({
                "drive_id": drive,
                "file_id": file.id,
                "name": name,
                "check_name_mode": "refuse",
            }))],
            &mut token,
            "",
        )
        .await?;
        Ok(())
    }

    async fn move_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AliResult<()> {
        Self::personal(session)?;
        if files.is_empty() {
            return Ok(());
        }
        let mut token = self.session(credential).await?;
        let drive = self.drive(session, &token)?;
        let to = self.destination(target, &token, Some(&drive))?;
        require(
            !files
                .iter()
                .any(|file| file.is_directory && file.id == to.1 && drive == to.0),
            "不能移动到文件夹自身",
        )?;
        let bodies: Vec<Json> = files
            .iter()
            .map(|file| {
                as_json(&json!({
                    "drive_id": drive,
                    "file_id": file.id,
                    "to_drive_id": to.0,
                    "to_parent_file_id": to.1,
                    "check_name_mode": "refuse",
                }))
            })
            .collect();
        self.batch("/file/move", bodies, &mut token, "").await?;
        Ok(())
    }

    async fn delete_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AliResult<()> {
        Self::personal(session)?;
        if files.is_empty() {
            return Ok(());
        }
        let mut token = self.session(credential).await?;
        let drive = self.drive(session, &token)?;
        for file in files {
            require(
                !file.id.is_empty() && file.id != "root",
                "不能删除网盘根目录",
            )?;
            let response = self
                .post(
                    "/v2/recyclebin/trash",
                    as_json(&json!({"drive_id": drive, "file_id": file.id})),
                    Some(&mut token),
                    false,
                    true,
                    "",
                    None,
                    &["0"],
                )
                .await?;
            self.wait_task(&response, &mut token).await?;
        }
        Ok(())
    }

    pub async fn delete_temporary_folder(
        &self,
        session: &BrowseSession,
        id: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        let re = Regex::new(r"^AsterLink临时转存_[0-9a-f-]{36}$").unwrap();
        require(
            !id.is_empty() && id != "root" && re.is_match(name),
            "临时目录标识无效",
        )?;
        let mut token = self
            .session(credential)
            .await
            .map_err(AppError::from)?;
        let drive = self.drive(session, &token).map_err(AppError::from)?;
        let result: AliResult<()> = async {
            let folder = self
                .post(
                    "/v2/file/get",
                    as_json(&json!({"drive_id": drive, "file_id": id})),
                    Some(&mut token),
                    true,
                    true,
                    "",
                    None,
                    &["0"],
                )
                .await?;
            require(
                folder.str("file_id") == id
                    && folder.str("type") == "folder"
                    && folder.str("name") == name
                    && folder.str("parent_file_id") == "root",
                "临时目录已被修改，已保留目录，请在网盘中确认",
            )?;
            let response = self
                .post(
                    "/v2/recyclebin/trash",
                    as_json(&json!({"drive_id": drive, "file_id": id})),
                    Some(&mut token),
                    false,
                    true,
                    "",
                    None,
                    &["0"],
                )
                .await?;
            self.wait_task(&response, &mut token).await?;
            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(()),
            Err(AliyunFailure::Api { code, .. })
                if matches!(
                    code.as_str(),
                    "NotFound.FileId" | "ForbiddenFileInTheRecycleBin"
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(AppError::from(error)),
        }
    }

    async fn create_share_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AliResult<ShareCreation> {
        Self::personal(session)?;
        require(!files.is_empty(), "请先选择文件")?;
        let mut token = self.session(credential).await?;
        let drive = self.drive(session, &token)?;
        let expiration = if options.expiry_days.unwrap_or(0) <= 0 {
            String::new()
        } else {
            let millis = now_ms() + options.expiry_days.unwrap_or(0) * 24 * 60 * 60 * 1000;
            dart_iso8601(millis)
        };
        let ids: Vec<String> = files.iter().map(|file| file.id.clone()).collect();
        let data = self
            .post(
                "/adrive/v2/share_link/create",
                as_json(&json!({
                    "drive_id": drive,
                    "file_id_list": ids,
                    "share_name": options.title,
                    "share_pwd": options.passcode.clone().unwrap_or_default(),
                    "expiration": expiration,
                })),
                Some(&mut token),
                false,
                true,
                "",
                None,
                &["0"],
            )
            .await?;
        let id = data.str("share_id");
        let mut raw_url = data.str("share_url");
        if raw_url.is_empty() && !id.is_empty() {
            raw_url = format!("{WEB}/s/{id}");
        }
        let url = checked_cloud_url(&raw_url, "阿里未返回分享链接")?;
        let mut passcode = data.str("share_pwd");
        if passcode.is_empty() {
            passcode = options.passcode.clone().unwrap_or_default();
        }
        Ok(ShareCreation::new(url, passcode, options.title.clone()))
    }

    async fn save_files(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        drive: &str,
        parent: &str,
        token: &mut TokenSession,
    ) -> AliResult<Vec<Json>> {
        let share_token = self.share_token(session).await?;
        let bodies: Vec<Json> = files
            .iter()
            .map(|file| {
                as_json(&json!({
                    "share_id": session.meta("shareId"),
                    "file_id": file.id,
                    "to_drive_id": drive,
                    "to_parent_file_id": parent,
                    "auto_rename": true,
                }))
            })
            .collect();
        self.batch("/file/copy", bodies, token, &share_token).await
    }

    async fn save_fast_transfer(
        &self,
        share_id: &str,
        drive: &str,
        parent: &str,
        token: &mut TokenSession,
    ) -> AliResult<()> {
        let access = self
            .post(
                "/adrive/v1/share/getShareToken",
                as_json(&json!({"share_id": share_id})),
                Some(token),
                true,
                true,
                "",
                Some(FAST_TRANSFER_CANARY),
                &["0"],
            )
            .await?;
        let share_token = access.str("share_token");
        require(
            !share_token.is_empty(),
            "阿里未返回快传凭据，请刷新链接后重试",
        )?;
        // saveFile copies the whole transfer; never replay after an ambiguous
        // failure or submit a subset inferred from preview_file_list.
        let data = self
            .post(
                "/adrive/v1/share/saveFile",
                as_json(&json!({
                    "share_id": share_id,
                    "to_drive_id": drive,
                    "to_parent_file_id": parent,
                })),
                Some(token),
                false,
                true,
                &share_token,
                Some(FAST_TRANSFER_CANARY),
                &["0"],
            )
            .await?;
        let valid_items = match data.get("items") {
            Some(Value::Array(items)) => {
                !items.is_empty()
                    && items.iter().all(|item| {
                        item.is_object()
                            && item
                                .get("body")
                                .map(|body| body.is_object())
                                .unwrap_or(false)
                    })
            }
            _ => false,
        };
        require(
            data.str("to_drive_id") == drive
                && data.str("to_parent_file_id") == parent
                && valid_items,
            "阿里未返回完整转存结果，请到目标目录确认后再试",
        )?;
        let replies = data.list("items");
        let ids: HashSet<String> = replies.iter().map(|item| item.str("id")).collect();
        require(
            replies.iter().all(|item| !item.str("id").is_empty())
                && ids.len() == replies.len(),
            "阿里快传返回了重复或缺失的结果，请到目标目录确认",
        )?;
        let mut saved = 0usize;
        let mut failures: Vec<String> = Vec::new();
        for reply in replies {
            let outcome: AliResult<()> = async {
                let status = reply.integer("status") as u16;
                let response = HttpResult::new(status, "");
                let body = checked(&response, reply.obj("body"), &["0"])?;
                require(
                    !body.str("file_id").is_empty() || !body.str("async_task_id").is_empty(),
                    "转存结果缺少文件信息，请到目标目录确认",
                )?;
                self.wait_task(&body, token).await?;
                Ok(())
            }
            .await;
            match outcome {
                Ok(()) => saved += 1,
                Err(error) => {
                    self.http.checkpoint().map_err(AliyunFailure::App)?;
                    failures.push(AppError::from(error).message);
                }
            }
        }
        if !failures.is_empty() {
            let prefix = if saved > 0 {
                format!("已转存 {saved} 项，另有 {} 项未完成", failures.len())
            } else {
                "快传转存未完成".to_string()
            };
            return Err(AliyunFailure::App(AppError::new(format!(
                "{prefix}：{}。请到目标目录确认后再试",
                failures[0]
            ))));
        }
        Ok(())
    }

    async fn save_share_impl(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AliResult<()> {
        require(session.mode == BrowseMode::Share, "请先打开分享链接")?;
        if files.is_empty() {
            return Ok(());
        }
        let mut token = self.session(credential).await?;
        if token.field("defaultDriveId").is_empty() {
            self.drive_info(&mut token).await?;
        }
        let to = self.destination(target, &token, None)?;
        if AliyunShareLink::is_fast_transfer(session) {
            let bundle = AliyunShareLink::bundle_id(&session.meta("shareId"));
            require(
                files.len() == 1 && files[0].id == bundle,
                "阿里快传仅支持整包转存，请重新打开快传链接",
            )?;
            return self
                .save_fast_transfer(&session.meta("shareId"), &to.0, &to.1, &mut token)
                .await;
        }
        self.save_files(session, files, &to.0, &to.1, &mut token)
            .await?;
        Ok(())
    }

    async fn share_source(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        token: &mut TokenSession,
        for_playback: bool,
    ) -> AliResult<DownloadSpec> {
        let drive = if for_playback {
            self.playback_resource_drive(token).await?
        } else {
            self.drive_info(token).await?;
            self.spaces(token)?
                .first()
                .map(|space| space.id.clone())
                .ok_or_else(|| AliyunFailure::App(AppError::new("阿里云盘未返回可用存储空间")))?
        };
        let name = format!("AsterLink临时转存_{}", wenxi_core::models::new_id());
        let folder = if for_playback {
            self.playback_folder(token, &drive, &name).await?
        } else {
            self.mkdir(token, &drive, "root", &name).await?
        };
        let mut cleanup = DownloadCleanup::new("");
        cleanup.method = "POST".to_string();
        cleanup.action = Some(as_json(&json!({
            "kind": "temporary-folder",
            "platform": CloudPlatform::Aliyun.key(),
            "accountRevision": token.credential.updated_at,
            "folderId": folder.id,
            "name": name,
            "driveId": drive,
        })));
        // Dart accepts an optional `stageCleanup` callback that persists the
        // cleanup action before saving. This crate's constructor only takes
        // `JsonHttp`, so the action is always returned on the DownloadSpec and
        // the folder is trashed immediately on failure.
        let result: AliResult<DownloadSpec> = async {
            let saved: Vec<Json> = if !for_playback {
                self.save_files(
                    session,
                    std::slice::from_ref(file),
                    &drive,
                    &folder.id,
                    token,
                )
                .await?
            } else {
                let share_token = self.share_token(session).await?;
                let mut share_id = session.meta("shareId");
                if share_id.is_empty() {
                    share_id = session
                        .source_link
                        .as_ref()
                        .and_then(|link| link.share_id.clone())
                        .unwrap_or_default();
                }
                let copy = self
                    .post(
                        "/adrive/v2/file/copy",
                        as_json(&json!({
                            "share_id": share_id,
                            "file_id": file.id,
                            "auto_rename": true,
                            "to_parent_file_id": folder.id,
                            "to_drive_id": drive,
                        })),
                        Some(&mut *token),
                        false,
                        false,
                        &share_token,
                        None,
                        &["0"],
                    )
                    .await?;
                require(
                    !copy.str("file_id").is_empty(),
                    "阿里未返回转存后的视频标识，请稍后重试",
                )?;
                self.wait_task(&copy, token).await?;
                vec![copy]
            };
            let saved_id = saved
                .first()
                .map(|item| item.str("file_id"))
                .unwrap_or_default();
            let mut copied: Option<CloudFile> = None;
            for _ in 0..30 {
                let entries = if for_playback {
                    self.playback_files(token, &drive, &folder.id).await?
                } else {
                    self.list_inner(&folder.id, Some(&mut *token), &drive, "", "")
                        .await?
                };
                let matches: Vec<&CloudFile> = entries
                    .iter()
                    .filter(|entry| {
                        !entry.is_directory
                            && if !saved_id.is_empty() {
                                entry.id == saved_id
                            } else {
                                entry.name == file.name
                            }
                    })
                    .collect();
                require(
                    matches.len() <= 1,
                    "阿里临时目录出现同名文件，无法确定下载目标",
                )?;
                if let Some(entry) = matches.first() {
                    let candidate = (*entry).clone();
                    require(
                        file.size <= 0 || candidate.size == file.size,
                        "阿里转存文件大小不一致",
                    )?;
                    let hash_ok = file.hash_value.is_none()
                        || candidate.hash_value.is_none()
                        || file.hash_type != candidate.hash_type
                        || file
                            .hash_value
                            .as_deref()
                            .unwrap_or("")
                            .eq_ignore_ascii_case(candidate.hash_value.as_deref().unwrap_or(""));
                    require(hash_ok, "阿里转存文件校验信息不一致")?;
                    copied = Some(candidate);
                    break;
                }
                tokio::time::sleep(self.task_delay).await;
            }
            let copied = match copied {
                Some(file) => file,
                None => {
                    return Err(AliyunFailure::App(AppError::new(
                        "阿里转存已提交，目标文件暂不可见，请稍后重试",
                    )));
                }
            };
            let mut spec = if for_playback {
                self.playback_file(token, &drive, &copied).await?
            } else {
                self.download_file(token, &drive, &copied).await?
            };
            spec.file_name = file.name.clone();
            spec.cleanup = Some(cleanup.clone());
            Ok(spec)
        }
        .await;
        match result {
            Ok(spec) => Ok(spec),
            Err(error) => {
                let _ = self
                    .post(
                        "/v2/recyclebin/trash",
                        as_json(&json!({"drive_id": drive, "file_id": folder.id})),
                        Some(&mut *token),
                        false,
                        true,
                        "",
                        None,
                        &["0"],
                    )
                    .await;
                Err(error)
            }
        }
    }
}

fn is_rate_limited(status: Option<u16>, code: &str, message: &str) -> bool {
    status == Some(429)
        || code.to_lowercase().contains("toomanyrequests")
        || message.to_lowercase().contains("toomanyrequests")
}

fn playback_file_unavailable(code: &str) -> bool {
    matches!(
        code,
        "NotFound.FileId" | "NotFound.DriveId" | "ForbiddenFileInTheRecycleBin"
    )
}

#[async_trait]
impl CloudConnector for AliyunConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Aliyun
    }

    fn can_download_file(&self, session: &BrowseSession, _file: &CloudFile) -> bool {
        !AliyunShareLink::is_fast_transfer(session)
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        self.account_impl(credential).await.map_err(AppError::from)
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        self.open_share_impl(link).await.map_err(AppError::from)
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        let spaces = self
            .personal_spaces_impl(credential)
            .await
            .map_err(AppError::from)?;
        let first = spaces
            .into_iter()
            .next()
            .ok_or_else(|| AppError::new("阿里云盘未返回可用存储空间"))?;
        Ok(self.browse(&first))
    }

    async fn personal_spaces(&self, credential: &Credential) -> AppResult<Vec<CloudSpace>> {
        self.personal_spaces_impl(credential)
            .await
            .map_err(AppError::from)
    }

    async fn open_personal_space(
        &self,
        space: &CloudSpace,
        credential: &Credential,
    ) -> AppResult<BrowseSession> {
        let spaces = self
            .personal_spaces_impl(credential)
            .await
            .map_err(AppError::from)?;
        let chosen = spaces
            .into_iter()
            .find(|item| item.id == space.id)
            .ok_or_else(|| AppError::new("当前阿里账号已无法访问此存储空间，请重新选择"))?;
        Ok(self.browse(&chosen))
    }

    fn destination_id(&self, session: &BrowseSession, parent_id: &str) -> String {
        format!(
            "aliyun:{}:{}",
            dart_encode_component(&session.personal_space_id()),
            dart_encode_component(parent_id)
        )
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        self.list_impl(session, parent_id, credential)
            .await
            .map_err(AppError::from)
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        self.download_impl(session, file, credential)
            .await
            .map_err(AppError::from)
    }

    async fn playback(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        self.playback_impl(session, file, credential)
            .await
            .map_err(AppError::from)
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
            .map_err(AppError::from)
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
            .map_err(AppError::from)
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.rename_impl(session, file, name, credential)
            .await
            .map_err(AppError::from)
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.move_impl(session, files, target, credential)
            .await
            .map_err(AppError::from)
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        self.delete_impl(session, files, credential)
            .await
            .map_err(AppError::from)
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
            .map_err(AppError::from)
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
            .map_err(AppError::from)
    }
}

// ---------------------------------------------------------------------------
// Aliyun open-platform playback API (aliyun_playback.dart)
// ---------------------------------------------------------------------------

const PLAYBACK_API: &str = "https://open.aliyundrive.com/adrive/v1.0";
const PLAYBACK_OAUTH: &str = "https://api.oplist.org/alicloud";
const PLAYBACK_CALLBACK: &str = "https://api.oplist.org/alicloud/callback";
const PLAYBACK_SCOPE: &str = "user:base,file:all:read,file:all:write";
const PLAYBACK_REFERER: &str = "https://www.aliyundrive.com/";
const PLAYBACK_AUTH_CODES: &[&str] = &[
    "AccessTokenInvalid",
    "AccessTokenExpired",
    "InvalidAccessToken",
    "InvalidParameter.AccessToken",
    "InvalidToken",
];

struct AliyunPlaybackApi {
    http: JsonHttp,
    sessions: Arc<AliyunSessions>,
    user_agent: String,
    gate: tokio::sync::Mutex<()>,
}

impl AliyunPlaybackApi {
    fn new(http: JsonHttp, sessions: Arc<AliyunSessions>) -> Self {
        Self {
            http,
            sessions,
            user_agent: USER_AGENT.to_string(),
            gate: tokio::sync::Mutex::new(()),
        }
    }

    fn fresh_enough(session: &TokenSession, rejected_access: Option<&str>) -> bool {
        let token = session.field("openAccessToken");
        let open_user = session.field("openUserId");
        let user = session.field("userId");
        let expires = session
            .field("openExpiresAt")
            .parse::<i64>()
            .unwrap_or(0);
        valid_token(&token)
            && (open_user.is_empty() || user.is_empty() || open_user == user)
            && expires > now_ms() + 120_000
            && rejected_access
                .map(|rejected| token != rejected)
                .unwrap_or(true)
    }

    async fn fresh(
        &self,
        session: &mut TokenSession,
        rejected_access: Option<&str>,
    ) -> AliResult<()> {
        self.sessions.checkpoint(session)?;
        if Self::fresh_enough(session, rejected_access) {
            return Ok(());
        }
        let _guard = self.gate.lock().await;
        self.sessions.checkpoint(session)?;
        if Self::fresh_enough(session, rejected_access) {
            return Ok(());
        }
        self.authorize(session).await?;
        self.sessions.checkpoint(session)
    }

    fn json(&self, response: &HttpResult, service: &str) -> AliResult<Json> {
        require(
            response.body.len() <= 512 * 1024,
            format!("{service}响应过大，请稍后重试"),
        )?;
        match response.json() {
            Ok(data) => Ok(data),
            Err(_) => {
                if response.status == 401 {
                    Ok(Json::new())
                } else {
                    Err(api_failure(
                        format!("{service}返回异常（HTTP {}）", response.status),
                        "InvalidResponse",
                        Some(response.status),
                        "",
                    ))
                }
            }
        }
    }

    fn auth_expired(response: &HttpResult, data: &Json) -> bool {
        response.status == 401 || PLAYBACK_AUTH_CODES.contains(&data.str("code").as_str())
    }

    fn checked_playback(
        &self,
        response: &HttpResult,
        data: Json,
        service: &str,
    ) -> AliResult<Json> {
        let code = data.str("code");
        if response.successful()
            && (code.is_empty() || code == "0")
            && data.get("success") != Some(&Value::Bool(false))
        {
            return Ok(data);
        }
        let safe_code = {
            let re = Regex::new(r"^[A-Za-z0-9._-]{1,80}$").unwrap();
            if re.is_match(&code) {
                code.clone()
            } else {
                String::new()
            }
        };
        let message = match safe_code.as_str() {
            "NotFound.FileId" => "阿里云盘文件已移动或删除".to_string(),
            "NotFound.DriveId" => "当前阿里存储空间不可访问，请重新打开文件列表".to_string(),
            "ForbiddenFileInTheRecycleBin" => "文件已在回收站中".to_string(),
            "QuotaExhausted.Drive" => "阿里云盘空间不足".to_string(),
            "TooManyRequests" => format!("{service}请求过于频繁，请稍后重试"),
            _ => format!("{service}请求失败（HTTP {}）", response.status),
        };
        Err(api_failure(message, safe_code, Some(response.status), ""))
    }

    fn callback_uri(value: &str) -> Option<Url> {
        if value.len() > 8192 || has_url_control(value) {
            return None;
        }
        let uri = Url::parse(value).ok()?;
        if uri.scheme() != "https"
            || uri.host_str() != Some("api.oplist.org")
            || uri.port().map(|port| port != 443).unwrap_or(false)
            || !uri.username().is_empty()
            || uri.password().is_some()
            || uri.path() != "/alicloud/callback"
            || uri.fragment().is_some()
        {
            return None;
        }
        Some(uri)
    }

    async fn authorize(&self, session: &mut TokenSession) -> AliResult<()> {
        self.sessions.fresh(session, false, None).await?;
        let bootstrap_url = query(
            &format!("{PLAYBACK_OAUTH}/requests"),
            &[
                ("driver", "alicloud".to_string()),
                ("driver_txt", "alicloud_go".to_string()),
                ("server_use", "true".to_string()),
            ],
        );
        let bootstrap = self
            .http
            .request(
                "GET",
                &bootstrap_url,
                None,
                &headers(&[("User-Agent", &self.user_agent)]),
                false,
                None,
            )
            .await
            .map_err(AliyunFailure::App)?;
        self.sessions.checkpoint(session)?;
        let configuration_data = self.json(&bootstrap, "OpenList 授权服务")?;
        let configuration =
            self.checked_playback(&bootstrap, configuration_data, "OpenList 授权服务")?;
        let address = configuration.str("text");
        let authorization = if address.len() <= 8192 && !has_url_control(&address) {
            Url::parse(&address).ok()
        } else {
            None
        };
        let authorization = match authorization {
            Some(uri)
                if uri.scheme() == "https"
                    && matches!(
                        uri.host_str(),
                        Some("openapi.aliyundrive.com") | Some("open.aliyundrive.com")
                    )
                    && uri.port().map(|port| port == 443).unwrap_or(true)
                    && uri.username().is_empty()
                    && uri.password().is_none()
                    && uri.path() == "/oauth/authorize"
                    && uri.fragment().is_none() =>
            {
                uri
            }
            _ => {
                return Err(AliyunFailure::App(AppError::new(
                    "OpenList 未返回有效的阿里授权地址，请稍后重试",
                )));
            }
        };
        let client = query_param(&authorization, "client_id");
        let redirect_raw = query_param(&authorization, "redirect_uri");
        let redirect = Self::callback_uri(&redirect_raw);
        let state = query_param(&authorization, "state");
        let client_re = Regex::new(r"^[A-Za-z0-9._-]{1,256}$").unwrap();
        let valid_params = client_re.is_match(&client)
            && redirect
                .as_ref()
                .map(|uri| uri.query().is_none())
                .unwrap_or(false)
            && state.len() <= 2048
            && !state
                .chars()
                .any(|c| (c as u32) <= 0x1f || c as u32 == 0x7f);
        require(valid_params, "OpenList 返回的阿里授权参数无效，请稍后重试")?;

        let mut code = String::new();
        for attempt in 0..2 {
            self.sessions.checkpoint(session)?;
            let access = session.access();
            let mut params = vec![
                ("client_id", client.clone()),
                ("redirect_uri", PLAYBACK_CALLBACK.to_string()),
                ("scope", PLAYBACK_SCOPE.to_string()),
            ];
            if !state.is_empty() {
                params.push(("state", state.clone()));
            }
            params.push(("response_type", "code".to_string()));
            let authorize_url =
                query("https://open.aliyundrive.com/oauth/users/authorize", &params);
            let body = encoded(&json!({"authorize": 1, "scope": PLAYBACK_SCOPE}));
            let response = self
                .http
                .request(
                    "POST",
                    &authorize_url,
                    Some(RequestBody::Text(body)),
                    &headers(&[
                        ("Authorization", &format!("Bearer {access}")),
                        ("User-Agent", &self.user_agent),
                        ("Referer", PLAYBACK_REFERER),
                    ]),
                    false,
                    Some("application/json; charset=utf-8"),
                )
                .await
                .map_err(AliyunFailure::App)?;
            self.sessions.checkpoint(session)?;
            let data = self.json(&response, "阿里开放授权")?;
            if Self::auth_expired(&response, &data) {
                if attempt == 0 && !session.refresh().is_empty() {
                    self.sessions
                        .fresh(session, true, Some(&access))
                        .await?;
                    continue;
                }
                return Err(AliyunFailure::Login(
                    "阿里云盘登录已过期，请重新网页登录".into(),
                ));
            }
            self.checked_playback(&response, data.clone(), "阿里开放授权")?;
            let returned = Self::callback_uri(&data.str("redirectUri"));
            let returned = match returned {
                Some(uri)
                    if state.is_empty() || query_param(&uri, "state") == state =>
                {
                    uri
                }
                _ => {
                    return Err(AliyunFailure::App(AppError::new(
                        "阿里未返回有效的开放授权结果，请稍后重试",
                    )));
                }
            };
            code = query_param(&returned, "code");
            let code_re = Regex::new(r"^[A-Za-z0-9._~-]{1,512}$").unwrap();
            require(
                code_re.is_match(&code),
                "阿里未返回开放授权码，请稍后重试",
            )?;
            break;
        }
        require(!code.is_empty(), "阿里未返回开放授权码，请稍后重试")?;

        let exchange_url = query(PLAYBACK_CALLBACK, &[("code", code)]);
        let exchange = self
            .http
            .request(
                "GET",
                &exchange_url,
                None,
                &headers(&[
                    ("Cookie", "server_use=true; driver_txt=alicloud_go"),
                    ("User-Agent", &self.user_agent),
                ]),
                false,
                None,
            )
            .await
            .map_err(AliyunFailure::App)?;
        self.sessions.checkpoint(session)?;
        let location = exchange.header("location");
        require(
            matches!(exchange.status, 301 | 302 | 303 | 307 | 308)
                && location.len() <= 96 * 1024,
            "OpenList 授权换取失败，请稍后重试",
        )?;
        let tokens: Json = (|| -> AppResult<Json> {
            let uri = Url::parse(&location).map_err(|_| AppError::new("授权结果无效"))?;
            let fragment = uri.fragment().unwrap_or("").to_string();
            require(
                !fragment.is_empty() && fragment.len() <= 64 * 1024,
                "授权结果无效",
            )?;
            let bytes =
                base64_decode_standard(&fragment).ok_or_else(|| AppError::new("授权结果无效"))?;
            let text = String::from_utf8(bytes).map_err(|_| AppError::new("授权结果无效"))?;
            let value: Value =
                serde_json::from_str(&text).map_err(|_| AppError::new("授权结果无效"))?;
            require(value.is_object(), "授权结果无效")?;
            Ok(as_json(&value))
        })()
        .map_err(|_| {
            AliyunFailure::App(AppError::new(
                "OpenList 未返回有效的阿里开放凭据，请稍后重试",
            ))
        })?;
        let access = tokens.str("access_token");
        let refresh = tokens.str("refresh_token");
        let token_type = tokens.str_or("token_type", "Bearer");
        require(
            valid_token(&access)
                && (refresh.is_empty() || valid_token(&refresh))
                && token_type.to_lowercase() == "bearer",
            "OpenList 返回的阿里开放凭据无效，请稍后重试",
        )?;
        self.sessions.checkpoint(session)?;
        let user_id = tokens.str("user_id");
        require(
            user_id.is_empty()
                || session.field("userId").is_empty()
                || user_id == session.field("userId"),
            "阿里开放授权账号不一致，请重新登录",
        )?;
        let mut expires = epoch_milliseconds(&tokens.str("expire_time"));
        if expires == 0 {
            let seconds = tokens.integer_or("expires_in", 7200);
            expires = now_ms() + seconds * 1000;
        }
        require(
            expires > now_ms() + 120_000,
            "阿里开放授权已过期，请重新播放",
        )?;
        let mut fields = HashMap::new();
        fields.insert("openAccessToken".to_string(), access);
        fields.insert("openRefreshToken".to_string(), refresh);
        fields.insert("openTokenType".to_string(), "Bearer".to_string());
        fields.insert("openExpiresAt".to_string(), expires.to_string());
        fields.insert("openUserId".to_string(), user_id);
        self.sessions.update(session, fields).await
    }

    async fn request(
        &self,
        session: &mut TokenSession,
        path: &str,
        body: Json,
        read: bool,
    ) -> AliResult<Json> {
        self.fresh(session, None).await?;
        let mut renewed = false;
        let mut throttled = 0;
        loop {
            self.sessions.checkpoint(session)?;
            let access = session.field("openAccessToken");
            let url = format!("{PLAYBACK_API}/{path}");
            let body_text = encoded(&body);
            let response = self
                .http
                .request(
                    "POST",
                    &url,
                    Some(RequestBody::Text(body_text)),
                    &headers(&[
                        ("Authorization", &format!("Bearer {access}")),
                        ("User-Agent", &self.user_agent),
                        ("Referer", PLAYBACK_REFERER),
                    ]),
                    false,
                    Some("application/json; charset=utf-8"),
                )
                .await
                .map_err(AliyunFailure::App)?;
            self.sessions.checkpoint(session)?;
            if read && response.status == 429 && throttled < 3 {
                throttled += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            let data = self.json(&response, "阿里开放接口")?;
            if Self::auth_expired(&response, &data) {
                if !renewed {
                    renewed = true;
                    self.fresh(session, Some(&access)).await?;
                    continue;
                }
                return Err(AliyunFailure::App(AppError::new(
                    "阿里开放授权暂不可用，请稍后重新播放",
                )));
            }
            return self.checked_playback(&response, data, "阿里开放接口");
        }
    }
}

fn parse_share_route(uri: &Url) -> Option<AliyunShareLink> {
    // Dart's `AliyunShareLink.parse` accepts both `/s/<id>` paths and
    // `#/s/<id>` fragments. The core helper uses a regex lookahead (unsupported
    // by the `regex` crate) and `url::Url::parse` on relative fragments, so the
    // route parser is kept local with a compatible non-lookahead pattern.
    if !matches!(uri.scheme(), "http" | "https")
        || !uri.username().is_empty()
        || uri.password().is_some()
    {
        return None;
    }
    if CloudPlatform::from_host(uri.host_str()?) != Some(CloudPlatform::Aliyun) {
        return None;
    }
    let mut paths = vec![uri.path().to_string()];
    if uri.path().is_empty() || uri.path() == "/" {
        if let Some(fragment) = uri.fragment() {
            if fragment.starts_with('/') {
                paths.push(fragment.to_string());
            }
        }
    }
    let re = Regex::new(r"^/(s|t)/([A-Za-z0-9]+)(?:/|$)").unwrap();
    for path in paths {
        if let Some(caps) = re.captures(&path) {
            return Some(AliyunShareLink::new(
                caps[2].to_string(),
                &caps[1] == "t",
            ));
        }
    }
    None
}

fn query_param(url: &Url, key: &str) -> String {
    url.query_pairs()
        .filter(|(name, _)| name == key)
        .last()
        .map(|(_, value)| value.to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_credential() -> Credential {
        Credential::new(
            CloudPlatform::Aliyun.label(),
            HashMap::from([
                ("primary".to_string(), "refresh-token".to_string()),
                ("accessToken".to_string(), "old-access-token".to_string()),
                ("refreshToken".to_string(), "refresh-token".to_string()),
                ("userId".to_string(), "user-1".to_string()),
                ("deviceId".to_string(), "device-1".to_string()),
                ("signature".to_string(), "device-signature".to_string()),
            ]),
        )
        .with_updated_at(1_000)
    }

    #[test]
    fn error_message_keeps_chinese_messages() {
        let empty = Json::new();
        assert_eq!(
            error_message("InvalidResource.SharePwd", &empty, 400),
            "阿里分享提取码错误或缺失"
        );
        assert_eq!(
            error_message("NotFound.FileId", &empty, 404),
            "阿里云盘文件已移动或删除"
        );
        assert_eq!(
            error_message("ShareTokenInvalid", &empty, 401),
            "阿里快传凭据已失效，请刷新链接后重试"
        );
        let display = as_json(&json!({"display_message": "显示消息", "message": "原始消息"}));
        assert_eq!(error_message("Other", &display, 400), "显示消息");
        let message = as_json(&json!({"message": "原始消息"}));
        assert_eq!(error_message("Other", &message, 400), "原始消息");
        assert_eq!(
            error_message("Other", &empty, 500),
            "阿里云盘请求失败（HTTP 500，Other）"
        );
        assert_eq!(error_message("", &empty, 500), "阿里云盘请求失败（HTTP 500）");
    }

    #[test]
    fn checked_distinguishes_login_and_share_errors() {
        let unauthorized = HttpResult::new(401, "");
        let data = as_json(&json!({"code": "AccessTokenExpired"}));
        let error = checked(&unauthorized, data.clone(), &["0"]).unwrap_err();
        assert!(matches!(error, AliyunFailure::Login(_)));
        assert_eq!(AppError::from(error).message, "阿里云盘登录已过期，请重新网页登录");

        // Share lookup errors are surfaced instead of being treated as login expiry.
        let share = as_json(&json!({"code": "ShareExpired"}));
        let error = checked(&unauthorized, share, &["0"]).unwrap_err();
        match error {
            AliyunFailure::Api { message, code, .. } => {
                assert_eq!(code, "ShareExpired");
                assert_eq!(message, "阿里快传链接已过期，请让分享者重新发送");
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let ok = HttpResult::new(200, "");
        assert!(checked(&ok, as_json(&json!({"code": "0"})), &["0"]).is_ok());
        assert!(checked(&ok, as_json(&json!({"success": false})), &["0"]).is_err());
    }

    #[test]
    fn headers_include_session_and_share_fields() {
        let session = TokenSession {
            credential: test_credential(),
            managed: false,
            key: "test".to_string(),
        };
        let map = headers_for(Some(&session), "share-token", None, None);
        assert_eq!(map.get("Authorization").map(String::as_str), Some("Bearer old-access-token"));
        assert_eq!(map.get("X-Device-Id").map(String::as_str), Some("device-1"));
        assert_eq!(map.get("X-Signature").map(String::as_str), Some("device-signature"));
        assert_eq!(map.get("X-Share-Token").map(String::as_str), Some("share-token"));
        assert_eq!(map.get("X-Canary").map(String::as_str), Some("client=web,app=adrive,version=v6.8.12"));
        assert!(!map.get("X-Request-Id").unwrap().is_empty());
        assert!(!map.contains_key("Content-Type"));

        let custom = headers_for(Some(&session), "", Some("custom-signature"), Some("canary"));
        assert_eq!(custom.get("X-Signature").map(String::as_str), Some("custom-signature"));
        assert_eq!(custom.get("X-Canary").map(String::as_str), Some("canary"));
        assert!(!custom.contains_key("X-Share-Token"));

        let unsigned = headers_for(Some(&session), "", Some(""), None);
        assert!(!unsigned.contains_key("X-Signature"));
        let anonymous = headers_for(None, "", None, None);
        assert!(!anonymous.contains_key("Authorization"));
    }

    #[test]
    fn destination_id_encodes_component_parts() {
        let connector = AliyunConnector::new(JsonHttp::new());
        let mut session = BrowseSession::new(
            CloudPlatform::Aliyun,
            BrowseMode::Personal,
            "测试",
            "root",
        );
        session
            .metadata
            .insert("driveId".to_string(), "d:1 2".to_string());
        assert_eq!(
            connector.destination_id(&session, "p/1"),
            "aliyun:d%3A1%202:p%2F1"
        );
    }

    #[test]
    fn destination_decodes_aliyun_targets() {
        let connector = AliyunConnector::new(JsonHttp::new());
        let mut credential = test_credential();
        let mut fields = credential.fields.clone();
        fields.insert("defaultDriveId".to_string(), "d:1 2".to_string());
        credential.fields = fields;
        let session = TokenSession {
            credential,
            managed: false,
            key: "test".to_string(),
        };
        let target = "aliyun:d%3A1%202:p%2F1";
        let (drive, parent) = connector.destination(target, &session, None).unwrap();
        assert_eq!(drive, "d:1 2");
        assert_eq!(parent, "p/1");
        // Bare parent uses the first available drive (backup defaults to default).
        let (drive, parent) = connector.destination("root-sub", &session, None).unwrap();
        assert_eq!(drive, "d:1 2");
        assert_eq!(parent, "root-sub");
        assert!(connector.destination("aliyun:other:dir", &session, None).is_err());
    }

    #[tokio::test]
    async fn sessions_resolve_refreshed_credentials_in_memory() {
        let sessions = AliyunSessions::new(JsonHttp::new());
        let credential = test_credential();
        let mut session = sessions.open(&credential, false).unwrap();
        let mut fields = HashMap::new();
        fields.insert("accessToken".to_string(), "new-access-token".to_string());
        sessions.update(&mut session, fields).await.unwrap();
        assert_eq!(session.access(), "new-access-token");
        // The caller still passes the original credential object.
        let reopened = sessions.open(&credential, false).unwrap();
        assert_eq!(reopened.access(), "new-access-token");
        assert_eq!(reopened.credential.updated_at, credential.updated_at);
    }

    #[test]
    fn retry_after_parses_seconds_and_zeroes_bad_values() {
        assert_eq!(AliyunConnector::retry_after_duration("5"), Duration::from_secs(5));
        assert_eq!(AliyunConnector::retry_after_duration("0"), Duration::ZERO);
        assert_eq!(AliyunConnector::retry_after_duration("garbage"), Duration::ZERO);
    }

    #[test]
    fn share_route_supports_path_and_fragment_links() {
        let path = Url::parse("https://www.alipan.com/s/abc123").unwrap();
        let route = parse_share_route(&path).unwrap();
        assert_eq!(route.id, "abc123");
        assert!(!route.fast_transfer);

        let fragment = Url::parse("https://www.alipan.com/#/t/xyz789").unwrap();
        let route = parse_share_route(&fragment).unwrap();
        assert_eq!(route.id, "xyz789");
        assert!(route.fast_transfer);

        assert!(parse_share_route(&Url::parse("https://example.com/s/abc").unwrap()).is_none());
    }

    #[test]
    fn playback_unavailable_codes() {
        assert!(playback_file_unavailable("NotFound.FileId"));
        assert!(playback_file_unavailable("NotFound.DriveId"));
        assert!(playback_file_unavailable("ForbiddenFileInTheRecycleBin"));
        assert!(!playback_file_unavailable("TooManyRequests"));
    }
}
