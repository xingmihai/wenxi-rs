//! 迅雷云盘 connector. Port of `lib/data/providers/xunlei.dart`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{json, Value};
use sha2::Sha256;

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::json::{as_json, AsyncGate, Json, JsonExt};
use wenxi_core::models::{
    new_id, BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform,
    Credential, DownloadCleanup, DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgressCallback};
use wenxi_http::{headers as http_headers, HttpResult, HttpUpload, JsonHttp, RequestBody};

use crate::helpers::{
    checked_cloud_url, collect_range_async, encode_component, json_form, query_pairs,
    report_progress, sha1_bytes, sha1_hex, sha256_hex, upload_stream, StringExt, DESKTOP_UA,
};
use crate::xunlei_login::XunleiLoginService;
use crate::xunlei_protocol::{
    credential_value, XunleiDevice, XunleiDevices, XunleiProtocol, XunleiWebLogin,
};

const BASE: &str = "https://api-pan.xunlei.com";
const AUTO_LOGIN_FAILURE_MESSAGE: &str = "迅雷自动登录失败，请重新登录或完成安全验证";
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";

pub type StageCleanup = Arc<dyn Fn(DownloadCleanup) + Send + Sync>;

/// Session state for one API call chain (Dart `XunleiSession`).
struct XunleiSession {
    credential: Credential,
    access: String,
    refresh: String,
    captcha: String,
    device: String,
    client_id: String,
    client_secret: String,
    version: String,
    password_renewed: bool,
}

/// `XunleiConnector`.
pub struct XunleiConnector {
    http: JsonHttp,
    devices: Arc<XunleiDevices>,
    refresh_gate: AsyncGate,
    mutation_delay: Duration,
    refreshed: Mutex<HashMap<String, Credential>>,
    stage_cleanup: Option<StageCleanup>,
}

impl XunleiConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            devices: Arc::new(XunleiDevices::new(None)),
            refresh_gate: AsyncGate::new(),
            mutation_delay: Duration::from_millis(750),
            refreshed: Mutex::new(HashMap::new()),
            stage_cleanup: None,
        }
    }

    pub fn with_devices(http: JsonHttp, devices: Arc<XunleiDevices>) -> Self {
        let mut connector = Self::new(http);
        connector.devices = devices;
        connector
    }

    pub fn with_mutation_delay(mut self, delay: Duration) -> Self {
        self.mutation_delay = delay;
        self
    }

    pub fn with_stage_cleanup(mut self, callback: StageCleanup) -> Self {
        self.stage_cleanup = Some(callback);
        self
    }

    fn value(credential: &Credential, one: &str, two: &str) -> String {
        credential_value(credential, one, two)
    }

    fn web_credential(&self, credential: &Credential) -> bool {
        Self::value(credential, "clientId", "client_id") == XunleiWebLogin::CLIENT_ID
            && credential.field("authType") == "webToken"
    }

    fn client_version(&self, credential: &Credential) -> String {
        if self.web_credential(credential) {
            XunleiProtocol::WEB_VERSION.to_string()
        } else {
            Self::value(credential, "clientVersion", "client_version")
                .if_empty(XunleiProtocol::VERSION)
        }
    }

    fn cache_key(credential: &Credential) -> String {
        format!(
            "{}\u{1f}{}\u{1f}{}",
            credential.primary(),
            credential.secondary(),
            credential.field("refreshToken")
        )
    }

    fn headers(&self, a: &XunleiSession) -> HashMap<String, String> {
        let mut headers = http_headers(&[
            (
                "User-Agent",
                if self.web_credential(&a.credential) {
                    DESKTOP_UA
                } else {
                    UA
                },
            ),
            ("Content-Type", "application/json"),
            ("Origin", "https://pan.xunlei.com"),
            ("Referer", "https://pan.xunlei.com/"),
        ]);
        headers.insert("Authorization".into(), format!("Bearer {}", a.access));
        headers.insert("X-Device-Id".into(), a.device.clone());
        headers.insert("X-Client-Version".into(), a.version.clone());
        if !a.captcha.is_empty() {
            headers.insert("X-Captcha-Token".into(), a.captcha.clone());
        }
        if !a.client_id.is_empty() {
            headers.insert("X-Client-Id".into(), a.client_id.clone());
        }
        headers
    }

    async fn auth(&self, credential: &Credential) -> AppResult<XunleiSession> {
        self.http.checkpoint()?;
        let cached = self
            .refreshed
            .lock()
            .ok()
            .and_then(|map| map.get(&Self::cache_key(credential)).cloned());
        let credential = cached.unwrap_or_else(|| credential.clone());
        if credential.field("autoLoginBlocked") == "1" {
            return Err(AppError::login_required(AUTO_LOGIN_FAILURE_MESSAGE));
        }
        let mut device = Self::value(&credential, "deviceId", "device_id");
        if device.is_empty() {
            device = self.devices.get().await?.id;
        }
        let mut a = XunleiSession {
            access: Self::value(&credential, "accessToken", "access_token")
                .if_empty(credential.primary().clone()),
            refresh: Self::value(&credential, "refreshToken", "refresh_token")
                .if_empty(credential.secondary().clone()),
            captcha: Self::value(&credential, "captchaToken", "captcha_token"),
            device,
            client_id: Self::value(&credential, "clientId", "client_id"),
            client_secret: Self::value(&credential, "clientSecret", "client_secret"),
            version: self.client_version(&credential),
            credential,
            password_renewed: false,
        };
        self.http.checkpoint()?;
        let expiry = XunleiProtocol::jwt(&a.access).integer("exp");
        let now = chrono::Utc::now().timestamp();
        if a.access.is_empty() || (expiry > 0 && expiry - now <= 60) {
            if !self.refresh(&mut a, false).await? {
                return Err(AppError::login_required("迅雷登录已过期，请重新登录"));
            }
        }
        Ok(a)
    }

    async fn refresh(&self, a: &mut XunleiSession, password_only: bool) -> AppResult<bool> {
        let access = a.access.clone();
        let result = self
            .refresh_gate
            .run(|| async {
                self.http.checkpoint()?;
                // Another request may have refreshed the same stored
                // credential while this one waited on the gate; adopt its
                // result instead of rotating the refresh token twice.
                let cached = self
                    .refreshed
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&Self::cache_key(&a.credential)).cloned());
                if let Some(updated) = cached {
                    let updated_access = Self::value(&updated, "accessToken", "access_token")
                        .if_empty(updated.primary());
                    if !updated_access.is_empty() && updated_access != a.access {
                        Self::apply_credential(a, updated);
                        return Ok(true);
                    }
                }
                if a.access != access {
                    return Ok(true);
                }
                if !password_only && self.refresh_token(a).await? {
                    return Ok(true);
                }
                // Dart falls back to a stored password login callback here.
                // Without a CredentialStore the Rust connector keeps that
                // branch disabled (see `XunleiLoginService::password` for a
                // manual re-login), so an expired refresh token asks the user
                // to sign in again.
                self.password_refresh(a).await
            })
            .await;
        result
    }

    async fn password_refresh(&self, _a: &mut XunleiSession) -> AppResult<bool> {
        Ok(false)
    }

    fn apply_credential(a: &mut XunleiSession, credential: Credential) {
        a.access = Self::value(&credential, "accessToken", "access_token")
            .if_empty(credential.primary());
        a.refresh = Self::value(&credential, "refreshToken", "refresh_token")
            .if_empty(credential.secondary());
        a.captcha = Self::value(&credential, "captchaToken", "captcha_token");
        a.device = Self::value(&credential, "deviceId", "device_id").if_empty(a.device.clone());
        a.client_id = Self::value(&credential, "clientId", "client_id");
        a.client_secret = Self::value(&credential, "clientSecret", "client_secret");
        a.version = if a.client_id == XunleiWebLogin::CLIENT_ID
            && credential.field("authType") == "webToken"
        {
            XunleiProtocol::WEB_VERSION.to_string()
        } else {
            Self::value(&credential, "clientVersion", "client_version")
                .if_empty(XunleiProtocol::VERSION)
        };
        a.credential = credential;
    }

    async fn refresh_token(&self, a: &mut XunleiSession) -> AppResult<bool> {
        self.http.checkpoint()?;
        let sent = a.credential.clone();
        let web = a.client_id == XunleiWebLogin::CLIENT_ID
            && a.credential.field("authType") == "webToken";
        if a.refresh.is_empty() || a.client_id.is_empty() || (!web && a.client_secret.is_empty()) {
            return Ok(false);
        }
        let mut body = Json::new();
        body.insert("grant_type".into(), json!("refresh_token"));
        body.insert("client_id".into(), json!(a.client_id));
        if !a.client_secret.is_empty() {
            body.insert("client_secret".into(), json!(a.client_secret));
        }
        body.insert("refresh_token".into(), json!(a.refresh));
        let url = format!("{}/v1/auth/token", XunleiProtocol::AUTH_BASE);
        let response = if web {
            let headers = http_headers(&[
                ("X-Device-Id", a.device.as_str()),
                ("X-Client-Id", a.client_id.as_str()),
                ("Origin", "https://pan.xunlei.com"),
                ("Referer", "https://pan.xunlei.com/"),
                ("User-Agent", DESKTOP_UA),
            ]);
            self.http
                .post_json(&url, &Value::Object(body.clone()), &headers)
                .await?
        } else {
            let headers = http_headers(&[("X-Device-Id", a.device.as_str())]);
            self.http
                .post_form(&url, &json_form(&body), &headers)
                .await?
        };
        self.http.checkpoint()?;
        if sent.primary() != a.credential.primary()
            || sent.secondary() != a.credential.secondary()
            || sent.field("accessToken") != a.credential.field("accessToken")
        {
            return Ok(true);
        }
        XunleiLoginService::check_available(&response)?;
        if !response.successful() {
            return Ok(false);
        }
        let j = response.json()?;
        let access = j.str("access_token").if_empty(j.str("accessToken"));
        if access.is_empty() || access == "null" {
            return Ok(false);
        }
        a.access = access;
        a.refresh = j
            .str("refresh_token")
            .if_empty(j.str("refreshToken"))
            .if_empty(a.refresh.clone());
        self.persist(a);
        Ok(true)
    }

    fn persist(&self, a: &mut XunleiSession) {
        let mut fields = HashMap::new();
        fields.insert("primary".into(), a.access.clone());
        fields.insert("secondary".into(), a.refresh.clone());
        fields.insert("accessToken".into(), a.access.clone());
        fields.insert("refreshToken".into(), a.refresh.clone());
        fields.insert("deviceId".into(), a.device.clone());
        fields.insert("captchaToken".into(), a.captcha.clone());
        fields.insert("clientId".into(), a.client_id.clone());
        fields.insert("clientSecret".into(), a.client_secret.clone());
        fields.insert("clientVersion".into(), a.version.clone());
        let previous = a.credential.clone();
        let updated = previous.with_fields_preserve(fields);
        if let Ok(mut map) = self.refreshed.lock() {
            map.insert(Self::cache_key(&previous), updated.clone());
        }
        a.credential = updated;
    }

    async fn refresh_captcha(&self, a: &mut XunleiSession, action: &str) -> AppResult<bool> {
        self.http.checkpoint()?;
        let sent = a.credential.clone();
        let web = self.web_credential(&sent);
        if !web && (a.client_id != XunleiProtocol::CLIENT_ID || a.version != XunleiProtocol::VERSION)
        {
            return Ok(false);
        }
        let timestamp = chrono::Utc::now().timestamp_millis().to_string();
        let mut meta = Json::new();
        meta.insert("client_version".into(), json!(a.version));
        meta.insert(
            "package_name".into(),
            json!(if web {
                XunleiProtocol::WEB_PACKAGE_NAME
            } else {
                XunleiProtocol::PACKAGE_NAME
            }),
        );
        meta.insert("timestamp".into(), json!(timestamp));
        meta.insert(
            "captcha_sign".into(),
            json!(if web {
                XunleiProtocol::web_captcha_sign(&a.device, &timestamp)
            } else {
                XunleiProtocol::captcha_sign(&a.device, &timestamp)
            }),
        );
        meta.insert(
            "user_id".into(),
            json!(XunleiProtocol::jwt(&a.access)
                .str("sub")
                .if_empty(sent.field("userId"))),
        );
        let mut body = Json::new();
        body.insert("client_id".into(), json!(a.client_id));
        body.insert("device_id".into(), json!(a.device));
        body.insert("action".into(), json!(action));
        body.insert("captcha_token".into(), json!(a.captcha));
        if !web {
            body.insert(
                "redirect_uri".into(),
                json!("xlaccsdk01://xunlei.com/callback?state=harbor"),
            );
        }
        body.insert("meta".into(), Value::Object(meta));
        let mut headers = http_headers(&[
            (
                "User-Agent",
                if web {
                    DESKTOP_UA
                } else {
                    XunleiProtocol::APP_UA
                },
            ),
            ("Accept", "application/json;charset=UTF-8"),
            ("X-Client-Id", a.client_id.as_str()),
            ("X-Device-Id", a.device.as_str()),
            ("X-Client-Version", a.version.as_str()),
        ]);
        if web {
            headers.insert("Origin".into(), "https://pan.xunlei.com".into());
            headers.insert("Referer".into(), "https://pan.xunlei.com/".into());
        }
        let url = format!("{}/v1/shield/captcha/init", XunleiProtocol::AUTH_BASE);
        let response = match self
            .http
            .post_json(&url, &Value::Object(body.clone()), &headers)
            .await
        {
            Ok(response) => response,
            Err(error) => {
                self.http.checkpoint()?;
                if matches!(
                    error.kind,
                    ErrorKind::HttpConnection | ErrorKind::HttpTimeout | ErrorKind::HttpCancelled
                ) {
                    return Err(error);
                }
                return Ok(false);
            }
        };
        self.http.checkpoint()?;
        if sent.primary() != a.credential.primary()
            || sent.field("accessToken") != a.credential.field("accessToken")
        {
            return Ok(!a.captcha.is_empty());
        }
        XunleiLoginService::check_available(&response)?;
        let j = response.json()?;
        let token = j.str("captcha_token");
        if !response.successful() || token.is_empty() || token == "null" || !j.str("url").is_empty()
        {
            return Ok(false);
        }
        a.captcha = token;
        self.persist(a);
        Ok(true)
    }

    async fn pan(
        &self,
        method: &str,
        path: &str,
        a: &mut XunleiSession,
        body: Option<&Json>,
        params: &[(String, String)],
    ) -> AppResult<Json> {
        let url = query_pairs(&format!("{BASE}{path}"), params);
        let action = format!("{method}:{path}");
        let mut refreshed = false;
        let mut captcha_refreshed = false;
        for attempt in 0..3 {
            self.http.checkpoint()?;
            let sent_access = a.access.clone();
            let sent_captcha = a.captcha.clone();
            let headers = self.headers(a);
            let response = self
                .http
                .request(
                    method,
                    &url,
                    body.map(|b| {
                        RequestBody::Text(
                            serde_json::to_string(&Value::Object(b.clone()))
                                .unwrap_or_else(|_| "{}".to_string()),
                        )
                    }),
                    &headers,
                    true,
                    Some("application/json"),
                )
                .await?;
            self.http.checkpoint()?;
            let j = match response.json() {
                Ok(j) => j,
                Err(error) => {
                    if response.status != 401 {
                        return Err(error);
                    }
                    Json::new()
                }
            };
            let error = j.str("error");
            let captcha_rejected = error == "captcha_invalid" || error == "captcha_required";
            let unauthenticated = response.status == 401 || error == "unauthenticated";
            if unauthenticated
                && attempt < 2
                && (a.access != sent_access || self.refresh(a, refreshed).await?)
            {
                refreshed = true;
                self.refresh_captcha(a, &action).await?;
                continue;
            }
            if captcha_rejected
                && !captcha_refreshed
                && attempt < 2
                && (a.captcha != sent_captcha || self.refresh_captcha(a, &action).await?)
            {
                captcha_refreshed = true;
                continue;
            }
            if unauthenticated || captcha_rejected {
                // Dart blocks automatic password re-login after a failed
                // renewal; without a credential store this only surfaces the
                // login-required error.
                if a.password_renewed {
                    a.password_renewed = false;
                }
                return Err(AppError::login_required(
                    "迅雷登录已失效，请重新登录并完成验证",
                ));
            }
            let message = j
                .str("error_description")
                .if_empty(j.str("message"))
                .if_empty(error.clone())
                .if_empty(format!("迅雷请求失败（HTTP {}）", response.status));
            if path == "/drive/v1/share/detail"
                && response.status == 403
                && error == "permission_denied"
            {
                return Err(AppError::new(message));
            }
            let require_message = if error == "captcha_invalid" {
                format!("{message}；请重新登录迅雷账号")
            } else {
                message
            };
            require(
                response.successful() && error.is_empty() && j.integer("error_code") == 0,
                require_message,
            )?;
            return Ok(if j.get("data").map(|v| v.is_object()).unwrap_or(false) {
                j.obj("data")
            } else {
                j
            });
        }
        Err(AppError::login_required("迅雷登录已过期，请重新登录"))
    }

    async fn account_session(&self, a: &mut XunleiSession) -> AppResult<CloudAccount> {
        let data = self.pan("GET", "/drive/v1/about", a, None, &[]).await?;
        let jwt = XunleiProtocol::jwt(&a.access);
        let quota = data.obj("quota");
        let used = quota.str("usage").parse::<i64>().ok();
        let total = quota.str("limit").parse::<i64>().ok();
        require(
            used.map(|v| v >= 0).unwrap_or(false) && total.map(|v| v > 0).unwrap_or(false),
            "迅雷未返回有效容量，请重试",
        )?;
        let nickname = a
            .credential
            .field("nickname")
            .if_empty(jwt.str("name"))
            .if_empty(jwt.str("nickname"))
            .if_empty(jwt.str("sub"))
            .if_empty("迅雷用户");
        Ok(CloudAccount::new(nickname, used.unwrap(), total.unwrap()))
    }

    async fn share_page(
        &self,
        id: &str,
        passcode: &str,
        page_token: &str,
        a: &mut XunleiSession,
    ) -> AppResult<Json> {
        let params = vec![
            ("share_id".to_string(), id.to_string()),
            ("pass_code".to_string(), passcode.to_string()),
            ("limit".to_string(), "100".to_string()),
            ("page_token".to_string(), page_token.to_string()),
            ("thumbnail_size".to_string(), "SIZE_LARGE".to_string()),
        ];
        let data = self
            .pan("GET", "/drive/v1/share", a, None, &params)
            .await?;
        let status = data.str("share_status");
        require(
            status != "PASS_CODE_EMPTY" && status != "PASS_CODE_NEED",
            "该迅雷分享需要提取码",
        )?;
        require(status != "PASS_CODE_ERROR", "迅雷分享提取码错误")?;
        Ok(data)
    }

    fn files(data: &Json, parent: &str, share: bool) -> AppResult<Vec<CloudFile>> {
        require(
            data.get("files").map(|v| v.is_array()).unwrap_or(false),
            "迅雷文件列表响应不完整，请刷新重试",
        )?;
        let mut out = Vec::new();
        for j in data.list("files") {
            require(!j.str("id").is_empty(), "迅雷文件标识缺失，请刷新列表")?;
            let hashes = if j.get("hash").map(|v| v.is_object()).unwrap_or(false) {
                j.obj("hash")
            } else {
                j.obj("hashes")
            };
            let hash_type = if !hashes.str("md5").is_empty() {
                Some("md5".to_string())
            } else if !hashes.str("sha1").is_empty() {
                Some("sha1".to_string())
            } else {
                None
            };
            let hash_value = hash_type.as_ref().map(|t| hashes.str(t));
            let mut file = CloudFile::new(j.str("id"), j.str("name"))
                .size(j.integer("size"))
                .directory(j.str("kind") == "drive#folder")
                .parent(if share {
                    parent.to_string()
                } else {
                    j.str("parent_id").if_empty(parent)
                })
                .modified(j.str("modified_time"))
                .thumbnail(j.str("thumbnail_link"));
            file.hash_type = hash_type;
            file.hash_value = hash_value;
            out.push(file);
        }
        Ok(out)
    }

    async fn restore(
        &self,
        s: &BrowseSession,
        selected: &[CloudFile],
        target: &str,
        a: &mut XunleiSession,
    ) -> AppResult<Vec<String>> {
        let mut body = Json::new();
        body.insert("share_id".into(), json!(s.meta("shareId")));
        body.insert("pass_code_token".into(), json!(s.meta("passCodeToken")));
        body.insert("parent_id".into(), json!(target));
        body.insert("ancestor_ids".into(), json!([]));
        body.insert(
            "file_ids".into(),
            Value::Array(
                selected
                    .iter()
                    .map(|f| Value::String(f.id.clone()))
                    .collect(),
            ),
        );
        body.insert("specify_parent_id".into(), json!(true));
        let data = self
            .pan("POST", "/drive/v1/share/restore", a, Some(&body), &[])
            .await?;
        let mapping = serde_json::from_str::<Value>(&data.obj("params").str("trace_file_ids"))
            .map(|v| as_json(&v))
            .unwrap_or_default();
        let mapped: Vec<String> = selected
            .iter()
            .map(|f| mapping.str(&f.id))
            .filter(|id| !id.is_empty())
            .collect();
        let restored = if !mapped.is_empty() {
            mapped
        } else if !data.str("file_id").is_empty() {
            vec![data.str("file_id")]
        } else {
            Vec::new()
        };
        require(
            restored.len() == selected.len(),
            "迅雷未确认全部文件的转存结果，请刷新目标目录确认",
        )?;
        Ok(restored)
    }

    fn personal(s: &BrowseSession) -> AppResult<()> {
        require(s.mode == BrowseMode::Personal, "请在个人网盘中执行此操作")
    }

    async fn create_folder_inner(
        &self,
        a: &mut XunleiSession,
        parent: &str,
        name: &str,
    ) -> AppResult<CloudFile> {
        let mut body = Json::new();
        body.insert("kind".into(), json!("drive#folder"));
        body.insert("name".into(), json!(name));
        body.insert("parent_id".into(), json!(parent));
        body.insert("space".into(), json!(""));
        let data = self
            .pan("POST", "/drive/v1/files", a, Some(&body), &[])
            .await?;
        let wrapped = data.contains_key("file");
        let file = if wrapped { data.obj("file") } else { data.clone() };
        let id = if file.get("id").map(|v| v.is_string()).unwrap_or(false) {
            file.str("id").trim().to_string()
        } else {
            String::new()
        };
        require(
            !id.is_empty()
                && id != "null"
                && (file.str("kind").is_empty() || file.str("kind") == "drive#folder")
                && (wrapped
                    || !data.get("task").map(|v| v.is_object()).unwrap_or(false)
                    || file.str("kind") == "drive#folder"),
            "迅雷创建目录响应缺少有效文件夹 ID，请重试",
        )?;
        require(
            (file.str("phase").is_empty() || file.str("phase") == "PHASE_TYPE_COMPLETE")
                && data.obj("task").str("phase") != "PHASE_TYPE_ERROR",
            "迅雷文件夹尚未创建成功，请稍后重试",
        )?;
        require(
            !file.contains_key("parent_id") || file.str("parent_id") == parent,
            "迅雷返回的文件夹位置与请求不一致，请刷新网盘后重试",
        )?;
        Ok(CloudFile::new(id, file.str("name").if_empty(name))
            .directory(true)
            .parent(parent))
    }

    async fn confirm_upload(
        &self,
        s: &BrowseSession,
        parent: &str,
        credential: &Credential,
        source: &UploadFile,
        id: &str,
        progress: &Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        report_progress(progress, UploadPhase::Finishing, source.size, source.size);
        for attempt in 0..8 {
            self.http.checkpoint()?;
            let files = match self.list(s, parent, Some(credential)).await {
                Ok(files) => files,
                Err(error) => {
                    if !error.retryable || attempt == 7 {
                        return Err(error);
                    }
                    tokio::time::sleep(Duration::from_millis(750)).await;
                    continue;
                }
            };
            let matches: Vec<&CloudFile> = files
                .iter()
                .filter(|f| {
                    !f.is_directory
                        && if !id.is_empty() {
                            f.id == id
                        } else {
                            f.name == source.name
                        }
                })
                .collect();
            require(
                matches.len() <= 1,
                "上传目录中出现同名文件，请刷新后确认",
            )?;
            if let Some(found) = matches.first() {
                require(
                    found.size == source.size,
                    "上传后的文件大小不一致，请重新检查",
                )?;
                return Ok((*found).clone());
            }
            if attempt < 7 {
                tokio::time::sleep(Duration::from_millis(750)).await;
            }
        }
        Err(AppError::new(
            "上传已提交，网盘仍在处理，请稍后刷新文件列表",
        ))
    }

    async fn s3_upload(
        &self,
        file: &UploadFile,
        params: &Json,
        progress: &Option<UploadProgressCallback>,
    ) -> AppResult<()> {
        let endpoint = params.str("endpoint");
        let bucket = params.str("bucket");
        let object = params.str("key");
        let access = params.str("access_key_id");
        let secret = params.str("access_key_secret");
        let token = params.str("security_token");
        require(
            !endpoint.is_empty()
                && !bucket.is_empty()
                && !object.is_empty()
                && !access.is_empty()
                && !secret.is_empty(),
            "网盘未返回完整上传凭据",
        )?;
        let raw = if endpoint.contains("://") {
            endpoint
        } else {
            format!("https://{endpoint}")
        };
        let mut base = url::Url::parse(&raw).map_err(|_| AppError::new("网盘返回的上传地址无效"))?;
        let host = base.host_str().unwrap_or("").to_string();
        if !host.starts_with(&format!("{bucket}.")) {
            base.set_host(Some(&format!("{bucket}.{host}")))
                .map_err(|_| AppError::new("网盘返回的上传地址无效"))?;
        }
        let host_port = format!(
            "{}{}",
            base.host_str().unwrap_or(""),
            base.port().map(|p| format!(":{p}")).unwrap_or_default()
        );
        let authority = host_port.clone();
        let origin = format!("{}://{host_port}", base.scheme());
        let path = format!(
            "/{}",
            object
                .split('/')
                .map(aws_escape)
                .collect::<Vec<_>>()
                .join("/")
        );
        checked_cloud_url(&format!("{origin}{path}"), "网盘返回的上传地址无效")?;

        let chunk_size = std::cmp::max(8 * 1024 * 1024, ((file.size as f64) / 9000.0).ceil() as i64);
        if file.size <= chunk_size {
            self.s3_request(
                &origin,
                &authority,
                &path,
                &access,
                &secret,
                &token,
                file,
                progress,
                "PUT",
                &[],
                "",
                Some((0, file.size)),
            )
            .await?;
            return Ok(());
        }
        let initiated = self
            .s3_request(
                &origin,
                &authority,
                &path,
                &access,
                &secret,
                &token,
                file,
                progress,
                "POST",
                &[("uploads".to_string(), String::new())],
                "",
                None,
            )
            .await?;
        let upload_id = xml_value(&initiated.body, "UploadId");
        require(!upload_id.is_empty(), "网盘未创建分段上传任务")?;
        let count = ((file.size + chunk_size - 1) / chunk_size) as usize;
        let mut etags = vec![String::new(); count];
        let mut complete = false;
        let outcome: AppResult<()> = async {
            // Dart uploads parts through the shared limiter with concurrency
            // 3; this port sends them sequentially to keep the retry/progress
            // state simple while preserving the same SigV4 requests.
            for index in 0..count {
                let start = index as i64 * chunk_size;
                let end = std::cmp::min(file.size, start + chunk_size);
                let result = self
                    .s3_request(
                        &origin,
                        &authority,
                        &path,
                        &access,
                        &secret,
                        &token,
                        file,
                        progress,
                        "PUT",
                        &[
                            ("uploadId".to_string(), upload_id.clone()),
                            ("partNumber".to_string(), (index + 1).to_string()),
                        ],
                        "",
                        Some((start, end)),
                    )
                    .await?;
                let etag = result.header("etag");
                require(!etag.is_empty(), "网盘未确认上传分段")?;
                etags[index] = etag;
            }
            report_progress(progress, UploadPhase::Finishing, file.size, file.size);
            let result = self
                .s3_request(
                    &origin,
                    &authority,
                    &path,
                    &access,
                    &secret,
                    &token,
                    file,
                    progress,
                    "POST",
                    &[("uploadId".to_string(), upload_id.clone())],
                    &complete_xml(&etags),
                    None,
                )
                .await?;
            require(
                !result.body.contains("<Error>"),
                "网盘未完成分段合并",
            )?;
            complete = true;
            Ok(())
        }
        .await;
        if outcome.is_err() && !complete {
            let _ = self
                .s3_request(
                    &origin,
                    &authority,
                    &path,
                    &access,
                    &secret,
                    &token,
                    file,
                    progress,
                    "DELETE",
                    &[("uploadId".to_string(), upload_id)],
                    "",
                    None,
                )
                .await;
        }
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    async fn s3_request(
        &self,
        origin: &str,
        authority: &str,
        path: &str,
        access: &str,
        secret: &str,
        token: &str,
        file: &UploadFile,
        progress: &Option<UploadProgressCallback>,
        method: &str,
        parameters: &[(String, String)],
        body: &str,
        range: Option<(i64, i64)>,
    ) -> AppResult<HttpResult> {
        let content_hash = match range {
            Some((start, end)) => {
                let data = collect_range_async(file, start, end).await?;
                sha256_hex(&data)
            }
            None => sha256_hex(body.as_bytes()),
        };
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let date = &stamp[..8];
        let mut signed = std::collections::BTreeMap::new();
        signed.insert("host".to_string(), authority.to_string());
        signed.insert("x-amz-content-sha256".to_string(), content_hash.clone());
        signed.insert("x-amz-date".to_string(), stamp.clone());
        if !token.is_empty() {
            signed.insert("x-amz-security-token".to_string(), token.to_string());
        }
        let names: Vec<String> = signed.keys().cloned().collect();
        let signed_headers = names.join(";");
        let mut sorted_params: Vec<(String, String)> = parameters.to_vec();
        sorted_params.sort_by(|a, b| a.0.cmp(&b.0));
        let canonical_query = sorted_params
            .iter()
            .map(|(key, value)| format!("{}={}", aws_escape(key), aws_escape(value)))
            .collect::<Vec<_>>()
            .join("&");
        let canonical_headers = names
            .iter()
            .map(|key| format!("{key}:{}\n", signed[key]))
            .collect::<String>();
        let canonical = format!(
            "{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{content_hash}"
        );
        let scope = format!("{date}/xunlei/s3/aws4_request");
        type HmacSha256 = Hmac<Sha256>;
        fn sign(key: &[u8], value: &str) -> Vec<u8> {
            let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key");
            mac.update(value.as_bytes());
            mac.finalize().into_bytes().to_vec()
        }
        let k_date = sign(format!("AWS4{secret}").as_bytes(), date);
        let k_region = sign(&k_date, "xunlei");
        let k_service = sign(&k_region, "s3");
        let k_signing = sign(&k_service, "aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            sha256_hex(canonical.as_bytes())
        );
        let signature = hex::encode(sign(&k_signing, &string_to_sign));
        let mut headers = http_headers(&[
            ("host", authority),
            ("x-amz-content-sha256", content_hash.as_str()),
            ("x-amz-date", stamp.as_str()),
        ]);
        if !token.is_empty() {
            headers.insert("x-amz-security-token".to_string(), token.to_string());
        }
        headers.insert(
            "Authorization".to_string(),
            format!(
                "AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
            ),
        );
        let url = if canonical_query.is_empty() {
            format!("{origin}{path}")
        } else {
            format!("{origin}{path}?{canonical_query}")
        };
        let response = match range {
            Some((start, end)) => {
                let length = end - start;
                let size = file.size;
                let progress_for_http = progress.clone();
                let on_progress: wenxi_http::UploadProgress = Arc::new(move |sent, _total| {
                    if let Some(cb) = &progress_for_http {
                        let absolute = start + sent.clamp(0, length);
                        let bound = size.max(0);
                        cb(wenxi_core::uploads::UploadProgress::new(
                            UploadPhase::Uploading,
                            absolute.clamp(0, bound),
                            size,
                        ));
                    }
                });
                let upload = HttpUpload {
                    open: upload_stream(file.clone(), start, end, 256 * 1024),
                    length,
                    fields: None,
                    file_name: String::new(),
                    field_name: String::new(),
                    on_progress: Some(on_progress),
                    binary_response: false,
                };
                let content_type = if file.mime_type.is_empty() {
                    "application/octet-stream"
                } else {
                    file.mime_type.as_str()
                };
                self.http
                    .request(
                        method,
                        &url,
                        Some(RequestBody::Upload(upload)),
                        &headers,
                        false,
                        Some(content_type),
                    )
                    .await?
            }
            None => {
                self.http
                    .request(
                        method,
                        &url,
                        Some(RequestBody::Text(body.to_string())),
                        &headers,
                        false,
                        Some("application/xml"),
                    )
                    .await?
            }
        };
        require(
            response.successful() && !xml_error(&response.body),
            format!("网盘上传服务返回错误（HTTP {}）", response.status),
        )?;
        Ok(response)
    }
}

fn aws_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        let c = *byte as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_error(body: &str) -> bool {
    Regex::new(r"<(?:[\w-]+:)?Error(?:\s|>)")
        .unwrap()
        .is_match(body)
}

fn xml_value(text: &str, tag: &str) -> String {
    let pattern = format!("<{tag}>([\\s\\S]*?)</{tag}>");
    let value = Regex::new(&pattern)
        .ok()
        .and_then(|re| re.captures(text))
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn complete_xml(etags: &[String]) -> String {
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

#[async_trait]
impl CloudConnector for XunleiConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Xunlei
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let mut a = self.auth(credential).await?;
        self.account_session(&mut a).await
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        let Some(c) = credential else {
            return Err(AppError::login_required("迅雷分享解析需要先登录"));
        };
        let share_id = link.share_id.clone().unwrap_or_default();
        require(!share_id.is_empty(), "迅雷分享链接缺少分享 ID")?;
        let passcode = link.passcode.clone().unwrap_or_default();
        let mut a = self.auth(c).await?;
        let data = self
            .share_page(&share_id, &passcode, "", &mut a)
            .await?;
        let mut metadata = HashMap::new();
        metadata.insert("shareId".to_string(), share_id);
        metadata.insert("passCode".to_string(), passcode);
        metadata.insert("passCodeToken".to_string(), data.str("pass_code_token"));
        Ok(BrowseSession {
            platform: CloudPlatform::Xunlei,
            mode: BrowseMode::Share,
            title: data.str("title").if_empty("迅雷分享"),
            root_id: String::new(),
            metadata,
            source_link: Some(link.clone()),
        })
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        self.auth(credential).await?;
        Ok(BrowseSession::new(
            CloudPlatform::Xunlei,
            BrowseMode::Personal,
            "我的迅雷云盘",
            "",
        ))
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        let Some(c) = credential else {
            return Err(AppError::login_required("请先登录迅雷云盘"));
        };
        let mut a = self.auth(c).await?;
        let share = session.mode == BrowseMode::Share;
        let mut result = Vec::new();
        let mut seen = HashSet::new();
        let mut pages = HashSet::new();
        let mut page_token = String::new();
        for page in 0..100 {
            let data = if share {
                if parent.is_empty() {
                    self.share_page(
                        &session.meta("shareId"),
                        &session.meta("passCode"),
                        &page_token,
                        &mut a,
                    )
                    .await?
                } else {
                    let params = vec![
                        ("share_id".to_string(), session.meta("shareId")),
                        ("parent_id".to_string(), parent.to_string()),
                        ("pass_code_token".to_string(), session.meta("passCodeToken")),
                        ("limit".to_string(), "100".to_string()),
                        ("page_token".to_string(), page_token.clone()),
                        ("thumbnail_size".to_string(), "SIZE_LARGE".to_string()),
                    ];
                    self.pan("GET", "/drive/v1/share/detail", &mut a, None, &params)
                        .await?
                }
            } else {
                let params = vec![
                    ("parent_id".to_string(), parent.to_string()),
                    ("page_token".to_string(), page_token.clone()),
                    ("limit".to_string(), "100".to_string()),
                    ("with_audit".to_string(), "true".to_string()),
                    (
                        "filters".to_string(),
                        "{\"trashed\":{\"eq\":false}}".to_string(),
                    ),
                ];
                self.pan("GET", "/drive/v1/files", &mut a, None, &params)
                    .await?
            };
            for file in Self::files(&data, parent, share)? {
                if seen.insert(file.id.clone()) {
                    result.push(file);
                }
            }
            page_token = data.str("next_page_token");
            if page_token.is_empty() || !pages.insert(page_token.clone()) {
                break;
            }
            require(page < 99, "目录文件过多，请缩小范围后重试")?;
        }
        Ok(result)
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(!file.is_directory, "文件夹不能直接下载")?;
        let Some(c) = credential else {
            return Err(AppError::login_required("请先登录迅雷云盘"));
        };
        let mut a = self.auth(c).await?;
        let mut id = file.id.clone();
        let mut cleanup: Option<DownloadCleanup> = None;
        if session.mode == BrowseMode::Share {
            let name = format!("AsterLink临时转存_{}", new_id());
            let directory = self.create_folder_inner(&mut a, "", &name).await?;
            require(
                directory.name == name,
                "迅雷返回的临时目录与请求不一致，请刷新网盘后重试",
            )?;
            let mut item = DownloadCleanup::new("");
            item.action = Some(as_json(&json!({
                "kind": "temporary-folder",
                "platform": CloudPlatform::Xunlei.key(),
                "folderId": directory.id,
                "name": name,
                "accountRevision": a.credential.updated_at,
            })));
            if let Some(callback) = &self.stage_cleanup {
                callback(item.clone());
            }
            let ids = self
                .restore(session, std::slice::from_ref(file), &directory.id, &mut a)
                .await?;
            require(!ids.is_empty(), "迅雷转存完成后未返回新文件 ID")?;
            id = ids[0].clone();
            cleanup = Some(item);
        }
        let path = format!("/drive/v1/files/{}", encode_component(&id));
        let params = vec![
            ("_magic".to_string(), "2021".to_string()),
            ("usage".to_string(), "PLAY".to_string()),
            ("thumbnail_size".to_string(), "SIZE_LARGE".to_string()),
            ("with".to_string(), "hdr10".to_string()),
            ("with".to_string(), "subtitle_files".to_string()),
            ("with".to_string(), "task".to_string()),
            ("with".to_string(), "public_share_tag".to_string()),
        ];
        let data = self.pan("GET", &path, &mut a, None, &params).await?;
        let url = data
            .obj("links")
            .obj("application/octet-stream")
            .str("url")
            .if_empty(data.str("web_content_link"));
        require(!url.is_empty(), "迅雷没有返回可用下载链接")?;
        let parsed = url::Url::parse(&url).map_err(|_| AppError::new("迅雷返回的下载地址无效"))?;
        require(
            matches!(parsed.scheme(), "http" | "https")
                && !parsed.host_str().unwrap_or("").is_empty()
                && parsed.username().is_empty()
                && parsed.password().is_none(),
            "迅雷返回的下载地址无效",
        )?;
        let size = data.integer_or("size", file.size);
        require(
            file.size <= 0 || size <= 0 || size == file.size,
            "迅雷返回的文件大小与所选文件不一致，请刷新列表",
        )?;
        let mut spec = DownloadSpec::new(url, data.str("name").if_empty(file.name.clone()));
        spec.expected_size = if size > 0 { size } else { file.size };
        spec.headers = http_headers(&[("User-Agent", XunleiProtocol::APP_UA)]);
        spec.checksum_type = file.hash_type.clone();
        spec.checksum_value = file.hash_value.clone();
        spec.cleanup = cleanup;
        Ok(spec)
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        require(session.can_manage_files(), "请在个人网盘中上传文件")?;
        let mut a = self.auth(credential).await?;
        let mut block_size: i64 = 0x40000;
        while (source.size as f64) / (block_size as f64) > 512.0 && block_size < 0x200000 {
            block_size *= 2;
        }
        let mut hashes: Vec<u8> = Vec::new();
        let mut start = 0i64;
        while start < source.size {
            self.http.checkpoint()?;
            let end = std::cmp::min(source.size, start + block_size);
            let data = collect_range_async(source, start, end).await?;
            hashes.extend_from_slice(&sha1_bytes(&data));
            report_progress(&on_progress, UploadPhase::Preparing, end, source.size);
            start = end;
        }
        let gcid = sha1_hex(&hashes).to_uppercase();
        let mut body = Json::new();
        body.insert("kind".into(), json!("drive#file"));
        body.insert("parent_id".into(), json!(parent));
        body.insert("name".into(), json!(source.name));
        body.insert("size".into(), json!(source.size));
        body.insert("hash".into(), json!(gcid));
        body.insert("upload_type".into(), json!("UPLOAD_TYPE_RESUMABLE"));
        body.insert("space".into(), json!(""));
        let task = self
            .pan("POST", "/drive/v1/files", &mut a, Some(&body), &[])
            .await?;
        let params = task.obj("resumable").obj("params");
        let id = task
            .obj("file")
            .str("id")
            .if_empty(task.str("id"));
        if task.str("upload_type") == "UPLOAD_TYPE_RESUMABLE" || !params.is_empty() {
            self.s3_upload(source, &params, &on_progress).await?;
        }
        self.confirm_upload(session, parent, credential, source, &id, &on_progress)
            .await
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        Self::personal(session)?;
        let mut a = self.auth(credential).await?;
        self.create_folder_inner(&mut a, parent, name).await
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::personal(session)?;
        let mut a = self.auth(credential).await?;
        let path = format!("/drive/v1/files/{}", encode_component(&file.id));
        let mut body = Json::new();
        body.insert("name".into(), json!(name));
        self.pan("PATCH", &path, &mut a, Some(&body), &[]).await?;
        Ok(())
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::personal(session)?;
        let mut a = self.auth(credential).await?;
        let mut body = Json::new();
        body.insert(
            "ids".into(),
            Value::Array(files.iter().map(|f| Value::String(f.id.clone())).collect()),
        );
        let mut to = Json::new();
        to.insert("parent_id".into(), json!(target));
        to.insert("space".into(), json!(""));
        body.insert("to".into(), Value::Object(to));
        body.insert("space".into(), json!(""));
        self.pan("POST", "/drive/v1/files:batchMove", &mut a, Some(&body), &[])
            .await?;
        let ids: HashSet<String> = files.iter().map(|f| f.id.clone()).collect();
        for attempt in 0..8 {
            self.http.checkpoint()?;
            let current = self
                .list(session, target, Some(&a.credential))
                .await?;
            self.http.checkpoint()?;
            let current_ids: HashSet<String> = current.iter().map(|f| f.id.clone()).collect();
            if current_ids.is_superset(&ids) {
                return Ok(());
            }
            if attempt < 7 {
                tokio::time::sleep(self.mutation_delay).await;
            }
        }
        Err(AppError::new(
            "迅雷已受理移动，列表尚未更新，请稍后刷新确认",
        ))
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        Self::personal(session)?;
        let mut a = self.auth(credential).await?;
        let mut body = Json::new();
        body.insert(
            "ids".into(),
            Value::Array(files.iter().map(|f| Value::String(f.id.clone())).collect()),
        );
        body.insert("space".into(), json!(""));
        self.pan("POST", "/drive/v1/files:batchTrash", &mut a, Some(&body), &[])
            .await?;
        Ok(())
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(session.mode == BrowseMode::Share, "请打开分享链接")?;
        let mut a = self.auth(credential).await?;
        self.restore(session, files, target, &mut a).await?;
        Ok(())
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        Self::personal(session)?;
        require(!files.is_empty(), "请选择文件")?;
        let mut a = self.auth(credential).await?;
        let mut share_params = Json::new();
        share_params.insert("subscribe_push".into(), json!("false"));
        share_params.insert("WithPassCodeInLink".into(), json!("true"));
        share_params.insert("with_pass_code_in_link".into(), json!("true"));
        if let Some(passcode) = options.passcode.as_deref() {
            if !passcode.is_empty() {
                share_params.insert("pass_code".into(), json!(passcode));
            }
        }
        let mut body = Json::new();
        body.insert(
            "file_ids".into(),
            Value::Array(files.iter().map(|f| Value::String(f.id.clone())).collect()),
        );
        body.insert("share_to".into(), json!("copy"));
        body.insert("params".into(), Value::Object(share_params));
        body.insert(
            "title".into(),
            json!(options.title.clone().if_empty(files[0].name.clone())),
        );
        body.insert("restore_limit".into(), json!("-1"));
        body.insert(
            "expiration_days".into(),
            json!(options
                .expiry_days
                .map(|days| days.to_string())
                .unwrap_or_else(|| "-1".to_string())),
        );
        let data = self
            .pan("POST", "/drive/v1/share", &mut a, Some(&body), &[])
            .await?;
        let share_id = data.str("share_id");
        let url = data.str("share_url").if_empty(if share_id.is_empty() {
            String::new()
        } else {
            format!("https://pan.xunlei.com/s/{share_id}")
        });
        require(!url.is_empty(), "分享已创建，但服务未返回分享链接")?;
        Ok(ShareCreation::new(
            url,
            data.str("pass_code"),
            data.str("title")
                .if_empty(options.title.clone())
                .if_empty(files[0].name.clone()),
        ))
    }
}

impl XunleiConnector {
    /// Delete a temporary folder created while resolving a share download.
    pub async fn delete_temporary_folder(&self, id: &str, credential: &Credential) -> AppResult<()> {
        require(!id.is_empty(), "迅雷临时目录标识无效")?;
        let mut a = self.auth(credential).await?;
        let mut body = Json::new();
        body.insert("ids".into(), json!([id]));
        body.insert("space".into(), json!(""));
        self.pan("POST", "/drive/v1/files:batchDelete", &mut a, Some(&body), &[])
            .await?;
        Ok(())
    }
}

/// Helper used by tests and callers that need a stable device identity.
pub fn device_from_id(id: &str) -> XunleiDevice {
    XunleiDevice::new(id, id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_helpers_match_upload_io() {
        assert!(xml_error("<Error><Code>X</Code></Error>"));
        assert!(xml_error("<s3:Error>"));
        assert!(!xml_error("<CompleteMultipartUpload></CompleteMultipartUpload>"));
        assert_eq!(
            xml_value("<InitiateMultipartUploadResult><UploadId>abc&amp;123</UploadId></InitiateMultipartUploadResult>", "UploadId"),
            "abc&123"
        );
        assert_eq!(
            complete_xml(&["etag1".to_string(), "e\"2".to_string()]),
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>etag1</ETag></Part><Part><PartNumber>2</PartNumber><ETag>e&quot;2</ETag></Part></CompleteMultipartUpload>"
        );
    }

    #[test]
    fn aws_escape_matches_sigv4_rules() {
        assert_eq!(aws_escape("a b/c~d-e_f.g"), "a%20b%2Fc~d-e_f.g");
        assert_eq!(aws_escape("中文"), "%E4%B8%AD%E6%96%87");
    }

    #[test]
    fn files_parser_reads_hashes_and_share_parent() {
        let data = as_json(&json!({
            "files": [
                {"id": "f1", "name": "a.mkv", "size": 10, "kind": "drive#file", "parent_id": "owner-parent", "hash": {"sha1": "abc"}},
                {"id": "d1", "name": "dir", "kind": "drive#folder"}
            ]
        }));
        let files = XunleiConnector::files(&data, "share-parent", true).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].parent_id, "share-parent");
        assert_eq!(files[0].hash_type.as_deref(), Some("sha1"));
        assert_eq!(files[0].hash_value.as_deref(), Some("abc"));
        assert!(files[1].is_directory);
        assert!(XunleiConnector::files(&Json::new(), "0", false).is_err());
    }
}
