//! Port of `lib/data/providers/tianyi.dart`, `tianyi_captcha.dart`,
//! `tianyi_login.dart`, `domain/tianyi_web_login.dart`, `domain/tianyi_share.dart`
//! and `uploads/tianyi_upload.dart`.
//!
//! Simplifications (documented as required by PORTING.md):
//! * `TianyiLoginService` (password login, captcha gestures, SMS second auth)
//!   and the automatic password-cookie renewal are not part of
//!   `CloudConnector`; the connector keeps the account API and share-login
//!   fallback, and returns the original "登录已失效" error instead of silently
//!   renewing with a stored password.
//! * Cookie rotation is applied inside one operation/session.  Without a
//!   `CredentialStore` the rotated Cookie cannot be persisted across calls.
//! * The captcha image/gesture encryption routines are not ported because no
//!   connector method needs them.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::file_types::{file_kind, FileKind};
use wenxi_core::json::{Json, JsonExt};
use wenxi_core::models::*;
use wenxi_core::rapid_transfer::{content_md5, RapidTransferFile, RapidTransferResult};
use wenxi_core::uploads::UploadFile;
use wenxi_http::{headers as header_map, JsonHttp, RequestBody};
use rsa::RsaPublicKey;

use crate::crypto::{
    aes_ecb_encrypt_pkcs7, hmac_sha1, md5_hex, parse_rsa_public_key, random_hex, rsa_encrypt_base64,
};
use crate::upload::{confirm_upload, hash_source, send_part, HashAlg};
use crate::util::*;

const ORIGIN: &str = "https://cloud.189.cn";
const OPEN_ORIGIN: &str = "https://api.cloud.189.cn";
const H5_ORIGIN: &str = "https://h5.cloud.189.cn";
const FAMILY_APP_KEY: &str = "600100422";
const FAMILY_SESSION_PATH: &str = "portal/v2/getUserBriefInfo";
const FAMILY_TOKEN_PATH: &str = "open/oauth2/getAccessTokenBySsKey";
const ROOT: &str = "-11";
const WEB_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
const MOBILE_UA: &str =
    "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36";
const PAGE_SIZE: i64 = 60;

#[derive(Debug)]
enum TErr {
    App(AppError),
    Expired,
    FileTooLarge,
    PublicLoginRequired,
}

impl From<AppError> for TErr {
    fn from(value: AppError) -> Self {
        Self::App(value)
    }
}

impl From<TErr> for AppError {
    fn from(value: TErr) -> Self {
        match value {
            TErr::App(error) => error,
            TErr::Expired => AppError::login_required("天翼登录已失效，请重新登录"),
            TErr::FileTooLarge => AppError::new(
                "天翼未返回可用下载链接（文件大小限制），请稍后重试或在网页版确认",
            ),
            TErr::PublicLoginRequired => {
                AppError::login_required("天翼要求登录后访问此分享，请先登录天翼云盘")
            }
        }
    }
}

#[derive(Debug, Clone)]
struct TianyiSession {
    cookie: String,
    browser_id: String,
}

impl TianyiSession {
    fn empty() -> Self {
        Self { cookie: String::new(), browser_id: String::new() }
    }

    fn from_credential(credential: Option<&Credential>) -> AppResult<Self> {
        let Some(credential) = credential else {
            return Ok(Self::empty());
        };
        let raw = credential.primary();
        require(tianyi_plausible(&raw), "请先登录天翼云盘")?;
        let normalized = normalize_tianyi(&raw)?;
        let cookie = tianyi_cookie(&normalized);
        let decoded = tianyi_decode(&normalized);
        let field_id = tianyi_browser_id(&credential.field("browserId"));
        let browser_id = if field_id.is_empty() {
            tianyi_browser_id(&decoded.str("browserId"))
        } else {
            field_id
        };
        Ok(Self { cookie, browser_id })
    }
}

struct AccessTokenCache {
    cookie: String,
    token: String,
}

pub struct TianyiConnector {
    http: JsonHttp,
    task_delay: Duration,
    max_task_polls: usize,
    access_token: Mutex<Option<AccessTokenCache>>,
}

impl TianyiConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            task_delay: Duration::from_millis(800),
            max_task_polls: 60,
            access_token: Mutex::new(None),
        }
    }

    pub fn with_task_delay(mut self, delay: Duration) -> Self {
        self.task_delay = delay;
        self
    }

    pub fn with_max_task_polls(mut self, polls: usize) -> Self {
        self.max_task_polls = polls;
        self
    }

    fn required<'a>(credential: Option<&'a Credential>) -> AppResult<&'a Credential> {
        let Some(credential) = credential else {
            return Err(AppError::login_required("请先登录天翼云盘"));
        };
        require(tianyi_plausible(&credential.primary()), "请先登录天翼云盘")?;
        Ok(credential)
    }

    fn ok_code(value: Option<&Value>) -> bool {
        match value {
            None | Some(Value::Null) => true,
            Some(other) => {
                let text = json_value_to_string(other).unwrap_or_default();
                matches!(text.as_str(), "" | "0" | "Success" | "success")
            }
        }
    }

    fn checked(
        &self,
        response: &wenxi_http::HttpResult,
        downloading: bool,
        optional_video: bool,
    ) -> Result<Json, TErr> {
        if response.status == 401 || (response.status >= 300 && response.status < 400) {
            return Err(TErr::Expired);
        }
        if optional_video
            && matches!(response.status, 408 | 425 | 429 | 500 | 502 | 503 | 504)
        {
            return Err(TErr::App(
                AppError::new(format!(
                    "天翼视频取链接口暂时不可用（HTTP {}）",
                    response.status
                ))
                .retryable(true)
                .status(response.status),
            ));
        }
        let data = response.json().map_err(TErr::App)?;
        let code = ["errorCode", "res_code", "code"]
            .iter()
            .map(|key| data.str(key))
            .find(|value| !matches!(value.as_str(), "" | "0" | "Success" | "success"))
            .unwrap_or_default();
        if matches!(
            code.as_str(),
            "InvalidSessionKey"
                | "CommonInvalidSessionKey"
                | "SafeAccessLoginTimeout"
                | "InvalidAccessToken"
                | "AccessTokenHasExpired"
                | "AccessTokenHasExired"
                | "FamilyAccessTokenInvalid"
                | "UserNotLogin"
        ) {
            return Err(TErr::Expired);
        }
        if code == "InvalidDeviceStatus" {
            return Err(TErr::App(AppError::login_required(
                "天翼要求设备安全验证，请在官方客户端完成验证后重新登录",
            )));
        }
        if code == "FileTooLarge" && (downloading || optional_video) {
            return Err(TErr::FileTooLarge);
        }
        let message = match code.as_str() {
            "FileTooLarge" => "天翼当前操作触发文件大小限制（FileTooLarge）".to_string(),
            "AccessCodeError" | "ShareAccessCodeError" | "ShareAccessCodeNotMatch" => {
                "天翼访问码错误，请检查后重新解析".to_string()
            }
            "ShareAccessCodeFaildCountOver" | "InvalidVerifyCode" => {
                "天翼要求验证码，请先在官方分享页面完成验证后重试".to_string()
            }
            "ShareNotFound" | "ShareInfoNotFound" | "ShareExpired" | "ShareExpiredError"
            | "ShareCanceled" => "天翼分享已取消或过期，请确认链接".to_string(),
            "ShareAuditWaiting" => "天翼分享正在审核，请稍后重试".to_string(),
            "ShareAuditNo" | "ShareAuditNotPass" | "ShareNotReceiver" => {
                "天翼分享暂不可访问，请在官网确认分享状态".to_string()
            }
            "FileNotFound" | "FileNotFoundError" => {
                "天翼文件不存在，请刷新列表".to_string()
            }
            "MemberInfoNotExist" | "FamilyNotFound" | "InvalidFamilyId" => {
                "当前账号已无法访问该家庭云，请重新选择家庭".to_string()
            }
            "InsufficientStorageSpace" | "InsufficientSpace" | "NotEnoughSpace" => {
                "天翼网盘空间不足，无法转存，请清理空间后重试".to_string()
            }
            _ => {
                let re = regex::Regex::new(r"^[A-Za-z0-9_-]{1,64}$").unwrap();
                if re.is_match(&code) {
                    format!("天翼请求失败（{code}）")
                } else {
                    "天翼请求失败".to_string()
                }
            }
        };
        let success = response.successful()
            && Self::ok_code(data.get("res_code"))
            && Self::ok_code(data.get("errorCode"))
            && Self::ok_code(data.get("code"))
            && (!data.contains_key("success") || data.boolean("success") || optional_video);
        require(success, message)?;
        Ok(data)
    }

    fn accept_cookies(&self, session: &mut TianyiSession, response: &wenxi_http::HttpResult) {
        let mut updates: Vec<(String, String)> = Vec::new();
        for (key, values) in response.headers.iter() {
            if key.to_lowercase() != "set-cookie" {
                continue;
            }
            for header in values {
                let parts: Vec<&str> = header.split(';').collect();
                let pair = parts.first().map(|p| p.trim()).unwrap_or("");
                let Some(separator) = pair.find('=') else { continue };
                if separator == 0 {
                    continue;
                }
                let name = pair[..separator].trim();
                let value = pair[separator + 1..].trim();
                if !matches!(name, "COOKIE_LOGIN_USER" | "LOGIN_USER" | "JSESSIONID")
                    || value.is_empty()
                    || has_control_chars(value, true)
                {
                    continue;
                }
                if let Some(domain_part) = parts
                    .iter()
                    .map(|p| p.trim())
                    .find(|p| p.to_lowercase().starts_with("domain="))
                {
                    let domain = domain_part[7..]
                        .trim()
                        .to_lowercase()
                        .trim_start_matches('.')
                        .to_string();
                    if domain != "cloud.189.cn" && domain != "189.cn" {
                        continue;
                    }
                }
                let expired = parts.iter().any(|p| {
                    regex::Regex::new(r"(?i)^max-age\s*=\s*0$")
                        .unwrap()
                        .is_match(p.trim())
                });
                if expired {
                    continue;
                }
                if let Some(slot) = updates.iter_mut().find(|(k, _)| k == name) {
                    slot.1 = value.to_string();
                } else {
                    updates.push((name.to_string(), value.to_string()));
                }
            }
        }
        if updates.is_empty() {
            return;
        }
        let mut pairs = cookie_pairs(&session.cookie);
        for (name, value) in updates {
            if let Some(slot) = pairs.iter_mut().find(|(k, _)| *k == name) {
                slot.1 = value;
            } else {
                pairs.push((name, value));
            }
        }
        session.cookie = cookie_header(&pairs);
    }

    /// Dart `TianyiConnector._accessSignature`.
    fn access_signature(values: &[(String, String)]) -> String {
        let mut pairs: Vec<String> = values
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        pairs.sort();
        md5_hex(pairs.join("&").as_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    async fn api(
        &self,
        session: &mut TianyiSession,
        path: &str,
        params: Vec<(String, Value)>,
        method: &str,
        json_body: bool,
        public: bool,
        share_cookie: &str,
        extra_headers: HashMap<String, String>,
        _renew_session: bool,
    ) -> Result<Json, TErr> {
        if path.starts_with("open/family/") {
            require(
                method == "GET" && !public,
                "家庭云暂不支持此操作",
            )?;
            return Box::pin(self.token_api(session, path, params, true)).await;
        }
        let pairs = query_pairs(&params);
        let mut cookie_pairs_all: Vec<(String, String)> = if public {
            Vec::new()
        } else {
            cookie_pairs(&session.cookie)
        };
        for (name, value) in cookie_pairs(share_cookie) {
            if let Some(slot) = cookie_pairs_all.iter_mut().find(|(k, _)| *k == name) {
                slot.1 = value;
            } else {
                cookie_pairs_all.push((name, value));
            }
        }
        let cookies = cookie_header(&cookie_pairs_all);
        let no_cache = chrono::Utc::now().timestamp_micros().to_string();
        let mut url_pairs: Vec<(String, String)> = Vec::new();
        if method == "GET" {
            url_pairs.extend(pairs.clone());
        }
        url_pairs.push(("noCache".to_string(), no_cache));
        let url = append_query(&format!("{ORIGIN}/api/{path}.action"), &url_pairs);
        let body_text = if method == "GET" {
            None
        } else if json_body {
            let mut map = serde_json::Map::new();
            for (key, value) in &params {
                if !value.is_null() {
                    map.insert(key.clone(), value.clone());
                }
            }
            Some(Value::Object(map).to_string())
        } else {
            Some(form_encoded(&pairs))
        };
        let mut headers = HashMap::new();
        headers.insert(
            "Accept".to_string(),
            "application/json;charset=UTF-8".to_string(),
        );
        headers.insert("Sign-Type".to_string(), "1".to_string());
        headers.insert("User-Agent".to_string(), WEB_UA.to_string());
        headers.insert("Referer".to_string(), format!("{ORIGIN}/web/"));
        headers.insert("Origin".to_string(), ORIGIN.to_string());
        if !public && !session.browser_id.is_empty() {
            headers.insert("Browser-Id".to_string(), session.browser_id.clone());
        }
        if !cookies.is_empty() {
            headers.insert("Cookie".to_string(), cookies);
        }
        for (key, value) in extra_headers {
            headers.insert(key, value);
        }
        let content_type = if method == "GET" {
            None
        } else if json_body {
            Some("application/json; charset=utf-8")
        } else {
            Some("application/x-www-form-urlencoded; charset=utf-8")
        };
        let response = self
            .http
            .request(
                method,
                &url,
                body_text.map(RequestBody::Text),
                &headers,
                false,
                content_type,
            )
            .await
            .map_err(TErr::App)?;
        let result = if path == FAMILY_SESSION_PATH || path == FAMILY_TOKEN_PATH {
            self.checked(&response, false, false)
        } else {
            self.checked(
                &response,
                path == "open/file/getFileDownloadUrl",
                path == "portal/getNewVlcVideoPlayUrl",
            )
        };
        let result = match result {
            Ok(result) => result,
            Err(TErr::Expired) => {
                if public {
                    return Err(TErr::PublicLoginRequired);
                }
                return Err(TErr::Expired);
            }
            Err(error) => return Err(error),
        };
        if !public {
            self.accept_cookies(session, &response);
        }
        Ok(result)
    }

    async fn get_access_token(&self, session: &mut TianyiSession) -> Result<String, TErr> {
        if let Ok(guard) = self.access_token.lock() {
            if let Some(cache) = guard.as_ref() {
                if cache.cookie == session.cookie {
                    return Ok(cache.token.clone());
                }
            }
        }
        let info = self
            .api(
                session,
                FAMILY_SESSION_PATH,
                vec![],
                "GET",
                false,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await?;
        let session_key = info.str("sessionKey");
        require(
            info.get("sessionKey").map(|v| v.is_string()).unwrap_or(false)
                && !session_key.is_empty()
                && session_key.len() <= 4096
                && !has_control_chars(&session_key, true),
            "天翼未返回有效登录会话，请重新登录",
        )?;
        let timestamp = chrono::Utc::now().timestamp_millis().to_string();
        let signature = Self::access_signature(&[
            ("sessionKey".to_string(), session_key.clone()),
            ("AppKey".to_string(), FAMILY_APP_KEY.to_string()),
            ("Timestamp".to_string(), timestamp.clone()),
        ]);
        let result = self
            .api(
                session,
                FAMILY_TOKEN_PATH,
                vec![("sessionKey".to_string(), json!(session_key))],
                "GET",
                false,
                false,
                "",
                header_map(&[
                    ("AppKey", FAMILY_APP_KEY),
                    ("Timestamp", &timestamp),
                    ("Signature", &signature),
                ]),
                false,
            )
            .await?;
        let token = result.str("accessToken");
        require(
            result.get("accessToken").map(|v| v.is_string()).unwrap_or(false)
                && !token.is_empty()
                && token.len() <= 8192
                && !has_control_chars(&token, true),
            "天翼未返回有效访问授权，请重新登录后重试",
        )?;
        if let Ok(mut guard) = self.access_token.lock() {
            *guard = Some(AccessTokenCache {
                cookie: session.cookie.clone(),
                token: token.clone(),
            });
        }
        Ok(token)
    }

    async fn token_api(
        &self,
        session: &mut TianyiSession,
        path: &str,
        params: Vec<(String, Value)>,
        family: bool,
    ) -> Result<Json, TErr> {
        for attempt in 0..2 {
            let token = self.get_access_token(session).await?;
            let timestamp = chrono::Utc::now().timestamp_millis().to_string();
            let pairs = query_pairs(&params);
            let url = append_query(
                &format!("{OPEN_ORIGIN}/{path}.action"),
                &pairs,
            );
            let mut sign_values: Vec<(String, String)> = pairs.clone();
            sign_values.push(("AccessToken".to_string(), token.clone()));
            sign_values.push(("Timestamp".to_string(), timestamp.clone()));
            let signature = Self::access_signature(&sign_values);
            let mut headers = HashMap::new();
            headers.insert(
                "Accept".to_string(),
                "application/json;charset=UTF-8".to_string(),
            );
            headers.insert("AccessToken".to_string(), token.clone());
            headers.insert("Timestamp".to_string(), timestamp);
            headers.insert("Signature".to_string(), signature);
            headers.insert("Sign-Type".to_string(), "1".to_string());
            headers.insert(
                "User-Agent".to_string(),
                if family { WEB_UA } else { MOBILE_UA }.to_string(),
            );
            headers.insert(
                "Referer".to_string(),
                if family {
                    format!("{ORIGIN}/web/")
                } else {
                    format!("{H5_ORIGIN}/share.html")
                },
            );
            headers.insert(
                "Origin".to_string(),
                if family { ORIGIN } else { H5_ORIGIN }.to_string(),
            );
            if !family {
                headers.insert(
                    "X-Request-ID".to_string(),
                    uuid::Uuid::new_v4().to_string().replace('-', ""),
                );
            }
            let response = self
                .http
                .request("GET", &url, None, &headers, false, None)
                .await
                .map_err(TErr::App)?;
            let stage = path.rsplit('/').next().unwrap_or(path);
            let result = if family {
                self.checked(&response, stage == "getFileDownloadUrl", false)
            } else {
                self.checked(&response, true, false)
            };
            match result {
                Ok(value) => return Ok(value),
                Err(TErr::Expired) => {
                    if let Ok(mut guard) = self.access_token.lock() {
                        if guard.as_ref().map(|c| c.token == token).unwrap_or(false) {
                            *guard = None;
                        }
                    }
                    if attempt > 0 {
                        return Err(TErr::App(AppError::login_required(if family {
                            "天翼家庭云授权已失效，请重新登录"
                        } else {
                            "天翼下载授权已失效，请重新登录"
                        })));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(TErr::App(AppError::login_required(
            "天翼登录已失效，请重新登录",
        )))
    }

    async fn share_read(
        &self,
        path: &str,
        credential: Option<&Credential>,
        params: Vec<(String, Value)>,
        share_cookie: &str,
    ) -> Result<Json, TErr> {
        let mut public_session = TianyiSession::empty();
        match self
            .api(
                &mut public_session,
                path,
                params.clone(),
                "GET",
                false,
                true,
                share_cookie,
                HashMap::new(),
                true,
            )
            .await
        {
            Err(TErr::PublicLoginRequired) => {
                let Some(credential) = credential else {
                    return Err(TErr::PublicLoginRequired);
                };
                let mut session =
                    TianyiSession::from_credential(Some(credential)).map_err(TErr::App)?;
                self.api(
                    &mut session,
                    path,
                    params,
                    "GET",
                    false,
                    false,
                    share_cookie,
                    HashMap::new(),
                    true,
                )
                .await
            }
            other => other,
        }
    }

    fn check_family(session: &BrowseSession) -> AppResult<()> {
        let valid = session.platform == CloudPlatform::Tianyi
            && session.is_family()
            && regex::Regex::new(r"^[1-9]\d*$")
                .unwrap()
                .is_match(&session.family_id());
        require(valid, "天翼家庭云信息已缺失，请重新选择家庭")?;
        Ok(())
    }

    fn check_share(session: &BrowseSession) -> AppResult<()> {
        require(
            session.platform == CloudPlatform::Tianyi
                && session.mode == BrowseMode::Share,
            "请打开天翼分享链接",
        )?;
        require(
            regex::Regex::new(r"^\d+$").unwrap().is_match(&session.meta("shareId"))
                && regex::Regex::new(r"^[A-Za-z0-9]*$")
                    .unwrap()
                    .is_match(&session.meta("accessCode")),
            "天翼分享凭证已缺失，请重新解析",
        )?;
        Ok(())
    }

    fn share_cookie(session: &BrowseSession) -> String {
        if session.meta("accessCode").is_empty() {
            String::new()
        } else {
            format!(
                "share_{}={}",
                session.meta("shareId"),
                session.meta("accessCode")
            )
        }
    }

    fn check_personal(session: &BrowseSession) -> AppResult<()> {
        require(
            session.platform == CloudPlatform::Tianyi && session.can_manage_files(),
            "请在个人天翼网盘中执行此操作",
        )?;
        Ok(())
    }

    fn validate_name(value: &str) -> AppResult<()> {
        let invalid = value.trim().is_empty()
            || regex::Regex::new(r"[/\\\x00-\x1f\x7f]").unwrap().is_match(value);
        require(!invalid, "文件名不能为空或包含路径分隔符")?;
        Ok(())
    }

    fn modifiable(file: &CloudFile) -> bool {
        !file.id.is_empty()
            && file.id != ROOT
            && !(file.is_directory
                && matches!(
                    file.id.as_str(),
                    "0" | "-10" | "-12" | "-13" | "-14" | "-15" | "-16"
                ))
    }

    fn file_from_json(data: &Json, parent: &str, folder: bool) -> AppResult<CloudFile> {
        let id = {
            let v = data.str("id");
            if v.is_empty() {
                data.str("fileId")
            } else {
                v
            }
        };
        let name = {
            let v = data.str("name");
            if v.is_empty() {
                data.str("fileName")
            } else {
                v
            }
        };
        let size = if folder {
            0
        } else {
            let text = {
                let v = data.str("size");
                if v.is_empty() {
                    data.str("fileSize")
                } else {
                    v
                }
            };
            text.parse::<i64>().map_err(|_| AppError::new("天翼返回的文件信息不完整，请刷新列表"))?
        };
        require(
            !id.is_empty() && !name.is_empty() && size >= 0,
            "天翼返回的文件信息不完整，请刷新列表",
        )?;
        let md5 = data.str("md5").to_lowercase();
        let md5_ok = regex::Regex::new(r"^[0-9a-f]{32}$").unwrap().is_match(&md5);
        let modified = {
            let v = data.str("lastOpTime");
            if v.is_empty() {
                data.str("createDate")
            } else {
                v
            }
        };
        let icon = data.obj("icon");
        let thumbnail = {
            let large = icon.str("largeUrl");
            if large.is_empty() {
                icon.str("smallUrl")
            } else {
                large
            }
        };
        let mut file = CloudFile::new(id, name)
            .size(size)
            .directory(folder)
            .parent(parent)
            .modified(modified)
            .thumbnail(thumbnail);
        if md5_ok {
            file = file.hash("md5", md5);
        }
        Ok(file)
    }

    fn download_spec(file: &CloudFile, address: &str, mobile: bool) -> AppResult<DownloadSpec> {
        let mut url = address.replace("&amp;", "&");
        let parsed = url::Url::parse(&url).map_err(|_| AppError::new("天翼未返回有效下载地址"))?;
        require(
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().map(|h| !h.is_empty()).unwrap_or(false)
                && parsed.username().is_empty()
                && parsed.password().is_none(),
            "天翼未返回有效下载地址",
        )?;
        let lower = url.to_lowercase();
        if lower.starts_with("http://download.cloud.189.cn") {
            let rest = &url[7..];
            let boundary = rest
                .chars()
                .nth("download.cloud.189.cn".len())
                .map(|c| matches!(c, '/' | '?' | '#'))
                .unwrap_or(true);
            if boundary {
                url = format!("https{}", &url[4..]);
            }
        }
        let mut headers = HashMap::new();
        headers.insert(
            "User-Agent".to_string(),
            if mobile { MOBILE_UA } else { WEB_UA }.to_string(),
        );
        headers.insert(
            "Referer".to_string(),
            if mobile {
                format!("{H5_ORIGIN}/")
            } else {
                format!("{ORIGIN}/")
            },
        );
        Ok(DownloadSpec {
            url,
            file_name: file.name.clone(),
            headers,
            expected_size: file.size,
            checksum_type: file.hash_type.clone(),
            checksum_value: file.hash_value.clone(),
            profile: Some("tianyi".to_string()),
            ..DownloadSpec::default()
        })
    }

    async fn original_video_download(
        &self,
        file: &CloudFile,
        share: Option<&BrowseSession>,
        credential: &Credential,
    ) -> Result<Option<DownloadSpec>, TErr> {
        let mut session = TianyiSession::from_credential(Some(credential)).map_err(TErr::App)?;
        let mut params = vec![
            ("fileId".to_string(), json!(file.id)),
            (
                "type".to_string(),
                json!(if share.is_some() { 4 } else { 2 }),
            ),
        ];
        let share_cookie = if let Some(share) = share {
            params.push(("shareId".to_string(), json!(share.meta("shareId"))));
            if share.meta("isFolder") == "true" {
                params.push(("dt".to_string(), json!(1)));
            }
            Self::share_cookie(share)
        } else {
            String::new()
        };
        let result = match self
            .api(
                &mut session,
                "portal/getNewVlcVideoPlayUrl",
                params,
                "GET",
                false,
                false,
                &share_cookie,
                HashMap::new(),
                true,
            )
            .await
        {
            Ok(value) => value,
            Err(TErr::FileTooLarge) => return Ok(None),
            Err(TErr::App(error)) if error.retryable => return Ok(None),
            Err(error) => return Err(error),
        };
        if result.contains_key("success") && !result.boolean("success") {
            return Ok(None);
        }
        let url = result.obj("normal").str("url");
        if url.is_empty() {
            return Ok(None);
        }
        let Ok(spec) = Self::download_spec(file, &url, false) else {
            return Ok(None);
        };
        let Ok(probe) = self.http.peek(&spec.url, &spec.headers, 512, true).await else {
            return Ok(None);
        };
        if probe.status != 200 && probe.status != 206 {
            return Ok(None);
        }
        let content_type = probe.header("content-type").to_lowercase();
        if content_type.contains("mpegurl")
            || content_type.contains("text/html")
            || content_type.contains("application/json")
            || probe.body.trim_start().starts_with("#EXTM3U")
        {
            return Ok(None);
        }
        let range_text = probe.header("content-range").trim().to_string();
        let range_re = regex::Regex::new(r"(?i)^bytes\s+0-\d+/(\d+)$").unwrap();
        let length = if probe.status == 206 {
            range_re
                .captures(&range_text)
                .and_then(|c| c.get(1))
                .and_then(|m| m.as_str().parse::<i64>().ok())
        } else {
            probe.header("content-length").trim().parse::<i64>().ok()
        };
        if file.size <= 0 || length != Some(file.size) {
            return Ok(None);
        }
        Ok(Some(spec))
    }

    async fn file_download(
        &self,
        file: &CloudFile,
        family_id: &str,
        share: Option<&BrowseSession>,
        credential: &Credential,
    ) -> Result<DownloadSpec, TErr> {
        let mut session = TianyiSession::from_credential(Some(credential)).map_err(TErr::App)?;
        let mut params = vec![("fileId".to_string(), json!(file.id))];
        if let Some(share) = share {
            params.push(("dt".to_string(), json!(1)));
            params.push(("shareId".to_string(), json!(share.meta("shareId"))));
        }
        if !family_id.is_empty() {
            params.push(("familyId".to_string(), json!(family_id)));
            params.push(("type".to_string(), json!(1)));
        }
        let share_cookie = share.map(Self::share_cookie).unwrap_or_default();
        let path = if family_id.is_empty() {
            "open/file/getFileDownloadUrl"
        } else {
            "open/family/file/getFileDownloadUrl"
        };
        // Must have a mutable session for family token requests.
        let result = match self
            .api(
                &mut session,
                path,
                params.clone(),
                "GET",
                false,
                false,
                &share_cookie,
                HashMap::new(),
                true,
            )
            .await
        {
            Ok(value) => value,
            Err(TErr::FileTooLarge) => {
                if !family_id.is_empty() {
                    return Err(TErr::FileTooLarge);
                }
                match self
                    .token_api(
                        &mut session,
                        "open/file/getFileDownloadUrl",
                        params,
                        false,
                    )
                    .await
                {
                    Ok(mobile) => {
                        return Self::download_spec(file, &mobile.str("fileDownloadUrl"), true)
                            .map_err(TErr::App);
                    }
                    Err(TErr::FileTooLarge) => {
                        if file_kind(&file.name, false) == FileKind::Video {
                            if let Some(original) = self
                                .original_video_download(file, share, credential)
                                .await?
                            {
                                return Ok(original);
                            }
                        }
                        return Err(TErr::FileTooLarge);
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        Self::download_spec(file, &result.str("fileDownloadUrl"), false).map_err(TErr::App)
    }

    async fn create_folder_internal(
        &self,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> Result<CloudFile, TErr> {
        Self::validate_name(name)?;
        require(!parent.is_empty(), "天翼目标目录无效")?;
        let mut session = TianyiSession::from_credential(Some(credential)).map_err(TErr::App)?;
        let result = self
            .api(
                &mut session,
                "open/file/createFolder",
                vec![
                    ("parentFolderId".to_string(), json!(parent)),
                    ("folderName".to_string(), json!(name)),
                ],
                "POST",
                false,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await?;
        let folder = Self::file_from_json(&result, parent, true).map_err(TErr::App)?;
        require(
            folder.id != parent && folder.id != ROOT && folder.name == name,
            "天翼未返回正确的新建目录",
        )?;
        Ok(folder)
    }

    async fn batch(
        &self,
        kind: &str,
        files: &[CloudFile],
        target: Option<&str>,
        share: Option<&BrowseSession>,
        credential: &Credential,
    ) -> Result<Json, TErr> {
        require(
            !files.is_empty() && files.iter().all(Self::modifiable),
            "请选择有效的天翼文件",
        )?;
        let mut ids = std::collections::HashSet::new();
        require(
            files.iter().all(|f| ids.insert(f.id.clone())),
            "所选文件重复",
        )?;
        if let Some(target) = target {
            require(!target.is_empty(), "天翼目标目录无效")?;
        }
        if let Some(share) = share {
            Self::check_share(share)?;
        }
        let mut session = TianyiSession::from_credential(Some(credential)).map_err(TErr::App)?;
        let task_infos: Vec<Value> = files
            .iter()
            .map(|file| {
                json!({
                    "fileId": file.id,
                    "fileName": file.name,
                    "isFolder": if file.is_directory { 1 } else { 0 },
                })
            })
            .collect();
        let mut params = vec![
            ("type".to_string(), json!(kind)),
            ("taskInfos".to_string(), json!(Value::Array(task_infos).to_string())),
        ];
        if let Some(target) = target {
            params.push(("targetFolderId".to_string(), json!(target)));
        }
        if let Some(share) = share {
            params.push(("shareId".to_string(), json!(share.meta("shareId"))));
            params.push(("copyType".to_string(), json!(1)));
        }
        let share_cookie = share.map(Self::share_cookie).unwrap_or_default();
        let created = self
            .api(
                &mut session,
                "open/batch/createBatchTask",
                params,
                "POST",
                false,
                false,
                &share_cookie,
                HashMap::new(),
                true,
            )
            .await?;
        let task_id = created.str("taskId");
        require(!task_id.is_empty(), "天翼未返回操作任务编号，请刷新确认")?;
        for attempt in 0..self.max_task_polls {
            let result = self
                .api(
                    &mut session,
                    "open/batch/checkBatchTask",
                    vec![
                        ("taskId".to_string(), json!(task_id)),
                        ("type".to_string(), json!(kind)),
                    ],
                    "POST",
                    false,
                    false,
                    "",
                    HashMap::new(),
                    true,
                )
                .await?;
            let status = result.str("taskStatus").parse::<i64>().ok();
            require(status != Some(2), "天翼目标目录有同名文件，请更换目录或重命名后重试")?;
            require(
                status != Some(-1) && status != Some(5),
                "天翼文件操作失败或已取消，请刷新确认",
            )?;
            require(
                matches!(status, Some(1) | Some(3) | Some(4)),
                "天翼返回未知任务状态，请刷新确认",
            )?;
            let failed = if result.contains_key("failedCount") {
                result.str("failedCount").parse::<i64>().ok()
            } else {
                None
            };
            require(
                !result.contains_key("failedCount")
                    || failed.map(|v| v >= 0).unwrap_or(false),
                "天翼任务结果格式无效",
            )?;
            require(
                failed.is_none() || failed == Some(0),
                "天翼部分文件操作失败，请刷新确认",
            )?;
            if status == Some(4) {
                let succeeded = result.str("successedCount").parse::<i64>().ok();
                let count = result.str("subTaskCount").parse::<i64>().ok();
                require(
                    failed == Some(0)
                        && succeeded.map(|v| v >= files.len() as i64).unwrap_or(false)
                        && (count.is_none()
                            || (count.map(|v| v > 0).unwrap_or(false)
                                && succeeded.unwrap_or(0) >= count.unwrap_or(0))),
                    "天翼未确认所有文件操作完成，请刷新确认",
                )?;
                return Ok(result);
            }
            if attempt + 1 < self.max_task_polls {
                tokio::time::sleep(self.task_delay).await;
            }
        }
        Err(TErr::App(AppError::new(
            "天翼操作仍在处理中，请稍后刷新确认，避免重复提交",
        )))
    }

    async fn upload_internal(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: &Option<wenxi_core::uploads::UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        Self::check_personal(session)?;
        Self::validate_name(&source.name)?;
        let mut api_session = TianyiSession::from_credential(Some(credential))?;
        let session_key = self
            .api(
                &mut api_session,
                FAMILY_SESSION_PATH,
                vec![],
                "GET",
                false,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await
            .map_err(AppError::from)?
            .str("sessionKey");
        require(!session_key.is_empty(), "天翼未返回上传会话")?;
        let rsa_info = self
            .api(
                &mut api_session,
                "security/generateRsaKey",
                vec![],
                "GET",
                false,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await
            .map_err(AppError::from)?;
        let rsa = parse_rsa_public_key(&rsa_info.str("pubKey"))?;
        let pk_id = rsa_info.str("pkId");
        require(!pk_id.is_empty(), "天翼未返回上传加密信息")?;

        let part_size: i64 = 10 * 1024 * 1024;
        let count = std::cmp::max(1, (source.size + part_size - 1) / part_size);
        let file_hash = hash_source(source, 0, source.size, HashAlg::Md5, on_progress).await?;
        let mut hashes = Vec::new();
        for i in 0..count {
            let start = i * part_size;
            let end = std::cmp::min(source.size, (i + 1) * part_size);
            let hash = hash_source(source, start, end, HashAlg::Md5, on_progress).await?;
            hashes.push(hash.to_uppercase());
        }
        let slice_hash = if source.size <= part_size {
            file_hash.clone()
        } else {
            md5_hex(hashes.join("\n").as_bytes())
        };
        let init_params = vec![
            ("parentFolderId".to_string(), parent.to_string()),
            (
                "fileName".to_string(),
                encode_query_component(&source.name),
            ),
            ("fileSize".to_string(), source.size.to_string()),
            ("sliceSize".to_string(), part_size.to_string()),
            ("fileMd5".to_string(), file_hash.clone()),
            ("sliceMd5".to_string(), slice_hash.clone()),
        ];
        let pre = self
            .upload_call(
                &mut api_session,
                &session_key,
                &rsa,
                &pk_id,
                "/person/initMultiUpload",
                &init_params,
            )
            .await
            .map_err(AppError::from)?;
        let pre_data = pre.obj("data");
        let upload_id = pre_data.str("uploadFileId");
        require(!upload_id.is_empty(), "天翼未创建上传任务")?;
        if pre_data.integer("fileDataExists") != 1 {
            for i in 0..count {
                let hash_bytes = hex::decode(&hashes[i as usize])
                    .map_err(|_| AppError::new("天翼上传分段校验值无效"))?;
                let part_info = format!("{}-{}", i + 1, encode_base64(&hash_bytes));
                let data = self
                    .upload_call(
                        &mut api_session,
                        &session_key,
                        &rsa,
                        &pk_id,
                        "/person/getMultiUploadUrls",
                        &[
                            ("partInfo".to_string(), part_info),
                            ("uploadFileId".to_string(), upload_id.clone()),
                        ],
                    )
                    .await
                    .map_err(AppError::from)?;
                let upload_urls = data.obj("uploadUrls");
                let part = upload_urls.obj(&format!("partNumber_{}", i + 1));
                let header_text =
                    decode_component(&part.str("requestHeader")).unwrap_or_default();
                let mut headers = HashMap::new();
                for pair in header_text.split('&') {
                    if let Some(eq) = pair.find('=') {
                        if eq > 0 {
                            headers.insert(
                                pair[..eq].to_string(),
                                pair[eq + 1..].to_string(),
                            );
                        }
                    }
                }
                let start = i * part_size;
                let end = std::cmp::min(source.size, (i + 1) * part_size);
                send_part(
                    &self.http,
                    source,
                    &part.str("requestURL"),
                    "PUT",
                    start,
                    end,
                    &headers,
                    None,
                    "file",
                    on_progress,
                )
                .await?;
            }
        }
        upload_progress(
            on_progress,
            wenxi_core::uploads::UploadPhase::Finishing,
            source.size,
            source.size,
        );
        let completed = self
            .upload_call(
                &mut api_session,
                &session_key,
                &rsa,
                &pk_id,
                "/person/commitMultiUploadFile",
                &[
                    ("uploadFileId".to_string(), upload_id),
                    ("fileMd5".to_string(), file_hash.clone()),
                    ("sliceMd5".to_string(), slice_hash),
                    ("lazyCheck".to_string(), "1".to_string()),
                    ("opertype".to_string(), "3".to_string()),
                ],
            )
            .await
            .map_err(AppError::from)?;
        let completed_data = completed.obj("data");
        let mut receipt = None;
        if !completed_data.str("fileId").is_empty()
            && !completed_data.str("fileName").is_empty()
            && completed_data.contains_key("fileSize")
        {
            let folder = completed_data.str("parentFolderId");
            require(
                folder.is_empty() || folder == parent,
                "天翼上传回执的目录不一致，请刷新后确认",
            )?;
            receipt = Some(Self::file_from_json(&completed_data, parent, false)?);
        }
        let id = completed_data.str("fileId");
        confirm_upload(
            || async {
                self.list(session, parent, Some(credential)).await
            },
            &id,
            &source.name,
            source.size,
            receipt,
            Some(("md5", file_hash.as_str())),
            on_progress,
        )
        .await
    }

    fn rapid_unavailable(message: impl Into<String>) -> AppError {
        let mut error = AppError::new(message).kind(ErrorKind::RapidTransferUnavailable);
        error.may_have_saved = false;
        error
    }

    async fn rapid_post(
        &self,
        key: &str,
        secret: &str,
        url: &str,
        fields: &[(&str, String)],
    ) -> AppResult<wenxi_http::HttpResult> {
        let parsed = url::Url::parse(url)
            .map_err(|_| AppError::new("天翼秒传提交地址无效"))?;
        let host = parsed.host_str().unwrap_or("");
        let valid = parsed.scheme() == "https"
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && (host == "cloud.189.cn" || host.ends_with(".cloud.189.cn"));
        require(valid, "天翼秒传提交地址无效")?;
        let date = http_date_now();
        let message = format!(
            "SessionKey={key}&Operate=POST&RequestURI={}&Date={date}",
            parsed.path()
        );
        let signature = hex::encode(hmac_sha1(secret.as_bytes(), message.as_bytes())).to_uppercase();
        let address = append_query(
            url,
            &[
                ("clientType".to_string(), "TELEPC".to_string()),
                ("version".to_string(), "6.2".to_string()),
                ("channelId".to_string(), "web_cloud.189.cn".to_string()),
            ],
        );
        let pairs: Vec<(String, String)> = fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        let body = form_encoded(&pairs);
        let headers = header_map(&[
            ("SessionKey", key),
            ("Signature", &signature),
            ("Date", &date),
            ("X-Request-ID", &uuid::Uuid::new_v4().to_string()),
            ("Accept", "application/json;charset=UTF-8"),
            ("User-Agent", WEB_UA),
        ]);
        self.http
            .request(
                "POST",
                &address,
                Some(RequestBody::Text(body)),
                &headers,
                false,
                Some("application/x-www-form-urlencoded; charset=utf-8"),
            )
            .await
    }

    async fn upload_call(
        &self,
        session: &mut TianyiSession,
        session_key: &str,
        rsa: &RsaPublicKey,
        pk_id: &str,
        path: &str,
        params: &[(String, String)],
    ) -> Result<Json, TErr> {
        let _ = session;
        let date = chrono::Utc::now().timestamp_millis().to_string();
        let secret = random_hex(12);
        let key_bytes = secret.as_bytes()[..16].to_vec();
        let raw = params
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        let encrypted = hex::encode(
            aes_ecb_encrypt_pkcs7(raw.as_bytes(), &key_bytes).map_err(TErr::App)?,
        );
        let message = format!(
            "SessionKey={session_key}&Operate=GET&RequestURI={path}&Date={date}&params={encrypted}"
        );
        let signature = hex::encode(hmac_sha1(secret.as_bytes(), message.as_bytes()));
        let url = append_query(
            &format!("https://upload.cloud.189.cn{path}"),
            &[("params".to_string(), encrypted)],
        );
        let encryption_text =
            rsa_encrypt_base64(rsa, secret.as_bytes()).map_err(TErr::App)?;
        let request_id = uuid::Uuid::new_v4().to_string();
        let headers = header_map(&[
            ("Accept", "application/json;charset=UTF-8"),
            ("SessionKey", session_key),
            ("Signature", &signature),
            ("X-Request-Date", &date),
            ("X-Request-ID", &request_id),
            ("EncryptionText", &encryption_text),
            ("PkId", pk_id),
            ("User-Agent", WEB_UA),
        ]);
        let response = self
            .http
            .request("GET", &url, None, &headers, false, None)
            .await
            .map_err(TErr::App)?;
        if !response.successful() && path == "/person/getMultiUploadUrls" {
            return Err(TErr::App(AppError::new(format!(
                "文件上传失败（HTTP {}）",
                response.status
            ))));
        }
        let result = response.json().map_err(TErr::App)?;
        let code = result.str("code");
        let message = if code == "InsufficientStorageSpace" {
            "天翼云盘剩余空间不足，无法上传此文件".to_string()
        } else {
            format!(
                "天翼上传请求失败（{}）",
                if code.is_empty() {
                    response.status.to_string()
                } else {
                    code.clone()
                }
            )
        };
        require(response.successful() && code == "SUCCESS", message)?;
        Ok(result)
    }
}

fn query_pairs(params: &[(String, Value)]) -> Vec<(String, String)> {
    params
        .iter()
        .filter_map(|(key, value)| {
            json_value_to_string(value).map(|text| (key.clone(), text))
        })
        .collect()
}

fn append_query(base: &str, pairs: &[(String, String)]) -> String {
    if pairs.is_empty() {
        return base.to_string();
    }
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        serializer.append_pair(key, value);
    }
    let query = serializer.finish();
    if base.contains('?') {
        format!("{base}&{query}")
    } else {
        format!("{base}?{query}")
    }
}

fn form_encoded(pairs: &[(String, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn tianyi_needs_access_code(info: &Json) -> bool {
    let share_type = info.integer("shareType");
    if share_type == 1 {
        return false;
    }
    if share_type == 3 {
        return true;
    }
    value_flag(info.get("needAccessCode")).unwrap_or(false)
}

#[async_trait]
impl CloudConnector for TianyiConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Tianyi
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
        Self::check_personal(session)?;
        Self::validate_name(&file.name)?;
        require(
            regex::Regex::new(r"^-?\d+$").unwrap().is_match(parent),
            "天翼目标目录无效",
        )?;
        let mut api_session = TianyiSession::from_credential(Some(credential))?;
        let web_session = self
            .api(
                &mut api_session,
                FAMILY_SESSION_PATH,
                vec![],
                "GET",
                false,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await
            .map_err(AppError::from)?
            .str("sessionKey");
        if web_session.is_empty() {
            return Err(AppError::login_required(
                "天翼登录会话不可用，请重新登录后再使用秒传",
            ));
        }
        let timestamp = chrono::Utc::now().timestamp_millis().to_string();
        const APP_KEY: &str = "8025431004";
        let signature = Self::access_signature(&[
            ("sessionKey".to_string(), web_session.clone()),
            ("AppKey".to_string(), APP_KEY.to_string()),
            ("Timestamp".to_string(), timestamp.clone()),
        ]);
        let token = self
            .api(
                &mut api_session,
                FAMILY_TOKEN_PATH,
                vec![("sessionKey".to_string(), json!(web_session))],
                "GET",
                false,
                false,
                "",
                header_map(&[
                    ("AppKey", APP_KEY),
                    ("Timestamp", &timestamp),
                    ("Signature", &signature),
                ]),
                true,
            )
            .await
            .map_err(AppError::from)?
            .str("accessToken");
        if token.is_empty() {
            return Err(AppError::login_required(
                "当前天翼登录未获得秒传授权，请重新登录",
            ));
        }
        let url = append_query(
            &format!("{OPEN_ORIGIN}/getSessionForPC.action"),
            &[
                ("appId".to_string(), APP_KEY.to_string()),
                ("accessToken".to_string(), token),
                ("clientType".to_string(), "TELEPC".to_string()),
                ("version".to_string(), "6.2".to_string()),
                ("channelId".to_string(), "web_cloud.189.cn".to_string()),
            ],
        );
        let headers = header_map(&[
            ("Accept", "application/json;charset=UTF-8"),
            ("User-Agent", WEB_UA),
            ("X-Request-ID", &uuid::Uuid::new_v4().to_string()),
        ]);
        let response = self
            .http
            .request("GET", &url, None, &headers, false, None)
            .await?;
        let session_data = self
            .checked(&response, false, false)
            .map_err(AppError::from)?;
        let key = session_data.str("sessionKey");
        let secret = session_data.str("sessionSecret");
        if key.is_empty()
            || secret.is_empty()
            || has_control_chars(&key, true)
        {
            return Err(AppError::login_required(
                "当前天翼登录未获得秒传授权，请重新登录后重试",
            ));
        }
        let create = self
            .rapid_post(
                &key,
                &secret,
                &format!("{OPEN_ORIGIN}/createUploadFile.action"),
                &[
                    ("parentFolderId", parent.to_string()),
                    ("fileName", file.name.clone()),
                    ("size", file.size.to_string()),
                    ("md5", file.md5.clone()),
                    ("opertype", "3".to_string()),
                    ("flag", "1".to_string()),
                    ("resumePolicy", "1".to_string()),
                    ("isLog", "0".to_string()),
                ],
            )
            .await?;
        if create.status == 429 {
            return Err(Self::rapid_unavailable("天翼请求过于频繁，请稍后继续任务"));
        }
        let state = create.json()?;
        let code = {
            let a = state.str("errorCode");
            if !a.is_empty() {
                a
            } else {
                let b = state.str("res_code");
                if !b.is_empty() { b } else { state.str("code") }
            }
        };
        if matches!(
            code.as_str(),
            "InsufficientStorageSpace"
                | "InsufficientSpace"
                | "NotEnoughSpace"
                | "UserDayFlowOverLimited"
        ) {
            return Err(Self::rapid_unavailable(if code == "UserDayFlowOverLimited" {
                "天翼今日流量额度已用尽，请晚些时候继续任务"
            } else {
                "天翼剩余空间不足，请清理后继续任务"
            }));
        }
        let created = self
            .checked(&create, false, false)
            .map_err(AppError::from)?;
        if created.integer("fileDataExists") != 1 {
            return Ok(RapidTransferResult::missed());
        }
        let upload_id = created.str("uploadFileId");
        let commit_url = created.str("fileCommitUrl");
        require(
            !upload_id.is_empty() && !commit_url.is_empty(),
            "天翼秒传回执缺少提交信息",
        )?;
        let committed = self
            .rapid_post(
                &key,
                &secret,
                &commit_url,
                &[
                    ("uploadFileId", upload_id),
                    ("opertype", "1".to_string()),
                    ("resumePolicy", "1".to_string()),
                    ("isLog", "0".to_string()),
                ],
            )
            .await?;
        require(
            committed.successful(),
            "天翼秒传提交失败，请刷新目标目录确认",
        )?;
        let files = self.list(session, parent, Some(credential)).await?;
        let verified: Vec<CloudFile> = files
            .into_iter()
            .filter(|entry| {
                !entry.is_directory
                    && entry.name == file.name
                    && entry.size == file.size
                    && content_md5(entry.hash_value.as_deref()) == Some(file.md5.clone())
            })
            .collect();
        require(
            verified.len() == 1,
            "天翼尚未确认秒传文件，请稍后刷新目标目录",
        )?;
        Ok(RapidTransferResult::reused(verified[0].id.clone()))
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        Self::required(Some(credential))?;
        let mut session = TianyiSession::from_credential(Some(credential))?;
        let info = self
            .api(
                &mut session,
                "open/user/getUserInfoForPortal",
                vec![],
                "GET",
                false,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await
            .map_err(AppError::from)?;
        require(
            !info.str("loginName").trim().is_empty()
                || !info.str("userId").trim().is_empty(),
            "天翼未返回有效账号信息，请重新登录",
        )?;
        let nickname = {
            let ext = info.obj("userExtResp").str("nickName").trim().to_string();
            if !ext.is_empty() {
                ext
            } else {
                let n = info.str("nickName").trim().to_string();
                if !n.is_empty() {
                    n
                } else {
                    let l = info.str("loginName").trim().to_string();
                    if !l.is_empty() {
                        l
                    } else {
                        "天翼用户".to_string()
                    }
                }
            }
        };
        let data = self
            .api(
                &mut session,
                "portal/getUserSizeInfo",
                vec![("needClassification".to_string(), json!(true))],
                "GET",
                false,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await
            .map_err(AppError::from)?
            .obj("cloudCapacityInfo");
        let total = data.str("totalSize").parse::<i64>().ok();
        let used = data.str("usedSize").parse::<i64>().ok();
        require(
            total.map(|v| v > 0).unwrap_or(false) && used.map(|v| v >= 0).unwrap_or(false),
            "天翼未返回有效个人网盘容量，请重试",
        )?;
        Ok(CloudAccount::new(
            nickname,
            used.unwrap_or(0),
            total.unwrap_or(0),
        ))
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        let code = link.share_id.clone().unwrap_or_default();
        let access_code = link
            .passcode
            .as_deref()
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        require(
            regex::Regex::new(r"^[A-Za-z0-9]+$").unwrap().is_match(&code),
            "天翼分享链接缺少分享编号",
        )?;
        require(
            access_code.is_empty()
                || regex::Regex::new(r"^[A-Za-z0-9]{1,12}$")
                    .unwrap()
                    .is_match(&access_code),
            "天翼访问码格式无效",
        )?;
        let info = self
            .share_read(
                "open/share/getShareInfoByCodeV2",
                credential,
                vec![("shareCode".to_string(), json!(code))],
                "",
            )
            .await
            .map_err(AppError::from)?;
        let folder = value_flag(info.get("isFolder"));
        require(
            !info.str("fileId").is_empty() && folder.is_some(),
            "天翼未返回有效分享文件信息",
        )?;
        let needs_code = tianyi_needs_access_code(&info);
        require(
            !needs_code || !access_code.is_empty(),
            "该天翼分享需要访问码，请补充后重新解析",
        )?;
        let mut share_id = info.str("shareId");
        if !access_code.is_empty() || share_id.is_empty() {
            share_id = self
                .share_read(
                    "open/share/checkAccessCode",
                    credential,
                    vec![
                        ("shareCode".to_string(), json!(code)),
                        ("accessCode".to_string(), json!(access_code)),
                    ],
                    "",
                )
                .await
                .map_err(AppError::from)?
                .str("shareId");
        }
        require(
            regex::Regex::new(r"^\d+$").unwrap().is_match(&share_id),
            "天翼没有返回有效分享凭证，请确认访问码",
        )?;
        let title = {
            let name = info.str("fileName");
            if name.is_empty() {
                "天翼分享".to_string()
            } else {
                name
            }
        };
        let mut session = BrowseSession::new(
            CloudPlatform::Tianyi,
            BrowseMode::Share,
            title,
            info.str("fileId"),
        );
        session = session.with_link(link.clone());
        session
            .metadata
            .insert("shareCode".to_string(), code);
        session
            .metadata
            .insert("shareId".to_string(), share_id);
        session.metadata.insert(
            "shareMode".to_string(),
            info.str_or("shareMode", "1"),
        );
        session
            .metadata
            .insert("accessCode".to_string(), access_code);
        session.metadata.insert(
            "isFolder".to_string(),
            if folder.unwrap_or(false) { "true" } else { "false" }.to_string(),
        );
        Ok(session)
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        Self::required(Some(credential))?;
        TianyiSession::from_credential(Some(credential))?;
        Ok(BrowseSession::new(
            CloudPlatform::Tianyi,
            BrowseMode::Personal,
            "我的天翼云盘",
            ROOT,
        ))
    }

    async fn family_spaces(&self, credential: &Credential) -> AppResult<Vec<CloudSpace>> {
        Self::required(Some(credential))?;
        let mut session = TianyiSession::from_credential(Some(credential))?;
        let data = self
            .api(
                &mut session,
                "open/family/manage/getFamilyList",
                vec![],
                "GET",
                false,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await
            .map_err(AppError::from)?;
        let raw = data.get("familyInfoResp");
        let valid = match raw {
            Some(Value::Array(items)) => items.iter().all(|v| v.is_object()),
            _ => false,
        };
        require(valid, "天翼未返回有效家庭云列表，请重试")?;
        let mut spaces: Vec<CloudSpace> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for item in data.list("familyInfoResp") {
            let id = item.str("familyId");
            require(
                regex::Regex::new(r"^[1-9]\d*$").unwrap().is_match(&id),
                "天翼家庭云编号无效",
            )?;
            if seen.insert(id.clone()) {
                let name = {
                    let remark = item.str("remarkName");
                    if remark.is_empty() { "家庭云".to_string() } else { remark }
                };
                spaces.push(CloudSpace { id, name });
            }
        }
        Ok(spaces)
    }

    async fn open_family(
        &self,
        space: &CloudSpace,
        credential: &Credential,
    ) -> AppResult<BrowseSession> {
        Self::required(Some(credential))?;
        require(
            regex::Regex::new(r"^[1-9]\d*$").unwrap().is_match(&space.id),
            "天翼家庭云编号无效",
        )?;
        let mut session = BrowseSession::new(
            CloudPlatform::Tianyi,
            BrowseMode::Personal,
            "天翼家庭云",
            "",
        );
        session
            .metadata
            .insert("familyId".to_string(), space.id.clone());
        session
            .metadata
            .insert("familyName".to_string(), space.name.clone());
        Ok(session)
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        let required = if session.mode == BrowseMode::Personal {
            Some(Self::required(credential)?)
        } else {
            None
        };
        let mut api_session = TianyiSession::from_credential(required)?;
        require(session.platform == CloudPlatform::Tianyi, "网盘来源不一致")?;
        let sharing = session.mode == BrowseMode::Share;
        if sharing {
            Self::check_share(session)?;
        }
        if session.is_family() {
            Self::check_family(session)?;
        }
        let parent = if parent_id.is_empty() {
            session.root_id.clone()
        } else {
            parent_id.to_string()
        };
        let single = sharing && session.meta("isFolder") == "false";
        require(!single || parent == session.root_id, "单文件分享没有子目录")?;
        let mut files: Vec<CloudFile> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for page in 1..=200_i64 {
            let mut params = vec![
                ("pageNum".to_string(), json!(page)),
                ("pageSize".to_string(), json!(PAGE_SIZE)),
                ("iconOption".to_string(), json!(5)),
                ("orderBy".to_string(), json!("lastOpTime")),
                ("descending".to_string(), json!(true)),
            ];
            if session.is_family() {
                params.push(("familyId".to_string(), json!(session.family_id())));
            }
            if sharing {
                params.push(("fileId".to_string(), json!(parent)));
                if !single {
                    params.push(("shareDirFileId".to_string(), json!(parent)));
                }
                params.push(("isFolder".to_string(), json!(!single)));
                params.push(("shareId".to_string(), json!(session.meta("shareId"))));
                let share_mode = {
                    let m = session.meta("shareMode");
                    if m.is_empty() { "1".to_string() } else { m }
                };
                params.push(("shareMode".to_string(), json!(share_mode)));
                params.push(("accessCode".to_string(), json!(session.meta("accessCode"))));
            } else {
                params.push(("folderId".to_string(), json!(parent)));
                params.push(("mediaType".to_string(), json!(0)));
            }
            let result = if sharing {
                self.share_read(
                    "open/share/listShareDir",
                    credential,
                    params,
                    &Self::share_cookie(session),
                )
                .await
                .map_err(AppError::from)?
            } else {
                let path = if session.is_family() {
                    "open/family/file/listFiles"
                } else {
                    "open/file/listFiles"
                };
                self.api(
                    &mut api_session,
                    path,
                    params,
                    "GET",
                    false,
                    false,
                    "",
                    HashMap::new(),
                    true,
                )
                .await
                .map_err(AppError::from)?
            };
            require(
                result.get("fileListAO").map(|v| v.is_object()).unwrap_or(false),
                "天翼未返回文件列表，请重试",
            )?;
            let data = result.obj("fileListAO");
            let total = if data.contains_key("count") {
                data.str("count").parse::<i64>().ok()
            } else {
                None
            };
            require(
                !data.contains_key("count") || total.map(|v| v >= 0).unwrap_or(false),
                "天翼文件数量无效",
            )?;
            let mut page_files: Vec<CloudFile> = Vec::new();
            for (key, folder) in [("folderList", true), ("fileList", false)] {
                let items = data.get(key);
                let valid = match items {
                    None => true,
                    Some(Value::Array(items)) => items.iter().all(|v| v.is_object()),
                    _ => false,
                };
                require(valid, "天翼文件列表格式错误")?;
                if let Some(Value::Array(items)) = items {
                    for item in items {
                        let Some(obj) = item.as_object() else {
                            return Err(AppError::new("天翼文件列表包含无效记录"));
                        };
                        page_files.push(Self::file_from_json(obj, &parent, folder)?);
                    }
                }
            }
            require(
                !page_files.is_empty()
                    || total == Some(0)
                    || total == Some(files.len() as i64),
                "天翼文件列表不完整，请刷新后重试",
            )?;
            for file in page_files.iter() {
                require(
                    seen.insert(file.id.clone()),
                    "天翼返回重复分页，请刷新列表后重试",
                )?;
                files.push(file.clone());
            }
            require(files.len() <= 10000, "天翼目录文件过多，请进入子目录后重试")?;
            if single {
                require(
                    files.len() == 1
                        && !files[0].is_directory
                        && files[0].id == session.root_id,
                    "天翼单文件分享内容已变化，请重新解析",
                )?;
                return Ok(files);
            }
            let done = if let Some(total) = total {
                files.len() as i64 >= total
            } else {
                (page_files.len() as i64) < PAGE_SIZE
            };
            if done {
                return Ok(files);
            }
        }
        Err(AppError::new("天翼目录分页过多，请进入子目录后重试"))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        let credential = Self::required(credential)?;
        require(
            session.platform == CloudPlatform::Tianyi
                && !file.is_directory
                && !file.id.is_empty(),
            "请选择有效的天翼文件",
        )?;
        if session.is_family() {
            Self::check_family(session)?;
            return self
                .file_download(file, &session.family_id(), None, credential)
                .await
                .map_err(AppError::from);
        }
        if session.mode == BrowseMode::Personal {
            return self
                .file_download(file, "", None, credential)
                .await
                .map_err(AppError::from);
        }
        Self::check_share(session)?;
        self.file_download(file, "", Some(session), credential)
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
        Self::check_personal(session)?;
        self.create_folder_internal(parent, name, credential)
            .await
            .map_err(AppError::from)
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<wenxi_core::uploads::UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        self.upload_internal(session, parent, source, credential, &on_progress)
            .await
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_personal(session)?;
        Self::validate_name(name)?;
        require(
            Self::modifiable(file),
            "天翼文件无效或是不可修改的系统目录",
        )?;
        let mut api_session = TianyiSession::from_credential(Some(credential))?;
        let (path, params) = if file.is_directory {
            (
                "open/file/renameFolder",
                vec![
                    ("folderId".to_string(), json!(file.id)),
                    ("destFolderName".to_string(), json!(name)),
                ],
            )
        } else {
            (
                "open/file/renameFile",
                vec![
                    ("fileId".to_string(), json!(file.id)),
                    ("destFileName".to_string(), json!(name)),
                ],
            )
        };
        let data = self
            .api(
                &mut api_session,
                path,
                params,
                "POST",
                false,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await
            .map_err(AppError::from)?;
        require(
            data.str("res_code") == "0"
                || (data.str("id") == file.id && data.str("name") == name),
            "天翼未确认重命名结果，请刷新列表",
        )?;
        Ok(())
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_personal(session)?;
        require(
            !files.iter().any(|f| f.id == target),
            "不能将文件夹移动到自身",
        )?;
        self.batch("MOVE", files, Some(target), None, credential)
            .await
            .map_err(AppError::from)?;
        Ok(())
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_personal(session)?;
        self.batch("DELETE", files, None, None, credential)
            .await
            .map_err(AppError::from)?;
        Ok(())
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_share(session)?;
        self.batch("SHARE_SAVE", files, Some(target), Some(session), credential)
            .await
            .map_err(AppError::from)?;
        Ok(())
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        Self::check_personal(session)?;
        require(
            !files.is_empty() && files.iter().all(Self::modifiable),
            "请选择有效的天翼文件",
        )?;
        require(
            matches!(options.expiry_days, None | Some(1) | Some(7)),
            "天翼分享有效期支持 1 天、7 天或永久",
        )?;
        require(
            options.passcode.as_deref().map(|p| p.is_empty()).unwrap_or(true),
            "天翼分享的访问码由服务器自动生成",
        )?;
        let mut api_session = TianyiSession::from_credential(Some(credential))?;
        let single = files.len() == 1;
        let mut params = vec![];
        if single {
            params.push(("fileId".to_string(), json!(files[0].id)));
        } else {
            params.push((
                "fileIdList".to_string(),
                json!(files.iter().map(|f| f.id.clone()).collect::<Vec<_>>()),
            ));
        }
        params.push(("shareType".to_string(), json!(3)));
        params.push((
            "expireTime".to_string(),
            json!(options.expiry_days.unwrap_or(2099)),
        ));
        let data = self
            .api(
                &mut api_session,
                if single {
                    "open/share/createShareLink"
                } else {
                    "open/share/createBatchShare"
                },
                params,
                if single { "GET" } else { "POST" },
                !single,
                false,
                "",
                HashMap::new(),
                true,
            )
            .await
            .map_err(AppError::from)?;
        let result = if single {
            data.list("shareLinkList")
                .into_iter()
                .next()
                .unwrap_or_default()
        } else {
            data.obj("data")
        };
        let url = result.str("url");
        let passcode = result.str("accessCode");
        let parsed = url::Url::parse(&url).map_err(|_| AppError::new("天翼未返回完整分享链接与访问码"))?;
        require(
            matches!(parsed.scheme(), "http" | "https")
                && CloudPlatform::from_host(parsed.host_str().unwrap_or(""))
                    == Some(CloudPlatform::Tianyi)
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && regex::Regex::new(r"^[A-Za-z0-9]{1,12}$")
                    .unwrap()
                    .is_match(&passcode),
            "天翼未返回完整分享链接与访问码",
        )?;
        Ok(ShareCreation::new(url, passcode, options.title.clone()))
    }
}

// Keep ErrorKind imported for callers that inspect rapid-transfer style errors.
#[allow(dead_code)]
fn _error_kind_marker() -> ErrorKind {
    ErrorKind::RapidTransferUnavailable
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::json::as_json;

    #[test]
    fn access_signature_matches_reference() {
        let signature = TianyiConnector::access_signature(&[
            ("sessionKey".to_string(), "sess123".to_string()),
            ("AppKey".to_string(), "600100422".to_string()),
            ("Timestamp".to_string(), "1700000000000".to_string()),
        ]);
        assert_eq!(signature, "de4f37fcc5d0f6a34aec2c3d9f6e7f8e");
    }

    #[test]
    fn share_access_code_rules() {
        assert!(!tianyi_needs_access_code(&as_json(&json!({
            "shareType": 1,
            "needAccessCode": 1
        }))));
        assert!(tianyi_needs_access_code(&as_json(&json!({
            "shareType": 3,
            "needAccessCode": 0
        }))));
        assert!(tianyi_needs_access_code(&as_json(&json!({"needAccessCode": "1"}))));
        assert!(!tianyi_needs_access_code(&as_json(&json!({"needAccessCode": false}))));
    }

    #[test]
    fn file_json_parses_md5_and_icon() {
        let data = as_json(&json!({
            "id": "123",
            "name": "a.txt",
            "size": "12",
            "md5": "0123456789ABCDEF0123456789ABCDEF",
            "lastOpTime": "2025-01-01 00:00:00",
            "icon": {"largeUrl": "https://x/y.png"}
        }));
        let file = TianyiConnector::file_from_json(&data, "-11", false).unwrap();
        assert_eq!(file.id, "123");
        assert_eq!(file.size, 12);
        assert_eq!(file.hash_type.as_deref(), Some("md5"));
        assert_eq!(
            file.hash_value.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(file.thumbnail_url, "https://x/y.png");
    }

    #[test]
    fn download_spec_upgrades_cdn_host_and_unescapes_amp() {
        let file = CloudFile::new("1", "a.mp4").size(3);
        let spec = TianyiConnector::download_spec(
            &file,
            "http://download.cloud.189.cn/file?x=1&amp;y=2",
            false,
        )
        .unwrap();
        assert_eq!(spec.url, "https://download.cloud.189.cn/file?x=1&y=2");
        assert_eq!(spec.profile.as_deref(), Some("tianyi"));
        assert_eq!(spec.expected_size, 3);
    }

    #[test]
    fn download_spec_does_not_upgrade_lookalike_host() {
        let file = CloudFile::new("1", "a.mp4").size(3);
        let spec = TianyiConnector::download_spec(
            &file,
            "http://download.cloud.189.cn.evil.example/x",
            false,
        )
        .unwrap();
        assert!(spec.url.starts_with("http://"));
    }
}
