//! Port of `lib/data/providers/cookie_cloud.dart` (session/cookie lifecycle,
//! success checks, download orchestration).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::file_types::{file_kind, FileKind};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudFile, CloudPlatform, CloudSpace, Credential, DownloadCleanup,
    DownloadSpec, ParsedLink,
};
use wenxi_core::CredentialStore;
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use crate::quark_uc::{list_with, prepare_file_inner};
use crate::util::{
    capacity_error, cookie_pairs, has_control, join_cookie_pairs, normalize_credential,
    parse_i64_opt, plausible, same_uc_session, Params,
};

pub(crate) const CAPACITY_MESSAGE: &str =
    "网盘空间不足，可尝试打开实用性功能的突破文件大小限制再试";
pub(crate) const UC_ORIGINAL_CONTENT_MISMATCH: &str =
    "UC 返回的内容与所选文件不一致，可能受到外部播放或会员限制";
const REFRESH_INTERVAL_MS: i64 = 90 * 60 * 1000;

pub type NowFn = Arc<dyn Fn() -> i64 + Send + Sync>;
pub type DirectShareDownloadFn = Arc<dyn Fn(bool) -> bool + Send + Sync>;
pub type StageCleanupFn =
    Arc<dyn Fn(DownloadCleanup) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
pub(crate) type StreamResolver = Arc<
    dyn for<'a> Fn(
            &'a mut Session,
            String,
        ) -> Pin<Box<dyn Future<Output = AppResult<DownloadSpec>> + Send + 'a>>
        + Send
        + Sync,
>;

/// Internal protocol operations implemented by each connector.
#[async_trait]
pub(crate) trait ProtocolOps: Send + Sync {
    fn shared(&self) -> &Arc<CloudShared>;

    fn quark(&self) -> bool {
        self.shared().platform == CloudPlatform::Quark
    }

    async fn resolve_file(
        &self,
        ctx: &mut Session,
        fid: &str,
        name: &str,
        cookie: &str,
        for_playback: bool,
    ) -> AppResult<Json>;

    async fn save_shared_files(
        &self,
        ctx: &mut Session,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        cookie: &str,
    ) -> AppResult<Vec<String>>;
}

pub(crate) struct CloudShared {
    pub platform: CloudPlatform,
    pub transport: JsonHttp,
    pub store: Option<Arc<dyn CredentialStore>>,
    pub web_ua: String,
    pub api_ua: String,
    pub now: NowFn,
    pub task_delay: Duration,
    pub stage_cleanup: Option<StageCleanupFn>,
    pub direct_share_download_enabled: Option<DirectShareDownloadFn>,
    pub temp_root_gate: tokio::sync::Mutex<()>,
    pub refresh_gate: tokio::sync::Mutex<()>,
}

impl CloudShared {
    pub fn quark(&self) -> bool {
        self.platform == CloudPlatform::Quark
    }

    pub fn short(&self) -> &'static str {
        self.platform.short_name()
    }

    pub fn base(&self) -> &'static str {
        if self.quark() {
            "https://drive-pc.quark.cn"
        } else {
            "https://pc-api.uc.cn"
        }
    }

    pub fn origin(&self) -> &'static str {
        if self.quark() {
            "https://pan.quark.cn"
        } else {
            "https://drive.uc.cn"
        }
    }

    pub fn product(&self) -> &'static str {
        if self.quark() {
            "ucpro"
        } else {
            "UCBrowser"
        }
    }

    pub fn refresh_field(&self) -> &'static str {
        if self.quark() {
            "quarkSessionRefreshedAt"
        } else {
            "ucSessionRefreshedAt"
        }
    }

    pub fn config_url(&self) -> &'static str {
        if self.quark() {
            "https://drive-pc.quark.cn/1/clouddrive/config?pr=ucpro&fr=pc"
        } else {
            "https://pc-api.uc.cn/1/clouddrive/config?pr=UCBrowser&fr=pc"
        }
    }

    pub fn now_ms(&self) -> i64 {
        (self.now)()
    }
}

pub(crate) struct Session {
    pub shared: Arc<CloudShared>,
    pub cookie: String,
    pub owner: Option<Credential>,
    pub refreshed_at: i64,
    pub refresh_attempted: bool,
}

impl Session {
    pub fn short(&self) -> &'static str {
        self.shared.short()
    }

    pub fn quark(&self) -> bool {
        self.shared.quark()
    }

    pub fn refresh_field(&self) -> &'static str {
        self.shared.refresh_field()
    }

    /// `_CookieCloudHttp.headers` (session cookie takes precedence).
    pub fn headers(&self, _cookie: &str, transfer: bool) -> HashMap<String, String> {
        let origin = if transfer {
            "https://fast.uc.cn"
        } else {
            self.shared.origin()
        };
        let mut out = HashMap::new();
        out.insert("Cookie".to_string(), self.cookie.clone());
        out.insert(
            "User-Agent".to_string(),
            if self.quark() {
                self.shared.api_ua.clone()
            } else {
                self.shared.web_ua.clone()
            },
        );
        out.insert("Origin".to_string(), origin.to_string());
        out.insert("Referer".to_string(), format!("{origin}/"));
        out
    }

    /// `CookieCloudConnector.url` on top of `QuarkUcConnector.url`.
    pub fn url(&self, path: &str, extra: &[(&str, String)]) -> String {
        let mut params = Params::new();
        params.set("pr", self.shared.product());
        params.set("fr", "pc");
        if path == "file/sort" {
            params.set("_fetch_sub_dirs", "0");
        }
        if self.quark() && path == "file/sort" {
            params.set("uc_param_str", "");
            params.set("fetch_all_file", "1");
            params.set("fetch_risk_file_name", "1");
        }
        if self.quark() && path == "share/sharepage/detail" {
            params.set("force", "0");
            params.set("_fetch_banner", "0");
            params.set("_fetch_share", "0");
            params.set("fetch_relate_conversation", "0");
        }
        if self.quark()
            && matches!(
                path,
                "file/delete" | "file/rename" | "file/move" | "share" | "share/password"
            )
        {
            params.set("uc_param_str", "");
        }
        params.extend(extra);
        let base = format!("{}/1/clouddrive/{}", self.shared.base(), path);
        params.url(&base)
    }

    pub async fn checkpoint(&mut self) -> AppResult<()> {
        self.shared.transport.checkpoint()?;
        if let (Some(owner), Some(store)) = (self.owner.clone(), self.shared.store.clone()) {
            let latest = store.credential(self.shared.platform);
            let latest = match latest {
                Some(latest) if latest.updated_at == owner.updated_at => latest,
                _ => {
                    return Err(AppError::new(format!(
                        "{} 账号已变化，请重新打开文件列表",
                        self.short()
                    )))
                }
            };
            if !owner.same_as(&latest) {
                self.cookie = latest.primary();
                self.refreshed_at =
                    parse_i64_opt(&latest.field(self.refresh_field())).unwrap_or(0);
                self.owner = Some(latest);
            }
        }
        Ok(())
    }

    pub async fn get_request(
        &mut self,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> AppResult<HttpResult> {
        self.request("GET", url, None, headers, true, None).await
    }

    pub async fn post_json_request(
        &mut self,
        url: &str,
        body: &Value,
        headers: &HashMap<String, String>,
    ) -> AppResult<HttpResult> {
        let text = serde_json::to_string(body)?;
        self.request(
            "POST",
            url,
            Some(RequestBody::Text(text)),
            headers,
            true,
            Some("application/json; charset=utf-8"),
        )
        .await
    }

    pub async fn post_json_raw_request(
        &mut self,
        url: &str,
        body: &str,
        headers: &HashMap<String, String>,
    ) -> AppResult<HttpResult> {
        self.request(
            "POST",
            url,
            Some(RequestBody::Text(body.to_string())),
            headers,
            true,
            Some("application/json; charset=utf-8"),
        )
        .await
    }

    pub async fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<RequestBody>,
        headers: &HashMap<String, String>,
        follow_redirects: bool,
        content_type: Option<&str>,
    ) -> AppResult<HttpResult> {
        let parsed = url::Url::parse(url).ok();
        let host = parsed
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or("")
            .to_string();
        let path = parsed.as_ref().map(|u| u.path().to_string()).unwrap_or_default();

        // Mobile signatures own their authentication.
        if self.shared.platform == CloudPlatform::Quark && host == "drive-m.quark.cn" {
            self.checkpoint().await?;
            let result = self
                .shared
                .transport
                .request(method, url, body, headers, follow_redirects, content_type)
                .await?;
            self.checkpoint().await?;
            return Ok(result);
        }
        let domain = if self.quark() { "quark.cn" } else { "uc.cn" };
        if host != domain && !host.ends_with(&format!(".{domain}")) {
            self.checkpoint().await?;
            let result = self
                .shared
                .transport
                .request(method, url, body, headers, follow_redirects, content_type)
                .await?;
            self.checkpoint().await?;
            return Ok(result);
        }
        let has_entry = parsed
            .as_ref()
            .map(|u| {
                u.query_pairs()
                    .any(|(k, _)| k == "entry")
            })
            .unwrap_or(false);
        let cloud = self.quark()
            || path.ends_with("/member")
            || path.ends_with("/file/sort")
            || (path.ends_with("/file/download") && !has_entry);
        for attempt in 0..2 {
            self.checkpoint().await?;
            let owner = self.owner.clone();
            let sent_cookie = self.cookie.clone();
            let mut request_headers = headers.clone();
            request_headers.insert("Cookie".to_string(), sent_cookie.clone());
            request_headers.insert(
                "User-Agent".to_string(),
                if cloud {
                    self.shared.api_ua.clone()
                } else {
                    self.shared.web_ua.clone()
                },
            );
            let result = self
                .shared
                .transport
                .request(
                    method,
                    url,
                    body.clone(),
                    &request_headers,
                    follow_redirects,
                    content_type,
                )
                .await?;
            self.accept(&result, owner).await?;
            if attempt == 0
                && login_required_response(&result)
                && (self.cookie != sent_cookie || self.refresh().await?)
            {
                continue;
            }
            return Ok(result);
        }
        Err(AppError::login_required(format!(
            "{} 登录已失效，请重新网页登录",
            self.short()
        )))
    }

    pub async fn accept(
        &mut self,
        response: &HttpResult,
        sent_owner: Option<Credential>,
    ) -> AppResult<bool> {
        self.checkpoint().await?;
        if !response.successful() || login_required_response(response) {
            return Ok(false);
        }
        let updates = parse_set_cookie_updates(response);
        if updates.is_empty() {
            return Ok(false);
        }
        if let Some(sent) = &sent_owner {
            let matches = self
                .owner
                .as_ref()
                .map(|current| sent.same_as(current))
                .unwrap_or(false);
            if !matches {
                return Ok(false);
            }
        }
        let mut pairs = cookie_pairs(&self.cookie);
        for (name, value) in &updates {
            if let Some(entry) = pairs.iter_mut().find(|(k, _)| k == name) {
                entry.1 = value.clone();
            } else {
                pairs.push((name.clone(), value.clone()));
            }
        }
        let merged = join_cookie_pairs(&pairs);
        let stamp = if updates.iter().any(|(k, _)| k == "__puus") {
            self.shared.now_ms()
        } else {
            self.refreshed_at
        };
        if let Some(sent) = &sent_owner {
            let mut fields = HashMap::new();
            fields.insert("primary".to_string(), merged.clone());
            fields.insert(self.refresh_field().to_string(), stamp.to_string());
            let replacement = sent.with_fields_preserve(fields);
            if let Some(store) = &self.shared.store {
                let latest = store.credential(self.shared.platform);
                let committed = match latest {
                    Some(latest) if sent.same_as(&latest) => {
                        store
                            .put_credential(self.shared.platform, replacement.clone())
                            .await?;
                        true
                    }
                    _ => false,
                };
                self.checkpoint().await?;
                let same = self
                    .owner
                    .as_ref()
                    .map(|current| replacement.same_as(current))
                    .unwrap_or(false);
                if !committed || !same {
                    return Ok(false);
                }
            }
        }
        self.cookie = merged;
        self.refreshed_at = stamp;
        Ok(updates.iter().any(|(k, _)| k == "__puus"))
    }

    pub async fn refresh(&mut self) -> AppResult<bool> {
        self.checkpoint().await?;
        if !self.quark() || self.owner.is_none() {
            return self.refresh_session().await;
        }
        let before = self.cookie.clone();
        let shared = self.shared.clone();
        let _guard = shared.refresh_gate.lock().await;
        self.checkpoint().await?;
        if self.cookie != before {
            return Ok(true);
        }
        self.refresh_session().await
    }

    async fn refresh_session(&mut self) -> AppResult<bool> {
        self.checkpoint().await?;
        if self.refresh_attempted {
            return Ok(false);
        }
        self.refresh_attempted = true;
        let mut pairs = cookie_pairs(&self.cookie);
        pairs.retain(|(name, _)| name != "__puus");
        if !pairs.iter().any(|(name, _)| name == "__pus") {
            return Ok(false);
        }
        let owner = self.owner.clone();
        let mut headers = HashMap::new();
        headers.insert("Cookie".to_string(), join_cookie_pairs(&pairs));
        headers.insert(
            "User-Agent".to_string(),
            if self.quark() {
                self.shared.api_ua.clone()
            } else {
                self.shared.web_ua.clone()
            },
        );
        headers.insert("Origin".to_string(), self.shared.origin().to_string());
        headers.insert("Referer".to_string(), format!("{}/", self.shared.origin()));
        let outcome = match self
            .shared
            .transport
            .get(self.shared.config_url(), &headers)
            .await
        {
            Ok(result) => self.accept(&result, owner).await,
            Err(_) => Ok(false),
        };
        match outcome {
            Ok(value) => Ok(value),
            Err(_) => {
                self.checkpoint().await?;
                Ok(false)
            }
        }
    }

    pub async fn ensure_fresh(&mut self) -> AppResult<()> {
        self.checkpoint().await?;
        let stamp = self.refreshed_at;
        let time = self.shared.now_ms();
        if stamp > 0 && time >= stamp && time - stamp < REFRESH_INTERVAL_MS {
            return Ok(());
        }
        self.refresh().await?;
        Ok(())
    }

    /// `success()` from `CookieCloudConnector`.
    pub fn success(&self, result: &HttpResult) -> AppResult<Json> {
        cloud_success(&self.shared, result)
    }

    pub async fn post(
        &mut self,
        path: &str,
        body: &Value,
        cookie: &str,
        extra: &[(&str, String)],
    ) -> AppResult<Json> {
        let url = self.url(path, extra);
        let headers = self.headers(cookie, false);
        let result = self.post_json_request(&url, body, &headers).await?;
        self.success(&result)
    }
}

pub(crate) fn cloud_session(
    shared: &Arc<CloudShared>,
    credential: Option<&Credential>,
    fallback: &str,
) -> AppResult<Session> {
    let stored = shared
        .store
        .as_ref()
        .and_then(|store| store.credential(shared.platform));
    let owner = match (credential, stored) {
        (Some(credential), Some(stored)) if same_uc_session(Some(credential), Some(&stored)) => {
            Some(stored)
        }
        _ => None,
    };
    let effective = owner.as_ref().or(credential);
    let raw = match effective {
        Some(credential) => credential.primary(),
        None => fallback.to_string(),
    };
    let cookie = crate::util::strip_cookie_prefix(&raw);
    if credential.is_some() && !plausible(shared.platform, &cookie) {
        return Err(AppError::login_required(format!(
            "{} 登录信息不完整，请重新网页登录",
            shared.short()
        )));
    }
    require(
        !has_control(&cookie, true),
        format!("{} Cookie 格式无效", shared.short()),
    )?;
    let refreshed_at = effective
        .map(|credential| parse_i64_opt(&credential.field(shared.refresh_field())).unwrap_or(0))
        .unwrap_or(0);
    Ok(Session {
        shared: shared.clone(),
        cookie,
        owner,
        refreshed_at,
        refresh_attempted: false,
    })
}

/// `_CookieCloudHttp.loginRequired`.
pub(crate) fn login_required_response(response: &HttpResult) -> bool {
    if response.status == 401 {
        return true;
    }
    match response.json() {
        Ok(json) => json.integer("status") == 401 || json.integer("code") == 31001,
        Err(_) => false,
    }
}

/// `_CookieCloudHttp._cookieUpdates`.
pub(crate) fn parse_set_cookie_updates(response: &HttpResult) -> Vec<(String, String)> {
    let mut updates: Vec<(String, String)> = Vec::new();
    let mut headers: Vec<String> = Vec::new();
    for (key, values) in &response.headers {
        if key.eq_ignore_ascii_case("set-cookie") {
            headers.extend(values.iter().cloned());
        }
    }
    for header in headers {
        let pair = header.split(';').next().unwrap_or("").trim();
        let Some(eq) = pair.find('=') else { continue };
        if eq == 0 || eq >= pair.len() - 1 {
            continue;
        }
        let name = pair[..eq].trim();
        let value = pair[eq + 1..].trim();
        if matches!(name, "__pus" | "__puus" | "__pugs")
            && !value.is_empty()
            && !has_control(value, true)
        {
            if let Some(entry) = updates.iter_mut().find(|(k, _)| k == name) {
                entry.1 = value.to_string();
            } else {
                updates.push((name.to_string(), value.to_string()));
            }
        }
    }
    updates
}

pub(crate) fn is_capacity_error(error: &AppError) -> bool {
    error.message == CAPACITY_MESSAGE
}

pub(crate) fn capacity_limit_message(message: &str) -> bool {
    let lower = message.trim().to_lowercase();
    let Some(rest) = lower.strip_prefix("capacity") else {
        return false;
    };
    let mut chars = rest.chars();
    match chars.next() {
        Some(c) if c.is_whitespace() => {}
        _ => return false,
    }
    let rest = rest.trim_start();
    let Some(after) = rest.strip_prefix("limit") else {
        return false;
    };
    after
        .chars()
        .next()
        .map(|c| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(true)
}

pub(crate) fn provider_error(
    _platform: CloudPlatform,
    message: &str,
    fallback: String,
    code: Option<i64>,
) -> AppError {
    if code == Some(32003) || capacity_limit_message(message) {
        return capacity_error();
    }
    AppError::new(if message.is_empty() {
        fallback
    } else {
        message.to_string()
    })
}

/// `CookieCloudConnector.success`.
pub(crate) fn cloud_success(shared: &CloudShared, result: &HttpResult) -> AppResult<Json> {
    if login_required_response(result) {
        return Err(AppError::login_required(format!(
            "{} 登录已失效，请重新网页登录",
            shared.short()
        )));
    }
    let json = result.json()?;
    let status = parse_i64_opt(&json.str("status"));
    let code = parse_i64_opt(&json.str("code"));
    let status_ok = status == Some(200) || (status.is_none() && code == Some(0));
    let code_bad = json.contains_key("code") && code != Some(0);
    if !result.successful() || !status_ok || code_bad {
        return Err(provider_error(
            shared.platform,
            &json.str("message"),
            format!("{} 请求失败（HTTP {}）", shared.short(), result.status),
            code,
        ));
    }
    match json.get("data") {
        Some(Value::Object(_)) => Ok(json.obj("data")),
        Some(Value::Array(_)) => {
            let mut out = Json::new();
            out.insert("data".to_string(), json.get("data").cloned().unwrap_or(Value::Null));
            Ok(out)
        }
        _ => Err(AppError::new(format!(
            "{} 响应缺少有效数据，请重试",
            shared.short()
        ))),
    }
}

pub(crate) async fn cloud_account(
    shared: &Arc<CloudShared>,
    credential: &Credential,
) -> AppResult<wenxi_core::models::CloudAccount> {
    let mut ctx = cloud_session(shared, Some(credential), "")?;
    let short = shared.short();
    let url = ctx.url("member", &[("fetch_subscribe", "true".into()), ("_ch", "home".into())]);
    let headers = ctx.headers(&credential.primary(), false);
    let response = ctx.get_request(&url, &headers).await?;
    let data = ctx.success(&response)?;
    let used = parse_i64_opt(&data.str("use_capacity"));
    let total = parse_i64_opt(&data.str("total_capacity"));
    require(
        matches!(used, Some(v) if v >= 0) && matches!(total, Some(v) if v > 0),
        format!("{} 未返回有效容量，请重试", short),
    )?;
    let used = used.unwrap();
    let total = total.unwrap();
    let mut nickname = data.str("nickname");
    if nickname.is_empty() {
        nickname = data.str("username");
    }
    if nickname.is_empty() {
        nickname = credential.field("nickname");
    }
    if nickname.is_empty() {
        let info_result: AppResult<Option<String>> = async {
            let url = format!("{}/account/info", shared.origin());
            let headers = ctx.headers(&credential.primary(), false);
            let response = ctx.get_request(&url, &headers).await?;
            let json = response.json()?;
            if response.successful() && json.boolean("success") {
                Ok(Some(json.obj("data").str("nickname")))
            } else {
                Ok(None)
            }
        }
        .await;
        match info_result {
            Ok(Some(value)) => nickname = value,
            Ok(None) => {}
            Err(_) => {
                ctx.checkpoint().await?;
            }
        }
    }
    let nickname = if nickname.is_empty() {
        format!("{} 用户", short)
    } else {
        nickname
    };
    Ok(wenxi_core::models::CloudAccount::new(nickname, used, total))
}

/// `CookieCloudConnector.openPersonal`.
pub(crate) fn cloud_open_personal(
    shared: &Arc<CloudShared>,
    credential: &Credential,
) -> AppResult<BrowseSession> {
    let cookie = normalize_credential(shared.platform, &credential.primary())?;
    let mut metadata = HashMap::new();
    metadata.insert("cookie".to_string(), cookie);
    Ok(BrowseSession {
        platform: shared.platform,
        mode: BrowseMode::Personal,
        title: format!("我的{}网盘", shared.short()),
        root_id: "0".to_string(),
        metadata,
        source_link: None,
    })
}

/// `CookieCloudConnector.openShare` on top of `QuarkUcConnector.openShare`.
pub(crate) async fn cloud_open_share(
    shared: &Arc<CloudShared>,
    link: &ParsedLink,
    credential: Option<&Credential>,
) -> AppResult<BrowseSession> {
    let share_id = link
        .share_id
        .clone()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AppError::new("分享链接缺少分享 ID"))?;
    let mut ctx = cloud_session(shared, credential, "")?;
    let short = shared.short();
    let quark = shared.quark();
    let cookie = credential.map(|c| c.primary()).unwrap_or_default();
    let mut body = Json::new();
    body.insert("pwd_id".to_string(), json!(share_id));
    body.insert(
        "passcode".to_string(),
        json!(link.passcode.clone().unwrap_or_default()),
    );
    if quark {
        body.insert(
            "support_visit_limit_private_share".to_string(),
            json!(true),
        );
    } else {
        body.insert("share_for_transfer".to_string(), json!(true));
    }
    let data = ctx
        .post("share/sharepage/token", &Value::Object(body), &cookie, &[])
        .await?;
    let stoken = data.str("stoken");
    require(
        !stoken.is_empty(),
        format!("{} 未返回分享凭证，请重新解析", short),
    )?;
    let title = {
        let raw = data.str("title");
        if raw.is_empty() {
            format!("{}分享", short)
        } else {
            raw
        }
    };
    let root_id = {
        let raw = data.str("first_fid");
        if raw.is_empty() {
            if quark {
                String::new()
            } else {
                "0".to_string()
            }
        } else {
            raw
        }
    };
    let mut metadata = HashMap::new();
    metadata.insert("shareId".to_string(), share_id);
    metadata.insert("stoken".to_string(), stoken);
    metadata.insert("cookie".to_string(), cookie);
    metadata.insert(
        "passcode".to_string(),
        link.passcode.clone().unwrap_or_default(),
    );
    Ok(BrowseSession {
        platform: shared.platform,
        mode: BrowseMode::Share,
        title,
        root_id,
        metadata,
        source_link: Some(link.clone()),
    })
}

pub(crate) async fn cloud_list<C: ProtocolOps + ?Sized>(
    conn: &C,
    session: &BrowseSession,
    parent_id: &str,
    credential: Option<&Credential>,
) -> AppResult<Vec<CloudFile>> {
    let shared = conn.shared();
    let mut ctx = cloud_session(shared, credential, &session.meta("cookie"))?;
    if session.mode == BrowseMode::Personal && credential.is_none() {
        return Err(AppError::login_required(format!(
            "请先登录 {} 网盘",
            shared.short()
        )));
    }
    let parent = if parent_id.is_empty() { "0" } else { parent_id };
    list_with(conn, &mut ctx, session, parent, credential).await
}

/// Trait-level `list` entry (identical to `CookieCloudConnector.list`).
pub(crate) async fn cloud_list_entry<C: ProtocolOps + ?Sized>(
    conn: &C,
    session: &BrowseSession,
    parent_id: &str,
    credential: Option<&Credential>,
) -> AppResult<Vec<CloudFile>> {
    cloud_list(conn, session, parent_id, credential).await
}

/// `CookieCloudConnector.probeDownload` (raw transport peek, bounded prefix).
pub(crate) async fn probe_download(
    shared: &Arc<CloudShared>,
    address: &str,
    headers: &HashMap<String, String>,
    follow_redirects: bool,
    max_bytes: usize,
) -> AppResult<HttpResult> {
    shared.transport.checkpoint()?;
    let result = shared
        .transport
        .peek(address, headers, max_bytes, follow_redirects)
        .await?;
    shared.transport.checkpoint()?;
    Ok(result)
}

fn regex_00_total() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^bytes 0-0/(\d+)$").unwrap())
}

/// `CookieCloudConnector._prepare` (download/playback fallback).
pub(crate) async fn prepare_download<C: ProtocolOps + ?Sized>(
    conn: &C,
    session: &BrowseSession,
    file: &CloudFile,
    credential: Option<&Credential>,
    for_playback: bool,
) -> AppResult<DownloadSpec> {
    let shared = conn.shared();
    let short = shared.short();
    let mut ctx = cloud_session(shared, credential, &session.meta("cookie"))?;
    require(!file.is_directory, "文件夹不能直接下载")?;
    if session.mode == BrowseMode::Personal && credential.is_none() {
        return Err(AppError::login_required(format!(
            "请先登录 {} 网盘",
            short
        )));
    }
    if session.mode == BrowseMode::Share {
        require(
            !session.meta("stoken").is_empty() && !file.token.is_empty(),
            format!("{} 分享下载凭证已缺失，请重新打开分享列表", short),
        )?;
    }
    ctx.ensure_fresh().await?;
    let spec_result = prepare_file_inner(conn, &mut ctx, session, file, credential, for_playback, None).await;
    let spec = match spec_result {
        Ok(spec) => spec,
        Err(error) if is_capacity_error(&error) => {
            if !conn.quark() || session.mode != BrowseMode::Share || credential.is_none() {
                return Err(error);
            }
            ctx.checkpoint().await?;
            let current_owner = ctx.owner.clone().unwrap_or_else(|| credential.unwrap().clone());
            let mut fields = HashMap::new();
            fields.insert("primary".to_string(), ctx.cookie.clone());
            fields.insert(
                ctx.refresh_field().to_string(),
                ctx.refreshed_at.to_string(),
            );
            let account = current_owner.with_fields_preserve(fields);
            let mut fresh_session = session.clone();
            let mut fresh_file = file.clone();
            let direct = try_share_download(
                conn,
                &mut fresh_session,
                &mut fresh_file,
                Some(&account),
                false,
                true,
                Some("cloud_capacity_limit"),
            )
            .await?;
            ctx.checkpoint().await?;
            match direct {
                Some(spec) => return Ok(spec),
                None => {
                    return Err(AppError::new(format!(
                        "夸克网盘空间不足，已自动尝试免转存{}但未成功，请清理网盘空间后重试",
                        if for_playback { "播放" } else { "下载" }
                    )))
                }
            }
        }
        Err(error) => return Err(error),
    };
    ctx.checkpoint().await?;
    let parsed = url::Url::parse(&spec.url).ok();
    let valid_url = parsed
        .as_ref()
        .map(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.host_str().map(|h| !h.is_empty()).unwrap_or(false)
                && u.username().is_empty()
                && u.password().is_none()
        })
        .unwrap_or(false);
    require(
        valid_url,
        format!("{} 未返回有效下载地址", short),
    )?;
    require(
        file.size <= 0 || spec.expected_size <= 0 || file.size == spec.expected_size,
        format!("{} 返回的文件大小与所选文件不一致，请刷新列表后重试", short),
    )?;
    let mut expected_size = if spec.expected_size > 0 {
        spec.expected_size
    } else {
        file.size
    };
    if !conn.quark()
        && (file_kind(&file.name, false) == FileKind::Video
            || (spec.checksum_type.as_deref() == Some("md5")
                && spec
                    .checksum_value
                    .as_deref()
                    .map(crate::util::is_lower_hex32)
                    .unwrap_or(false)))
    {
        let mut probe_headers = ctx.headers("", false);
        probe_headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        let probe = probe_download(shared, &spec.url, &probe_headers, true, 1).await?;
        ctx.checkpoint().await?;
        require(
            probe.successful(),
            format!("UC 文件长度检查失败（HTTP {}），请重试", probe.status),
        )?;
        let encoding = probe.header("content-encoding").to_lowercase();
        let range = regex_00_total()
            .captures(&probe.header("content-range"))
            .and_then(|caps| caps.get(1))
            .and_then(|m| parse_i64_opt(m.as_str()));
        let length = parse_i64_opt(&probe.header("content-length"));
        let total = if probe.status == 206
            && range.is_some()
            && (length.is_none() || length == Some(1))
        {
            range
        } else if probe.status == 200 {
            length
        } else {
            None
        };
        require(
            (encoding.is_empty() || encoding == "identity")
                && matches!(total, Some(v) if v > 0),
            "UC 未返回可验证的文件长度，请稍后重试",
        )?;
        let total = total.unwrap();
        if expected_size > 0 && expected_size != total {
            return Err(AppError::new(UC_ORIGINAL_CONTENT_MISMATCH));
        }
        expected_size = total;
    }
    let mut out = spec;
    out.expected_size = expected_size;
    out.headers = ctx.headers("", false);
    Ok(out)
}

/// `CookieCloudConnector.prepareStream`.
pub(crate) async fn prepare_stream<C: ProtocolOps + ?Sized>(
    conn: &C,
    session: &BrowseSession,
    file: &CloudFile,
    credential: &Credential,
    resolve: StreamResolver,
    for_playback: bool,
) -> AppResult<DownloadSpec> {
    let shared = conn.shared();
    let short = shared.short();
    let mut ctx = cloud_session(shared, Some(credential), &session.meta("cookie"))?;
    require(
        !file.is_directory,
        if for_playback {
            "文件夹不能直接播放"
        } else {
            "文件夹不能直接下载"
        },
    )?;
    if session.mode == BrowseMode::Share {
        require(
            !session.meta("stoken").is_empty() && !file.token.is_empty(),
            format!("{} 分享凭证已缺失，请重新打开分享列表", short),
        )?;
    }
    if session.mode == BrowseMode::Share || !for_playback {
        ctx.ensure_fresh().await?;
    }
    let result = prepare_file_inner(
        conn,
        &mut ctx,
        session,
        file,
        Some(credential),
        for_playback,
        Some(resolve),
    )
    .await?;
    ctx.checkpoint().await?;
    Ok(result)
}

enum ShareAttemptError {
    Unavailable(String),
    UcMismatch,
    LoginRequired(AppError),
    HttpFailure(AppError),
    Other(AppError),
}

impl ShareAttemptError {
    fn from_app(error: AppError) -> Self {
        if error.kind == ErrorKind::AccountLoginRequired {
            ShareAttemptError::LoginRequired(error)
        } else if matches!(
            error.kind,
            ErrorKind::HttpConnection | ErrorKind::HttpTimeout | ErrorKind::HttpStatus
        ) || error.retryable
        {
            ShareAttemptError::HttpFailure(error)
        } else if error.message == UC_ORIGINAL_CONTENT_MISMATCH {
            ShareAttemptError::UcMismatch
        } else {
            ShareAttemptError::Other(error)
        }
    }

    fn into_app(self) -> AppError {
        match self {
            ShareAttemptError::Unavailable(message) => AppError::new(message),
            ShareAttemptError::UcMismatch => AppError::new(UC_ORIGINAL_CONTENT_MISMATCH),
            ShareAttemptError::LoginRequired(e)
            | ShareAttemptError::HttpFailure(e)
            | ShareAttemptError::Other(e) => e,
        }
    }
}

/// `CookieCloudConnector.tryShareDownload`.
pub(crate) async fn try_share_download<C: ProtocolOps + ?Sized>(
    conn: &C,
    session: &mut BrowseSession,
    file: &mut CloudFile,
    credential: Option<&Credential>,
    guest_enabled: bool,
    account_enabled: bool,
    reason: Option<&str>,
) -> AppResult<Option<DownloadSpec>> {
    let shared = conn.shared();
    let short = shared.short();
    let quark = conn.quark();
    if session.mode != BrowseMode::Share {
        return Ok(None);
    }
    if !guest_enabled && !account_enabled {
        return Ok(None);
    }
    require(!file.is_directory, "文件夹不能直接下载")?;
    let mut refreshed = false;

    async fn attempt<C: ProtocolOps + ?Sized>(
        conn: &C,
        session: &BrowseSession,
        file: &CloudFile,
        account: Option<&Credential>,
    ) -> Result<Option<DownloadSpec>, ShareAttemptError> {
        let shared = conn.shared();
        let mut ctx = match cloud_session(shared, account, "") {
            Ok(ctx) => ctx,
            Err(error) => return Err(ShareAttemptError::from_app(error)),
        };
        if account.is_some() {
            if let Err(error) = ctx.ensure_fresh().await {
                return Err(ShareAttemptError::from_app(error));
            }
        }
        if session.meta("stoken").is_empty() || file.token.is_empty() {
            return Err(ShareAttemptError::Unavailable("分享下载凭证缺失".to_string()));
        }
        share_download(conn, &mut ctx, session, file).await
    }

    async fn refresh_tokens<C: ProtocolOps + ?Sized>(
        conn: &C,
        session: &mut BrowseSession,
        file: &mut CloudFile,
        account: Option<&Credential>,
    ) -> AppResult<()> {
        let shared = conn.shared();
        let link = session
            .source_link
            .clone()
            .ok_or_else(|| AppError::new("原分享链接已缺失，请重新解析"))?;
        shared.transport.checkpoint()?;
        let reopened = cloud_open_share(shared, &link, account).await?;
        let fresh_session = inherit_transfer_preference(session, reopened);
        let parent = if file.parent_id == session.root_id || file.parent_id.is_empty() {
            fresh_session.root_id.clone()
        } else {
            file.parent_id.clone()
        };
        let files = cloud_list(conn, &fresh_session, &parent, account).await?;
        let matches: Vec<CloudFile> = files
            .into_iter()
            .filter(|candidate| candidate.id == file.id && !candidate.is_directory)
            .collect();
        require(matches.len() == 1, "原文件已不在分享目录中，请重新解析")?;
        let fresh_file = matches.into_iter().next().unwrap();
        require(
            file.size <= 0 || fresh_file.size == file.size,
            "分享文件大小已变化，请重新解析",
        )?;
        let before_hash = file.hash_value.clone().unwrap_or_default();
        let after_hash = fresh_file.hash_value.clone().unwrap_or_default();
        require(
            before_hash.is_empty() || after_hash.is_empty() || file.hash_value == fresh_file.hash_value,
            "分享文件内容已变化，请重新解析",
        )?;
        *session = fresh_session;
        *file = fresh_file;
        Ok(())
    }

    async fn recover<C: ProtocolOps + ?Sized>(
        conn: &C,
        session: &mut BrowseSession,
        file: &mut CloudFile,
        account: Option<&Credential>,
        refreshed: &mut bool,
    ) -> Result<Option<DownloadSpec>, ShareAttemptError> {
        match attempt(conn, session, file, account).await {
            Ok(value) => Ok(value),
            Err(ShareAttemptError::Unavailable(message)) => {
                if *refreshed {
                    return Err(ShareAttemptError::Unavailable(message));
                }
                match refresh_tokens(conn, session, file, account).await {
                    Ok(()) => {
                        *refreshed = true;
                        attempt(conn, session, file, account).await
                    }
                    Err(error) => Err(ShareAttemptError::from_app(error)),
                }
            }
            Err(other) => Err(other),
        }
    }

    let mut guest_failure: Option<String> = None;
    let mut guest: Option<DownloadSpec> = None;
    if guest_enabled {
        match recover(conn, session, file, None, &mut refreshed).await {
            Ok(value) => guest = value,
            Err(ShareAttemptError::Unavailable(message)) => guest_failure = Some(message),
            Err(ShareAttemptError::LoginRequired(error)) => {
                if !quark || credential.is_none() {
                    return Err(error);
                }
                shared.transport.checkpoint()?;
                guest_failure = Some("游客分享接口要求登录".to_string());
            }
            Err(ShareAttemptError::UcMismatch) => {
                shared.transport.checkpoint()?;
                guest_failure = Some("游客接口未返回所选原文件".to_string());
            }
            Err(ShareAttemptError::HttpFailure(error)) => {
                shared.transport.checkpoint()?;
                if quark || credential.is_none() {
                    return Err(error);
                }
                guest_failure = Some("游客接口连接暂不可用".to_string());
            }
            Err(ShareAttemptError::Other(error)) => return Err(error),
        }
    }
    if let Some(mut spec) = guest {
        spec.guest_download = true;
        return Ok(Some(spec));
    }
    if credential.is_none() {
        if let Some(failure) = guest_failure {
            return Err(AppError::login_required(format!(
                "{}游客下载暂不可用，{}请登录后重试（{}）",
                short,
                if refreshed { "已刷新分享凭证重试；" } else { "" },
                failure
            )));
        }
        return Err(AppError::login_required(if quark {
            "夸克游客不支持超过50MB文件下载，请登录夸克网盘再试".to_string()
        } else {
            format!("{}此文件不支持游客下载，请登录后重试", short)
        }));
    }
    if !account_enabled {
        return Ok(None);
    }
    match recover(conn, session, file, credential, &mut refreshed).await {
        Ok(value) => Ok(value),
        Err(ShareAttemptError::Unavailable(message)) => {
            shared.transport.checkpoint()?;
            if quark && reason != Some("cloud_capacity_limit") {
                return Ok(None);
            }
            Err(AppError::new(format!(
                "{}分享直链接口暂不可用：{}；请稍后重试",
                short, message
            )))
        }
        Err(other) => Err(other.into_app()),
    }
}

/// `_shareDownload`: direct share-file link attempt with bounded length probe.
async fn share_download<C: ProtocolOps + ?Sized>(
    conn: &C,
    ctx: &mut Session,
    session: &BrowseSession,
    file: &CloudFile,
) -> Result<Option<DownloadSpec>, ShareAttemptError> {
    let shared = conn.shared();
    let short = shared.short();
    let quark = conn.quark();
    let share_ua = if quark {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 QuarkPC/6.9.7.761 QuarkCloudDrivePC/6.9.7.761 quark-cloud-drive/2.5.40"
    } else {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) uc-cloud-drive/1.8.8 Chrome/100.0.4896.160 Electron/18.3.5.16-b62cf9c50d Safari/537.36 Channel/ucpan_other_ch"
    };
    let mut client_headers = HashMap::new();
    client_headers.insert("User-Agent".to_string(), share_ua.to_string());
    if !quark {
        client_headers.insert(
            "Sec-Ch-Ua".to_string(),
            "\"Not=A?Brand\";v=\"99\", \"Chromium\";v=\"100\", \"Google Chrome\";v=\"100\""
                .to_string(),
        );
    }
    let owner = ctx.owner.clone();
    let url = ctx.url(
        "file/download",
        &[
            ("sys", "win32".to_string()),
            ("ve", if quark { "6.9.7.761" } else { "1.8.8" }.to_string()),
        ],
    );
    let mut body = Json::new();
    body.insert("fids".to_string(), json!([file.id]));
    body.insert("fids_token".to_string(), json!([file.token]));
    body.insert("pwd_id".to_string(), json!(session.meta("shareId")));
    body.insert("stoken".to_string(), json!(session.meta("stoken")));
    if quark {
        body.insert("speedup_session".to_string(), json!(""));
        body.insert("token".to_string(), json!(""));
    }
    let mut headers = ctx.headers("", false);
    for (k, v) in &client_headers {
        headers.insert(k.clone(), v.clone());
    }
    let response = match shared
        .transport
        .post_json(&url, &Value::Object(body), &headers)
        .await
    {
        Ok(response) => response,
        Err(error) => return Err(ShareAttemptError::from_app(error)),
    };
    if let Err(error) = ctx.accept(&response, owner).await {
        return Err(ShareAttemptError::from_app(error));
    }
    if let Err(error) = ctx.checkpoint().await {
        return Err(ShareAttemptError::from_app(error));
    }
    if matches!(response.status, 404 | 405) {
        return Err(ShareAttemptError::Unavailable(format!(
            "下载接口返回 HTTP {}",
            response.status
        )));
    }
    if !quark && matches!(response.status, 408 | 429 | 500 | 502 | 503 | 504) {
        let error = AppError::new(format!(
            "UC 游客下载暂不可用（HTTP {}），请稍后重试或登录账号下载",
            response.status
        ))
        .kind(ErrorKind::HttpStatus)
        .status(response.status)
        .retryable(true);
        return Err(ShareAttemptError::HttpFailure(error));
    }
    if matches!(response.status, 401 | 403) {
        return Ok(None);
    }
    let json = match response.json() {
        Ok(json) => json,
        Err(_) => {
            return Err(ShareAttemptError::Unavailable(
                "下载接口响应格式异常".to_string(),
            ))
        }
    };
    let code = json.integer("code");
    if code == 14001 || code == 41020 {
        return Err(ShareAttemptError::Unavailable(
            "分享下载凭证已失效".to_string(),
        ));
    }
    if code == 23018 || code == 31001 {
        return Ok(None);
    }
    let checked = match ctx.success(&response) {
        Ok(checked) => checked,
        Err(error) => return Err(ShareAttemptError::from_app(error)),
    };
    let data_value = checked.get("data").cloned().unwrap_or(Value::Null);
    let data = match &data_value {
        Value::Array(_) => wenxi_core::json::objects(&data_value),
        _ => {
            return Err(ShareAttemptError::Unavailable(
                "下载接口未返回直链数据".to_string(),
            ))
        }
    };
    if data.is_empty() {
        return Err(ShareAttemptError::Unavailable(
            "下载接口未返回直链数据".to_string(),
        ));
    }
    if data.len() != 1 || data[0].str("fid") != file.id {
        return Err(ShareAttemptError::Other(AppError::new(format!(
            "{} 返回的下载文件与所选文件不一致，请刷新列表后重试",
            short
        ))));
    }
    let item = &data[0];
    let address = item.str("download_url");
    let parsed = url::Url::parse(&address).ok();
    let domain = if quark { "quark.cn" } else { "uc.cn" };
    let valid_url = parsed
        .as_ref()
        .map(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.username().is_empty()
                && u.password().is_none()
                && u.host_str()
                    .map(|h| h.ends_with(&format!(".{domain}")))
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    if !valid_url {
        return Err(ShareAttemptError::Other(AppError::new(format!(
            "{} 未返回有效的分享下载地址",
            short
        ))));
    }
    if !(file.size <= 0 || item.integer("size") == file.size) {
        return Err(ShareAttemptError::Other(AppError::new(format!(
            "{} 返回的文件大小与所选文件不一致",
            short
        ))));
    }
    let mut download_headers = client_headers.clone();
    download_headers.insert("Cookie".to_string(), ctx.cookie.clone());
    download_headers.insert("Referer".to_string(), format!("{}/", shared.origin()));
    let mut probe_headers = download_headers.clone();
    probe_headers.insert("Accept-Encoding".to_string(), "identity".to_string());
    let probe = match shared
        .transport
        .peek(&address, &probe_headers, 1, false)
        .await
    {
        Ok(probe) => probe,
        Err(error) => return Err(ShareAttemptError::from_app(error)),
    };
    if let Err(error) = ctx.checkpoint().await {
        return Err(ShareAttemptError::from_app(error));
    }
    if matches!(probe.status, 401 | 403 | 412) {
        return Ok(None);
    }
    let range = regex_00_total()
        .captures(&probe.header("content-range"))
        .and_then(|caps| caps.get(1))
        .and_then(|m| parse_i64_opt(m.as_str()));
    let total = if probe.status == 206 && range.is_some() {
        range
    } else if probe.status == 200 {
        parse_i64_opt(&probe.header("content-length"))
    } else {
        None
    };
    let encoding = probe.header("content-encoding").to_lowercase();
    let length = parse_i64_opt(&probe.header("content-length"));
    let probe_ok = probe.successful()
        && matches!(total, Some(v) if v > 0)
        && (encoding.is_empty() || encoding == "identity")
        && (probe.status != 206 || length.is_none() || length == Some(1));
    if !probe_ok {
        return Err(ShareAttemptError::Other(AppError::new(format!(
            "{} 分享文件长度检查失败，请稍后重试",
            short
        ))));
    }
    let total = total.unwrap();
    let item_size = item.integer("size");
    if (file.size > 0 && total != file.size) || (item_size > 0 && total != item_size) {
        if !quark {
            return Err(ShareAttemptError::UcMismatch);
        }
        return Err(ShareAttemptError::Other(AppError::new(
            "夸克返回的文件内容与所选文件不一致",
        )));
    }
    Ok(Some(DownloadSpec {
        url: address,
        file_name: file.display_name.clone(),
        expected_size: total,
        headers: download_headers,
        checksum_type: file.hash_type.clone(),
        checksum_value: file.hash_value.clone(),
        ..Default::default()
    }))
}

/// `QuarkShareTransfer.inherit`: keep the mobile transfer preference across a
/// reopened share session.
pub(crate) fn inherit_transfer_preference(
    source: &BrowseSession,
    reopened: BrowseSession,
) -> BrowseSession {
    if prefers_mobile(source) {
        prefer_mobile(reopened)
    } else {
        reopened
    }
}

pub(crate) fn prefers_mobile(session: &BrowseSession) -> bool {
    session.platform == CloudPlatform::Quark
        && session.mode == BrowseMode::Share
        && session.meta("quarkMobileTransfer") == "true"
}

pub(crate) fn prefer_mobile(mut session: BrowseSession) -> BrowseSession {
    if session.platform == CloudPlatform::Quark && session.mode == BrowseMode::Share {
        session
            .metadata
            .insert("quarkMobileTransfer".to_string(), "true".to_string());
    }
    session
}

/// Helper used by callers that need an empty `Vec<CloudSpace>` default.
#[allow(dead_code)]
pub(crate) fn no_spaces() -> AppResult<Vec<CloudSpace>> {
    Ok(Vec::new())
}

#[allow(dead_code)]
pub(crate) fn json_from_value(value: Option<&Value>) -> Json {
    value.map(as_json).unwrap_or_default()
}
