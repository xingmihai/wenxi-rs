//! Port of `lib/data/providers/feijipan.dart` and `uploads/feijipan_upload.dart`.
//!
//! Feijipan uses AES-encrypted timestamps, rotating desktop UA identities and
//! a Tencent COS (VOD) upload endpoint with q-signature SHA1 signing.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Datelike;
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::links::LinkParser;
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform,
    Credential, DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{
    UploadFile, UploadPhase, UploadProgressCallback,
};
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use crate::common::*;
use crate::hash::{hmac_sha1, sha1_hex};

const API: &str = "https://api.feijipan.com";
const WEB: &str = "https://www.feijipan.com";
const CRED_KEY: &[u8] = b"dingHao-disk-app";
const UA_RETRY_PATHS: &[&str] = &[
    "/ws/getUuid",
    "/ws/recommend/list",
    "/ws/share/list",
    "/ws/file/download",
    "/ws/file/redirect",
    "/app/user/account/map",
    "/app/user/info/map",
    "/app/record/file/list",
    "/ws/vod/results",
];

pub struct FeijipanConnector {
    http: JsonHttp,
    sessions: TokenSessions,
    identities: Mutex<HashMap<String, UaIdentity>>,
    mutations: tokio::sync::Mutex<()>,
}

impl FeijipanConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            sessions: TokenSessions::new(CloudPlatform::Feijipan),
            identities: Mutex::new(HashMap::new()),
            mutations: tokio::sync::Mutex::new(()),
        }
    }

    pub fn encrypt(value: &str) -> AppResult<String> {
        Ok(hex::encode(aes128_ecb_encrypt(CRED_KEY, value.as_bytes())?))
    }

    pub fn token_query_value(value: &str) -> String {
        encode_query_component(value).replace("%3A", ":")
    }

    pub fn decrypt_download_url(value: &str) -> AppResult<String> {
        let valid = text_len(value) <= 16384
            && value.len() % 32 == 0
            && Regex::new(r"^[0-9a-fA-F]+$").unwrap().is_match(value);
        require(valid, "小飞机下载地址格式异常")?;
        let decoded = (|| -> AppResult<String> {
            let bytes = hex::decode(value).map_err(|_| AppError::new("小飞机下载地址无法解码，请重新获取"))?;
            let decrypted = aes128_ecb_decrypt(CRED_KEY, &bytes)?;
            let text = String::from_utf8(decrypted)
                .map_err(|_| AppError::new("小飞机下载地址无法解码，请重新获取"))?;
            checked_cloud_url(&text, "小飞机下载地址无效")
        })();
        decoded.map_err(|_| AppError::new("小飞机下载地址无法解码，请重新获取"))
    }

    pub fn id(value: &str) -> AppResult<String> {
        let raw = Regex::new(r"^[df]:").unwrap().replace(value, "").to_string();
        require(
            Regex::new(r"^\d+$").unwrap().is_match(&raw),
            "小飞机文件标识无效，请刷新列表",
        )?;
        Ok(raw)
    }

    fn browse_key(session: &BrowseSession) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}",
            session.mode.as_str(),
            session.root_id,
            session.meta("shareId"),
            session.meta("uuid"),
            session.meta("code"),
            session
                .source_link
                .as_ref()
                .map(|link| link.url.clone())
                .unwrap_or_default()
        )
    }

    fn identity_for(&self, session: Option<&BrowseSession>) -> UaIdentity {
        if let Some(session) = session {
            let key = Self::browse_key(session);
            let mut identities = self.identities.lock().unwrap();
            if let Some(identity) = identities.get(&key) {
                return identity.clone();
            }
            let identity = UaIdentity::start();
            identities.insert(key, identity.clone());
            identity
        } else {
            UaIdentity::start()
        }
    }

    fn store_identity(&self, session: &BrowseSession, identity: UaIdentity) {
        self.identities
            .lock()
            .unwrap()
            .insert(Self::browse_key(session), identity);
    }

    fn headers_for(identity: &UaIdentity) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), identity.value().to_string());
        headers.insert("Origin".to_string(), WEB.to_string());
        headers.insert("Referer".to_string(), format!("{WEB}/"));
        headers.insert("Accept-Language".to_string(), "zh-CN".to_string());
        headers
    }

    fn fresh_cookies() -> LoginCookieJar {
        LoginCookieJar::new(&["feijipan.com", "www.feijipan.com", "api.feijipan.com"])
    }

    fn build_url(
        &self,
        path: &str,
        uuid: &str,
        token: &str,
        extra: &[(&str, String)],
        identity: &UaIdentity,
        timestamp: Option<i64>,
    ) -> AppResult<String> {
        let mut values: Vec<(String, String)> = vec![
            ("uuid".to_string(), uuid.to_string()),
            ("devType".to_string(), "6".to_string()),
            ("devCode".to_string(), uuid.to_string()),
            ("devModel".to_string(), identity.model().to_string()),
            ("devVersion".to_string(), identity.version().to_string()),
            ("appVersion".to_string(), String::new()),
            (
                "timestamp".to_string(),
                Self::encrypt(&(timestamp.unwrap_or_else(|| self.sessions.now())).to_string())?,
            ),
        ];
        if !token.is_empty() {
            values.push(("appToken".to_string(), token.to_string()));
        }
        if path != "/ws/file/redirect" {
            values.push(("extra".to_string(), "2".to_string()));
        }
        for (key, value) in extra {
            if let Some(existing) = values.iter_mut().find(|(k, _)| k == key) {
                existing.1 = value.clone();
            } else {
                values.push(((*key).to_string(), value.clone()));
            }
        }
        let query = values
            .iter()
            .map(|(key, value)| {
                let encoded = if key == "appToken" {
                    Self::token_query_value(value)
                } else {
                    encode_query_component(value)
                };
                format!("{}={}", encode_query_component(key), encoded)
            })
            .collect::<Vec<_>>()
            .join("&");
        Ok(format!("{API}{path}?{query}"))
    }

    fn browser_blocked(response: &HttpResult) -> bool {
        response.json().is_err()
    }

    fn rewrite_query_param(url: &str, key: &str, value: &str) -> String {
        let pattern = format!(r"([?&]{key}=)[^&]*");
        if let Some(caps) = Regex::new(&pattern).unwrap().captures(url) {
            let matched = caps.get(0).unwrap();
            let prefix = caps.get(1).unwrap().as_str();
            return format!(
                "{}{}{}{}",
                &url[..matched.start()],
                prefix,
                value,
                &url[matched.end()..]
            );
        }
        url.to_string()
    }

    async fn request_with_identity(
        &self,
        method: &str,
        url: &str,
        body: Option<&Json>,
        identity: &mut UaIdentity,
    ) -> AppResult<HttpResult> {
        let mut current_url = url.to_string();
        let mut uri = Url::parse(&current_url).map_err(|_| AppError::new("请求地址无效"))?;
        let mut jar = Self::fresh_cookies();
        let mut verification_retries = 0;
        loop {
            self.http.checkpoint()?;
            let cookies = jar.header(&uri);
            let mut headers = Self::headers_for(identity);
            if !cookies.is_empty() {
                headers.insert("Cookie".to_string(), cookies);
            }
            let response = self
                .http
                .request(
                    method,
                    &current_url,
                    body.map(|value| {
                        RequestBody::Text(serde_json::to_string(value).unwrap_or_default())
                    }),
                    &headers,
                    false,
                    if body.is_some() {
                        Some("application/json; charset=utf-8")
                    } else {
                        None
                    },
                )
                .await?;
            self.http.checkpoint()?;
            jar.absorb(&uri, &response.headers);
            if response.status == 403
                && UA_RETRY_PATHS.contains(&uri.path())
                && Self::browser_blocked(&response)
                && identity.rotate()
            {
                current_url = Self::rewrite_query_param(
                    &Self::rewrite_query_param(&current_url, "devModel", identity.model()),
                    "devVersion",
                    identity.version(),
                );
                uri = Url::parse(&current_url).map_err(|_| AppError::new("请求地址无效"))?;
                jar = Self::fresh_cookies();
                verification_retries = 0;
                continue;
            }
            if response.status == 409
                && response.header("content-type").contains("text/html")
            {
                if verification_retries == 0 {
                    verification_retries += 1;
                    continue;
                }
                return Err(AppError::new(
                    "小飞机的访问验证未通过，请稍后重试或使用网页登录",
                ));
            }
            return Ok(response);
        }
    }

    fn checked(response: &HttpResult) -> AppResult<Json> {
        if response.status == 401 {
            return Err(AppError::login_required("小飞机登录已过期，请重新登录"));
        }
        let data = response.json()?;
        if data.integer("code") == -2 || response.status == 401 {
            return Err(AppError::login_required("小飞机登录已过期，请重新登录"));
        }
        require(
            response.successful() && data.integer("code") == 200,
            format!(
                "小飞机请求失败（{}），请检查登录信息或稍后重试",
                if_empty(data.str("code"), response.status.to_string())
            ),
        )?;
        Ok(data)
    }

    async fn fetch_uuid(&self, identity: &mut UaIdentity) -> AppResult<String> {
        let url = self.build_url("/ws/getUuid", "", "", &[], identity, None)?;
        let response = self
            .request_with_identity("GET", &url, None, identity)
            .await?;
        let data = Self::checked(&response)?;
        let value = data.str("uuid");
        require(
            Regex::new(r"^[A-Za-z0-9_-]{8,128}$").unwrap().is_match(&value),
            "小飞机未返回有效设备标识",
        )?;
        Ok(value)
    }

    async fn login(
        &self,
        username: &str,
        password: &str,
        uuid: &str,
        identity: &mut UaIdentity,
    ) -> AppResult<String> {
        let url = self.build_url("/ws/login", uuid, "", &[], identity, None)?;
        let body = as_json(&json!({"loginName": username, "loginPwd": password}));
        let response = self
            .request_with_identity("POST", &url, Some(&body), identity)
            .await?;
        let data = Self::checked(&response)?;
        let token = data.obj("data").str("appToken");
        require(
            valid_ilanzou_token(&token),
            "小飞机未返回登录凭据，请切换网页登录",
        )?;
        Ok(token)
    }

    async fn session(
        &self,
        credential: &Credential,
        candidate: bool,
        identity: &mut UaIdentity,
    ) -> AppResult<TokenSession> {
        let mut session = self.sessions.open(credential, candidate)?;
        if session.field("uuid").is_empty() {
            let _guard = self.sessions.gate.lock().await;
            self.sessions.checkpoint(&session)?;
            if session.field("uuid").is_empty() {
                let uuid = self.fetch_uuid(identity).await?;
                let mut fields = HashMap::new();
                fields.insert("uuid".to_string(), uuid);
                self.sessions.update(&mut session, fields).await?;
            }
        }
        Ok(session)
    }

    async fn renew(
        &self,
        session: &mut TokenSession,
        rejected: &str,
        identity: &mut UaIdentity,
    ) -> AppResult<()> {
        let _guard = self.sessions.gate.lock().await;
        self.sessions.checkpoint(session)?;
        let access = session.access();
        if access != rejected && !access.is_empty() {
            return Ok(());
        }
        let username = session.field("username");
        let password = session.field("password");
        if username.is_empty() || password.is_empty() {
            return Err(AppError::login_required("小飞机登录已过期，请重新登录"));
        }
        let token = self
            .login(&username, &password, &session.field("uuid"), identity)
            .await?;
        let mut fields = HashMap::new();
        fields.insert("primary".to_string(), token.clone());
        fields.insert("accessToken".to_string(), token);
        self.sessions.update(session, fields).await
    }

    async fn call(
        &self,
        session: &mut TokenSession,
        path: &str,
        body: Option<&Json>,
        extra: &[(&str, String)],
        identity: &mut UaIdentity,
    ) -> AppResult<Json> {
        for attempt in 0..2 {
            self.sessions.checkpoint(session)?;
            let token = session.access();
            let url = self.build_url(
                &format!("/app{path}"),
                &session.field("uuid"),
                &token,
                extra,
                identity,
                None,
            )?;
            let response = self
                .request_with_identity(if body.is_some() { "POST" } else { "GET" }, &url, body, identity)
                .await?;
            self.sessions.checkpoint(session)?;
            match Self::checked(&response) {
                Ok(data) => return Ok(data),
                Err(error) if error.is_login_required() => {
                    if attempt != 0 {
                        return Err(error);
                    }
                    self.renew(session, &token, identity).await?;
                }
                Err(error) => return Err(error),
            }
        }
        Err(AppError::login_required("小飞机登录已过期，请重新登录"))
    }

    async fn account_internal(
        &self,
        session: &mut TokenSession,
        identity: &mut UaIdentity,
    ) -> AppResult<CloudAccount> {
        let data = self
            .call(session, "/user/account/map", None, &[], identity)
            .await?
            .obj("map");
        let user_info = self
            .call(session, "/user/info/map", None, &[], identity)
            .await?
            .obj("map");
        let user = data.str("userId");
        require(
            Regex::new(r"^\d+$").unwrap().is_match(&user)
                && user_info.str("userId") == user,
            "小飞机未返回一致的账号身份，请重新登录",
        )?;
        let mut fields = HashMap::new();
        fields.insert("userId".to_string(), user);
        fields.insert("account".to_string(), data.str("account"));
        self.sessions.update(session, fields).await?;
        Ok(CloudAccount::new(
            if_empty(
                if_empty(
                    user_info.str("userName"),
                    data.str("nickName"),
                ),
                if_empty(
                    if_empty(data.str("nickname"), data.str("account")),
                    "小飞机用户",
                ),
            ),
            data.integer("usedSize") * 1024,
            (data.integer("totalSize")
                + data.integer("vipSize")
                + data.integer("contractSize")
                + data.integer("rewardSize"))
                * 1024,
        ))
    }

    async fn share_page(
        &self,
        session: &BrowseSession,
        parent: &str,
        page: i64,
        identity: &mut UaIdentity,
    ) -> AppResult<Json> {
        let root = parent == "share-root";
        let mut extra: Vec<(&str, String)> = vec![
            ("shareId", session.meta("shareId")),
            ("code", session.meta("code")),
            ("offset", page.to_string()),
            ("limit", "60".to_string()),
        ];
        if root {
            extra.push(("type", "0".to_string()));
        } else {
            extra.push(("folderId", Self::id(parent)?));
        }
        let path = if root {
            "/ws/recommend/list"
        } else {
            "/ws/share/list"
        };
        let url = self.build_url(
            path,
            &session.meta("uuid"),
            "",
            &extra,
            identity,
            None,
        )?;
        let response = self
            .request_with_identity("POST", &url, None, identity)
            .await?;
        let data = Self::checked(&response)?;
        let status = data.integer_or("status", -9);
        if status == 1 || status == 2 {
            return Err(AppError::new("小飞机分享需要正确的提取码，请填写后重试"));
        }
        require(
            data.integer("status") != -1,
            "小飞机分享已失效或暂不可用",
        )?;
        require(
            data.get("list").map(|value| value.is_array()).unwrap_or(false),
            "小飞机分享列表格式异常",
        )?;
        Ok(data)
    }

    fn file(row: &Json, parent: &str) -> AppResult<CloudFile> {
        let kind = row.integer("fileType");
        require(
            kind == 1 || kind == 2,
            "小飞机返回了不支持的文件类型",
        )?;
        let directory = kind == 2;
        let raw = Self::id(&row.str(if directory { "folderId" } else { "fileId" }))?;
        let name = row.str(if directory { "folderName" } else { "fileName" });
        require(!name.trim().is_empty(), "小飞机未返回文件名")?;
        let size = if directory {
            0
        } else {
            (row.str("fileSize").parse::<f64>().unwrap_or(0.0) * 1024.0).round() as i64
        };
        let mut file = new_cloud_file(
            format!("{}:{raw}", if directory { "d" } else { "f" }),
            name,
        )
        .parent(parent.to_string())
        .size(size)
        .modified(if_empty(row.str("updTime"), row.str("addTime")));
        file.is_directory = directory;
        Ok(file)
    }

    async fn share_files(
        &self,
        session: &BrowseSession,
        parent: &str,
        identity: &mut UaIdentity,
    ) -> AppResult<Vec<CloudFile>> {
        if parent != session.root_id {
            self.share_page(session, &session.root_id, 1, identity).await?;
        }
        let mut result: Vec<CloudFile> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for page in 1..=1000i64 {
            let data = self.share_page(session, parent, page, identity).await?;
            let raw_len = data
                .get("list")
                .and_then(|value| value.as_array())
                .map(|items| items.len())
                .unwrap_or(0);
            let top = data.list("list");
            require(top.len() == raw_len, "小飞机分享列表包含无效项目")?;
            let mut rows: Vec<Json> = Vec::new();
            for row in top {
                if row.get("fileList").map(|value| value.is_array()).unwrap_or(false) {
                    rows.extend(row.list("fileList"));
                } else {
                    rows.push(row);
                }
            }
            for row in rows.iter() {
                let file = Self::file(row, parent)?;
                require(
                    seen.insert(file.id.clone()),
                    "小飞机分享分页重复，请重新解析",
                )?;
                result.push(file);
            }
            let pages = data.integer("totalPage");
            require(
                page == 1 || !rows.is_empty(),
                "小飞机分享分页不完整，请重新解析",
            )?;
            if pages > 0 {
                if page >= pages {
                    return Ok(result);
                }
            } else if rows.len() < 60 {
                return Ok(result);
            }
            require(!rows.is_empty(), "小飞机分享分页不完整，请重新解析")?;
        }
        Err(AppError::new("小飞机分享目录过大，请分目录打开"))
    }

    pub async fn authenticate(
        &self,
        credential: &Credential,
    ) -> AppResult<(Credential, CloudAccount)> {
        let mut identity = self.identity_for(None);
        let mut session = self.session(credential, true, &mut identity).await?;
        let account = self.account_internal(&mut session, &mut identity).await?;
        Ok((session.credential, account))
    }

    /// Dart `FeijipanConnector.password`.
    pub async fn password(
        &self,
        username: &str,
        password: &str,
    ) -> AppResult<(Credential, CloudAccount)> {
        let username = username.trim();
        require(
            !username.is_empty() && !password.is_empty(),
            "请输入小飞机账号和密码",
        )?;
        require(
            text_len(username) <= 254 && text_len(password) <= 256,
            "账号或密码过长",
        )?;
        let mut identity = self.identity_for(None);
        let uuid = self.fetch_uuid(&mut identity).await?;
        let token = self
            .login(username, password, &uuid, &mut identity)
            .await?;
        let mut fields = HashMap::new();
        fields.insert("primary".to_string(), token.clone());
        fields.insert("accessToken".to_string(), token);
        fields.insert("uuid".to_string(), uuid);
        fields.insert("username".to_string(), username.to_string());
        fields.insert("password".to_string(), password.to_string());
        fields.insert("authType".to_string(), "passwordToken".to_string());
        let credential = Credential::new(CloudPlatform::Feijipan.label(), fields);
        let mut session = self.session(&credential, true, &mut identity).await?;
        let account = self.account_internal(&mut session, &mut identity).await?;
        Ok((session.credential, account))
    }

    fn ids(files: &[CloudFile]) -> AppResult<Json> {
        let mut folder_ids: Vec<String> = Vec::new();
        let mut file_ids: Vec<String> = Vec::new();
        for file in files {
            let raw = Self::id(&file.id)?;
            require(raw != "0", "不能操作网盘根目录")?;
            if file.is_directory {
                folder_ids.push(raw);
            } else {
                file_ids.push(raw);
            }
        }
        Ok(as_json(&json!({
            "folderIds": folder_ids.join(","),
            "fileIds": file_ids.join(","),
        })))
    }

    async fn download_internal(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
        identity: &mut UaIdentity,
    ) -> AppResult<DownloadSpec> {
        if session.mode == BrowseMode::Share {
            return self
                .share_download(session, file, credential, identity)
                .await;
        }
        personal_guard(session, CloudPlatform::Feijipan)?;
        require(!file.is_directory, "请选择要下载的文件")?;
        let credential = credential
            .ok_or_else(|| AppError::login_required("请先登录小飞机网盘"))?;
        let mut token_session = self.session(credential, false, identity).await?;
        if token_session.field("userId").is_empty() {
            self.account_internal(&mut token_session, identity).await?;
        }
        for attempt in 0..2 {
            self.sessions.checkpoint(&token_session)?;
            let ts = self.sessions.now();
            let token = token_session.access();
            let file_id = Self::id(&file.id)?;
            let user_id = token_session.field("userId");
            let url = self.build_url(
                "/ws/file/redirect",
                &token_session.field("uuid"),
                &token,
                &[
                    ("enable", "1".to_string()),
                    (
                        "downloadId",
                        Self::encrypt(&format!("{file_id}|{user_id}"))?,
                    ),
                    ("auth", Self::encrypt(&format!("{file_id}|{ts}"))?),
                ],
                identity,
                Some(ts),
            )?;
            let response = self
                .request_with_identity("GET", &url, None, identity)
                .await?;
            self.sessions.checkpoint(&token_session)?;
            if response.status == 403 && Self::browser_blocked(&response) {
                return Err(AppError::new("小飞机下载请求被拦截（HTTP 403），请稍后重试"));
            }
            if response.status == 401 || response.status == 403 {
                if attempt == 0 {
                    self.renew(&mut token_session, &token, identity).await?;
                    continue;
                }
                return Err(AppError::login_required("小飞机登录已过期，请重新登录"));
            }
            let mut location = response.header("location");
            if response.successful() && location.is_empty() {
                let data = response.json()?;
                if data.integer("code") == -2 {
                    if attempt == 0 {
                        self.renew(&mut token_session, &token, identity).await?;
                        continue;
                    }
                    return Err(AppError::login_required("小飞机登录已过期，请重新登录"));
                }
                location = if_empty(data.str("url"), data.obj("data").str("url"));
            }
            require(
                response.successful()
                    || matches!(response.status, 301 | 302 | 303 | 307 | 308),
                "小飞机未返回下载地址",
            )?;
            require(!location.is_empty(), "小飞机未返回下载地址，请检查文件权限")?;
            let joined = Url::parse(API)
                .and_then(|base| base.join(&location))
                .map_err(|_| AppError::new("小飞机下载地址无效"))?;
            let location = checked_cloud_url(joined.as_str(), "小飞机下载地址无效")?;
            return Ok(DownloadSpec {
                url: location,
                file_name: file.name.clone(),
                headers: Self::headers_for(identity),
                profile: Some("feijipan".to_string()),
                ..DownloadSpec::default()
            });
        }
        Err(AppError::new("小飞机下载地址获取失败"))
    }

    async fn share_download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
        identity: &mut UaIdentity,
    ) -> AppResult<DownloadSpec> {
        require(!file.is_directory, "请选择要下载的文件")?;
        let parent = if file.parent_id.is_empty() {
            session.root_id.clone()
        } else {
            file.parent_id.clone()
        };
        let files = self.share_files(session, &parent, identity).await?;
        require(
            files.iter().any(|item| item.id == file.id && !item.is_directory),
            "小飞机文件已不在此分享中，请重新解析",
        )?;
        let mut token_session: Option<TokenSession> = None;
        if let Some(credential) = credential {
            let mut current = self.session(credential, false, identity).await?;
            if current.field("userId").is_empty() {
                self.account_internal(&mut current, identity).await?;
            }
            token_session = Some(current);
        }
        for attempt in 0..2 {
            if let Some(current) = token_session.as_ref() {
                self.sessions.checkpoint(current)?;
            }
            let token = token_session
                .as_ref()
                .map(|current| current.access())
                .unwrap_or_default();
            let stamp = self.sessions.now();
            let user_id = token_session
                .as_ref()
                .map(|current| current.field("userId"))
                .unwrap_or_default();
            let file_id = Self::id(&file.id)?;
            let url = self.build_url(
                "/ws/file/download",
                &token_session
                    .as_ref()
                    .map(|current| current.field("uuid"))
                    .unwrap_or_else(|| session.meta("uuid")),
                &token,
                &[
                    ("shareId", session.meta("shareId")),
                    ("code", session.meta("code")),
                    ("enable", "1".to_string()),
                    (
                        "downloadId",
                        Self::encrypt(&format!("{file_id}|{user_id}"))?,
                    ),
                    ("auth", Self::encrypt(&format!("{file_id}|{stamp}"))?),
                ],
                identity,
                Some(stamp),
            )?;
            let response = self
                .request_with_identity("GET", &url, None, identity)
                .await?;
            if let Some(current) = token_session.as_ref() {
                self.sessions.checkpoint(current)?;
            }
            let data = match Self::checked(&response) {
                Ok(data) => data,
                Err(error) if error.is_login_required() => {
                    if token_session.is_none() || attempt != 0 {
                        return Err(error);
                    }
                    if let Some(current) = token_session.as_mut() {
                        self.renew(current, &token, identity).await?;
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            let location = Self::decrypt_download_url(&data.str("downloadUrl"))?;
            return Ok(DownloadSpec {
                url: location,
                file_name: file.name.clone(),
                headers: Self::headers_for(identity),
                profile: Some("feijipan".to_string()),
                ..DownloadSpec::default()
            });
        }
        Err(AppError::login_required("小飞机登录已过期，请重新登录"))
    }

    async fn upload_internal(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
        identity: &mut UaIdentity,
    ) -> AppResult<CloudFile> {
        personal_guard(session, CloudPlatform::Feijipan)?;
        cloud_file_name(&source.name)?;
        require(source.size > 0, "小飞机不支持上传空文件")?;
        let existing = self.list(session, parent, Some(credential)).await?;
        require(
            !existing.iter().any(|file| file.name == source.name),
            "目录中已有同名文件，请重命名后上传",
        )?;
        let mut token_session = self.session(credential, false, identity).await?;
        if token_session.field("account").is_empty() {
            self.account_internal(&mut token_session, identity).await?;
        }
        let account = token_session.field("account");
        require(
            Regex::new(r"^[A-Za-z0-9_-]+$").unwrap().is_match(&account),
            "小飞机上传账号标识无效",
        )?;
        let now_ms = self.sessions.now();
        let dt = chrono::TimeZone::timestamp_millis_opt(&chrono::Local, now_ms)
            .single()
            .unwrap_or_else(chrono::Local::now);
        let last_char = account.chars().last().unwrap_or('0');
        let path = format!(
            "storage/files/{}/{}/{:02}/{}/{}/{}{}.gz",
            dt.year(),
            dt.month(),
            dt.day(),
            last_char,
            account,
            now_ms,
            uuid::Uuid::new_v4().simple()
        );
        let digest = upload_hash_md5(source, 0, source.size).await?;
        let kib = std::cmp::max(1, (source.size as f64 / 1024.0).round() as i64);
        let body = as_json(&json!({
            "fileName": source.name,
            "fileType": 1,
            "userId": token_session.field("userId"),
            "md5": digest,
            "pathKey": path,
            "fileSize": kib,
            "folderId": Self::id(parent)?,
            "fileId": "",
        }));
        let pre = self
            .call(&mut token_session, "/vod/getUpToken", Some(&body), &[], identity)
            .await?;
        if pre.str("upToken") == "-1" {
            let fid = pre.obj("map").str("fileId");
            require(!fid.is_empty(), "小飞机未确认秒传文件")?;
            report_progress(&on_progress, UploadPhase::Finishing, source.size, source.size);
            return confirm_upload(
                &self.http,
                || self.list(session, parent, Some(credential)),
                &format!("f:{fid}"),
                &source.name,
                source.size,
                false,
            )
            .await;
        }
        let credentials = pre.obj("upToken");
        require(
            !credentials.str("accessKeyId").is_empty()
                && !credentials.str("secretAccessKey").is_empty()
                && !credentials.str("sessionToken").is_empty(),
            "小飞机未返回完整上传授权",
        )?;
        let mut callback_body = body.clone();
        callback_body.insert("fileSize".to_string(), json!(kib * 1024));
        let callback_json = serde_json::to_string(&json!({
            "callbackMode": "HTTP_ASYNC",
            "callbackBody": serde_json::to_string(&Value::Object(callback_body)).unwrap_or_default(),
        }))
        .unwrap_or_default();
        let callback = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            callback_json.as_bytes(),
        );
        self.vod_upload(
            source,
            &on_progress,
            &credentials,
            &path,
            &callback,
            now_ms,
        )
        .await?;
        report_progress(&on_progress, UploadPhase::Finishing, source.size, source.size);
        for _ in 0..60 {
            self.sessions.checkpoint(&token_session)?;
            let url = self.build_url(
                "/ws/vod/results",
                &token_session.field("uuid"),
                &token_session.access(),
                &[("token", path.clone())],
                identity,
                None,
            )?;
            let response = self
                .request_with_identity("GET", &url, None, identity)
                .await?;
            let result = Self::checked(&response)?.obj("map");
            if result.integer("status") == 1 {
                let fid = result.str("fileId");
                require(!fid.is_empty(), "小飞机上传结果缺少文件标识")?;
                return confirm_upload(
                    &self.http,
                    || self.list(session, parent, Some(credential)),
                    &format!("f:{fid}"),
                    &source.name,
                    source.size,
                    false,
                )
                .await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Err(AppError::new("小飞机正在处理上传，请稍后刷新目录确认"))
    }

    async fn vod_upload(
        &self,
        source: &UploadFile,
        on_progress: &Option<UploadProgressCallback>,
        credentials: &Json,
        object: &str,
        callback: &str,
        now_ms: i64,
    ) -> AppResult<()> {
        const HOST: &str = "1500033322.vodpro-upload.com";
        let uri = Url::parse(&format!("https://{HOST}/9b5hmmeuqkg00qf/{object}"))
            .map_err(|_| AppError::new("小飞机上传服务返回异常"))?;
        let ctx = VodContext {
            http: &self.http,
            source,
            on_progress,
            uri,
            host: HOST,
            access_key: credentials.str("accessKeyId"),
            secret: credentials.str("secretAccessKey"),
            session_token: credentials.str("sessionToken"),
            callback: callback.to_string(),
            now_ms,
            expiration: credentials.str("expiration"),
        };
        let size = std::cmp::max(4 * 1024 * 1024, (source.size as f64 / 9000.0).ceil() as i64);
        if source.size <= size {
            vod_request(&ctx, "PUT", &[], Some(0), Some(source.size), "", true).await?;
            return Ok(());
        }
        let initiated = vod_request(
            &ctx,
            "POST",
            &[("uploads".to_string(), String::new())],
            None,
            None,
            "",
            true,
        )
        .await?;
        let upload_id = xml_value(&initiated.body, "UploadId");
        require(!upload_id.is_empty(), "小飞机未创建分段上传")?;
        let mut completed = false;
        let outcome: AppResult<()> = async {
            let mut etags: Vec<String> = Vec::new();
            let mut start = 0i64;
            while start < source.size {
                let end = std::cmp::min(source.size, start + size);
                let params = vec![
                    ("partNumber".to_string(), (etags.len() + 1).to_string()),
                    ("uploadId".to_string(), upload_id.clone()),
                ];
                let mut response: Option<HttpResult> = None;
                let mut last_error: Option<AppError> = None;
                for attempt in 0..3 {
                    match vod_request(&ctx, "PUT", &params, Some(start), Some(end), "", false)
                        .await
                    {
                        Ok(result) => {
                            response = Some(result);
                            break;
                        }
                        Err(error) => {
                            if attempt < 2
                                && (error.retryable
                                    || matches!(
                                        error.kind,
                                        wenxi_core::ErrorKind::HttpConnection
                                            | wenxi_core::ErrorKind::HttpTimeout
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
                let response = match response {
                    Some(response) => response,
                    None => {
                        return Err(last_error
                            .unwrap_or_else(|| AppError::new("小飞机上传服务返回异常")))
                    }
                };
                let etag = response.header("etag");
                require(!etag.is_empty(), "小飞机未确认上传分段")?;
                etags.push(etag);
                start += size;
            }
            report_progress(on_progress, UploadPhase::Finishing, source.size, source.size);
            vod_request(
                &ctx,
                "POST",
                &[("uploadId".to_string(), upload_id.clone())],
                None,
                None,
                &complete_xml(&etags),
                false,
            )
            .await?;
            completed = true;
            Ok(())
        }
        .await;
        if !completed {
            let _ = vod_request(
                &ctx,
                "DELETE",
                &[("uploadId".to_string(), upload_id)],
                None,
                None,
                "",
                false,
            )
            .await;
        }
        outcome
    }
}

struct VodContext<'a> {
    http: &'a JsonHttp,
    source: &'a UploadFile,
    on_progress: &'a Option<UploadProgressCallback>,
    uri: Url,
    host: &'a str,
    access_key: String,
    secret: String,
    session_token: String,
    callback: String,
    now_ms: i64,
    expiration: String,
}

fn cos_escape(value: &str) -> String {
    encode_uri_component(value)
        .replace('!', "%21")
        .replace('\'', "%27")
        .replace('(', "%28")
        .replace(')', "%29")
        .replace('*', "%2A")
}

#[allow(clippy::too_many_arguments)]
async fn vod_request(
    ctx: &VodContext<'_>,
    method: &str,
    params: &[(String, String)],
    start: Option<i64>,
    end: Option<i64>,
    body: &str,
    meta: bool,
) -> AppResult<HttpResult> {
    let seconds = ctx.now_ms / 1000 - 1;
    let key_time = format!("{};{}", ctx.now_ms / 1000 - 1, ctx.now_ms / 1000 + 600);
    if !ctx.expiration.is_empty() {
        let timestamp = chrono::DateTime::parse_from_rfc3339(&ctx.expiration)
            .ok()
            .map(|expiration| expiration.timestamp())
            .or_else(|| {
                chrono::NaiveDateTime::parse_from_str(&ctx.expiration, "%Y-%m-%dT%H:%M:%S%.f")
                    .ok()
                    .map(|naive| naive.and_utc().timestamp())
            });
        if let Some(timestamp) = timestamp {
            require(timestamp > seconds + 10, "小飞机上传授权已过期，请重试")?;
        }
    }
    let mut headers: HashMap<String, String> = HashMap::new();
    headers.insert("host".to_string(), ctx.host.to_string());
    headers.insert(
        "x-cos-security-token".to_string(),
        ctx.session_token.clone(),
    );
    if meta {
        headers.insert("x-amz-meta-callback".to_string(), ctx.callback.clone());
    }
    let mut names: Vec<String> = headers.keys().cloned().collect();
    names.sort();
    let mut keys: Vec<String> = params.iter().map(|(key, _)| key.clone()).collect();
    keys.sort();
    let param_map: HashMap<String, String> = params.iter().cloned().collect();
    let canonical = format!(
        "{}\n{}\n{}\n{}\n",
        method.to_lowercase(),
        ctx.uri.path(),
        keys.iter()
            .map(|key| format!(
                "{}={}",
                cos_escape(&key.to_lowercase()),
                cos_escape(param_map.get(key).map(String::as_str).unwrap_or(""))
            ))
            .collect::<Vec<_>>()
            .join("&"),
        names
            .iter()
            .map(|key| format!(
                "{}={}",
                cos_escape(key),
                cos_escape(headers.get(key).map(String::as_str).unwrap_or(""))
            ))
            .collect::<Vec<_>>()
            .join("&")
    );
    let signing = hex::encode(hmac_sha1(ctx.secret.as_bytes(), key_time.as_bytes()));
    let text = format!("sha1\n{key_time}\n{}\n", sha1_hex(canonical.as_bytes()));
    let signature = hex::encode(hmac_sha1(signing.as_bytes(), text.as_bytes()));
    let authorization = format!(
        "q-sign-algorithm=sha1&q-ak={}&q-sign-time={}&q-key-time={}&q-header-list={}&q-url-param-list={}&q-signature={}",
        ctx.access_key,
        key_time,
        key_time,
        names.join(";"),
        keys.iter().map(|key| key.to_lowercase()).collect::<Vec<_>>().join(";"),
        signature
    );
    headers.insert("Authorization".to_string(), authorization);
    let url = if params.is_empty() {
        ctx.uri.to_string()
    } else {
        format!("{}?{}", ctx.uri, dart_form_pairs(params))
    };
    let has_upload_id = params.iter().any(|(key, _)| key == "uploadId");
    let result = match start {
        None => {
            ctx.http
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
        Some(start) => {
            send_upload(
                ctx.http,
                &url,
                method,
                ctx.source,
                start,
                end.unwrap_or(ctx.source.size),
                &headers,
                None,
                "file",
                Some(&ctx.source.mime_type),
                !has_upload_id,
                !has_upload_id,
                ctx.on_progress,
            )
            .await?
        }
    };
    require(
        result.successful() && !xml_error(&result.body),
        format!("小飞机上传服务返回异常（HTTP {}）", result.status),
    )?;
    Ok(result)
}

#[async_trait]
impl CloudConnector for FeijipanConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Feijipan
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let mut identity = self.identity_for(None);
        let mut session = self.session(credential, false, &mut identity).await?;
        self.account_internal(&mut session, &mut identity).await
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        let share = LinkParser::share_id(CloudPlatform::Feijipan, &link.url)
            .ok_or_else(|| AppError::new("无法识别小飞机分享链接"))?;
        let mut identity = self.identity_for(None);
        let uuid = self.fetch_uuid(&mut identity).await?;
        let mut session = BrowseSession::new(
            CloudPlatform::Feijipan,
            BrowseMode::Share,
            "小飞机分享",
            "share-root",
        )
        .with_link(link.clone());
        session
            .metadata
            .insert("shareId".to_string(), share);
        session.metadata.insert("uuid".to_string(), uuid);
        session.metadata.insert(
            "code".to_string(),
            link.passcode.clone().unwrap_or_default(),
        );
        self.share_page(&session, &session.root_id, 1, &mut identity)
            .await?;
        self.store_identity(&session, identity);
        Ok(session)
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        let mut identity = self.identity_for(None);
        self.session(credential, false, &mut identity).await?;
        let session = BrowseSession::new(
            CloudPlatform::Feijipan,
            BrowseMode::Personal,
            "我的小飞机网盘",
            "0",
        );
        self.store_identity(&session, identity);
        Ok(session)
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        if session.mode == BrowseMode::Share {
            let mut identity = self.identity_for(Some(session));
            let result = self.share_files(session, parent_id, &mut identity).await;
            self.store_identity(session, identity);
            return result;
        }
        personal_guard(session, CloudPlatform::Feijipan)?;
        let credential = credential
            .ok_or_else(|| AppError::login_required("请先登录小飞机网盘"))?;
        let mut identity = self.identity_for(Some(session));
        let mut token_session = self.session(credential, false, &mut identity).await?;
        let mut result: Vec<CloudFile> = Vec::new();
        let mut ids: HashSet<String> = HashSet::new();
        for page in 1..=1000i64 {
            let data = self
                .call(
                    &mut token_session,
                    "/record/file/list",
                    None,
                    &[
                        ("offset", page.to_string()),
                        ("limit", "60".to_string()),
                        ("folderId", Self::id(parent_id)?),
                        ("type", "0".to_string()),
                    ],
                    &mut identity,
                )
                .await?;
            let raw_len = data
                .get("list")
                .and_then(|value| value.as_array())
                .map(|items| items.len())
                .unwrap_or(0);
            require(
                data.get("list").map(|v| v.is_array()).unwrap_or(false),
                "小飞机文件列表格式无效",
            )?;
            let entries = data.list("list");
            require(entries.len() == raw_len, "小飞机文件列表包含无效项目")?;
            let mut added = 0;
            for entry in entries.iter() {
                let file = Self::file(entry, parent_id)?;
                if ids.insert(file.id.clone()) {
                    added += 1;
                    result.push(file);
                }
            }
            let pages = data.integer("totalPage");
            require(
                page == 1 || added > 0,
                "小飞机分页重复或不完整，请重新打开目录",
            )?;
            if pages > 0 {
                if page >= pages {
                    self.store_identity(session, identity);
                    return Ok(result);
                }
            } else if entries.len() < 60 {
                self.store_identity(session, identity);
                return Ok(result);
            }
            require(added > 0, "小飞机分页重复或不完整，请重新打开目录")?;
        }
        Err(AppError::new("小飞机目录项目过多，请分目录打开"))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        let mut identity = self.identity_for(Some(session));
        let result = self
            .download_internal(session, file, credential, &mut identity)
            .await;
        self.store_identity(session, identity);
        result
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        personal_guard(session, CloudPlatform::Feijipan)?;
        require(
            !files.is_empty() && files.len() <= 5,
            "小飞机一次最多分享 5 个文件或文件夹",
        )?;
        let code = options.passcode.clone().unwrap_or_default().trim().to_string();
        require(
            code.is_empty() || Regex::new(r"^[A-Za-z0-9]{4}$").unwrap().is_match(&code),
            "小飞机提取码应为 4 位字母或数字",
        )?;
        let days = options.expiry_days.unwrap_or(0);
        require((0..=365).contains(&days), "小飞机分享有效期无效")?;
        let mut identity = self.identity_for(None);
        let mut token_session = self.session(credential, false, &mut identity).await?;
        let mut body = Self::ids(files)?;
        body.insert("code".to_string(), json!(code));
        body.insert("term".to_string(), json!(days));
        body.insert("amt".to_string(), json!(""));
        body.insert("freeDownload".to_string(), json!(1));
        body.insert("showRecommend".to_string(), json!(0));
        body.insert("showUpTime".to_string(), json!(1));
        body.insert("showDownloads".to_string(), json!(0));
        body.insert("showComments".to_string(), json!(0));
        body.insert("showStars".to_string(), json!(0));
        body.insert("showLikes".to_string(), json!(0));
        let data = self
            .call(
                &mut token_session,
                "/share/url",
                Some(&body),
                &[],
                &mut identity,
            )
            .await?;
        let url = data.str("shareUrl");
        require(
            LinkParser::share_id(CloudPlatform::Feijipan, &url).is_some(),
            "小飞机未返回有效分享地址",
        )?;
        Ok(ShareCreation::new(url, code, options.title.clone()))
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(session.mode == BrowseMode::Share, "请先打开小飞机分享")?;
        if files.is_empty() {
            return Ok(());
        }
        let mut identity = self.identity_for(None);
        let mut token_session = self.session(credential, false, &mut identity).await?;
        let mut file_ids: Vec<String> = Vec::new();
        let mut folder_ids: Vec<String> = Vec::new();
        for file in files {
            if file.is_directory {
                folder_ids.push(Self::id(&file.id)?);
            } else {
                file_ids.push(Self::id(&file.id)?);
            }
        }
        let body = as_json(&json!({
            "shareId": session.meta("shareId"),
            "code": session.meta("code"),
            "folderId": Self::id(target)?,
            "targetFileId": file_ids.join(","),
            "targetFolderId": folder_ids.join(","),
        }));
        self.call(
            &mut token_session,
            "/file/transfer",
            Some(&body),
            &[],
            &mut identity,
        )
        .await?;
        Ok(())
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        let _guard = self.mutations.lock().await;
        let mut identity = self.identity_for(Some(session));
        let result = self
            .upload_internal(
                session,
                parent,
                source,
                credential,
                on_progress,
                &mut identity,
            )
            .await;
        self.store_identity(session, identity);
        result
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        personal_guard(session, CloudPlatform::Feijipan)?;
        cloud_file_name(name)?;
        let mut identity = self.identity_for(None);
        let mut token_session = self.session(credential, false, &mut identity).await?;
        let data = self
            .call(
                &mut token_session,
                "/file/folder/save",
                Some(&as_json(&json!({
                    "folderDesc": "",
                    "folderId": Self::id(parent)?,
                    "folderName": name,
                }))),
                &[],
                &mut identity,
            )
            .await?;
        let entries = data.list("list");
        require(entries.len() == 1, "小飞机未返回新文件夹信息，请刷新确认")?;
        Ok(new_cloud_file(
            format!("d:{}", Self::id(&entries[0].str("id"))?),
            name,
        )
        .directory(true)
        .parent(parent.to_string()))
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        personal_guard(session, CloudPlatform::Feijipan)?;
        cloud_file_name(name)?;
        require(Self::id(&file.id)? != "0", "不能重命名网盘根目录")?;
        let kind = if file.is_directory { "folder" } else { "file" };
        let mut body = Json::new();
        body.insert(format!("{kind}Desc"), json!(""));
        body.insert(format!("{kind}Id"), json!(Self::id(&file.id)?));
        body.insert(format!("{kind}Name"), json!(name));
        let mut identity = self.identity_for(None);
        let mut token_session = self.session(credential, false, &mut identity).await?;
        self.call(
            &mut token_session,
            if file.is_directory {
                "/file/folder/edit"
            } else {
                "/file/edit"
            },
            Some(&body),
            &[],
            &mut identity,
        )
        .await?;
        Ok(())
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        personal_guard(session, CloudPlatform::Feijipan)?;
        if files.is_empty() {
            return Ok(());
        }
        let target_id = Self::id(target)?;
        require(
            !files
                .iter()
                .any(|file| file.is_directory && Self::id(&file.id).ok() == Some(target_id.clone())),
            "不能移动到文件夹自身",
        )?;
        let mut body = Self::ids(files)?;
        body.insert("targetId".to_string(), json!(target_id));
        let mut identity = self.identity_for(None);
        let mut token_session = self.session(credential, false, &mut identity).await?;
        self.call(
            &mut token_session,
            "/file/folder/move",
            Some(&body),
            &[],
            &mut identity,
        )
        .await?;
        Ok(())
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        personal_guard(session, CloudPlatform::Feijipan)?;
        if files.is_empty() {
            return Ok(());
        }
        let mut body = Self::ids(files)?;
        body.insert("status".to_string(), json!(0));
        let mut identity = self.identity_for(None);
        let mut token_session = self.session(credential, false, &mut identity).await?;
        self.call(
            &mut token_session,
            "/file/delete",
            Some(&body),
            &[],
            &mut identity,
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_timestamp_like_dart() {
        assert_eq!(
            FeijipanConnector::encrypt("1700000000000").unwrap(),
            "fff653ea6768a22eab8cea3d83a8693c"
        );
        assert_eq!(
            FeijipanConnector::encrypt("1|12345").unwrap(),
            "576c699aed3e26bc69f7d1284a10b420"
        );
    }

    #[test]
    fn decrypts_download_url_round_trip() {
        let url = "https://example.com/download/file.bin?token=abc";
        let encrypted = aes128_ecb_encrypt(CRED_KEY, url.as_bytes()).unwrap();
        let hexed = hex::encode(encrypted);
        assert_eq!(
            FeijipanConnector::decrypt_download_url(&hexed).unwrap(),
            url
        );
        assert!(FeijipanConnector::decrypt_download_url("zz").is_err());
        assert!(FeijipanConnector::decrypt_download_url(&"00".repeat(32)).is_err());
    }

    #[test]
    fn validates_ids_and_cos_escape() {
        assert_eq!(FeijipanConnector::id("d:42").unwrap(), "42");
        assert!(FeijipanConnector::id("f:x").is_err());
        assert_eq!(cos_escape("a b!'()*"), "a%20b%21%27%28%29%2A");
    }
}
