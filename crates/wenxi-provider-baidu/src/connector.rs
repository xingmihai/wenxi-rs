//! Port of `lib/data/providers/baidu.dart` (`BaiduConnector`).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use rand::RngCore;
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::file_types::{file_kind, FileKind};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{
    new_id, now_millis, BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile,
    CloudPlatform, Credential, DownloadCleanup, DownloadSpec, ParsedLink,
    ShareCreation, ShareOptions,
};
use wenxi_core::rapid_transfer::content_md5;
use wenxi_core::CredentialStore;
use wenxi_core::uploads::{
    UploadFile, UploadPhase, UploadProgress, UploadProgressCallback,
};
use wenxi_http::{HttpResult, JsonHttp};

use crate::app_client::{BaiduAppClient, BAIDU_FALLBACK_USER_AGENT};
use crate::auth::{
    app_id as credential_app_id, app_token, cookie as credential_cookie, share_cookie,
    share_key,
};
use crate::download_resolver::BaiduDownloadResolver;
use crate::http_helpers::{form_from_json, query_from_json};
use crate::playback::BaiduPlaybackClient;
use crate::public_parser::BaiduPublicParser;
use crate::public_password::BaiduPublicPasswords;
use crate::resolved_link::{BaiduLinkLookup, BaiduResolvedLink};
use crate::route::BaiduShareRoute;
use crate::transfer_md5::probe_transfer_md5;
use crate::upload_io::{parse_block_indexes, BaiduUploadIo};

pub const DEFAULT_APP_ID: &str = "250528";
pub const WEB_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
pub const NETDISK_UA: &str = BAIDU_FALLBACK_USER_AGENT;

/// `Future<void> Function(DownloadCleanup)?` (caller-supplied cleanup staging).
pub type StageCleanupFuture = Pin<Box<dyn Future<Output = AppResult<()>> + Send>>;
pub type StageCleanup =
    Arc<dyn Fn(DownloadCleanup) -> StageCleanupFuture + Send + Sync>;

/// Optional collaborators accepted by the Dart connector constructor.
#[derive(Default)]
pub struct BaiduConnectorOptions {
    pub store: Option<Arc<dyn CredentialStore>>,
    pub stage_cleanup: Option<StageCleanup>,
    pub link_lookup: Option<Arc<dyn BaiduLinkLookup>>,
    pub public_parser: Option<Arc<BaiduPublicParser>>,
    pub public_passwords: Option<Arc<BaiduPublicPasswords>>,
    pub playback_client: Option<Arc<BaiduPlaybackClient>>,
    pub client: Option<Arc<BaiduAppClient>>,
}

pub struct BaiduConnector {
    http: JsonHttp,
    client: Arc<BaiduAppClient>,
    store: Option<Arc<dyn CredentialStore>>,
    stage_cleanup: Option<StageCleanup>,
    link_lookup: Option<Arc<dyn BaiduLinkLookup>>,
    download_resolver: BaiduDownloadResolver,
    public_parser: Arc<BaiduPublicParser>,
    playback_client: Arc<BaiduPlaybackClient>,
}

/// Dart `LoginResult(c, profile)` returned by `BaiduConnector.authenticate`.
#[derive(Debug, Clone)]
pub struct BaiduLoginResult {
    pub credential: Credential,
    pub account: CloudAccount,
}

impl BaiduConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self::with_options(http, BaiduConnectorOptions::default())
    }

    pub fn with_options(http: JsonHttp, options: BaiduConnectorOptions) -> Self {
        let BaiduConnectorOptions {
            store,
            stage_cleanup,
            link_lookup,
            public_parser,
            public_passwords,
            playback_client,
            client,
        } = options;
        let client = client.unwrap_or_else(|| Arc::new(BaiduAppClient::new(store.clone())));
        let passwords = public_passwords.unwrap_or_else(|| {
            Arc::new(BaiduPublicPasswords::new(http.clone(), store.clone()))
        });
        let public_parser = public_parser
            .unwrap_or_else(|| Arc::new(BaiduPublicParser::new(http.clone(), passwords)));
        let download_resolver = BaiduDownloadResolver::new(http.clone());
        let playback_client = playback_client
            .unwrap_or_else(|| Arc::new(BaiduPlaybackClient::new(http.clone())));
        Self {
            http,
            client,
            store,
            stage_cleanup,
            link_lookup,
            download_resolver,
            public_parser,
            playback_client,
        }
    }

    pub fn app_client(&self) -> Arc<BaiduAppClient> {
        self.client.clone()
    }

    pub fn public_parser(&self) -> Arc<BaiduPublicParser> {
        self.public_parser.clone()
    }

    pub fn public_passwords(&self) -> Arc<BaiduPublicPasswords> {
        self.public_parser.passwords()
    }

    /// Set the manual parser-site password used by `mf_dg22` (UI action).
    pub fn set_parser_password(&self, password: Option<String>) {
        self.public_parser.set_static_password(password);
    }

    pub fn store(&self) -> Option<Arc<dyn CredentialStore>> {
        self.store.clone()
    }

    fn web_headers(&self, cookie: &str) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("Cookie".to_string(), cookie.to_string());
        headers.insert("User-Agent".to_string(), WEB_UA.to_string());
        headers
    }

    fn disk_headers(&self, cookie: &str) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("Cookie".to_string(), cookie.to_string());
        headers.insert("User-Agent".to_string(), self.client.user_agent());
        headers
    }

    pub fn app_id(&self, credential: &Credential) -> AppResult<String> {
        credential_app_id(credential)
    }

    pub fn cookie(&self, credential: &Credential) -> AppResult<String> {
        credential_cookie(credential)
    }

    async fn app_params(&self, ck: &str, id: &str) -> AppResult<Json> {
        self.client.prepare().await?;
        let token = app_token(ck);
        let mut params = Json::new();
        params.insert("app_id".into(), json!(id));
        params.insert("clienttype".into(), json!(1));
        params.insert("version".into(), json!(self.client.version()));
        // Keep the channel present but empty: the Android distribution channel
        // rejects browser-created sessions on the current list endpoint (errno 2).
        params.insert("channel".into(), json!(""));
        if !token.is_empty() {
            params.insert("bdstoken".into(), json!(token));
        }
        for (key, value) in self.client.parameters() {
            params.insert(key, value);
        }
        Ok(params)
    }

    /// Port of `check()`: errno + message mapping shared by every endpoint.
    pub fn check_response(
        result: &HttpResult,
        allow_existing: bool,
        allow_missing_code: bool,
        missing_share_key: bool,
    ) -> AppResult<Json> {
        if result.status == 401 {
            return Err(AppError::login_required(
                "百度登录已失效，请重新网页登录",
            ));
        }
        let j = result.json()?;
        let raw_code = j
            .get("errno")
            .filter(|value| !value.is_null())
            .or_else(|| j.get("error_code").filter(|value| !value.is_null()));
        let errno: i64 = match raw_code {
            Some(value) => {
                let parsed = match value {
                    Value::Number(number) => number.as_i64(),
                    Value::String(text) => text.parse::<i64>().ok(),
                    _ => None,
                };
                parsed.unwrap_or(-1)
            }
            None => {
                if allow_missing_code && result.successful() {
                    0
                } else {
                    -1
                }
            }
        };
        if errno == -6 {
            return Err(AppError::login_required(
                "百度登录已失效，请重新网页登录",
            ));
        }
        if result.successful() && (errno == -9 || errno == 31066) {
            return Err(AppError::new("百度文件或分享已失效"));
        }
        if errno == 8888 {
            return Err(AppError::new(
                "百度文件接口返回异常（8888），请稍后重试或重新网页登录",
            ));
        }
        if missing_share_key && (errno == 2 || errno == -12) {
            return Err(AppError::new("该百度分享需要提取码，请补充后重新解析"));
        }
        let mut message = j.str("err_msg");
        if message.is_empty() {
            message = j.str("show_msg");
        }
        if message.is_empty() {
            message = j.str("errmsg");
        }
        if message.is_empty() {
            message = j.str("error_msg");
        }
        if message.is_empty() {
            message = match errno {
                -12 => "百度提取码错误，请重新输入".to_string(),
                -9 | 31066 => "百度文件或分享已失效".to_string(),
                403 => "百度分享已失效或无权访问".to_string(),
                other => format!("百度请求失败（errno={other}）"),
            };
        }
        require(
            result.successful()
                && (errno == 0 || (allow_existing && (errno == -8 || errno == 12))),
            message,
        )?;
        // A successful batch envelope can still contain failed file operations.
        for item in j.list("info") {
            if item.contains_key("errno") {
                let item_errno = item.integer_or("errno", -1);
                if item_errno != 0 {
                    let message = item.str("errmsg");
                    return Err(AppError::new(if message.is_empty() {
                        "百度部分文件操作失败，请刷新列表后重试".to_string()
                    } else {
                        message
                    }));
                }
            }
        }
        Ok(j)
    }

    async fn profile(&self, credential: &Credential) -> AppResult<Json> {
        let ck = self.cookie(credential)?;
        let id = self.app_id(credential)?;
        let mut query = self.app_params(&ck, &id).await?;
        query.insert("method".into(), json!("uinfo"));
        let result = self
            .http
            .get(
                &query_from_json("https://pan.baidu.com/rest/2.0/xpan/nas", &query),
                &self.disk_headers(&ck),
            )
            .await?;
        Self::check_response(&result, false, false, false)
    }

    async fn owns_share(
        &self,
        session: &BrowseSession,
        credential: &Credential,
    ) -> AppResult<bool> {
        let owner = session.meta("uk");
        if owner.is_empty() {
            return Ok(false);
        }
        match self.profile(credential).await {
            Ok(profile) => Ok(profile.str("uk") == owner),
            Err(error) if error.is_login_required() => Err(error),
            Err(_) => Ok(false),
        }
    }

    async fn share_list(
        &self,
        id: &str,
        sekey: &str,
        directory: &str,
        ck: &str,
        page: i64,
    ) -> AppResult<Json> {
        let mut query = Json::new();
        query.insert("method".into(), json!("list"));
        query.insert("shorturl".into(), json!(id));
        query.insert("page".into(), json!(page));
        query.insert("num".into(), json!(100));
        query.insert(
            "root".into(),
            json!(if directory.is_empty() || directory == "/" {
                1
            } else {
                0
            }),
        );
        query.insert(
            "dir".into(),
            json!(if directory.is_empty() { "/" } else { directory }),
        );
        if !sekey.is_empty() {
            query.insert("sekey".into(), json!(share_key(sekey)?));
        }
        let share_ck = share_cookie(ck, sekey)?;
        let mut headers = self.web_headers(&share_ck);
        headers.insert("Referer".to_string(), format!("https://pan.baidu.com/s/1{id}"));
        let result = self
            .http
            .get(
                &query_from_json("https://pan.baidu.com/rest/2.0/xpan/share", &query),
                &headers,
            )
            .await?;
        Self::check_response(&result, false, false, sekey.is_empty())
    }

    /// Authenticate a saved cookie and fetch its profile/quota.
    pub async fn authenticate(&self, credential: &Credential) -> AppResult<BaiduLoginResult> {
        let session = <Self as CloudConnector>::open_personal(self, credential).await?;
        // A quota response does not prove that the saved web session can read files.
        self.compatible_list(&session, &session.root_id, Some(credential), true)
            .await?;
        let account = match <Self as CloudConnector>::account(self, credential).await {
            Ok(account) => account,
            Err(_) => {
                let nickname = {
                    let value = credential.field("nickname");
                    if value.is_empty() {
                        "百度用户".to_string()
                    } else {
                        value
                    }
                };
                CloudAccount::new(nickname, 0, 0)
            }
        };
        Ok(BaiduLoginResult {
            credential: credential.clone(),
            account,
        })
    }

    pub async fn open_public_share(
        &self,
        link: &ParsedLink,
        parser_password_grant: Option<&str>,
    ) -> AppResult<BrowseSession> {
        self.public_parser
            .open_share(link, None, parser_password_grant)
            .await
    }

    pub async fn open_share_route(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
        route: BaiduShareRoute,
        parser_site_id: Option<&str>,
        parser_password_grant: Option<&str>,
    ) -> AppResult<BrowseSession> {
        if route == BaiduShareRoute::PublicParser {
            return self
                .public_parser
                .open_share(link, parser_site_id, parser_password_grant)
                .await;
        }
        let id = link.share_id.clone().unwrap_or_default();
        require(!id.is_empty(), "百度分享链接缺少短链接 ID")?;
        let ck = credential
            .map(|credential| credential.primary())
            .unwrap_or_default();
        let mut sekey = String::new();
        if link
            .passcode
            .as_deref()
            .map(|passcode| !passcode.is_empty())
            .unwrap_or(false)
        {
            let body = as_json(&json!({
                "pwd": link.passcode.clone().unwrap_or_default(),
                "vcode_str": "",
                "vcode": "",
            }));
            let mut headers = self.web_headers(&ck);
            headers.insert("Referer".to_string(), format!("https://pan.baidu.com/s/1{id}"));
            let result = self
                .http
                .post_form(
                    &query_from_json(
                        "https://pan.baidu.com/share/verify",
                        &as_json(&json!({"surl": id})),
                    ),
                    &form_from_json(&body),
                    &headers,
                )
                .await?;
            let verified = Self::check_response(&result, false, false, false)?;
            sekey = verified.str("randsk");
            require(!sekey.is_empty(), "百度没有返回分享凭证")?;
        }
        let result = self.share_list(&id, &sekey, "/", &ck, 1).await?;
        let title = {
            let value = result.str("title");
            if value.is_empty() {
                "百度分享".to_string()
            } else {
                value
            }
        };
        let mut session = BrowseSession::new(CloudPlatform::Baidu, BrowseMode::Share, title, "/");
        session.metadata.insert(
            BaiduShareRoute::METADATA_KEY.to_string(),
            BaiduShareRoute::Account.key().to_string(),
        );
        session.metadata.insert("shortId".to_string(), id);
        session.metadata.insert("sekey".to_string(), sekey);
        session
            .metadata
            .insert("shareId".to_string(), result.str("share_id"));
        session.metadata.insert("uk".to_string(), result.str("uk"));
        session.metadata.insert("cookie".to_string(), ck);
        session.source_link = Some(link.clone());
        Ok(session)
    }

    pub async fn ensure_public_password(&self, session: &BrowseSession) -> AppResult<()> {
        self.public_parser.ensure_password(session).await
    }

    async fn compatible_list(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: Option<&Credential>,
        first_page_only: bool,
    ) -> AppResult<Vec<CloudFile>> {
        match self
            .list_inner(session, parent, credential, false, first_page_only)
            .await
        {
            Ok(files) => Ok(files),
            Err(error)
                if error.kind == ErrorKind::AccountLoginRequired
                    && session.mode == BrowseMode::Personal
                    && credential.is_some() =>
            {
                self.cookie(credential.unwrap())?;
                // Retry from page one with the same account; mixing App offsets
                // with Web pages can omit files.
                self.list_inner(session, parent, credential, true, first_page_only)
                    .await
            }
            Err(error) => Err(error),
        }
    }

    async fn list_inner(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: Option<&Credential>,
        web: bool,
        first_page_only: bool,
    ) -> AppResult<Vec<CloudFile>> {
        let share = session.mode == BrowseMode::Share;
        if !share && credential.is_none() {
            return Err(AppError::login_required("请先登录百度网盘"));
        }
        let ck = if share {
            let primary = credential
                .map(|credential| credential.primary())
                .unwrap_or_default();
            if primary.is_empty() {
                session.meta("cookie")
            } else {
                primary
            }
        } else {
            self.cookie(credential.unwrap())?
        };
        let mut files: Vec<CloudFile> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for page in 1..=100i64 {
            let j = if share {
                self.share_list(
                    &session.meta("shortId"),
                    &session.meta("sekey"),
                    parent,
                    &ck,
                    page,
                )
                .await?
            } else {
                let credential = credential.unwrap();
                let mut query = Json::new();
                if web {
                    query.insert("channel".into(), json!("chunlei"));
                    query.insert("clienttype".into(), json!(0));
                    query.insert("app_id".into(), json!(self.app_id(credential)?));
                    query.insert("web".into(), json!(1));
                    query.insert("page".into(), json!(page));
                    query.insert("num".into(), json!(100));
                } else {
                    let params = self
                        .app_params(&ck, &self.app_id(credential)?)
                        .await?;
                    for (key, value) in params {
                        query.insert(key, value);
                    }
                    query.insert("start".into(), json!((page - 1) * 100));
                    query.insert("limit".into(), json!(100));
                    query.insert("preset".into(), json!(0));
                }
                query.insert("order".into(), json!("time"));
                query.insert("desc".into(), json!(1));
                query.insert(
                    "dir".into(),
                    json!(if parent.is_empty() { "/" } else { parent }),
                );
                let headers = if web {
                    let mut headers = self.web_headers(&ck);
                    headers.insert(
                        "Referer".to_string(),
                        "https://pan.baidu.com/disk/main".to_string(),
                    );
                    headers
                } else {
                    self.disk_headers(&ck)
                };
                let result = self
                    .http
                    .get(
                        &query_from_json("https://pan.baidu.com/api/list", &query),
                        &headers,
                    )
                    .await?;
                Self::check_response(&result, false, false, false)?
            };
            let has_list = matches!(j.get("list"), Some(Value::Array(_)));
            require(has_list, "百度文件列表响应不完整，请刷新重试")?;
            let batch = j.list("list");
            let mut fresh = 0i64;
            for item in &batch {
                let directory = item.integer("isdir") == 1 || item.boolean("isdir");
                let path = item.str("path");
                let mut id = item.str("fs_id");
                if id.is_empty() && directory {
                    id = path.clone();
                }
                require(
                    !id.is_empty() && (!directory || path.starts_with('/')),
                    "百度文件信息不完整，请刷新列表",
                )?;
                if !seen.insert(id.clone()) {
                    continue;
                }
                fresh += 1;
                // Both personal and shared folders retain fs_id; traversal uses the path token.
                let thumbs = item.obj("thumbs");
                let mut thumb = thumbs.str("url3");
                if thumb.is_empty() {
                    thumb = thumbs.str("url2");
                }
                if thumb.is_empty() {
                    thumb = thumbs.str("url1");
                }
                files.push(
                    CloudFile::new(id, item.str("server_filename"))
                        .size(item.integer("size"))
                        .directory(directory)
                        .parent(parent.to_string())
                        .token(path)
                        .modified(item.str("server_mtime"))
                        .thumbnail(thumb),
                );
            }
            if first_page_only || batch.len() < 100 || fresh == 0 {
                break;
            }
            require(page < 100, "目录文件过多，请缩小范围重试")?;
        }
        Ok(files)
    }

    async fn download_url(
        &self,
        file: &CloudFile,
        credential: &Credential,
    ) -> AppResult<BaiduResolvedLink> {
        let ck = self.cookie(credential)?;
        let id = self.app_id(credential)?;
        let path = if !file.token.is_empty() {
            file.token.clone()
        } else if file.id.starts_with('/') {
            file.id.clone()
        } else {
            String::new()
        };
        self.client.prepare().await?;
        let device = self.client.service_device();
        if let Some(lookup) = &self.link_lookup {
            lookup
                .resolve(&ck, &path, &file.id, &id, &device)
                .await
        } else {
            self.download_resolver
                .resolve(&ck, &path, &file.id, &id, &device, file.size)
                .await
        }
    }

    async fn mkdir(
        &self,
        path: &str,
        credential: &Credential,
        allow_existing: bool,
    ) -> AppResult<Json> {
        let ck = self.cookie(credential)?;
        let id = self.app_id(credential)?;
        let mut query = self.app_params(&ck, &id).await?;
        query.insert("a".into(), json!("commit"));
        query.insert("norename".into(), json!(""));
        let now_seconds = now_millis() / 1000;
        let body = as_json(&json!({
            "path": path,
            "isdir": 1,
            "size": 0,
            "block_list": "[]",
            "local_ctime": now_seconds,
            "local_mtime": now_seconds,
        }));
        let result = self
            .http
            .post_form(
                &query_from_json("https://pan.baidu.com/api/create", &query),
                &form_from_json(&body),
                &self.disk_headers(&ck),
            )
            .await?;
        Self::check_response(&result, allow_existing, false, false)
    }

    async fn manager_url(&self, op: &str, ck: &str, id: &str) -> AppResult<String> {
        let mut query = self.app_params(ck, id).await?;
        query.insert("async".into(), json!(0));
        query.insert("onnest".into(), json!("fail"));
        query.insert("opera".into(), json!(op));
        if op == "delete" {
            query.insert("newVerify".into(), json!(1));
        }
        Ok(query_from_json(
            "https://pan.baidu.com/api/filemanager",
            &query,
        ))
    }

    async fn manage(
        &self,
        op: &str,
        files: Vec<Value>,
        credential: &Credential,
    ) -> AppResult<()> {
        let ck = self.cookie(credential)?;
        let id = self.app_id(credential)?;
        let url = self.manager_url(op, &ck, &id).await?;
        let body = as_json(&json!({
            "filelist": serde_json::to_string(&files).unwrap_or_default(),
        }));
        let result = self
            .http
            .post_form(&url, &form_from_json(&body), &self.disk_headers(&ck))
            .await?;
        Self::check_response(&result, false, false, false)?;
        Ok(())
    }

    fn personal(&self, session: &BrowseSession) -> AppResult<()> {
        require(
            session.mode == BrowseMode::Personal,
            "请在个人网盘中执行此操作",
        )
    }

    async fn upload_servers(&self, credential: &Credential, sign: &str) -> AppResult<Vec<String>> {
        let ck = self.cookie(credential)?;
        let id = self.app_id(credential)?;
        let mut query = self.app_params(&ck, &id).await?;
        query.insert("method".into(), json!("locateupload"));
        query.insert("upload_version".into(), json!("2.0"));
        if !sign.is_empty() {
            query.insert("uploadsign".into(), json!(sign));
        }
        let result = self
            .http
            .get(
                &query_from_json("https://d.pcs.baidu.com/rest/2.0/pcs/file", &query),
                &self.disk_headers(&ck),
            )
            .await?;
        let j = Self::check_response(&result, false, true, false)?;
        let mut candidates: Vec<String> = Vec::new();
        for server in j.list("servers") {
            candidates.push(server.str("server"));
        }
        for server in j.list("bak_servers") {
            candidates.push(server.str("server"));
        }
        let host = j.str("host");
        if !host.is_empty() {
            candidates.push(format!("https://{host}"));
        }
        let mut servers: Vec<String> = Vec::new();
        for value in candidates {
            let Ok(uri) = url::Url::parse(&value) else {
                continue;
            };
            let host = uri.host_str().unwrap_or("");
            let port = uri.port().unwrap_or(443);
            // These endpoints receive the account cookie and file contents.
            if uri.scheme() != "https"
                || !host.ends_with(".pcs.baidu.com")
                || !uri.username().is_empty()
                || uri.password().is_some()
                || uri.query().is_some()
                || uri.fragment().is_some()
                || port != 443
                || !(uri.path().is_empty() || uri.path() == "/")
            {
                continue;
            }
            let origin = format!("https://{host}");
            if !servers.contains(&origin) {
                servers.push(origin);
            }
        }
        require(!servers.is_empty(), "百度未返回可用上传节点，请稍后重试")?;
        Ok(servers.into_iter().take(3).collect())
    }

    fn inside_transfer(path: &str, directory: &str) -> bool {
        let prefix = format!("{directory}/");
        let Some(name) = path.strip_prefix(&prefix) else {
            return false;
        };
        !name.is_empty() && name != ".." && name != "." && !name.contains('/')
    }

    async fn confirmed_transfer(
        &self,
        directory: &str,
        file_id: &str,
        path: &str,
        size: i64,
        credential: &Credential,
    ) -> AppResult<Option<CloudFile>> {
        let personal = <Self as CloudConnector>::open_personal(self, credential).await?;
        // A transfer acknowledgement can arrive before the personal listing updates.
        for attempt in 0..3i64 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis((attempt * 400) as u64)).await;
            }
            let files = match <Self as CloudConnector>::list(self, &personal, directory, Some(credential))
                .await
            {
                Ok(files) => files,
                Err(error) if error.message == "百度文件或分享已失效" => Vec::new(),
                Err(error) => return Err(error),
            };
            if let Some(saved) = files.iter().find(|file| file.id == file_id) {
                require(
                    !saved.is_directory
                        && saved.token == path
                        && (size <= 0 || saved.size == size),
                    "百度转存文件信息发生变化，请重新解析",
                )?;
                return Ok(Some(saved.clone()));
            }
        }
        Ok(None)
    }

    async fn transfer_share(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        target: &str,
        credential: &Credential,
    ) -> AppResult<Json> {
        let ck = self.cookie(credential)?;
        let sekey = session.meta("sekey");
        require(
            Regex::new(r"^\d+$").unwrap().is_match(&file.id),
            "百度文件标识缺失，请重新打开分享列表",
        )?;
        let mut share_id = session.meta("shareId");
        let mut uk = session.meta("uk");
        if share_id.is_empty() || uk.is_empty() {
            let root = self
                .share_list(&session.meta("shortId"), &sekey, "/", &ck, 1)
                .await?;
            share_id = root.str("share_id");
            uk = root.str("uk");
        }
        require(
            !share_id.is_empty() && !uk.is_empty(),
            "百度分享信息不完整，请重新解析链接",
        )?;
        let mut query = self
            .app_params(&ck, &self.app_id(credential)?)
            .await?;
        query.insert("shareid".into(), json!(share_id));
        query.insert("from".into(), json!(uk));
        if !sekey.is_empty() {
            query.insert("sekey".into(), json!(share_key(&sekey)?));
        }
        query.insert("ondup".into(), json!("newcopy"));
        let mut headers = self.disk_headers(&share_cookie(&ck, &sekey)?);
        headers.insert("Origin".to_string(), "https://pan.baidu.com".to_string());
        headers.insert("Referer".to_string(), "https://pan.baidu.com/s/".to_string());
        let body = as_json(&json!({
            "fsidlist": serde_json::to_string(&vec![file.id.clone()]).unwrap_or_default(),
            "path": target,
            "force": 1,
        }));
        let result = self
            .http
            .post_form(
                &query_from_json("https://pan.baidu.com/share/transfer", &query),
                &form_from_json(&body),
                &headers,
            )
            .await?;
        let j = Self::check_response(&result, false, false, false)?;
        let item = j.obj("extra").list("list").into_iter().next();
        match item {
            Some(item) if !item.str("to_fs_id").is_empty() => Ok(item),
            _ => Err(AppError::new("百度转存未返回文件信息")),
        }
    }

    /// Refresh the task's existing copy, retaining the original share separately
    /// so a cleaned or deleted temporary copy can still be recreated by the caller.
    pub async fn refresh_transfer(
        &self,
        previous: &DownloadSpec,
        credential: &Credential,
    ) -> AppResult<Option<DownloadSpec>> {
        let transfer = previous
            .source
            .as_ref()
            .and_then(|source| source.get("baiduTransfer"))
            .filter(|value| value.is_object())
            .map(as_json)
            .unwrap_or_default();
        let Some(cleanup) = previous.cleanup.as_ref() else {
            return Ok(None);
        };
        if transfer.is_empty() {
            return Ok(None);
        }
        let directory = transfer.str("directory");
        let file = CloudFile::from_json(&transfer.obj("file"));
        let directory_pattern = Regex::new(
            r"^/文析助手临时转存/tr_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        )
        .unwrap();
        if !directory_pattern.is_match(&directory)
            || !Self::inside_transfer(&file.token, &directory)
            || file.id.is_empty()
            || file.is_directory
        {
            return Ok(None);
        }
        // Only reuse the copy owned by this cleanup record, never arbitrary paths.
        let Ok(endpoint) = url::Url::parse(&cleanup.url) else {
            return Ok(None);
        };
        let filelist_raw = url::form_urlencoded::parse(
            cleanup.body.as_deref().unwrap_or("").as_bytes(),
        )
        .find(|(key, _)| key == "filelist")
        .map(|(_, value)| value.to_string());
        let Some(filelist_raw) = filelist_raw else {
            return Ok(None);
        };
        let Ok(paths) = serde_json::from_str::<Value>(&filelist_raw) else {
            return Ok(None);
        };
        let opera = endpoint
            .query_pairs()
            .find(|(key, _)| key == "opera")
            .map(|(_, value)| value.to_string());
        let cleanup_valid = endpoint.scheme() == "https"
            && endpoint.host_str() == Some("pan.baidu.com")
            && endpoint.path() == "/api/filemanager"
            && opera.as_deref() == Some("delete")
            && cleanup.method == "POST"
            && cleanup.action.is_none()
            && matches!(&paths, Value::Array(items) if items.len() == 1 && items[0].as_str() == Some(directory.as_str()));
        if !cleanup_valid {
            return Ok(None);
        }
        let saved = self
            .confirmed_transfer(
                &directory,
                &file.id,
                &file.token,
                if previous.expected_size > 0 {
                    previous.expected_size
                } else {
                    file.size
                },
                credential,
            )
            .await?;
        let Some(saved) = saved else {
            return Ok(None);
        };
        let personal = <Self as CloudConnector>::open_personal(self, credential).await?;
        let mut result = <Self as CloudConnector>::download(self, &personal, &saved, Some(credential))
            .await?;
        result.file_name = previous.file_name.clone();
        result.relative_path = previous.relative_path.clone();
        result.cleanup = previous.cleanup.clone();
        result.source = previous.source.clone();
        Ok(Some(result))
    }

    async fn confirm_upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: &Credential,
        source: &UploadFile,
        id: &str,
        receipt: Option<CloudFile>,
        known_md5: &str,
    ) -> AppResult<CloudFile> {
        self.personal(session)?;
        if let Some(receipt) = receipt {
            let name = receipt.name.clone();
            require(
                !receipt.id.is_empty()
                    && (id.is_empty() || receipt.id == id)
                    && !receipt.is_directory
                    && name == source.name,
                "上传回执与文件信息不一致，请刷新目录确认",
            )?;
            require(
                receipt.size == source.size,
                "上传后的文件大小不一致，请重新检查",
            )?;
            if let Some(algorithm) = receipt.hash_type.as_deref() {
                if matches!(algorithm, "md5" | "sha1" | "sha256") && algorithm == "md5" {
                    let expected = receipt.hash_value.as_deref().map(|v| v.to_lowercase());
                    require(
                        expected.as_deref() == Some(known_md5),
                        "上传后的文件校验标识不一致，请重新检查",
                    )?;
                }
            }
            return Ok(receipt);
        }
        for attempt in 0..8i64 {
            let files_result =
                <Self as CloudConnector>::list(self, session, parent, Some(credential)).await;
            let files = match files_result {
                Ok(files) => files,
                Err(error) if error.retryable && attempt < 7 => {
                    tokio::time::sleep(Duration::from_millis(750)).await;
                    continue;
                }
                Err(error) => return Err(error),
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
        Err(AppError::new(
            "上传已提交，网盘仍在处理，请稍后刷新文件列表",
        ))
    }
}

async fn cleanup_download(http: &JsonHttp, cleanup: &DownloadCleanup) {
    if let Ok(result) = http
        .post_form(
            &cleanup.url,
            cleanup.body.as_deref().unwrap_or(""),
            &cleanup.headers,
        )
        .await
    {
        let _ = BaiduConnector::check_response(&result, false, false, false);
    }
}

#[async_trait]
impl CloudConnector for BaiduConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Baidu
    }

    fn provides_transfer_md5(&self) -> bool {
        true
    }

    async fn transfer_md5(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<Option<String>> {
        if file.is_directory {
            return Ok(None);
        }
        let known = if file.hash_type.as_deref() == Some("md5") {
            content_md5(file.hash_value.as_deref())
        } else {
            None
        };
        if let Some(known) = known {
            return Ok(Some(known));
        }
        // Web list MD5 may be transformed; never treat it as the content digest.
        let Some(credential) = credential else {
            return Ok(None);
        };
        if session.mode == BrowseMode::Share {
            if file_kind(&file.name, false) != FileKind::Video {
                return Ok(None);
            }
            let original =
                <Self as CloudConnector>::playback(self, session, file, Some(credential)).await?;
            return probe_transfer_md5(&self.http, &original.url, &original.headers, file.size)
                .await;
        }
        let ck = self.cookie(credential)?;
        let mut path = file.token.clone();
        if path.is_empty() && file.id.starts_with('/') {
            path = file.id.clone();
        }
        if !path.starts_with('/') {
            return Ok(None);
        }
        let mut query = self
            .app_params(&ck, &self.app_id(credential)?)
            .await?;
        query.insert(
            "target".into(),
            json!(serde_json::to_string(&vec![path]).unwrap_or_default()),
        );
        query.insert("dlink".into(), json!(1));
        query.insert("web".into(), json!(5));
        query.insert("origin".into(), json!("dlna"));
        let result = self
            .http
            .get(
                &query_from_json("https://pan.baidu.com/api/filemetas", &query),
                &self.disk_headers(&ck),
            )
            .await?;
        let data = Self::check_response(&result, false, false, false)?;
        let rows = if !data.list("info").is_empty() {
            data.list("info")
        } else {
            data.list("list")
        };
        let found = rows.into_iter().find(|row| {
            row.str("fs_id") == file.id
                && row.integer_or("size", -1) == file.size
                && row.integer("isdir") == 0
        });
        let Some(metadata) = found else {
            return Ok(None);
        };
        if let Some(direct) = content_md5(Some(metadata.str("content_md5").as_str())) {
            return Ok(Some(direct));
        }
        let url = metadata.str("dlink");
        if url.is_empty() {
            return Ok(None);
        }
        probe_transfer_md5(&self.http, &url, &self.disk_headers(&ck), file.size).await
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let id = self.app_id(credential)?;
        let ck = self.cookie(credential)?;
        let mut query = self.app_params(&ck, &id).await?;
        query.insert("checkrecycle".into(), json!(1));
        let result = self
            .http
            .get(
                &query_from_json("https://pan.baidu.com/api/quota", &query),
                &self.disk_headers(&ck),
            )
            .await?;
        let quota = Self::check_response(&result, false, false, false)?;
        let used = quota.str("used").trim().parse::<i64>().ok();
        let total = quota.str("total").trim().parse::<i64>().ok();
        let (Some(used), Some(total)) = (used, total) else {
            return Err(AppError::new("百度未返回有效容量，请重试"));
        };
        require(used >= 0 && total > 0, "百度未返回有效容量，请重试")?;
        let mut nickname = credential.field("nickname");
        if nickname.is_empty() {
            nickname = "百度用户".to_string();
        }
        match self.profile(credential).await {
            Ok(profile) => {
                let mut name = profile.str("netdisk_name");
                if name.is_empty() {
                    name = profile.str("baidu_name");
                }
                if !name.is_empty() {
                    nickname = name;
                }
            }
            Err(error) if error.is_login_required() => return Err(error),
            Err(_) => {
                // Quota is usable even if the optional display-name endpoint is unavailable.
            }
        }
        Ok(CloudAccount::new(nickname, used, total))
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        self.open_share_route(link, credential, BaiduShareRoute::Account, None, None)
            .await
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        let ck = self.cookie(credential)?;
        let mut session =
            BrowseSession::new(CloudPlatform::Baidu, BrowseMode::Personal, "我的百度网盘", "/");
        session.metadata.insert("cookie".to_string(), ck);
        Ok(session)
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        if BaiduShareRoute::uses_public_parser(session) {
            return self.public_parser.list(session, parent).await;
        }
        self.compatible_list(session, parent, credential, false)
            .await
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(!file.is_directory, "文件夹不能直接下载")?;
        if BaiduShareRoute::uses_public_parser(session) {
            return self.public_parser.download(session, file).await;
        }
        // Video downloads use a fresh ticket from the same API as online playback.
        if file_kind(&file.name, false) == FileKind::Video {
            return <Self as CloudConnector>::playback(self, session, file, credential).await;
        }
        let Some(account) = credential else {
            return Err(AppError::login_required("百度下载需要登录账号"));
        };
        let ck = self.cookie(account)?;
        let id = self.app_id(account)?;
        let mut cleanup: Option<DownloadCleanup> = None;
        let mut transfer_json: Option<Json> = None;
        let direct: BaiduResolvedLink;
        if session.mode == BrowseMode::Share && !self.owns_share(session, account).await? {
            let root = "/文析助手临时转存";
            let directory = format!("{root}/tr_{}", new_id());
            self.mkdir(root, account, true).await?;
            self.mkdir(&directory, account, false).await?;
            let url = self.manager_url("delete", &ck, &id).await?;
            let mut headers = self.disk_headers(&ck);
            headers.insert(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded; charset=utf-8".to_string(),
            );
            let record = DownloadCleanup {
                url,
                method: "POST".to_string(),
                body: Some(crate::transfer_md5::form_filelist(&directory)),
                action: None,
                headers,
            };
            cleanup = Some(record.clone());
            let attempt: AppResult<(CloudFile, BaiduResolvedLink)> = async {
                if let Some(stage) = &self.stage_cleanup {
                    stage(record.clone()).await?;
                }
                let transferred = self.transfer_share(session, file, &directory, account).await?;
                let path = transferred.str("to");
                require(
                    Self::inside_transfer(&path, &directory),
                    "百度转存未返回完整文件路径",
                )?;
                let saved = self
                    .confirmed_transfer(
                        &directory,
                        &transferred.str("to_fs_id"),
                        &path,
                        file.size,
                        account,
                    )
                    .await?;
                let Some(saved) = saved else {
                    return Err(AppError::new("百度转存文件尚未就绪，请稍后重试"));
                };
                let direct = self.download_url(&saved, account).await?;
                Ok((saved, direct))
            }
            .await;
            match attempt {
                Ok((saved, direct_link)) => {
                    transfer_json = Some(as_json(&json!({
                        "directory": directory,
                        "file": saved.to_json(),
                    })));
                    direct = direct_link;
                }
                Err(error) => {
                    cleanup_download(&self.http, &record).await;
                    return Err(error);
                }
            }
        } else {
            direct = self.download_url(file, account).await?;
        }
        require(!direct.url.is_empty(), "百度没有返回可用下载链接")?;
        let mut headers = HashMap::new();
        headers.insert("Cookie".to_string(), ck);
        headers.insert(
            "User-Agent".to_string(),
            self.client.download_user_agent(),
        );
        headers.insert("Referer".to_string(), "https://pan.baidu.com/".to_string());
        headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        headers.insert(
            "Content-Transfer-Encoding".to_string(),
            "binary".to_string(),
        );
        let mut spec = DownloadSpec::new(direct.url.clone(), file.name.clone());
        spec.headers = headers;
        spec.expected_size = file.size;
        spec.checksum_type = file.hash_type.clone();
        spec.checksum_value = file.hash_value.clone();
        spec.cleanup = cleanup;
        spec.source = transfer_json.map(|transfer| as_json(&json!({"baiduTransfer": transfer})));
        spec.profile = Some(direct.profile().to_string());
        Ok(spec)
    }

    async fn playback(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(
            !file.is_directory && !file.id.is_empty(),
            "请选择要播放的文件",
        )?;
        if file_kind(&file.name, false) != FileKind::Video
            || (BaiduShareRoute::uses_public_parser(session) && credential.is_none())
        {
            return <Self as CloudConnector>::download(self, session, file, credential).await;
        }
        let Some(credential) = credential else {
            return Err(AppError::login_required("百度视频播放需要登录账号"));
        };
        let ck = self.cookie(credential)?;
        if session.mode == BrowseMode::Share {
            let mut current = session.clone();
            let reopened =
                session.meta("shareId").is_empty() || session.meta("uk").is_empty();
            if reopened {
                let Some(link) = session.source_link.clone() else {
                    return Err(AppError::new("百度分享信息不完整，请重新解析"));
                };
                current = self
                    .open_share_route(
                        &link,
                        Some(credential),
                        BaiduShareRoute::Account,
                        None,
                        None,
                    )
                    .await?;
            }
            let mut sekey = current.meta("sekey");
            let link = current.source_link.clone();
            let passcode = link
                .as_ref()
                .and_then(|link| link.passcode.clone())
                .filter(|passcode| !passcode.is_empty());
            if !reopened && passcode.is_some() {
                let mut short_id = current.meta("shortId");
                if short_id.is_empty() {
                    short_id = link
                        .as_ref()
                        .and_then(|link| link.share_id.clone())
                        .unwrap_or_default();
                }
                require(
                    Regex::new(r"^[A-Za-z0-9_-]+$")
                        .unwrap()
                        .is_match(&short_id),
                    "百度分享信息不完整，请重新解析",
                )?;
                let body = as_json(&json!({
                    "pwd": passcode.clone().unwrap_or_default(),
                    "vcode_str": "",
                    "vcode": "",
                }));
                let mut headers = self.web_headers(&ck);
                headers.insert(
                    "Referer".to_string(),
                    format!("https://pan.baidu.com/s/1{short_id}"),
                );
                let result = self
                    .http
                    .post_form(
                        &query_from_json(
                            "https://pan.baidu.com/share/verify",
                            &as_json(&json!({"surl": short_id})),
                        ),
                        &form_from_json(&body),
                        &headers,
                    )
                    .await?;
                let verified = Self::check_response(&result, false, false, false)?;
                sekey = verified.str("randsk");
                require(!sekey.is_empty(), "百度没有返回分享凭证，请重新解析")?;
            }
            let decoded_sekey = if sekey.is_empty() {
                String::new()
            } else {
                share_key(&sekey)?
            };
            let share_ck = share_cookie(&ck, &sekey)?;
            return self
                .playback_client
                .share(&current, file, &share_ck, &decoded_sekey)
                .await;
        }
        let mut current = file.clone();
        if !file.token.starts_with('/') && !file.id.starts_with('/') {
            let parent = if file.parent_id.is_empty() {
                "/".to_string()
            } else {
                file.parent_id.clone()
            };
            let personal =
                <Self as CloudConnector>::open_personal(self, credential).await?;
            let files = <Self as CloudConnector>::list(self, &personal, &parent, Some(credential))
                .await?;
            let resolved = files
                .iter()
                .find(|candidate| candidate.id == file.id && !candidate.is_directory);
            let Some(resolved) = resolved else {
                return Err(AppError::new("百度视频文件已失效，请刷新文件列表"));
            };
            current = resolved.clone();
        }
        self.playback_client.personal(&current, &ck).await
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        self.personal(session)?;
        let path = format!("{}/{}", parent.trim_end_matches('/'), name);
        let created = self.mkdir(&path, credential, false).await?;
        let mut id = created.str("fs_id");
        if id.is_empty() {
            id = path.clone();
        }
        Ok(CloudFile::new(id, name)
            .directory(true)
            .parent(parent.to_string())
            .token(path))
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        self.personal(session)?;
        require(source.size > 0, "百度网盘不支持上传空文件")?;
        let ck = self.cookie(credential)?;
        let path = format!("{}/{}", parent.trim_end_matches('/'), source.name);
        let chunk_size: i64 = 4 * 1024 * 1024;
        let prefix_size: i64 = 256 * 1024;
        let io = BaiduUploadIo::new(self.http.clone(), source.clone(), on_progress.clone());
        let count = (source.size + chunk_size - 1) / chunk_size;
        let (whole, blocks, prefix) = io.hashes(chunk_size, prefix_size).await?;
        let receipt = |data: &Json| -> AppResult<Option<CloudFile>> {
            if data.str("fs_id").is_empty()
                || data.str("server_filename").is_empty()
                || !data.has("size")
                || !data.has("isdir")
            {
                return Ok(None);
            }
            let saved_path = data.str("path");
            require(
                saved_path.is_empty() || saved_path == path,
                "百度上传回执的目录不一致，请刷新后确认",
            )?;
            let file = CloudFile::new(data.str("fs_id"), data.str("server_filename"))
                .size(data.integer_or("size", -1))
                .directory(data.integer_or("isdir", -1) != 0)
                .parent(parent.to_string())
                .token(if saved_path.is_empty() {
                    path.clone()
                } else {
                    saved_path
                })
                .modified(data.str("server_mtime"));
            Ok(Some(file))
        };
        let params = self
            .app_params(&ck, &self.app_id(credential)?)
            .await?;
        let pre_body = as_json(&json!({
            "path": path,
            "isdir": 0,
            "size": source.size,
            "autoinit": 1,
            "block_list": serde_json::to_string(&blocks).unwrap_or_default(),
            "rtype": 0,
            "content-md5": whole,
            "slice-md5": prefix,
        }));
        let pre_result = self
            .http
            .post_form(
                &query_from_json("https://pan.baidu.com/api/precreate", &params),
                &form_from_json(&pre_body),
                &self.disk_headers(&ck),
            )
            .await?;
        let pre = Self::check_response(&pre_result, false, false, false)?;
        if pre.integer("return_type") != 2 {
            let upload_id = pre.str("uploadid");
            require(!upload_id.is_empty(), "百度未创建上传任务")?;
            let needed = match pre.get("block_list") {
                Some(Value::Array(items)) => items.clone(),
                _ => return Err(AppError::new("百度未返回待上传分段")),
            };
            let servers = if needed.is_empty() {
                Vec::new()
            } else {
                self.upload_servers(credential, &pre.str("uploadsign")).await?
            };
            let indexes = parse_block_indexes(&needed, count)?;
            let uploaded: HashSet<i64> = indexes.iter().copied().collect();
            for index in 0..count {
                if !uploaded.contains(&index) {
                    io.reuse_part(
                        index * chunk_size,
                        source.size.min((index + 1) * chunk_size),
                    )?;
                }
            }
            io.not_saved_yet();
            let headers = self.disk_headers(&ck);
            let concurrency = 3usize.min(indexes.len().max(1));
            let failed = Arc::new(AtomicBool::new(false));
            let index_list = indexes.clone();
            let parts = index_list.into_iter().map(|index| {
                let failed = failed.clone();
                let io = io.clone();
                let params = params.clone();
                let headers = headers.clone();
                let servers = servers.clone();
                let blocks = blocks.clone();
                let path = path.clone();
                let upload_id = upload_id.clone();
                let size = source.size;
                async move {
                    let start = index * chunk_size;
                    let end = size.min((index + 1) * chunk_size);
                    let mut server_index = 0usize;
                    loop {
                        if failed.load(Ordering::SeqCst) {
                            return Err(AppError::new("上传分段任务已取消"));
                        }
                        if servers.is_empty() {
                            return Err(AppError::new("百度未返回可用上传节点，请稍后重试"));
                        }
                        let mut query = params.clone();
                        query.insert("method".into(), json!("upload"));
                        query.insert("type".into(), json!("tmpfile"));
                        query.insert("path".into(), json!(path));
                        query.insert("uploadid".into(), json!(upload_id));
                        query.insert("partseq".into(), json!(index));
                        let url = query_from_json(
                            &format!("{}/rest/2.0/pcs/superfile2", servers[server_index]),
                            &query,
                        );
                        match io.send_part(&url, start, end, &headers).await {
                            Ok(response) => {
                                let result =
                                    BaiduConnector::check_response(&response, false, true, false)?;
                                require(
                                    result.str("md5").to_lowercase()
                                        == blocks[index as usize],
                                    "百度上传分段校验失败",
                                )?;
                                return Ok(());
                            }
                            Err(error) => {
                                if error.retryable && server_index + 1 < servers.len() {
                                    if error.message.starts_with("文件上传失败") {
                                        tokio::time::sleep(Duration::from_secs(
                                            (server_index + 1) as u64,
                                        ))
                                        .await;
                                    }
                                    server_index += 1;
                                    continue;
                                }
                                failed.store(true, Ordering::SeqCst);
                                return Err(error);
                            }
                        }
                    }
                }
            });
            let mut stream = futures::stream::iter(parts).buffer_unordered(concurrency);
            let mut failure: Option<AppError> = None;
            while let Some(result) = stream.next().await {
                if let Err(error) = result {
                    failed.store(true, Ordering::SeqCst);
                    if failure.is_none() {
                        failure = Some(error);
                    }
                }
            }
            if let Some(error) = failure {
                return Err(error);
            }
            io.not_saved_yet();
            io.progress(UploadPhase::Finishing, source.size);
            let mut create_query = params.clone();
            create_query.insert("a".into(), json!("commit"));
            let create_body = as_json(&json!({
                "path": path,
                "isdir": 0,
                "size": source.size,
                "uploadid": upload_id,
                "block_list": serde_json::to_string(&blocks).unwrap_or_default(),
                "rtype": 0,
                "local_mtime": source.modified_at.timestamp(),
            }));
            let completed_result = self
                .http
                .post_form(
                    &query_from_json("https://pan.baidu.com/api/create", &create_query),
                    &form_from_json(&create_body),
                    &headers,
                )
                .await?;
            let completed = Self::check_response(&completed_result, false, false, false)?;
            let receipt_value = receipt(&completed)?;
            return self
                .confirm_upload(
                    session,
                    parent,
                    credential,
                    source,
                    &completed.str("fs_id"),
                    receipt_value,
                    &whole,
                )
                .await;
        }
        if let Some(callback) = &on_progress {
            callback(UploadProgress::new(
                UploadPhase::Finishing,
                source.size,
                source.size,
            ));
        }
        let info = pre.obj("info");
        let receipt_value = receipt(&info)?;
        self.confirm_upload(
            session,
            parent,
            credential,
            source,
            &info.str("fs_id"),
            receipt_value,
            &whole,
        )
        .await
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.personal(session)?;
        let path = if file.token.is_empty() {
            file.id.clone()
        } else {
            file.token.clone()
        };
        self.manage(
            "rename",
            vec![json!({"path": path, "newname": name})],
            credential,
        )
        .await
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.personal(session)?;
        let entries: Vec<Value> = files
            .iter()
            .map(|file| {
                let path = if file.token.is_empty() {
                    file.id.clone()
                } else {
                    file.token.clone()
                };
                let newname = path.split('/').last().unwrap_or("").to_string();
                json!({"path": path, "dest": target, "newname": newname})
            })
            .collect();
        self.manage("move", entries, credential).await
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        self.personal(session)?;
        let entries: Vec<Value> = files
            .iter()
            .map(|file| {
                json!(if file.token.is_empty() {
                    file.id.clone()
                } else {
                    file.token.clone()
                })
            })
            .collect();
        self.manage("delete", entries, credential).await
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        self.personal(session)?;
        let requested_password = options
            .passcode
            .clone()
            .unwrap_or_default()
            .trim()
            .to_string();
        require(
            requested_password.is_empty()
                || Regex::new(r"^[A-Za-z0-9]{4}$")
                    .unwrap()
                    .is_match(&requested_password),
            "百度提取码需为 4 位字母或数字，留空可自动生成",
        )?;
        let paths: Vec<String> = files
            .iter()
            .map(|file| {
                if file.token.is_empty() {
                    file.id.clone()
                } else {
                    file.token.clone()
                }
            })
            .collect();
        require(
            !paths.is_empty() && paths.iter().all(|path| path.starts_with('/')),
            "百度文件路径缺失，请刷新列表后重试",
        )?;
        // Baidu rejects public links (schannel=0, errno=115) and private links
        // without a code (schannel=4, errno=2). Generate the code before sending
        // the single creation request and include it in the copied share text.
        const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
        let password = if requested_password.is_empty() {
            // Dart uses Random.secure(); OsRng keeps the code unguessable.
            let mut rng = rand::rngs::OsRng;
            (0..4)
                .map(|_| {
                    let index = (rng.next_u32() as usize) % ALPHABET.len();
                    ALPHABET[index] as char
                })
                .collect::<String>()
        } else {
            requested_password
        };
        let period = match options.expiry_days {
            Some(1) => 1,
            Some(7) => 7,
            Some(30) => 30,
            _ => 0,
        };
        let ck = self.cookie(credential)?;
        let query = self
            .app_params(&ck, &self.app_id(credential)?)
            .await?;
        let body = as_json(&json!({
            "path_list": serde_json::to_string(&paths).unwrap_or_default(),
            "schannel": 4,
            "channel_list": "[]",
            "period": period,
            "pwd": password,
        }));
        let result = self
            .http
            .post_form(
                &query_from_json("https://pan.baidu.com/share/pset", &query),
                &form_from_json(&body),
                &self.disk_headers(&ck),
            )
            .await?;
        let j = Self::check_response(&result, false, false, false)?;
        let mut url = j.str("shorturl");
        if url.is_empty() {
            url = j.str("link");
        }
        require(!url.is_empty(), "百度没有返回分享链接")?;
        Ok(ShareCreation::new(url, password, options.title.clone()))
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(session.mode == BrowseMode::Share, "请打开分享链接")?;
        if BaiduShareRoute::uses_public_parser(session) {
            let Some(link) = session.source_link.clone() else {
                return Err(AppError::new("原百度分享信息缺失，请重新解析"));
            };
            let own_session = self
                .open_share_route(
                    &link,
                    Some(credential),
                    BaiduShareRoute::Account,
                    None,
                    None,
                )
                .await?;
            return <Self as CloudConnector>::save_share(
                self,
                &own_session,
                files,
                target,
                credential,
            )
            .await;
        }
        if self.owns_share(session, credential).await? {
            // Baidu rejects transferring a share back to its owner, even into a
            // different directory. Copy the authenticated owner's original paths.
            let entries: Vec<Value> = files
                .iter()
                .map(|file| {
                    let path = if file.token.is_empty() {
                        file.id.clone()
                    } else {
                        file.token.clone()
                    };
                    json!({"path": path, "dest": target, "newname": file.name})
                })
                .collect();
            self.manage("copy", entries, credential).await?;
            return Ok(());
        }
        for file in files {
            self.transfer_share(session, file, target, credential).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::json::as_json;

    #[test]
    fn check_maps_baidu_errno_and_messages() {
        let ok = HttpResult::new(200, r#"{"errno":0,"list":[]}"#);
        assert!(BaiduConnector::check_response(&ok, false, false, false).is_ok());

        let login = HttpResult::new(401, "{}");
        let error = BaiduConnector::check_response(&login, false, false, false).unwrap_err();
        assert!(error.is_login_required());
        assert_eq!(error.message, "百度登录已失效，请重新网页登录");

        let expired = HttpResult::new(200, r#"{"errno":-6}"#);
        assert!(BaiduConnector::check_response(&expired, false, false, false)
            .unwrap_err()
            .is_login_required());

        let missing = HttpResult::new(200, r#"{"errno":-9}"#);
        assert_eq!(
            BaiduConnector::check_response(&missing, false, false, false)
                .unwrap_err()
                .message,
            "百度文件或分享已失效"
        );

        let share_code = HttpResult::new(200, r#"{"errno":-12}"#);
        assert_eq!(
            BaiduConnector::check_response(&share_code, false, false, true)
                .unwrap_err()
                .message,
            "该百度分享需要提取码，请补充后重新解析"
        );

        let wrong_code = HttpResult::new(200, r#"{"errno":-12}"#);
        assert_eq!(
            BaiduConnector::check_response(&wrong_code, false, false, false)
                .unwrap_err()
                .message,
            "百度提取码错误，请重新输入"
        );

        let abnormal = HttpResult::new(200, r#"{"errno":8888}"#);
        assert_eq!(
            BaiduConnector::check_response(&abnormal, false, false, false)
                .unwrap_err()
                .message,
            "百度文件接口返回异常（8888），请稍后重试或重新网页登录"
        );

        let existing = HttpResult::new(200, r#"{"errno":12,"err_msg":"已存在"}"#);
        assert!(BaiduConnector::check_response(&existing, true, false, false).is_ok());
        assert_eq!(
            BaiduConnector::check_response(&existing, false, false, false)
                .unwrap_err()
                .message,
            "已存在"
        );

        let batch = HttpResult::new(
            200,
            r#"{"errno":0,"info":[{"errno":31066,"errmsg":"部分失败"}]}"#,
        );
        assert_eq!(
            BaiduConnector::check_response(&batch, false, false, false)
                .unwrap_err()
                .message,
            "部分失败"
        );

        let missing_code = HttpResult::new(200, r#"{"ok":true}"#);
        assert!(BaiduConnector::check_response(&missing_code, false, true, false).is_ok());
        assert_eq!(
            BaiduConnector::check_response(&missing_code, false, false, false)
                .unwrap_err()
                .message,
            "百度请求失败（errno=-1）"
        );
    }

    #[test]
    fn check_parses_string_errno() {
        let result = HttpResult::new(200, r#"{"errno":"0"}"#);
        assert!(BaiduConnector::check_response(&result, false, false, false).is_ok());
        let bad = HttpResult::new(200, r#"{"errno":"2","err_msg":"参数错误"}"#);
        assert_eq!(
            BaiduConnector::check_response(&bad, false, false, false)
                .unwrap_err()
                .message,
            "参数错误"
        );
    }

    #[test]
    fn transfer_path_must_be_a_direct_child() {
        assert!(BaiduConnector::inside_transfer(
            "/文析助手临时转存/tr_x/a.txt",
            "/文析助手临时转存/tr_x"
        ));
        assert!(!BaiduConnector::inside_transfer(
            "/文析助手临时转存/tr_x/../a.txt",
            "/文析助手临时转存/tr_x"
        ));
        assert!(!BaiduConnector::inside_transfer(
            "/文析助手临时转存/tr_x/sub/a.txt",
            "/文析助手临时转存/tr_x"
        ));
        assert!(!BaiduConnector::inside_transfer(
            "/文析助手临时转存/tr_xy/a.txt",
            "/文析助手临时转存/tr_x"
        ));
    }

    #[test]
    fn transfer_filelist_form_matches_dart() {
        let body = crate::transfer_md5::form_filelist("/文析助手临时转存/tr_x");
        assert!(body.starts_with("filelist="));
        let decoded = url::form_urlencoded::parse(body.as_bytes())
            .find(|(key, _)| key == "filelist")
            .map(|(_, value)| value.to_string())
            .unwrap();
        assert_eq!(decoded, r#"["/文析助手临时转存/tr_x"]"#);
        let _ = as_json(&json!({}));
    }
}

#[cfg(test)]
mod object_safety_tests {
    use super::*;

    #[test]
    fn connector_is_object_safe() {
        let connector: Arc<dyn CloudConnector> =
            Arc::new(BaiduConnector::new(JsonHttp::new()));
        assert_eq!(connector.platform(), CloudPlatform::Baidu);
        assert!(connector.provides_transfer_md5());
        assert!(!connector.can_rapid_transfer_to(&BrowseSession::new(
            CloudPlatform::Baidu,
            BrowseMode::Personal,
            "t",
            "/"
        )));
    }
}
