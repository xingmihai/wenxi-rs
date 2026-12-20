//! Port of `lib/data/providers/baidu_public_parser.dart`.
//!
//! Share-only integration. Requests contain no personal account credentials.
//!
//! The Dart version can route through `ParserRuleHub` (server-provided parser
//! rules) when the site bundle is present. That hub is not part of this crate
//! yet, so sessions carrying `parserRuleBundle` return a clear "rule service is
//! not configured" error instead of guessing; the built-in `mf_dg22` path is
//! implemented in full.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{
    new_id, BrowseMode, BrowseSession, CloudFile, CloudPlatform, DownloadSpec, LinkKind, ParsedLink,
};
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use crate::http_helpers::form_from_json;
use crate::public_password::BaiduPublicPasswords;
use crate::route::BaiduShareRoute;

pub const PUBLIC_PARSER_SITE: &str = "https://mf.dg22.top";
const REQUEST_UA: &str = "Dart/3.13 (dart:io)";
const FALLBACK_DOWNLOAD_UA: &str = "Mozilla/5.0 (Linux; Android 15) Chrome/134.0 Mobile";
const SITE_ID: &str = "mf_dg22";

/// Supplies the parser-site password. In Dart this is `ParserRuleHub`'s
/// granted password; the hub is not ported yet, so consumers can inject a
/// provider or set a static password on the parser.
#[async_trait]
pub trait PublicPasswordProvider: Send + Sync {
    async fn password(&self, site_id: &str, grant: Option<&str>) -> AppResult<Option<String>>;

    /// Whether the password can be refreshed automatically after a reject.
    /// A manually supplied password returns `true` (Dart `manual` flag).
    fn manual(&self) -> bool {
        true
    }

    async fn refresh(&self, _site_id: &str, _grant: Option<&str>) -> AppResult<Option<String>> {
        Ok(None)
    }

    async fn reject(&self, _site_id: &str, _password: &str, _grant: Option<&str>) {}
}

/// A manually supplied parser password (the UI's "补充解析密码" action).
pub struct StaticPublicPasswordProvider {
    value: RwLock<Option<String>>,
}

impl StaticPublicPasswordProvider {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: RwLock::new(Some(value.into())),
        }
    }

    pub fn set(&self, value: Option<String>) {
        *self.value.write().unwrap() = value;
    }
}

#[async_trait]
impl PublicPasswordProvider for StaticPublicPasswordProvider {
    async fn password(&self, site_id: &str, _grant: Option<&str>) -> AppResult<Option<String>> {
        if site_id != SITE_ID {
            return Ok(None);
        }
        Ok(self.value.read().unwrap().clone())
    }

    async fn reject(&self, site_id: &str, password: &str, _grant: Option<&str>) {
        if site_id != SITE_ID {
            return;
        }
        let mut guard = self.value.write().unwrap();
        if guard.as_deref() == Some(password) {
            *guard = None;
        }
    }
}

/// Adapter that uses the device-wide daily parser password cache.
pub struct BaiduPublicPasswordsProvider {
    passwords: Arc<BaiduPublicPasswords>,
}

impl BaiduPublicPasswordsProvider {
    pub fn new(passwords: Arc<BaiduPublicPasswords>) -> Self {
        Self { passwords }
    }
}

#[async_trait]
impl PublicPasswordProvider for BaiduPublicPasswordsProvider {
    fn manual(&self) -> bool {
        false
    }

    async fn password(&self, site_id: &str, _grant: Option<&str>) -> AppResult<Option<String>> {
        if site_id != SITE_ID {
            return Ok(None);
        }
        match self.passwords.get(false).await {
            Ok(password) => Ok(Some(password.value)),
            Err(_) => Ok(None),
        }
    }

    async fn refresh(&self, site_id: &str, _grant: Option<&str>) -> AppResult<Option<String>> {
        if site_id != SITE_ID {
            return Ok(None);
        }
        match self.passwords.get(false).await {
            Ok(password) => Ok(Some(password.value)),
            Err(_) => Ok(None),
        }
    }

    async fn reject(&self, site_id: &str, password: &str, _grant: Option<&str>) {
        if site_id != SITE_ID {
            return;
        }
        if let Some(current) = self.passwords.current() {
            if current.value == password {
                self.passwords.reject(&current, false).await;
            }
        }
    }
}

struct FileDlinkEntry {
    expires_at: DateTime<Utc>,
    links: HashMap<String, String>,
}

type FileDlinkKey = (String, String);

/// Built-in Baidu public parser (`mf.dg22.top`).
pub struct BaiduPublicParser {
    http: JsonHttp,
    passwords: Arc<BaiduPublicPasswords>,
    password_provider: RwLock<Option<Arc<dyn PublicPasswordProvider>>>,
    clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    initial_lists: Mutex<VecDeque<(String, Vec<CloudFile>)>>,
    file_dlinks: Mutex<VecDeque<(FileDlinkKey, FileDlinkEntry)>>,
    download_gate: tokio::sync::Mutex<()>,
}

impl BaiduPublicParser {
    pub fn new(http: JsonHttp, passwords: Arc<BaiduPublicPasswords>) -> Self {
        Self {
            http,
            passwords,
            password_provider: RwLock::new(None),
            clock: Arc::new(Utc::now),
            initial_lists: Mutex::new(VecDeque::new()),
            file_dlinks: Mutex::new(VecDeque::new()),
            download_gate: tokio::sync::Mutex::new(()),
        }
    }

    pub fn with_clock(
        mut self,
        clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    ) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_password_provider(self, provider: Arc<dyn PublicPasswordProvider>) -> Self {
        self.set_password_provider(Some(provider));
        self
    }

    pub fn set_password_provider(&self, provider: Option<Arc<dyn PublicPasswordProvider>>) {
        *self.password_provider.write().unwrap() = provider;
    }

    pub fn set_static_password(&self, password: Option<String>) {
        match password {
            Some(value) => self.set_password_provider(Some(Arc::new(
                StaticPublicPasswordProvider::new(value),
            ))),
            None => self.set_password_provider(None),
        }
    }

    pub fn passwords(&self) -> Arc<BaiduPublicPasswords> {
        self.passwords.clone()
    }

    fn surl(&self, link: &ParsedLink) -> AppResult<String> {
        static SHORT_ID: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let re = SHORT_ID.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]+$").unwrap());
        let valid = link.platform == Some(CloudPlatform::Baidu)
            && link.kind == LinkKind::CloudShare
            && re.is_match(link.share_id.as_deref().unwrap_or(""));
        require(valid, "百度分享链接不完整，请重新解析")?;
        // LinkParser stores the short ID without the /s/1 prefix.
        Ok(format!("1{}", link.share_id.as_deref().unwrap_or("")))
    }

    async fn password(&self, grant: Option<&str>) -> AppResult<(String, bool)> {
        let provider = self.password_provider.read().unwrap().clone();
        let Some(provider) = provider else {
            return Err(AppError::new("当前通道需要补充解析密码"));
        };
        let manual = provider.manual();
        match provider.password(SITE_ID, grant).await? {
            Some(value) if !value.is_empty() => Ok((value, manual)),
            _ => Err(AppError::new("当前通道需要补充解析密码")),
        }
    }

    async fn refresh_password(&self, grant: Option<&str>) -> AppResult<Option<String>> {
        let provider = self.password_provider.read().unwrap().clone();
        let Some(provider) = provider else {
            return Ok(None);
        };
        provider.refresh(SITE_ID, grant).await
    }

    async fn reject_password(&self, password: &str, grant: Option<&str>) {
        let provider = self.password_provider.read().unwrap().clone();
        if let Some(provider) = provider {
            provider.reject(SITE_ID, password, grant).await;
        }
    }

    async fn request(
        &self,
        operation: &str,
        body: &Json,
        grant: Option<&str>,
    ) -> AppResult<Json> {
        let (mut password, manual) = self.password(grant).await?;
        for attempt in 0..2 {
            let (result, response) = self.send(operation, body, &password).await?;
            // Live password failures use HTTP 400 + code 20016. This is distinct
            // from a Baidu share's extraction code or the personal account login.
            if response
                .as_ref()
                .map(|value| value.integer("code") == 20016)
                .unwrap_or(false)
            {
                self.reject_password(&password, grant).await;
                if attempt > 0 || manual {
                    return Err(AppError::new("当前通道需要补充解析密码"));
                }
                let updated = self
                    .refresh_password(grant)
                    .await?
                    .filter(|value| !value.is_empty());
                let Some(updated) = updated else {
                    return Err(AppError::new("当前通道需要补充解析密码"));
                };
                if updated == password {
                    return Err(AppError::new("当前通道需要补充解析密码"));
                }
                password = updated;
                continue;
            }
            if !result.successful() {
                let retryable = matches!(result.status, 408 | 502 | 503 | 504);
                return Err(AppError::new(format!(
                    "百度公益解析暂不可用（HTTP {}），可切换为“账号下载”",
                    result.status
                ))
                .kind(ErrorKind::HttpConnection)
                .status(result.status)
                .retryable(retryable));
            }
            let Some(response) = response else {
                return Err(AppError::new(
                    "百度公益解析响应格式异常，可切换为“账号下载”",
                ));
            };
            if response.integer("code") != 200 {
                let mut message = response.str("message").trim().to_string();
                if message.is_empty() || message.chars().count() > 180 || message.contains('<') {
                    let code = response.str("code");
                    message = format!(
                        "解析站返回错误（{}）",
                        if code.is_empty() { "未知" } else { code.as_str() }
                    );
                }
                // Do not echo a password if an upstream error happens to contain it.
                message = message.replace(&password, "[已隐藏]");
                return Err(AppError::new(format!(
                    "百度公益解析：{message}，可切换为“账号下载”"
                )));
            }
            return Ok(response);
        }
        Err(AppError::new("公益解析密码更新失败，可切换为“账号下载”"))
    }

    async fn send(
        &self,
        operation: &str,
        body: &Json,
        password: &str,
    ) -> AppResult<(HttpResult, Option<Json>)> {
        let mut payload = body.clone();
        payload.insert("parse_password".into(), json!(password));
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), REQUEST_UA.to_string());
        headers.insert("Accept".to_string(), "application/json".to_string());
        headers.insert("Origin".to_string(), PUBLIC_PARSER_SITE.to_string());
        headers.insert(
            "Referer".to_string(),
            format!("{PUBLIC_PARSER_SITE}/user/parse"),
        );
        let url = format!("{PUBLIC_PARSER_SITE}/api/v1/user/parse/{operation}");
        let result = self
            .http
            .request(
                "POST",
                &url,
                Some(RequestBody::Text(serde_json::to_string(&payload).unwrap_or_default())),
                &headers,
                false,
                Some("application/json;charset=utf-8"),
            )
            .await?;
        require(
            result.body.len() <= 8 * 1024 * 1024,
            "百度公益解析响应过大，请缩小目录范围",
        )?;
        let response = result.json().ok();
        Ok((result, response))
    }

    async fn file_list(
        &self,
        link: &ParsedLink,
        parent: &str,
        grant: Option<&str>,
    ) -> AppResult<Json> {
        require(
            parent.starts_with('/'),
            "百度分享文件夹路径无效，请重新解析",
        )?;
        let surl = self.surl(link)?;
        let body = as_json(&json!({
            "url": format!("https://pan.baidu.com/s/{surl}"),
            "surl": surl,
            "pwd": link.passcode.clone().unwrap_or_default(),
            "dir": parent,
        }));
        let response = self.request("get_file_list", &body, grant).await?;
        let data = response.obj("data");
        let has_list = matches!(data.get("list"), Some(Value::Array(_)));
        require(has_list, "百度公益解析未返回文件列表，请稍后重试")?;
        Ok(data)
    }

    fn files(&self, data: &Json, parent: &str, scope: &str) -> AppResult<Vec<CloudFile>> {
        let mut files: Vec<CloudFile> = Vec::new();
        let mut dlinks: HashMap<String, String> = HashMap::new();
        let mut seen: HashSet<String> = HashSet::new();
        static MD5: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let md5_re = MD5.get_or_init(|| Regex::new(r"^[a-fA-F0-9]{32}$").unwrap());
        for entry in data.list("list") {
            let id = entry.str("fs_id");
            let mut name = entry.str("server_filename");
            if name.is_empty() {
                name = entry.str("filename");
            }
            let directory = entry.integer("isdir") == 1
                || entry.boolean("isdir")
                || entry.integer("is_dir") == 1
                || entry.boolean("is_dir");
            let path = entry.str("path");
            require(
                !id.is_empty() && !name.is_empty() && (!directory || path.starts_with('/')),
                "公益解析文件信息不完整，请重新解析",
            )?;
            if !seen.insert(id.clone()) {
                continue;
            }
            if !directory {
                let dlink = match entry.get("dlink") {
                    Some(Value::String(value)) => value.clone(),
                    _ => String::new(),
                };
                dlinks.insert(id.clone(), dlink);
            }
            let hash = entry.str("md5");
            let has_hash = md5_re.is_match(&hash);
            let modified = {
                let mtime = entry.str("server_mtime");
                if mtime.is_empty() {
                    entry.str("local_mtime")
                } else {
                    mtime
                }
            };
            let mut file = CloudFile::new(id.clone(), name)
                .size(entry.integer("size"))
                .directory(directory)
                .parent(parent.to_string())
                .token(path)
                .modified(modified);
            if has_hash {
                file = file.hash("md5", hash.to_lowercase());
            }
            files.push(file);
        }
        // Signed source hints stay in a bounded memory cache. Restored tasks and
        // expired entries reload the selected directory before requesting a link.
        let key = (scope.to_string(), parent.to_string());
        {
            let mut cache = self.file_dlinks.lock().unwrap();
            cache.retain(|(existing, _)| existing != &key);
            cache.push_back((
                key,
                FileDlinkEntry {
                    expires_at: (self.clock)() + Duration::minutes(10),
                    links: dlinks,
                },
            ));
            while cache.len() > 16 {
                cache.pop_front();
            }
        }
        Ok(files)
    }

    fn file_scope(&self, session: &BrowseSession) -> AppResult<String> {
        let initial = session.meta("parserInitialList");
        if !initial.is_empty() {
            return Ok(initial);
        }
        Ok(format!(
            "{}:{}",
            session.meta("parserSiteId"),
            self.link(session)?.url
        ))
    }

    async fn file_dlink(&self, session: &BrowseSession, file: &CloudFile) -> AppResult<String> {
        let parent = if file.parent_id.is_empty() {
            "/".to_string()
        } else {
            file.parent_id.clone()
        };
        let scope = self.file_scope(session)?;
        let key = (scope, parent.clone());
        let cached_valid = {
            let cache = self.file_dlinks.lock().unwrap();
            cache
                .iter()
                .find(|(existing, _)| existing == &key)
                .map(|(_, entry)| {
                    entry.expires_at > (self.clock)() && entry.links.contains_key(&file.id)
                })
                .unwrap_or(false)
        };
        if !cached_valid {
            let initial = session.meta("parserInitialList");
            {
                let mut lists = self.initial_lists.lock().unwrap();
                lists.retain(|(id, _)| id != &initial);
            }
            self.list(session, &parent).await?;
        }
        let cache = self.file_dlinks.lock().unwrap();
        Ok(cache
            .iter()
            .find(|(existing, _)| existing == &key)
            .and_then(|(_, entry)| entry.links.get(&file.id).cloned())
            .unwrap_or_default())
    }

    pub async fn open_share(
        &self,
        link: &ParsedLink,
        _parser_site_id: Option<&str>,
        password_grant: Option<&str>,
    ) -> AppResult<BrowseSession> {
        require(
            link.platform == Some(CloudPlatform::Baidu),
            "该网盘暂无可用公益通道，请切换常规解析",
        )?;
        let data = self.file_list(link, "/", password_grant).await?;
        require(
            !data.str("uk").is_empty() && !data.str("shareid").is_empty(),
            "百度公益解析缺少分享信息，请重新解析",
        )?;
        let initial_id = new_id();
        let files = self.files(&data, "/", &initial_id)?;
        {
            let mut lists = self.initial_lists.lock().unwrap();
            lists.push_back((initial_id.clone(), files));
            while lists.len() > 16 {
                lists.pop_front();
            }
        }
        let title = {
            let value = data.str("title");
            if value.is_empty() {
                "百度分享".to_string()
            } else {
                value
            }
        };
        let mut session = BrowseSession::new(CloudPlatform::Baidu, BrowseMode::Share, title, "/");
        session.metadata.insert(
            BaiduShareRoute::METADATA_KEY.to_string(),
            BaiduShareRoute::PublicParser.key().to_string(),
        );
        session.metadata.insert(
            "shortId".to_string(),
            link.share_id.clone().unwrap_or_default(),
        );
        session.metadata.insert("shareId".to_string(), data.str("shareid"));
        session.metadata.insert("uk".to_string(), data.str("uk"));
        session.metadata.insert("sekey".to_string(), data.str("randsk"));
        session
            .metadata
            .insert("parserInitialList".to_string(), initial_id);
        if let Some(grant) = password_grant {
            if !grant.is_empty() {
                session
                    .metadata
                    .insert("parserPasswordGrant".to_string(), grant.to_string());
            }
        }
        session.source_link = Some(link.clone());
        Ok(session)
    }

    fn link(&self, session: &BrowseSession) -> AppResult<ParsedLink> {
        let link = session.source_link.clone();
        let valid = BaiduShareRoute::uses_public_parser(session)
            && link
                .as_ref()
                .map(|l| l.platform == Some(session.platform))
                .unwrap_or(false);
        require(valid, "原分享信息缺失，请重新解析")?;
        Ok(link.unwrap())
    }

    pub async fn ensure_password(&self, session: &BrowseSession) -> AppResult<()> {
        if !session.meta("parserRuleBundle").is_empty() {
            return Err(AppError::new("当前安装包未配置规则服务，请重新解析分享"));
        }
        let grant = session.meta("parserPasswordGrant");
        let grant = if grant.is_empty() { None } else { Some(grant) };
        self.password(grant.as_deref()).await.map(|_| ())
    }

    pub async fn list(&self, session: &BrowseSession, parent: &str) -> AppResult<Vec<CloudFile>> {
        let link = self.link(session)?;
        if parent == "/" {
            let initial = session.meta("parserInitialList");
            let mut lists = self.initial_lists.lock().unwrap();
            if let Some(index) = lists.iter().position(|(id, _)| id == &initial) {
                let (_, cached) = lists.remove(index).unwrap();
                return Ok(cached);
            }
        }
        if !session.meta("parserRuleBundle").is_empty() {
            return Err(AppError::new("当前安装包未配置规则服务，请重新解析分享"));
        }
        let grant = session.meta("parserPasswordGrant");
        let grant = if grant.is_empty() { None } else { Some(grant) };
        let data = self
            .file_list(&link, parent, grant.as_deref())
            .await?;
        let scope = self.file_scope(session)?;
        self.files(&data, parent, &scope)
    }

    pub async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
    ) -> AppResult<DownloadSpec> {
        let _guard = self.download_gate.lock().await;
        let link = self.link(session)?;
        require(!file.is_directory, "文件夹不能直接下载")?;
        if !session.meta("parserRuleBundle").is_empty() {
            return Err(AppError::new("当前安装包未配置规则服务，请重新解析分享"));
        }
        let file_id = file
            .id
            .parse::<i64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| AppError::new("百度文件标识无效，请重新解析"))?;
        let parent = if file.parent_id.is_empty() {
            "/".to_string()
        } else {
            file.parent_id.clone()
        };
        require(
            parent.starts_with('/'),
            "百度分享文件夹路径无效，请重新解析",
        )?;
        let dlink = self.file_dlink(session, file).await?;
        let surl = self.surl(&link)?;
        let grant = session.meta("parserPasswordGrant");
        let grant = if grant.is_empty() { None } else { Some(grant) };
        let body = as_json(&json!({
            "randsk": session.meta("sekey"),
            "uk": session.meta("uk"),
            "shareid": session.meta("shareId"),
            "fs_id": [file_id],
            "dlink": if dlink.is_empty() { json!([]) } else { json!([dlink]) },
            "surl": surl,
            "dir": parent,
            "pwd": link.passcode.clone().unwrap_or_default(),
            "token": "guest",
            "download_folder": 0,
        }));
        let response = self
            .request("get_download_links", &body, grant.as_deref())
            .await?;
        let entries = response.list("data");
        let item = entries
            .iter()
            .find(|entry| entry.str("fs_id") == file.id)
            .cloned();
        let Some(item) = item else {
            return Err(AppError::new(
                "百度公益解析返回的文件不一致，请重新解析",
            ));
        };
        let urls: Vec<String> = item
            .get("urls")
            .and_then(|value| value.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|value| value.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let uri = urls
            .iter()
            .filter_map(|value| url::Url::parse(value).ok())
            .find(|uri| {
                let host = uri.host_str().unwrap_or("").to_lowercase();
                matches!(uri.scheme(), "http" | "https")
                    && uri.username().is_empty()
                    && uri.password().is_none()
                    && uri.fragment().is_none()
                    && ["baidu.com", "baidupcs.com", "baidubce.com"]
                        .iter()
                        .any(|domain| {
                            host == *domain || host.ends_with(&format!(".{domain}"))
                        })
            });
        let Some(uri) = uri else {
            return Err(AppError::new(
                "百度公益解析没有返回有效下载地址，可切换为“账号下载”",
            ));
        };
        // Live responses use "ua"; older site versions used "user_agent".
        let mut ua = item.str("ua");
        if ua.is_empty() {
            ua = item.str("user_agent");
        }
        if ua.is_empty() {
            ua = FALLBACK_DOWNLOAD_UA.to_string();
        }
        require(
            ua.chars().count() <= 1024
                && !ua.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}'),
            "百度公益解析返回的下载参数无效",
        )?;
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), ua);
        headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        let mut spec = DownloadSpec::new(uri.to_string(), file.name.clone());
        spec.headers = headers;
        spec.expected_size = file.size;
        spec.checksum_type = file.hash_type.clone();
        spec.checksum_value = file.hash_value.clone();
        spec.profile = Some(BaiduShareRoute::PUBLIC_DOWNLOAD_PROFILE.to_string());
        Ok(spec)
    }

    /// Exposed so callers can build the public-parser request body the same
    /// way the Dart implementation does (used by tests and diagnostics).
    pub fn form_body(values: &Json) -> String {
        form_from_json(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::models::ParsedLink;
    use wenxi_core::models::LinkKind;

    fn parser() -> BaiduPublicParser {
        BaiduPublicParser::new(
            JsonHttp::new(),
            Arc::new(BaiduPublicPasswords::new(JsonHttp::new(), None)),
        )
    }

    fn link() -> ParsedLink {
        ParsedLink::new("fixture", "https://pan.baidu.com/s/1abc", LinkKind::CloudShare)
            .with_platform(Some(CloudPlatform::Baidu))
            .with_share_id(Some("abc".into()))
            .with_passcode(Some("1234".into()))
    }

    #[test]
    fn surl_requires_baidu_share_kind_and_short_id() {
        let parser = parser();
        assert_eq!(parser.surl(&link()).unwrap(), "1abc");
        let mut missing = link();
        missing.share_id = None;
        assert_eq!(
            parser.surl(&missing).unwrap_err().message,
            "百度分享链接不完整，请重新解析"
        );
        let mut other = link();
        other.platform = Some(CloudPlatform::Quark);
        assert!(parser.surl(&other).is_err());
        let mut bad = link();
        bad.share_id = Some("a/b".into());
        assert!(parser.surl(&bad).is_err());
    }

    #[test]
    fn files_extracts_metadata_and_caches_dlinks() {
        let parser = parser();
        let data = as_json(&json!({
            "list": [
                {
                    "fs_id": "101",
                    "server_filename": "视频.mp4",
                    "isdir": 0,
                    "size": 42,
                    "path": "/视频.mp4",
                    "dlink": "https://d.pcs.baidu.com/file/1",
                    "md5": "900150983CD24FB0D6963F7D28E17F72",
                    "server_mtime": 1700000000
                },
                {
                    "fs_id": "101",
                    "server_filename": "重复",
                    "isdir": 0
                },
                {
                    "fs_id": "/目录",
                    "filename": "目录",
                    "isdir": "1",
                    "path": "/目录",
                    "local_mtime": 1700000001
                }
            ]
        }));
        let files = parser.files(&data, "/", "scope-1").unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].id, "101");
        assert_eq!(files[0].hash_type.as_deref(), Some("md5"));
        assert_eq!(
            files[0].hash_value.as_deref(),
            Some("900150983cd24fb0d6963f7d28e17f72")
        );
        assert_eq!(files[0].modified_at, "1700000000");
        assert!(files[1].is_directory);
        assert_eq!(files[1].id, "/目录");
        assert_eq!(files[1].modified_at, "1700000001");
        let cache = parser.file_dlinks.lock().unwrap();
        assert_eq!(
            cache
                .front()
                .and_then(|(_, entry)| entry.links.get("101"))
                .map(String::as_str),
            Some("https://d.pcs.baidu.com/file/1")
        );
    }

    #[test]
    fn files_rejects_incomplete_entries() {
        let parser = parser();
        let data = as_json(&json!({
            "list": [{"fs_id": "", "server_filename": "x", "isdir": 0}]
        }));
        assert_eq!(
            parser.files(&data, "/", "scope").unwrap_err().message,
            "公益解析文件信息不完整，请重新解析"
        );
        let dir = as_json(&json!({
            "list": [{"fs_id": "1", "server_filename": "x", "isdir": 1, "path": "relative"}]
        }));
        assert!(parser.files(&dir, "/", "scope").is_err());
    }

    #[tokio::test]
    async fn missing_password_requires_manual_entry() {
        let parser = parser();
        let error = parser.password(None).await.unwrap_err();
        assert_eq!(error.message, "当前通道需要补充解析密码");
        parser.set_static_password(Some("测试口令".into()));
        let (password, manual) = parser.password(None).await.unwrap();
        assert_eq!(password, "测试口令");
        assert!(manual);
        parser.set_static_password(None);
        assert!(parser.password(None).await.is_err());
    }

    #[tokio::test]
    async fn static_provider_rejects_matching_password() {
        let provider = Arc::new(StaticPublicPasswordProvider::new("口令"));
        assert_eq!(
            provider.password("mf_dg22", None).await.unwrap().as_deref(),
            Some("口令")
        );
        provider.reject("mf_dg22", "other", None).await;
        assert_eq!(
            provider.password("mf_dg22", None).await.unwrap().as_deref(),
            Some("口令")
        );
        provider.reject("mf_dg22", "口令", None).await;
        assert_eq!(provider.password("mf_dg22", None).await.unwrap(), None);
    }
}
