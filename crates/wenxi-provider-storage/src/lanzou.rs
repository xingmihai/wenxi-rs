//! Port of `lib/data/providers/lanzou.dart` and `uploads/lanzou_upload.dart`.
//!
//! Public share parsing (including UA rotation and acw_sc__v2 challenge) and
//! authenticated personal file management.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::links::LinkParser;
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudFilePage,
    CloudPlatform, Credential, DownloadSpec, LinkKind, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgressCallback};
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use crate::common::*;
use crate::hash::sha256_hex;
use crate::lanzou_protocol::{lanzou_challenge_cookie, LanzouPage};

const PERSONAL_BASE: &str = "https://pc.woozooo.com";
const CACHE_LIFETIME_MS: i64 = 15 * 60 * 1000;

enum FlowError {
    App(AppError),
    UaBlocked,
    LinkExpired,
}

impl From<AppError> for FlowError {
    fn from(value: AppError) -> Self {
        Self::App(value)
    }
}

struct LanzouTransport {
    http: JsonHttp,
    cookies: Mutex<LoginCookieJar>,
    identity: UaIdentity,
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

impl LanzouTransport {
    fn new(http: JsonHttp, share: &Url, identity: UaIdentity) -> Self {
        let host = share.host_str().unwrap_or("").to_string();
        let parts: Vec<&str> = host.split('.').collect();
        let base = if parts.len() >= 2 {
            parts[parts.len() - 2..].join(".")
        } else {
            host.clone()
        };
        let jar = LoginCookieJar::new(&[host.as_str(), base.as_str()]);
        Self { http, cookies: Mutex::new(jar), identity }
    }

    fn headers(&self, uri: &Url, referer: &Url) -> HashMap<String, String> {
        let cookie = self.cookies.lock().unwrap().header(uri);
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), self.identity.value().to_string());
        headers.insert("Referer".to_string(), referer.as_str().to_string());
        if !cookie.is_empty() {
            headers.insert("Cookie".to_string(), cookie);
        }
        headers
    }

    fn set_cookie(&self, uri: &Url, name: &str, value: &str) {
        self.cookies.lock().unwrap().set_cookie(uri, name, value);
    }

    async fn request(
        &self,
        method: &str,
        uri: &Url,
        referer: &Url,
        body: Option<String>,
        peek: bool,
        raw_url: Option<&str>,
    ) -> AppResult<HttpResult> {
        self.http.checkpoint()?;
        if let Some(host) = uri.host_str() {
            self.cookies.lock().unwrap().allow(host);
        }
        let target = raw_url
            .map(|v| v.to_string())
            .unwrap_or_else(|| uri.to_string());
        let result = if peek {
            self.http
                .peek(&target, &self.headers(uri, referer), 8192, false)
                .await?
        } else {
            let mut headers = self.headers(uri, referer);
            if body.is_some() {
                headers.insert("Origin".to_string(), origin_of(referer));
                headers.insert("X-Requested-With".to_string(), "XMLHttpRequest".to_string());
            }
            let content_type = if body.is_some() {
                Some("application/x-www-form-urlencoded; charset=utf-8")
            } else {
                None
            };
            let request_body = body.clone().map(RequestBody::Text);
            let path = uri.path();
            let read = method == "POST"
                && (path.ends_with("/ajaxm.php")
                    || path.ends_with("/ajaxfile.php")
                    || path.ends_with("/ajaxfiles.php")
                    || path.ends_with("/filemoreajax.php"));
            if read {
                self.http
                    .read_request(method, &target, request_body, &headers, false, content_type)
                    .await?
            } else {
                self.http
                    .request(method, &target, request_body, &headers, false, content_type)
                    .await?
            }
        };
        self.http.checkpoint()?;
        self.cookies.lock().unwrap().absorb(uri, &result.headers);
        Ok(result)
    }

    async fn page(&self, start: Url, referer: &Url) -> Result<(Url, HttpResult), FlowError> {
        let mut uri = start;
        let mut challenges: HashSet<String> = HashSet::new();
        for _ in 0..8 {
            let response = self.request("GET", &uri, referer, None, false, None).await?;
            if is_redirect(response.status) {
                let location = response.header("location").trim().to_string();
                require(!location.is_empty(), "蓝奏页面跳转信息不完整")?;
                let joined = uri
                    .join(&location)
                    .map_err(|_| AppError::new("蓝奏页面跳转信息不完整"))?;
                uri = share_uri(joined.as_str())?;
                continue;
            }
            require(
                text_len(&response.body) <= 1024 * 1024,
                "蓝奏分享页面过大或异常",
            )?;
            if let Some(challenge) = lanzou_challenge_cookie(&response.body) {
                let host = uri.host_str().unwrap_or("").to_string();
                require(
                    challenges.insert(host),
                    "蓝奏需要进一步验证，请在分享页完成验证后重试",
                )?;
                self.set_cookie(&uri, "acw_sc__v2", &challenge);
                continue;
            }
            require(response.status != 429, "蓝奏请求过于频繁，请稍后再试")?;
            if response.status == 403 {
                return Err(FlowError::UaBlocked);
            }
            require(response.successful(), "蓝奏分享页面无法访问，请确认链接后重试")?;
            return Ok((uri, response));
        }
        Err(FlowError::App(AppError::new(
            "蓝奏页面跳转次数过多，请重新解析",
        )))
    }
}

#[derive(Clone)]
struct LanzouLanding {
    uri: Url,
    page: LanzouPage,
    transport: Arc<LanzouTransport>,
}

#[derive(Clone)]
struct LanzouShare {
    name: String,
    display_size: i64,
    jump: String,
    referer: Url,
    transport: Arc<LanzouTransport>,
    expires: i64,
}

#[derive(Clone)]
struct LanzouFolder {
    name: String,
    files: Vec<CloudFile>,
    batch: Vec<CloudFile>,
    landing: LanzouLanding,
    next_page: i64,
    complete: bool,
    expires: i64,
    initial_list: bool,
}

struct PagedState {
    folder: LanzouFolder,
    pages: HashMap<i64, CloudFilePage>,
}

struct LanzouPagedFolder {
    key: String,
    state: Mutex<PagedState>,
    gate: tokio::sync::Mutex<()>,
}

fn download_uri(value: &str) -> AppResult<Url> {
    let mut uri =
        Url::parse(value).map_err(|_| AppError::new("蓝奏返回了无效的下载地址"))?;
    let valid = matches!(uri.scheme(), "http" | "https")
        && uri.host_str().map(|host| host.contains('.')).unwrap_or(false)
        && uri.username().is_empty()
        && uri.password().is_none()
        && matches!(uri.port_or_known_default(), Some(80) | Some(443))
        && !value.chars().any(|c| c <= ' ' || c == '\u{7f}');
    require(valid, "蓝奏返回了无效的下载地址")?;
    if uri.scheme() == "http" {
        let _ = uri.set_scheme("https");
        let _ = uri.set_port(Some(443));
    }
    Ok(uri)
}

fn share_uri(value: &str) -> AppResult<Url> {
    let mut uri = download_uri(value)?;
    require(
        CloudPlatform::from_host(uri.host_str().unwrap_or("")) == Some(CloudPlatform::Lanzou),
        "不是有效的蓝奏分享地址",
    )?;
    uri.set_fragment(None);
    Ok(uri)
}

fn download_url(value: &str) -> AppResult<String> {
    let uri = download_uri(value)?;
    let prefix = Regex::new(r"(?i)^https?://[^/?#]+").unwrap();
    let matched = prefix
        .find(value)
        .ok_or_else(|| AppError::new("蓝奏返回了无效的下载地址"))?;
    let suffix = value[matched.end()..].split('#').next().unwrap_or("");
    LinkParser::normalize(&format!("{}{}", origin_of(&uri), suffix))
}

fn download_api_uri(referer: &Url, endpoint: &str) -> AppResult<Url> {
    let joined = referer
        .join(endpoint)
        .map_err(|_| AppError::new("蓝奏下载接口地址异常，请重新解析"))?;
    let uri = download_uri(joined.as_str())?;
    let origin = origin_of(&uri);
    let allowed_origin = origin == origin_of(referer)
        || origin == "https://apifile.woozooo.com"
        || origin == "https://apifile.lanzouw.com";
    let file_count = uri.query_pairs().filter(|(key, _)| key == "file").count();
    require(
        allowed_origin
            && matches!(uri.path(), "/ajaxm.php" | "/ajaxfile.php" | "/ajaxfiles.php")
            && uri.fragment().is_none()
            && file_count == 1,
        "蓝奏下载接口地址异常，请重新解析",
    )?;
    Ok(uri)
}

fn redirect_url(base: &str, location: &str) -> AppResult<String> {
    require(!location.is_empty(), "蓝奏下载跳转信息不完整")?;
    if Regex::new(r"(?i)^https?://").unwrap().is_match(location) {
        return download_url(location);
    }
    if location.starts_with("//") {
        return download_url(&format!("https:{location}"));
    }
    require(
        !Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:").unwrap().is_match(location),
        "蓝奏下载跳转地址无效",
    )?;
    let base_uri = Url::parse(base).map_err(|_| AppError::new("蓝奏下载跳转地址无效"))?;
    let origin = origin_of(&base_uri);
    let prefix = Regex::new(r"(?i)^https?://[^/?#]+").unwrap();
    let matched = prefix
        .find(base)
        .ok_or_else(|| AppError::new("蓝奏下载跳转地址无效"))?;
    let base_path = base[matched.end()..]
        .split(|c| c == '?' || c == '#')
        .next()
        .unwrap_or("");
    if location.starts_with('?') {
        return download_url(&format!("{origin}{base_path}{location}"));
    }
    if location.starts_with('#') {
        return download_url(base);
    }
    let tail_index = location.find(|c| c == '?' || c == '#');
    let path = tail_index.map(|i| &location[..i]).unwrap_or(location);
    let tail = tail_index.map(|i| &location[i..]).unwrap_or("");
    let directory = match base_path.rfind('/') {
        Some(pos) => &base_path[..=pos],
        None => "/",
    };
    let merged = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{directory}{path}")
    };
    let mut segments: Vec<&str> = Vec::new();
    for segment in merged.split('/') {
        if segment == ".." {
            if segments.len() > 1 {
                segments.pop();
            }
        } else if segment != "." {
            segments.push(segment);
        }
    }
    if merged.ends_with("/.") || merged.ends_with("/..") {
        segments.push("");
    }
    download_url(&format!("{origin}{}{tail}", segments.join("/")))
}

fn folder_address(uri: &Url) -> String {
    format!("{}{}", origin_of(uri), uri.path().trim_end_matches('/'))
}

fn entry_name(value: &str) -> AppResult<String> {
    let name = strip_control_chars(value).trim().to_string();
    require(
        !name.is_empty() && text_len(&name) <= 1024,
        "蓝奏未返回有效名称，请刷新列表",
    )?;
    Ok(name)
}

impl LanzouShare {
    async fn download_target(&self) -> Result<(String, i64), FlowError> {
        let mut url = self.jump.clone();
        let mut visited: HashSet<String> = HashSet::new();
        let mut challenges: HashSet<String> = HashSet::new();
        let mut confirmations: HashSet<String> = HashSet::new();
        if let Ok(jump_uri) = Url::parse(&self.jump) {
            self.transport.set_cookie(&jump_uri, "down_ip", "1");
        }
        for _ in 0..8 {
            let uri = Url::parse(&url).map_err(|_| AppError::new("蓝奏下载地址暂时不可用，请稍后重试"))?;
            require(
                visited.insert(url.clone()),
                "蓝奏下载地址循环跳转，请重新解析",
            )?;
            let mut response = self
                .transport
                .request("HEAD", &uri, &self.referer, None, false, Some(&url))
                .await?;
            require(response.status != 429, "蓝奏下载请求过于频繁，请稍后再试")?;
            if !is_redirect(response.status)
                && (!response.successful()
                    || is_html(&response)
                    || response.header("content-type").is_empty())
            {
                response = self
                    .transport
                    .request("GET", &uri, &self.referer, None, true, Some(&url))
                    .await?;
            }
            if is_redirect(response.status) {
                let location = response.header("location").trim().to_string();
                require(!location.is_empty(), "蓝奏下载跳转信息不完整")?;
                url = redirect_url(&url, &location)?;
                continue;
            }
            if matches!(response.status, 403 | 404 | 410) {
                return Err(FlowError::LinkExpired);
            }
            require(response.status != 429, "蓝奏下载请求过于频繁，请稍后再试")?;
            require(response.successful(), "蓝奏下载地址暂时不可用，请稍后重试")?;
            if let Some(challenge) = lanzou_challenge_cookie(&response.body) {
                let host = uri.host_str().unwrap_or("").to_string();
                require(
                    challenges.insert(host),
                    "蓝奏需要进一步验证，请在分享页完成验证后重试",
                )?;
                self.transport.set_cookie(&uri, "acw_sc__v2", &challenge);
                visited.remove(&url);
                continue;
            }
            if is_html(&response) {
                let fields = LanzouPage::new(&response.body).download_confirmation();
                let host = uri.host_str().unwrap_or("").to_string();
                let fields = fields.ok_or_else(|| {
                    AppError::new(
                        "蓝奏返回的是验证页面，未创建下载任务，请在分享页完成验证后重试",
                    )
                })?;
                require(
                    confirmations.insert(host),
                    "蓝奏返回的是验证页面，未创建下载任务，请在分享页完成验证后重试",
                )?;
                tokio::time::sleep(Duration::from_secs(2)).await;
                self.transport.http.checkpoint()?;
                let ajax = uri
                    .join("ajax.php")
                    .map_err(|_| AppError::new("蓝奏下载验证服务暂时不可用，请稍后重试"))?;
                let body = dart_form(
                    &fields
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.clone()))
                        .collect::<Vec<_>>(),
                );
                let confirmation = self
                    .transport
                    .request("POST", &ajax, &uri, Some(body), false, None)
                    .await?;
                require(
                    confirmation.successful() && text_len(&confirmation.body) <= 65536,
                    "蓝奏下载验证服务暂时不可用，请稍后重试",
                )?;
                let checked = confirmation.json().map_err(|_| {
                    AppError::new("蓝奏需要进一步验证，请在分享页完成验证后重试")
                })?;
                let checked_url = checked.str("url");
                require(
                    checked.integer("zt") == 1 && !checked_url.is_empty(),
                    "蓝奏需要进一步验证，请在分享页完成验证后重试",
                )?;
                require(
                    checked_url != "?SignError",
                    "蓝奏下载验证已过期，请重新解析",
                )?;
                url = redirect_url(&url, &checked_url)?;
                continue;
            }
            let range_re = Regex::new(r"(?i)^bytes\s+\d+-\d+/(\d+)$").unwrap();
            let size = match range_re.captures(&response.header("content-range")) {
                Some(caps) => caps[1].parse::<i64>().unwrap_or(0),
                None => {
                    if response.status == 200 {
                        response.header("content-length").parse::<i64>().unwrap_or(0)
                    } else {
                        0
                    }
                }
            };
            return Ok((url, if size > 0 { size } else { 0 }));
        }
        Err(FlowError::App(AppError::new(
            "蓝奏下载跳转次数过多，请重新解析",
        )))
    }
}

fn is_html(response: &HttpResult) -> bool {
    let disposition = response.header("content-disposition");
    let attachment = Regex::new(r"(?i)attachment|filename\s*=")
        .unwrap()
        .is_match(&disposition);
    let content_type = response.header("content-type").to_lowercase();
    !attachment
        && (content_type.contains("text/html")
            || Regex::new(r"(?i)^\s*(?:<!doctype\s+html|<html|<script)")
                .unwrap()
                .is_match(&response.body))
}

const LOGIN_DOMAINS: [&str; 4] = [
    "woozooo.com",
    "accounts.woozooo.com",
    "pc.woozooo.com",
    "up.woozooo.com",
];

fn checked_login_uri(uri: &Url) -> AppResult<()> {
    require(
        uri.scheme() == "https"
            && uri
                .host_str()
                .map(|host| LOGIN_DOMAINS.contains(&host))
                .unwrap_or(false)
            && uri.username().is_empty()
            && uri.password().is_none()
            && uri.port_or_known_default() == Some(443),
        "蓝奏登录跳转地址异常，请切换网页登录",
    )
}

async fn lanzou_login_request(
    http: &JsonHttp,
    jar: &mut LoginCookieJar,
    method: &str,
    uri: &Url,
    referer: &Url,
    body: Option<String>,
) -> AppResult<HttpResult> {
    checked_login_uri(uri)?;
    for attempt in 0..2 {
        http.checkpoint()?;
        let cookie = jar.header(uri);
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Referer".to_string(), referer.as_str().to_string());
        if !cookie.is_empty() {
            headers.insert("Cookie".to_string(), cookie);
        }
        if body.is_some() {
            headers.insert(
                "Origin".to_string(),
                "https://accounts.woozooo.com".to_string(),
            );
            headers.insert("X-Requested-With".to_string(), "XMLHttpRequest".to_string());
        }
        let response = http
            .request(
                method,
                uri.as_str(),
                body.clone().map(RequestBody::Text),
                &headers,
                false,
                if body.is_some() {
                    Some("application/x-www-form-urlencoded; charset=utf-8")
                } else {
                    None
                },
            )
            .await?;
        http.checkpoint()?;
        require(
            text_len(&response.body) <= 1024 * 1024,
            "蓝奏登录响应异常，请切换网页登录",
        )?;
        require(response.status != 429, "蓝奏登录请求频繁，请稍后重试")?;
        require(
            response.successful() || matches!(response.status, 301 | 302 | 303 | 307 | 308),
            "蓝奏登录服务暂不可用，请稍后重试或切换网页登录",
        )?;
        jar.absorb(uri, &response.headers);
        if let Some(challenge) = lanzou_challenge_cookie(&response.body) {
            require(
                attempt == 0,
                "蓝奏登录需要网页验证，请切换网页登录后完成验证",
            )?;
            jar.set_cookie(uri, "acw_sc__v2", &challenge);
            continue;
        }
        return Ok(response);
    }
    Err(AppError::new("蓝奏登录需要网页验证，请切换网页登录"))
}

fn login_redirect(response: &HttpResult) -> Option<String> {
    if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
        let location = response.header("location").trim().to_string();
        return if location.is_empty() { None } else { Some(location) };
    }
    let script = LanzouPage::new(&response.body).script;
    let assign = Regex::new(
        r#"(?s)\b(?:(?:window|document|top|self)\s*\.\s*)?location\s*(?:\.\s*href\s*)?=\s*(?:'([^']*)'|"([^"]*)")"#,
    )
    .unwrap();
    let call = Regex::new(
        r#"(?s)\b(?:(?:window|document|top|self)\s*\.\s*)?location\s*\.\s*(?:replace|assign)\s*\(\s*(?:'([^']*)'|"([^"]*)")"#,
    )
    .unwrap();
    let caps = assign.captures(&script).or_else(|| call.captures(&script))?;
    let raw = caps
        .get(1)
        .or_else(|| caps.get(2))
        .map(|matched| matched.as_str().to_string())?;
    let target = raw.replace("\\/", "/").replace("&amp;", "&");
    if target.is_empty() {
        None
    } else {
        Some(target)
    }
}

struct LanzouAccountContext {
    cookie: String,
    parameters: Vec<(String, String)>,
    verified_files: Option<Json>,
}

pub struct LanzouConnector {
    http: JsonHttp,
    cache: Mutex<HashMap<String, LanzouShare>>,
    folders: Mutex<HashMap<String, LanzouFolder>>,
    paged_folders: Mutex<HashMap<String, Arc<LanzouPagedFolder>>>,
    next_browse: Mutex<i64>,
}

impl LanzouConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            cache: Mutex::new(HashMap::new()),
            folders: Mutex::new(HashMap::new()),
            paged_folders: Mutex::new(HashMap::new()),
            next_browse: Mutex::new(0),
        }
    }

    fn key(&self, link: &ParsedLink) -> String {
        let payload = serde_json::to_string(&vec![
            link.url.clone(),
            link.passcode.clone().unwrap_or_default(),
        ])
        .unwrap_or_default();
        sha256_hex(payload.as_bytes())
    }

    fn cached(&self, link: &ParsedLink) -> Option<LanzouShare> {
        let key = self.key(link);
        let mut cache = self.cache.lock().unwrap();
        let now = now_millis();
        cache.retain(|_, share| now < share.expires);
        cache.get(&key).cloned()
    }

    fn store_share(&self, link: &ParsedLink, share: LanzouShare) {
        let key = self.key(link);
        let mut cache = self.cache.lock().unwrap();
        cache.remove(&key);
        let now = now_millis();
        cache.retain(|_, value| now < value.expires);
        while cache.len() >= 32 {
            if let Some(first) = cache.keys().next().cloned() {
                cache.remove(&first);
            } else {
                break;
            }
        }
        cache.insert(key, share);
    }

    fn remove_cache_key(&self, key: &str) {
        self.cache.lock().unwrap().remove(key);
    }

    fn folder_key(&self, root: &ParsedLink, link: &ParsedLink) -> String {
        format!("{}:{}", self.key(root), self.key(link))
    }

    fn cached_folder(&self, root: &ParsedLink, link: &ParsedLink) -> Option<LanzouFolder> {
        let key = self.folder_key(root, link);
        let mut folders = self.folders.lock().unwrap();
        let now = now_millis();
        folders.retain(|_, value| now < value.expires);
        folders.get(&key).cloned()
    }

    fn trim_paged_folders(&self, keep: &str) {
        let mut paged = self.paged_folders.lock().unwrap();
        loop {
            let count: usize = paged
                .values()
                .map(|read| read.state.lock().unwrap().folder.files.len())
                .sum();
            if paged.len() > 1 && (paged.len() > 32 || count > 20000) {
                let victim = paged.keys().find(|key| key.as_str() != keep).cloned();
                if let Some(victim) = victim {
                    paged.remove(&victim);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }

    async fn folder_pause(&self, retries: i64) -> AppResult<()> {
        tokio::time::sleep(Duration::from_millis((600 * (retries + 1)) as u64)).await;
        self.http.checkpoint()
    }

    fn folder_id(&self, link: &ParsedLink) -> AppResult<String> {
        let uri = share_uri(&link.url)?;
        require(
            link.platform == Some(CloudPlatform::Lanzou)
                && link.share_id.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
                && LinkParser::share_id(CloudPlatform::Lanzou, uri.as_str()).as_deref()
                    == link.share_id.as_deref(),
            "蓝奏文件夹分享链接无效",
        )?;
        Ok(folder_address(&uri))
    }

    fn folder_link(&self, session: &BrowseSession, parent: &str) -> AppResult<ParsedLink> {
        let root = session
            .source_link
            .as_ref()
            .ok_or_else(|| AppError::new("蓝奏分享会话已失效，请重新解析"))?;
        if parent == session.root_id {
            return Ok(root.clone());
        }
        let uri = share_uri(parent)?;
        let id = LinkParser::share_id(CloudPlatform::Lanzou, uri.as_str());
        require(
            id.is_some() && uri.query().is_none() && uri.fragment().is_none(),
            "蓝奏目录信息无效，请重新解析",
        )?;
        Ok(ParsedLink::new(parent, parent, LinkKind::CloudShare)
            .with_platform(Some(CloudPlatform::Lanzou))
            .with_share_id(id)
            .with_passcode(root.passcode.clone()))
    }

    fn check_session(&self, session: &BrowseSession) -> AppResult<()> {
        self.http.checkpoint()?;
        require(
            session.platform == CloudPlatform::Lanzou
                && session.mode == BrowseMode::Share
                && session
                    .source_link
                    .as_ref()
                    .map(|link| link.platform == Some(CloudPlatform::Lanzou))
                    .unwrap_or(false),
            "蓝奏分享会话已失效，请重新解析",
        )
    }

    async fn landing(
        &self,
        link: &ParsedLink,
        identity: Option<UaIdentity>,
    ) -> AppResult<LanzouLanding> {
        self.http.checkpoint()?;
        let uri = share_uri(&link.url)?;
        require(
            link.platform == Some(CloudPlatform::Lanzou)
                && link.share_id.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
                && LinkParser::share_id(CloudPlatform::Lanzou, uri.as_str()).as_deref()
                    == link.share_id.as_deref(),
            "蓝奏分享链接无效",
        )?;
        let mut identity = identity.unwrap_or_else(UaIdentity::start);
        loop {
            let transport = Arc::new(LanzouTransport::new(
                self.http.clone(),
                &uri,
                identity.clone(),
            ));
            match transport.page(uri.clone(), &uri).await {
                Ok((page_uri, response)) => {
                    return Ok(LanzouLanding {
                        uri: page_uri,
                        page: LanzouPage::new(&response.body),
                        transport,
                    })
                }
                Err(FlowError::UaBlocked) => {
                    if !identity.rotate() {
                        return Err(AppError::new(
                            "蓝奏分享页面被拦截（HTTP 403），请稍后重试",
                        ));
                    }
                }
                Err(FlowError::App(error)) => return Err(error),
                Err(FlowError::LinkExpired) => {
                    return Err(AppError::new("蓝奏分享页面无法访问，请确认链接后重试"))
                }
            }
        }
    }

    async fn resolve(
        &self,
        link: &ParsedLink,
        landing: Option<LanzouLanding>,
    ) -> AppResult<LanzouShare> {
        self.http.checkpoint()?;
        let mut opened = match landing {
            Some(value) => value,
            None => self.landing(link, None).await?,
        };
        loop {
            match self.resolve_opened(link, &opened).await {
                Ok(share) => return Ok(share),
                Err(FlowError::UaBlocked) => {
                    let mut identity = opened.transport.identity.clone();
                    if !identity.rotate() {
                        return Err(AppError::new(
                            "蓝奏解析服务响应异常（HTTP 403），请稍后重试",
                        ));
                    }
                    opened = self.landing(link, Some(identity)).await?;
                }
                Err(FlowError::App(error)) => return Err(error),
                Err(FlowError::LinkExpired) => {
                    return Err(AppError::new("蓝奏下载地址已失效，请稍后重新解析"))
                }
            }
        }
    }

    async fn resolve_opened(
        &self,
        link: &ParsedLink,
        opened: &LanzouLanding,
    ) -> Result<LanzouShare, FlowError> {
        let page_uri = &opened.uri;
        let page = &opened.page;
        let transport = &opened.transport;
        require(!page.unavailable(), "蓝奏文件已取消分享或不存在")?;
        if page.password_required() {
            require(
                link.passcode.as_deref().map(|p| !p.is_empty()).unwrap_or(false),
                "此蓝奏分享需要提取码，请填写后重新解析",
            )?;
        }
        let mut download_page = page.clone();
        let mut referer = page_uri.clone();
        if !page.password_required() && !page.iframe().is_empty() {
            let joined = page_uri
                .join(&page.iframe())
                .map_err(|_| AppError::new("蓝奏下载页面地址异常，请检查分享链接"))?;
            let frame = share_uri(joined.as_str())?;
            require(
                origin_of(&frame) == origin_of(page_uri),
                "蓝奏下载页面地址异常，请检查分享链接",
            )?;
            let (frame_uri, frame_response) = transport.page(frame, page_uri).await?;
            download_page = LanzouPage::new(&frame_response.body);
            referer = frame_uri;
            require(
                !download_page.unavailable(),
                "蓝奏文件已取消分享或不存在",
            )?;
        }
        let fields = download_page.parameters(link.passcode.as_deref())?;
        let mut apis: Vec<Url> = Vec::new();
        for endpoint in download_page.ajax_urls() {
            let api = download_api_uri(&referer, &endpoint)?;
            if !apis.iter().any(|existing| existing.as_str() == api.as_str()) {
                apis.push(api);
            }
        }
        let primary = apis
            .first()
            .ok_or_else(|| AppError::new("蓝奏下载接口地址异常，请重新解析"))?
            .clone();
        require(
            apis.iter()
                .all(|api| api.path() == primary.path() && api.query() == primary.query()),
            "蓝奏下载接口文件信息不一致，请重新解析",
        )?;
        let body = dart_form(
            &fields
                .iter()
                .map(|(key, value)| (key.as_str(), value.clone()))
                .collect::<Vec<_>>(),
        );
        let mut result: Option<HttpResult> = None;
        for api in apis.iter() {
            let response = transport
                .request("POST", api, &referer, Some(body.clone()), false, None)
                .await?;
            self.http.checkpoint()?;
            let status = response.status;
            result = Some(response);
            if status != 403 {
                break;
            }
        }
        let result = result.ok_or_else(|| AppError::new("蓝奏下载接口地址异常，请重新解析"))?;
        if result.status == 403 {
            return Err(FlowError::UaBlocked);
        }
        require(result.status != 429, "蓝奏请求过于频繁，请稍后再试")?;
        require(
            result.successful(),
            format!("蓝奏解析服务响应异常（HTTP {}），请稍后重试", result.status),
        )?;
        require(
            text_len(&result.body) <= 65536,
            "蓝奏解析服务返回内容过大，请稍后重试",
        )?;
        let data = result.json().map_err(|_| {
            AppError::new("蓝奏返回了验证页面，请稍后重试或在分享页完成验证")
        })?;
        if data.integer("zt") != 1 {
            let info = data.str("inf");
            let message = if Regex::new(r"密码|提取码").unwrap().is_match(&info) {
                "蓝奏提取码错误，请检查后重新解析"
            } else if Regex::new(r"不存在|取消|过期|删除").unwrap().is_match(&info) {
                "蓝奏文件已取消分享或不存在"
            } else if Regex::new(r"频繁|次数|稍后").unwrap().is_match(&info) {
                "蓝奏请求过于频繁，请稍后再试"
            } else {
                "蓝奏解析失败，请确认分享链接和提取码后重试"
            };
            return Err(FlowError::App(AppError::new(message)));
        }
        let domain = download_uri(&data.str("dom"))?;
        let path = data.str("url");
        let path_valid = domain.path().replace('/', "").is_empty()
            && domain.query().is_none()
            && !path.is_empty()
            && path != "0"
            && text_len(&path) <= 8192
            && !Regex::new(r"[\s\x00-\x1f]").unwrap().is_match(&path)
            && !path.starts_with('/')
            && !path.contains("://");
        require(path_valid, "蓝奏未返回有效下载地址，请重新解析")?;
        let info = data.get("inf");
        let mut name = match info {
            Some(Value::String(value)) => value.trim().to_string(),
            _ => String::new(),
        };
        if name.is_empty()
            || text_len(&name) > 1024
            || name.contains('<')
            || Regex::new(r"(?i)^(?:0|1|null|undefined|true|false|ok|success|成功)$")
                .unwrap()
                .is_match(&name)
        {
            let page_name = page.name();
            name = if page_name.is_empty() {
                download_page.name()
            } else {
                page_name
            };
        }
        require(!name.is_empty(), "蓝奏未返回文件名称，请重新解析")?;
        let name = strip_control_chars(&name);
        let jump = download_url(&format!("{}/file/{}", origin_of(&domain), path))?;
        let referer_root = page_uri
            .join("/")
            .map_err(|_| AppError::new("蓝奏解析失败，请确认分享链接和提取码后重试"))?;
        let share = LanzouShare {
            name,
            display_size: page.display_size(),
            jump,
            referer: referer_root,
            transport: transport.clone(),
            expires: now_millis() + CACHE_LIFETIME_MS,
        };
        self.http.checkpoint()?;
        self.store_share(link, share.clone());
        Ok(share)
    }

    async fn resolve_folder(
        &self,
        root: &ParsedLink,
        link: &ParsedLink,
        initial_list: bool,
        landing: Option<LanzouLanding>,
        previous: Option<LanzouFolder>,
        page_limit: Option<i64>,
    ) -> AppResult<LanzouFolder> {
        let mut opened = match previous
            .as_ref()
            .map(|folder| folder.landing.clone())
            .or(landing)
        {
            Some(value) => value,
            None => self.landing(link, None).await?,
        };
        loop {
            match self
                .resolve_folder_opened(
                    root,
                    link,
                    initial_list,
                    &opened,
                    previous.as_ref(),
                    page_limit,
                )
                .await
            {
                Ok(folder) => return Ok(folder),
                Err(FlowError::UaBlocked) => {
                    let mut identity = opened.transport.identity.clone();
                    if !identity.rotate() {
                        return Err(AppError::new(
                            "蓝奏文件夹请求被拦截（HTTP 403），请稍后重试",
                        ));
                    }
                    opened = self.landing(link, Some(identity)).await?;
                }
                Err(FlowError::App(error)) => return Err(error),
                Err(FlowError::LinkExpired) => {
                    return Err(AppError::new("蓝奏文件夹请求已失效，请重新解析"))
                }
            }
        }
    }

    async fn resolve_folder_opened(
        &self,
        root: &ParsedLink,
        link: &ParsedLink,
        initial_list: bool,
        landing: &LanzouLanding,
        previous: Option<&LanzouFolder>,
        page_limit: Option<i64>,
    ) -> Result<LanzouFolder, FlowError> {
        self.http.checkpoint()?;
        let parent = self.folder_id(link)?;
        let key = self.folder_key(root, link);
        if previous.is_none() {
            self.folders.lock().unwrap().remove(&key);
        }
        let opened = landing;
        let page_uri = &opened.uri;
        let page = &opened.page;
        let transport = &opened.transport;
        require(!page.unavailable(), "蓝奏文件夹已取消分享或不存在")?;
        let fields = page.folder_parameters(link.passcode.as_deref())?;
        let mut entries: Vec<CloudFile> = Vec::new();
        let mut entry_index: HashMap<String, usize> = HashMap::new();
        let mut batch: Vec<CloudFile> = Vec::new();
        let mut batch_index: HashMap<String, usize> = HashMap::new();
        let upsert = |file: CloudFile,
                          entries: &mut Vec<CloudFile>,
                          entry_index: &mut HashMap<String, usize>,
                          batch: &mut Vec<CloudFile>,
                          batch_index: &mut HashMap<String, usize>| {
            if let Some(index) = entry_index.get(&file.id).copied() {
                entries[index] = file.clone();
            } else {
                entry_index.insert(file.id.clone(), entries.len());
                entries.push(file.clone());
            }
            if let Some(index) = batch_index.get(&file.id).copied() {
                batch[index] = file;
            } else {
                batch_index.insert(file.id.clone(), batch.len());
                batch.push(file);
            }
        };
        if let Some(previous) = previous {
            for file in previous.files.iter() {
                if let Some(index) = entry_index.get(&file.id).copied() {
                    entries[index] = file.clone();
                } else {
                    entry_index.insert(file.id.clone(), entries.len());
                    entries.push(file.clone());
                }
            }
        }
        if previous.is_none() {
            for (url, name) in page.subfolders() {
                require(!url.is_empty(), "蓝奏子文件夹信息不完整，请刷新列表")?;
                let joined = page_uri
                    .join(&url)
                    .map_err(|_| AppError::new("蓝奏子文件夹地址无效，请刷新列表"))?;
                let child_uri = share_uri(joined.as_str())?;
                let id = LinkParser::share_id(CloudPlatform::Lanzou, child_uri.as_str());
                require(id.is_some(), "蓝奏子文件夹地址无效，请刷新列表")?;
                let child_id = folder_address(&child_uri);
                if child_id == parent {
                    continue;
                }
                let file = new_cloud_file(child_id.clone(), entry_name(&name)?)
                    .directory(true)
                    .parent(parent.clone())
                    .token(child_id);
                upsert(
                    file,
                    &mut entries,
                    &mut entry_index,
                    &mut batch,
                    &mut batch_index,
                );
            }
        }
        require(entries.len() <= 10000, "蓝奏文件夹内容过多，请分批解析")?;
        let page_size = page.folder_page_size();
        let mut pg = previous.map(|folder| folder.next_page).unwrap_or(1);
        let mut retries = 0i64;
        let mut _retry_count = 0i64;
        let mut complete = false;
        let mut pages_read = 0i64;
        let filemore = page_uri
            .join("/filemoreajax.php")
            .map_err(|_| AppError::new("蓝奏文件夹列表响应异常，请稍后重试"))?;
        while pg <= 500 {
            if pg > 1 || retries > 0 {
                self.folder_pause(retries).await?;
            }
            let mut body_fields = fields.clone();
            body_fields.push(("pg".to_string(), pg.to_string()));
            let body = dart_form_pairs(&body_fields);
            let result = transport
                .request("POST", &filemore, page_uri, Some(body), false, None)
                .await?;
            if result.status == 403 {
                return Err(FlowError::UaBlocked);
            }
            require(result.status != 429, "蓝奏请求过于频繁，请稍后再试")?;
            require(
                result.successful() && text_len(&result.body) <= 1024 * 1024,
                "蓝奏文件夹列表响应异常，请稍后重试",
            )?;
            let data = result.json().map_err(|_| {
                AppError::new("蓝奏返回了验证页面，请稍后重试或在分享页完成验证")
            })?;
            let status = data.integer("zt");
            if status == 2 {
                complete = true;
                break;
            }
            if status == 3 {
                return Err(FlowError::App(AppError::new(
                    "蓝奏提取码错误，请检查后重新解析",
                )));
            }
            if status == 4 {
                _retry_count += 1;
                retries += 1;
                require(retries <= 2, "蓝奏请求过于频繁，请稍后再试")?;
                continue;
            }
            require(
                status == 1,
                "蓝奏文件夹解析失败，请确认分享链接和提取码后重试",
            )?;
            let rows = data
                .get("text")
                .and_then(|value| value.as_array())
                .ok_or_else(|| AppError::new("蓝奏文件夹列表格式异常，请刷新后重试"))?;
            require(rows.len() <= 10000, "蓝奏文件夹内容过多，请分批解析")?;
            if rows.is_empty() {
                complete = true;
                break;
            }
            let previous_count = entries.len();
            for row in rows {
                require(row.is_object(), "蓝奏文件信息不完整，请刷新列表")?;
                let value = as_json(row);
                let reference = value.str("id");
                let address = if text_len(&reference) <= 8192 {
                    Regex::new(r"^(i[A-Za-z0-9]+)(?:\?[^\s\x00-\x1f\x7f#]*)?$")
                        .unwrap()
                        .captures(&reference)
                } else {
                    None
                };
                require(
                    address.is_some()
                        && !Regex::new(r"%(?![0-9a-fA-F]{2})")
                            .unwrap()
                            .is_match(&reference),
                    "蓝奏文件分享标识无效，请刷新列表",
                )?;
                let id = address.unwrap()[1].to_string();
                let raw_name = if !value.str("name_all").is_empty() {
                    value.str("name_all")
                } else {
                    value.str("name")
                };
                let name = entry_name(&raw_name)?;
                let file = new_cloud_file(id.clone(), name)
                    .size(LanzouPage::size_from_label(&value.str("size")))
                    .parent(parent.clone())
                    .token(format!("{}/{}", origin_of(page_uri), reference));
                let mut file = file;
                file.modified_at = value.str("time");
                if let Some(index) = entry_index.get(&id).copied() {
                    let existing = &entries[index];
                    require(
                        existing.name == file.name && existing.size == file.size,
                        "蓝奏文件夹内容正在变化，请刷新后重试",
                    )?;
                }
                upsert(
                    file,
                    &mut entries,
                    &mut entry_index,
                    &mut batch,
                    &mut batch_index,
                );
            }
            require(entries.len() <= 10000, "蓝奏文件夹内容过多，请分批解析")?;
            require(
                entries.len() > previous_count,
                "蓝奏文件夹分页重复，请稍后刷新后重试",
            )?;
            if let Some(size) = page_size {
                if rows.len() < size {
                    complete = true;
                    break;
                }
            }
            retries = 0;
            pg += 1;
            pages_read += 1;
            if let Some(limit) = page_limit {
                if pages_read >= limit {
                    break;
                }
            }
        }
        require(
            complete || (page_limit.is_some() && pg <= 500),
            "蓝奏文件夹页数过多，请分批解析",
        )?;
        self.http.checkpoint()?;
        let folder = LanzouFolder {
            name: entry_name(&page.folder_name())?,
            files: entries,
            batch,
            landing: opened.clone(),
            next_page: pg,
            complete,
            expires: now_millis() + CACHE_LIFETIME_MS,
            initial_list,
        };
        {
            let mut folders = self.folders.lock().unwrap();
            let now = now_millis();
            folders.retain(|_, value| now < value.expires);
            loop {
                let count: usize = folders
                    .values()
                    .map(|item| item.files.len())
                    .sum::<usize>()
                    + folder.files.len();
                if !folders.is_empty() && (folders.len() >= 32 || count > 20000) {
                    if let Some(first) = folders.keys().next().cloned() {
                        folders.remove(&first);
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            folders.insert(key, folder.clone());
        }
        Ok(folder)
    }

    // ---- Personal API -----------------------------------------------------

    fn account_headers(context: &LanzouAccountContext) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("Cookie".to_string(), context.cookie.clone());
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert(
            "Referer".to_string(),
            format!("{PERSONAL_BASE}/mydisk.php"),
        );
        headers.insert("Origin".to_string(), PERSONAL_BASE.to_string());
        headers
    }

    async fn account_request(
        &self,
        context: &mut LanzouAccountContext,
        method: &str,
        url: &str,
        body: Option<RequestBody>,
        content_type: Option<&str>,
    ) -> AppResult<HttpResult> {
        for attempt in 0..2 {
            self.http.checkpoint()?;
            let response = self
                .http
                .request(
                    method,
                    url,
                    body.clone(),
                    &Self::account_headers(context),
                    false,
                    content_type,
                )
                .await?;
            let mut renewed: Vec<String> = Vec::new();
            if let Some(values) = response.headers.get("set-cookie") {
                for raw in values {
                    let pair = raw.split(';').next().unwrap_or("").to_string();
                    let name = pair.split('=').next().unwrap_or("").trim();
                    if matches!(name, "ylogin" | "phpdisk_info" | "acw_sc__v2")
                        && !Regex::new(r"[\x00-\x1f\x7f]").unwrap().is_match(&pair)
                    {
                        renewed.push(pair);
                    }
                }
            }
            let mut cookies = renewed;
            cookies.push(context.cookie.clone());
            context.cookie = merge_cookies(&cookies);
            if let Some(challenge) = lanzou_challenge_cookie(&response.body) {
                require(attempt == 0, "蓝奏需要网页验证，请重新网页登录")?;
                context.cookie = merge_cookies(&[
                    format!("acw_sc__v2={challenge}"),
                    context.cookie.clone(),
                ]);
                continue;
            }
            return Ok(response);
        }
        Err(AppError::new("蓝奏请求失败"))
    }

    async fn personal_context(
        &self,
        credential: &Credential,
    ) -> AppResult<LanzouAccountContext> {
        let cookie = normalize_lanzou_cookie(&credential.primary())?;
        let mut context = LanzouAccountContext {
            cookie,
            parameters: Vec::new(),
            verified_files: None,
        };
        let response = self
            .account_request(
                &mut context,
                "GET",
                &format!("{PERSONAL_BASE}/mydisk.php?item=files&action=index"),
                None,
                None,
            )
            .await?;
        if !response.successful() {
            return Err(AppError::login_required("蓝奏登录已过期，请重新网页登录"));
        }
        let page = LanzouPage::new(&response.body);
        match page.account_parameters() {
            Ok(parameters) => context.parameters = parameters,
            Err(_) => {
                context.verified_files = Some(self.verify_account_files(&mut context).await?);
                let pairs = cookie_pairs(&context.cookie);
                let user_id = pairs.get("ylogin").cloned().unwrap_or_default();
                require(
                    Regex::new(r"^\d{1,20}$").unwrap().is_match(&user_id),
                    "蓝奏文件权限验证成功，但账号标识不完整，请刷新网页登录后再检测",
                )?;
                context.parameters = vec![("uid".to_string(), user_id)];
            }
        }
        Ok(context)
    }

    async fn verify_account_files(
        &self,
        context: &mut LanzouAccountContext,
    ) -> AppResult<Json> {
        let fields = vec![
            ("task".to_string(), "5".to_string()),
            ("folder_id".to_string(), "-1".to_string()),
            ("pg".to_string(), "1".to_string()),
        ];
        let files = self.account_call(context, &fields, true).await?;
        let has_list = files.get("text").map(|v| v.is_array()).unwrap_or(false);
        require(
            files.integer("zt") == 2 || has_list,
            "蓝奏未返回有效文件列表，请在网页进入「我的文件」后重新检测",
        )?;
        Ok(files)
    }

    fn account_checked(&self, response: &HttpResult, listing: bool) -> AppResult<Json> {
        if response.status == 401 || response.status == 403 {
            return Err(AppError::login_required("蓝奏登录已过期，请重新网页登录"));
        }
        if response.status == 405 || response.status == 429 {
            return Err(AppError::new(
                "蓝奏暂时拒绝此操作，请稍后重试或在官网检查文件状态",
            ));
        }
        let data = response.json()?;
        let status = data.integer("zt");
        if status == 9 || response.status == 401 {
            return Err(AppError::login_required("蓝奏登录已过期，请重新网页登录"));
        }
        let detail = match data.get("info") {
            Some(Value::String(_)) => Regex::new(r"<[^>]*>")
                .unwrap()
                .replace_all(&data.str("info"), "")
                .trim()
                .to_string(),
            _ => String::new(),
        };
        require(
            response.successful() && (status == 1 || (listing && status == 2)),
            if status == 4 {
                "蓝奏请求频繁，请稍后重试".to_string()
            } else if !detail.is_empty() && text_len(&detail) <= 300 {
                format!("蓝奏：{detail}")
            } else {
                format!("蓝奏文件操作失败（{status}），请在官网检查权限和文件类型")
            },
        )?;
        Ok(data)
    }

    async fn account_call(
        &self,
        context: &mut LanzouAccountContext,
        fields: &[(String, String)],
        listing: bool,
    ) -> AppResult<Json> {
        let url = dart_query_pairs(
            &format!("{PERSONAL_BASE}/doupload.php"),
            &context.parameters,
        );
        let body = dart_form_pairs(fields);
        let response = self
            .account_request(
                context,
                "POST",
                &url,
                Some(RequestBody::Text(body)),
                Some("application/x-www-form-urlencoded; charset=utf-8"),
            )
            .await?;
        self.account_checked(&response, listing)
    }

    fn personal_id(value: &str) -> AppResult<String> {
        let id = Regex::new(r"^[df]:").unwrap().replace(value, "").to_string();
        require(
            Regex::new(r"^(?:-1|[0-9]{1,24})$").unwrap().is_match(&id),
            "蓝奏目录或文件标识无效",
        )?;
        Ok(id)
    }

    fn account_file(&self, value: &Json, parent: &str, folder: bool) -> AppResult<CloudFile> {
        let mut id = value.str(if folder { "fol_id" } else { "id" });
        if id.is_empty() {
            id = value.str("id");
        }
        let mut name = value.str(if folder { "name" } else { "name_all" });
        if name.is_empty() {
            name = value.str("name");
        }
        require(!id.is_empty() && !name.is_empty(), "蓝奏文件信息不完整")?;
        let raw = value.str("size").trim().to_string();
        let size = match Regex::new(r"(?i)^([\d.]+)\s*([KMGT]?)")
            .unwrap()
            .captures(&raw)
        {
            Some(caps) => {
                let value = caps[1].parse::<f64>().unwrap_or(0.0);
                let power = ["", "K", "M", "G", "T"]
                    .iter()
                    .position(|unit| *unit == caps[2].to_uppercase())
                    .unwrap_or(0) as i32;
                (value * 1024f64.powi(power.max(0))).round() as i64
            }
            None => 0,
        };
        let mut file = new_cloud_file(
            format!(
                "{}:{}",
                if folder { "d" } else { "f" },
                Self::personal_id(&id)?
            ),
            name,
        )
        .directory(folder)
        .size(if folder { 0 } else { size })
        .parent(parent.to_string())
        .modified(value.str("time"));
        file.is_directory = folder;
        Ok(file)
    }

    async fn personal_list(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        require(session.can_manage_files(), "请在个人网盘中浏览文件")?;
        let credential = credential
            .ok_or_else(|| AppError::login_required("请先登录蓝奏云"))?;
        let mut context = self.personal_context(credential).await?;
        let folder_id = Self::personal_id(parent)?;
        let folders = self
            .account_call(
                &mut context,
                &[
                    ("task".to_string(), "47".to_string()),
                    ("folder_id".to_string(), folder_id.clone()),
                ],
                true,
            )
            .await?;
        let mut result: Vec<CloudFile> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for item in folders.list("text") {
            let file = self.account_file(&item, parent, true)?;
            seen.insert(file.id.clone());
            result.push(file);
        }
        for page in 1..=1000 {
            let response = self
                .account_call(
                    &mut context,
                    &[
                        ("task".to_string(), "5".to_string()),
                        ("folder_id".to_string(), folder_id.clone()),
                        ("pg".to_string(), page.to_string()),
                    ],
                    true,
                )
                .await?;
            let entries = response.list("text");
            if entries.is_empty() {
                return Ok(result);
            }
            let mut count = 0;
            for item in entries {
                let file = self.account_file(&item, parent, false)?;
                if seen.insert(file.id.clone()) {
                    result.push(file);
                    count += 1;
                }
            }
            require(count > 0, "蓝奏文件分页重复，请刷新后重试")?;
        }
        Err(AppError::new("蓝奏目录文件过多，请分目录打开"))
    }

    async fn personal_mkdir(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        require(session.can_manage_files(), "请在个人网盘中新建文件夹")?;
        let mut context = self.personal_context(credential).await?;
        let result = self
            .account_call(
                &mut context,
                &[
                    ("task".to_string(), "2".to_string()),
                    ("parent_id".to_string(), Self::personal_id(parent)?),
                    ("folder_name".to_string(), name.to_string()),
                    ("folder_description".to_string(), String::new()),
                ],
                false,
            )
            .await?;
        let id = result.str("text");
        require(Regex::new(r"^\d+$").unwrap().is_match(&id), "蓝奏未返回新文件夹信息")?;
        Ok(new_cloud_file(format!("d:{id}"), name)
            .parent(parent.to_string())
            .directory(true))
    }

    async fn personal_upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        require(session.can_manage_files(), "请在个人网盘中上传文件")?;
        let mut context = self.personal_context(credential).await?;
        report_progress(&on_progress, UploadPhase::Preparing, 0, source.size);
        let mut fields = HashMap::new();
        fields.insert("task".to_string(), "1".to_string());
        fields.insert("vie".to_string(), "2".to_string());
        fields.insert("ve".to_string(), "2".to_string());
        fields.insert("id".to_string(), "WU_FILE_0".to_string());
        fields.insert("name".to_string(), source.name.clone());
        fields.insert(
            "folder_id_bb_n".to_string(),
            Self::personal_id(parent)?,
        );
        let size = source.size;
        let progress_cb = on_progress.clone();
        let http_progress: wenxi_http::UploadProgress = Arc::new(move |sent, total| {
            let sent = if total > 0 { size * sent / total } else { 0 };
            report_progress(
                &progress_cb,
                UploadPhase::Uploading,
                sent,
                size,
            );
        });
        let upload = make_http_upload(
            source,
            0,
            source.size,
            Some(fields),
            "upload_file",
            Some(&source.name),
            Some(http_progress),
        )?;
        let response = self
            .account_request(
                &mut context,
                "POST",
                &format!("{PERSONAL_BASE}/html5up.php"),
                Some(RequestBody::Upload(upload)),
                None,
            )
            .await?;
        let result = self.account_checked(&response, false)?;
        let uploaded = result.list("text").into_iter().next();
        let id = uploaded.map(|item| item.str("id")).unwrap_or_default();
        let file_id = if id.is_empty() {
            String::new()
        } else {
            format!("f:{id}")
        };
        confirm_upload(
            &self.http,
            || self.list(session, parent, Some(credential)),
            &file_id,
            &source.name,
            source.size,
            false,
        )
        .await
    }

    async fn personal_rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(session.can_manage_files(), "请在个人网盘中修改文件")?;
        let mut context = self.personal_context(credential).await?;
        let description = if file.is_directory {
            let result = self
                .account_call(
                    &mut context,
                    &[
                        ("task".to_string(), "18".to_string()),
                        ("folder_id".to_string(), Self::personal_id(&file.id)?),
                    ],
                    false,
                )
                .await?;
            result.obj("info").str("des")
        } else {
            String::new()
        };
        let fields = if file.is_directory {
            vec![
                ("task".to_string(), "4".to_string()),
                ("folder_id".to_string(), Self::personal_id(&file.id)?),
                ("folder_name".to_string(), name.to_string()),
                ("folder_description".to_string(), description),
            ]
        } else {
            vec![
                ("task".to_string(), "46".to_string()),
                ("file_id".to_string(), Self::personal_id(&file.id)?),
                ("file_name".to_string(), name.to_string()),
                ("type".to_string(), "2".to_string()),
            ]
        };
        self.account_call(&mut context, &fields, false).await?;
        Ok(())
    }

    async fn personal_move(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(session.can_manage_files(), "请在个人网盘中移动文件")?;
        require(
            files.iter().all(|file| !file.is_directory),
            "蓝奏暂不支持移动文件夹，请在官网操作",
        )?;
        let mut context = self.personal_context(credential).await?;
        for file in files {
            self.account_call(
                &mut context,
                &[
                    ("task".to_string(), "20".to_string()),
                    ("folder_id".to_string(), Self::personal_id(target)?),
                    ("file_id".to_string(), Self::personal_id(&file.id)?),
                ],
                false,
            )
            .await?;
        }
        Ok(())
    }

    async fn personal_delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        require(
            session.can_manage_files() && files.iter().all(|file| file.id != session.root_id),
            "不能删除网盘根目录",
        )?;
        let mut context = self.personal_context(credential).await?;
        let mut ordered: Vec<CloudFile> = Vec::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut stack: Vec<(CloudFile, Vec<String>, bool)> = files
            .iter()
            .rev()
            .map(|file| (file.clone(), Vec::new(), false))
            .collect();
        while let Some((file, ancestors, expanded)) = stack.pop() {
            self.http.checkpoint()?;
            if !expanded {
                require(Self::personal_id(&file.id)? != "-1", "不能删除网盘根目录")?;
                require(
                    !ancestors.contains(&file.id),
                    "蓝奏目录结构异常，已取消删除",
                )?;
                if !visited.insert(file.id.clone()) {
                    continue;
                }
                require(
                    visited.len() <= 10000 && ancestors.len() < 128,
                    "所选目录过大，请分批删除",
                )?;
                if file.is_directory {
                    stack.push((file.clone(), ancestors.clone(), true));
                    let mut child_ancestors = ancestors;
                    child_ancestors.push(file.id.clone());
                    let children = self
                        .personal_list(session, &file.id, Some(credential))
                        .await?;
                    for child in children.into_iter().rev() {
                        stack.push((child, child_ancestors.clone(), false));
                    }
                } else {
                    ordered.push(file);
                }
            } else {
                ordered.push(file);
            }
        }
        for file in ordered {
            let fields = if file.is_directory {
                vec![
                    ("task".to_string(), "3".to_string()),
                    ("folder_id".to_string(), Self::personal_id(&file.id)?),
                ]
            } else {
                vec![
                    ("task".to_string(), "6".to_string()),
                    ("file_id".to_string(), Self::personal_id(&file.id)?),
                ]
            };
            self.account_call(&mut context, &fields, false).await?;
        }
        Ok(())
    }

    async fn personal_share(
        &self,
        file: &CloudFile,
        credential: &Credential,
    ) -> AppResult<ParsedLink> {
        let mut context = self.personal_context(credential).await?;
        let fields = if file.is_directory {
            vec![
                ("task".to_string(), "18".to_string()),
                ("folder_id".to_string(), Self::personal_id(&file.id)?),
            ]
        } else {
            vec![
                ("task".to_string(), "22".to_string()),
                ("file_id".to_string(), Self::personal_id(&file.id)?),
            ]
        };
        let result = self.account_call(&mut context, &fields, false).await?;
        let info = result.obj("info");
        let raw = info.str(if file.is_directory { "new_url" } else { "f_id" });
        require(!raw.is_empty(), "蓝奏未返回文件访问链接")?;
        let mut base = info.str("is_newd");
        if base.is_empty() {
            base = "https://pan.lanzoui.com".to_string();
        }
        if !base.contains("://") {
            base = format!("https://{base}");
        }
        let url = if raw.starts_with("https://") || raw.starts_with("http://") {
            raw
        } else {
            format!(
                "{}/{}",
                origin_of(&share_uri(&base)?),
                raw.trim_start_matches('/')
            )
        };
        let uri = share_uri(&url)?;
        let links = LinkParser::parse(uri.as_str());
        require(
            links.len() == 1 && links[0].platform == Some(CloudPlatform::Lanzou),
            "蓝奏返回的文件链接无效",
        )?;
        Ok(links[0].clone().with_passcode_trimmed(&info.str("pwd")))
    }

    /// Dart `LanzouConnector.authenticate`: validates the cookie against the
    /// personal file API and returns the updated credential + account.
    pub async fn authenticate(
        &self,
        credential: &Credential,
    ) -> AppResult<(Credential, CloudAccount)> {
        let mut context = self.personal_context(credential).await?;
        if context.verified_files.is_none() {
            context.verified_files = Some(self.verify_account_files(&mut context).await?);
        }
        let uid = context
            .parameters
            .iter()
            .find(|(key, _)| key == "uid")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        let mut fields = HashMap::new();
        fields.insert("primary".to_string(), context.cookie);
        fields.insert("userId".to_string(), uid);
        Ok((
            credential.with_fields_preserve(fields),
            CloudAccount::new("蓝奏云用户", 0, 0),
        ))
    }

    /// Dart `LanzouConnector.password` / `LanzouPasswordLogin.submit`.
    pub async fn password(
        &self,
        username: &str,
        password: &str,
    ) -> AppResult<(Credential, CloudAccount)> {
        let username = username.trim();
        require(
            !username.is_empty() && text_len(username) <= 100,
            "请输入蓝奏云账号",
        )?;
        require(
            text_len(password) >= 6 && text_len(password) <= 1024,
            "请输入正确的蓝奏云密码（至少 6 位）",
        )?;
        let entry = Url::parse(
            "https://accounts.woozooo.com/accounts.php?action=login&ref=pc.woozooo.com",
        )
        .unwrap();
        let disk = Url::parse("https://pc.woozooo.com/mydisk.php").unwrap();
        let mut jar = LoginCookieJar::new(&LOGIN_DOMAINS);
        lanzou_login_request(&self.http, &mut jar, "GET", &entry, &entry, None).await?;
        let form = dart_form(&[
            ("task", "uselogin".to_string()),
            ("username", username.to_string()),
            ("password", password.to_string()),
            ("ref", "pc.woozooo.com".to_string()),
        ]);
        let accounts = Url::parse("https://accounts.woozooo.com/accounts.php").unwrap();
        let response = lanzou_login_request(&self.http, &mut jar, "POST", &accounts, &entry, Some(form)).await?;
        let data = response.json().map_err(|_| {
            AppError::new("蓝奏登录需要网页验证，请切换网页登录后完成验证")
        })?;
        require(
            data.contains_key("zt"),
            "蓝奏登录响应异常，请稍后重试或切换网页登录",
        )?;
        if data.integer("zt") != 1 {
            let detail = data.str("msgs");
            let message = if Regex::new(r"频繁|次数|稍后|限制").unwrap().is_match(&detail) {
                "蓝奏登录请求频繁，请稍后重试"
            } else if Regex::new(r"验证|安全|滑块").unwrap().is_match(&detail) {
                "蓝奏登录需要网页验证，请切换网页登录后完成验证"
            } else {
                "蓝奏账号或密码错误，请检查后重试"
            };
            return Err(AppError::new(message));
        }
        let callback = data.str("msgs").trim().to_string();
        require(
            !callback.is_empty(),
            "蓝奏未返回登录跳转地址，请切换网页登录",
        )?;
        let mut uri = entry
            .join(&callback)
            .map_err(|_| AppError::new("蓝奏登录跳转地址异常，请切换网页登录"))?;
        checked_login_uri(&uri)?;
        let mut referer = entry.clone();
        for _ in 0..8 {
            let page = lanzou_login_request(&self.http, &mut jar, "GET", &uri, &referer, None).await?;
            let cookie = jar.header(&disk);
            if plausible_lanzou(&cookie) {
                let mut fields = HashMap::new();
                fields.insert("primary".to_string(), cookie);
                fields.insert("authType".to_string(), "passwordCookie".to_string());
                fields.insert("username".to_string(), username.to_string());
                fields.insert("password".to_string(), password.to_string());
                let credential = Credential::new(CloudPlatform::Lanzou.label(), fields);
                return self.authenticate(&credential).await;
            }
            let next = login_redirect(&page)
                .ok_or_else(|| AppError::new("蓝奏登录尚未完成，请切换网页登录后进入「我的文件」"))?;
            referer = uri.clone();
            uri = uri
                .join(&next)
                .map_err(|_| AppError::new("蓝奏登录跳转地址异常，请切换网页登录"))?;
            checked_login_uri(&uri)?;
        }
        Err(AppError::new(
            "蓝奏登录跳转次数过多，请切换网页登录",
        ))
    }

    async fn personal_share_password(
        &self,
        file: &CloudFile,
        password: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(
            Regex::new(r"^[A-Za-z0-9]{2,12}$").unwrap().is_match(password),
            "蓝奏提取码需为 2–12 位字母或数字",
        )?;
        let mut context = self.personal_context(credential).await?;
        let fields = if file.is_directory {
            vec![
                ("task".to_string(), "16".to_string()),
                ("folder_id".to_string(), Self::personal_id(&file.id)?),
                ("shows".to_string(), "1".to_string()),
                ("shownames".to_string(), password.to_string()),
            ]
        } else {
            vec![
                ("task".to_string(), "23".to_string()),
                ("file_id".to_string(), Self::personal_id(&file.id)?),
                ("shows".to_string(), "1".to_string()),
                ("shownames".to_string(), password.to_string()),
            ]
        };
        self.account_call(&mut context, &fields, false).await?;
        Ok(())
    }
}

#[async_trait]
impl CloudConnector for LanzouConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Lanzou
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        self.personal_context(credential).await?;
        Ok(CloudAccount::new("蓝奏云用户", 0, 0))
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        self.http.checkpoint()?;
        let prefix = format!("{}:", self.key(link));
        self.folders
            .lock()
            .unwrap()
            .retain(|key, _| !key.starts_with(&prefix));
        self.remove_cache_key(&self.key(link));
        let landing = self.landing(link, None).await?;
        if landing.page.is_folder() {
            let root = self.folder_id(link)?;
            let folder = self
                .resolve_folder(link, link, true, Some(landing), None, None)
                .await?;
            return Ok(
                BrowseSession::new(CloudPlatform::Lanzou, BrowseMode::Share, folder.name, root)
                    .with_link(link.clone()),
            );
        }
        let share = self.resolve(link, Some(landing)).await?;
        let mut session = BrowseSession::new(
            CloudPlatform::Lanzou,
            BrowseMode::Share,
            share.name.clone(),
            "0",
        )
        .with_link(link.clone());
        session
            .metadata
            .insert("fileName".to_string(), share.name.clone());
        session
            .metadata
            .insert("displaySize".to_string(), share.display_size.to_string());
        Ok(session)
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        require(
            plausible_lanzou(&credential.primary()),
            "请先登录蓝奏云",
        )
        .map_err(|_| AppError::login_required("请先登录蓝奏云"))?;
        Ok(BrowseSession::new(
            CloudPlatform::Lanzou,
            BrowseMode::Personal,
            "我的蓝奏云",
            "-1",
        ))
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        if session.mode == BrowseMode::Personal {
            return self.personal_list(session, parent_id, credential).await;
        }
        self.check_session(session)?;
        let root = session.source_link.clone().unwrap();
        if session.root_id != "0" {
            let link = self.folder_link(session, parent_id)?;
            let key = self.folder_key(&root, &link);
            if parent_id == session.root_id {
                let cached = self.cached_folder(&root, &link);
                if cached
                    .as_ref()
                    .map(|folder| folder.initial_list)
                    .unwrap_or(false)
                {
                    let mut cached = cached.unwrap();
                    cached.initial_list = false;
                    {
                        let mut folders = self.folders.lock().unwrap();
                        if let Some(entry) = folders.get_mut(&key) {
                            entry.initial_list = false;
                        }
                    }
                    if !cached.complete {
                        return Ok(self
                            .resolve_folder(&root, &link, false, None, Some(cached), None)
                            .await?
                            .files);
                    }
                    return Ok(cached.files);
                }
            }
            return Ok(self
                .resolve_folder(&root, &link, false, None, None, None)
                .await?
                .files);
        }
        require(parent_id == session.root_id, "单文件分享没有子目录")?;
        let link = session.source_link.clone().unwrap();
        Ok(vec![new_cloud_file(
            link.share_id.clone().unwrap_or_default(),
            session.meta("fileName"),
        )
        .parent(session.root_id.clone())
        .size(session.meta("displaySize").parse::<i64>().unwrap_or(0))])
    }

    async fn list_page(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
        cursor: Option<&str>,
    ) -> AppResult<CloudFilePage> {
        if session.mode != BrowseMode::Share || session.root_id == "0" {
            require(cursor.is_none(), "文件列表分页已失效，请刷新")?;
            return Ok(CloudFilePage::new(
                self.list(session, parent_id, credential).await?,
                None,
            ));
        }
        self.check_session(session)?;
        let root = session.source_link.clone().unwrap();
        let link = self.folder_link(session, parent_id)?;
        let folder_key = self.folder_key(&root, &link);
        {
            let now = now_millis();
            self.paged_folders
                .lock()
                .unwrap()
                .retain(|_, read| now < read.state.lock().unwrap().folder.expires);
        }
        if let Some(cursor) = cursor {
            let parts: Vec<&str> = cursor.split(':').collect();
            let number = parts.last().and_then(|value| value.parse::<i64>().ok());
            let read = if parts.len() == 2 {
                self.paged_folders
                    .lock()
                    .unwrap()
                    .get(parts[0])
                    .cloned()
            } else {
                None
            };
            let (read, number) = match (read, number) {
                (Some(read), Some(number))
                    if parts.len() == 2 && read.key == folder_key =>
                {
                    (read, number)
                }
                _ => return Err(AppError::new("文件列表分页已失效，请刷新后继续")),
            };
            let _guard = read.gate.lock().await;
            self.http.checkpoint()?;
            let still_current = self
                .paged_folders
                .lock()
                .unwrap()
                .get(parts[0])
                .map(|current| Arc::ptr_eq(current, &read))
                .unwrap_or(false);
            require(still_current, "文件列表分页已失效，请刷新后继续")?;
            {
                let state = read.state.lock().unwrap();
                if let Some(saved) = state.pages.get(&number) {
                    return Ok(saved.clone());
                }
                require(
                    !state.folder.complete && number == state.folder.next_page,
                    "文件列表分页已失效，请刷新后继续",
                )?;
            }
            let previous = read.state.lock().unwrap().folder.clone();
            let folder = self
                .resolve_folder(&root, &link, false, None, Some(previous), Some(1))
                .await?;
            self.http.checkpoint()?;
            let still_current = self
                .paged_folders
                .lock()
                .unwrap()
                .get(parts[0])
                .map(|current| Arc::ptr_eq(current, &read))
                .unwrap_or(false);
            require(still_current, "文件列表分页已失效，请刷新后继续")?;
            let result = CloudFilePage::new(
                folder.batch.clone(),
                if folder.complete {
                    None
                } else {
                    Some(format!("{}:{}", parts[0], folder.next_page))
                },
            );
            {
                let mut state = read.state.lock().unwrap();
                state.folder = folder;
                state.pages.insert(number, result.clone());
            }
            self.trim_paged_folders(parts[0]);
            return Ok(result);
        }
        let cached = self.cached_folder(&root, &link);
        let mut folder = if cached
            .as_ref()
            .map(|value| value.initial_list)
            .unwrap_or(false)
        {
            cached.unwrap()
        } else {
            self.resolve_folder(&root, &link, false, None, None, Some(1))
                .await?
        };
        folder.initial_list = false;
        {
            let mut folders = self.folders.lock().unwrap();
            if let Some(entry) = folders.get_mut(&folder_key) {
                entry.initial_list = false;
            }
        }
        if folder.complete {
            return Ok(CloudFilePage::new(folder.files, None));
        }
        {
            let mut paged = self.paged_folders.lock().unwrap();
            let now = now_millis();
            paged.retain(|_, read| now < read.state.lock().unwrap().folder.expires);
            loop {
                let count: usize = paged
                    .values()
                    .map(|read| read.state.lock().unwrap().folder.files.len())
                    .sum::<usize>()
                    + folder.files.len();
                if !paged.is_empty() && (paged.len() >= 32 || count > 20000) {
                    if let Some(first) = paged.keys().next().cloned() {
                        paged.remove(&first);
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        let id = {
            let mut next = self.next_browse.lock().unwrap();
            *next += 1;
            *next
        };
        let paged = Arc::new(LanzouPagedFolder {
            key: folder_key,
            state: Mutex::new(PagedState { folder: folder.clone(), pages: HashMap::new() }),
            gate: tokio::sync::Mutex::new(()),
        });
        self.paged_folders
            .lock()
            .unwrap()
            .insert(id.to_string(), paged);
        Ok(CloudFilePage::new(
            folder.files,
            Some(format!("{id}:{}", folder.next_page)),
        ))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        if session.mode == BrowseMode::Personal {
            let credential =
                credential.ok_or_else(|| AppError::login_required("请先登录蓝奏云"))?;
            let link = self.personal_share(file, credential).await?;
            let share = self.open_share(&link, None).await?;
            let shared_files = self.list(&share, &share.root_id, None).await?;
            require(
                shared_files.len() == 1 && !shared_files[0].is_directory,
                "蓝奏下载文件信息无效",
            )?;
            let mut spec = Box::pin(self.download(&share, &shared_files[0], None)).await?;
            spec.file_name = file.name.clone();
            return Ok(spec);
        }
        self.check_session(session)?;
        let root = session.source_link.clone().unwrap();
        let from_folder = session.root_id != "0";
        let mut link = root.clone();
        require(!file.is_directory, "请选择蓝奏文件夹中的文件下载")?;
        if from_folder {
            let parent_link = self.folder_link(session, &file.parent_id)?;
            let mut folder = match self.cached_folder(&root, &parent_link) {
                Some(folder) => folder,
                None => self.resolve_folder(&root, &parent_link, false, None, None, None).await?,
            };
            if !folder.complete && !folder.files.iter().any(|item| item.id == file.id) {
                folder = self
                    .resolve_folder(&root, &parent_link, false, None, Some(folder), None)
                    .await?;
            }
            let member = folder
                .files
                .into_iter()
                .find(|item| !item.is_directory && item.id == file.id);
            let member =
                member.ok_or_else(|| AppError::new("蓝奏源文件已移动或失效，请刷新列表"))?;
            require(
                file.size == 0 || member.size == 0 || file.size == member.size,
                "蓝奏源文件已变化，请重新解析",
            )?;
            link = ParsedLink::new(member.token.clone(), member.token.clone(), LinkKind::CloudShare)
                .with_platform(Some(CloudPlatform::Lanzou))
                .with_share_id(Some(member.id.clone()))
                .with_passcode(root.passcode.clone());
        } else {
            require(
                link.share_id.as_deref() == Some(file.id.as_str()),
                "蓝奏分享文件不匹配，请刷新列表",
            )?;
        }
        let key = self.key(&link);
        let mut share = match self.cached(&link) {
            Some(share) => share,
            None => self.resolve(&link, None).await?,
        };
        for attempt in 0..2 {
            require(
                from_folder
                    || file.size == 0
                    || share.display_size == 0
                    || file.size == share.display_size,
                "蓝奏源文件已变化，请重新解析",
            )?;
            match share.download_target().await {
                Ok((url, size)) => {
                    self.http.checkpoint()?;
                    let uri = Url::parse(&url)?;
                    return Ok(DownloadSpec {
                        url: url.clone(),
                        file_name: share.name.clone(),
                        expected_size: size,
                        headers: share.transport.headers(&uri, &share.referer),
                        ..DownloadSpec::default()
                    });
                }
                Err(FlowError::LinkExpired) => {
                    self.remove_cache_key(&key);
                    if attempt == 1 {
                        return Err(AppError::new("蓝奏下载地址已失效，请稍后重新解析"));
                    }
                    share = self.resolve(&link, None).await?;
                }
                Err(FlowError::UaBlocked) => {
                    return Err(AppError::new(
                        "蓝奏解析服务响应异常（HTTP 403），请稍后重试",
                    ))
                }
                Err(FlowError::App(error)) => return Err(error),
            }
        }
        Err(AppError::new("蓝奏下载地址获取失败"))
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        self.personal_mkdir(session, parent, name, credential).await
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        self.personal_upload(session, parent, source, credential, on_progress)
            .await
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.personal_rename(session, file, name, credential).await
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        self.personal_move(session, files, target, credential).await
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        self.personal_delete(session, files, credential).await
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        require(
            session.can_manage_files() && files.len() == 1,
            "蓝奏一次只能分享一个文件或文件夹",
        )?;
        require(
            options.expiry_days.unwrap_or(0) == 0,
            "蓝奏暂不支持设置分享期限，请使用永久有效",
        )?;
        let password = options.passcode.clone().unwrap_or_default().trim().to_string();
        if !password.is_empty() {
            self.personal_share_password(&files[0], &password, credential)
                .await?;
        }
        let link = self.personal_share(&files[0], credential).await?;
        require(
            password.is_empty() || link.passcode.as_deref() == Some(password.as_str()),
            "蓝奏提取码设置未生效，请重试",
        )?;
        Ok(ShareCreation::new(
            link.url.clone(),
            link.passcode.clone().unwrap_or_default(),
            options.title.clone(),
        ))
    }

    async fn save_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _target: &str,
        _credential: &Credential,
    ) -> AppResult<()> {
        Err(AppError::new("蓝奏分享暂不支持直接转存，请下载后上传"))
    }
}

#[allow(dead_code)]
fn _json_macro_check() -> Value {
    json!({})
}
