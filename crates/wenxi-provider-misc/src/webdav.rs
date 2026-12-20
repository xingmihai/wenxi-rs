//! WebDAV connector and client. Port of `lib/data/providers/webdav.dart` and
//! `lib/domain/webdav.dart`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use regex::Regex;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::models::{
    new_id, BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform,
    Credential, DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{
    UploadFile, UploadPhase, UploadProgress, UploadProgressCallback,
};
use wenxi_http::{HttpResult, HttpUpload, JsonHttp, RequestBody};

use crate::helpers::{
    decode_component, encode_component, encode_non_ascii, sha256_hex, upload_stream, StringExt,
};

const PROPFIND_XML: &str = "<?xml version=\"1.0\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/><d:getetag/></d:prop></d:propfind>";

/// `WebDavLocation`.
#[derive(Debug, Clone)]
pub struct WebDavLocation {
    pub base: url::Url,
    root_segments: Vec<String>,
}

impl WebDavLocation {
    pub fn new(value: &str) -> AppResult<Self> {
        let trimmed = value.trim();
        let mut uri = url::Url::parse(trimmed)
            .map_err(|_| AppError::new("请输入完整 WebDAV 目录地址，不含账号、查询参数或片段"))?;
        let forbidden = value
            .chars()
            .any(|c| c == '\\' || (c as u32) <= 0x1f || (c as u32) == 0x7f);
        let valid = matches!(uri.scheme(), "http" | "https")
            && !uri.host_str().unwrap_or("").is_empty()
            && uri.username().is_empty()
            && uri.password().is_none()
            && uri.query().is_none()
            && uri.fragment().is_none()
            && !forbidden;
        require(
            valid,
            "请输入完整 WebDAV 目录地址，不含账号、查询参数或片段",
        )?;
        // Validate before Uri normalises dot segments in an untrusted path.
        let raw_path = strip_scheme_authority(trimmed);
        let segments = Self::segments(raw_path)?;
        let path = if segments.is_empty() {
            "/".to_string()
        } else {
            format!(
                "/{}/",
                segments
                    .iter()
                    .map(|segment| encode_component(segment))
                    .collect::<Vec<_>>()
                    .join("/")
            )
        };
        uri.set_path(&path);
        uri.set_query(None);
        uri.set_fragment(None);
        Ok(Self {
            base: uri,
            root_segments: segments,
        })
    }

    pub fn check_name(name: &str) -> AppResult<()> {
        let valid = !name.is_empty()
            && name != "."
            && name != ".."
            && !name.chars().any(|c| {
                c == '/'
                    || c == '\\'
                    || (c as u32) <= 0x1f
                    || (c as u32) == 0x7f
            });
        require(valid, "WebDAV 文件或文件夹名称无效")
    }

    fn segments(path: &str) -> AppResult<Vec<String>> {
        let mut segments = Vec::new();
        for raw in path.split('/').filter(|s| !s.is_empty()) {
            let encoded = encode_non_ascii(raw);
            let decoded = decode_component(&encoded)?;
            Self::check_name(&decoded)?;
            segments.push(decoded);
        }
        Ok(segments)
    }

    pub fn uri(&self, id: &str, directory: bool) -> AppResult<url::Url> {
        require(
            id.starts_with('/') && !id.starts_with("//"),
            "WebDAV 路径无效，请重新打开目录",
        )?;
        require(
            !id.contains('?') && !id.contains('#'),
            "WebDAV 路径无效",
        )?;
        let segments = Self::segments(id)?;
        let path = segments
            .iter()
            .map(|segment| encode_component(segment))
            .collect::<Vec<_>>()
            .join("/");
        let relative = if directory && !path.is_empty() {
            format!("{path}/")
        } else {
            path
        };
        self.base
            .join(&relative)
            .map_err(|_| AppError::new("WebDAV 路径无效"))
    }

    pub fn id(&self, target: &url::Url) -> Option<String> {
        if !matches!(target.scheme(), "http" | "https")
            || target.username() != ""
            || target.password().is_some()
            || target.query().is_some()
            || target.fragment().is_some()
        {
            return None;
        }
        let same_origin = target.scheme() == self.base.scheme()
            && target.host_str() == self.base.host_str()
            && target.port_or_known_default() == self.base.port_or_known_default();
        if !same_origin {
            return None;
        }
        let root = &self.root_segments;
        let path = decoded_segments(target)?;
        if path.len() < root.len() || path[..root.len()] != root[..] {
            return None;
        }
        let relative = &path[root.len()..];
        for segment in relative {
            let bad = segment == "."
                || segment == ".."
                || segment.chars().any(|c| {
                    c == '/'
                        || c == '\\'
                        || (c as u32) <= 0x1f
                        || (c as u32) == 0x7f
                });
            if bad {
                return None;
            }
        }
        Some(format!(
            "/{}",
            relative
                .iter()
                .map(|segment| encode_component(segment))
                .collect::<Vec<_>>()
                .join("/")
        ))
    }

    pub fn child(&self, parent: &str, name: &str) -> AppResult<String> {
        Self::check_name(name)?;
        let directory = self.uri(parent, true)?;
        let resolved = directory
            .join(&encode_component(name))
            .map_err(|_| AppError::new("WebDAV 路径无效"))?;
        self.id(&resolved)
            .ok_or_else(|| AppError::new("WebDAV 路径无效"))
    }

    pub fn credential(
        url: &str,
        username: &str,
        remember_password: bool,
        password: &str,
    ) -> AppResult<Credential> {
        let location = Self::new(url)?;
        let user = username.trim().to_string();
        require(
            !user
                .chars()
                .any(|c| c == ':' || (c as u32) <= 0x1f || (c as u32) == 0x7f),
            "WebDAV 用户名不能包含冒号或控制字符",
        )?;
        let label = if user.is_empty() {
            location.base.host_str().unwrap_or("").to_string()
        } else {
            user.clone()
        };
        let base = location.base.to_string();
        let mut fields = HashMap::new();
        fields.insert("primary".to_string(), base.clone());
        fields.insert("url".to_string(), base.clone());
        fields.insert("username".to_string(), user.clone());
        fields.insert(
            "userId".to_string(),
            sha256_hex(format!("{base}\n{user}").as_bytes()),
        );
        fields.insert("authType".to_string(), "webdav".to_string());
        fields.insert("sessionId".to_string(), new_id());
        fields.insert(
            "rememberPassword".to_string(),
            if remember_password { "true" } else { "false" }.to_string(),
        );
        if remember_password {
            fields.insert("password".to_string(), password.to_string());
        }
        Ok(Credential::new(label, fields))
    }
}

fn strip_scheme_authority(value: &str) -> &str {
    let Some(scheme_end) = value.find("://") else {
        return value;
    };
    let rest = &value[scheme_end + 3..];
    match rest.find('/') {
        Some(index) => &rest[index..],
        None => "",
    }
}

/// Percent-decoded path segments (Dart `Uri.pathSegments`).
fn decoded_segments(url: &url::Url) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for segment in url.path_segments()? {
        if segment.is_empty() {
            continue;
        }
        let decoded = percent_encoding::percent_decode_str(segment)
            .decode_utf8()
            .ok()?;
        out.push(decoded.into_owned());
    }
    Some(out)
}

/// Shared bounded WebDAV transport for browsing and backup files.
#[derive(Clone)]
pub struct WebDavClient {
    http: JsonHttp,
}

impl WebDavClient {
    pub fn new(http: JsonHttp) -> Self {
        Self { http }
    }

    pub fn authorization(username: &str, password: &str) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        if !username.is_empty() || !password.is_empty() {
            let encoded = base64::engine::general_purpose::STANDARD
                .encode(format!("{username}:{password}").as_bytes());
            headers.insert("Authorization".to_string(), format!("Basic {encoded}"));
        }
        headers
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request(
        &self,
        method: &str,
        uri: &url::Url,
        username: &str,
        password: &str,
        body: Option<RequestBody>,
        headers: &HashMap<String, String>,
        limit: usize,
        codes: Option<&[u16]>,
    ) -> AppResult<HttpResult> {
        self.http.checkpoint()?;
        let mut combined = Self::authorization(username, password);
        for (key, value) in headers {
            combined.insert(key.clone(), value.clone());
        }
        let content_type = if method == "PROPFIND" {
            "application/xml; charset=utf-8"
        } else {
            "application/octet-stream"
        };
        let response = self
            .http
            .request(
                method,
                uri.as_str(),
                body,
                &combined,
                false,
                Some(content_type),
            )
            .await?;
        self.http.checkpoint()?;
        require(
            response.body.as_bytes().len() <= limit,
            "WebDAV 返回内容过大",
        )?;
        let code = response.status;
        let accepted = match codes {
            Some(list) => list.contains(&code),
            None => (200..300).contains(&code),
        };
        if accepted {
            return Ok(response);
        }
        if code == 401 {
            return Err(AppError::login_required("WebDAV 账号或密码错误，请重新连接"));
        }
        let message = match code {
            403 => "WebDAV 目录权限不足".to_string(),
            404 => "WebDAV 目录或文件不存在".to_string(),
            405 => "WebDAV 服务不支持此操作，或目录中已有同名项目".to_string(),
            409 => "WebDAV 目标目录不存在，请刷新后重新选择".to_string(),
            412 => "WebDAV 中已有同名项目，本次操作未覆盖原文件".to_string(),
            423 => "WebDAV 文件被锁定，请稍后重试".to_string(),
            507 => "WebDAV 存储空间不足".to_string(),
            300..=399 => "WebDAV 地址发生重定向，请填写最终目录地址".to_string(),
            _ => format!("WebDAV 请求失败（{code}），请稍后重试"),
        };
        Err(AppError::new(message))
    }

    pub async fn list(
        &self,
        location: &WebDavLocation,
        parent: &str,
        username: &str,
        password: &str,
    ) -> AppResult<Vec<CloudFile>> {
        let xml = PROPFIND_XML.as_bytes().to_vec();
        let mut headers = HashMap::new();
        headers.insert("Depth".to_string(), "1".to_string());
        let response = self
            .request(
                "PROPFIND",
                &location.uri(parent, true)?,
                username,
                password,
                Some(RequestBody::Bytes(xml)),
                &headers,
                2 * 1024 * 1024,
                Some(&[207]),
            )
            .await?;
        parse_web_dav_files(&response.body, location, parent)
    }

    pub async fn test(
        &self,
        location: &WebDavLocation,
        username: &str,
        password: &str,
    ) -> AppResult<()> {
        self.list(location, "/", username, password).await?;
        let id = location.child("/", &format!(".asterlink-test-{}.json", new_id()))?;
        let bytes = new_id().into_bytes();
        let mut put_headers = HashMap::new();
        put_headers.insert("If-None-Match".to_string(), "*".to_string());
        let check: AppResult<()> = async {
            self.request(
                "PUT",
                &location.uri(&id, false)?,
                username,
                password,
                Some(RequestBody::Bytes(bytes.clone())),
                &put_headers,
                u32::MAX as usize,
                None,
            )
            .await?;
            let read = self
                .request(
                    "GET",
                    &location.uri(&id, false)?,
                    username,
                    password,
                    None,
                    &HashMap::new(),
                    u32::MAX as usize,
                    None,
                )
                .await?;
            require(
                sha256_hex(read.body.as_bytes()) == sha256_hex(&bytes),
                "WebDAV 回读内容不一致",
            )?;
            Ok(())
        }
        .await;
        let _ = self
            .request(
                "DELETE",
                &location.uri(&id, false)?,
                username,
                password,
                None,
                &HashMap::new(),
                u32::MAX as usize,
                Some(&[200, 202, 204, 404]),
            )
            .await;
        check
    }
}

/// `WebDavConnector`.
pub struct WebDavConnector {
    client: WebDavClient,
    http: JsonHttp,
    passwords: Mutex<HashMap<String, String>>,
    connecting: Mutex<HashSet<String>>,
}

impl WebDavConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            client: WebDavClient::new(http.clone()),
            http,
            passwords: Mutex::new(HashMap::new()),
            connecting: Mutex::new(HashSet::new()),
        }
    }

    pub fn client(&self) -> &WebDavClient {
        &self.client
    }

    pub fn has_password(&self, credential: &Credential) -> bool {
        credential.field("rememberPassword") == "true"
            || self
                .passwords
                .lock()
                .map(|map| map.contains_key(&credential.field("sessionId")))
                .unwrap_or(false)
    }

    pub fn password(&self, credential: &Credential) -> AppResult<String> {
        if credential.field("rememberPassword") == "true" {
            return Ok(credential.field("password"));
        }
        self.passwords
            .lock()
            .ok()
            .and_then(|map| map.get(&credential.field("sessionId")).cloned())
            .ok_or_else(|| AppError::login_required("请重新连接 WebDAV，登录密码未保存在本机"))
    }

    pub fn retain_sessions(&self, credentials: &[Credential]) {
        let mut ids: HashSet<String> = credentials
            .iter()
            .map(|c| c.field("sessionId"))
            .collect();
        if let Ok(connecting) = self.connecting.lock() {
            ids.extend(connecting.iter().cloned());
        }
        if let Ok(mut passwords) = self.passwords.lock() {
            passwords.retain(|key, _| ids.contains(key));
        }
    }

    pub fn forget(&self, credential: &Credential) {
        if let Ok(mut passwords) = self.passwords.lock() {
            passwords.remove(&credential.field("sessionId"));
        }
    }

    pub fn finish_connection(&self, credential: &Credential, saved: bool) {
        if let Ok(mut connecting) = self.connecting.lock() {
            connecting.remove(&credential.field("sessionId"));
        }
        if !saved {
            self.forget(credential);
        }
    }

    pub async fn connect(
        &self,
        credential: &Credential,
        secret: &str,
    ) -> AppResult<(Credential, CloudAccount)> {
        let location = WebDavLocation::new(&credential.primary())?;
        self.client
            .list(
                &location,
                "/",
                &credential.field("username"),
                secret,
            )
            .await?;
        self.http.checkpoint()?;
        if credential.field("rememberPassword") != "true" {
            let session = credential.field("sessionId");
            if let Ok(mut connecting) = self.connecting.lock() {
                connecting.insert(session.clone());
            }
            if let Ok(mut passwords) = self.passwords.lock() {
                passwords.insert(session, secret.to_string());
            }
        }
        Ok((
            credential.clone(),
            CloudAccount::new(credential.label.clone(), 0, 0),
        ))
    }

    pub fn location(
        &self,
        session: &BrowseSession,
        credential: &Credential,
    ) -> AppResult<WebDavLocation> {
        Self::personal(session)?;
        let location = WebDavLocation::new(&credential.primary())?;
        require(
            session.meta("webdavRoot").is_empty()
                || session.meta("webdavRoot") == location.base.to_string(),
            "WebDAV 地址已变化，请重新选择目录",
        )?;
        Ok(location)
    }

    fn personal(session: &BrowseSession) -> AppResult<()> {
        require(
            session.platform == CloudPlatform::Webdav && session.mode == BrowseMode::Personal,
            "请先打开WebDAV个人网盘",
        )
    }

    async fn move_one(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        let root = self.location(session, credential)?;
        require(
            file.id != "/"
                && target != file.id
                && (!file.is_directory || !target.starts_with(&format!("{}/", file.id))),
            "不能把文件夹移入自身",
        )?;
        let mut headers = HashMap::new();
        headers.insert(
            "Destination".to_string(),
            root.uri(target, file.is_directory)?.to_string(),
        );
        headers.insert("Overwrite".to_string(), "F".to_string());
        self.client
            .request(
                "MOVE",
                &root.uri(&file.id, file.is_directory)?,
                &credential.field("username"),
                &self.password(credential)?,
                None,
                &headers,
                u32::MAX as usize,
                Some(&[201, 204]),
            )
            .await?;
        Ok(())
    }

    pub fn close(&self) {
        if let Ok(mut passwords) = self.passwords.lock() {
            passwords.clear();
        }
        if let Ok(mut connecting) = self.connecting.lock() {
            connecting.clear();
        }
    }
}

#[async_trait]
impl CloudConnector for WebDavConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Webdav
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let location = WebDavLocation::new(&credential.primary())?;
        self.client
            .list(
                &location,
                "/",
                &credential.field("username"),
                &self.password(credential)?,
            )
            .await?;
        Ok(CloudAccount::new(
            credential.field("nickname").if_empty(credential.label.clone()),
            0,
            0,
        ))
    }

    async fn open_share(
        &self,
        _link: &ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        Err(AppError::new(
            CloudPlatform::Webdav.share_unavailable_message(),
        ))
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        self.password(credential)?;
        let base = WebDavLocation::new(&credential.primary())?;
        let mut metadata = HashMap::new();
        metadata.insert("webdavRoot".to_string(), base.base.to_string());
        Ok(BrowseSession {
            platform: CloudPlatform::Webdav,
            mode: BrowseMode::Personal,
            title: credential.field("nickname").if_empty(credential.label.clone()),
            root_id: "/".to_string(),
            metadata,
            source_link: None,
        })
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        let Some(c) = credential else {
            return Err(AppError::login_required("请先连接 WebDAV"));
        };
        let location = self.location(session, c)?;
        self.client
            .list(
                &location,
                parent,
                &c.field("username"),
                &self.password(c)?,
            )
            .await
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        let Some(c) = credential else {
            return Err(AppError::new("请选择 WebDAV 文件"));
        };
        require(!file.is_directory, "请选择 WebDAV 文件")?;
        let location = self.location(session, c)?;
        let url = location.uri(&file.id, false)?;
        // Dart wraps the WebDAV URL behind a loopback capability relay so the
        // password never leaves the app. This crate has no local HTTP server;
        // the direct URL plus a Basic Authorization header is returned instead
        // (DownloadSpec.headers stays local to the downloader).
        let headers = WebDavClient::authorization(
            &c.field("username"),
            &self.password(c)?,
        );
        let mut spec = DownloadSpec::new(url.to_string(), file.name.clone());
        spec.expected_size = file.size;
        spec.headers = headers;
        Ok(spec)
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        let root = self.location(session, credential)?;
        let id = root.child(parent, name)?;
        self.client
            .request(
                "MKCOL",
                &root.uri(&id, true)?,
                &credential.field("username"),
                &self.password(credential)?,
                None,
                &HashMap::new(),
                u32::MAX as usize,
                Some(&[201]),
            )
            .await?;
        Ok(CloudFile::new(id, name)
            .parent(parent)
            .directory(true))
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        let root = self.location(session, credential)?;
        let id = root.child(parent, &source.name)?;
        let size = source.size;
        if let Some(callback) = &on_progress {
            callback(UploadProgress::new(UploadPhase::Preparing, 0, size));
        }
        let progress_for_http = on_progress.clone();
        let on_http_progress: wenxi_http::UploadProgress =
            Arc::new(move |sent: i64, _total: i64| {
                if let Some(cb) = &progress_for_http {
                    let bound = size.max(0);
                    cb(UploadProgress::new(
                        UploadPhase::Uploading,
                        sent.clamp(0, bound),
                        size,
                    ));
                }
            });
        let upload = HttpUpload {
            open: upload_stream(source.clone(), 0, source.size, 256 * 1024),
            length: source.size,
            fields: None,
            file_name: String::new(),
            field_name: String::new(),
            on_progress: Some(on_http_progress),
            binary_response: false,
        };
        let mut headers = HashMap::new();
        headers.insert("If-None-Match".to_string(), "*".to_string());
        self.client
            .request(
                "PUT",
                &root.uri(&id, false)?,
                &credential.field("username"),
                &self.password(credential)?,
                Some(RequestBody::Upload(upload)),
                &headers,
                u32::MAX as usize,
                Some(&[201, 204]),
            )
            .await?;
        if let Some(callback) = &on_progress {
            callback(UploadProgress::new(
                UploadPhase::Finishing,
                source.size,
                source.size,
            ));
        }
        let saved = self
            .list(session, parent, Some(credential))
            .await?
            .into_iter()
            .find(|f| f.id == id && !f.is_directory);
        match saved {
            Some(file) if file.size == source.size => Ok(file),
            _ => Err(AppError::new(
                "WebDAV 上传已发送，目录确认失败，请刷新后核对文件",
            )),
        }
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        let root = self.location(session, credential)?;
        let target = root.child(&file.parent_id, name)?;
        self.move_one(session, file, &target, credential).await
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        for file in files {
            let destination = self
                .location(session, credential)?
                .child(target, &file.name)?;
            self.move_one(session, file, &destination, credential)
                .await?;
        }
        Ok(())
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        let root = self.location(session, credential)?;
        for file in files {
            require(file.id != "/", "不能删除 WebDAV 根目录")?;
            self.client
                .request(
                    "DELETE",
                    &root.uri(&file.id, file.is_directory)?,
                    &credential.field("username"),
                    &self.password(credential)?,
                    None,
                    &HashMap::new(),
                    u32::MAX as usize,
                    Some(&[200, 202, 204, 404]),
                )
                .await?;
        }
        Ok(())
    }

    async fn create_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _options: &ShareOptions,
        _credential: &Credential,
    ) -> AppResult<ShareCreation> {
        Err(AppError::new("WebDAV暂不支持创建分享"))
    }

    async fn save_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _target: &str,
        _credential: &Credential,
    ) -> AppResult<()> {
        Err(AppError::new("WebDAV暂不支持转存分享"))
    }
}

// ---------------------------------------------------------------------------
// Minimal XML parser for WebDAV multistatus responses.
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct XmlNode {
    local: String,
    ns: Option<String>,
    children: Vec<usize>,
    text: String,
}

struct XmlParser<'a> {
    input: &'a str,
    pos: usize,
    nodes: Vec<XmlNode>,
}

fn xml_invalid() -> AppError {
    AppError::new("WebDAV 返回的目录格式无效")
}

impl<'a> XmlParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            pos: 0,
            nodes: Vec::new(),
        }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn starts_with(&self, marker: &str) -> bool {
        self.rest().starts_with(marker)
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c.is_whitespace() {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn skip_until(&mut self, marker: &str) -> bool {
        if let Some(offset) = self.rest().find(marker) {
            self.pos += offset + marker.len();
            true
        } else {
            self.pos = self.input.len();
            false
        }
    }

    fn skip_misc(&mut self) {
        loop {
            self.skip_ws();
            if self.starts_with("<?") {
                self.pos += 2;
                self.skip_until("?>");
                continue;
            }
            if self.starts_with("<!--") {
                self.pos += 4;
                self.skip_until("-->");
                continue;
            }
            break;
        }
    }

    fn parse_document(&mut self) -> AppResult<usize> {
        let ns: HashMap<String, String> = HashMap::new();
        loop {
            self.skip_misc();
            if self.pos >= self.input.len() {
                return Err(xml_invalid());
            }
            if self.starts_with("<") {
                return self.parse_element(&ns);
            }
            let c = self.peek().ok_or_else(xml_invalid)?;
            self.pos += c.len_utf8();
        }
    }

    fn parse_element(
        &mut self,
        parent_ns: &HashMap<String, String>,
    ) -> AppResult<usize> {
        if !self.starts_with("<") || self.starts_with("</") {
            return Err(xml_invalid());
        }
        self.pos += 1;
        let name_start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_whitespace() || c == '>' || c == '/' {
                break;
            }
            self.pos += c.len_utf8();
        }
        let qname = self.input[name_start..self.pos].to_string();
        if qname.is_empty() {
            return Err(xml_invalid());
        }
        let mut ns = parent_ns.clone();
        let mut self_closing = false;
        loop {
            self.skip_ws();
            if self.starts_with("/>") {
                self.pos += 2;
                self_closing = true;
                break;
            }
            if self.starts_with(">") {
                self.pos += 1;
                break;
            }
            let attr_start = self.pos;
            while let Some(c) = self.peek() {
                if c.is_whitespace() || c == '=' || c == '>' || c == '/' {
                    break;
                }
                self.pos += c.len_utf8();
            }
            let attr_name = self.input[attr_start..self.pos].to_string();
            if attr_name.is_empty() {
                return Err(xml_invalid());
            }
            self.skip_ws();
            if !self.starts_with("=") {
                return Err(xml_invalid());
            }
            self.pos += 1;
            self.skip_ws();
            let quote = match self.peek() {
                Some('"') => '"',
                Some('\'') => '\'',
                _ => return Err(xml_invalid()),
            };
            self.pos += 1;
            let value_start = self.pos;
            while let Some(c) = self.peek() {
                if c == quote {
                    break;
                }
                self.pos += c.len_utf8();
            }
            if self.peek() != Some(quote) {
                return Err(xml_invalid());
            }
            let raw_value = self.input[value_start..self.pos].to_string();
            self.pos += 1;
            let value = decode_entities(&raw_value);
            if attr_name == "xmlns" {
                ns.insert(String::new(), value);
            } else if let Some(prefix) = attr_name.strip_prefix("xmlns:") {
                ns.insert(prefix.to_string(), value);
            }
        }
        let (prefix, local) = match qname.split_once(':') {
            Some((prefix, local)) => (prefix.to_string(), local.to_string()),
            None => (String::new(), qname.clone()),
        };
        let ns_uri = if prefix.is_empty() {
            ns.get("").cloned()
        } else {
            ns.get(&prefix).cloned()
        };
        let index = self.nodes.len();
        self.nodes.push(XmlNode {
            local,
            ns: ns_uri,
            children: Vec::new(),
            text: String::new(),
        });
        if self_closing {
            return Ok(index);
        }
        loop {
            if self.pos >= self.input.len() {
                return Err(xml_invalid());
            }
            if self.starts_with("</") {
                self.pos += 2;
                self.skip_ws();
                let close_start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_whitespace() || c == '>' {
                        break;
                    }
                    self.pos += c.len_utf8();
                }
                let close_name = self.input[close_start..self.pos].to_string();
                self.skip_ws();
                if !self.starts_with(">") || close_name != qname {
                    return Err(xml_invalid());
                }
                self.pos += 1;
                return Ok(index);
            }
            if self.starts_with("<![CDATA[") {
                self.pos += 9;
                let start = self.pos;
                let Some(offset) = self.rest().find("]]>") else {
                    return Err(xml_invalid());
                };
                let text = self.input[start..start + offset].to_string();
                self.nodes[index].text.push_str(&text);
                self.pos = start + offset + 3;
                continue;
            }
            if self.starts_with("<!--") {
                self.pos += 4;
                if !self.skip_until("-->") {
                    return Err(xml_invalid());
                }
                continue;
            }
            if self.starts_with("<?") {
                self.pos += 2;
                if !self.skip_until("?>") {
                    return Err(xml_invalid());
                }
                continue;
            }
            if self.starts_with("<") {
                let child = self.parse_element(&ns)?;
                self.nodes[index].children.push(child);
                continue;
            }
            let start = self.pos;
            let end = self
                .rest()
                .find('<')
                .map(|offset| self.pos + offset)
                .unwrap_or(self.input.len());
            let raw = self.input[start..end].to_string();
            self.nodes[index].text.push_str(&decode_entities(&raw));
            self.pos = end;
        }
    }

    fn inner_text(&self, index: usize) -> String {
        let mut out = String::new();
        self.collect_text(index, &mut out);
        out
    }

    fn collect_text(&self, index: usize, out: &mut String) {
        out.push_str(&self.nodes[index].text);
        for child in &self.nodes[index].children {
            self.collect_text(*child, out);
        }
    }

    fn is_dav(&self, index: usize, local: &str) -> bool {
        self.nodes[index].local == local && self.nodes[index].ns.as_deref() == Some("DAV:")
    }

    fn children_where(
        &self,
        index: usize,
        local: &str,
    ) -> Vec<usize> {
        self.nodes[index]
            .children
            .iter()
            .copied()
            .filter(|child| self.is_dav(*child, local))
            .collect()
    }
}

fn decode_entities(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(position) = rest.find('&') {
        out.push_str(&rest[..position]);
        let after = &rest[position..];
        let decoded = after.find(';').and_then(|end| {
            let entity = &after[1..end];
            let ch = match entity {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => {
                    if let Some(hex) = entity
                        .strip_prefix("#x")
                        .or_else(|| entity.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16)
                            .ok()
                            .and_then(char::from_u32)
                    } else if let Some(dec) = entity.strip_prefix('#') {
                        dec.parse::<u32>().ok().and_then(char::from_u32)
                    } else {
                        None
                    }
                }
            };
            ch.map(|c| (c, end))
        });
        if let Some((ch, end)) = decoded {
            out.push(ch);
            rest = &after[end + 1..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

fn parse_http_date(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let dt = chrono::DateTime::parse_from_rfc2822(trimmed)
        .ok()
        .map(|d| d.with_timezone(&chrono::Utc))
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(trimmed, "%a, %d %b %Y %H:%M:%S")
                .ok()
                .map(|n| chrono::DateTime::from_naive_utc_and_offset(n, chrono::Utc))
        })
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(trimmed, "%A, %d-%b-%y %H:%M:%S")
                .ok()
                .map(|n| chrono::DateTime::from_naive_utc_and_offset(n, chrono::Utc))
        })?;
    Some(format!(
        "{}.{:03}Z",
        dt.format("%Y-%m-%dT%H:%M:%S"),
        dt.timestamp_subsec_millis()
    ))
}

/// `parseWebDavFiles`.
pub fn parse_web_dav_files(
    xml: &str,
    location: &WebDavLocation,
    parent: &str,
) -> AppResult<Vec<CloudFile>> {
    let forbidden = Regex::new(r"(?i)<!\s*(DOCTYPE|ENTITY)").unwrap();
    require(!forbidden.is_match(xml), "WebDAV 目录响应不受支持")?;
    let mut parser = XmlParser::new(xml);
    let root = parser
        .parse_document()
        .map_err(|_| AppError::new("WebDAV 返回的目录格式无效"))?;
    require(
        parser.is_dav(root, "multistatus"),
        "WebDAV 返回的目录格式无效",
    )?;
    let directory = location.uri(parent, true)?;
    let directory_segments = decoded_segments(&directory).unwrap_or_default();
    let status_re = Regex::new(r"^HTTP/\S+\s+2\d\d(?:\s|$)").unwrap();
    let mut files: Vec<CloudFile> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for response in 0..parser.nodes.len() {
        if !parser.is_dav(response, "response") {
            continue;
        }
        let Some(href_node) = parser.children_where(response, "href").first().copied() else {
            continue;
        };
        let href = parser.inner_text(href_node);
        let Ok(target) = directory.join(href.trim()) else {
            continue;
        };
        let id = location.id(&target);
        let Some(segments) = decoded_segments(&target) else {
            continue;
        };
        let Some(id) = id else {
            continue;
        };
        if segments.len() != directory_segments.len() + 1
            || segments[..directory_segments.len()] != directory_segments[..]
        {
            continue;
        }
        let mut properties: Vec<usize> = Vec::new();
        for stat in parser.children_where(response, "propstat") {
            let status = parser
                .children_where(stat, "status")
                .first()
                .map(|idx| parser.inner_text(*idx))
                .unwrap_or_default();
            if !status.trim().is_empty() && !status_re.is_match(status.trim()) {
                continue;
            }
            for prop in parser.children_where(stat, "prop") {
                properties.extend(parser.nodes[prop].children.iter().copied());
            }
        }
        if properties.is_empty() {
            continue;
        }
        let property = |name: &str| -> String {
            properties
                .iter()
                .find(|idx| parser.is_dav(**idx, name))
                .map(|idx| parser.inner_text(*idx))
                .unwrap_or_default()
        };
        let is_directory = properties
            .iter()
            .find(|idx| parser.is_dav(**idx, "resourcetype"))
            .map(|idx| {
                parser
                    .children_where(*idx, "collection")
                    .first()
                    .is_some()
            })
            .unwrap_or(false);
        let mut modified = property("getlastmodified");
        if let Some(parsed) = parse_http_date(&modified) {
            modified = parsed;
        }
        let size = property("getcontentlength")
            .trim()
            .parse::<i64>()
            .unwrap_or(0)
            .clamp(0, i64::MAX);
        let name = segments.last().cloned().unwrap_or_default();
        let file = CloudFile::new(id.clone(), name)
            .parent(parent)
            .directory(is_directory)
            .size(size)
            .modified(modified)
            .token(property("getetag"));
        if let Some(existing) = index.get(&id) {
            files[*existing] = file;
        } else {
            index.insert(id, files.len());
            files.push(file);
        }
        require(files.len() <= 10_000, "WebDAV 目录文件过多，请分批整理")?;
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_normalizes_and_parses_ids() {
        let location = WebDavLocation::new("https://example.com/dav/My Files/").unwrap();
        assert_eq!(location.base.path(), "/dav/My%20Files/");
        let url = location.uri("/a b/c.txt", false).unwrap();
        assert_eq!(url.as_str(), "https://example.com/dav/My%20Files/a%20b/c.txt");
        let id = location.id(&url).unwrap();
        assert_eq!(id, "/a%20b/c.txt");
        assert_eq!(location.child("/", "x y").unwrap(), "/x%20y");
        assert_eq!(
            location.uri("/../etc", false).unwrap_err().message,
            "WebDAV 文件或文件夹名称无效"
        );
    }

    #[test]
    fn location_rejects_unsafe_urls() {
        let err = WebDavLocation::new("https://user:pass@example.com/dav").unwrap_err();
        assert_eq!(
            err.message,
            "请输入完整 WebDAV 目录地址，不含账号、查询参数或片段"
        );
        assert!(WebDavLocation::new("https://example.com/dav?x=1").is_err());
        assert!(WebDavLocation::new("ftp://example.com/dav").is_err());
        assert_eq!(
            WebDavLocation::check_name("..").unwrap_err().message,
            "WebDAV 文件或文件夹名称无效"
        );
    }

    #[test]
    fn credential_builder_matches_dart_fields() {
        let credential = WebDavLocation::credential(
            "https://example.com/dav",
            " alice ",
            true,
            "secret",
        )
        .unwrap();
        assert_eq!(credential.label, "alice");
        assert_eq!(credential.field("primary"), "https://example.com/dav/");
        assert_eq!(credential.field("authType"), "webdav");
        assert_eq!(credential.field("rememberPassword"), "true");
        assert_eq!(credential.field("password"), "secret");
        assert!(!credential.field("sessionId").is_empty());
    }

    #[test]
    fn parses_multistatus_with_namespaces_and_properties() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/dav/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/a%20b.txt</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype/>
        <d:getcontentlength>123</d:getcontentlength>
        <d:getlastmodified>Tue, 15 Nov 1994 08:12:31 GMT</d:getlastmodified>
        <d:getetag>"tag-1"</d:getetag>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/sub/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#;
        let location = WebDavLocation::new("https://example.com/dav").unwrap();
        let files = parse_web_dav_files(xml, &location, "/").unwrap();
        // The parent collection itself is skipped (Dart requires the target to
        // be exactly one segment below the listed directory).
        assert_eq!(files.len(), 2);
        let file = files
            .iter()
            .find(|f| f.name == "a b.txt")
            .expect("file present");
        assert_eq!(file.id, "/a%20b.txt");
        assert_eq!(file.size, 123);
        assert_eq!(file.modified_at, "1994-11-15T08:12:31.000Z");
        assert_eq!(file.token, "\"tag-1\"");
        let sub = files.iter().find(|f| f.id == "/sub").unwrap();
        assert!(sub.is_directory);
    }

    #[test]
    fn rejects_doctype_and_wrong_root() {
        let location = WebDavLocation::new("https://example.com/dav").unwrap();
        let err = parse_web_dav_files(
            "<!DOCTYPE foo><d:multistatus xmlns:d=\"DAV:\"/>",
            &location,
            "/",
        )
        .unwrap_err();
        assert_eq!(err.message, "WebDAV 目录响应不受支持");
        let err = parse_web_dav_files("<root/>", &location, "/").unwrap_err();
        assert_eq!(err.message, "WebDAV 返回的目录格式无效");
    }
}
