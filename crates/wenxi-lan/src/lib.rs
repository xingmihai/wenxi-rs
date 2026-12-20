//! `wenxi-lan`: LAN device interconnection (port of `lib/lan/`).
//!
//! Implements the `wenxi-lan-1` protocol: device discovery over UDP, the
//! HTTP API (`/v1/info`, `/v1/discover`, `/v1/pair`, `/v1/shares`, `/v1/inbox`,
//! `/v1/files/{token}/{id}`), connection codes, Bearer sessions and ranged
//! file downloads with SHA-256 verification. The browser upload/zip extensions
//! of the Flutter version are intentionally reduced to a read-only landing
//! page in this port.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json as AxJson, Router};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use tokio_util::io::ReaderStream;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{new_id, DownloadSpec};

pub const LAN_PROTOCOL: &str = "wenxi-lan-1";
pub const LAN_HTTP_PORT: u16 = 52381;
pub const LAN_DISCOVERY_PORT: u16 = 52380;
pub const LAN_MAX_FILES: usize = 10_000;
pub const LAN_MAX_MESSAGE_LENGTH: usize = 32_768;
pub const LAN_MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 81);

/// 32 lowercase hex characters (Dart `lanId()` strips dashes from a UUID).
pub fn lan_id() -> String {
    new_id().replace('-', "")
}

/// Accept RFC1918 private, 127/8 loopback, CGNAT 100.64/10 and link-local 169.254.
pub fn is_lan_address(value: &str) -> bool {
    let Ok(ip) = value.parse::<Ipv4Addr>() else {
        return false;
    };
    let b = ip.octets();
    b[0] == 10
        || b[0] == 127
        || (b[0] == 100 && (64..=127).contains(&b[1]))
        || (b[0] == 192 && b[1] == 168)
        || (b[0] == 172 && (16..=31).contains(&b[1]))
        || (b[0] == 169 && b[1] == 254)
}

/// Validate a user-entered LAN address (http://host:port).
pub fn lan_address(value: &str) -> AppResult<url::Url> {
    let text = value.trim();
    let with_scheme = if text.contains("://") {
        text.to_string()
    } else {
        format!("http://{text}")
    };
    let uri = url::Url::parse(&with_scheme).map_err(|_| {
        AppError::new("请输入同一局域网设备的 HTTP 地址，例如 http://192.168.1.8:52381")
    })?;
    let valid = uri.scheme() == "http"
        && uri.host_str().map(is_lan_address).unwrap_or(false)
        && uri.username().is_empty()
        && uri.password().is_none()
        && uri.port().map(|p| p > 0).unwrap_or(false);
    require(
        valid,
        "请输入同一局域网设备的 HTTP 地址，例如 http://192.168.1.8:52381",
    )?;
    Ok(uri)
}

/// Validate a relative share path (no empty components, `.` or `..`).
pub fn lan_relative_path(value: &str) -> AppResult<String> {
    let parts: Vec<&str> = value.split('/').collect();
    let valid = !value.is_empty()
        && value.len() <= 2048
        && parts.len() <= 64
        && parts.iter().all(|part| {
            !part.is_empty()
                && *part != "."
                && *part != ".."
                && !part.contains('\\')
                && !part.chars().any(|c| c == '\0' || c.is_control())
        });
    require(valid, "分享包含无效文件名或目录")?;
    Ok(value.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeer {
    pub id: String,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub last_seen: Instant,
}

impl LanPeer {
    pub fn base(&self) -> String {
        format!("http://{}:{}", self.address, self.port)
    }

    pub fn from_json(data: &Json, address: &str, now: Instant) -> AppResult<Self> {
        require(
            data.str("protocol") == LAN_PROTOCOL,
            "对方不是兼容的文析助手设备",
        )?;
        require(is_lan_address(address), "设备不在局域网内")?;
        let id = data.str("id");
        let name = data.str("name");
        let port = data.integer("port");
        let valid = regex::Regex::new(r"^[a-f0-9]{32}$").unwrap().is_match(&id)
            && !name.is_empty()
            && name.chars().count() <= 64
            && !name.chars().any(|c| c <= '\u{1f}')
            && (1..=65535).contains(&port);
        require(valid, "设备信息无效")?;
        Ok(Self {
            id,
            name,
            address: address.to_string(),
            port: port as u16,
            last_seen: now,
        })
    }

    pub fn to_json(&self, discover: bool) -> Json {
        as_json(&json!({
            "protocol": LAN_PROTOCOL,
            "id": self.id,
            "name": self.name,
            "port": self.port,
            "discover": discover,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanFileEntry {
    pub id: String,
    pub path: String,
    pub size: i64,
    pub sha256: String,
}

impl LanFileEntry {
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    pub fn directory(&self) -> &str {
        match self.path.rfind('/') {
            Some(i) => &self.path[..i],
            None => "",
        }
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "id": self.id,
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
        }))
    }

    pub fn from_json(data: &Json) -> AppResult<Self> {
        let id = data.str("id");
        let hash = data.str("sha256");
        let size = data.integer_or("size", -1);
        let valid = regex::Regex::new(r"^[a-f0-9]{32}$").unwrap().is_match(&id)
            && regex::Regex::new(r"^[a-f0-9]{64}$").unwrap().is_match(&hash)
            && (0..=16i64 * 1024 * 1024 * 1024 * 1024).contains(&size);
        require(valid, "分享文件信息无效")?;
        Ok(Self {
            id,
            path: lan_relative_path(&data.str("path"))?,
            size,
            sha256: hash,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanManifest {
    pub token: String,
    pub name: String,
    pub files: Vec<LanFileEntry>,
    pub directories: Vec<String>,
    pub expires_at: Option<i64>,
}

impl LanManifest {
    pub fn size(&self) -> i64 {
        self.files.iter().map(|f| f.size).sum()
    }

    pub fn single_file(&self) -> bool {
        self.files.len() == 1 && self.directories.is_empty()
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "protocol": LAN_PROTOCOL,
            "token": self.token,
            "name": self.name,
            "files": self.files.iter().map(|f| Value::Object(f.to_json())).collect::<Vec<_>>(),
            "directories": self.directories,
            "expiresAt": self.expires_at,
        }))
    }

    pub fn from_json(data: &Json) -> AppResult<Self> {
        let token = data.str("token");
        let name = data.str("name");
        let raw_files = data.get("files").and_then(|v| v.as_array());
        let raw_dirs = data.get("directories").and_then(|v| v.as_array());
        let header_valid = data.str("protocol") == LAN_PROTOCOL
            && regex::Regex::new(r"^[a-f0-9]{32}$").unwrap().is_match(&token)
            && !name.is_empty()
            && name.chars().count() <= 180
            && raw_files.is_some()
            && raw_dirs.is_some();
        require(header_valid, "分享信息无效或版本不兼容")?;
        let raw_files = raw_files.unwrap();
        let raw_dirs = raw_dirs.unwrap();
        require(
            raw_files.len() <= LAN_MAX_FILES && raw_dirs.len() <= LAN_MAX_FILES,
            "分享文件数量过多",
        )?;
        let mut files = Vec::new();
        for value in raw_files {
            files.push(LanFileEntry::from_json(&as_json(value))?);
        }
        let mut directories = Vec::new();
        for value in raw_dirs {
            let text = match value {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            directories.push(lan_relative_path(&text)?);
        }
        let mut paths: HashSet<String> = HashSet::new();
        let mut ids: HashSet<String> = HashSet::new();
        for directory in &directories {
            require(paths.insert(directory.to_lowercase()), "分享包含重复目录")?;
        }
        for file in &files {
            require(
                paths.insert(file.path.to_lowercase()) && ids.insert(file.id.clone()),
                "分享包含重复文件",
            )?;
        }
        let file_paths: HashSet<String> = files.iter().map(|f| f.path.to_lowercase()).collect();
        for path in &paths {
            let mut parent = parent_posix(path);
            while parent != "." && !parent.is_empty() {
                require(!file_paths.contains(&parent), "分享文件和目录名称冲突")?;
                parent = parent_posix(&parent);
            }
        }
        require(!files.is_empty() || !directories.is_empty(), "分享没有文件")?;
        let expires_at = data
            .get("expiresAt")
            .and_then(|v| v.as_i64());
        Ok(Self {
            token,
            name,
            files,
            directories,
            expires_at,
        })
    }

    /// Build DownloadSpecs pointing at `origin` (e.g. http://192.168.1.5:52381).
    pub fn downloads(&self, origin: &url::Url) -> AppResult<Vec<DownloadSpec>> {
        let origin_text = origin.to_string();
        lan_address(&origin_text)?;
        let transfer_id = lan_id();
        let mut out = Vec::new();
        for file in &self.files {
            let mut url = origin.clone();
            url.set_path(&format!("/v1/files/{}/{}", self.token, file.id));
            url.set_query(Some(&format!("transfer={transfer_id}")));
            url.set_fragment(None);
            let mut spec = DownloadSpec::new(url.to_string(), file.name());
            spec.relative_path = file.directory().to_string();
            spec.expected_size = file.size;
            spec.checksum_type = Some("sha256".into());
            spec.checksum_value = Some(file.sha256.clone());
            spec.profile = Some("lan".into());
            out.push(spec);
        }
        Ok(out)
    }
}

fn parent_posix(path: &str) -> String {
    match path.rfind('/') {
        Some(i) if i > 0 => path[..i].to_string(),
        Some(_) => ".".to_string(),
        None => ".".to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanShareSummary {
    pub token: String,
    pub name: String,
    pub file_count: i64,
    pub size: i64,
}

impl LanShareSummary {
    pub fn from_json(data: &Json) -> AppResult<Self> {
        let token = data.str("token");
        let name = data.str("name");
        let count = data.integer("fileCount");
        let size = data.integer("size");
        let valid = regex::Regex::new(r"^[a-f0-9]{32}$").unwrap().is_match(&token)
            && !name.is_empty()
            && name.chars().count() <= 180
            && (0..=LAN_MAX_FILES as i64).contains(&count)
            && size >= 0;
        require(valid, "分享列表格式无效")?;
        Ok(Self { token, name, file_count: count, size })
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "token": self.token,
            "name": self.name,
            "fileCount": self.file_count,
            "size": self.size,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanInboxItem {
    pub id: String,
    pub sender: String,
    pub sender_id: String,
    pub kind: String,
    pub value: String,
    pub created_at: i64,
    pub read: bool,
}

impl LanInboxItem {
    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "id": self.id,
            "sender": self.sender,
            "senderId": self.sender_id,
            "kind": self.kind,
            "value": self.value,
            "createdAt": self.created_at,
            "read": self.read,
        }))
    }

    pub fn from_json(data: &Json) -> Self {
        Self {
            id: data.str("id"),
            sender: data.str("sender"),
            sender_id: data.str("senderId"),
            kind: data.str("kind"),
            value: data.str("value"),
            created_at: data.integer("createdAt"),
            read: data.boolean("read"),
        }
    }
}

/// Parse one HTTP byte range, exclusive end (port of `lanByteRange`).
pub fn lan_byte_range(header: Option<&str>, size: i64) -> Result<Option<(i64, i64)>, String> {
    let Some(header) = header else {
        return Ok(None);
    };
    let re = regex::Regex::new(r"^bytes=(\d*)-(\d*)$").unwrap();
    let Some(caps) = re.captures(header.trim()) else {
        return Err("Invalid Range".into());
    };
    if size <= 0 {
        return Err("Invalid Range".into());
    }
    let left = &caps[1];
    let right = &caps[2];
    if left.is_empty() {
        let suffix = right.parse::<i64>().unwrap_or(0);
        if suffix <= 0 {
            return Err("Invalid Range".into());
        }
        let start = (size - suffix).clamp(0, size);
        return Ok(Some((start, size)));
    }
    let start = left.parse::<i64>().ok();
    let last = if right.is_empty() {
        Some(size - 1)
    } else {
        right.parse::<i64>().ok()
    };
    let (Some(start), Some(last)) = (start, last) else {
        return Err("Invalid Range".into());
    };
    if start >= size || last < start {
        return Err("Invalid Range".into());
    }
    Ok(Some((start, (last + 1).clamp(0, size))))
}

#[derive(Debug, Clone)]
pub struct LanConfig {
    pub name: String,
    pub requested_port: u16,
    pub requested_discovery_port: u16,
    pub discovery_enabled: bool,
}

impl Default for LanConfig {
    fn default() -> Self {
        Self {
            name: "AsterLink".to_string(),
            requested_port: LAN_HTTP_PORT,
            requested_discovery_port: LAN_DISCOVERY_PORT,
            discovery_enabled: true,
        }
    }
}

struct ShareRecord {
    manifest: LanManifest,
    sources: HashMap<String, PathBuf>,
}

#[derive(Clone)]
struct SessionRecord {
    id: String,
    address: String,
    name: String,
    expires: Instant,
}

struct LanState {
    id: String,
    name: String,
    code: String,
    running: bool,
    port: u16,
    shares: HashMap<String, ShareRecord>,
    sessions: HashMap<String, SessionRecord>,
    peers: HashMap<String, LanPeer>,
    inbox: Vec<LanInboxItem>,
    attempts: HashMap<String, Vec<Instant>>,
}

struct Inner {
    state: RwLock<LanState>,
    config: LanConfig,
    shutdown: CancellationToken,
    client: reqwest::Client,
    peers: RwLock<HashMap<String, LanPeer>>,
}

#[derive(Clone)]
pub struct LanService {
    inner: Arc<Inner>,
}

impl LanService {
    pub fn new(config: LanConfig) -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let inner = Inner {
            state: RwLock::new(LanState {
                id: lan_id(),
                name: config.name.clone(),
                code: random_code(),
                running: false,
                port: 0,
                shares: HashMap::new(),
                sessions: HashMap::new(),
                peers: HashMap::new(),
                inbox: Vec::new(),
                attempts: HashMap::new(),
            }),
            config,
            shutdown: CancellationToken::new(),
            client,
            peers: RwLock::new(HashMap::new()),
        };
        Self { inner: Arc::new(inner) }
    }

    pub async fn id(&self) -> String {
        self.inner.state.read().await.id.clone()
    }

    pub async fn name(&self) -> String {
        self.inner.state.read().await.name.clone()
    }

    pub async fn connection_code(&self) -> String {
        self.inner.state.read().await.code.clone()
    }

    pub async fn running(&self) -> bool {
        self.inner.state.read().await.running
    }

    pub async fn port(&self) -> u16 {
        self.inner.state.read().await.port
    }

    pub async fn inbox(&self) -> Vec<LanInboxItem> {
        self.inner.state.read().await.inbox.clone()
    }

    pub async fn mark_inbox_read(&self, id: &str) {
        let mut state = self.inner.state.write().await;
        if let Some(item) = state.inbox.iter_mut().find(|i| i.id == id) {
            item.read = true;
        }
    }

    pub async fn peers(&self) -> Vec<LanPeer> {
        self.inner.peers.read().await.values().cloned().collect()
    }

    /// Start the HTTP server and (optionally) UDP discovery.
    pub async fn start(&self) -> AppResult<()> {
        {
            let state = self.inner.state.read().await;
            if state.running {
                return Ok(());
            }
        }
        let listener = match TcpListener::bind(("0.0.0.0", self.inner.config.requested_port)).await {
            Ok(listener) => listener,
            Err(_) => TcpListener::bind(("0.0.0.0", 0))
                .await
                .map_err(|e| AppError::new(format!("无法启动局域网服务：{e}")))?,
        };
        let port = listener
            .local_addr()
            .map(|a| a.port())
            .map_err(|e| AppError::new(e.to_string()))?;
        {
            let mut state = self.inner.state.write().await;
            state.running = true;
            state.port = port;
        }
        let app = Router::new()
            .route("/", get(browser_home))
            .route("/s/:token", get(browser_share))
            .route("/v1/info", get(info_handler))
            .route("/v1/discover", post(discover_handler))
            .route("/v1/pair", post(pair_handler))
            .route("/v1/shares", get(shares_handler))
            .route("/v1/shares/:token", get(share_manifest_handler))
            .route("/v1/inbox", get(inbox_handler).post(inbox_post_handler))
            .route("/v1/files/:token/:id", get(file_handler))
            .with_state(self.clone());
        let shutdown = self.inner.shutdown.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { shutdown.cancelled().await })
                .await;
        });
        if self.inner.config.discovery_enabled {
            self.spawn_discovery();
        }
        Ok(())
    }

    pub async fn stop(&self) {
        self.inner.shutdown.cancel();
        let mut state = self.inner.state.write().await;
        state.running = false;
        state.shares.clear();
        state.sessions.clear();
    }

    /// Create a share from local files. `files` maps relative path -> local path.
    pub async fn create_share(
        &self,
        name: &str,
        files: Vec<(String, PathBuf)>,
        directories: Vec<String>,
        ttl: Option<Duration>,
    ) -> AppResult<LanManifest> {
        let mut entries = Vec::new();
        let mut sources = HashMap::new();
        for (relative, path) in files {
            let relative = lan_relative_path(&relative)?;
            let metadata = tokio::fs::metadata(&path)
                .await
                .map_err(|e| AppError::new(format!("无法读取分享文件：{e}")))?;
            let sha256 = sha256_file(&path).await?;
            let id = lan_id();
            entries.push(LanFileEntry {
                id: id.clone(),
                path: relative.clone(),
                size: metadata.len() as i64,
                sha256,
            });
            sources.insert(id, path);
        }
        let expires_at = ttl.map(|t| {
            chrono::Utc::now().timestamp_millis() + t.as_millis() as i64
        });
        let manifest = LanManifest {
            token: lan_id(),
            name: name.to_string(),
            files: entries,
            directories,
            expires_at,
        };
        {
            let mut state = self.inner.state.write().await;
            state.shares.insert(
                manifest.token.clone(),
                ShareRecord { manifest: manifest.clone(), sources },
            );
        }
        Ok(manifest)
    }

    pub async fn list_shares(&self) -> Vec<LanShareSummary> {
        let state = self.inner.state.read().await;
        state
            .shares
            .values()
            .filter(|s| !expired(s.manifest.expires_at))
            .map(|s| LanShareSummary {
                token: s.manifest.token.clone(),
                name: s.manifest.name.clone(),
                file_count: s.manifest.files.len() as i64,
                size: s.manifest.size(),
            })
            .collect()
    }

    /// Pair with a remote device using its 6-digit connection code.
    pub async fn pair(&self, address: &str, port: u16, code: &str) -> AppResult<String> {
        let state = self.inner.state.read().await;
        let body = json!({
            "code": code,
            "id": state.id,
            "name": state.name,
            "port": state.port,
        });
        drop(state);
        let url = format!("http://{address}:{port}/v1/pair");
        let response = self
            .inner
            .client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|_| AppError::new("无法连接对方，请确认处于同一局域网且已开启设备互联。连接电脑时，请在电脑端允许文析助手通过 Windows 防火墙"))?;
        let status = response.status().as_u16();
        let json = response
            .json::<Value>()
            .await
            .map_err(|_| AppError::new("设备响应格式无效"))?;
        let map = as_json(&json);
        if status == 200 {
            let session = map.str("session");
            require(!session.is_empty(), "设备响应缺少会话")?;
            let peer = LanPeer {
                id: map.str("id"),
                name: map.str("name"),
                address: address.to_string(),
                port,
                last_seen: Instant::now(),
            };
            self.inner.peers.write().await.insert(peer.id.clone(), peer);
            return Ok(session);
        }
        Err(AppError::new(map.str_or(
            "error",
            &format!("配对失败（HTTP {status}）"),
        )))
    }

    /// Send an inbox message to a paired peer.
    pub async fn send_message(
        &self,
        address: &str,
        port: u16,
        session: &str,
        kind: &str,
        value: &str,
    ) -> AppResult<()> {
        let body = json!({
            "id": lan_id(),
            "kind": kind,
            "value": value,
        });
        let url = format!("http://{address}:{port}/v1/inbox");
        let response = self
            .inner
            .client
            .post(&url)
            .bearer_auth(session)
            .json(&body)
            .send()
            .await
            .map_err(|_| AppError::new("无法连接对方，请确认处于同一局域网且已开启设备互联"))?;
        if response.status().as_u16() == 200 {
            Ok(())
        } else {
            Err(AppError::new(format!(
                "发送失败（HTTP {}）",
                response.status().as_u16()
            )))
        }
    }

    /// Fetch a share manifest from a peer (share token grants read access).
    pub async fn fetch_manifest(&self, address: &str, port: u16, token: &str) -> AppResult<LanManifest> {
        let url = format!("http://{address}:{port}/v1/shares/{token}");
        let response = self
            .inner
            .client
            .get(&url)
            .send()
            .await
            .map_err(|_| AppError::new("无法连接对方，请确认处于同一局域网且已开启设备互联"))?;
        let status = response.status().as_u16();
        let json = response
            .json::<Value>()
            .await
            .map_err(|_| AppError::new("分享信息格式无效"))?;
        if status != 200 {
            let map = as_json(&json);
            return Err(AppError::new(map.str_or("error", "无法读取分享")));
        }
        LanManifest::from_json(&as_json(&json))
    }

    fn spawn_discovery(self: &Self) {
        let inner = self.inner.clone();
        let service = self.clone();
        let target_port = if self.inner.config.requested_discovery_port == 0 {
            LAN_DISCOVERY_PORT
        } else {
            self.inner.config.requested_discovery_port
        };
        tokio::spawn(async move {
            let bind_port = inner.config.requested_discovery_port;
            let socket = match tokio::net::UdpSocket::bind(("0.0.0.0", bind_port)).await {
                Ok(socket) => socket,
                Err(_) => match tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await {
                    Ok(socket) => socket,
                    Err(_) => return,
                },
            };
            let _ = socket.set_broadcast(true);
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = inner.shutdown.cancelled() => break,
                    _ = interval.tick() => {
                        let packet = {
                            let state = inner.state.read().await;
                            json!({
                                "protocol": LAN_PROTOCOL,
                                "id": state.id,
                                "name": state.name,
                                "port": state.port,
                                "discover": true,
                            })
                            .to_string()
                        };
                        let _ = socket.send_to(packet.as_bytes(), ("255.255.255.255", target_port)).await;
                        let _ = socket.send_to(packet.as_bytes(), (LAN_MULTICAST, target_port)).await;
                    }
                    result = socket.recv_from(&mut buf) => {
                        let Ok((len, source)) = result else { continue };
                        if len > 2048 {
                            continue;
                        }
                        let Ok(text) = std::str::from_utf8(&buf[..len]) else { continue };
                        let Ok(value) = serde_json::from_str::<Value>(text) else { continue };
                        let data = as_json(&value);
                        let address = source.ip().to_string();
                        if !is_lan_address(&address) {
                            continue;
                        }
                        let Ok(peer) = LanPeer::from_json(&data, &address, Instant::now()) else {
                            continue;
                        };
                        {
                            let state = inner.state.read().await;
                            if peer.id == state.id {
                                continue;
                            }
                        }
                        inner.peers.write().await.insert(peer.id.clone(), peer.clone());
                        if data.boolean("discover") {
                            let reply = {
                                let state = inner.state.read().await;
                                json!({
                                    "protocol": LAN_PROTOCOL,
                                    "id": state.id,
                                    "name": state.name,
                                    "port": state.port,
                                    "discover": false,
                                })
                                .to_string()
                            };
                            let _ = socket.send_to(reply.as_bytes(), (address.as_str(), source.port())).await;
                        }
                        let _ = service;
                    }
                }
            }
        });
    }
}

fn random_code() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    format!("{:06}", rng.gen_range(0..1_000_000))
}

fn expired(expires_at: Option<i64>) -> bool {
    expires_at
        .map(|t| t <= chrono::Utc::now().timestamp_millis())
        .unwrap_or(false)
}

async fn sha256_file(path: &Path) -> AppResult<String> {
    use sha2::{Digest, Sha256};
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| AppError::new(format!("无法读取文件：{e}")))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buffer)
            .await
            .map_err(|e| AppError::new(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn info_json(state: &LanState) -> Value {
    json!({
        "protocol": LAN_PROTOCOL,
        "id": state.id,
        "name": state.name,
        "port": state.port,
    })
}

fn json_response(status: StatusCode, value: Value) -> Response {
    let mut response = AxJson(value).into_response();
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert("X-Content-Type-Options", HeaderValue::from_static("nosniff"));
    response
        .headers_mut()
        .insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}

fn error_response(status: StatusCode, message: &str) -> Response {
    json_response(status, json!({"error": message}))
}

async fn info_handler(State(service): State<LanService>) -> Response {
    let state = service.inner.state.read().await;
    json_response(StatusCode::OK, info_json(&state))
}

async fn discover_handler(
    State(service): State<LanService>,
    AxJson(body): AxJson<Value>,
) -> Response {
    let data = as_json(&body);
    let mut peer = match LanPeer::from_json(&data, "127.0.0.1", Instant::now()) {
        Ok(peer) => peer,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, &error.message),
    };
    peer.address = "127.0.0.1".to_string();
    service
        .inner
        .peers
        .write()
        .await
        .insert(peer.id.clone(), peer);
    let state = service.inner.state.read().await;
    json_response(StatusCode::OK, info_json(&state))
}

async fn pair_handler(
    State(service): State<LanService>,
    headers: HeaderMap,
    AxJson(body): AxJson<Value>,
) -> Response {
    let data = as_json(&body);
    let remote = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1")
        .to_string();
    let now = Instant::now();
    let mut state = service.inner.state.write().await;
    let rate_limited = {
        let attempts = state.attempts.entry(remote.clone()).or_default();
        attempts.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        attempts.len() >= 8
    };
    if rate_limited {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "连接码错误次数过多，请一分钟后再试",
        );
    }
    if data.str("code") != state.code {
        state.attempts.entry(remote.clone()).or_default().push(now);
        return error_response(StatusCode::FORBIDDEN, "连接码不正确，请查看对方设备的 6 位连接码");
    }
    let peer_id = data.str("id");
    let peer_name = data.str("name");
    let valid = regex::Regex::new(r"^[a-f0-9]{32}$").unwrap().is_match(&peer_id)
        && !peer_name.is_empty()
        && peer_name.chars().count() <= 64
        && !peer_name.chars().any(|c| c <= '\u{1f}');
    if !valid {
        return error_response(StatusCode::BAD_REQUEST, "设备名称无效");
    }
    state.sessions.retain(|_, s| s.expires > now);
    if state.sessions.len() >= 64 {
        return error_response(StatusCode::TOO_MANY_REQUESTS, "连接设备过多，请稍后重试");
    }
    let token = lan_id();
    let expires = now + Duration::from_secs(4 * 3600);
    state.sessions.insert(
        token.clone(),
        SessionRecord {
            id: peer_id.clone(),
            address: remote.clone(),
            name: peer_name.clone(),
            expires,
        },
    );
    let reply = json!({
        "session": token,
        "id": state.id,
        "name": state.name,
        "bidirectional": false,
    });
    json_response(StatusCode::OK, reply)
}

fn authorize<'a>(state: &'a LanState, headers: &HeaderMap) -> Option<&'a SessionRecord> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))?;
    state
        .sessions
        .get(token)
        .filter(|session| session.expires > Instant::now())
}

async fn shares_handler(State(service): State<LanService>, headers: HeaderMap) -> Response {
    let state = service.inner.state.read().await;
    if authorize(&state, &headers).is_none() {
        return error_response(StatusCode::UNAUTHORIZED, "请先连接对方设备");
    }
    let shares: Vec<Value> = state
        .shares
        .values()
        .filter(|s| !expired(s.manifest.expires_at))
        .map(|s| {
            Value::Object(as_json(&json!({
                "token": s.manifest.token,
                "name": s.manifest.name,
                "fileCount": s.manifest.files.len(),
                "size": s.manifest.size(),
            })))
        })
        .collect();
    json_response(
        StatusCode::OK,
        json!({"senderAddress": "127.0.0.1", "shares": shares}),
    )
}

async fn share_manifest_handler(
    State(service): State<LanService>,
    AxPath(token): AxPath<String>,
) -> Response {
    let state = service.inner.state.read().await;
    let Some(share) = state.shares.get(&token) else {
        return error_response(StatusCode::NOT_FOUND, "分享不存在或已结束");
    };
    if expired(share.manifest.expires_at) {
        return error_response(StatusCode::GONE, "分享已过期");
    }
    json_response(
        StatusCode::OK,
        Value::Object(share.manifest.to_json()),
    )
}

async fn inbox_handler(State(service): State<LanService>, headers: HeaderMap) -> Response {
    let state = service.inner.state.read().await;
    if authorize(&state, &headers).is_none() {
        return error_response(StatusCode::UNAUTHORIZED, "请先连接对方设备");
    }
    let items: Vec<Value> = state
        .inbox
        .iter()
        .map(|item| Value::Object(item.to_json()))
        .collect();
    json_response(StatusCode::OK, json!({"items": items}))
}

async fn inbox_post_handler(
    State(service): State<LanService>,
    headers: HeaderMap,
    AxJson(body): AxJson<Value>,
) -> Response {
    let data = as_json(&body);
    let mut state = service.inner.state.write().await;
    let Some(session) = authorize(&state, &headers).cloned() else {
        return error_response(StatusCode::UNAUTHORIZED, "请先连接对方设备");
    };
    let message_id = data.str("id");
    let kind = data.str("kind");
    let value = data.str("value").trim().to_string();
    let valid = regex::Regex::new(r"^[a-f0-9]{32}$").unwrap().is_match(&message_id)
        && matches!(kind.as_str(), "text" | "link" | "share")
        && !value.is_empty()
        && value.chars().count() <= LAN_MAX_MESSAGE_LENGTH;
    if !valid {
        return error_response(StatusCode::BAD_REQUEST, "消息格式无效");
    }
    if kind == "share" {
        let Ok(uri) = url::Url::parse(&value) else {
            return error_response(StatusCode::BAD_REQUEST, "分享来源与发送设备不一致");
        };
        let path_ok = regex::Regex::new(r"^/s/[a-f0-9]{32}$")
            .unwrap()
            .is_match(uri.path());
        if uri.host_str() != Some(session.address.as_str()) || !path_ok {
            return error_response(StatusCode::BAD_REQUEST, "分享来源与发送设备不一致");
        }
    } else if kind == "link" && wenxi_core::links::LinkParser::parse(&value).is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "消息中没有可识别的链接");
    }
    if let Some(existing) = state.inbox.iter().find(|m| m.id == message_id) {
        if existing.sender_id != session.id || existing.kind != kind || existing.value != value {
            return error_response(StatusCode::CONFLICT, "消息标识已被使用");
        }
        return json_response(StatusCode::OK, json!({"ok": true}));
    }
    let item = LanInboxItem {
        id: message_id,
        sender: session.name.clone(),
        sender_id: session.id.clone(),
        kind,
        value,
        created_at: chrono::Utc::now().timestamp_millis(),
        read: false,
    };
    let response = json_response(StatusCode::OK, json!({"ok": true, "item": item.to_json()}));
    state.inbox.push(item);
    if state.inbox.len() > 200 {
        let drain = state.inbox.len() - 200;
        state.inbox.drain(0..drain);
    }
    response
}

async fn file_handler(
    State(service): State<LanService>,
    AxPath((token, id)): AxPath<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let _ = query;
    let (path, size, sha256) = {
        let state = service.inner.state.read().await;
        let Some(share) = state.shares.get(&token) else {
            return error_response(StatusCode::NOT_FOUND, "分享不存在或已结束");
        };
        if expired(share.manifest.expires_at) {
            return error_response(StatusCode::GONE, "分享已过期");
        }
        let Some(entry) = share.manifest.files.iter().find(|f| f.id == id) else {
            return error_response(StatusCode::NOT_FOUND, "分享文件不存在");
        };
        let Some(path) = share.sources.get(&id) else {
            return error_response(StatusCode::NOT_FOUND, "分享文件不存在");
        };
        (path.clone(), entry.size, entry.sha256.clone())
    };
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let parsed = match lan_byte_range(range.as_deref(), size) {
        Ok(value) => value,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{size}"))
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::RANGE_NOT_SATISFIABLE.into_response());
        }
    };
    let mut file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(_) => return error_response(StatusCode::NOT_FOUND, "分享文件已不存在"),
    };
    let (start, end) = parsed.unwrap_or((0, size));
    if start > 0 {
        if file.seek(std::io::SeekFrom::Start(start as u64)).await.is_err() {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "无法读取分享文件");
        }
    }
    let length = (end - start).max(0);
    let stream = ReaderStream::with_capacity(tokio::io::AsyncReadExt::take(file, length as u64), 64 * 1024);
    let mut builder = Response::builder()
        .status(if parsed.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        })
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, length.to_string())
        .header(header::ETAG, format!("\"{sha256}\""))
        .header("X-Content-Type-Options", "nosniff")
        .header(header::CACHE_CONTROL, "no-store");
    if parsed.is_some() {
        builder = builder.header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{}/{size}", end - 1),
        );
    }
    builder.body(Body::from_stream(stream)).unwrap_or_else(|_| {
        error_response(StatusCode::INTERNAL_SERVER_ERROR, "无法读取分享文件")
    })
}

async fn browser_home(State(service): State<LanService>) -> Response {
    let state = service.inner.state.read().await;
    let html = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>文析助手 · 设备互联</title></head><body><h1>文析助手</h1><p>设备：{} · 协议 {}</p><p>在另一台设备上输入本机地址 http://<本机IP>:{} 与 6 位连接码即可互传文件。</p></body></html>",
        state.name, LAN_PROTOCOL, state.port
    );
    let mut response = Html(html).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn browser_share(
    State(service): State<LanService>,
    AxPath(token): AxPath<String>,
) -> Response {
    let state = service.inner.state.read().await;
    let Some(share) = state.shares.get(&token) else {
        return error_response(StatusCode::NOT_FOUND, "分享不存在或已结束");
    };
    if expired(share.manifest.expires_at) {
        return error_response(StatusCode::GONE, "分享已过期");
    }
    let mut items = String::new();
    for file in &share.manifest.files {
        items.push_str(&format!(
            "<li><a href=\"/v1/files/{}/{}\">{}</a> ({} bytes)</li>",
            share.manifest.token,
            file.id,
            html_escape(file.name()),
            file.size
        ));
    }
    let html = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>{}</title></head><body><h1>{}</h1><ul>{}</ul></body></html>",
        html_escape(&share.manifest.name),
        html_escape(&share.manifest.name),
        items
    );
    Html(html).into_response()
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_lan_addresses() {
        assert!(is_lan_address("192.168.1.8"));
        assert!(is_lan_address("100.64.1.2"));
        assert!(is_lan_address("169.254.1.2"));
        assert!(!is_lan_address("8.8.8.8"));
        assert!(!is_lan_address("example.com"));
    }

    #[test]
    fn parses_byte_ranges() {
        assert_eq!(lan_byte_range(None, 10).unwrap(), None);
        assert_eq!(lan_byte_range(Some("bytes=2-5"), 10).unwrap(), Some((2, 6)));
        assert_eq!(lan_byte_range(Some("bytes=-3"), 10).unwrap(), Some((7, 10)));
        assert!(lan_byte_range(Some("bytes=5-2"), 10).is_err());
    }

    #[test]
    fn manifest_round_trips() {
        let manifest = LanManifest {
            token: "a".repeat(32),
            name: "share".into(),
            files: vec![LanFileEntry {
                id: "b".repeat(32),
                path: "dir/file.txt".into(),
                size: 5,
                sha256: "c".repeat(64),
            }],
            directories: vec!["empty".into()],
            expires_at: None,
        };
        let json = manifest.to_json();
        let back = LanManifest::from_json(&json).unwrap();
        assert_eq!(back, manifest);
    }

    #[test]
    fn validates_relative_paths() {
        assert!(lan_relative_path("a/b.txt").is_ok());
        assert!(lan_relative_path("../a").is_err());
        assert!(lan_relative_path("").is_err());
    }
}
