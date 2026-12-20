//! Port of `bt_sources.dart`, `cloud_search_options.dart`,
//! `cloud_list_preferences.dart`, `download_destination.dart`, `webdav.dart`
//! and `browser_return.dart`.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::{require, AppError, AppResult};
use crate::file_types::{file_kind, is_office_document, FileKind};
use crate::json::{as_json, Json, JsonExt};
use crate::models::{new_id, BrowseSession, CloudFile, CloudPlatform, Credential};
use crate::resource_search_domain::ResourceSearchHit;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtSources {
    pub connected: i64,
    pub known: i64,
    pub seeders: i64,
    pub webseeds: i64,
    pub trackers: i64,
    pub upload_limit: i64,
    pub session_reused: bool,
}

impl BtSources {
    pub fn from_json(value: &Json) -> Self {
        Self {
            connected: value.integer("connected").clamp(0, 100_000),
            known: value.integer("known").clamp(0, 100_000),
            seeders: value.integer("seeders").clamp(0, 100_000),
            webseeds: value.integer("webseeds").clamp(0, 100_000),
            trackers: value.integer("trackers").clamp(0, 100_000),
            upload_limit: value.integer("uploadLimit").clamp(0, 1 << 50),
            session_reused: value.boolean("sessionReused"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudSearchCategory {
    All,
    Video,
    Document,
    Image,
    Audio,
    Archive,
    Folder,
    Other,
}

impl CloudSearchCategory {
    pub const ALL: [CloudSearchCategory; 8] = [
        Self::All,
        Self::Video,
        Self::Document,
        Self::Image,
        Self::Audio,
        Self::Archive,
        Self::Folder,
        Self::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Video => "video",
            Self::Document => "document",
            Self::Image => "image",
            Self::Audio => "audio",
            Self::Archive => "archive",
            Self::Folder => "folder",
            Self::Other => "other",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Video => "视频",
            Self::Document => "文档",
            Self::Image => "图片",
            Self::Audio => "音频",
            Self::Archive => "压缩包",
            Self::Folder => "文件夹",
            Self::Other => "其他",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|item| item.as_str() == value)
    }

    pub fn matches(self, file: &CloudFile) -> bool {
        if self == Self::All {
            return true;
        }
        if file.is_directory {
            return self == Self::Folder;
        }
        let kind = file_kind(&file.name, false);
        let document_file = kind == FileKind::Text
            || kind == FileKind::Pdf
            || is_office_document(&file.name)
            || file
                .name
                .rsplit('.')
                .next()
                .unwrap_or(&file.name)
                .to_lowercase()
                == "epub";
        match self {
            Self::All => true,
            Self::Folder => false,
            Self::Video => kind == FileKind::Video,
            Self::Image => kind == FileKind::Image,
            Self::Audio => kind == FileKind::Audio,
            Self::Archive => kind == FileKind::Archive,
            Self::Document => document_file,
            Self::Other => {
                !document_file
                    && !matches!(
                        kind,
                        FileKind::Video | FileKind::Image | FileKind::Audio | FileKind::Archive
                    )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudListPreferences {
    pub order: Vec<CloudPlatform>,
    pub hidden: Vec<CloudPlatform>,
}

impl CloudListPreferences {
    pub fn new(value: Option<&Value>, defaults: &[CloudPlatform]) -> Self {
        let mut available: Vec<CloudPlatform> = Vec::new();
        for platform in defaults {
            if !available.contains(platform) {
                available.push(*platform);
            }
        }
        let data = value.and_then(|value| value.as_object());
        let mut order: Vec<CloudPlatform> = Vec::new();
        if let Some(saved_order) = data
            .and_then(|data| data.get("order"))
            .and_then(|value| value.as_array())
        {
            for name in saved_order {
                let Some(name) = name.as_str() else {
                    continue;
                };
                if let Some(platform) = available
                    .iter()
                    .copied()
                    .find(|platform| platform.name() == name)
                {
                    if !order.contains(&platform) {
                        order.push(platform);
                    }
                }
            }
        }
        for platform in &available {
            if !order.contains(platform) {
                order.push(*platform);
            }
        }
        let mut hidden: Vec<CloudPlatform> = Vec::new();
        if let Some(saved_hidden) = data
            .and_then(|data| data.get("hidden"))
            .and_then(|value| value.as_array())
        {
            for name in saved_hidden {
                let Some(name) = name.as_str() else {
                    continue;
                };
                if let Some(platform) = available
                    .iter()
                    .copied()
                    .find(|platform| platform.name() == name)
                {
                    if !hidden.contains(&platform) {
                        hidden.push(platform);
                    }
                }
            }
        }
        Self { order, hidden }
    }

    pub fn is_hidden(&self, platform: CloudPlatform) -> bool {
        self.hidden.contains(&platform)
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "order": self.order.iter().map(|platform| platform.name()).collect::<Vec<_>>(),
            "hidden": self.hidden.iter().map(|platform| platform.name()).collect::<Vec<_>>(),
        }))
    }
}

/// A confirmed choice. A null path explicitly selects the system directory;
/// an absent choice leaves the caller's default intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadDestinationSelection {
    pub path: Option<String>,
    pub make_default: bool,
}

impl DownloadDestinationSelection {
    pub fn new(path: Option<String>, make_default: bool) -> Self {
        Self { path, make_default }
    }

    pub fn recent(data: &Json) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        if let Some(Value::Array(items)) = data.get("recentDownloadDestinations") {
            for item in items {
                let Some(path) = item.as_str() else {
                    continue;
                };
                if path.is_empty() || result.iter().any(|existing| existing == path) {
                    continue;
                }
                result.push(path.to_string());
                if result.len() >= 5 {
                    break;
                }
            }
        }
        result
    }

    pub fn remember(&self, draft: &mut Json) {
        if let Some(path) = &self.path {
            let mut next: Vec<String> = vec![path.clone()];
            for existing in Self::recent(draft) {
                if !next.contains(&existing) {
                    next.push(existing);
                }
            }
            next.truncate(5);
            draft.insert(
                "recentDownloadDestinations".into(),
                Value::Array(next.into_iter().map(Value::String).collect()),
            );
        }
    }
}

/// Paths are relative to the configured collection, with encoded segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavLocation {
    pub base: Url,
}

fn forbidden_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[/\\\x00-\x1f\x7f]").unwrap())
}

fn forbidden_value_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\\\x00-\x1f\x7f]").unwrap())
}

fn forbidden_user_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[:\x00-\x1f\x7f]").unwrap())
}

fn decode_webdav_segment(segment: &str) -> AppResult<String> {
    let bytes = segment.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(AppError::new("WebDAV 路径编码无效"));
            }
            let high = (bytes[index + 1] as char)
                .to_digit(16)
                .ok_or_else(|| AppError::new("WebDAV 路径编码无效"))?;
            let low = (bytes[index + 2] as char)
                .to_digit(16)
                .ok_or_else(|| AppError::new("WebDAV 路径编码无效"))?;
            out.push((high * 16 + low) as u8);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| AppError::new("WebDAV 路径编码无效"))
}

impl WebDavLocation {
    pub fn new(url: &str) -> AppResult<Self> {
        let message = "请输入完整 WebDAV 目录地址，不含账号、查询参数或片段";
        let trimmed = url.trim();
        let uri = Url::parse(trimmed).map_err(|_| AppError::new(message))?;
        require(
            matches!(uri.scheme(), "http" | "https")
                && uri.host_str().map(|host| !host.is_empty()).unwrap_or(false)
                && uri.username().is_empty()
                && uri.password().is_none()
                && uri.query().is_none()
                && uri.fragment().is_none()
                && !forbidden_value_regex().is_match(url),
            message,
        )?;
        // Validate before Uri normalizes dot segments in an untrusted path.
        static PREFIX: OnceLock<Regex> = OnceLock::new();
        let prefix = PREFIX
            .get_or_init(|| Regex::new(r"(?i)^https?://[^/]*").unwrap());
        let raw_path = prefix.replace(trimmed, "").into_owned();
        let segments = Self::segments(&raw_path)?;
        let encoded_segments: Vec<String> = segments
            .iter()
            .map(|segment| crate::ed2k::encode_component(segment))
            .collect();
        let mut path = format!("/{}", encoded_segments.join("/"));
        if !segments.is_empty() {
            path.push('/');
        }
        let authority = match uri.port() {
            Some(port) => format!("{}:{port}", uri.host_str().unwrap_or("")),
            None => uri.host_str().unwrap_or("").to_string(),
        };
        let base = Url::parse(&format!("{}://{authority}{path}", uri.scheme()))
            .map_err(|_| AppError::new(message))?;
        Ok(Self { base })
    }

    pub fn check_name(name: &str) -> AppResult<()> {
        require(
            !name.is_empty()
                && name != "."
                && name != ".."
                && !forbidden_name_regex().is_match(name),
            "WebDAV 文件或文件夹名称无效",
        )
    }

    fn segments(path: &str) -> AppResult<Vec<String>> {
        let mut segments: Vec<String> = Vec::new();
        for raw in path.split('/').filter(|segment| !segment.is_empty()) {
            let decoded = decode_webdav_segment(raw)?;
            Self::check_name(&decoded)?;
            segments.push(decoded);
        }
        Ok(segments)
    }

    pub fn uri(&self, id: &str, directory: bool) -> AppResult<Url> {
        require(
            id.starts_with('/') && !id.starts_with("//"),
            "WebDAV 路径无效，请重新打开目录",
        )?;
        require(!id.contains('?') && !id.contains('#'), "WebDAV 路径无效")?;
        let segments = Self::segments(id)?;
        let path = segments
            .iter()
            .map(|segment| crate::ed2k::encode_component(segment))
            .collect::<Vec<_>>()
            .join("/");
        let suffix = if directory && !path.is_empty() { "/" } else { "" };
        self.base
            .join(&format!("{path}{suffix}"))
            .map_err(|_| AppError::new("WebDAV 路径无效"))
    }

    pub fn id(&self, target: &Url) -> Option<String> {
        if !matches!(target.scheme(), "http" | "https")
            || target.scheme() != self.base.scheme()
            || target.host_str() != self.base.host_str()
            || target.port_or_known_default() != self.base.port_or_known_default()
            || !target.username().is_empty()
            || target.password().is_some()
            || target.query().is_some()
            || target.fragment().is_some()
        {
            return None;
        }
        let root = decoded_segments(&self.base)?;
        let path = decoded_segments(target)?;
        if path.len() < root.len()
            || root
                .iter()
                .enumerate()
                .any(|(index, segment)| path[index] != *segment)
        {
            return None;
        }
        let relative = &path[root.len()..];
        if relative.iter().any(|segment| {
            segment == "." || segment == ".." || forbidden_name_regex().is_match(segment)
        }) {
            return None;
        }
        let encoded: Vec<String> = relative
            .iter()
            .map(|segment| crate::ed2k::encode_component(segment))
            .collect();
        Some(format!("/{}", encoded.join("/")))
    }

    pub fn child(&self, parent: &str, name: &str) -> AppResult<String> {
        Self::check_name(name)?;
        let directory = self.uri(parent, true)?;
        let resolved = directory
            .join(&crate::ed2k::encode_component(name))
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
            !forbidden_user_regex().is_match(&user),
            "WebDAV 用户名不能包含冒号或控制字符",
        )?;
        let label = if user.is_empty() {
            location.base.host_str().unwrap_or("").to_string()
        } else {
            user.clone()
        };
        let base = location.base.as_str().to_string();
        let mut hasher = Sha256::new();
        hasher.update(format!("{base}\n{user}").as_bytes());
        let user_id = hex::encode(hasher.finalize());
        let mut fields: HashMap<String, String> = HashMap::new();
        fields.insert("primary".into(), base.clone());
        fields.insert("url".into(), base);
        fields.insert("username".into(), user);
        fields.insert("userId".into(), user_id);
        fields.insert("authType".into(), "webdav".into());
        fields.insert("sessionId".into(), new_id());
        fields.insert("rememberPassword".into(), remember_password.to_string());
        if remember_password {
            fields.insert("password".into(), password.to_string());
        }
        Ok(Credential::new(label, fields))
    }
}

fn decoded_segments(url: &Url) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    for segment in url.path_segments()? {
        let decoded = percent_encoding::percent_decode_str(segment)
            .decode_utf8()
            .ok()?
            .into_owned();
        if !decoded.is_empty() {
            segments.push(decoded);
        }
    }
    Some(segments)
}

/// Minimal in-memory stand-in for the Flutter `ResourcePoolPreview` handle.
/// The full preview service depends on cloud repositories and belongs to a
/// higher layer; the return checkpoint only needs to carry the reference.
#[derive(Debug, Clone)]
pub struct ResourcePoolPreview {
    pub source: ResourceSearchHit,
}

/// One in-memory directory checkpoint for returning from the transfer tab.
/// Session credentials are never written to navigation history on disk.
#[derive(Debug, Clone)]
pub struct BrowserReturnTarget {
    pub session: BrowseSession,
    pub items: Vec<CloudFile>,
    pub trail: Vec<(String, String)>,
    pub scroll_offset: f64,
    pub search_text: String,
    pub pool_preview: Option<ResourcePoolPreview>,
    pub cursor: Option<String>,
}

impl BrowserReturnTarget {
    pub fn new(
        session: BrowseSession,
        items: Vec<CloudFile>,
        trail: Vec<(String, String)>,
        scroll_offset: f64,
        search_text: String,
        pool_preview: Option<ResourcePoolPreview>,
        cursor: Option<String>,
    ) -> Self {
        Self {
            session,
            items,
            trail,
            scroll_offset,
            search_text,
            pool_preview,
            cursor,
        }
    }

    pub fn directory(&self) -> String {
        self.trail
            .last()
            .map(|(_, name)| name.clone())
            .unwrap_or_else(|| "全部文件".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_categories_match_file_kinds() {
        let mut video = CloudFile::new("1", "movie.mp4");
        video.is_directory = false;
        assert!(CloudSearchCategory::Video.matches(&video));
        assert!(!CloudSearchCategory::Document.matches(&video));
        let mut folder = CloudFile::new("2", "folder");
        folder.is_directory = true;
        assert!(CloudSearchCategory::Folder.matches(&folder));
        assert!(CloudSearchCategory::All.matches(&folder));
        let mut epub = CloudFile::new("3", "book.EPUB");
        epub.is_directory = false;
        assert!(CloudSearchCategory::Document.matches(&epub));
        let mut apk = CloudFile::new("4", "app.apk");
        apk.is_directory = false;
        assert!(CloudSearchCategory::Other.matches(&apk));
    }

    #[test]
    fn list_preferences_keep_order_and_hidden() {
        let prefs = CloudListPreferences::new(
            Some(&json!({
                "order": ["quark", "unknown", "baidu"],
                "hidden": ["baidu", "unknown"]
            })),
            &[CloudPlatform::Baidu, CloudPlatform::Quark, CloudPlatform::Aliyun],
        );
        assert_eq!(
            prefs.order,
            vec![CloudPlatform::Quark, CloudPlatform::Baidu, CloudPlatform::Aliyun]
        );
        assert_eq!(prefs.hidden, vec![CloudPlatform::Baidu]);
        assert_eq!(
            prefs.to_json()["order"],
            json!(["quark", "baidu", "aliyun"])
        );
    }

    #[test]
    fn download_destination_recent_dedupes() {
        let mut draft = as_json(&json!({
            "recentDownloadDestinations": ["/a", "/b", "/a", "", 5]
        }));
        assert_eq!(
            DownloadDestinationSelection::recent(&draft),
            vec!["/a".to_string(), "/b".to_string()]
        );
        let selection = DownloadDestinationSelection::new(Some("/c".into()), false);
        selection.remember(&mut draft);
        assert_eq!(
            DownloadDestinationSelection::recent(&draft),
            vec!["/c".to_string(), "/a".to_string(), "/b".to_string()]
        );
    }

    #[test]
    fn webdav_location_round_trips() {
        let location = WebDavLocation::new("https://dav.example.com/dav/").unwrap();
        assert_eq!(location.base.as_str(), "https://dav.example.com/dav/");
        let child = location.child("/", "新 文件.txt").unwrap();
        assert_eq!(child, "/%E6%96%B0%20%E6%96%87%E4%BB%B6.txt");
        let url = location.uri(&child, false).unwrap();
        assert_eq!(location.id(&url).as_deref(), Some(child.as_str()));
        let dir = location.uri("/", true).unwrap();
        assert_eq!(dir.as_str(), "https://dav.example.com/dav/");
        assert!(location.uri("//evil", true).is_err());
        assert!(location.id(&Url::parse("https://other.example.com/dav/x").unwrap()).is_none());
    }

    #[test]
    fn bt_sources_clamp() {
        let sources = BtSources::from_json(&as_json(&json!({
            "connected": -3,
            "known": 200000,
            "seeders": 5,
            "webseeds": 1,
            "trackers": 2,
            "uploadLimit": -1,
            "sessionReused": true
        })));
        assert_eq!(sources.connected, 0);
        assert_eq!(sources.known, 100000);
        assert_eq!(sources.upload_limit, 0);
        assert!(sources.session_reused);
    }
}
