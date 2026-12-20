//! Port of `lib/domain/models.dart`.

use std::collections::HashMap;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};

use crate::download_network_policy::DownloadNetworkPolicy;
use crate::error::{require, AppError, AppResult};
use crate::json::{as_json, objects, strings, Json, JsonExt};
use crate::rapid_transfer::{RapidTransferFile, RapidTransferResult};
use crate::uploads::{UploadFile, UploadProgressCallback};

/// UUID v4 helper (Dart `newId()`).
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CloudPlatform {
    Pan115,
    Baidu,
    Quark,
    Uc,
    Xunlei,
    Pan123,
    Guangya,
    Aliyun,
    C139,
    Tianyi,
    ILanzou,
    Weiyun,
    Wopan,
    Lanzou,
    Ctfile,
    Feijipan,
    Pikpak,
    Github,
    Webdav,
}

impl CloudPlatform {
    pub const ALL: [CloudPlatform; 19] = [
        CloudPlatform::Pan115,
        CloudPlatform::Baidu,
        CloudPlatform::Quark,
        CloudPlatform::Uc,
        CloudPlatform::Xunlei,
        CloudPlatform::Pan123,
        CloudPlatform::Guangya,
        CloudPlatform::Aliyun,
        CloudPlatform::C139,
        CloudPlatform::Tianyi,
        CloudPlatform::ILanzou,
        CloudPlatform::Weiyun,
        CloudPlatform::Wopan,
        CloudPlatform::Lanzou,
        CloudPlatform::Ctfile,
        CloudPlatform::Feijipan,
        CloudPlatform::Pikpak,
        CloudPlatform::Github,
        CloudPlatform::Webdav,
    ];

    /// Dart enum `.name` (lower camel-case, e.g. `pan115`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Pan115 => "pan115",
            Self::Baidu => "baidu",
            Self::Quark => "quark",
            Self::Uc => "uc",
            Self::Xunlei => "xunlei",
            Self::Pan123 => "pan123",
            Self::Guangya => "guangya",
            Self::Aliyun => "aliyun",
            Self::C139 => "c139",
            Self::Tianyi => "tianyi",
            Self::ILanzou => "ilanzou",
            Self::Weiyun => "weiyun",
            Self::Wopan => "wopan",
            Self::Lanzou => "lanzou",
            Self::Ctfile => "ctfile",
            Self::Feijipan => "feijipan",
            Self::Pikpak => "pikpak",
            Self::Github => "github",
            Self::Webdav => "webdav",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Pan115 => "Pan115",
            Self::Baidu => "Baidu",
            Self::Quark => "Quark",
            Self::Uc => "Uc",
            Self::Xunlei => "Xunlei",
            Self::Pan123 => "Pan123",
            Self::Guangya => "Guangya",
            Self::Aliyun => "Aliyun",
            Self::C139 => "C139",
            Self::Tianyi => "Tianyi",
            Self::ILanzou => "ILanzou",
            Self::Weiyun => "Weiyun",
            Self::Wopan => "Wopan",
            Self::Lanzou => "Lanzou",
            Self::Ctfile => "Ctfile",
            Self::Feijipan => "Feijipan",
            Self::Pikpak => "PikPak",
            Self::Github => "GitHub",
            Self::Webdav => "WebDAV",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pan115 => "115网盘",
            Self::Baidu => "百度网盘",
            Self::Quark => "夸克网盘",
            Self::Uc => "UC网盘",
            Self::Xunlei => "迅雷网盘",
            Self::Pan123 => "123网盘",
            Self::Guangya => "光鸭云盘",
            Self::Aliyun => "阿里云盘",
            Self::C139 => "中国移动云盘",
            Self::Tianyi => "天翼云盘",
            Self::ILanzou => "蓝奏云优享版",
            Self::Weiyun => "腾讯微云",
            Self::Wopan => "中国联通云盘",
            Self::Lanzou => "蓝奏云",
            Self::Ctfile => "城通网盘",
            Self::Feijipan => "小飞机网盘",
            Self::Pikpak => "PikPak网盘",
            Self::Github => "GitHub",
            Self::Webdav => "WebDAV",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            Self::Pan115 => "115",
            Self::Baidu => "百度",
            Self::Quark => "夸克",
            Self::Uc => "UC",
            Self::Xunlei => "迅雷",
            Self::Pan123 => "123",
            Self::Guangya => "光鸭",
            Self::Aliyun => "阿里",
            Self::C139 => "139",
            Self::Tianyi => "天翼",
            Self::ILanzou => "蓝奏优享",
            Self::Weiyun => "微云",
            Self::Wopan => "联通",
            Self::Lanzou => "蓝奏",
            Self::Ctfile => "城通",
            Self::Feijipan => "小飞机",
            Self::Pikpak => "PikPak",
            Self::Github => "GitHub",
            Self::Webdav => "WebDAV",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::Pan115 => "115",
            Self::Baidu => "baidu",
            Self::Quark => "quark",
            Self::Uc => "uc",
            Self::Xunlei => "xunlei",
            Self::Pan123 => "123",
            Self::Guangya => "guangya",
            Self::Aliyun => "ali",
            Self::C139 => "yidong",
            Self::Tianyi => "tianyi",
            Self::ILanzou => "lanzous",
            Self::Weiyun => "weiyun",
            Self::Wopan => "wopan",
            Self::Lanzou => "lanzous",
            Self::Ctfile => "ctfile",
            Self::Feijipan => "feijipan",
            Self::Pikpak => "pikpak",
            Self::Github => "github",
            Self::Webdav => "webdav",
        }
    }

    pub fn hosts(self) -> &'static [&'static str] {
        match self {
            Self::Pan115 => &["115.com", "115cdn.com", "115sha1.com"],
            Self::Baidu => &["pan.baidu.com", "baidu.com"],
            Self::Quark => &["quark.cn"],
            Self::Uc => &["uc.cn"],
            Self::Xunlei => &["xunlei.com"],
            Self::Pan123 => &["123pan.com", "123pan.cn"],
            Self::Guangya => &["guangyapan.com"],
            Self::Aliyun => &["aliyundrive.com", "alipan.com"],
            Self::C139 => &["yun.139.com", "caiyun.139.com"],
            Self::Tianyi => &["189.cn"],
            Self::ILanzou => &["ilanzou.com"],
            Self::Weiyun => &["weiyun.com"],
            Self::Wopan => &["pan.wo.cn", "panservice.mail.wo.cn"],
            Self::Lanzou => &["lanzou.com", "lanzous.com", "lanzoux.com"],
            Self::Ctfile => &["ctfile.com", "ctfile.cn", "400gb.com", "545c.com", "pipipan.com"],
            Self::Feijipan => &["feijipan.com"],
            Self::Pikpak => &["mypikpak.com", "mypikpak.net"],
            Self::Github => &["github.com", "raw.githubusercontent.com", "codeload.github.com"],
            Self::Webdav => &[],
        }
    }

    pub fn requires_account(self) -> bool {
        true
    }

    pub fn can_create_folder(self) -> bool {
        true
    }

    pub fn supports_family_cloud(self) -> bool {
        matches!(self, Self::Tianyi | Self::C139 | Self::Wopan)
    }

    pub fn supports_personal_spaces(self) -> bool {
        matches!(self, Self::Aliyun | Self::Ctfile)
    }

    pub fn supports_share_parsing(self) -> bool {
        !matches!(self, Self::ILanzou | Self::Weiyun | Self::Webdav)
    }

    pub fn share_requires_account(self) -> bool {
        !matches!(
            self,
            Self::Baidu
                | Self::Lanzou
                | Self::Guangya
                | Self::Aliyun
                | Self::Wopan
                | Self::Tianyi
                | Self::Quark
                | Self::Uc
                | Self::Ctfile
                | Self::Feijipan
                | Self::Pikpak
                | Self::Github
        )
    }

    pub fn supports_sharing(self) -> bool {
        !matches!(
            self,
            Self::ILanzou | Self::Weiyun | Self::Wopan | Self::Github | Self::Webdav
        )
    }

    pub fn share_unavailable_message(self) -> String {
        format!("{}暂不支持分享解析，请在网盘页登录后浏览个人文件", self.label())
    }

    pub fn exact_file_size(self) -> bool {
        !matches!(self, Self::ILanzou | Self::Lanzou | Self::Feijipan)
    }

    pub fn from_key(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.key() == value || p.name() == value)
    }

    /// MoePal's share classifier accepts these domain families, not a fixed
    /// list of aliases. Use the same rule for pasted links and share-page
    /// redirects.
    pub fn from_host(host: &str) -> Option<Self> {
        let normalized = host.to_lowercase();
        let normalized = normalized.strip_prefix("www.").unwrap_or(&normalized);
        if is_lanzou_host(normalized) {
            return Some(Self::Lanzou);
        }
        if is_pan123_host(normalized) {
            return Some(Self::Pan123);
        }
        for platform in Self::ALL {
            if platform
                .hosts()
                .iter()
                .any(|h| normalized == *h || normalized.ends_with(&format!(".{h}")))
            {
                return Some(platform);
            }
        }
        None
    }

    pub fn supports_upload(self) -> bool {
        true
    }
}

/// `subdomainHostPattern` from models.dart.
pub const SUBDOMAIN_HOST_PATTERN: &str =
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*";
pub const LANZOU_HOST_PATTERN: &str =
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*(?:lanzou[a-z0-9-]*|lan[zs]o[ux])\.(?:com|net|org|cn)";
pub const PAN123_HOST_PATTERN: &str =
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*123\d+\.(?:com|cn)";

pub fn is_lanzou_host(host: &str) -> bool {
    let re = Regex::new(&format!("^{LANZOU_HOST_PATTERN}$")).unwrap();
    re.is_match(host)
}

pub fn is_pan123_host(host: &str) -> bool {
    let re = Regex::new(&format!("^{PAN123_HOST_PATTERN}$")).unwrap();
    re.is_match(host)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedCloudPlatform {
    Aliyun,
    Guangya,
    Weiyun,
}

impl UnsupportedCloudPlatform {
    pub fn label(self) -> &'static str {
        match self {
            Self::Aliyun => "阿里云盘",
            Self::Guangya => "光鸭网盘",
            Self::Weiyun => "腾讯微云",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            Self::Aliyun => "阿里",
            Self::Guangya => "光鸭",
            Self::Weiyun => "微云",
        }
    }

    pub fn hosts(self) -> &'static [&'static str] {
        match self {
            Self::Aliyun => &["aliyundrive.com", "alipan.com"],
            Self::Guangya => &["guangyapan.com"],
            Self::Weiyun => &["weiyun.com"],
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aliyun => "aliyun",
            Self::Guangya => "guangya",
            Self::Weiyun => "weiyun",
        }
    }

    pub fn from_name(value: &str) -> Option<Self> {
        match value {
            "aliyun" => Some(Self::Aliyun),
            "guangya" => Some(Self::Guangya),
            "weiyun" => Some(Self::Weiyun),
            _ => None,
        }
    }

    pub fn from_host(host: &str) -> Option<Self> {
        let normalized = host.to_lowercase();
        for platform in [Self::Aliyun, Self::Guangya, Self::Weiyun] {
            if platform
                .hosts()
                .iter()
                .any(|d| normalized == *d || normalized.ends_with(&format!(".{d}")))
            {
                return Some(platform);
            }
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    CloudShare,
    Direct,
    Magnet,
    Torrent,
    UnsupportedCloud,
    Ed2k,
}

impl LinkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CloudShare => "cloudShare",
            Self::Direct => "direct",
            Self::Magnet => "magnet",
            Self::Torrent => "torrent",
            Self::UnsupportedCloud => "unsupportedCloud",
            Self::Ed2k => "ed2k",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        match value.to_lowercase().as_str() {
            "cloudshare" => Some(Self::CloudShare),
            "direct" => Some(Self::Direct),
            "magnet" => Some(Self::Magnet),
            "torrent" => Some(Self::Torrent),
            "unsupportedcloud" => Some(Self::UnsupportedCloud),
            "ed2k" => Some(Self::Ed2k),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLink {
    pub id: String,
    pub source: String,
    pub url: String,
    pub kind: LinkKind,
    pub platform: Option<CloudPlatform>,
    pub unsupported_platform: Option<UnsupportedCloudPlatform>,
    pub share_id: Option<String>,
    pub passcode: Option<String>,
}

impl ParsedLink {
    pub fn new(source: impl Into<String>, url: impl Into<String>, kind: LinkKind) -> Self {
        Self {
            id: new_id(),
            source: source.into(),
            url: url.into(),
            kind,
            platform: None,
            unsupported_platform: None,
            share_id: None,
            passcode: None,
        }
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    pub fn with_platform(mut self, platform: Option<CloudPlatform>) -> Self {
        self.platform = platform;
        self
    }

    pub fn with_unsupported(mut self, platform: Option<UnsupportedCloudPlatform>) -> Self {
        self.unsupported_platform = platform;
        self
    }

    pub fn with_share_id(mut self, id: Option<String>) -> Self {
        self.share_id = id;
        self
    }

    pub fn with_passcode(mut self, passcode: Option<String>) -> Self {
        self.passcode = passcode;
        self
    }

    pub fn is_cloud_share(&self) -> bool {
        self.kind == LinkKind::CloudShare
            || (self.kind == LinkKind::UnsupportedCloud && self.share_id.is_some())
    }

    pub fn cloud_label(&self) -> Option<&'static str> {
        self.platform
            .map(|p| p.label())
            .or_else(|| self.unsupported_platform.map(|p| p.label()))
    }

    fn encode_query(value: &str) -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    }

    fn decode_query(value: &str) -> Option<String> {
        let mut out = Vec::new();
        let bytes = value.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b'%' => {
                    if i + 2 >= bytes.len() {
                        return None;
                    }
                    let hi = (bytes[i + 1] as char).to_digit(16)?;
                    let lo = (bytes[i + 2] as char).to_digit(16)?;
                    out.push((hi * 16 + lo) as u8);
                    i += 3;
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        String::from_utf8(out).ok()
    }

    /// Dart `textForCopy`: replaces embedded passcode query values while
    /// preserving every other byte of the signed URL.
    pub fn text_for_copy(&self) -> String {
        let Some(code) = self.passcode.as_deref().filter(|c| !c.is_empty()) else {
            return self.url.clone();
        };
        let keys = self.code_keys();
        let replace_codes = |query: &str| -> String {
            query
                .split('&')
                .map(|field| {
                    let Some(sep) = field.find('=') else {
                        return field.to_string();
                    };
                    let key = &field[..sep];
                    let decoded_key = match Self::decode_query(key) {
                        Some(v) => v.to_lowercase(),
                        None => return field.to_string(),
                    };
                    if !keys.contains(&decoded_key.as_str()) {
                        return field.to_string();
                    }
                    if let Some(decoded) = Self::decode_query(&field[sep + 1..]) {
                        if decoded == code {
                            return field.to_string();
                        }
                    }
                    format!("{key}={}", Self::encode_query(code))
                })
                .collect::<Vec<_>>()
                .join("&")
        };

        let hash_pos = self.url.find('#');
        let mut address = match hash_pos {
            Some(pos) => self.url[..pos].to_string(),
            None => self.url.clone(),
        };
        if let Some(qpos) = address.find('?') {
            let prefix = address[..=qpos].to_string();
            let rest = replace_codes(&address[qpos + 1..]);
            address = format!("{prefix}{rest}");
        }
        if let Some(hash_pos) = hash_pos {
            let mut fragment = self.url[hash_pos + 1..].to_string();
            if let Some(qpos) = fragment.find('?') {
                let prefix = fragment[..=qpos].to_string();
                let rest = replace_codes(&fragment[qpos + 1..]);
                fragment = format!("{prefix}{rest}");
            } else if is_legacy_code(&fragment) && fragment.chars().all(|c| c.is_ascii_alphanumeric())
            {
                fragment = Self::encode_query(code);
            } else {
                fragment = replace_codes(&fragment);
            }
            address = format!("{address}#{fragment}");
        }
        format!("{address} 提取码：{code}")
    }

    fn code_keys(&self) -> Vec<&'static str> {
        let mut keys = vec!["pwd", "pass", "passcode", "password", "accesscode"];
        if self.platform == Some(CloudPlatform::Pikpak) {
            keys.push("pass_code");
        }
        if self.platform == Some(CloudPlatform::Ctfile) {
            keys.push("p");
            keys.push("code");
        }
        if self.platform == Some(CloudPlatform::Feijipan) {
            keys.push("code");
        }
        keys
    }

    pub fn with_passcode_trimmed(&self, value: &str) -> Self {
        let trimmed = value.trim();
        let mut next = self.clone();
        next.passcode = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        next
    }

    pub fn to_json(&self) -> Json {
        let mut map = json!({
            "id": self.id,
            "source": self.source,
            "normalizedUrl": self.url,
            "kind": self.kind.as_str(),
            "platform": self.platform.map(|p| p.key()),
            "shareId": self.share_id,
            "passcode": self.passcode,
        });
        if let Some(unsupported) = self.unsupported_platform {
            map["unsupportedPlatform"] = json!(unsupported.name());
        }
        as_json(&map)
    }

    pub fn from_json(j: &Json) -> Self {
        let upgraded = if j.str("kind").to_lowercase() == "unsupportedcloud" {
            CloudPlatform::from_key(&j.str("unsupportedPlatform"))
        } else {
            None
        };
        let kind = if upgraded.is_some() && !j.str("shareId").is_empty() {
            LinkKind::CloudShare
        } else {
            LinkKind::from_str(&j.str("kind")).unwrap_or(LinkKind::Direct)
        };
        let unsupported = if upgraded.is_some() {
            None
        } else {
            UnsupportedCloudPlatform::from_name(&j.str("unsupportedPlatform"))
        };
        Self {
            id: if j.str("id").is_empty() {
                new_id()
            } else {
                j.str("id")
            },
            source: j.str("source"),
            url: if j.has("normalizedUrl") {
                j.str("normalizedUrl")
            } else {
                j.str("url")
            },
            kind,
            platform: CloudPlatform::from_key(&j.str("platform")).or(upgraded),
            unsupported_platform: unsupported,
            share_id: j.get("shareId").and_then(|v| v.as_str()).map(str::to_string),
            passcode: j.get("passcode").and_then(|v| v.as_str()).map(str::to_string),
        }
    }
}

fn is_legacy_code(value: &str) -> bool {
    let re = Regex::new(r"^[A-Za-z0-9]{1,12}$").unwrap();
    re.is_match(value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub label: String,
    pub fields: HashMap<String, String>,
    pub updated_at: i64,
}

impl Credential {
    pub fn new(label: impl Into<String>, fields: HashMap<String, String>) -> Self {
        Self {
            label: label.into(),
            fields,
            updated_at: now_millis(),
        }
    }

    pub fn with_updated_at(mut self, updated_at: i64) -> Self {
        self.updated_at = updated_at;
        self
    }

    pub fn primary(&self) -> String {
        self.field("primary").trim().to_string()
    }

    pub fn secondary(&self) -> String {
        self.field("secondary").trim().to_string()
    }

    pub fn field(&self, key: &str) -> String {
        self.fields.get(key).cloned().unwrap_or_default()
    }

    pub fn with_fields(&self, values: HashMap<String, String>) -> Self {
        let mut fields = self.fields.clone();
        fields.extend(values);
        Self {
            label: self.label.clone(),
            fields,
            updated_at: now_millis(),
        }
    }

    pub fn with_fields_preserve(&self, values: HashMap<String, String>) -> Self {
        let mut fields = self.fields.clone();
        fields.extend(values);
        Self {
            label: self.label.clone(),
            fields,
            updated_at: self.updated_at,
        }
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "label": self.label,
            "fields": self.fields,
            "updatedAt": self.updated_at,
        }))
    }

    pub fn from_json(j: &Json) -> Self {
        Self {
            label: j.str("label"),
            fields: j.strings("fields"),
            updated_at: j.integer("updatedAt"),
        }
    }

    pub fn same_as(&self, other: &Credential) -> bool {
        self.label == other.label
            && self.updated_at == other.updated_at
            && self.fields.len() == other.fields.len()
            && self
                .fields
                .iter()
                .all(|(k, v)| other.fields.get(k) == Some(v))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudAccount {
    pub nickname: String,
    pub used: i64,
    pub total: i64,
}

impl CloudAccount {
    pub fn new(nickname: impl Into<String>, used: i64, total: i64) -> Self {
        Self { nickname: nickname.into(), used, total }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudSpace {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudFile {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub size: i64,
    pub is_directory: bool,
    pub parent_id: String,
    pub token: String,
    pub modified_at: String,
    pub hash_type: Option<String>,
    pub hash_value: Option<String>,
    pub thumbnail_url: String,
}

impl CloudFile {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            id: id.into(),
            display_name: name.clone(),
            name,
            size: 0,
            is_directory: false,
            parent_id: String::new(),
            token: String::new(),
            modified_at: String::new(),
            hash_type: None,
            hash_value: None,
            thumbnail_url: String::new(),
        }
    }

    pub fn size(mut self, size: i64) -> Self {
        self.size = size;
        self
    }

    pub fn directory(mut self, value: bool) -> Self {
        self.is_directory = value;
        self
    }

    pub fn parent(mut self, value: impl Into<String>) -> Self {
        self.parent_id = value.into();
        self
    }

    pub fn modified(mut self, value: impl Into<String>) -> Self {
        self.modified_at = value.into();
        self
    }

    pub fn hash(mut self, ty: impl Into<String>, value: impl Into<String>) -> Self {
        self.hash_type = Some(ty.into());
        self.hash_value = Some(value.into());
        self
    }

    pub fn token(mut self, value: impl Into<String>) -> Self {
        self.token = value.into();
        self
    }

    pub fn display_name(mut self, value: impl Into<String>) -> Self {
        self.display_name = value.into();
        self
    }

    pub fn thumbnail(mut self, value: impl Into<String>) -> Self {
        self.thumbnail_url = value.into();
        self
    }

    pub fn to_json(&self) -> Json {
        let mut map = json!({
            "id": self.id,
            "name": self.name,
            "size": self.size,
            "isDirectory": self.is_directory,
            "parentId": self.parent_id,
            "token": self.token,
            "modifiedAt": self.modified_at,
            "hashType": self.hash_type,
            "hashValue": self.hash_value,
        });
        if self.display_name != self.name {
            map["displayName"] = json!(self.display_name);
        }
        as_json(&map)
    }

    pub fn from_json(j: &Json) -> Self {
        let name = j.str("name");
        let display_name = j
            .get("displayName")
            .and_then(|v| v.as_str())
            .unwrap_or(&name)
            .to_string();
        Self {
            id: j.str("id"),
            display_name,
            name,
            size: j.integer("size"),
            is_directory: j.boolean("isDirectory"),
            parent_id: j.str("parentId"),
            token: j.str("token"),
            modified_at: j.str("modifiedAt"),
            hash_type: j.get("hashType").and_then(|v| v.as_str()).map(str::to_string),
            hash_value: j.get("hashValue").and_then(|v| v.as_str()).map(str::to_string),
            thumbnail_url: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowseMode {
    Share,
    Personal,
}

impl BrowseMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Share => "share",
            Self::Personal => "personal",
        }
    }

    pub fn from_str(value: &str) -> Self {
        if value.to_lowercase() == "share" {
            Self::Share
        } else {
            Self::Personal
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowseSession {
    pub platform: CloudPlatform,
    pub mode: BrowseMode,
    pub title: String,
    pub root_id: String,
    pub metadata: HashMap<String, String>,
    pub source_link: Option<ParsedLink>,
}

impl BrowseSession {
    pub fn new(
        platform: CloudPlatform,
        mode: BrowseMode,
        title: impl Into<String>,
        root_id: impl Into<String>,
    ) -> Self {
        Self {
            platform,
            mode,
            title: title.into(),
            root_id: root_id.into(),
            metadata: HashMap::new(),
            source_link: None,
        }
    }

    pub fn meta(&self, key: &str) -> String {
        self.metadata.get(key).cloned().unwrap_or_default()
    }

    pub fn account_id(&self) -> Option<String> {
        self.metadata.get("accountId").cloned()
    }

    pub fn with_account(&self, id: Option<&str>) -> Self {
        let mut next = self.clone();
        next.metadata
            .insert("accountId".to_string(), id.unwrap_or("").to_string());
        next
    }

    pub fn family_id(&self) -> String {
        self.meta("familyId")
    }

    pub fn personal_space_id(&self) -> String {
        if self.mode == BrowseMode::Personal {
            self.meta("driveId")
        } else {
            String::new()
        }
    }

    pub fn is_family(&self) -> bool {
        self.mode == BrowseMode::Personal && !self.family_id().is_empty()
    }

    pub fn can_manage_files(&self) -> bool {
        if self.platform == CloudPlatform::Github {
            self.mode == BrowseMode::Personal && self.meta("githubAuthenticated") == "true"
        } else {
            self.mode == BrowseMode::Personal && !self.is_family()
        }
    }

    pub fn space_metadata(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        if self.platform == CloudPlatform::Webdav && !self.meta("webdavRoot").is_empty() {
            out.insert("webdavRoot".to_string(), self.meta("webdavRoot"));
        }
        if self.is_family() {
            out.insert("familyId".to_string(), self.family_id());
            out.insert("familyName".to_string(), self.meta("familyName"));
        }
        if !self.personal_space_id().is_empty() {
            out.insert("driveId".to_string(), self.personal_space_id());
            out.insert("driveName".to_string(), self.meta("driveName"));
        }
        out
    }

    pub fn with_link(&self, link: ParsedLink) -> Self {
        let mut next = self.clone();
        next.source_link = Some(link);
        next
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "platform": self.platform.key(),
            "mode": self.mode.as_str(),
            "title": self.title,
            "rootId": self.root_id,
            "metadata": self.metadata,
            "sourceLink": self.source_link.as_ref().map(|l| l.to_json()),
        }))
    }

    pub fn from_json(j: &Json) -> AppResult<Self> {
        let platform = CloudPlatform::from_key(&j.str("platform"))
            .ok_or_else(|| AppError::new("未知网盘来源"))?;
        Ok(Self {
            platform,
            mode: BrowseMode::from_str(&j.str("mode")),
            title: j.str("title"),
            root_id: j.str("rootId"),
            metadata: j.strings("metadata"),
            source_link: j
                .get("sourceLink")
                .filter(|v| !v.is_null())
                .map(|v| ParsedLink::from_json(&as_json(v))),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct ShareOptions {
    pub title: String,
    pub expiry_days: Option<i64>,
    pub passcode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareCreation {
    pub url: String,
    pub passcode: String,
    pub title: String,
}

impl ShareCreation {
    pub fn new(url: impl Into<String>, passcode: impl Into<String>, title: impl Into<String>) -> Self {
        Self { url: url.into(), passcode: passcode.into(), title: title.into() }
    }

    pub fn text(&self) -> String {
        let mut out = format!("{}\n{}", self.title, self.url);
        if !self.passcode.is_empty() {
            out.push_str(&format!("\n提取码：{}", self.passcode));
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DownloadCleanup {
    pub url: String,
    pub method: String,
    pub body: Option<String>,
    pub action: Option<Json>,
    pub headers: HashMap<String, String>,
}

impl DownloadCleanup {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            method: "POST".to_string(),
            body: None,
            action: None,
            headers: HashMap::new(),
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map = json!({
            "url": self.url,
            "method": self.method,
            "body": self.body,
            "headers": self.headers,
        });
        if let Some(action) = &self.action {
            map["action"] = Value::Object(action.clone());
        }
        as_json(&map)
    }

    pub fn from_json(j: &Json) -> Self {
        Self {
            url: j.str("url"),
            method: j.str_or("method", "POST"),
            body: j.get("body").filter(|v| !v.is_null()).map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            }),
            action: j.get("action").filter(|v| !v.is_null()).map(as_json),
            headers: j.strings("headers"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DownloadSpec {
    pub url: String,
    pub file_name: String,
    pub relative_path: String,
    pub headers: HashMap<String, String>,
    pub expected_size: i64,
    pub checksum_type: Option<String>,
    pub checksum_value: Option<String>,
    pub cleanup: Option<DownloadCleanup>,
    pub source: Option<Json>,
    pub profile: Option<String>,
    pub torrent: Option<Json>,
    pub app_update_key: Option<String>,
    pub guest_download: bool,
    pub network_policy: Option<DownloadNetworkPolicy>,
    pub max_playback_connections: Option<i64>,
}

impl Default for DownloadSpec {
    fn default() -> Self {
        Self {
            url: String::new(),
            file_name: String::new(),
            relative_path: String::new(),
            headers: HashMap::new(),
            expected_size: 0,
            checksum_type: None,
            checksum_value: None,
            cleanup: None,
            source: None,
            profile: None,
            torrent: None,
            app_update_key: None,
            guest_download: false,
            network_policy: None,
            max_playback_connections: None,
        }
    }
}

impl DownloadSpec {
    pub fn new(url: impl Into<String>, file_name: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            file_name: file_name.into(),
            ..Self::default()
        }
    }

    pub fn is_torrent(&self) -> bool {
        self.torrent.is_some()
    }

    pub fn is_ed2k(&self) -> bool {
        self.url.to_lowercase().starts_with("ed2k://")
    }

    pub fn needs_preparation(&self) -> bool {
        !self.is_torrent() && self.url.is_empty() && self.source.is_some()
    }

    pub fn platform(&self) -> Option<CloudPlatform> {
        let source = self.source.as_ref()?;
        let platform = source.str("platform");
        if !platform.is_empty() {
            return CloudPlatform::from_key(&platform);
        }
        let session = source.obj("session");
        CloudPlatform::from_key(&session.str("platform"))
    }

    pub fn with_headers(mut self, headers: HashMap<String, String>) -> Self {
        self.headers = headers;
        self
    }

    pub fn with_profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    pub fn with_source(mut self, source: Json) -> Self {
        self.source = Some(source);
        self
    }

    pub fn to_json(&self) -> Json {
        let mut map = json!({
            "url": self.url,
            "fileName": self.file_name,
            "relativePath": self.relative_path,
            "headers": self.headers,
            "expectedSize": self.expected_size,
            "checksumType": self.checksum_type,
            "checksumValue": self.checksum_value,
            "cleanup": self.cleanup.as_ref().map(|c| c.to_json()),
            "source": self.source,
            "profile": self.profile,
            "torrent": self.torrent,
        });
        if let Some(key) = &self.app_update_key {
            map["appUpdateKey"] = json!(key);
        }
        if self.guest_download {
            map["guestDownload"] = json!(true);
        }
        if let Some(policy) = &self.network_policy {
            map["networkPolicy"] = Value::Object(policy.to_json());
        }
        if let Some(limit) = self.max_playback_connections {
            map["maxPlaybackConnections"] = json!(limit);
        }
        as_json(&map)
    }

    pub fn from_json(j: &Json) -> Self {
        let max_connections = j.integer("maxPlaybackConnections");
        Self {
            url: j.str("url"),
            file_name: j.str("fileName"),
            relative_path: j.str("relativePath"),
            headers: j.strings("headers"),
            expected_size: j.integer("expectedSize"),
            checksum_type: j.get("checksumType").and_then(|v| v.as_str()).map(str::to_string),
            checksum_value: j.get("checksumValue").and_then(|v| v.as_str()).map(str::to_string),
            cleanup: j
                .get("cleanup")
                .filter(|v| !v.is_null())
                .map(|v| DownloadCleanup::from_json(&as_json(v))),
            source: j.get("source").filter(|v| !v.is_null()).map(as_json),
            profile: j.get("profile").and_then(|v| v.as_str()).map(str::to_string),
            torrent: j.get("torrent").filter(|v| !v.is_null()).map(as_json),
            app_update_key: j.get("appUpdateKey").and_then(|v| v.as_str()).map(str::to_string),
            guest_download: j.boolean("guestDownload"),
            network_policy: j
                .get("networkPolicy")
                .filter(|v| !v.is_null())
                .and_then(|v| DownloadNetworkPolicy::from_json(&as_json(v)).ok()),
            max_playback_connections: if max_connections > 0 {
                Some(max_connections)
            } else {
                None
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CloudFilePage {
    pub files: Vec<CloudFile>,
    pub next_cursor: Option<String>,
}

impl CloudFilePage {
    pub fn new(files: Vec<CloudFile>, next_cursor: Option<String>) -> Self {
        Self { files, next_cursor }
    }

    pub fn has_more(&self) -> bool {
        self.next_cursor.is_some()
    }
}

/// Dart `CloudConnector`. Every cloud provider implements this trait.
#[async_trait]
pub trait CloudConnector: Send + Sync {
    fn platform(&self) -> CloudPlatform;

    fn can_upload_to(&self, session: &BrowseSession, _parent: &str) -> bool {
        session.can_manage_files()
    }

    fn can_create_folder_in(&self, session: &BrowseSession, _parent: &str) -> bool {
        session.can_manage_files() && self.platform().can_create_folder()
    }

    fn can_rename_file(&self, session: &BrowseSession, _file: &CloudFile) -> bool {
        session.can_manage_files()
    }

    fn can_delete_file(&self, session: &BrowseSession, _file: &CloudFile) -> bool {
        session.can_manage_files()
    }

    fn can_move_file(&self, session: &BrowseSession, _file: &CloudFile) -> bool {
        session.can_manage_files()
    }

    fn can_download_file(&self, _session: &BrowseSession, _file: &CloudFile) -> bool {
        true
    }

    fn provides_transfer_md5(&self) -> bool {
        false
    }

    fn can_rapid_transfer_to(&self, _session: &BrowseSession) -> bool {
        false
    }

    async fn transfer_md5(
        &self,
        _session: &BrowseSession,
        file: &CloudFile,
        _credential: Option<&Credential>,
    ) -> AppResult<Option<String>> {
        Ok(
            if file.hash_type.as_deref().map(|t| t.to_lowercase()) == Some("md5".to_string()) {
                crate::rapid_transfer::content_md5(file.hash_value.as_deref())
            } else {
                None
            },
        )
    }

    async fn rapid_transfer(
        &self,
        _session: &BrowseSession,
        _parent: &str,
        _file: &RapidTransferFile,
        _credential: &Credential,
    ) -> AppResult<RapidTransferResult> {
        Err(AppError::new("该网盘暂不支持跨盘秒传"))
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount>;

    async fn open_share(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
    ) -> AppResult<BrowseSession>;

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession>;

    async fn personal_spaces(&self, _credential: &Credential) -> AppResult<Vec<CloudSpace>> {
        Ok(Vec::new())
    }

    async fn open_personal_space(
        &self,
        _space: &CloudSpace,
        _credential: &Credential,
    ) -> AppResult<BrowseSession> {
        Err(AppError::new("该网盘暂不支持切换存储空间"))
    }

    fn destination_id(&self, _session: &BrowseSession, parent_id: &str) -> String {
        parent_id.to_string()
    }

    async fn family_spaces(&self, _credential: &Credential) -> AppResult<Vec<CloudSpace>> {
        Ok(Vec::new())
    }

    async fn open_family(
        &self,
        _space: &CloudSpace,
        _credential: &Credential,
    ) -> AppResult<BrowseSession> {
        Err(AppError::new("该网盘暂不支持家庭云"))
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>>;

    async fn list_page(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
        cursor: Option<&str>,
    ) -> AppResult<CloudFilePage> {
        require(cursor.is_none(), "文件列表分页已失效，请刷新")?;
        Ok(CloudFilePage::new(
            self.list(session, parent_id, credential).await?,
            None,
        ))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec>;

    async fn playback(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        self.download(session, file, credential).await
    }

    async fn create_folder(
        &self,
        _session: &BrowseSession,
        _parent: &str,
        _name: &str,
        _credential: &Credential,
    ) -> AppResult<CloudFile> {
        Err(AppError::new("该网盘暂不支持新建文件夹"))
    }

    async fn upload(
        &self,
        _session: &BrowseSession,
        _parent: &str,
        _source: &UploadFile,
        _credential: &Credential,
        _on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        Err(AppError::new("该网盘暂不支持上传文件"))
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()>;

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()>;

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()>;

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation>;

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()>;
}

/// Convenience helper for parsing `strings` maps from a JSON value.
pub fn json_strings(value: Option<&Value>) -> HashMap<String, String> {
    value.map(strings).unwrap_or_default()
}

/// Helper for `objects`.
pub fn json_objects(value: Option<&Value>) -> Vec<Json> {
    value.map(objects).unwrap_or_default()
}
