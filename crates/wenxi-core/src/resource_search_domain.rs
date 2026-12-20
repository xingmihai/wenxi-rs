//! Port of `lib/domain/resource_search.dart`.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use crate::ed2k::Ed2kLink;
use crate::error::{require, AppError, AppResult};
use crate::json::{as_json, Json, JsonExt};
use crate::links::LinkParser;
use crate::models::{CloudPlatform, LinkKind, ParsedLink};
use crate::playback_domain::dart_platform_key;

pub struct ResourceSearchHistory;

impl ResourceSearchHistory {
    pub const LIMIT: usize = 100;
    pub const RECENT_LIMIT: usize = 12;

    pub fn read(raw: &Value) -> Vec<String> {
        let Some(items) = raw.as_array() else {
            return Vec::new();
        };
        let mut seen: HashSet<String> = HashSet::new();
        let mut result = Vec::new();
        for item in items {
            let Some(term) = item.as_str() else {
                continue;
            };
            let term = term.trim();
            if term.is_empty() || term.chars().count() > 120 {
                continue;
            }
            if seen.insert(term.to_lowercase()) {
                result.push(term.to_string());
                if result.len() >= Self::LIMIT {
                    break;
                }
            }
        }
        result
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSearchLink {
    pub url: String,
    pub cloud_name: String,
    pub password: String,
    pub open_ticket: String,
}

impl ResourceSearchLink {
    pub fn new(
        url: impl Into<String>,
        cloud_name: impl Into<String>,
        password: impl Into<String>,
        open_ticket: impl Into<String>,
    ) -> Self {
        Self {
            url: url.into(),
            cloud_name: cloud_name.into(),
            password: password.into(),
            open_ticket: open_ticket.into(),
        }
    }
}

/// A share discovered on the public web, before resolving its files.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceSearchHit {
    pub title: String,
    pub url: String,
    pub cloud_name: String,
    pub link: Option<ParsedLink>,
    pub password: String,
    pub description: String,
    pub source_name: String,
    pub date: String,
    pub open_ticket: String,
    pub pool_supported: bool,
    pub recommendation_id: i64,
    pub category: String,
    pub cover_url: String,
    pub links: Vec<ResourceSearchLink>,
}

fn value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        other => Some(other.to_string()),
    }
}

fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() > max {
        value.chars().take(max).collect()
    } else {
        value.to_string()
    }
}

fn bounded(value: &Json, key: &str, max: usize, fallback: &str) -> String {
    let text = value.str_or(key, fallback);
    truncate_chars(text.trim(), max)
}

fn if_empty(value: String, fallback: impl Into<String>) -> String {
    if value.is_empty() {
        fallback.into()
    } else {
        value
    }
}

fn is_magnet(value: &str) -> bool {
    value.to_lowercase().starts_with("magnet:?")
}

fn is_ed2k(value: &str) -> bool {
    value.to_lowercase().starts_with("ed2k://")
}

fn normalize_resource_url(value: &str) -> AppResult<String> {
    if is_magnet(value) {
        Ok(value.to_string())
    } else if is_ed2k(value) {
        Ok(Ed2kLink::parse(value)?.url)
    } else {
        LinkParser::normalize(value)
    }
}

impl ResourceSearchHit {
    pub fn platform(&self) -> Option<CloudPlatform> {
        self.link.as_ref().and_then(|link| link.platform)
    }

    pub fn can_parse(&self) -> bool {
        let Some(link) = &self.link else {
            return false;
        };
        match link.kind {
            LinkKind::Magnet | LinkKind::Torrent | LinkKind::Ed2k => true,
            LinkKind::CloudShare => link
                .platform
                .map(|platform| platform.supports_share_parsing())
                .unwrap_or(false),
            _ => false,
        }
    }

    pub fn identity(&self) -> String {
        let Some(link) = &self.link else {
            return self.url.clone();
        };
        match link.kind {
            LinkKind::Magnet => {
                let mut xt = None;
                if let Ok(uri) = Url::parse(&self.url) {
                    for (key, value) in uri.query_pairs() {
                        if key == "xt" {
                            // Dart `Uri.queryParameters` keeps the last value.
                            xt = Some(value.to_lowercase());
                        }
                    }
                }
                let xt = xt.unwrap_or_else(|| self.url.clone());
                format!("magnet:{xt}")
            }
            LinkKind::Ed2k => match Ed2kLink::parse(&self.url) {
                Ok(ed2k) => format!("ed2k:{}:{}", ed2k.hash, ed2k.size),
                Err(_) => self.url.clone(),
            },
            _ => {
                if let Some(share_id) = &link.share_id {
                    let prefix = if let Some(platform) = link.platform {
                        dart_platform_key(platform).to_string()
                    } else if let Some(unsupported) = link.unsupported_platform {
                        unsupported.name().to_string()
                    } else {
                        Url::parse(&self.url)
                            .ok()
                            .and_then(|uri| uri.host_str().map(str::to_string))
                            .unwrap_or_default()
                    };
                    format!("{prefix}:{share_id}")
                } else {
                    self.url.clone()
                }
            }
        }
    }

    pub fn share_text(&self) -> String {
        if self.password.is_empty() {
            self.url.clone()
        } else {
            format!("{}\n提取码：{}", self.url, self.password)
        }
    }

    pub fn copy_text(&self) -> String {
        format!("{}\n{}", self.title, self.share_text())
    }

    pub fn from_raw(raw: &Value) -> AppResult<Self> {
        let value: Json;
        if let Value::Array(items) = raw {
            if items.len() >= 4 {
                // Compatibility with older deployments; new API streams use objects.
                let mut map = Json::new();
                map.insert("source".into(), items[0].clone());
                map.insert("title".into(), items[1].clone());
                map.insert("url".into(), items[2].clone());
                map.insert("cloud_name".into(), items[3].clone());
                if items.len() > 4 {
                    map.insert("datetime".into(), items[4].clone());
                }
                if items.len() > 5 {
                    map.insert("description".into(), items[5].clone());
                }
                if items.len() > 9 {
                    map.insert("source_name".into(), items[9].clone());
                }
                value = map;
            } else {
                value = Json::new();
            }
        } else {
            value = as_json(raw);
        }

        let raw_links: Vec<Json> = match value.get("links") {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|item| item.as_object().cloned())
                .take(8)
                .collect(),
            _ => Vec::new(),
        };
        let first_link = raw_links.first();
        let raw_url = first_link
            .and_then(|link| link.get("url"))
            .and_then(value_to_string)
            .unwrap_or_else(|| value.str_or("share_link", &value.str("url")))
            .trim()
            .to_string();
        require(
            !raw_url.is_empty() && raw_url.chars().count() <= 8192,
            "资源链接无效",
        )?;
        let magnet = is_magnet(&raw_url);
        let url = if magnet {
            raw_url.clone()
        } else if is_ed2k(&raw_url) {
            Ed2kLink::parse(&raw_url)?.url
        } else {
            LinkParser::normalize(&raw_url)?
        };
        let parsed = LinkParser::parse(&url).into_iter().next();
        require(
            !magnet || parsed.as_ref().map(|l| l.kind) == Some(LinkKind::Magnet),
            "磁力链接无效",
        )?;
        let raw_password = value.str("password").trim().to_string();
        let password = if_empty(
            search_password(parsed.as_ref(), &raw_password),
            parsed
                .as_ref()
                .and_then(|link| link.passcode.clone())
                .unwrap_or_default(),
        );
        let link = if !password.is_empty() {
            parsed
                .as_ref()
                .map(|link| link.clone().with_passcode(Some(password.clone())))
        } else {
            parsed.clone()
        };

        let mut parsed_links: Vec<ResourceSearchLink> = Vec::new();
        for raw_link in &raw_links {
            let candidate = raw_link
                .get("url")
                .and_then(value_to_string)
                .unwrap_or_default()
                .trim()
                .to_string();
            if candidate.is_empty() {
                continue;
            }
            let normalized = normalize_resource_url(&candidate)?;
            let parsed_candidate = match LinkParser::parse(&normalized).into_iter().next() {
                Some(link) => link,
                None => continue,
            };
            let candidate_password = raw_link
                .get("password")
                .and_then(value_to_string)
                .unwrap_or_default()
                .trim()
                .to_string();
            let safe_password = if_empty(
                search_password(Some(&parsed_candidate), &candidate_password),
                parsed_candidate.passcode.clone().unwrap_or_default(),
            );
            let cloud_name = raw_link
                .get("cloud_name")
                .and_then(value_to_string)
                .map(|text| text.trim().to_string())
                .filter(|text| !text.is_empty())
                .unwrap_or_else(|| {
                    if parsed_candidate.kind == LinkKind::Ed2k {
                        "ED2K".to_string()
                    } else {
                        parsed_candidate
                            .cloud_label()
                            .unwrap_or("其他网盘")
                            .to_string()
                    }
                });
            let open_ticket = raw_link
                .get("open_ticket")
                .and_then(value_to_string)
                .unwrap_or_default()
                .trim()
                .to_string();
            parsed_links.push(ResourceSearchLink {
                url: normalized,
                cloud_name,
                password: safe_password,
                open_ticket,
            });
        }
        if parsed_links.is_empty() {
            parsed_links.push(ResourceSearchLink {
                url: url.clone(),
                cloud_name: if parsed.as_ref().map(|link| link.kind) == Some(LinkKind::Ed2k) {
                    "ED2K".to_string()
                } else {
                    parsed
                        .as_ref()
                        .and_then(|link| link.cloud_label())
                        .unwrap_or("其他网盘")
                        .to_string()
                },
                password: password.clone(),
                open_ticket: value.str("open_ticket"),
            });
        }

        let title = if_empty(
            bounded(&value, "title", 512, &value.str("name")),
            "未命名资源",
        );
        let cloud_name = match parsed.as_ref().map(|link| link.kind) {
            Some(LinkKind::Magnet) => "磁力链接".to_string(),
            Some(LinkKind::Torrent) => "BT 种子".to_string(),
            Some(LinkKind::Ed2k) => "ED2K".to_string(),
            _ => parsed
                .as_ref()
                .and_then(|link| link.cloud_label())
                .map(str::to_string)
                .unwrap_or_else(|| bounded(&value, "cloud_name", 64, "其他网盘")),
        };
        let pool_platform = parsed.as_ref().and_then(|link| link.platform);
        let default_pool_supported = matches!(
            pool_platform,
            Some(
                CloudPlatform::Baidu
                    | CloudPlatform::Quark
                    | CloudPlatform::Uc
                    | CloudPlatform::Xunlei
                    | CloudPlatform::Guangya
                    | CloudPlatform::Aliyun
                    | CloudPlatform::C139
            )
        ) || Url::parse(&url)
            .ok()
            .and_then(|uri| uri.host_str().map(|host| host == "pan.wkbrowser.com"))
            .unwrap_or(false);

        Ok(Self {
            title,
            url: url.clone(),
            cloud_name,
            link,
            password,
            description: bounded(&value, "description", 2000, ""),
            recommendation_id: value.integer("recommendation_id"),
            category: bounded(&value, "category", 32, ""),
            cover_url: image_url(&bounded(&value, "cover_url", 2048, "")),
            source_name: bounded(
                &value,
                "source_name",
                80,
                &value.str_or("source_display", "网络聚合"),
            ),
            date: bounded(&value, "datetime", 40, ""),
            open_ticket: bounded(&value, "open_ticket", 24000, ""),
            pool_supported: value.boolean_or("pool_supported", default_pool_supported),
            links: parsed_links,
        })
    }

    pub fn with_link(&self, selected: &ResourceSearchLink) -> Self {
        let mut link = LinkParser::parse(&selected.url).into_iter().next();
        if !selected.password.is_empty() {
            link = link.map(|value| value.with_passcode(Some(selected.password.clone())));
        }
        Self {
            title: self.title.clone(),
            url: selected.url.clone(),
            cloud_name: selected.cloud_name.clone(),
            link,
            password: selected.password.clone(),
            open_ticket: if selected.open_ticket.is_empty() {
                self.open_ticket.clone()
            } else {
                selected.open_ticket.clone()
            },
            description: self.description.clone(),
            source_name: self.source_name.clone(),
            date: self.date.clone(),
            pool_supported: self.pool_supported,
            recommendation_id: self.recommendation_id,
            category: self.category.clone(),
            cover_url: self.cover_url.clone(),
            links: self.links.clone(),
        }
    }

    pub fn merge(&self, other: &Self) -> Self {
        let best = if other.completeness() > self.completeness() {
            other
        } else {
            self
        };
        let pass = if !self.password.is_empty() {
            self.password.clone()
        } else {
            other.password.clone()
        };
        let description = if !best.description.is_empty() {
            best.description.clone()
        } else if !self.description.is_empty() {
            self.description.clone()
        } else {
            other.description.clone()
        };
        let date = if !best.date.is_empty() {
            best.date.clone()
        } else if !self.date.is_empty() {
            self.date.clone()
        } else {
            other.date.clone()
        };
        Self {
            title: best.title.clone(),
            url: best.url.clone(),
            cloud_name: best.cloud_name.clone(),
            link: if pass.is_empty() {
                best.link.clone()
            } else {
                best.link
                    .as_ref()
                    .map(|link| link.clone().with_passcode(Some(pass.clone())))
            },
            password: pass,
            description,
            source_name: best.source_name.clone(),
            date,
            open_ticket: if !other.open_ticket.is_empty() {
                other.open_ticket.clone()
            } else {
                self.open_ticket.clone()
            },
            pool_supported: other.pool_supported || self.pool_supported,
            recommendation_id: if other.recommendation_id > 0 {
                other.recommendation_id
            } else {
                self.recommendation_id
            },
            category: if !other.category.is_empty() {
                other.category.clone()
            } else {
                self.category.clone()
            },
            cover_url: if !other.cover_url.is_empty() {
                other.cover_url.clone()
            } else {
                self.cover_url.clone()
            },
            links: if other.links.len() > 1 {
                other.links.clone()
            } else {
                self.links.clone()
            },
        }
    }

    fn completeness(&self) -> i64 {
        (if self.password.is_empty() { 0 } else { 100 })
            + (if self.description.is_empty() { 0 } else { 20 })
            + self.title.chars().count().min(80) as i64
    }
}

fn search_password(parsed: Option<&ParsedLink>, value: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9]{1,12}$").unwrap());
    let password = value.trim();
    if !re.is_match(password) {
        return String::new();
    }
    if parsed.and_then(|link| link.platform) != Some(CloudPlatform::Tianyi) {
        return password.to_string();
    }
    if let Some(passcode) = parsed
        .and_then(|link| link.passcode.as_deref())
        .filter(|code| !code.is_empty())
    {
        return passcode.to_string();
    }
    let share_code = parsed.and_then(|link| link.share_id.as_deref()).unwrap_or("");
    // `code` identifies a Tianyi share. It is not the access code.
    // Older search responses accidentally used its first six characters.
    if share_code == password
        || (password.chars().count() == 6
            && share_code.chars().count() > 6
            && share_code.starts_with(password))
    {
        return String::new();
    }
    password.to_string()
}

fn image_url(value: &str) -> String {
    let Ok(uri) = Url::parse(value) else {
        return String::new();
    };
    if matches!(uri.scheme(), "http" | "https")
        && uri.host_str().map(|host| !host.is_empty()).unwrap_or(false)
        && uri.username().is_empty()
        && uri.password().is_none()
    {
        value.to_string()
    } else {
        String::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResourceCategory {
    pub id: i64,
    pub name: String,
    pub resources: Vec<ResourceSearchHit>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResourceCatalog {
    pub popular: Vec<ResourceSearchHit>,
    pub categories: Vec<ResourceCategory>,
}

impl ResourceCatalog {
    pub fn from_json(value: &Json) -> AppResult<Self> {
        let Some(Value::Array(raw)) = value.get("categories") else {
            return Err(AppError::new("资源分类响应格式无效"));
        };
        require(raw.len() <= 32, "资源分类响应格式无效")?;
        let popular_json = as_json(&json!({
            "results": value.get("popular").cloned().unwrap_or(Value::Null),
        }));
        let popular = ResourceSearchBatch::from_json(&popular_json)?.items;
        let mut categories = Vec::new();
        for entry in raw {
            let entry = as_json(entry);
            let id = entry.integer("id");
            if id <= 0 {
                continue;
            }
            let name = entry.str("name");
            let name: String = name.chars().take(32).collect();
            let resources_json = as_json(&json!({
                "results": entry.get("resources").cloned().unwrap_or(Value::Null),
            }));
            let resources = ResourceSearchBatch::from_json(&resources_json)?.items;
            categories.push(ResourceCategory { id, name, resources });
        }
        Ok(Self { popular, categories })
    }
}

/// Only public file metadata is sent; access tokens and account cookies stay local.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSearchFileSelection {
    pub file_id: String,
    pub parent_id: String,
    pub name: String,
    pub size: i64,
}

impl ResourceSearchFileSelection {
    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "file_id": self.file_id,
            "parent_id": self.parent_id,
            "name": self.name,
            "size": self.size,
        }))
    }
}

/// The returned share is separate from the search hit, so results stay intact.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceSearchOpenResult {
    pub hit: ResourceSearchHit,
    pub mode: String,
    pub reason: String,
    pub message: String,
    pub transfer_scope: String,
    pub source_file_id: String,
}

impl ResourceSearchOpenResult {
    pub fn transferred(&self) -> bool {
        self.mode == "temp_share" || self.mode == "pool_share"
    }

    pub fn from_json(source: &ResourceSearchHit, data: &Json) -> AppResult<Self> {
        let mode = data.str("mode");
        require(
            matches!(mode.as_str(), "original" | "temp_share" | "pool_share"),
            "转存服务响应格式无效",
        )?;
        if mode == "original" {
            return Ok(Self {
                hit: source.clone(),
                mode,
                reason: data.str("reason"),
                message: if_empty(data.str("message"), "暂时未能生成新的分享链接"),
                transfer_scope: String::new(),
                source_file_id: String::new(),
            });
        }
        let url = data.str("url").trim().to_string();
        require(
            url.starts_with("https://") || url.starts_with("http://"),
            "转存服务没有返回有效链接",
        )?;
        let mut raw = Json::new();
        raw.insert("title".into(), json!(source.title));
        raw.insert("url".into(), json!(url));
        raw.insert(
            "cloud_name".into(),
            json!(data.str_or("netdisk_name", &source.cloud_name)),
        );
        // A new share must never inherit the original share's password.
        let password = data.str("password");
        if !password.is_empty() {
            raw.insert("password".into(), json!(password));
        }
        raw.insert("description".into(), json!(source.description));
        raw.insert("source_name".into(), json!(source.source_name));
        raw.insert("datetime".into(), json!(source.date));
        raw.insert("pool_supported".into(), json!(false));
        let hit = ResourceSearchHit::from_raw(&Value::Object(raw))?;
        Ok(Self {
            hit,
            mode,
            reason: String::new(),
            message: String::new(),
            transfer_scope: data.str("transfer_scope"),
            source_file_id: data.str("source_file_id"),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResourceSearchBatch {
    pub items: Vec<ResourceSearchHit>,
    pub complete: bool,
}

impl ResourceSearchBatch {
    pub fn new(items: Vec<ResourceSearchHit>, complete: bool) -> Self {
        Self { items, complete }
    }

    pub fn from_json(value: &Json) -> AppResult<Self> {
        let is_error = value.get("type").and_then(|v| v.as_str()) == Some("error");
        let success_false = matches!(value.get("success"), Some(Value::Bool(false)));
        if is_error || success_false {
            let message = value.str("message");
            return Err(AppError::new(if message.is_empty() {
                "搜索暂时不可用，请稍后重试".to_string()
            } else {
                message
            }));
        }
        let Some(Value::Array(raw)) = value.get("results") else {
            return Err(AppError::new("搜索结果格式无效"));
        };
        let mut items = Vec::new();
        for item in raw {
            if let Ok(hit) = ResourceSearchHit::from_raw(item) {
                items.push(hit);
            }
        }
        let complete = value.get("type").and_then(|v| v.as_str()) == Some("complete")
            || matches!(value.get("success"), Some(Value::Bool(true)));
        Ok(Self { items, complete })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_deduplicates_and_limits() {
        let raw = json!([" Bob ", "bob", "", 12, "alice"]);
        assert_eq!(
            ResourceSearchHistory::read(&raw),
            vec!["Bob".to_string(), "alice".to_string()]
        );
        let long = "x".repeat(121);
        assert!(ResourceSearchHistory::read(&json!([long])).is_empty());
    }

    #[test]
    fn parses_search_hit() {
        let hit = ResourceSearchHit::from_raw(&json!({
            "title": "测试资源",
            "url": "https://pan.baidu.com/s/1abcdef",
            "password": "ab12",
            "cloud_name": "百度网盘",
            "description": "desc",
            "source_display": "聚合源",
            "pool_supported": true,
        }))
        .unwrap();
        assert_eq!(hit.title, "测试资源");
        assert_eq!(hit.password, "ab12");
        assert!(hit.can_parse());
        assert!(hit.share_text().contains("提取码：ab12"));
        assert_eq!(hit.identity(), "Baidu:abcdef");
    }

    #[test]
    fn batch_skips_malformed_items() {
        let input = as_json(&json!({
            "type": "complete",
            "results": [
                {"title": "ok", "url": "https://pan.quark.cn/s/abc"},
                {"title": "bad", "url": ""}
            ]
        }));
        let batch = ResourceSearchBatch::from_json(&input).unwrap();
        assert_eq!(batch.items.len(), 1);
        assert!(batch.complete);
        let error_input = as_json(&json!({"type": "error"}));
        let error = ResourceSearchBatch::from_json(&error_input).unwrap_err();
        assert_eq!(error.message, "搜索暂时不可用，请稍后重试");
    }
}
