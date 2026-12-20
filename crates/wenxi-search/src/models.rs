//! Port of `lib/domain/resource_search.dart` plus the search-event decoder
//! from `lib/data/resource_search_api.dart`.

use serde_json::{json, Value};

use wenxi_core::ed2k::Ed2kLink;
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::links::LinkParser;
use wenxi_core::models::{CloudPlatform, LinkKind, ParsedLink};

pub const RESOURCE_HISTORY_LIMIT: usize = 100;
pub const RESOURCE_HISTORY_RECENT_LIMIT: usize = 12;

pub struct ResourceSearchHistory;

impl ResourceSearchHistory {
    pub fn read(raw: Option<&Value>) -> Vec<String> {
        let Some(Value::Array(items)) = raw else {
            return Vec::new();
        };
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for item in items {
            let Value::String(text) = item else {
                continue;
            };
            let term = text.trim();
            if term.is_empty() || term.chars().count() > 120 {
                continue;
            }
            if seen.insert(term.to_lowercase()) {
                out.push(term.to_string());
                if out.len() >= RESOURCE_HISTORY_LIMIT {
                    break;
                }
            }
        }
        out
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
    pub fn new(url: impl Into<String>, cloud_name: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            cloud_name: cloud_name.into(),
            password: String::new(),
            open_ticket: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResourceSearchHit {
    pub title: String,
    pub url: String,
    pub cloud_name: String,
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
    pub link: Option<ParsedLink>,
}

fn bounded(value: &Json, key: &str, max: usize, fallback: &str) -> String {
    let text = value.str_or(key, fallback).trim().to_string();
    if text.chars().count() > max {
        text.chars().take(max).collect()
    } else {
        text
    }
}

fn if_empty(value: String, fallback: String) -> String {
    if value.is_empty() {
        fallback
    } else {
        value
    }
}

fn search_password(parsed: Option<&ParsedLink>, value: &str) -> String {
    let password = value.trim();
    let valid = regex::Regex::new(r"^[A-Za-z0-9]{1,12}$")
        .unwrap()
        .is_match(password);
    if !valid {
        return String::new();
    }
    let Some(parsed) = parsed else {
        return password.to_string();
    };
    if parsed.platform != Some(CloudPlatform::Tianyi) {
        return password.to_string();
    }
    if let Some(code) = &parsed.passcode {
        if !code.is_empty() {
            return code.clone();
        }
    }
    let share_code = parsed.share_id.clone().unwrap_or_default();
    if share_code == password
        || (password.len() == 6
            && share_code.len() > 6
            && share_code.starts_with(password))
    {
        return String::new();
    }
    password.to_string()
}

fn image_url(value: &str) -> String {
    let Ok(uri) = url::Url::parse(value) else {
        return String::new();
    };
    if matches!(uri.scheme(), "http" | "https")
        && !uri.host_str().unwrap_or("").is_empty()
        && uri.username().is_empty()
        && uri.password().is_none()
    {
        value.to_string()
    } else {
        String::new()
    }
}

impl ResourceSearchHit {
    pub fn platform(&self) -> Option<CloudPlatform> {
        self.link.as_ref().and_then(|l| l.platform)
    }

    pub fn can_parse(&self) -> bool {
        match &self.link {
            Some(link) => match link.kind {
                LinkKind::Magnet | LinkKind::Torrent | LinkKind::Ed2k => true,
                LinkKind::CloudShare => link
                    .platform
                    .map(|p| p.supports_share_parsing())
                    .unwrap_or(false),
                _ => false,
            },
            None => false,
        }
    }

    pub fn identity(&self) -> String {
        match &self.link {
            Some(link) if link.kind == LinkKind::Magnet => {
                let xt = url::Url::parse(&self.url)
                    .ok()
                    .and_then(|u| {
                        u.query_pairs()
                            .find(|(k, _)| k == "xt")
                            .map(|(_, v)| v.to_lowercase())
                    })
                    .unwrap_or_else(|| self.url.clone());
                format!("magnet:{xt}")
            }
            Some(link) if link.kind == LinkKind::Ed2k => {
                if let Ok(file) = Ed2kLink::parse(&self.url) {
                    format!("ed2k:{}:{}", file.hash, file.size)
                } else {
                    self.url.clone()
                }
            }
            Some(link) if link.share_id.is_some() => {
                let platform = link
                    .platform
                    .map(|p| p.key().to_string())
                    .or_else(|| link.unsupported_platform.map(|p| p.name().to_string()))
                    .unwrap_or_else(|| {
                        url::Url::parse(&self.url)
                            .ok()
                            .and_then(|u| u.host_str().map(str::to_string))
                            .unwrap_or_default()
                    });
                format!("{platform}:{}", link.share_id.clone().unwrap_or_default())
            }
            _ => self.url.clone(),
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
        let value: Json = if let Value::Array(items) = raw {
            if items.len() >= 4 {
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
                map
            } else {
                Json::new()
            }
        } else {
            as_json(raw)
        };
        let raw_links: Vec<Json> = value
            .get("links")
            .and_then(|v| v.as_array())
            .map(|items| items.iter().take(8).map(as_json).collect())
            .unwrap_or_default();
        let first_link = raw_links.first();
        let raw_url = first_link
            .and_then(|l| l.get("url"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                let v = value.str("share_link");
                if v.is_empty() {
                    value.get("url").and_then(|u| u.as_str()).map(str::to_string)
                } else {
                    Some(v)
                }
            })
            .unwrap_or_default()
            .trim()
            .to_string();
        require(
            !raw_url.is_empty() && raw_url.len() <= 8192,
            "资源链接无效",
        )?;
        let magnet = raw_url.to_lowercase().starts_with("magnet:?");
        let url = if magnet {
            raw_url.clone()
        } else if raw_url.to_lowercase().starts_with("ed2k://") {
            Ed2kLink::parse(&raw_url)?.url
        } else {
            LinkParser::normalize(&raw_url)?
        };
        let parsed = LinkParser::parse(&url).into_iter().next();
        require(
            !magnet
                || parsed
                    .as_ref()
                    .map(|p| p.kind == LinkKind::Magnet)
                    .unwrap_or(false),
            "磁力链接无效",
        )?;
        let raw_password = value.str("password").trim().to_string();
        let password = if_empty(
            search_password(parsed.as_ref(), &raw_password),
            parsed
                .as_ref()
                .and_then(|p| p.passcode.clone())
                .unwrap_or_default(),
        );
        let link = if !password.is_empty() {
            parsed.clone().map(|p| p.with_passcode_trimmed(&password))
        } else {
            parsed.clone()
        };
        let mut parsed_links = Vec::new();
        for raw_link in &raw_links {
            let candidate = raw_link
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim()
                .to_string();
            if candidate.is_empty() {
                continue;
            }
            let normalized = if candidate.to_lowercase().starts_with("magnet:?") {
                candidate.clone()
            } else if candidate.to_lowercase().starts_with("ed2k://") {
                match Ed2kLink::parse(&candidate) {
                    Ok(file) => file.url,
                    Err(_) => continue,
                }
            } else {
                match LinkParser::normalize(&candidate) {
                    Ok(u) => u,
                    Err(_) => continue,
                }
            };
            let parsed_candidate = LinkParser::parse(&normalized).into_iter().next();
            let Some(parsed_candidate) = parsed_candidate else {
                continue;
            };
            let candidate_password = raw_link
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim()
                .to_string();
            let safe_password = if_empty(
                search_password(Some(&parsed_candidate), &candidate_password),
                parsed_candidate.passcode.clone().unwrap_or_default(),
            );
            let cloud_name = raw_link
                .get("cloud_name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim()
                .to_string();
            let cloud_name = if !cloud_name.is_empty() {
                cloud_name
            } else if parsed_candidate.kind == LinkKind::Ed2k {
                "ED2K".to_string()
            } else {
                parsed_candidate
                    .cloud_label()
                    .unwrap_or("其他网盘")
                    .to_string()
            };
            parsed_links.push(ResourceSearchLink {
                url: normalized,
                cloud_name,
                password: safe_password,
                open_ticket: raw_link
                    .get("open_ticket")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim()
                    .to_string(),
            });
        }
        if parsed_links.is_empty() {
            let cloud_name = if parsed.as_ref().map(|p| p.kind) == Some(LinkKind::Ed2k) {
                "ED2K".to_string()
            } else {
                parsed
                    .as_ref()
                    .and_then(|p| p.cloud_label())
                    .unwrap_or("其他网盘")
                    .to_string()
            };
            parsed_links.push(ResourceSearchLink {
                url: url.clone(),
                cloud_name,
                password: password.clone(),
                open_ticket: value.str("open_ticket"),
            });
        }
        let title = if_empty(
            bounded(&value, "title", 512, &value.str("name")),
            "未命名资源".to_string(),
        );
        let cloud_name = match parsed.as_ref().map(|p| p.kind) {
            Some(LinkKind::Magnet) => "磁力链接".to_string(),
            Some(LinkKind::Torrent) => "BT 种子".to_string(),
            Some(LinkKind::Ed2k) => "ED2K".to_string(),
            _ => parsed
                .as_ref()
                .and_then(|p| p.cloud_label())
                .map(str::to_string)
                .unwrap_or_else(|| bounded(&value, "cloud_name", 64, "其他网盘")),
        };
        let pool_platforms = [
            CloudPlatform::Baidu,
            CloudPlatform::Quark,
            CloudPlatform::Uc,
            CloudPlatform::Xunlei,
            CloudPlatform::Guangya,
            CloudPlatform::Aliyun,
            CloudPlatform::C139,
        ];
        let pool_supported = value.boolean("pool_supported")
            || parsed
                .as_ref()
                .and_then(|p| p.platform)
                .map(|p| pool_platforms.contains(&p))
                .unwrap_or(false)
            || url::Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h == "pan.wkbrowser.com"))
                .unwrap_or(false);
        Ok(Self {
            title,
            url,
            cloud_name,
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
            pool_supported,
            links: parsed_links,
            link,
        })
    }

    pub fn with_link(&self, selected: &ResourceSearchLink) -> Self {
        let link = {
            let parsed = LinkParser::parse(&selected.url).into_iter().next();
            if selected.password.is_empty() {
                parsed
            } else {
                parsed.map(|p| p.with_passcode_trimmed(&selected.password))
            }
        };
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

    fn completeness(&self) -> usize {
        (if self.password.is_empty() { 0 } else { 100 })
            + (if self.description.is_empty() { 0 } else { 20 })
            + self.title.chars().count().min(80)
    }

    pub fn merge(&self, other: &Self) -> Self {
        let best = if other.completeness() > self.completeness() {
            other
        } else {
            self
        };
        let pass = if self.password.is_empty() {
            other.password.clone()
        } else {
            self.password.clone()
        };
        let link = if pass.is_empty() {
            best.link.clone()
        } else {
            best.link.clone().map(|p| p.with_passcode_trimmed(&pass))
        };
        Self {
            title: best.title.clone(),
            url: best.url.clone(),
            cloud_name: best.cloud_name.clone(),
            link,
            password: pass,
            description: if best.description.is_empty() {
                if self.description.is_empty() {
                    other.description.clone()
                } else {
                    self.description.clone()
                }
            } else {
                best.description.clone()
            },
            source_name: best.source_name.clone(),
            date: if best.date.is_empty() {
                if self.date.is_empty() {
                    other.date.clone()
                } else {
                    self.date.clone()
                }
            } else {
                best.date.clone()
            },
            open_ticket: if other.open_ticket.is_empty() {
                self.open_ticket.clone()
            } else {
                other.open_ticket.clone()
            },
            pool_supported: self.pool_supported || other.pool_supported,
            recommendation_id: if other.recommendation_id > 0 {
                other.recommendation_id
            } else {
                self.recommendation_id
            },
            category: if other.category.is_empty() {
                self.category.clone()
            } else {
                other.category.clone()
            },
            cover_url: if other.cover_url.is_empty() {
                self.cover_url.clone()
            } else {
                other.cover_url.clone()
            },
            links: if other.links.len() > 1 {
                other.links.clone()
            } else {
                self.links.clone()
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResourceCategory {
    pub id: i64,
    pub name: String,
    pub resources: Vec<ResourceSearchHit>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResourceCatalog {
    pub popular: Vec<ResourceSearchHit>,
    pub categories: Vec<ResourceCategory>,
}

impl ResourceCatalog {
    pub fn from_json(value: &Json) -> AppResult<Self> {
        let raw = value.get("categories").and_then(|v| v.as_array());
        require(
            raw.map(|r| r.len() <= 32).unwrap_or(false),
            "资源分类响应格式无效",
        )?;
        let popular = ResourceSearchBatch::from_json(&as_json(&json!({
            "results": value.get("popular"),
        })))?
        .items;
        let mut categories = Vec::new();
        for entry in raw.unwrap() {
            let entry = as_json(entry);
            let id = entry.integer("id");
            if id <= 0 {
                continue;
            }
            let name: String = entry.str("name").chars().take(32).collect();
            let resources = ResourceSearchBatch::from_json(&as_json(&json!({
                "results": entry.get("resources"),
            })))?
            .items;
            categories.push(ResourceCategory { id, name, resources });
        }
        Ok(Self { popular, categories })
    }
}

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
        matches!(self.mode.as_str(), "temp_share" | "pool_share")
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
                message: if_empty(
                    data.str("message"),
                    "暂时未能生成新的分享链接".to_string(),
                ),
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
        if !data.str("password").is_empty() {
            raw.insert("password".into(), json!(data.str("password")));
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

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResourceSearchBatch {
    pub items: Vec<ResourceSearchHit>,
    pub complete: bool,
}

impl ResourceSearchBatch {
    pub fn from_json(value: &Json) -> AppResult<Self> {
        if value.str("type") == "error" || value.get("success").map(|v| v == &Value::Bool(false)).unwrap_or(false) {
            return Err(AppError::new(if_empty(
                value.str("message"),
                "搜索暂时不可用，请稍后重试".to_string(),
            )));
        }
        let raw = value
            .get("results")
            .and_then(|v| v.as_array())
            .ok_or_else(|| AppError::new("搜索结果格式无效"))?;
        let mut items = Vec::new();
        for item in raw {
            if let Ok(hit) = ResourceSearchHit::from_raw(item) {
                items.push(hit);
            }
        }
        Ok(Self {
            items,
            complete: value.str("type") == "complete"
                || value.get("success").map(|v| v == &Value::Bool(true)).unwrap_or(false),
        })
    }
}

/// Decode SSE frames (`data:` lines) into JSON batches, enforcing a 4 MiB cap.
pub struct SearchEventDecoder {
    buffer: String,
    data: Vec<String>,
    frame_size: usize,
}

impl Default for SearchEventDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SearchEventDecoder {
    pub fn new() -> Self {
        Self { buffer: String::new(), data: Vec::new(), frame_size: 0 }
    }

    pub fn push(&mut self, chunk: &str) -> AppResult<Vec<Json>> {
        self.buffer.push_str(chunk);
        let mut out = Vec::new();
        while let Some(index) = self.buffer.find('\n') {
            let line = self.buffer[..index].trim_end_matches('\r').to_string();
            self.buffer.drain(..=index);
            if line.is_empty() {
                if !self.data.is_empty() {
                    let joined = self.data.join("\n");
                    self.data.clear();
                    self.frame_size = 0;
                    let value: Value = serde_json::from_str(&joined)
                        .map_err(|_| AppError::new("搜索服务返回异常，请稍后重试"))?;
                    out.push(as_json(&value));
                }
            } else if let Some(rest) = line.strip_prefix("data:") {
                let rest = rest.strip_prefix(' ').unwrap_or(rest);
                self.frame_size += line.chars().count();
                require(self.frame_size <= 4 * 1024 * 1024, "单批搜索响应过大")?;
                self.data.push(rest.to_string());
            }
        }
        Ok(out)
    }

    pub fn finish(&mut self) -> AppResult<Vec<Json>> {
        let mut out = Vec::new();
        if !self.data.is_empty() {
            let joined = self.data.join("\n");
            self.data.clear();
            let value: Value = serde_json::from_str(&joined)
                .map_err(|_| AppError::new("搜索服务返回异常，请稍后重试"))?;
            out.push(as_json(&value));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quark_search_hit() {
        let raw = json!({
            "title": "示例资源",
            "url": "https://pan.quark.cn/s/abcdef123456",
            "password": "abcd",
            "description": "desc",
            "source_name": "来源",
            "datetime": "2026-01-01",
        });
        let hit = ResourceSearchHit::from_raw(&raw).unwrap();
        assert_eq!(hit.platform(), Some(CloudPlatform::Quark));
        assert_eq!(hit.password, "abcd");
        assert_eq!(hit.cloud_name, "夸克网盘");
        assert!(hit.can_parse());
        assert_eq!(hit.identity(), "Quark:abcdef123456");
        assert_eq!(hit.copy_text(), "示例资源\nhttps://pan.quark.cn/s/abcdef123456\n提取码：abcd");
    }

    #[test]
    fn decodes_sse_events() {
        let mut decoder = SearchEventDecoder::new();
        let events = decoder
            .push("data: {\"type\":\"initial\",\"results\":[]}\n\ndata: {\"type\":\"complete\",\"results\":[],\"success\":true}\n\n")
            .unwrap();
        assert_eq!(events.len(), 2);
        let batch = ResourceSearchBatch::from_json(&events[1]).unwrap();
        assert!(batch.complete);
    }

    #[test]
    fn magnet_identity_uses_xt() {
        let raw = json!({
            "title": "磁力",
            "url": "magnet:?xt=urn:btih:ABCDEF&dn=name",
        });
        let hit = ResourceSearchHit::from_raw(&raw).unwrap();
        assert_eq!(hit.identity(), "magnet:urn:btih:abcdef");
        assert_eq!(hit.cloud_name, "磁力链接");
    }
}
