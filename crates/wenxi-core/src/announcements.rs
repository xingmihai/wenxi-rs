//! Port of `lib/domain/announcements.dart` and
//! `lib/domain/announcement_markdown.dart`.

use std::collections::HashSet;
use std::sync::OnceLock;

use chrono::{DateTime, Local, NaiveDate, TimeZone, Utc};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::{AppError, AppResult};
use crate::json::Json;
use crate::remote_control::{announcement_button_uri, RemoteControlConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncementMessage {
    pub id: String,
    pub title: String,
    pub content: String,
    pub button_text: String,
    pub published_at: Option<DateTime<Utc>>,
    pub pinned: bool,
    pub button_url: Option<Url>,
}

impl AnnouncementMessage {
    pub fn new(title: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            id: String::new(),
            title: title.into(),
            content: content.into(),
            button_text: String::new(),
            published_at: None,
            pinned: false,
            button_url: None,
        }
    }

    // A changed message becomes unread even when its ID is reused. Reordering,
    // pinning or correcting a date does not ask the reader to read it again.
    pub fn content_key(&self) -> String {
        let value = json!([
            self.title,
            self.content,
            self.button_text,
            self.button_url.as_ref().map(|url| url.to_string()),
        ]);
        let mut hasher = Sha256::new();
        hasher.update(serde_json::to_string(&value).unwrap_or_default().as_bytes());
        hex::encode(hasher.finalize())
    }

    pub fn to_json(&self) -> Json {
        let mut map = Json::new();
        if !self.id.is_empty() {
            map.insert("id".into(), json!(self.id));
        }
        map.insert("title".into(), json!(self.title));
        map.insert("content".into(), json!(self.content));
        if let Some(published_at) = &self.published_at {
            map.insert(
                "publishedAt".into(),
                json!(crate::remote_control::dart_iso8601(published_at)),
            );
        }
        if self.pinned {
            map.insert("pinned".into(), json!(true));
        }
        if let Some(url) = &self.button_url {
            map.insert("buttonText".into(), json!(self.button_text));
            map.insert("buttonUrl".into(), json!(url.to_string()));
        }
        map
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncementFeed {
    pub messages: Vec<AnnouncementMessage>,
    pub skipped_items: i64,
}

impl AnnouncementFeed {
    pub const MAX_ITEMS: usize = 100;
    pub const MAX_BYTES: usize = RemoteControlConfig::MAX_BYTES;

    pub fn decode(text: &str) -> AppResult<Self> {
        if text.chars().count() > Self::MAX_BYTES || text.as_bytes().len() > Self::MAX_BYTES {
            return Err(AppError::new("公告文件不能超过 256 KiB"));
        }
        let body = text.strip_prefix('\u{feff}').unwrap_or(text);
        let value: Value = serde_json::from_str(body)?;
        Self::from_json(&value)
    }

    pub fn from_json(value: &Value) -> AppResult<Self> {
        let Some(object) = value.as_object() else {
            return Err(AppError::new("公告文件必须是 JSON 对象"));
        };
        let map: Json = object.clone();
        if !flag(&map, "enabled", true)? {
            return Ok(Self {
                messages: Vec::new(),
                skipped_items: 0,
            });
        }
        let rows = match map.get("announcements") {
            Some(Value::Array(rows)) if rows.len() <= Self::MAX_ITEMS => rows,
            _ => {
                return Err(AppError::new(
                    "announcements 必须是不超过 100 条的数组",
                ))
            }
        };
        let mut messages: Vec<AnnouncementMessage> = Vec::new();
        let mut keys: HashSet<String> = HashSet::new();
        let mut skipped: i64 = 0;
        let mut valid: i64 = 0;
        for row in rows {
            let Some(row_object) = row.as_object() else {
                skipped += 1;
                continue;
            };
            let row_map: Json = row_object.clone();
            match parse_row(&row_map) {
                Err(_) => skipped += 1,
                Ok(None) => valid += 1,
                Ok(Some(message)) => {
                    valid += 1;
                    if keys.insert(message.content_key()) {
                        messages.push(message);
                    }
                }
            }
        }
        if !rows.is_empty() && valid == 0 {
            return Err(AppError::new("公告文件中没有可读取的公告"));
        }
        messages.sort_by(|a, b| {
            if a.pinned != b.pinned {
                return if a.pinned {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Greater
                };
            }
            match (&a.published_at, &b.published_at) {
                (Some(a_date), Some(b_date)) => b_date.cmp(a_date),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            }
        });
        Ok(Self {
            messages,
            skipped_items: skipped,
        })
    }

    pub fn to_json(&self) -> Json {
        let announcements: Vec<Value> = self
            .messages
            .iter()
            .map(|message| Value::Object(message.to_json()))
            .collect();
        Json::from_iter([("announcements".to_string(), Value::Array(announcements))])
    }
}

fn parse_row(row: &Json) -> AppResult<Option<AnnouncementMessage>> {
    if !flag(row, "enabled", true)? {
        return Ok(None);
    }
    let title = text(row, "title", 80)?;
    let content = text(row, "content", 8192)?;
    if title.is_empty() || content.is_empty() {
        return Err(AppError::new("公告标题和正文不能为空"));
    }
    let button = text(row, "buttonText", 24)?;
    let link = text(row, "buttonUrl", 2048)?;
    if button.is_empty() != link.is_empty() {
        return Err(AppError::new("按钮文字和地址需要同时填写"));
    }
    let id = match row.get("id") {
        Some(Value::String(_)) => text(row, "id", 160)?,
        _ => String::new(),
    };
    let published_at = parse_date(&text(row, "publishedAt", 40)?)?;
    let pinned = flag(row, "pinned", false)?;
    let button_url = if link.is_empty() {
        None
    } else {
        Some(announcement_button_uri(&link)?)
    };
    Ok(Some(AnnouncementMessage {
        id,
        title,
        content,
        button_text: button,
        published_at,
        pinned,
        button_url,
    }))
}

fn flag(value: &Json, key: &str, fallback: bool) -> AppResult<bool> {
    if !value.contains_key(key) {
        return Ok(fallback);
    }
    match value.get(key) {
        Some(Value::Bool(flag)) => Ok(*flag),
        _ => Err(AppError::new("开关必须为 true 或 false")),
    }
}

fn text(value: &Json, key: &str, limit: usize) -> AppResult<String> {
    if !value.contains_key(key) {
        return Ok(String::new());
    }
    match value.get(key) {
        Some(Value::String(text)) if text.chars().count() <= limit => {
            Ok(text.trim().to_string())
        }
        _ => Err(AppError::new("公告文本类型或长度不正确")),
    }
}

fn parse_date(value: &str) -> AppResult<Option<DateTime<Utc>>> {
    if value.is_empty() {
        return Ok(None);
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,6})?(?:Z|[+-](\d{2}):(\d{2})))?$",
        )
        .unwrap()
    });
    let Some(captures) = re.captures(value) else {
        return Err(AppError::new("公告日期格式不正确"));
    };
    let part = |index: usize| -> AppResult<i64> {
        captures
            .get(index)
            .ok_or_else(|| AppError::new("公告日期格式不正确"))?
            .as_str()
            .parse::<i64>()
            .map_err(|_| AppError::new("公告日期格式不正确"))
    };
    let year = part(1)?;
    let month = part(2)?;
    let day = part(3)?;
    let date = NaiveDate::from_ymd_opt(year as i32, month as u32, day as u32)
        .ok_or_else(|| AppError::new("公告日期无效"))?;
    let invalid = || AppError::new("公告日期无效");
    let has_time = captures.get(4).is_some();
    if has_time {
        let hour = part(4)?;
        let minute = part(5)?;
        let second = part(6)?;
        if hour > 23 || minute > 59 || second > 59 {
            return Err(invalid());
        }
        if let Some(offset_hour) = captures.get(7) {
            let offset_hour = offset_hour
                .as_str()
                .parse::<i64>()
                .map_err(|_| invalid())?;
            let offset_minute = captures
                .get(8)
                .ok_or_else(invalid)?
                .as_str()
                .parse::<i64>()
                .map_err(|_| invalid())?;
            if offset_hour > 23 || offset_minute > 59 {
                return Err(invalid());
            }
        }
        let parsed = DateTime::parse_from_rfc3339(value).map_err(|_| invalid())?;
        return Ok(Some(parsed.with_timezone(&Utc)));
    }
    let midnight = date.and_hms_opt(0, 0, 0).ok_or_else(invalid)?;
    // Dart `DateTime.tryParse("YYYY-MM-DD")` produces local midnight.
    Ok(Some(match Local.from_local_datetime(&midnight).earliest() {
        Some(local) => local.with_timezone(&Utc),
        None => Utc.from_utc_datetime(&midnight),
    }))
}

/// Readable list previews use the parsed text, never Markdown link targets.
///
/// The Flutter app parses Markdown with the `markdown` package. This port
/// implements the same text-extraction contract (visible text with image alt
/// text and whitespace collapsing) without pulling in a Markdown renderer.
pub fn announcement_excerpt(content: &str) -> String {
    static FENCE: OnceLock<Regex> = OnceLock::new();
    static RULE: OnceLock<Regex> = OnceLock::new();
    static HEADING: OnceLock<Regex> = OnceLock::new();
    static QUOTE: OnceLock<Regex> = OnceLock::new();
    static LIST: OnceLock<Regex> = OnceLock::new();
    static IMAGE: OnceLock<Regex> = OnceLock::new();
    static LINK: OnceLock<Regex> = OnceLock::new();
    static REF_LINK: OnceLock<Regex> = OnceLock::new();
    static LINK_DEF: OnceLock<Regex> = OnceLock::new();
    static AUTOLINK: OnceLock<Regex> = OnceLock::new();
    static BOLD: OnceLock<Regex> = OnceLock::new();
    static BOLD2: OnceLock<Regex> = OnceLock::new();
    static STRIKE: OnceLock<Regex> = OnceLock::new();
    static EMPHASIS: OnceLock<Regex> = OnceLock::new();
    static EMPHASIS2: OnceLock<Regex> = OnceLock::new();
    static CODE: OnceLock<Regex> = OnceLock::new();
    static ESCAPED: OnceLock<Regex> = OnceLock::new();
    static ENTITY: OnceLock<Regex> = OnceLock::new();
    static SPACE: OnceLock<Regex> = OnceLock::new();

    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<String> = Vec::new();
    let mut in_fence = false;
    for line in normalized.split('\n') {
        let fence = FENCE.get_or_init(|| Regex::new(r"^\s*(?:```|~~~)").unwrap());
        if fence.is_match(line) {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            lines.push(line.to_string());
            continue;
        }
        let rule = RULE.get_or_init(|| {
            Regex::new(r"^\s*(?:-{3,}|\*{3,}|_{3,}|={3,})\s*$").unwrap()
        });
        if rule.is_match(line) {
            lines.push(String::new());
            continue;
        }
        let link_def = LINK_DEF.get_or_init(|| Regex::new(r"^\s*\[[^\]]+\]:\s*\S+.*$").unwrap());
        if link_def.is_match(line) {
            continue;
        }
        let quote = QUOTE.get_or_init(|| Regex::new(r"^\s{0,3}>\s?").unwrap());
        let mut current = quote.replace(line, "").into_owned();
        let heading = HEADING.get_or_init(|| Regex::new(r"^\s{0,3}#{1,6}\s+").unwrap());
        current = heading.replace(&current, "").into_owned();
        let list = LIST.get_or_init(|| Regex::new(r"^\s*(?:[-*+]|\d+\.)\s+").unwrap());
        current = list.replace(&current, "").into_owned();
        // GFM task list markers.
        current = current
            .strip_prefix("[ ] ")
            .or_else(|| current.strip_prefix("[x] "))
            .or_else(|| current.strip_prefix("[X] "))
            .unwrap_or(&current)
            .to_string();
        // Table rows: drop separator cells and turn pipes into spaces.
        if current.trim_start().starts_with('|') {
            let cells: Vec<&str> = current
                .trim()
                .trim_matches('|')
                .split('|')
                .filter(|cell| {
                    let cell = cell.trim();
                    !cell.is_empty()
                        && !cell.chars().all(|c| c == '-' || c == ':' || c == ' ')
                })
                .collect();
            current = cells.join(" ");
        }
        lines.push(current);
    }
    let joined = lines.join(" ");

    let image = IMAGE.get_or_init(|| Regex::new(r"!\[([^\]]*)\]\([^)]*\)").unwrap());
    let joined = image
        .replace_all(&joined, |captures: &regex::Captures| {
            let alt = captures.get(1).map(|m| m.as_str()).unwrap_or("");
            if alt.is_empty() {
                "图片".to_string()
            } else {
                alt.to_string()
            }
        })
        .into_owned();
    let link = LINK.get_or_init(|| Regex::new(r"\[([^\]]*)\]\([^)]*\)").unwrap());
    let joined = link.replace_all(&joined, "$1").into_owned();
    let ref_link = REF_LINK.get_or_init(|| Regex::new(r"\[([^\]]+)\]\[[^\]]*\]").unwrap());
    let joined = ref_link.replace_all(&joined, "$1").into_owned();
    let autolink = AUTOLINK.get_or_init(|| Regex::new(r"<((?:https?|mailto):[^>]+)>").unwrap());
    let joined = autolink.replace_all(&joined, "$1").into_owned();
    let bold = BOLD.get_or_init(|| Regex::new(r"\*\*([^*]+)\*\*").unwrap());
    let joined = bold.replace_all(&joined, "$1").into_owned();
    let bold2 = BOLD2.get_or_init(|| Regex::new(r"__([^_]+)__").unwrap());
    let joined = bold2.replace_all(&joined, "$1").into_owned();
    let strike = STRIKE.get_or_init(|| Regex::new(r"~~([^~]+)~~").unwrap());
    let joined = strike.replace_all(&joined, "$1").into_owned();
    let code = CODE.get_or_init(|| Regex::new(r"`([^`]+)`").unwrap());
    let joined = code.replace_all(&joined, "$1").into_owned();
    let emphasis = EMPHASIS.get_or_init(|| Regex::new(r"\*([^*]+)\*").unwrap());
    let joined = emphasis.replace_all(&joined, "$1").into_owned();
    let emphasis2 = EMPHASIS2.get_or_init(|| Regex::new(r"_([^_]+)_").unwrap());
    let joined = emphasis2.replace_all(&joined, "$1").into_owned();
    let escaped =
        ESCAPED.get_or_init(|| Regex::new(r"\\([\\`*{}\[\]()#+\-.!_>])").unwrap());
    let joined = escaped.replace_all(&joined, "$1").into_owned();
    let entity = ENTITY.get_or_init(|| Regex::new(r"&(#\d+|#[xX][0-9A-Fa-f]+|[A-Za-z]+);").unwrap());
    let joined = entity
        .replace_all(&joined, |captures: &regex::Captures| {
            let name = captures.get(1).map(|m| m.as_str()).unwrap_or("");
            match name {
                "amp" => "&".to_string(),
                "lt" => "<".to_string(),
                "gt" => ">".to_string(),
                "quot" => "\"".to_string(),
                "apos" => "'".to_string(),
                "nbsp" => " ".to_string(),
                _ if name.starts_with("#x") || name.starts_with("#X") => {
                    u32::from_str_radix(&name[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| captures.get(0).map(|m| m.as_str().to_string()).unwrap_or_default())
                }
                _ if name.starts_with('#') => name[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| captures.get(0).map(|m| m.as_str().to_string()).unwrap_or_default()),
                _ => captures
                    .get(0)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default(),
            }
        })
        .into_owned();
    let space = SPACE.get_or_init(|| Regex::new(r"\s+").unwrap());
    let result = space.replace_all(&joined, " ").trim().to_string();
    if result.is_empty() {
        "点击查看公告内容".to_string()
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_feed_sorts_and_skips_bad_rows() {
        let text = r#"{
            "announcements": [
                {"title": "普通", "content": "正文", "publishedAt": "2026-01-01T00:00:00Z"},
                {"title": "置顶", "content": "正文", "pinned": true, "publishedAt": "2025-01-01T00:00:00Z"},
                {"title": "", "content": "缺少标题"},
                {"title": "关闭", "enabled": false}
            ]
        }"#;
        let feed = AnnouncementFeed::decode(text).unwrap();
        assert_eq!(feed.messages.len(), 2);
        assert_eq!(feed.messages[0].title, "置顶");
        assert_eq!(feed.messages[1].title, "普通");
        assert_eq!(feed.skipped_items, 1);
        let round_trip = AnnouncementFeed::from_json(&Value::Object(feed.to_json())).unwrap();
        assert_eq!(feed.messages, round_trip.messages);
    }

    #[test]
    fn rejects_feed_without_readable_rows() {
        let error = AnnouncementFeed::from_json(&json!({
            "announcements": [{"title": "", "content": ""}]
        }))
        .unwrap_err();
        assert_eq!(error.message, "公告文件中没有可读取的公告");
        let disabled =
            AnnouncementFeed::from_json(&json!({"enabled": false, "announcements": []})).unwrap();
        assert!(disabled.messages.is_empty());
    }

    #[test]
    fn deduplicates_changed_content_and_keeps_oldest_identity() {
        let feed = AnnouncementFeed::from_json(&json!({
            "announcements": [
                {"id": "a", "title": "标题", "content": "正文"},
                {"id": "a", "title": "标题", "content": "正文"}
            ]
        }))
        .unwrap();
        assert_eq!(feed.messages.len(), 1);
    }

    #[test]
    fn excerpt_never_leaks_link_targets() {
        assert_eq!(
            announcement_excerpt("# 标题\n\n[点我](https://secret.example/path) ![图](https://x/y.png) **加粗**"),
            "标题 点我 图 加粗"
        );
        assert_eq!(announcement_excerpt("   "), "点击查看公告内容");
        assert_eq!(announcement_excerpt("![alt](http://x)"), "alt");
        assert_eq!(announcement_excerpt("![](http://x)"), "图片");
    }

    #[test]
    fn parses_announcement_dates() {
        let date = parse_date("2026-10-01T00:00:00Z").unwrap().unwrap();
        assert_eq!(date.to_rfc3339(), "2026-10-01T00:00:00+00:00");
        assert!(parse_date("2026-02-30").is_err());
        assert!(parse_date("2026-10-01T24:00:00Z").is_err());
        assert!(parse_date("2026-10-01").unwrap().is_some());
    }
}
