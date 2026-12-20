//! Port of `lib/data/cloud_command_resolver.dart` and
//! `lib/data/cloud_command_history.dart`: share-command (口令) resolution and
//! the original command text history.

use std::collections::HashMap;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{json, Value};
use sha1::Sha1;
use url::Url;

use wenxi_core::c139_passcode::C139Passcode;
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::links::LinkParser;
use wenxi_core::models::{new_id, CloudPlatform, LinkKind, ParsedLink};
use wenxi_core::xunlei_kouling::XunleiKouling;

use crate::state_store::StateStore;
use wenxi_http::JsonHttp;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudCommandKeys {
    pub quark: String,
    pub uc: String,
}

impl CloudCommandKeys {
    pub fn new(quark: impl Into<String>, uc: impl Into<String>) -> Self {
        Self {
            quark: quark.into(),
            uc: uc.into(),
        }
    }
}

/// Resolves only the explicitly selected provider. Account authentication and
/// downloading remain the responsibility of the normal share connector.
pub struct CloudCommandResolver {
    http: JsonHttp,
    keys: CloudCommandKeys,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl CloudCommandResolver {
    pub const PLATFORMS: [CloudPlatform; 4] = [
        CloudPlatform::Quark,
        CloudPlatform::Xunlei,
        CloudPlatform::Uc,
        CloudPlatform::C139,
    ];
    pub const MAXIMUM_LENGTH: usize = 2000;

    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            keys: CloudCommandKeys::default(),
            clock: Arc::new(|| chrono::Utc::now().timestamp_millis()),
        }
    }

    pub fn with_keys(mut self, keys: CloudCommandKeys) -> Self {
        self.keys = keys;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    pub async fn resolve(&self, platform: CloudPlatform, text: &str) -> AppResult<ParsedLink> {
        require(
            Self::PLATFORMS.contains(&platform),
            "请选择支持口令的网盘",
        )?;
        require(
            !text.trim().is_empty(),
            format!("请先粘贴{}口令", platform.short_name()),
        )?;
        require(
            text.chars().count() <= Self::MAXIMUM_LENGTH,
            "口令内容过长，请只复制本次分享文案",
        )?;
        self.http.checkpoint()?;
        if platform == CloudPlatform::C139 {
            let code = C139Passcode::parse(text, true)
                .ok_or_else(|| AppError::new("未识别到移动云盘口令，请完整复制分享文案"))?;
            return Ok(code.to_link(text));
        }
        if platform == CloudPlatform::Xunlei {
            return self.resolve_xunlei(text).await;
        }
        let body = self.build_request(platform, text, (self.clock)())?;
        let host = if platform == CloudPlatform::Quark {
            "quark"
        } else {
            "uc"
        };
        let url = format!("https://utoken2.{host}.cn/utoken/v2/parse");
        let headers = wenxi_http::headers(&[("Accept", "application/json")]);
        let response = self
            .http
            .post_json_read(&url, &Value::Object(body), &headers)
            .await?;
        self.http.checkpoint()?;
        require(
            response.successful(),
            format!(
                "{}口令服务暂不可用（HTTP {}），请稍后重试",
                platform.short_name(),
                response.status
            ),
        )?;
        let json = response.json()?;
        Self::decode_response(platform, &json)
    }

    async fn resolve_xunlei(&self, text: &str) -> AppResult<ParsedLink> {
        // Older commands need surrounding quotation marks removed. Keep the raw
        // text as a fallback when punctuation is part of a newer command format.
        let normalized = XunleiKouling::normalize(text);
        let trimmed = text.trim().to_string();
        let mut candidates: Vec<String> = Vec::new();
        for value in [normalized, trimmed] {
            if !value.is_empty() && !candidates.contains(&value) {
                candidates.push(value);
            }
        }
        for (index, candidate) in candidates.iter().enumerate() {
            let headers = wenxi_http::headers(&[
                ("User-Agent", XunleiKouling::USER_AGENT),
                ("Accept", "*/*"),
                ("Origin", XunleiKouling::ORIGIN),
                ("Referer", XunleiKouling::REFERER),
            ]);
            let response = self
                .http
                .get(&XunleiKouling::jump_url(candidate), &headers)
                .await?;
            self.http.checkpoint()?;
            let parsed = (|| -> AppResult<String> {
                let json = response.json()?;
                XunleiKouling::share_url_from_response(response.status as i64, &json)
            })();
            match parsed {
                Ok(url) => {
                    let links = LinkParser::parse(&url);
                    if links.len() == 1 {
                        return Ok(links.into_iter().next().unwrap());
                    }
                    return Err(AppError::new("该迅雷口令没有对应的网盘分享"));
                }
                Err(error) => {
                    if !response.successful() || index == candidates.len() - 1 {
                        return Err(error);
                    }
                }
            }
        }
        Err(AppError::new("该迅雷口令没有对应的网盘分享"))
    }

    pub fn build_request(
        &self,
        platform: CloudPlatform,
        clipboard: &str,
        timestamp: i64,
    ) -> AppResult<Json> {
        require(
            platform == CloudPlatform::Quark || platform == CloudPlatform::Uc,
            "不支持此网盘口令",
        )?;
        require(
            !clipboard.trim().is_empty() && clipboard.chars().count() <= Self::MAXIMUM_LENGTH,
            "请粘贴有效口令",
        )?;
        let quark = platform == CloudPlatform::Quark;
        let key = if quark {
            self.keys.quark.as_bytes()
        } else {
            self.keys.uc.as_bytes()
        };
        let expected = if quark { 88 } else { 24 };
        require(
            key.len() == expected,
            format!(
                "当前安装包未配置{}口令解析，请使用分享链接",
                platform.short_name()
            ),
        )?;
        let app = if quark { "QUARK" } else { "UC" };
        // Clipboard bytes are preserved. No Unicode normalization, trimming,
        // JSON escaping, or Base64 decoding of the UTF-8 signing material.
        let input = format!("{app}{clipboard}{timestamp}");
        let mut mac = HmacSha1::new_from_slice(key)
            .map_err(|_| AppError::new("口令签名密钥无效"))?;
        mac.update(input.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());
        let sign = format!("{}{}", if quark { "2ee1" } else { "03e9" }, signature);
        Ok(as_json(&json!({
            "app": app,
            "clipboard": clipboard,
            "identifier": "",
            "shareSecret": "",
            "timestamp": timestamp.to_string(),
            "sign": sign,
            "kps": "",
        })))
    }

    pub fn decode_response(platform: CloudPlatform, response: &Json) -> AppResult<ParsedLink> {
        require(
            platform == CloudPlatform::Quark || platform == CloudPlatform::Uc,
            "不支持此网盘口令",
        )?;
        require(
            response.boolean("success") && response.str("code") == "OK",
            format!(
                "{}口令解析失败，口令可能已失效，请重新复制或使用分享链接",
                platform.short_name()
            ),
        )?;
        let data = response.obj("data");
        let quark = platform == CloudPlatform::Quark;
        let host = if quark { "pan.quark.cn" } else { "drive.uc.cn" };
        let id_pattern = Regex::new(r"^[A-Za-z0-9_-]{1,128}$").unwrap();
        for target in [data.str("androidUrl"), data.str("iosUrl")] {
            let Ok(uri) = Url::parse(&target) else {
                continue;
            };
            // Some short commands return a web share rather than an app deep link.
            if uri.scheme() == "https"
                && uri.host_str() == Some(host)
                && uri.username().is_empty()
                && uri.password().is_none()
            {
                let links = LinkParser::parse(&target);
                if links.len() == 1
                    && links[0].platform == Some(platform)
                    && links[0].is_cloud_share()
                {
                    return Ok(links.into_iter().next().unwrap());
                }
            }
            let mut params: HashMap<String, String> = HashMap::new();
            for (key, value) in uri.query_pairs() {
                params.insert(key.to_string(), value.to_string());
            }
            let raw = params
                .get(if quark { "qk_params" } else { "clouddrive_params" })
                .cloned()
                .unwrap_or_default();
            let Ok(payload_value) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            let payload = as_json(&payload_value);
            let share = if quark {
                payload.obj("params").obj("query")
            } else {
                payload.obj("additionProps")
            };
            let id = share.str("pwd_id");
            let code = match share.get("passcode") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(value)) => value.clone(),
                _ => continue,
            };
            if !id_pattern.is_match(&id) || code.chars().count() > 128 {
                continue;
            }
            let url = format!("https://{host}/s/{id}");
            let source = if code.is_empty() {
                url.clone()
            } else {
                format!("{url}\n提取码：{code}")
            };
            return Ok(ParsedLink::new(source, url, LinkKind::CloudShare)
                .with_platform(Some(platform))
                .with_share_id(Some(id))
                .with_passcode(if code.is_empty() { None } else { Some(code) }));
        }
        Err(AppError::new(format!(
            "{}口令响应中没有有效分享，请改用分享链接",
            platform.short_name()
        )))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CloudCommandHistoryEntry {
    pub id: String,
    pub platform: CloudPlatform,
    pub text: String,
    pub link: ParsedLink,
    pub title: String,
    pub created_at: i64,
    pub item_count: Option<i64>,
}

impl CloudCommandHistoryEntry {
    pub fn to_json(&self) -> Json {
        let mut map = json!({
            "id": self.id,
            "platform": self.platform.key(),
            "text": self.text,
            "link": self.link.to_json(),
            "title": self.title,
            "createdAt": self.created_at,
        });
        if let Some(item_count) = self.item_count {
            map["itemCount"] = json!(item_count);
        }
        as_json(&map)
    }
}

/// Original command text stays in the app's private local store. Whitespace and
/// Unicode must survive unchanged because command signatures use the raw text.
pub struct CloudCommandHistory {
    store: Arc<StateStore>,
}

impl CloudCommandHistory {
    pub const LIMIT: usize = 300;

    pub fn new(store: Arc<StateStore>) -> Self {
        Self { store }
    }

    fn read(data: &Json) -> Vec<CloudCommandHistoryEntry> {
        data.list("commandHistory")
            .into_iter()
            .filter_map(|item| {
                let platform = CloudPlatform::from_key(&item.str("platform"))?;
                if !CloudCommandResolver::PLATFORMS.contains(&platform) {
                    return None;
                }
                let id = item.str("id");
                if id.is_empty() {
                    return None;
                }
                let text = item.str("text");
                if text.trim().is_empty()
                    || text.chars().count() > CloudCommandResolver::MAXIMUM_LENGTH
                {
                    return None;
                }
                if !item.get("link").map(|value| value.is_object()).unwrap_or(false) {
                    return None;
                }
                let item_count = match item.get("itemCount") {
                    None | Some(Value::Null) => None,
                    Some(_) => Some(item.integer("itemCount")),
                };
                Some(CloudCommandHistoryEntry {
                    id,
                    platform,
                    text,
                    link: ParsedLink::from_json(&item.obj("link")),
                    title: item.str("title"),
                    created_at: item.integer("createdAt"),
                    item_count,
                })
            })
            .take(Self::LIMIT)
            .collect()
    }

    pub fn all(&self) -> Vec<CloudCommandHistoryEntry> {
        Self::read(&self.store.data())
    }

    /// Commit alongside ordinary parse history under the same cancellation guard.
    pub fn record(
        draft: &mut Json,
        link: &ParsedLink,
        text: &str,
        created_at: i64,
        title: Option<&str>,
        item_count: Option<i64>,
    ) {
        let Some(platform) = link.platform else {
            return;
        };
        if link.kind != LinkKind::CloudShare
            || !CloudCommandResolver::PLATFORMS.contains(&platform)
            || text.trim().is_empty()
            || text.chars().count() > CloudCommandResolver::MAXIMUM_LENGTH
        {
            return;
        }
        let previous = Self::read(draft);
        let same = |item: &CloudCommandHistoryEntry| {
            item.platform == platform && item.text == text
        };
        let id = previous
            .iter()
            .find(|item| same(item))
            .map(|item| item.id.clone())
            .unwrap_or_else(new_id);
        let entry = CloudCommandHistoryEntry {
            id,
            platform,
            text: text.to_string(),
            link: link.clone(),
            title: title.unwrap_or("").to_string(),
            created_at,
            item_count,
        };
        let mut next: Vec<Value> = vec![Value::Object(entry.to_json())];
        for item in previous.iter().filter(|item| !same(item)).take(Self::LIMIT - 1) {
            next.push(Value::Object(item.to_json()));
        }
        draft.insert("commandHistory".into(), Value::Array(next));
    }

    pub async fn remove(&self, id: &str) -> AppResult<()> {
        let data = self.store.data();
        let kept: Vec<Value> = data
            .list("commandHistory")
            .into_iter()
            .filter(|item| item.str("id") != id)
            .map(Value::Object)
            .collect();
        self.store
            .put("commandHistory", Value::Array(kept))
            .await
    }

    pub async fn clear(&self) -> AppResult<()> {
        self.store
            .put("commandHistory", Value::Array(Vec::new()))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_request_signs_raw_clipboard() {
        let resolver = CloudCommandResolver::new(JsonHttp::new())
            .with_keys(CloudCommandKeys::new("", "u".repeat(24)));
        let request = resolver
            .build_request(CloudPlatform::Uc, "  口令内容  ", 1_700_000_000_000)
            .unwrap();
        assert_eq!(request.str("app"), "UC");
        assert_eq!(request.str("clipboard"), "  口令内容  ");
        assert_eq!(request.str("timestamp"), "1700000000000");
        let sign = request.str("sign");
        assert!(sign.starts_with("03e9"));
        assert_eq!(sign.len(), 4 + 40);
        let other = resolver
            .build_request(CloudPlatform::Uc, "  口令内容  ", 1_700_000_000_001)
            .unwrap();
        assert_ne!(other.str("sign"), sign);

        let missing = CloudCommandResolver::new(JsonHttp::new())
            .build_request(CloudPlatform::Uc, "口令", 1)
            .unwrap_err();
        assert_eq!(missing.message, "当前安装包未配置UC口令解析，请使用分享链接");
        let unsupported = resolver
            .build_request(CloudPlatform::Baidu, "口令", 1)
            .unwrap_err();
        assert_eq!(unsupported.message, "不支持此网盘口令");
    }

    #[test]
    fn decode_response_reads_deep_link_parameters() {
        let mut target = Url::parse("https://example.com/open").unwrap();
        target
            .query_pairs_mut()
            .append_pair(
                "clouddrive_params",
                r#"{"additionProps":{"pwd_id":"abc123","passcode":"9x9x"}}"#,
            );
        let response = as_json(&json!({
            "success": true,
            "code": "OK",
            "data": {
                "androidUrl": target.to_string(),
                "iosUrl": ""
            }
        }));
        let link = CloudCommandResolver::decode_response(CloudPlatform::Uc, &response).unwrap();
        assert_eq!(link.url, "https://drive.uc.cn/s/abc123");
        assert_eq!(link.share_id.as_deref(), Some("abc123"));
        assert_eq!(link.passcode.as_deref(), Some("9x9x"));
        assert_eq!(link.source, "https://drive.uc.cn/s/abc123\n提取码：9x9x");
        assert_eq!(link.platform, Some(CloudPlatform::Uc));
        assert_eq!(link.kind, LinkKind::CloudShare);

        let web = as_json(&json!({
            "success": true,
            "code": "OK",
            "data": {"androidUrl": "https://pan.quark.cn/s/xyz789", "iosUrl": ""}
        }));
        let link = CloudCommandResolver::decode_response(CloudPlatform::Quark, &web).unwrap();
        assert_eq!(link.platform, Some(CloudPlatform::Quark));
        assert!(link.is_cloud_share());

        let failed = as_json(&json!({"success": false, "code": "EXPIRED"}));
        assert_eq!(
            CloudCommandResolver::decode_response(CloudPlatform::Uc, &failed)
                .unwrap_err()
                .message,
            "UC口令解析失败，口令可能已失效，请重新复制或使用分享链接"
        );
    }

    #[tokio::test]
    async fn resolves_c139_command_without_network() {
        let resolver = CloudCommandResolver::new(JsonHttp::new());
        let link = resolver
            .resolve(
                CloudPlatform::C139,
                "分享 一二三四五六七八九 提取码：abcd",
            )
            .await
            .unwrap();
        assert_eq!(link.platform, Some(CloudPlatform::C139));
        assert_eq!(link.share_id.as_deref(), Some("一二三四五六七八九"));
        assert_eq!(link.passcode.as_deref(), Some("abcd"));
    }

    #[tokio::test]
    async fn history_records_dedupes_and_removes() {
        let store = Arc::new(StateStore::memory(Json::new()));
        let history = CloudCommandHistory::new(store.clone());
        let link = ParsedLink::new(
            "source",
            "https://pan.quark.cn/s/abc",
            LinkKind::CloudShare,
        )
        .with_platform(Some(CloudPlatform::Quark))
        .with_share_id(Some("abc".into()));
        let mut draft = store.data();
        CloudCommandHistory::record(
            &mut draft,
            &link,
            "口令一",
            100,
            Some("标题"),
            Some(3),
        );
        let first_id = draft
            .list("commandHistory")
            .first()
            .map(|item| item.str("id"))
            .unwrap();
        assert_eq!(
            draft
                .list("commandHistory")
                .first()
                .map(|item| item.str("title"))
                .unwrap(),
            "标题"
        );
        assert_eq!(
            draft
                .list("commandHistory")
                .first()
                .map(|item| item.integer("itemCount"))
                .unwrap(),
            3
        );
        CloudCommandHistory::record(&mut draft, &link, "口令二", 200, None, None);
        CloudCommandHistory::record(&mut draft, &link, "口令一", 300, None, None);
        store
            .put(
                "commandHistory",
                draft.get("commandHistory").cloned().unwrap(),
            )
            .await
            .unwrap();
        let entries = history.all();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].text, "口令一");
        assert_eq!(entries[0].created_at, 300);
        assert_eq!(entries[0].id, first_id); // same platform+text reuses the id
        assert_eq!(entries[0].item_count, None);
        // Dart overwrites the entry with `title ?? ''`, so re-recording without
        // a title clears the previous one and the other entry has no title.
        assert_eq!(entries[0].title, "");
        assert_eq!(entries[1].text, "口令二");
        assert_eq!(entries[1].title, "");
        history.remove(&entries[0].id).await.unwrap();
        assert_eq!(history.all().len(), 1);
        history.clear().await.unwrap();
        assert!(history.all().is_empty());
    }
}
