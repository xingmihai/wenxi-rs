//! Port of `lib/data/announcement_service.dart`: fetch, validate and cache the
//! announcement feed (parsing itself lives in `wenxi_core::announcements`).

use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use url::Url;

use wenxi_core::announcements::{AnnouncementFeed, AnnouncementMessage};
use wenxi_core::error::AppResult;
use wenxi_core::json::{Json, JsonExt};
use wenxi_core::remote_control::https_uri;

use crate::state_store::StateStore;
use wenxi_http::JsonHttp;

pub const ANNOUNCEMENT_CACHE_KEY: &str = "announcementFeed";
pub const ANNOUNCEMENT_REFRESH_INTERVAL: Duration = Duration::minutes(15);
pub const ANNOUNCEMENT_RETRY_INTERVAL: Duration = Duration::minutes(1);
pub const ANNOUNCEMENT_MAX_READ_HISTORY: usize = 512;
pub const ANNOUNCEMENT_FETCH_HEADERS: [(&str, &str); 2] = [
    ("Accept", "application/json, text/plain;q=0.9"),
    ("Cache-Control", "no-cache"),
];

struct AnnouncementState {
    messages: Vec<AnnouncementMessage>,
    read: Vec<String>,
    last_success: Option<DateTime<Utc>>,
    last_attempt: Option<DateTime<Utc>>,
    error: Option<String>,
    save_error: Option<String>,
    skipped_items: i64,
    foreground: bool,
    closed: bool,
    pending: bool,
}

impl Default for AnnouncementState {
    fn default() -> Self {
        Self {
            messages: Vec::new(),
            read: Vec::new(),
            last_success: None,
            last_attempt: None,
            error: None,
            save_error: None,
            skipped_items: 0,
            foreground: false,
            closed: false,
            pending: false,
        }
    }
}

pub struct AnnouncementService {
    store: Arc<StateStore>,
    http: JsonHttp,
    endpoint: Option<Url>,
    clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    state: Mutex<AnnouncementState>,
}

impl AnnouncementService {
    pub const CACHE_KEY: &'static str = ANNOUNCEMENT_CACHE_KEY;
    pub const MAX_READ_HISTORY: usize = ANNOUNCEMENT_MAX_READ_HISTORY;

    pub fn new(store: Arc<StateStore>, url: Option<&str>, http: JsonHttp) -> Self {
        let mut endpoint: Option<Url> = None;
        let mut error: Option<String> = None;
        if let Some(url) = url {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                match https_uri(trimmed) {
                    Ok(uri) => {
                        if uri.fragment().is_some() {
                            error = Some("公告地址无效，请联系维护者".to_string());
                        } else {
                            endpoint = Some(uri);
                        }
                    }
                    Err(_) => {
                        error = Some("公告地址无效，请联系维护者".to_string());
                    }
                }
            }
        }
        let mut state = AnnouncementState::default();
        state.error = error;
        if let Some(uri) = &endpoint {
            Self::restore_from(&store.data(), uri, &mut state);
        }
        Self {
            store,
            http,
            endpoint,
            clock: Arc::new(Utc::now),
            state: Mutex::new(state),
        }
    }

    pub fn with_clock(
        mut self,
        clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    ) -> Self {
        self.clock = clock;
        self
    }

    pub fn configured(&self) -> bool {
        self.endpoint.is_some()
    }

    fn restore_from(data: &Json, endpoint: &Url, state: &mut AnnouncementState) {
        let saved = data.obj(ANNOUNCEMENT_CACHE_KEY);
        if saved.str("endpoint") != endpoint.as_str() {
            return;
        }
        let stamp = match saved.get("fetchedAt") {
            Some(Value::Number(number)) => number.as_i64(),
            _ => None,
        };
        let Some(stamp) = stamp.filter(|value| *value > 0) else {
            return;
        };
        let feed_value = saved.get("feed").cloned().unwrap_or(Value::Null);
        let Ok(feed) = AnnouncementFeed::from_json(&feed_value) else {
            return;
        };
        state.messages = feed.messages;
        state.last_success = DateTime::from_timestamp_millis(stamp);
        static READ_KEY: OnceLock<Regex> = OnceLock::new();
        let read_key = READ_KEY.get_or_init(|| Regex::new(r"^[a-f0-9]{64}$").unwrap());
        if let Some(Value::Array(read)) = saved.get("read") {
            for item in read {
                let Some(key) = item.as_str() else {
                    continue;
                };
                if !read_key.is_match(key) {
                    continue;
                }
                if state.read.len() >= ANNOUNCEMENT_MAX_READ_HISTORY {
                    break;
                }
                if !state.read.iter().any(|existing| existing == key) {
                    state.read.push(key.to_string());
                }
            }
        }
    }

    pub async fn checking(&self) -> bool {
        self.state.lock().await.pending
    }

    pub async fn has_cache(&self) -> bool {
        self.state.lock().await.last_success.is_some()
    }

    pub async fn last_success(&self) -> Option<DateTime<Utc>> {
        self.state.lock().await.last_success
    }

    pub async fn error(&self) -> Option<String> {
        self.state.lock().await.error.clone()
    }

    pub async fn save_error(&self) -> Option<String> {
        self.state.lock().await.save_error.clone()
    }

    pub async fn skipped_items(&self) -> i64 {
        self.state.lock().await.skipped_items
    }

    pub async fn messages(&self) -> Vec<AnnouncementMessage> {
        self.state.lock().await.messages.clone()
    }

    pub async fn is_read(&self, message: &AnnouncementMessage) -> bool {
        let key = message.content_key();
        self.state.lock().await.read.iter().any(|item| *item == key)
    }

    pub async fn unread_count(&self) -> usize {
        let state = self.state.lock().await;
        state
            .messages
            .iter()
            .filter(|message| !state.read.iter().any(|key| *key == message.content_key()))
            .count()
    }

    pub async fn set_foreground(&self, value: bool) {
        let mut state = self.state.lock().await;
        if state.closed {
            return;
        }
        state.foreground = value;
        // Dart also arms a Timer here. The Rust service leaves scheduling to
        // the caller (GUI/CLI), which owns the event loop.
    }

    fn snapshot(&self, state: &AnnouncementState) -> Value {
        let endpoint = self
            .endpoint
            .as_ref()
            .map(|uri| uri.to_string())
            .unwrap_or_default();
        let feed = AnnouncementFeed {
            messages: state.messages.clone(),
            skipped_items: state.skipped_items,
        }
        .to_json();
        json!({
            "endpoint": endpoint,
            "fetchedAt": state.last_success.map(|time| time.timestamp_millis()).unwrap_or(0),
            "feed": Value::Object(feed),
            "read": state.read,
        })
    }

    async fn write_snapshot(&self, snapshot: Value) {
        match self.store.put(ANNOUNCEMENT_CACHE_KEY, snapshot).await {
            Ok(()) => {
                self.state.lock().await.save_error = None;
            }
            Err(_) => {
                self.state.lock().await.save_error =
                    Some("公告已读取，暂时无法保存到本机".to_string());
            }
        }
    }

    async fn save_snapshot(&self) {
        let snapshot = {
            let state = self.state.lock().await;
            if state.last_success.is_none() {
                return;
            }
            self.snapshot(&state)
        };
        self.write_snapshot(snapshot).await;
    }

    async fn fetch(&self, endpoint: &Url) -> Result<AnnouncementFeed, String> {
        let headers = wenxi_http::headers(&ANNOUNCEMENT_FETCH_HEADERS);
        let response = match self.http.get(endpoint.as_str(), &headers).await {
            Ok(response) => response,
            Err(_) => return Err("暂时无法获取公告，请检查网络后重试".to_string()),
        };
        if response.status == 404 {
            return Err("公告文件尚未发布，请稍后再试".to_string());
        }
        if response.status != 200 {
            return Err("暂时无法获取公告，请检查网络后重试".to_string());
        }
        if response.body.len() > AnnouncementFeed::MAX_BYTES {
            return Err("公告文件格式有误，请稍后再试".to_string());
        }
        AnnouncementFeed::decode(&response.body)
            .map_err(|_| "公告文件格式有误，请稍后再试".to_string())
    }

    pub async fn refresh(&self, force: bool) -> bool {
        let endpoint = {
            let mut state = self.state.lock().await;
            if state.closed || self.endpoint.is_none() {
                return false;
            }
            if state.pending {
                return false;
            }
            let interval = if state.error.is_none() {
                ANNOUNCEMENT_REFRESH_INTERVAL
            } else {
                ANNOUNCEMENT_RETRY_INTERVAL
            };
            let now = (self.clock)();
            if !force {
                if let Some(last) = state.last_attempt {
                    let age = now - last;
                    if age >= Duration::zero() && age < interval {
                        return state.error.is_none();
                    }
                }
            }
            state.last_attempt = Some(now);
            state.pending = true;
            self.endpoint.clone().unwrap()
        };
        let result = self.fetch(&endpoint).await;
        let mut state = self.state.lock().await;
        state.pending = false;
        if state.closed {
            return false;
        }
        match result {
            Ok(feed) => {
                state.messages = feed.messages;
                state.skipped_items = feed.skipped_items;
                state.last_success = Some((self.clock)());
                state.error = None;
                let snapshot = self.snapshot(&state);
                drop(state);
                self.write_snapshot(snapshot).await;
                true
            }
            Err(message) => {
                state.error = Some(message);
                false
            }
        }
    }

    pub async fn mark_read(&self, message: &AnnouncementMessage) -> AppResult<()> {
        self.mark_read_many(std::slice::from_ref(message)).await
    }

    pub async fn mark_all_read(&self) -> AppResult<()> {
        let messages = self.messages().await;
        self.mark_read_many(&messages).await
    }

    async fn mark_read_many(&self, messages: &[AnnouncementMessage]) -> AppResult<()> {
        let mut changed = false;
        {
            let mut state = self.state.lock().await;
            if state.closed {
                return Ok(());
            }
            for message in messages {
                let key = message.content_key();
                if !state.read.iter().any(|existing| *existing == key) {
                    state.read.push(key);
                    changed = true;
                }
            }
            if !changed {
                return Ok(());
            }
            while state.read.len() > ANNOUNCEMENT_MAX_READ_HISTORY {
                state.read.remove(0);
            }
        }
        self.save_snapshot().await;
        Ok(())
    }

    pub async fn flush(&self) {
        self.save_snapshot().await;
    }

    pub async fn close(&self) {
        let mut state = self.state.lock().await;
        state.closed = true;
    }
}

/// Parse the stored announcement feed snapshot (useful for diagnostics/tests).
pub fn decode_cached_feed(value: &Value) -> AppResult<AnnouncementFeed> {
    AnnouncementFeed::from_json(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::json::as_json;

    fn hex_key() -> String {
        "a".repeat(64)
    }

    #[tokio::test]
    async fn invalid_endpoint_sets_error_without_configuration() {
        let store = Arc::new(StateStore::memory(Json::new()));
        let service = AnnouncementService::new(
            store.clone(),
            Some("http://example.com/feed.json"),
            JsonHttp::new(),
        );
        assert!(!service.configured());
        assert_eq!(
            service.error().await.as_deref(),
            Some("公告地址无效，请联系维护者")
        );
        let fragmented = AnnouncementService::new(
            store,
            Some("https://example.com/feed.json#frag"),
            JsonHttp::new(),
        );
        assert!(!fragmented.configured());
        assert_eq!(
            fragmented.error().await.as_deref(),
            Some("公告地址无效，请联系维护者")
        );
        // An empty build URL simply leaves the service disabled.
        let disabled = AnnouncementService::new(
            Arc::new(StateStore::memory(Json::new())),
            None,
            JsonHttp::new(),
        );
        assert!(!disabled.configured());
        assert_eq!(disabled.error().await, None);
    }

    #[tokio::test]
    async fn restores_cache_and_persists_read_history() {
        let endpoint = "https://example.com/feed.json";
        let data = as_json(&json!({
            "announcementFeed": {
                "endpoint": endpoint,
                "fetchedAt": 1_700_000_000_000_i64,
                "feed": {
                    "announcements": [
                        {"title": "标题", "content": "正文", "pinned": true},
                        {"title": "第二条", "content": "内容"}
                    ]
                },
                "read": [hex_key()]
            }
        }));
        let store = Arc::new(StateStore::memory(data));
        let service =
            AnnouncementService::new(store.clone(), Some(endpoint), JsonHttp::new());
        assert!(service.configured());
        assert!(service.has_cache().await);
        assert_eq!(
            service.last_success().await.unwrap().timestamp_millis(),
            1_700_000_000_000
        );
        let messages = service.messages().await;
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].title, "标题");
        assert_eq!(service.unread_count().await, 2);

        let message = messages[0].clone();
        assert!(!service.is_read(&message).await);
        service.mark_read(&message).await.unwrap();
        assert!(service.is_read(&message).await);
        assert_eq!(service.unread_count().await, 1);

        let saved = store.data().obj(ANNOUNCEMENT_CACHE_KEY);
        assert_eq!(saved.str("endpoint"), endpoint);
        assert_eq!(saved.integer("fetchedAt"), 1_700_000_000_000);
        let read = saved
            .get("read")
            .and_then(|value| value.as_array())
            .cloned()
            .unwrap_or_default();
        assert_eq!(read.len(), 2);
        assert!(read.iter().any(|value| value.as_str() == Some(&message.content_key())));
        let feed = saved.obj("feed");
        assert_eq!(feed.list("announcements").len(), 2);

        service.mark_all_read().await.unwrap();
        assert_eq!(service.unread_count().await, 0);

        // A snapshot written by another endpoint is ignored.
        let mut other = store.data();
        let mut cache = other.obj(ANNOUNCEMENT_CACHE_KEY);
        cache.insert("endpoint".into(), json!("https://example.com/other.json"));
        other.insert(ANNOUNCEMENT_CACHE_KEY.into(), Value::Object(cache));
        let store = Arc::new(StateStore::memory(other));
        let fresh =
            AnnouncementService::new(store, Some(endpoint), JsonHttp::new());
        assert!(!fresh.has_cache().await);
        assert!(fresh.messages().await.is_empty());
    }
}
