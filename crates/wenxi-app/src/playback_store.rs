//! Port of `lib/data/playback_store.dart`: playback bookmarks, recent history,
//! per-folder playback preferences and video geometry persisted in the state
//! snapshot. Keys stay under their original `state-v2.json` names.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Value};

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::playback_domain::{
    PlaybackBookmark, PlaybackPreferences, PlaybackPlaylistOrder, PlaybackRecord, PlaybackSource,
    PlaybackSourceKind, VideoGeometry, PLAYBACK_FOLDER_FIELDS,
};
use wenxi_core::torrent::TorrentFile;

use crate::state_store::StateStore;

pub const PLAYBACK_HISTORY_LIMIT: usize = 200;
pub const PLAYBACK_TORRENT_CACHE_BYTES: usize = 16 * 1024 * 1024;

pub struct PlaybackStore {
    store: Arc<StateStore>,
}

fn source_json(source: Option<&PlaybackSource>) -> String {
    match source {
        Some(source) => {
            serde_json::to_string(&Value::Object(source.to_json())).unwrap_or_default()
        }
        None => "null".to_string(),
    }
}

fn same_progress(a: Option<&PlaybackBookmark>, b: &PlaybackBookmark) -> bool {
    let Some(a) = a else {
        return false;
    };
    a.position_ms == b.position_ms
        && a.duration_ms == b.duration_ms
        && a.completed == b.completed
        && a.name == b.name
        && source_json(a.source.as_ref()) == source_json(b.source.as_ref())
}

fn put_folder(folders: &mut Json, key: &str, value: Json) {
    folders.remove(key);
    folders.insert(key.to_string(), Value::Object(value));
    let length = folders.len();
    if length > PLAYBACK_HISTORY_LIMIT {
        let skip = length - PLAYBACK_HISTORY_LIMIT;
        let entries: Vec<(String, Value)> = folders
            .clone()
            .into_iter()
            .skip(skip)
            .collect();
        *folders = entries.into_iter().collect();
    }
}

fn prune_torrents(draft: &mut Json) {
    let mut used: HashSet<String> = HashSet::new();
    for value in draft.obj("playbackHistory").values() {
        let source = as_json(value).obj("source");
        if source.str("kind") == "torrent" {
            used.insert(source.str("hash"));
        }
    }
    let mut cache = draft.obj("playbackTorrents");
    let filtered: Vec<(String, Value)> = cache
        .clone()
        .into_iter()
        .filter(|(key, _)| used.contains(key))
        .collect();
    cache = filtered.into_iter().collect();
    let mut bytes: usize = 0;
    let mut keep: HashSet<String> = HashSet::new();
    for (key, value) in cache.clone().into_iter().rev() {
        let length = as_json(&value).str("data").chars().count();
        if bytes + length > PLAYBACK_TORRENT_CACHE_BYTES {
            continue;
        }
        bytes += length;
        keep.insert(key);
    }
    let kept: Vec<(String, Value)> = cache
        .into_iter()
        .filter(|(key, _)| keep.contains(key))
        .collect();
    if kept.is_empty() {
        draft.remove("playbackTorrents");
    } else {
        draft.insert("playbackTorrents".into(), kept.into_iter().collect());
    }
}

impl PlaybackStore {
    pub fn new(store: Arc<StateStore>) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &Arc<StateStore> {
        &self.store
    }

    pub fn history_hidden(&self) -> bool {
        self.store.data().boolean("playbackHistoryHidden")
    }

    pub async fn set_history_hidden(&self, hidden: bool) -> AppResult<()> {
        self.store
            .put("playbackHistoryHidden", Value::Bool(hidden))
            .await
    }

    pub fn recent(&self) -> Vec<PlaybackRecord> {
        let history = self.store.data().obj("playbackHistory");
        let mut records: Vec<PlaybackRecord> = history
            .iter()
            .filter(|(_, value)| value.is_object())
            .map(|(key, value)| PlaybackRecord {
                key: key.clone(),
                bookmark: PlaybackBookmark::from_json(&as_json(value)),
            })
            .collect();
        records.sort_by(|a, b| b.bookmark.updated_at.cmp(&a.bookmark.updated_at));
        records.truncate(PLAYBACK_HISTORY_LIMIT);
        records
    }

    pub fn preferences(&self) -> PlaybackPreferences {
        PlaybackPreferences::from_json(&self.store.data().obj("playbackPreferences"))
    }

    pub fn bookmark(&self, key: &str) -> Option<PlaybackBookmark> {
        let value = self.store.data().obj("playbackHistory").get(key).cloned()?;
        if value.is_object() {
            Some(PlaybackBookmark::from_json(&as_json(&value)))
        } else {
            None
        }
    }

    pub async fn save_preferences(&self, value: &PlaybackPreferences) -> AppResult<()> {
        self.store
            .put("playbackPreferences", Value::Object(value.to_json()))
            .await
    }

    pub fn remembers_folder(&self, key: Option<&str>) -> bool {
        let Some(key) = key else {
            return false;
        };
        self.store
            .data()
            .obj("playbackFolders")
            .obj(key)
            .boolean_or("enabled", true)
    }

    pub fn brightness_for(&self, key: Option<&str>) -> Option<f64> {
        if !self.remembers_folder(key) {
            return None;
        }
        let key = key?;
        let folder = self.store.data().obj("playbackFolders").obj(key);
        let value = match folder.get("brightness") {
            Some(Value::Number(number)) => number.as_f64(),
            Some(Value::String(text)) => text.trim().parse::<f64>().ok(),
            _ => None,
        };
        value
            .filter(|value| value.is_finite())
            .map(|value| value.clamp(0.0, 1.0))
    }

    pub async fn save_brightness(&self, key: Option<&str>, value: f64) -> AppResult<()> {
        if !self.remembers_folder(key) || !value.is_finite() {
            return Ok(());
        }
        let Some(key) = key else {
            return Ok(());
        };
        let value = value.clamp(0.0, 1.0);
        let mut data = self.store.data();
        let mut folders = data.obj("playbackFolders");
        let mut folder = folders.obj(key);
        if !folder.boolean_or("enabled", true) {
            return Ok(());
        }
        folder.insert("brightness".into(), json!(value));
        put_folder(&mut folders, key, folder);
        data.insert("playbackFolders".into(), Value::Object(folders));
        self.store.replace(data).await
    }

    pub fn preferences_for(&self, key: Option<&str>) -> PlaybackPreferences {
        if !self.remembers_folder(key) {
            return self.preferences();
        }
        let key = key.unwrap_or_default();
        let overrides = self
            .store
            .data()
            .obj("playbackFolders")
            .obj(key)
            .obj("preferences");
        let mut merged = self.preferences().to_json();
        for (name, value) in overrides {
            if PLAYBACK_FOLDER_FIELDS.contains(&name.as_str()) {
                merged.insert(name, value);
            }
        }
        PlaybackPreferences::from_json(&merged)
    }

    pub fn order_for(&self, key: Option<&str>) -> PlaybackPlaylistOrder {
        if !self.remembers_folder(key) {
            return PlaybackPlaylistOrder::Source;
        }
        let key = key.unwrap_or_default();
        let order = self
            .store
            .data()
            .obj("playbackFolders")
            .obj(key)
            .str("order");
        PlaybackPlaylistOrder::from_str(&order).unwrap_or(PlaybackPlaylistOrder::Source)
    }

    pub async fn remember_folder(&self, key: &str, enabled: bool) -> AppResult<()> {
        let mut data = self.store.data();
        let mut folders = data.obj("playbackFolders");
        let mut value = folders.obj(key);
        value.insert("enabled".into(), json!(enabled));
        put_folder(&mut folders, key, value);
        data.insert("playbackFolders".into(), Value::Object(folders));
        self.store.replace(data).await
    }

    pub async fn save_order(
        &self,
        key: Option<&str>,
        order: PlaybackPlaylistOrder,
    ) -> AppResult<()> {
        if !self.remembers_folder(key) {
            return Ok(());
        }
        let Some(key) = key else {
            return Ok(());
        };
        let mut data = self.store.data();
        let mut folders = data.obj("playbackFolders");
        let mut value = folders.obj(key);
        value.insert("order".into(), json!(order.as_str()));
        put_folder(&mut folders, key, value);
        data.insert("playbackFolders".into(), Value::Object(folders));
        self.store.replace(data).await
    }

    pub async fn save_effective_preferences(
        &self,
        key: Option<&str>,
        value: &PlaybackPreferences,
        previous: &PlaybackPreferences,
    ) -> AppResult<()> {
        let mut data = self.store.data();
        let mut global = PlaybackPreferences::from_json(&data.obj("playbackPreferences")).to_json();
        let mut folders = data.obj("playbackFolders");
        let mut folder = match key {
            Some(key) => folders.obj(key),
            None => Json::new(),
        };
        let remember = key.is_some() && folder.boolean_or("enabled", true);
        let mut overrides = folder.obj("preferences");
        let before = previous.to_json();
        let mut folder_changed = false;
        for (name, new_value) in value.to_json() {
            let before_value = before.get(&name).cloned().unwrap_or(Value::Null);
            if serde_json::to_string(&new_value).ok()
                == serde_json::to_string(&before_value).ok()
            {
                continue;
            }
            if remember && PLAYBACK_FOLDER_FIELDS.contains(&name.as_str()) {
                overrides.insert(name, new_value);
                folder_changed = true;
            } else {
                global.insert(name, new_value);
            }
        }
        data.insert("playbackPreferences".into(), Value::Object(global));
        if folder_changed {
            if let Some(key) = key {
                folder.insert("preferences".into(), Value::Object(overrides));
                put_folder(&mut folders, key, folder);
                data.insert("playbackFolders".into(), Value::Object(folders));
            }
        }
        self.store.replace(data).await
    }

    pub fn video_geometry(&self, key: &str) -> Option<VideoGeometry> {
        let value = self.store.data().obj("playbackVideoInfo").get(key).cloned()?;
        if value.is_object() {
            VideoGeometry::from_json(&as_json(&value))
        } else {
            None
        }
    }

    pub async fn save_video_geometry(&self, key: &str, geometry: &VideoGeometry) -> AppResult<()> {
        let mut data = self.store.data();
        let mut entries = data.obj("playbackVideoInfo");
        entries.remove(key);
        entries.insert(key.to_string(), Value::Object(geometry.to_json()));
        let length = entries.len();
        if length > PLAYBACK_HISTORY_LIMIT {
            let skip = length - PLAYBACK_HISTORY_LIMIT;
            let kept: Vec<(String, Value)> = entries.into_iter().skip(skip).collect();
            entries = kept.into_iter().collect();
        }
        data.insert("playbackVideoInfo".into(), Value::Object(entries));
        self.store.replace(data).await
    }

    fn needs_torrent_cache(&self, source: Option<&PlaybackSource>) -> bool {
        let Some(source) = source else {
            return false;
        };
        if source.kind != PlaybackSourceKind::Torrent || source.torrent_data.is_empty() {
            return false;
        }
        let cached = self
            .store
            .data()
            .obj("playbackTorrents")
            .obj(&source.torrent_hash);
        if cached.str("data") != source.torrent_data {
            return true;
        }
        let mut files: HashMap<i64, Json> = HashMap::new();
        for file in cached.list("files") {
            files.insert(file.integer("index"), file);
        }
        source.torrent_files.iter().any(|file| match files.get(&file.index) {
            Some(saved) => saved.str("path") != file.path || saved.integer("size") != file.size,
            None => true,
        })
    }

    fn merge_source(
        previous: Option<&PlaybackSource>,
        source: Option<PlaybackSource>,
    ) -> Option<PlaybackSource> {
        let source = match source {
            Some(source) => source,
            None => previous?.clone(),
        };
        // Without a previous origin there is nothing to merge; keep the new
        // source as-is (Dart `source ?? previous?.source`).
        let Some(old) = previous else {
            return Some(source);
        };
        if source.kind != PlaybackSourceKind::Torrent
            || old.kind != PlaybackSourceKind::Torrent
            || source.torrent_hash != old.torrent_hash
            || (old.torrent_data.is_empty() && old.torrent_files.is_empty())
        {
            return Some(source);
        }
        let data = if !source.torrent_data.is_empty() {
            source.torrent_data.clone()
        } else {
            old.torrent_data.clone()
        };
        let mut files: BTreeMap<i64, TorrentFile> = BTreeMap::new();
        for file in old.torrent_files.iter().cloned().chain(source.torrent_files) {
            files.insert(file.index, file);
        }
        let file = TorrentFile::new(source.torrent_index, source.path.clone(), source.size);
        Some(PlaybackSource::torrent(
            source.torrent_hash,
            &file,
            data,
            files.into_values().collect(),
        ))
    }

    /// Persist one bookmark. Progress-only saves keep the previously stored
    /// media origin (and cached torrent metadata) so a restored origin cannot
    /// replace a richer in-memory one.
    pub async fn save(&self, key: &str, bookmark: &PlaybackBookmark, touch: bool) -> AppResult<()> {
        let previous = self.bookmark(key);
        let source = Self::merge_source(
            previous.as_ref().and_then(|value| value.source.as_ref()),
            bookmark.source.clone(),
        );
        let pending = PlaybackBookmark {
            position_ms: bookmark.position_ms,
            duration_ms: bookmark.duration_ms,
            updated_at: bookmark.updated_at,
            completed: bookmark.completed,
            name: bookmark.name.clone(),
            source,
        };
        if !touch
            && same_progress(previous.as_ref(), &pending)
            && !self.needs_torrent_cache(pending.source.as_ref())
        {
            return Ok(());
        }
        self.save_to_state(key, &pending).await
    }

    async fn save_to_state(&self, key: &str, bookmark: &PlaybackBookmark) -> AppResult<()> {
        let mut data = self.store.data();
        let mut history = data.obj("playbackHistory");
        let previous = as_json(&history.get(key).cloned().unwrap_or(Value::Null));
        let mut entry = bookmark.to_json();
        if bookmark.source.is_none() {
            if let Some(previous_source) = previous.get("source").filter(|value| value.is_object())
            {
                entry.insert("source".into(), previous_source.clone());
            }
        }
        history.insert(key.to_string(), Value::Object(entry));
        let mut entries: Vec<(String, Value)> = history.into_iter().collect();
        entries.sort_by(|a, b| {
            let left = as_json(&a.1).integer("updatedAt");
            let right = as_json(&b.1).integer("updatedAt");
            right.cmp(&left)
        });
        entries.truncate(PLAYBACK_HISTORY_LIMIT);
        data.insert(
            "playbackHistory".into(),
            Value::Object(entries.into_iter().collect()),
        );

        if let Some(source) = &bookmark.source {
            if source.kind == PlaybackSourceKind::Torrent && !source.torrent_data.is_empty() {
                let mut cache = data.obj("playbackTorrents");
                let previous_cache =
                    as_json(&cache.remove(&source.torrent_hash).unwrap_or(Value::Null));
                let mut files: BTreeMap<i64, Json> = BTreeMap::new();
                for file in previous_cache.list("files") {
                    files.insert(file.integer("index"), file);
                }
                for file in &source.torrent_files {
                    files.insert(
                        file.index,
                        as_json(&json!({
                            "index": file.index,
                            "path": file.path,
                            "size": file.size,
                        })),
                    );
                }
                let values: Vec<Value> = files.into_values().map(Value::Object).collect();
                cache.insert(
                    source.torrent_hash.clone(),
                    json!({
                        "hash": source.torrent_hash,
                        "data": source.torrent_data,
                        "files": values,
                    }),
                );
                data.insert("playbackTorrents".into(), Value::Object(cache));
            }
        }
        prune_torrents(&mut data);
        self.store.replace(data).await
    }

    pub async fn opened(
        &self,
        key: &str,
        name: &str,
        source: Option<&PlaybackSource>,
    ) -> AppResult<()> {
        let Some(source) = source else {
            return Ok(());
        };
        let previous = self.bookmark(key);
        let bookmark = PlaybackBookmark {
            position_ms: previous.as_ref().map(|value| value.position_ms).unwrap_or(0),
            duration_ms: previous.as_ref().map(|value| value.duration_ms).unwrap_or(0),
            updated_at: chrono::Utc::now().timestamp_millis(),
            completed: previous.as_ref().map(|value| value.completed).unwrap_or(false),
            name: name.to_string(),
            source: Some(source.clone()),
        };
        self.save(key, &bookmark, true).await
    }

    pub async fn remove(&self, key: &str) -> AppResult<()> {
        let mut data = self.store.data();
        let mut history = data.obj("playbackHistory");
        history.remove(key);
        data.insert("playbackHistory".into(), Value::Object(history));
        let mut video_info = data.obj("playbackVideoInfo");
        video_info.remove(key);
        data.insert("playbackVideoInfo".into(), Value::Object(video_info));
        prune_torrents(&mut data);
        self.store.replace(data).await
    }

    pub async fn clear_history(&self) -> AppResult<()> {
        let mut data = self.store.data();
        data.insert("playbackHistory".into(), Value::Object(Json::new()));
        data.remove("playbackVideoInfo");
        data.remove("playbackTorrents");
        self.store.replace(data).await
    }
}

/// Error helper mirroring Dart's `AppException` for callers that only need a
/// message.
pub fn playback_error(message: impl Into<String>) -> AppError {
    AppError::new(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Arc<StateStore> {
        Arc::new(StateStore::memory(Json::new()))
    }

    fn bookmark(position: i64, updated_at: i64, source: Option<PlaybackSource>) -> PlaybackBookmark {
        PlaybackBookmark {
            position_ms: position,
            duration_ms: 10_000,
            updated_at,
            completed: false,
            name: "movie.mp4".to_string(),
            source,
        }
    }

    #[tokio::test]
    async fn saves_bookmarks_preserves_source_and_prunes_history() {
        let store = store();
        let playback = PlaybackStore::new(store.clone());
        let source = PlaybackSource::local("/movies/a.mp4", "", 100);
        playback
            .save("k1", &bookmark(1_000, 10, Some(source)), false)
            .await
            .unwrap();
        let loaded = playback.bookmark("k1").unwrap();
        assert_eq!(loaded.position_ms, 1_000);
        assert_eq!(loaded.source.as_ref().unwrap().path, "/movies/a.mp4");

        let mut progress = loaded.clone();
        progress.position_ms = 2_000;
        progress.updated_at = 20;
        progress.source = None;
        playback.save("k1", &progress, false).await.unwrap();
        let loaded = playback.bookmark("k1").unwrap();
        assert_eq!(loaded.position_ms, 2_000);
        assert_eq!(loaded.source.unwrap().path, "/movies/a.mp4");

        playback
            .save("k2", &bookmark(500, 30, None), true)
            .await
            .unwrap();
        let recent = playback.recent();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].key, "k2");

        let mut data = store.data();
        data.insert("playbackHistoryHidden".into(), json!(true));
        let hidden_store = Arc::new(StateStore::memory(data));
        let hidden = PlaybackStore::new(hidden_store);
        assert!(hidden.history_hidden());

        playback.remove("k1").await.unwrap();
        assert!(playback.bookmark("k1").is_none());
        playback.clear_history().await.unwrap();
        assert!(playback.recent().is_empty());
    }

    #[tokio::test]
    async fn folder_preferences_and_brightness_round_trip() {
        let playback = PlaybackStore::new(store());
        let prefs = PlaybackPreferences::default();
        playback.save_preferences(&prefs).await.unwrap();
        playback.remember_folder("folder", true).await.unwrap();
        assert!(playback.remembers_folder(Some("folder")));
        assert!(!playback.remembers_folder(None));

        playback.save_brightness(Some("folder"), 1.5).await.unwrap();
        assert_eq!(playback.brightness_for(Some("folder")), Some(1.0));
        playback.save_brightness(Some("other"), 0.5).await.unwrap();
        // Dart treats a missing folder entry as enabled by default, so saving
        // brightness for an unseen folder persists it.
        assert_eq!(playback.brightness_for(Some("other")), Some(0.5));

        let mut updated = prefs.clone();
        updated.rate = 2.0;
        playback
            .save_effective_preferences(Some("folder"), &updated, &prefs)
            .await
            .unwrap();
        assert_eq!(playback.preferences().rate, 1.0);
        assert_eq!(playback.preferences_for(Some("folder")).rate, 2.0);

        playback
            .save_order(Some("folder"), PlaybackPlaylistOrder::Descending)
            .await
            .unwrap();
        assert_eq!(
            playback.order_for(Some("folder")),
            PlaybackPlaylistOrder::Descending
        );
        playback.remember_folder("folder", false).await.unwrap();
        assert!(!playback.remembers_folder(Some("folder")));
    }

    #[tokio::test]
    async fn video_geometry_round_trips() {
        let playback = PlaybackStore::new(store());
        playback
            .save_video_geometry("k", &VideoGeometry::new(1920, 1080))
            .await
            .unwrap();
        let geometry = playback.video_geometry("k").unwrap();
        assert_eq!(geometry.width, 1920);
        assert_eq!(geometry.height, 1080);
        assert!(playback.video_geometry("missing").is_none());
    }
}
