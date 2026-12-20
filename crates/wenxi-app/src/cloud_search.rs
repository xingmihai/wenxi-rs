//! Port of `lib/data/cloud_search.dart`, `lib/data/cloud_search_history.dart`
//! and the `cloud_search_options` domain helpers (the category enum already
//! lives in `wenxi_core::misc_domain` and is re-exported here).

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::Value;
use tokio::sync::Mutex;

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::json::{Json, JsonExt};
use wenxi_core::models::{BrowseSession, CloudFile};
pub use wenxi_core::misc_domain::CloudSearchCategory;

use crate::state_store::StateStore;

pub const CLOUD_SEARCH_HISTORY_LIMIT: usize = 12;
pub const CLOUD_SEARCH_HISTORY_MAX_TERMS: usize = 80;
pub const CLOUD_SEARCH_HISTORY_MAX_LENGTH: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudSearchPhase {
    Idle,
    Running,
    Completed,
    Partial,
    Stopped,
    Limited,
    Failed,
}

impl CloudSearchPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Partial => "partial",
            Self::Stopped => "stopped",
            Self::Limited => "limited",
            Self::Failed => "failed",
        }
    }
}

/// A file found inside an account/space or share tree, together with the
/// directory trail used to reach it. Listings retain their original metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct CloudSearchHit {
    pub file: CloudFile,
    pub trail: Vec<(String, String)>,
    pub key: String,
}

impl CloudSearchHit {
    pub fn new(file: CloudFile, trail: Vec<(String, String)>) -> Self {
        let parent = trail
            .last()
            .map(|entry| entry.0.clone())
            .unwrap_or_default();
        let key = serde_json::to_string(&[parent, file.id.clone()]).unwrap_or_default();
        Self { file, trail, key }
    }

    pub fn path(&self) -> String {
        self.trail
            .iter()
            .map(|entry| entry.1.clone())
            .collect::<Vec<_>>()
            .join(" / ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudSearchIssue {
    pub path: String,
    pub message: String,
}

impl CloudSearchIssue {
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

fn session_key(session: &BrowseSession) -> String {
    serde_json::to_string(&Value::Object(session.to_json())).unwrap_or_default()
}

fn error_message(error: &AppError) -> String {
    if error.message.is_empty() {
        "文件夹读取失败，请检查网络后重试".to_string()
    } else {
        error.message.clone()
    }
}

/// Search terms stay in the app's private local store, scoped to their account.
pub struct CloudSearchHistory {
    store: Arc<StateStore>,
}

impl CloudSearchHistory {
    pub fn new(store: Arc<StateStore>) -> Self {
        Self { store }
    }

    /// Key matching Dart `jsonEncode([platform.key, accountId ?? '', mode.name,
    /// familyId, personalSpaceId, rootId])`.
    pub fn key(&self, session: &BrowseSession) -> String {
        let values = [
            session.platform.key().to_string(),
            session.account_id().unwrap_or_default(),
            session.mode.as_str().to_string(),
            session.family_id(),
            session.personal_space_id(),
            session.root_id.clone(),
        ];
        serde_json::to_string(&values).unwrap_or_default()
    }

    fn read_from(data: &Json, key: &str) -> Vec<String> {
        let all = data.obj("cloudSearchHistory");
        let Some(Value::Array(items)) = all.get(key) else {
            return Vec::new();
        };
        items
            .iter()
            .filter_map(|value| value.as_str())
            .filter(|value| {
                !value.trim().is_empty()
                    && value.chars().count() <= CLOUD_SEARCH_HISTORY_MAX_LENGTH
            })
            .take(CLOUD_SEARCH_HISTORY_LIMIT)
            .map(str::to_string)
            .collect()
    }

    pub fn read(&self, session: &BrowseSession) -> Vec<String> {
        Self::read_from(&self.store.data(), &self.key(session))
    }

    pub async fn remember(&self, session: &BrowseSession, term: &str) -> AppResult<()> {
        let term = term.trim();
        if term.is_empty() || term.chars().count() > CLOUD_SEARCH_HISTORY_MAX_LENGTH {
            return Ok(());
        }
        if self.store.data().obj("resourceSearch").boolean("incognito") {
            return Ok(());
        }
        if self.read(session).first().map(|value| value == term).unwrap_or(false) {
            return Ok(());
        }
        let key = self.key(session);
        let data = self.store.data();
        if data.obj("resourceSearch").boolean("incognito") {
            return Ok(());
        }
        let recent = Self::read_from(&data, &key);
        let mut all = data.obj("cloudSearchHistory");
        all.remove(&key);
        while all.len() >= CLOUD_SEARCH_HISTORY_MAX_TERMS {
            let Some(first) = all.keys().next().cloned() else {
                break;
            };
            all.remove(&first);
        }
        let mut next: Vec<String> = vec![term.to_string()];
        for old in recent {
            if old.to_lowercase() != term.to_lowercase()
                && next.len() < CLOUD_SEARCH_HISTORY_LIMIT
            {
                next.push(old);
            }
        }
        all.insert(
            key,
            Value::Array(next.into_iter().map(Value::String).collect()),
        );
        self.store
            .put("cloudSearchHistory", Value::Object(all))
            .await
    }

    pub async fn clear(&self, session: &BrowseSession) -> AppResult<()> {
        let data = self.store.data();
        let mut all = data.obj("cloudSearchHistory");
        all.remove(&self.key(session));
        self.store
            .put("cloudSearchHistory", Value::Object(all))
            .await
    }

    pub async fn remove(&self, session: &BrowseSession, term: &str) -> AppResult<()> {
        let key = self.key(session);
        let data = self.store.data();
        let mut all = data.obj("cloudSearchHistory");
        let remaining: Vec<Value> = Self::read_from(&data, &key)
            .into_iter()
            .filter(|value| value != term)
            .map(Value::String)
            .collect();
        all.insert(key, Value::Array(remaining));
        self.store
            .put("cloudSearchHistory", Value::Object(all))
            .await
    }
}

pub type CloudSearchReadFuture =
    Pin<Box<dyn Future<Output = AppResult<Vec<CloudFile>>> + Send>>;
pub type CloudSearchReader =
    Arc<dyn Fn(BrowseSession, String) -> CloudSearchReadFuture + Send + Sync>;
pub type CloudSearchDirectoryId =
    Arc<dyn Fn(&BrowseSession, &CloudFile) -> String + Send + Sync>;
pub type CloudSessionValidate = Arc<dyn Fn(&BrowseSession) -> AppResult<()> + Send + Sync>;
pub type CloudSearchMatcher = Arc<dyn Fn(&CloudFile) -> bool + Send + Sync>;

#[derive(Debug, Clone)]
struct SearchDirectory {
    trail: Vec<(String, String)>,
    depth: usize,
}

impl SearchDirectory {
    fn id(&self) -> String {
        self.trail
            .last()
            .map(|entry| entry.0.clone())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    parent: String,
    at: i64,
    files: Vec<CloudFile>,
}

struct SearchRun {
    session: BrowseSession,
    query: String,
    matches: Option<CloudSearchMatcher>,
    cancel: Arc<AtomicBool>,
    queue: VecDeque<SearchDirectory>,
    seen_directories: HashSet<String>,
    seen_files: HashSet<String>,
    failures_in_a_row: i64,
    limited: bool,
    fatal: String,
    parallel: usize,
    session_key: String,
}

struct SearchState {
    phase: CloudSearchPhase,
    hits: Vec<CloudSearchHit>,
    issues: Vec<CloudSearchIssue>,
    searched_folders: usize,
    scanned_entries: usize,
    failed_folders: usize,
    error: String,
    cache: VecDeque<CacheEntry>,
    cache_entries: usize,
    cache_session: Option<String>,
    run_id: u64,
    cancel: Arc<AtomicBool>,
}

impl Default for SearchState {
    fn default() -> Self {
        Self {
            phase: CloudSearchPhase::Idle,
            hits: Vec::new(),
            issues: Vec::new(),
            searched_folders: 0,
            scanned_entries: 0,
            failed_folders: 0,
            error: String::new(),
            cache: VecDeque::new(),
            cache_entries: 0,
            cache_session: None,
            run_id: 0,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CloudSearchSnapshot {
    pub phase: CloudSearchPhase,
    pub hits: Vec<CloudSearchHit>,
    pub issues: Vec<CloudSearchIssue>,
    pub searched_folders: usize,
    pub scanned_entries: usize,
    pub failed_folders: usize,
    pub error: String,
}

impl CloudSearchSnapshot {
    pub fn running(&self) -> bool {
        self.phase == CloudSearchPhase::Running
    }
}

/// A bounded, cancellable search inside one account/space or one share tree.
pub struct CloudDirectorySearch {
    read: CloudSearchReader,
    directory_id: CloudSearchDirectoryId,
    validate: CloudSessionValidate,
    max_folders: usize,
    max_entries: usize,
    max_results: usize,
    cache_lifetime_ms: i64,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    state: Mutex<SearchState>,
}

impl CloudDirectorySearch {
    pub fn new(
        read: CloudSearchReader,
        directory_id: CloudSearchDirectoryId,
        validate: CloudSessionValidate,
    ) -> Self {
        Self {
            read,
            directory_id,
            validate,
            max_folders: 2000,
            max_entries: 50000,
            max_results: 5000,
            cache_lifetime_ms: 45_000,
            clock: Arc::new(|| chrono::Utc::now().timestamp_millis()),
            state: Mutex::new(SearchState::default()),
        }
    }

    pub fn with_limits(
        mut self,
        max_folders: usize,
        max_entries: usize,
        max_results: usize,
    ) -> Self {
        self.max_folders = max_folders;
        self.max_entries = max_entries;
        self.max_results = max_results;
        self
    }

    pub fn with_cache_lifetime_ms(mut self, lifetime_ms: i64) -> Self {
        self.cache_lifetime_ms = lifetime_ms;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    pub async fn snapshot(&self) -> CloudSearchSnapshot {
        let state = self.state.lock().await;
        CloudSearchSnapshot {
            phase: state.phase,
            hits: state.hits.clone(),
            issues: state.issues.clone(),
            searched_folders: state.searched_folders,
            scanned_entries: state.scanned_entries,
            failed_folders: state.failed_folders,
            error: state.error.clone(),
        }
    }

    pub async fn phase(&self) -> CloudSearchPhase {
        self.state.lock().await.phase
    }

    pub async fn running(&self) -> bool {
        self.state.lock().await.phase == CloudSearchPhase::Running
    }

    pub async fn hits(&self) -> Vec<CloudSearchHit> {
        self.state.lock().await.hits.clone()
    }

    pub async fn issues(&self) -> Vec<CloudSearchIssue> {
        self.state.lock().await.issues.clone()
    }

    pub async fn hit_for(&self, file: &CloudFile) -> Option<CloudSearchHit> {
        self.state
            .lock()
            .await
            .hits
            .iter()
            .find(|hit| hit.file == *file)
            .cloned()
    }

    pub async fn clear_cache(&self) {
        let mut state = self.state.lock().await;
        Self::clear_cache_state(&mut state);
    }

    fn clear_cache_state(state: &mut SearchState) {
        state.cache.clear();
        state.cache_entries = 0;
        state.cache_session = None;
    }

    fn remember_state(
        state: &mut SearchState,
        session_key: &str,
        parent: &str,
        files: Vec<CloudFile>,
        now: i64,
    ) {
        if state.cache_session.as_deref() != Some(session_key) {
            Self::clear_cache_state(state);
            state.cache_session = Some(session_key.to_string());
        }
        if let Some(position) = state.cache.iter().position(|entry| entry.parent == parent) {
            if let Some(old) = state.cache.remove(position) {
                state.cache_entries = state.cache_entries.saturating_sub(old.files.len());
            }
        }
        if files.len() > 20000 {
            return;
        }
        while !state.cache.is_empty()
            && (state.cache.len() >= 128 || state.cache_entries + files.len() > 20000)
        {
            let Some(old) = state.cache.pop_front() else {
                break;
            };
            state.cache_entries = state.cache_entries.saturating_sub(old.files.len());
        }
        state.cache_entries += files.len();
        state.cache.push_back(CacheEntry {
            parent: parent.to_string(),
            at: now,
            files,
        });
    }

    fn cached_state(
        state: &mut SearchState,
        session_key: &str,
        parent: &str,
        now: i64,
        lifetime: i64,
    ) -> Option<Vec<CloudFile>> {
        if state.cache_session.as_deref() != Some(session_key) {
            return None;
        }
        let position = state.cache.iter().position(|entry| entry.parent == parent)?;
        let entry = state.cache.remove(position)?;
        if now - entry.at > lifetime {
            state.cache_entries = state.cache_entries.saturating_sub(entry.files.len());
            return None;
        }
        let files = entry.files.clone();
        state.cache.push_back(entry);
        Some(files)
    }

    pub async fn remember(&self, session: &BrowseSession, parent: &str, files: Vec<CloudFile>) {
        let key = session_key(session);
        let now = (self.clock)();
        let mut state = self.state.lock().await;
        Self::remember_state(&mut state, &key, parent, files, now);
    }

    pub async fn cached(&self, session: &BrowseSession, parent: &str) -> Option<Vec<CloudFile>> {
        let key = session_key(session);
        let now = (self.clock)();
        let lifetime = self.cache_lifetime_ms;
        let mut state = self.state.lock().await;
        Self::cached_state(&mut state, &key, parent, now, lifetime)
    }

    /// Request cancellation. In-flight `read` futures still finish on their
    /// own, but their results are discarded before touching search state.
    pub async fn stop(&self) {
        let mut state = self.state.lock().await;
        if state.phase != CloudSearchPhase::Running {
            return;
        }
        state.cancel.store(true, Ordering::SeqCst);
        state.phase = CloudSearchPhase::Stopped;
    }

    pub async fn clear(&self) {
        let mut state = self.state.lock().await;
        state.cancel.store(true, Ordering::SeqCst);
        state.run_id = state.run_id.wrapping_add(1);
        state.hits.clear();
        state.issues.clear();
        state.phase = CloudSearchPhase::Idle;
        state.searched_folders = 0;
        state.scanned_entries = 0;
        state.failed_folders = 0;
        state.error.clear();
    }

    async fn active(&self, run: &SearchRun, run_id: u64) -> bool {
        if run.cancel.load(Ordering::SeqCst) {
            return false;
        }
        let state = self.state.lock().await;
        state.run_id == run_id && state.phase == CloudSearchPhase::Running
    }

    async fn guard(&self, run: &mut SearchRun, run_id: u64) -> AppResult<()> {
        if !self.active(run, run_id).await {
            return Err(AppError::new("搜索已停止"));
        }
        if let Err(error) = (self.validate)(&run.session) {
            run.fatal = error_message(&error);
            run.cancel.store(true, Ordering::SeqCst);
            return Err(error);
        }
        Ok(())
    }

    pub async fn start(
        &self,
        session: BrowseSession,
        trail: Vec<(String, String)>,
        query: &str,
        refresh: bool,
        matches: Option<CloudSearchMatcher>,
    ) -> AppResult<()> {
        self.clear().await;
        let trimmed = query.trim().to_lowercase();
        if (trimmed.is_empty() && matches.is_none()) || trail.is_empty() {
            return Ok(());
        }
        if refresh {
            self.clear_cache().await;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let run_id = {
            let mut state = self.state.lock().await;
            state.run_id = state.run_id.wrapping_add(1);
            state.phase = CloudSearchPhase::Running;
            state.cancel = cancel.clone();
            state.run_id
        };
        let mut run = SearchRun {
            session_key: session_key(&session),
            session,
            query: trimmed,
            matches,
            cancel,
            queue: VecDeque::new(),
            seen_directories: HashSet::new(),
            seen_files: HashSet::new(),
            failures_in_a_row: 0,
            limited: false,
            fatal: String::new(),
            parallel: 2,
        };
        if let Some((id, _)) = trail.last() {
            run.seen_directories.insert(id.clone());
        }
        run.queue.push_back(SearchDirectory { trail, depth: 0 });
        while self.active(&run, run_id).await && !run.queue.is_empty() {
            if let Err(error) = self.guard(&mut run, run_id).await {
                if error.message != "搜索已停止" && run.fatal.is_empty() {
                    run.fatal = error_message(&error);
                }
                break;
            }
            let mut batch: Vec<SearchDirectory> = Vec::new();
            while batch.len() < run.parallel {
                let Some(folder) = run.queue.pop_front() else {
                    break;
                };
                batch.push(folder);
            }
            for folder in batch {
                if !self.active(&run, run_id).await {
                    break;
                }
                self.scan(&mut run, run_id, folder).await;
            }
        }
        let mut state = self.state.lock().await;
        if state.run_id == run_id && state.phase == CloudSearchPhase::Running {
            state.error = run.fatal.clone();
            state.phase = if !run.fatal.is_empty() {
                CloudSearchPhase::Failed
            } else if run.limited {
                CloudSearchPhase::Limited
            } else if state.failed_folders > 0 {
                CloudSearchPhase::Partial
            } else {
                CloudSearchPhase::Completed
            };
        }
        Ok(())
    }

    async fn scan(&self, run: &mut SearchRun, run_id: u64, folder: SearchDirectory) {
        let mut counted = false;
        let result = self
            .scan_inner(run, run_id, &folder, &mut counted)
            .await;
        let Err(error) = result else {
            return;
        };
        if !self.active(run, run_id).await {
            return;
        }
        let mut state = self.state.lock().await;
        if !counted {
            state.searched_folders += 1;
        }
        state.failed_folders += 1;
        run.failures_in_a_row += 1;
        if state.issues.len() < 30 {
            state.issues.push(CloudSearchIssue::new(
                folder
                    .trail
                    .iter()
                    .map(|entry| entry.1.clone())
                    .collect::<Vec<_>>()
                    .join(" / "),
                error_message(&error),
            ));
        }
        let login_required = error.is_login_required();
        if login_required || run.failures_in_a_row >= 5 {
            run.fatal = if login_required {
                error.message.clone()
            } else {
                "连续多个文件夹读取失败，已停止搜索，请检查网络或登录状态".to_string()
            };
            run.cancel.store(true, Ordering::SeqCst);
        }
    }

    async fn scan_inner(
        &self,
        run: &mut SearchRun,
        run_id: u64,
        folder: &SearchDirectory,
        counted: &mut bool,
    ) -> AppResult<()> {
        self.guard(run, run_id).await?;
        let folder_id = folder.id();
        let cached = {
            let now = (self.clock)();
            let mut state = self.state.lock().await;
            Self::cached_state(
                &mut state,
                &run.session_key,
                &folder_id,
                now,
                self.cache_lifetime_ms,
            )
        };
        let files = match cached {
            Some(files) => files,
            None => {
                let files = (self.read)(run.session.clone(), folder_id.clone()).await?;
                if !self.active(run, run_id).await {
                    return Err(AppError::new("搜索已停止"));
                }
                self.guard(run, run_id).await?;
                let now = (self.clock)();
                {
                    let mut state = self.state.lock().await;
                    Self::remember_state(
                        &mut state,
                        &run.session_key,
                        &folder_id,
                        files.clone(),
                        now,
                    );
                }
                files
            }
        };
        self.guard(run, run_id).await?;
        {
            let mut state = self.state.lock().await;
            state.searched_folders += 1;
        }
        *counted = true;
        run.failures_in_a_row = 0;
        for file in files {
            self.guard(run, run_id).await?;
            {
                let mut state = self.state.lock().await;
                if state.scanned_entries >= self.max_entries
                    || state.hits.len() >= self.max_results
                {
                    run.limited = true;
                    run.cancel.store(true, Ordering::SeqCst);
                    break;
                }
                state.scanned_entries += 1;
            }
            let key = serde_json::to_string(&[folder.id(), file.id.clone()]).unwrap_or_default();
            if !run.seen_files.insert(key) {
                continue;
            }
            let name_matches = file.display_name.to_lowercase().contains(&run.query)
                || file.name.to_lowercase().contains(&run.query);
            if name_matches
                && run
                    .matches
                    .as_ref()
                    .map(|matcher| matcher(&file))
                    .unwrap_or(true)
            {
                let hit = CloudSearchHit::new(file.clone(), folder.trail.clone());
                let mut state = self.state.lock().await;
                state.hits.push(hit);
            }
            if file.is_directory {
                let id = (self.directory_id)(&run.session, &file);
                if !run.seen_directories.contains(&id) {
                    if folder.depth >= 64 || run.seen_directories.len() >= self.max_folders {
                        run.limited = true;
                    } else {
                        run.seen_directories.insert(id.clone());
                        let mut trail = folder.trail.clone();
                        trail.push((id, file.name.clone()));
                        run.queue.push_back(SearchDirectory {
                            trail,
                            depth: folder.depth + 1,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use serde_json::json;
    use wenxi_core::models::{BrowseMode, CloudPlatform};

    fn session() -> BrowseSession {
        BrowseSession::new(CloudPlatform::Quark, BrowseMode::Personal, "夸克", "root")
    }

    #[tokio::test]
    async fn history_is_scoped_persisted_and_case_insensitive() {
        let store = Arc::new(StateStore::memory(Json::new()));
        let history = CloudSearchHistory::new(store.clone());
        let session = session();
        assert!(history.key(&session).starts_with("[\"Quark\""));
        history.remember(&session, "电影").await.unwrap();
        history.remember(&session, "Movie").await.unwrap();
        history.remember(&session, "movie").await.unwrap();
        history.remember(&session, "  ").await.unwrap();
        // Dart dedupes case-insensitively, keeping the latest spelling.
        assert_eq!(history.read(&session), vec!["movie", "电影"]);
        history.remove(&session, "movie").await.unwrap();
        assert_eq!(history.read(&session), vec!["电影"]);
        history.clear(&session).await.unwrap();
        assert!(history.read(&session).is_empty());
        // Incognito mode blocks new terms without erasing existing history.
        let mut data = store.data();
        data.insert("resourceSearch".into(), json!({"incognito": true}));
        let store = Arc::new(StateStore::memory(data));
        let history = CloudSearchHistory::new(store);
        history.remember(&session, "秘密").await.unwrap();
        assert!(history.read(&session).is_empty());
    }

    #[tokio::test]
    async fn directory_search_traverses_and_matches() {
        let tree = Arc::new(HashMap::from([
            (
                "root".to_string(),
                vec![
                    CloudFile::new("d1", "剧集").directory(true),
                    CloudFile::new("f1", "video.mp4"),
                ],
            ),
            (
                "d1".to_string(),
                vec![CloudFile::new("f2", "nested.mp4")],
            ),
        ]));
        let tree_for_read = tree.clone();
        let read: CloudSearchReader = Arc::new(move |_session, parent| {
            let files = tree_for_read.get(&parent).cloned().unwrap_or_default();
            Box::pin(async move { Ok(files) })
        });
        let directory_id: CloudSearchDirectoryId =
            Arc::new(|_session, file| file.id.clone());
        let validate: CloudSessionValidate = Arc::new(|_| Ok(()));
        let search =
            CloudDirectorySearch::new(read, directory_id, validate).with_limits(10, 100, 100);
        search
            .start(
                session(),
                vec![("root".into(), "全部文件".into())],
                "MP4",
                false,
                None,
            )
            .await
            .unwrap();
        let snapshot = search.snapshot().await;
        assert_eq!(snapshot.phase, CloudSearchPhase::Completed);
        assert_eq!(snapshot.searched_folders, 2);
        assert_eq!(snapshot.scanned_entries, 3);
        assert_eq!(snapshot.hits.len(), 2);
        let hit = snapshot
            .hits
            .iter()
            .find(|hit| hit.file.id == "f2")
            .unwrap();
        assert_eq!(hit.path(), "全部文件 / 剧集");
        assert_eq!(hit.key, "[\"d1\",\"f2\"]");
        // Cached listings avoid re-reading the same folder.
        assert!(search.cached(&session(), "root").await.is_some());
    }

    #[tokio::test]
    async fn directory_search_respects_result_limit_and_categories() {
        let read: CloudSearchReader = Arc::new(|_session, _parent| {
            Box::pin(async move {
                Ok(vec![
                    CloudFile::new("a", "a.mp4"),
                    CloudFile::new("b", "b.mp4"),
                    CloudFile::new("c", "c.pdf"),
                ])
            })
        });
        let directory_id: CloudSearchDirectoryId = Arc::new(|_, file| file.id.clone());
        let validate: CloudSessionValidate = Arc::new(|_| Ok(()));
        let search = CloudDirectorySearch::new(read, directory_id, validate).with_limits(10, 100, 1);
        let matcher: CloudSearchMatcher =
            Arc::new(|file| CloudSearchCategory::Video.matches(file));
        search
            .start(
                session(),
                vec![("root".into(), "全部文件".into())],
                "",
                false,
                Some(matcher),
            )
            .await
            .unwrap();
        let snapshot = search.snapshot().await;
        assert_eq!(snapshot.phase, CloudSearchPhase::Limited);
        assert_eq!(snapshot.hits.len(), 1);
        assert_eq!(snapshot.hits[0].file.id, "a");
    }
}
