//! Download engine: the Rust replacement for the Flutter `DownloadManager`
//! plus the Go gopeed HTTP downloader.
//!
//! Supported: HTTP/HTTPS multi-connection ranged downloads with resume,
//! bounded retries, speed limiting, checksum verification, cleanup requests,
//! HLS (m3u8) segment downloads and task persistence snapshots.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use futures::StreamExt;
use serde_json::{json, Value};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{broadcast, RwLock};
use tokio_util::sync::CancellationToken;

use wenxi_core::downloads::{
    download_eta, DownloadStatus, DownloadTask, RemoteIdentity,
};
use wenxi_core::error::{AppError, AppResult, ErrorKind};
use wenxi_core::file_types::file_kind;
use wenxi_core::models::{DownloadSpec, new_id};
use wenxi_core::settings::AppSettings;

use crate::bt::BtSession;
use crate::hls::HlsPlaylist;
use crate::http::{download_client, download_http_exception, parse_retry_after, Probe};

#[derive(Debug, Clone)]
pub enum DownloadEvent {
    Changed(DownloadTask),
    Completed(DownloadTask),
    Failed { id: String, error: String },
}

pub type RefreshSource =
    Arc<dyn Fn(DownloadSpec) -> std::pin::Pin<Box<dyn std::future::Future<Output = AppResult<DownloadSpec>> + Send>> + Send + Sync>;
pub type PersistTasks = Arc<dyn Fn(Vec<DownloadTask>) + Send + Sync>;

struct RunHandle {
    cancel: CancellationToken,
    pause: Arc<AtomicBool>,
    join: tokio::task::JoinHandle<()>,
}

#[derive(Debug, Clone)]
struct ChunkState {
    start: i64,
    end: i64,
    done: i64,
}

#[derive(Debug, Clone)]
struct PartMeta {
    identity: RemoteIdentity,
    chunks: Vec<ChunkState>,
}

struct ManagerInner {
    output_dir: RwLock<PathBuf>,
    settings: RwLock<AppSettings>,
    tasks: RwLock<TaskState>,
    running: StdMutex<HashMap<String, RunHandle>>,
    client: reqwest::Client,
    events: broadcast::Sender<DownloadEvent>,
    refresh_source: StdMutex<Option<RefreshSource>>,
    persist: StdMutex<Option<PersistTasks>>,
    bt: StdMutex<Option<Arc<BtSession>>>,
}

struct TaskState {
    order: Vec<String>,
    map: HashMap<String, DownloadTask>,
}

impl TaskState {
    fn snapshot(&self) -> Vec<DownloadTask> {
        self.order
            .iter()
            .filter_map(|id| self.map.get(id).cloned())
            .collect()
    }
}

#[derive(Clone)]
pub struct DownloadManager {
    inner: Arc<ManagerInner>,
}

impl DownloadManager {
    pub fn new(output_dir: impl Into<PathBuf>, settings: AppSettings) -> Self {
        let (events, _) = broadcast::channel(256);
        let inner = ManagerInner {
            output_dir: RwLock::new(output_dir.into()),
            settings: RwLock::new(settings),
            tasks: RwLock::new(TaskState { order: Vec::new(), map: HashMap::new() }),
            running: StdMutex::new(HashMap::new()),
            client: download_client(),
            events,
            refresh_source: StdMutex::new(None),
            persist: StdMutex::new(None),
            bt: StdMutex::new(None),
        };
        Self { inner: Arc::new(inner) }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DownloadEvent> {
        self.inner.events.subscribe()
    }

    pub fn set_refresh_source(&self, source: RefreshSource) {
        if let Ok(mut guard) = self.inner.refresh_source.lock() {
            *guard = Some(source);
        }
    }

    pub fn set_bt_session(&self, session: Arc<BtSession>) {
        if let Ok(mut guard) = self.inner.bt.lock() {
            *guard = Some(session);
        }
    }

    pub fn set_persist_callback(&self, callback: PersistTasks) {
        if let Ok(mut guard) = self.inner.persist.lock() {
            *guard = Some(callback);
        }
    }

    pub async fn set_output_dir(&self, dir: impl Into<PathBuf>) {
        *self.inner.output_dir.write().await = dir.into();
    }

    pub async fn output_dir(&self) -> PathBuf {
        self.inner.output_dir.read().await.clone()
    }

    pub async fn set_settings(&self, settings: AppSettings) {
        *self.inner.settings.write().await = settings;
    }

    pub async fn settings(&self) -> AppSettings {
        self.inner.settings.read().await.clone()
    }

    fn persist(&self, tasks: Vec<DownloadTask>) {
        if let Ok(guard) = self.inner.persist.lock() {
            if let Some(callback) = guard.as_ref() {
                callback(tasks);
            }
        }
    }

    fn emit(&self, event: DownloadEvent) {
        let _ = self.inner.events.send(event);
    }

    /// Restore persisted tasks. Active tasks become paused so the caller can
    /// decide whether to resume them (matching the Flutter bootstrap).
    pub async fn restore(&self, tasks: Vec<DownloadTask>) {
        let mut state = self.inner.tasks.write().await;
        for mut task in tasks {
            if task.active() {
                task.status = DownloadStatus::Paused;
                task.speed = 0;
            }
            if !state.map.contains_key(&task.id) {
                state.order.push(task.id.clone());
            }
            state.map.insert(task.id.clone(), task);
        }
    }

    pub async fn snapshot(&self) -> Vec<DownloadTask> {
        self.inner.tasks.read().await.snapshot()
    }

    pub async fn task(&self, id: &str) -> Option<DownloadTask> {
        self.inner.tasks.read().await.map.get(id).cloned()
    }

    pub async fn active_count(&self) -> usize {
        self.inner.running.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Create a new task. The task starts in Pending state; call `start`.
    pub async fn enqueue(&self, spec: DownloadSpec) -> DownloadTask {
        let settings = self.settings().await;
        let connections = settings.connections_for(spec.platform(), spec.profile.as_deref());
        let mut task = DownloadTask::new(new_id(), spec, chrono::Utc::now().timestamp_millis());
        task.connections = connections;
        task.retries = settings.retries;
        task.speed_limit = settings.speed_limit;
        {
            let mut state = self.inner.tasks.write().await;
            state.order.push(task.id.clone());
            state.map.insert(task.id.clone(), task.clone());
        }
        self.persist(self.snapshot().await);
        self.emit(DownloadEvent::Changed(task.clone()));
        task
    }

    /// Start (or resume) a task. Does nothing if it is already running.
    pub async fn start(&self, id: &str) -> AppResult<()> {
        {
            let guard = self.inner.running.lock().map_err(|_| AppError::new("下载状态锁失效"))?;
            if guard.contains_key(id) {
                return Ok(());
            }
        }
        let task = {
            let mut state = self.inner.tasks.write().await;
            let Some(task) = state.map.get_mut(id) else {
                return Err(AppError::new("下载任务不存在"));
            };
            if matches!(task.status, DownloadStatus::Completed | DownloadStatus::Cancelled) {
                return Ok(());
            }
            task.status = DownloadStatus::Running;
            task.error.clear();
            task.speed = 0;
            task.clone()
        };
        self.emit(DownloadEvent::Changed(task));
        self.persist(self.snapshot().await);

        let cancel = CancellationToken::new();
        let pause = Arc::new(AtomicBool::new(false));
        let inner = self.inner.clone();
        let task_id = id.to_string();
        let cancel_clone = cancel.clone();
        let pause_clone = pause.clone();
        let join = tokio::spawn(async move {
            run_download(inner, task_id.clone(), cancel_clone, pause_clone).await;
        });
        if let Ok(mut guard) = self.inner.running.lock() {
            guard.insert(id.to_string(), RunHandle { cancel, pause, join });
        }
        Ok(())
    }

    /// Pause a running task; partial data is kept for resume.
    pub async fn pause(&self, id: &str) -> AppResult<()> {
        let handle = {
            let mut guard = self.inner.running.lock().map_err(|_| AppError::new("下载状态锁失效"))?;
            guard.remove(id)
        };
        if let Some(handle) = handle {
            handle.pause.store(true, Ordering::SeqCst);
            handle.cancel.cancel();
            let _ = handle.join.await;
        }
        let mut state = self.inner.tasks.write().await;
        if let Some(task) = state.map.get_mut(id) {
            if task.active() {
                task.status = DownloadStatus::Paused;
                task.speed = 0;
            }
        }
        drop(state);
        self.persist(self.snapshot().await);
        Ok(())
    }

    pub async fn resume(&self, id: &str) -> AppResult<()> {
        {
            let mut state = self.inner.tasks.write().await;
            let Some(task) = state.map.get_mut(id) else {
                return Err(AppError::new("下载任务不存在"));
            };
            if matches!(task.status, DownloadStatus::Failed | DownloadStatus::Paused) {
                task.status = DownloadStatus::Pending;
                task.error.clear();
            }
        }
        self.start(id).await
    }

    /// Cancel a task and delete its partial data.
    pub async fn cancel(&self, id: &str) -> AppResult<()> {
        let handle = {
            let mut guard = self.inner.running.lock().map_err(|_| AppError::new("下载状态锁失效"))?;
            guard.remove(id)
        };
        if let Some(handle) = handle {
            handle.cancel.cancel();
            let _ = handle.join.await;
        }
        let task = {
            let mut state = self.inner.tasks.write().await;
            let Some(task) = state.map.get_mut(id) else {
                return Ok(());
            };
            task.status = DownloadStatus::Cancelled;
            task.speed = 0;
            task.clone()
        };
        let _ = remove_partial_files(&task).await;
        self.persist(self.snapshot().await);
        self.emit(DownloadEvent::Changed(task));
        Ok(())
    }

    /// Remove a task record (cancelling it first).
    pub async fn remove(&self, id: &str) -> AppResult<()> {
        let _ = self.cancel(id).await;
        {
            let mut state = self.inner.tasks.write().await;
            state.map.remove(id);
            state.order.retain(|item| item != id);
        }
        self.persist(self.snapshot().await);
        Ok(())
    }

    /// Pause every active task.
    pub async fn pause_all(&self) {
        let ids: Vec<String> = self.snapshot().await.iter().filter(|t| t.active()).map(|t| t.id.clone()).collect();
        for id in ids {
            let _ = self.pause(&id).await;
        }
    }
}

async fn remove_partial_files(task: &DownloadTask) -> AppResult<()> {
    if let Some(path) = part_paths_for(task).await? {
        let (part, meta) = path;
        let _ = tokio::fs::remove_file(&part).await;
        let _ = tokio::fs::remove_file(&meta).await;
    }
    Ok(())
}

fn sanitize_file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "download".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_path(dir: &Path, file_name: &str) -> PathBuf {
    let base = dir.join(sanitize_file_name(file_name));
    if !base.exists() {
        return base;
    }
    let stem = base
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "download".to_string());
    let ext = base
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    for index in 1..1000 {
        let candidate = dir.join(format!("{stem} ({index}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("{stem}-{}{ext}", new_id()))
}

fn final_path_for(dir: &Path, spec: &DownloadSpec) -> PathBuf {
    let mut base = dir.to_path_buf();
    if !spec.relative_path.is_empty() {
        for component in Path::new(&spec.relative_path).components() {
            match component {
                std::path::Component::Normal(part) => base.push(part),
                _ => {}
            }
        }
    }
    unique_path(&base, &spec.file_name)
}

async fn part_paths_for(task: &DownloadTask) -> AppResult<Option<(PathBuf, PathBuf)>> {
    if let Some(saved) = &task.saved_path {
        if task.status == DownloadStatus::Completed {
            return Ok(None);
        }
        let _ = saved;
    }
    // The final path is deterministic from the destination directory; the
    // caller stores it in `destination` for an in-flight task.
    let Some(destination) = &task.destination else {
        return Ok(None);
    };
    let path = PathBuf::from(destination);
    let part = path.with_extension(format!(
        "{}.part",
        path.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default()
    ));
    let meta = path.with_extension(format!(
        "{}.part.json",
        path.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default()
    ));
    Ok(Some((part, meta)))
}

struct RateLimiter {
    limit: i64,
    state: StdMutex<(Instant, i64)>,
}

impl RateLimiter {
    fn new(limit: i64) -> Self {
        Self { limit, state: StdMutex::new((Instant::now(), 0)) }
    }

    async fn consume(&self, bytes: i64) {
        if self.limit <= 0 {
            return;
        }
        loop {
            let wait = {
                let mut guard = self.state.lock().unwrap();
                let elapsed = guard.0.elapsed();
                if elapsed >= Duration::from_secs(1) {
                    *guard = (Instant::now(), 0);
                }
                if guard.1 + bytes <= self.limit {
                    guard.1 += bytes;
                    return;
                }
                Duration::from_secs(1).saturating_sub(guard.0.elapsed())
            };
            tokio::time::sleep(wait.max(Duration::from_millis(5))).await;
        }
    }
}

async fn run_download(
    inner: Arc<ManagerInner>,
    task_id: String,
    cancel: CancellationToken,
    pause: Arc<AtomicBool>,
) {
    let result = run_download_inner(&inner, &task_id, &cancel, &pause).await;
    let (snapshot, all_tasks) = {
        let mut state = inner.tasks.write().await;
        let mut snapshot: Option<DownloadTask> = None;
        if let Some(task) = state.map.get_mut(&task_id) {
            task.speed = 0;
            match result {
                Ok(()) => {
                    task.status = DownloadStatus::Completed;
                    task.downloaded = task.total.max(task.downloaded);
                    task.phase.clear();
                }
                Err(error) => {
                    if (cancel.is_cancelled() && pause.load(Ordering::SeqCst))
                        || error.kind == ErrorKind::HttpCancelled
                    {
                        task.status = DownloadStatus::Paused;
                    } else {
                        task.status = DownloadStatus::Failed;
                        task.error = error.message.clone();
                    }
                }
            }
            snapshot = Some(task.clone());
        }
        (snapshot, state.snapshot())
    };
    if let Ok(mut running) = inner.running.lock() {
        running.remove(&task_id);
    }
    if let Some(snapshot) = snapshot {
        if snapshot.status == DownloadStatus::Completed {
            let _ = inner.events.send(DownloadEvent::Completed(snapshot));
        } else if snapshot.status == DownloadStatus::Failed {
            let _ = inner.events.send(DownloadEvent::Failed {
                id: task_id.clone(),
                error: snapshot.error.clone(),
            });
        } else {
            let _ = inner.events.send(DownloadEvent::Changed(snapshot));
        }
    }
    if let Ok(guard) = inner.persist.lock() {
        if let Some(callback) = guard.as_ref() {
            callback(all_tasks);
        }
    }
}

async fn update_task<F>(inner: &ManagerInner, task_id: &str, update: F)
where
    F: FnOnce(&mut DownloadTask),
{
    let mut state = inner.tasks.write().await;
    if let Some(task) = state.map.get_mut(task_id) {
        update(task);
    }
}

async fn run_download_inner(
    inner: &Arc<ManagerInner>,
    task_id: &str,
    cancel: &CancellationToken,
    pause: &Arc<AtomicBool>,
) -> AppResult<()> {
    let mut task = {
        let state = inner.tasks.read().await;
        state
            .map
            .get(task_id)
            .cloned()
            .ok_or_else(|| AppError::new("下载任务不存在"))?
    };
    let mut spec = task.spec.clone();

    if spec.needs_preparation() {
        let refresh = inner
            .refresh_source
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let Some(refresh) = refresh else {
            return Err(AppError::new("下载地址尚未准备好，请重新解析来源"));
        };
        spec = refresh(spec).await?;
        task.spec = spec.clone();
        update_task(inner, task_id, |t| t.spec = spec.clone()).await;
    }

    if spec.is_torrent() {
        return download_torrent(inner, task_id, &spec, cancel).await;
    }
    if spec.is_ed2k() {
        return Err(AppError::new("ED2K 下载需要原生 ED2K 引擎；Rust 版尚未接入"));
    }
    if spec.url.trim().is_empty() {
        return Err(AppError::new("下载地址为空"));
    }

    let output_dir = inner.output_dir.read().await.clone();
    let path_is_hls = {
        let lower = spec.url.to_lowercase();
        let name = spec.file_name.to_lowercase();
        lower.split('?').next().unwrap_or("").ends_with(".m3u8")
            || name.ends_with(".m3u8")
            || name.ends_with(".mpd")
    };
    if path_is_hls {
        return download_hls(inner, task_id, &spec, &output_dir, cancel).await;
    }

    let final_path = final_path_for(&output_dir, &spec);
    if let Some(parent) = final_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| AppError::new(format!("无法创建下载目录：{e}")))?;
    }
    let part_path = final_path.with_extension(format!(
        "{}.part",
        final_path
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default()
    ));
    let meta_path = final_path.with_extension(format!(
        "{}.part.json",
        final_path
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default()
    ));
    update_task(inner, task_id, |t| {
        t.destination = Some(final_path.to_string_lossy().to_string());
        t.phase = "准备下载".to_string();
    })
    .await;

    let headers = crate::http::spec_headers(&spec);
    let probe = probe_url(&inner.client, &spec.url, &headers, cancel).await?;
    let mut total = probe.identity.total;
    let mut identity = probe.identity.clone();
    let mut range_supported = probe.range_supported;

    // Resume metadata.
    let mut meta: Option<PartMeta> = tokio::fs::read(&meta_path)
        .await
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|v| parse_meta(&v));
    if let Some(existing) = &meta {
        let same = existing.identity.can_resume(&identity)
            || (existing.identity.total == identity.total
                && identity.total > 0
                && existing.identity.etag.is_none()
                && identity.etag.is_none());
        if !same || existing.chunks.is_empty() {
            meta = None;
        }
    }
    if meta.is_none() && part_path.exists() && !range_supported {
        let _ = tokio::fs::remove_file(&part_path).await;
    }
    let resume_ok = meta.is_some() && range_supported;
    let mut chunks: Vec<ChunkState> = if resume_ok {
        meta.as_ref().unwrap().chunks.clone()
    } else {
        let _ = tokio::fs::remove_file(&part_path).await;
        let connections = if range_supported {
            task.connections.clamp(1, 64)
        } else {
            1
        };
        let count = if total > 0 {
            connections.min(total.max(1))
        } else {
            1
        };
        split_chunks(total, count)
    };
    if total <= 0 && probe.identity.total <= 0 {
        // Unknown length: single stream, length discovered while downloading.
        chunks = vec![ChunkState { start: 0, end: -1, done: 0 }];
    }
    range_supported = range_supported && total > 0;

    // Create/truncate the partial file.
    let file = tokio::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&part_path)
        .await
        .map_err(|e| AppError::new(format!("无法创建临时文件：{e}")))?;
    if !resume_ok {
        if total > 0 {
            file.set_len(total as u64)
                .await
                .map_err(|e| AppError::new(format!("无法预分配文件：{e}")))?;
        } else {
            file.set_len(0).await.ok();
        }
    }
    drop(file);

    let downloaded = Arc::new(AtomicI64::new(chunks.iter().map(|c| c.done).sum()));
    let limiter = Arc::new(RateLimiter::new(task.speed_limit));
    let identity_for_workers = identity.clone();
    let resume_flag = resume_ok;

    let mut worker_tasks = Vec::new();
    let chunk_count = chunks.len();
    for (index, chunk) in chunks.iter().enumerate() {
        let mut chunk = chunk.clone();
        if !resume_flag {
            chunk.done = 0;
        }
        let client = inner.client.clone();
        let url = spec.url.clone();
        let headers = headers.clone();
        let part_path = part_path.clone();
        let cancel = cancel.clone();
        let limiter = limiter.clone();
        let downloaded = downloaded.clone();
        let retries = task.retries.clamp(0, 64);
        let chunk_total = chunk.end - chunk.start;
        let identity = identity_for_workers.clone();
        let task_id_owned = task_id.to_string();
        let inner_clone = inner.clone();
        let total_for_chunk = total;
        let is_single_unknown = chunk.end < 0;
        let worker = tokio::spawn(async move {
            let mut attempt: i64 = 0;
            let mut current = chunk.clone();
            loop {
                if cancel.is_cancelled() {
                    return Err(AppError::cancelled());
                }
                let result = download_chunk(
                    &client,
                    &url,
                    &headers,
                    &part_path,
                    &mut current,
                    is_single_unknown,
                    total_for_chunk,
                    &identity,
                    &cancel,
                    &limiter,
                    &downloaded,
                )
                .await;
                match result {
                    Ok(()) => {
                        if is_single_unknown && current.end < 0 {
                            current.end = current.done;
                        }
                        let _ = task_id_owned;
                        let _ = &inner_clone;
                        return Ok(current);
                    }
                    Err(error) => {
                        if cancel.is_cancelled() || error.kind == ErrorKind::HttpCancelled {
                            return Err(error);
                        }
                        if !crate::http::retryable_download_error(&error) || attempt >= retries {
                            return Err(error);
                        }
                        let delay = crate::http::download_retry_delay(attempt, &error);
                        attempt += 1;
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = cancel.cancelled() => return Err(AppError::cancelled()),
                        }
                    }
                }
            }
        });
        worker_tasks.push((index, chunk_total, worker));
    }

    // Progress ticker + meta persistence loop.
    let progress_inner = inner.clone();
    let progress_id = task_id.to_string();
    let progress_cancel = cancel.clone();
    let progress_downloaded = downloaded.clone();
    let progress_chunks = Arc::new(StdMutex::new(chunks.clone()));
    let progress_chunks_clone = progress_chunks.clone();
    let progress_meta = meta_path.clone();
    let progress_identity = identity.clone();
    let ticker = tokio::spawn(async move {
        let mut last_downloaded: i64 = progress_downloaded.load(Ordering::Relaxed);
        let mut last_time = Instant::now();
        let mut last_meta = Instant::now();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                _ = progress_cancel.cancelled() => break,
            }
            let now = Instant::now();
            let current = progress_downloaded.load(Ordering::Relaxed);
            let elapsed = now.duration_since(last_time).as_secs_f64();
            let speed = if elapsed > 0.0 {
                ((current - last_downloaded) as f64 / elapsed) as i64
            } else {
                0
            };
            last_downloaded = current;
            last_time = now;
            {
                let mut state = progress_inner.tasks.write().await;
                if let Some(task) = state.map.get_mut(&progress_id) {
                    task.downloaded = current;
                    task.total = task.total.max(current);
                    task.speed = speed;
                }
            }
            if last_meta.elapsed() >= Duration::from_secs(2) {
                last_meta = Instant::now();
                let chunks_snapshot = progress_chunks_clone.lock().map(|g| g.clone()).unwrap_or_default();
                let meta_value = json!({
                    "identity": progress_identity.to_json(),
                    "chunks": chunks_snapshot.iter().map(|c| json!({
                        "start": c.start, "end": c.end, "done": c.done
                    })).collect::<Vec<_>>(),
                });
                if let Ok(text) = serde_json::to_vec(&meta_value) {
                    let _ = tokio::fs::write(&progress_meta, text).await;
                }
            }
        }
    });

    // Await workers, collecting their final chunk states.
    let mut first_error: Option<AppError> = None;
    let mut finished_chunks: Vec<ChunkState> = chunks.clone();
    for (index, _chunk_total, worker) in worker_tasks {
        match worker.await {
            Ok(Ok(state)) => {
                finished_chunks[index] = state;
            }
            Ok(Err(error)) => {
                if first_error.is_none() && !cancel.is_cancelled() {
                    first_error = Some(error);
                }
            }
            Err(join_error) => {
                if first_error.is_none() {
                    first_error = Some(AppError::new(format!("下载线程异常：{join_error}")));
                }
            }
        }
    }
    if cancel.is_cancelled() {
        ticker.abort();
        // Persist partial progress so a later resume can continue.
        let meta_value = json!({
            "identity": identity.to_json(),
            "chunks": finished_chunks.iter().map(|c| json!({
                "start": c.start, "end": c.end, "done": c.done
            })).collect::<Vec<_>>(),
        });
        if let Ok(text) = serde_json::to_vec(&meta_value) {
            let _ = tokio::fs::write(&meta_path, text).await;
        }
        let _ = pause.load(Ordering::SeqCst);
        return Err(AppError::cancelled());
    }
    ticker.abort();
    if let Some(error) = first_error {
        // Keep partial data + metadata for a retry.
        let meta_value = json!({
            "identity": identity.to_json(),
            "chunks": finished_chunks.iter().map(|c| json!({
                "start": c.start, "end": c.end, "done": c.done
            })).collect::<Vec<_>>(),
        });
        if let Ok(text) = serde_json::to_vec(&meta_value) {
            let _ = tokio::fs::write(&meta_path, text).await;
        }
        return Err(error);
    }

    let final_size = tokio::fs::metadata(&part_path)
        .await
        .map(|m| m.len() as i64)
        .unwrap_or(total);
    if total > 0 && final_size < total {
        return Err(AppError::new("下载文件长度不足，请重试"));
    }
    if total <= 0 {
        total = final_size;
    }

    // Checksum verification.
    if let (Some(ty), Some(value)) = (&spec.checksum_type, &spec.checksum_value) {
        let ty = ty.to_lowercase();
        if matches!(ty.as_str(), "md5" | "sha256") {
            let actual = hash_file(&part_path, &ty).await?;
            if !actual.eq_ignore_ascii_case(value.trim()) {
                let _ = tokio::fs::remove_file(&part_path).await;
                let _ = tokio::fs::remove_file(&meta_path).await;
                return Err(AppError::new("文件校验失败，点击重试将重新下载"));
            }
        }
    }

    // Move partial file into place.
    if final_path.exists() {
        let _ = tokio::fs::remove_file(&final_path).await;
    }
    tokio::fs::rename(&part_path, &final_path)
        .await
        .map_err(|e| AppError::new(format!("无法保存下载文件：{e}")))?;
    let _ = tokio::fs::remove_file(&meta_path).await;

    // Run the provider cleanup request (e.g. delete the temporary transfer folder).
    if let Some(cleanup) = &spec.cleanup {
        let method = reqwest::Method::from_bytes(cleanup.method.to_uppercase().as_bytes())
            .unwrap_or(reqwest::Method::POST);
        let mut request = inner.client.request(method, &cleanup.url);
        for (k, v) in &cleanup.headers {
            request = request.header(k, v);
        }
        if let Some(body) = &cleanup.body {
            request = request.body(body.clone());
        }
        let _ = request.send().await;
    }

    update_task(inner, task_id, |t| {
        t.total = total;
        t.downloaded = total;
        t.saved_path = Some(final_path.to_string_lossy().to_string());
        t.payload_ready = true;
    })
    .await;
    Ok(())
}

fn split_chunks(total: i64, count: i64) -> Vec<ChunkState> {
    let count = count.max(1);
    if total <= 0 {
        return vec![ChunkState { start: 0, end: -1, done: 0 }];
    }
    let base = total / count;
    let mut remainder = total % count;
    let mut start = 0i64;
    let mut chunks = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let mut size = base;
        if remainder > 0 {
            size += 1;
            remainder -= 1;
        }
        if size == 0 {
            break;
        }
        chunks.push(ChunkState { start, end: start + size, done: 0 });
        start += size;
    }
    chunks
}

fn parse_meta(value: &Value) -> Option<PartMeta> {
    let identity = value.get("identity")?;
    let total = identity.get("total")?.as_i64()?;
    let etag = identity.get("etag").and_then(|v| v.as_str()).map(str::to_string);
    let modified = identity.get("modified").and_then(|v| v.as_str()).map(str::to_string);
    let chunks = value
        .get("chunks")?
        .as_array()?
        .iter()
        .filter_map(|c| {
            Some(ChunkState {
                start: c.get("start")?.as_i64()?,
                end: c.get("end")?.as_i64()?,
                done: c.get("done")?.as_i64()?,
            })
        })
        .collect::<Vec<_>>();
    Some(PartMeta { identity: RemoteIdentity::new(total, etag, modified), chunks })
}

async fn probe_url(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<String, String>,
    cancel: &CancellationToken,
) -> AppResult<Probe> {
    let mut request = client
        .get(url)
        .header("Range", "bytes=0-0")
        .header("Accept-Encoding", "identity");
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("range") || k.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        request = request.header(k, v);
    }
    let response = tokio::select! {
        result = request.send() => result.map_err(wenxi_http::map_reqwest_error)?,
        _ = cancel.cancelled() => return Err(AppError::cancelled()),
    };
    let status = response.status().as_u16();
    let mut map = HashMap::new();
    for (name, value) in response.headers().iter() {
        if let Ok(text) = value.to_str() {
            map.insert(name.as_str().to_lowercase(), text.to_string());
        }
    }
    let host = response.url().host_str().map(str::to_string);
    let hls_path = {
        let path = response.url().path().to_lowercase();
        path.ends_with(".m3u8") || path.ends_with(".mpd")
    };
    Probe::from_response(status, &map, hls_path, 1, host)
}

#[allow(clippy::too_many_arguments)]
async fn download_chunk(
    client: &reqwest::Client,
    url: &str,
    headers: &HashMap<String, String>,
    part_path: &Path,
    chunk: &mut ChunkState,
    is_single_unknown: bool,
    total: i64,
    identity: &RemoteIdentity,
    cancel: &CancellationToken,
    limiter: &RateLimiter,
    downloaded: &AtomicI64,
) -> AppResult<()> {
    let known_end = chunk.end > 0;
    let mut request = client.get(url).header("Accept-Encoding", "identity");
    if known_end {
        let start = chunk.start + chunk.done;
        let end = chunk.end - 1;
        if start > end {
            return Ok(());
        }
        request = request.header("Range", format!("bytes={start}-{end}"));
        if let Some(if_range) = identity.if_range() {
            request = request.header("If-Range", if_range);
        }
    } else if chunk.done > 0 {
        request = request.header("Range", format!("bytes={}-", chunk.done));
    }
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("range") || k.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        request = request.header(k, v);
    }
    let response = tokio::select! {
        result = request.send() => result.map_err(wenxi_http::map_reqwest_error)?,
        _ = cancel.cancelled() => return Err(AppError::cancelled()),
    };
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        return Err(download_http_exception(status, retry_after));
    }
    if known_end && status == 200 {
        // The server ignored the Range header. Only accept this when we have
        // not downloaded anything for this chunk and the chunk covers the file.
        if chunk.done > 0 || chunk.start != 0 || chunk.end != total {
            return Err(AppError::new("服务器不支持断点续传，请重新开始下载"));
        }
    }
    if known_end && status == 206 {
        let range = response
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let expected_start = chunk.start + chunk.done;
        let valid = range
            .strip_prefix("bytes ")
            .and_then(|rest| rest.split('-').next())
            .and_then(|v| v.parse::<i64>().ok())
            .map(|start| start == expected_start)
            .unwrap_or(false);
        if !valid {
            return Err(AppError::new("服务器返回的文件范围无效"));
        }
    }

    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .open(part_path)
        .await
        .map_err(|e| AppError::new(format!("无法写入临时文件：{e}")))?;
    if known_end || chunk.done > 0 {
        let position = if known_end {
            chunk.start + chunk.done
        } else {
            chunk.done
        };
        file.seek(std::io::SeekFrom::Start(position as u64))
            .await
            .map_err(|e| AppError::new(format!("无法定位临时文件：{e}")))?;
    }
    let mut stream = response.bytes_stream();
    while let Some(item) = stream.next().await {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let bytes = match item {
            Ok(bytes) => bytes,
            Err(error) => {
                let mapped = wenxi_http::map_reqwest_error(error);
                return Err(AppError::new("下载连接中断或超时，请检查网络后重试")
                    .kind(mapped.kind)
                    .retryable(true));
            }
        };
        let mut slice: &[u8] = &bytes;
        if known_end {
            let remaining = chunk.end - (chunk.start + chunk.done);
            if remaining <= 0 {
                break;
            }
            if slice.len() as i64 > remaining {
                slice = &slice[..remaining as usize];
            }
        }
        if slice.is_empty() {
            break;
        }
        file.write_all(slice)
            .await
            .map_err(|e| AppError::new(format!("写入下载文件失败：{e}")))?;
        let n = slice.len() as i64;
        chunk.done += n;
        downloaded.fetch_add(n, Ordering::Relaxed);
        limiter.consume(n).await;
        if is_single_unknown {
            // Unknown length: keep writing until EOF.
        }
    }
    file.flush().await.ok();
    if known_end && chunk.done < chunk.end - chunk.start {
        return Err(AppError::new("下载连接中断或超时，请检查网络后重试")
            .kind(ErrorKind::HttpConnection)
            .retryable(true));
    }
    Ok(())
}

async fn download_torrent(
    inner: &Arc<ManagerInner>,
    task_id: &str,
    spec: &DownloadSpec,
    cancel: &CancellationToken,
) -> AppResult<()> {
    let output_dir = inner.output_dir.read().await.clone();
    let existing = inner.bt.lock().ok().and_then(|g| g.clone());
    let bt = match existing {
        Some(bt) => bt,
        None => {
            let session = Arc::new(BtSession::new(output_dir.clone()).await?);
            if let Ok(mut guard) = inner.bt.lock() {
                *guard = Some(session.clone());
            }
            session
        }
    };
    update_task(inner, task_id, |t| t.phase = "读取种子信息".to_string()).await;
    let handle = if let Some(torrent) = &spec.torrent {
        bt.add_from_spec(torrent).await?
    } else {
        bt.add_url(&spec.url).await?
    };
    update_task(inner, task_id, |t| t.phase = "下载 BT 任务".to_string()).await;
    let mut last_progress = 0i64;
    let mut last_time = Instant::now();
    let mut last_stats = BtSession::stats(&handle);
    loop {
        let stats = BtSession::stats(&handle);
        let now = Instant::now();
        let elapsed = now.duration_since(last_time).as_secs_f64();
        let speed = if elapsed > 0.0 {
            ((stats.progress_bytes - last_progress) as f64 / elapsed) as i64
        } else {
            0
        };
        last_progress = stats.progress_bytes;
        last_time = now;
        last_stats = stats.clone();
        update_task(inner, task_id, |t| {
            t.total = stats.total_bytes;
            t.downloaded = stats.progress_bytes;
            t.speed = speed.max(0);
            t.phase = if stats.finished { "校验完成".to_string() } else { "下载 BT 任务".to_string() };
        })
        .await;
        if stats.finished {
            break;
        }
        if let Some(error) = &stats.error {
            let _ = bt.pause(&handle).await;
            return Err(AppError::new(error.clone()));
        }
        if cancel.is_cancelled() {
            let _ = bt.pause(&handle).await;
            return Err(AppError::cancelled());
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            _ = cancel.cancelled() => {
                let _ = bt.pause(&handle).await;
                return Err(AppError::cancelled());
            }
        }
    }
    let name = handle
        .name()
        .unwrap_or_else(|| spec.file_name.clone());
    let saved = output_dir.join(&name);
    let total = last_stats.total_bytes.max(1);
    update_task(inner, task_id, |t| {
        t.total = total;
        t.downloaded = total;
        t.speed = 0;
        t.saved_path = Some(saved.to_string_lossy().to_string());
        t.payload_ready = true;
        t.phase.clear();
    })
    .await;
    Ok(())
}

async fn download_hls(
    inner: &Arc<ManagerInner>,
    task_id: &str,
    spec: &DownloadSpec,
    output_dir: &Path,
    cancel: &CancellationToken,
) -> AppResult<()> {
    let headers = crate::http::spec_headers(spec);
    update_task(inner, task_id, |t| t.phase = "读取播放列表".to_string()).await;
    let (text, base_url) = crate::http::text_download(&inner.client, &spec.url, &headers).await?;
    let media_text = if text.contains("#EXT-X-STREAM-INF") {
        let chosen = HlsPlaylist::choose(&base_url, &text)?;
        let (media, _) = crate::http::text_download(&inner.client, &chosen, &headers).await?;
        (media, chosen)
    } else {
        (text, base_url)
    };
    let (media_text, media_base) = media_text;
    let media = HlsPlaylist::media(&media_base, &media_text)?;
    let final_path = final_path_for(output_dir, spec);
    if let Some(parent) = final_path.parent() {
        tokio::fs::create_dir_all(parent).await.ok();
    }
    let part_path = final_path.with_extension(format!(
        "{}.part",
        final_path
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default()
    ));
    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(|e| AppError::new(format!("无法创建临时文件：{e}")))?;
    let total_segments = media.urls.len() as i64;
    update_task(inner, task_id, |t| {
        t.total = total_segments;
        t.downloaded = 0;
        t.phase = "下载 HLS 分片".to_string();
    })
    .await;
    for (index, url) in media.urls.iter().enumerate() {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let mut request = inner.client.get(url).header("Accept-Encoding", "identity");
        for (k, v) in &headers {
            request = request.header(k, v);
        }
        let response = tokio::select! {
            result = request.send() => result.map_err(wenxi_http::map_reqwest_error)?,
            _ = cancel.cancelled() => return Err(AppError::cancelled()),
        };
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(download_http_exception(status, ""));
        }
        let mut stream = response.bytes_stream();
        while let Some(item) = stream.next().await {
            let bytes = item.map_err(wenxi_http::map_reqwest_error)?;
            file.write_all(&bytes)
                .await
                .map_err(|e| AppError::new(format!("写入下载文件失败：{e}")))?;
        }
        update_task(inner, task_id, |t| {
            t.downloaded = index as i64 + 1;
            t.speed = 0;
        })
        .await;
    }
    file.flush().await.ok();
    drop(file);
    if final_path.exists() {
        let _ = tokio::fs::remove_file(&final_path).await;
    }
    tokio::fs::rename(&part_path, &final_path)
        .await
        .map_err(|e| AppError::new(format!("无法保存下载文件：{e}")))?;
    let size = tokio::fs::metadata(&final_path).await.map(|m| m.len() as i64).unwrap_or(0);
    update_task(inner, task_id, |t| {
        t.total = size;
        t.downloaded = size;
        t.saved_path = Some(final_path.to_string_lossy().to_string());
        t.payload_ready = true;
    })
    .await;
    Ok(())
}

async fn hash_file(path: &Path, algorithm: &str) -> AppResult<String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| AppError::new(format!("无法读取下载文件：{e}")))?;
    let mut buffer = vec![0u8; 64 * 1024];
    if algorithm == "md5" {
        let mut hasher = md5::Md5::new();
        loop {
            let n = file.read(&mut buffer).await.map_err(|e| AppError::new(e.to_string()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    } else {
        let mut hasher = Sha256::new();
        loop {
            let n = file.read(&mut buffer).await.map_err(|e| AppError::new(e.to_string()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    }
}

/// Expose ETA text for a task (port of `download_eta.dart`).
pub fn task_eta(task: &DownloadTask) -> Option<String> {
    download_eta(task)
}

/// Return true when a task can be streamed online (video/audio over HTTP).
pub fn can_play_online(task: &DownloadTask) -> bool {
    !task.spec.is_torrent()
        && task.status != DownloadStatus::Cancelled
        && matches!(file_kind(&task.spec.file_name, false), wenxi_core::file_types::FileKind::Video | wenxi_core::file_types::FileKind::Audio)
        && url::Url::parse(&task.spec.url)
            .map(|u| matches!(u.scheme(), "http" | "https"))
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_chunks_evenly() {
        let chunks = split_chunks(100, 4);
        assert_eq!(chunks.len(), 4);
        assert_eq!(chunks[0].start, 0);
        assert_eq!(chunks[3].end, 100);
    }

    #[test]
    fn sanitizes_file_names() {
        assert_eq!(sanitize_file_name("a/b"), "a_b");
        assert_eq!(sanitize_file_name(".."), "download");
    }

    #[tokio::test]
    async fn rate_limiter_no_limit_returns() {
        let limiter = RateLimiter::new(0);
        limiter.consume(1024).await;
    }
}
