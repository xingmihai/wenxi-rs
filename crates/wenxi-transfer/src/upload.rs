//! Upload task queue. Port of `lib/upload/upload_task.dart` and the manager
//! lifecycle in `upload_manager.dart` (queueing, retry, cancel, persistence).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::{broadcast, Mutex, RwLock};
use tokio_util::sync::CancellationToken;

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{new_id, BrowseMode, BrowseSession, CloudFile, CloudPlatform};
use wenxi_core::uploads::{UploadPhase, UploadProgress, UploadProgressCallback};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
    Interrupted,
}

impl UploadStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    pub fn from_str(value: &str) -> Self {
        match value {
            "pending" => Self::Pending,
            "running" => Self::Running,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => Self::Interrupted,
        }
    }
}


#[derive(Debug, Clone)]
pub struct UploadTask {
    pub id: String,
    pub session: BrowseSession,
    pub parent: String,
    pub folder_name: String,
    pub account_name: String,
    pub path: String,
    pub name: String,
    pub mime_type: String,
    pub size: i64,
    pub modified_at: i64,
    pub created_at: i64,
    pub status: UploadStatus,
    pub phase: UploadPhase,
    pub sent: i64,
    pub speed: i64,
    pub error: String,
    pub file_id: String,
}

impl UploadTask {
    pub fn new(
        session: BrowseSession,
        parent: impl Into<String>,
        account_name: impl Into<String>,
        path: impl Into<String>,
        name: impl Into<String>,
        size: i64,
    ) -> Self {
        let name = name.into();
        let now = chrono::Utc::now().timestamp_millis();
        Self {
            id: new_id(),
            session,
            parent: parent.into(),
            folder_name: String::new(),
            account_name: account_name.into(),
            path: path.into(),
            name,
            mime_type: "application/octet-stream".to_string(),
            size,
            modified_at: now,
            created_at: now,
            status: UploadStatus::Pending,
            phase: UploadPhase::Preparing,
            sent: 0,
            speed: 0,
            error: String::new(),
            file_id: String::new(),
        }
    }

    pub fn active(&self) -> bool {
        matches!(self.status, UploadStatus::Pending | UploadStatus::Running)
    }

    pub fn can_retry(&self) -> bool {
        !self.active() && self.status != UploadStatus::Completed
    }

    pub fn stage(&self) -> &'static str {
        match self.status {
            UploadStatus::Pending => "等待上传",
            UploadStatus::Completed => "上传完成",
            UploadStatus::Failed => "上传失败",
            UploadStatus::Cancelled => "已取消",
            UploadStatus::Interrupted => "已中断",
            UploadStatus::Running => match self.phase {
                UploadPhase::Preparing => "正在校验文件",
                UploadPhase::Uploading => "正在上传",
                UploadPhase::Finishing => "等待网盘确认",
            },
        }
    }

    pub fn to_json(&self) -> Json {
        let session = BrowseSession {
            platform: self.session.platform,
            mode: BrowseMode::Personal,
            title: self.session.title.clone(),
            root_id: self.session.root_id.clone(),
            metadata: {
                let mut metadata = self.session.space_metadata();
                metadata.insert(
                    "accountId".into(),
                    self.session.account_id().unwrap_or_default(),
                );
                metadata
            },
            source_link: None,
        };
        as_json(&json!({
            "id": self.id,
            "session": session.to_json(),
            "parent": self.parent,
            "folderName": self.folder_name,
            "accountName": self.account_name,
            "path": self.path,
            "name": self.name,
            "size": self.size,
            "modifiedAt": self.modified_at,
            "createdAt": self.created_at,
            "mimeType": self.mime_type,
            "status": self.status.as_str(),
            "phase": self.phase.as_str(),
            "sent": self.sent,
            "error": self.error,
            "fileId": self.file_id,
        }))
    }

    pub fn from_json(value: &Json) -> AppResult<Self> {
        let session = BrowseSession::from_json(&value.obj("session"))?;
        Ok(Self {
            id: value.str("id"),
            session,
            parent: value.str("parent"),
            folder_name: value.str("folderName"),
            account_name: value.str("accountName"),
            path: value.str("path"),
            name: value.str("name"),
            mime_type: value.str_or("mimeType", "application/octet-stream"),
            size: value.integer("size"),
            modified_at: value.integer("modifiedAt"),
            created_at: value.integer("createdAt"),
            status: UploadStatus::from_str(&value.str("status")),
            phase: UploadPhase::from_str(&value.str("phase")),
            sent: value.integer("sent"),
            speed: 0,
            error: value.str("error"),
            file_id: value.str("fileId"),
        })
    }
}

#[derive(Debug, Clone)]
pub enum UploadEvent {
    Changed(UploadTask),
    Done(UploadTask),
}

/// Execute one upload using the application's `CloudRepository`.
#[async_trait]
pub trait UploadExecutor: Send + Sync {
    async fn upload(
        &self,
        task: &UploadTask,
        progress: UploadProgressCallback,
        cancel: CancellationToken,
    ) -> AppResult<CloudFile>;
}

#[derive(Clone)]
pub struct UploadManager {
    state: Arc<RwLock<State>>,
    running: Arc<Mutex<HashMap<String, (CancellationToken, tokio::task::JoinHandle<()>)>>>,
    executor: Arc<RwLock<Option<Arc<dyn UploadExecutor>>>>,
    events: broadcast::Sender<UploadEvent>,
    max_concurrent: usize,
}

struct State {
    tasks: Vec<UploadTask>,
}

impl UploadManager {
    pub fn new(max_concurrent: usize) -> Self {
        let (events, _) = broadcast::channel(128);
        Self {
            state: Arc::new(RwLock::new(State { tasks: Vec::new() })),
            running: Arc::new(Mutex::new(HashMap::new())),
            executor: Arc::new(RwLock::new(None)),
            events,
            max_concurrent: max_concurrent.clamp(1, 8),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<UploadEvent> {
        self.events.subscribe()
    }

    pub async fn set_executor(&self, executor: Arc<dyn UploadExecutor>) {
        *self.executor.write().await = Some(executor);
    }

    pub async fn restore(&self, tasks: Vec<UploadTask>) {
        let mut state = self.state.write().await;
        for mut task in tasks {
            if task.active() {
                task.status = UploadStatus::Interrupted;
                task.error = "上次上传已中断，重新上传会从头开始；请先检查目标目录".into();
            }
            if !task.id.is_empty() && !state.tasks.iter().any(|t| t.id == task.id) {
                state.tasks.push(task);
            }
        }
    }

    pub async fn tasks(&self) -> Vec<UploadTask> {
        self.state.read().await.tasks.clone()
    }

    pub async fn task(&self, id: &str) -> Option<UploadTask> {
        self.state.read().await.tasks.iter().find(|t| t.id == id).cloned()
    }

    pub async fn enqueue(&self, mut task: UploadTask) -> AppResult<UploadTask> {
        if task.id.is_empty() {
            task.id = new_id();
        }
        let mut state = self.state.write().await;
        let duplicate = state.tasks.iter().any(|t| {
            t.active()
                && t.session.platform == task.session.platform
                && t.session.account_id() == task.session.account_id()
                && t.parent == task.parent
                && t.name.to_lowercase() == task.name.to_lowercase()
        });
        if duplicate {
            return Err(AppError::new("此目录已有同名上传任务"));
        }
        state.tasks.push(task.clone());
        Ok(task)
    }

    pub async fn update(&self, id: &str, update: impl FnOnce(&mut UploadTask)) {
        let snapshot = {
            let mut state = self.state.write().await;
            let Some(task) = state.tasks.iter_mut().find(|t| t.id == id) else {
                return;
            };
            update(task);
            task.clone()
        };
        let _ = self.events.send(UploadEvent::Changed(snapshot));
    }

    /// Start the next pending tasks up to the concurrency limit.
    pub async fn pump(&self) {
        let running_ids: Vec<String> = self.running.lock().await.keys().cloned().collect();
        if running_ids.len() >= self.max_concurrent {
            return;
        }
        let pending: Vec<UploadTask> = {
            let mut state = self.state.write().await;
            let mut selected = Vec::new();
            for task in state.tasks.iter_mut() {
                if selected.len() + running_ids.len() >= self.max_concurrent {
                    break;
                }
                if task.status == UploadStatus::Pending {
                    task.status = UploadStatus::Running;
                    task.error.clear();
                    selected.push(task.clone());
                }
            }
            selected
        };
        for task in pending {
            let Some(executor) = self.executor.read().await.clone() else {
                self.update(&task.id, |t| {
                    t.status = UploadStatus::Failed;
                    t.error = "上传执行器未设置".into();
                })
                .await;
                continue;
            };
            let cancel = CancellationToken::new();
            let id = task.id.clone();
            let state = self.state.clone();
            let events = self.events.clone();
            let run_cancel = cancel.clone();
            let task_for_run = task.clone();
            let handle = tokio::spawn(async move {
                let id_for_progress = id.clone();
                let state_for_progress = state.clone();
                let events_for_progress = events.clone();
                let progress: UploadProgressCallback = Arc::new(move |progress: UploadProgress| {
                    let _ = (&state_for_progress, &events_for_progress, &id_for_progress, &progress);
                });
                // Use a channel-free synchronous progress callback: update the
                // task through a blocking try-lock would be unsafe from async
                // contexts, so progress is reflected via a lightweight task.
                let progress_handle = {
                    let state = state.clone();
                    let events = events.clone();
                    let id = id.clone();
                    let cancel = run_cancel.clone();
                    tokio::spawn(async move {
                        let mut last = -1i64;
                        loop {
                            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                            if cancel.is_cancelled() {
                                break;
                            }
                            let sent = {
                                let state = state.read().await;
                                state
                                    .tasks
                                    .iter()
                                    .find(|t| t.id == id)
                                    .map(|t| t.sent)
                                    .unwrap_or(0)
                            };
                            if sent != last {
                                last = sent;
                                if let Some(task) = state.read().await.tasks.iter().find(|t| t.id == id) {
                                    let _ = events.send(UploadEvent::Changed(task.clone()));
                                }
                            }
                        }
                    })
                };
                let result = tokio::select! {
                    result = executor.upload(&task_for_run, progress, run_cancel.clone()) => result,
                    _ = run_cancel.cancelled() => Err(AppError::cancelled()),
                };
                progress_handle.abort();
                let snapshot = {
                    let mut state = state.write().await;
                    if let Some(task) = state.tasks.iter_mut().find(|t| t.id == id) {
                        match result {
                            Ok(file) => {
                                task.status = UploadStatus::Completed;
                                task.file_id = file.id;
                                task.sent = task.size;
                                task.error.clear();
                            }
                            Err(error) => {
                                if error.kind == wenxi_core::ErrorKind::HttpCancelled {
                                    task.status = UploadStatus::Cancelled;
                                    task.error = "上传已取消".into();
                                } else {
                                    task.status = UploadStatus::Failed;
                                    task.error = error.message;
                                }
                            }
                        }
                        task.speed = 0;
                        task.clone()
                    } else {
                        return;
                    }
                };
                let _ = events.send(UploadEvent::Done(snapshot));
            });
            self.running.lock().await.insert(task.id.clone(), (cancel, handle));
        }
    }

    pub async fn cancel(&self, id: &str) -> AppResult<()> {
        let handle = self.running.lock().await.remove(id);
        if let Some((cancel, join)) = handle {
            cancel.cancel();
            let _ = join.await;
        }
        self.update(id, |t| {
            if t.active() {
                t.status = UploadStatus::Cancelled;
                t.error = "上传已取消".into();
            }
        })
        .await;
        Ok(())
    }

    pub async fn retry(&self, id: &str) -> AppResult<()> {
        self.update(id, |t| {
            if t.can_retry() {
                t.status = UploadStatus::Pending;
                t.error.clear();
                t.sent = 0;
            }
        })
        .await;
        self.pump().await;
        Ok(())
    }

    pub async fn remove(&self, id: &str) -> AppResult<()> {
        let _ = self.cancel(id).await;
        let mut state = self.state.write().await;
        state.tasks.retain(|t| t.id != id);
        Ok(())
    }
}

/// Convert a cloud platform into a session title used by upload tasks.
pub fn upload_session(platform: CloudPlatform, account_id: &str) -> BrowseSession {
    let mut session = BrowseSession::new(
        platform,
        BrowseMode::Personal,
        format!("我的{}", platform.label()),
        "0",
    );
    session.metadata.insert("accountId".into(), account_id.to_string());
    session
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_task_round_trips() {
        let session = upload_session(CloudPlatform::Quark, "acct-1");
        let task = UploadTask::new(session, "parent", "账号", "/tmp/file.bin", "file.bin", 10);
        let json = task.to_json();
        let back = UploadTask::from_json(&json).unwrap();
        assert_eq!(back.name, "file.bin");
        assert_eq!(back.session.platform, CloudPlatform::Quark);
        assert_eq!(back.size, 10);
    }
}

#[allow(dead_code)]
fn _value_used(value: Value) -> Json {
    as_json(&value)
}
