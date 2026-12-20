//! Port of `lib/core/operation_progress.dart`.
//!
//! The Flutter implementation uses `ValueNotifier` and `Zone` values to bind
//! progress to the operation that started it. Rust has no zones, so the same
//! ambient binding is implemented with `tokio::task_local!` and a watch channel
//! stands in for `ValueNotifier`.

use std::sync::{Arc, Mutex};

use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationStage {
    VerifyShare,
    ReadFiles,
    CreateTemporary,
    Transfer,
    WaitTransfer,
    DownloadLink,
    PlaybackLink,
    ParserQueue,
    ServerParse,
    DeleteDownloads,
    DeleteCrossTransfers,
    StopCrossTransfers,
    WaitDownloadOperation,
    StopDownloads,
    DeleteFiles,
    CopyFiles,
    MoveFiles,
    RemoveDownloadRecords,
    Cleanup,
}

impl OperationStage {
    pub fn label(self) -> &'static str {
        match self {
            Self::VerifyShare => "验证分享链接",
            Self::ReadFiles => "读取文件列表",
            Self::CreateTemporary => "创建临时转存目录",
            Self::Transfer => "转存文件",
            Self::WaitTransfer => "等待转存完成",
            Self::DownloadLink => "获取下载链接",
            Self::PlaybackLink => "获取播放链接",
            Self::ParserQueue => "等待解析",
            Self::ServerParse => "解析文件",
            Self::DeleteDownloads => "删除下载任务",
            Self::DeleteCrossTransfers => "清理跨盘传输",
            Self::StopCrossTransfers => "等待跨盘传输停止",
            Self::WaitDownloadOperation => "等待任务操作完成",
            Self::StopDownloads => "停止下载",
            Self::DeleteFiles => "删除本地文件",
            Self::CopyFiles => "复制已下载文件",
            Self::MoveFiles => "移动已下载文件",
            Self::RemoveDownloadRecords => "移除下载记录",
            Self::Cleanup => "删除临时转存",
        }
    }

    pub fn running_label(self) -> String {
        format!("正在{}…", self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationStepStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
}

/// Processed items can still be awaiting a grouped record save. Only confirmed
/// outcomes belong in succeeded, failed, and skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationItems {
    pub processed: i64,
    pub total: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub skipped: i64,
    pub activity: Option<OperationStage>,
}

impl OperationItems {
    pub fn new(processed: i64, total: i64) -> Self {
        Self {
            processed,
            total,
            succeeded: 0,
            failed: 0,
            skipped: 0,
            activity: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationStep {
    pub id: i64,
    pub stage: OperationStage,
    pub status: OperationStepStatus,
    pub items_read: Option<i64>,
    pub items: Option<OperationItems>,
    pub queue_position: Option<i64>,
    pub waiting_for_retry: bool,
    pub copied_bytes: Option<i64>,
    pub total_bytes: Option<i64>,
}

impl OperationStep {
    fn new(id: i64, stage: OperationStage, status: OperationStepStatus) -> Self {
        Self {
            id,
            stage,
            status,
            items_read: None,
            items: None,
            queue_position: None,
            waiting_for_retry: false,
            copied_bytes: None,
            total_bytes: None,
        }
    }
}

struct ProgressState {
    steps: Vec<OperationStep>,
    generation: i64,
    next_id: i64,
    closed: bool,
}

struct Inner {
    state: Mutex<ProgressState>,
    notify: watch::Sender<Vec<OperationStep>>,
}

/// Progress belongs to the operation that started it, including across account
/// scopes. Only fixed stages and counts are exposed; links and credentials stay out.
#[derive(Clone)]
pub struct OperationProgress {
    inner: Arc<Inner>,
}

#[derive(Clone)]
struct ProgressBinding {
    progress: OperationProgress,
    generation: i64,
}

impl ProgressBinding {
    fn same_progress(&self, other: &OperationProgress) -> bool {
        Arc::ptr_eq(&self.progress.inner, &other.inner)
    }
}

#[derive(Clone, Default)]
struct ProgressContext {
    bindings: Vec<ProgressBinding>,
    stage: Option<OperationStage>,
    active: Vec<(ProgressBinding, i64)>,
}

tokio::task_local! {
    static CONTEXT: ProgressContext;
}

fn current_context() -> ProgressContext {
    CONTEXT.try_with(|context| context.clone()).unwrap_or_default()
}

impl OperationProgress {
    pub fn new() -> Self {
        let (notify, _) = watch::channel(Vec::new());
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(ProgressState {
                    steps: Vec::new(),
                    generation: 0,
                    next_id: 0,
                    closed: false,
                }),
                notify,
            }),
        }
    }

    pub fn value(&self) -> Vec<OperationStep> {
        self.inner.state.lock().unwrap().steps.clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Vec<OperationStep>> {
        self.inner.notify.subscribe()
    }

    pub fn current_stage() -> Option<OperationStage> {
        current_context().stage
    }

    pub async fn run<F, Fut, T>(&self, action: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let generation = {
            let mut state = self.inner.state.lock().unwrap();
            state.closed = false;
            state.generation += 1;
            state.generation
        };
        self.publish(Vec::new());
        let context = current_context();
        let mut bindings: Vec<ProgressBinding> = context
            .bindings
            .into_iter()
            .filter(|binding| !binding.same_progress(self))
            .collect();
        bindings.push(ProgressBinding {
            progress: self.clone(),
            generation,
        });
        let next = ProgressContext {
            bindings,
            stage: context.stage,
            active: context.active,
        };
        CONTEXT.scope(next, action()).await
    }

    /// Background cleanup keeps its own progress without extending the dialog
    /// for the operation that queued it.
    pub async fn detached<F, Fut, T>(action: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        CONTEXT.scope(ProgressContext::default(), action()).await
    }

    pub async fn step<T, E, F, Fut>(
        stage: OperationStage,
        action: F,
        status_for_result: Option<&dyn Fn(&T) -> OperationStepStatus>,
    ) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, E>>,
    {
        let context = current_context();
        let bindings = context.bindings;
        let started: Vec<(ProgressBinding, i64)> = bindings
            .iter()
            .map(|binding| {
                (
                    binding.clone(),
                    binding.progress.start(binding.generation, stage),
                )
            })
            .collect();
        let next = ProgressContext {
            bindings,
            stage: Some(stage),
            active: started.clone(),
        };
        let result = CONTEXT.scope(next, action()).await;
        match &result {
            Ok(value) => {
                let status = status_for_result
                    .map(|callback| callback(value))
                    .unwrap_or(OperationStepStatus::Completed);
                for (binding, id) in &started {
                    binding.progress.finish(binding.generation, *id, status);
                }
            }
            Err(_) => {
                for (binding, id) in &started {
                    binding
                        .progress
                        .finish(binding.generation, *id, OperationStepStatus::Failed);
                }
            }
        }
        result
    }

    pub fn report_files(count: i64, waiting_for_retry: bool) {
        let context = current_context();
        if count < 0 || context.stage != Some(OperationStage::ReadFiles) {
            return;
        }
        for (binding, id) in &context.active {
            binding
                .progress
                .files(binding.generation, *id, count, waiting_for_retry);
        }
    }

    pub fn report_items(items: OperationItems) {
        if items.total < 0
            || items.processed < 0
            || items.processed > items.total
            || items.succeeded < 0
            || items.failed < 0
            || items.skipped < 0
            || items.succeeded + items.failed + items.skipped > items.processed
        {
            return;
        }
        let context = current_context();
        for (binding, id) in &context.active {
            binding.progress.items(binding.generation, *id, items);
        }
    }

    pub fn report_bytes(copied: i64, total: i64) {
        let context = current_context();
        for (binding, id) in &context.active {
            binding
                .progress
                .report_step_bytes(binding.generation, *id, copied, total);
        }
    }

    pub fn report_server_stage(stage: OperationStage, queue_position: Option<i64>) {
        let context = current_context();
        for (binding, id) in &context.active {
            binding
                .progress
                .server_stage(binding.generation, *id, stage, queue_position);
        }
    }

    fn publish(&self, steps: Vec<OperationStep>) {
        let should_publish = {
            let state = self.inner.state.lock().unwrap();
            !(steps.is_empty() && state.steps.is_empty())
        };
        if !should_publish {
            return;
        }
        {
            let mut state = self.inner.state.lock().unwrap();
            state.steps = steps.clone();
        }
        let _ = self.inner.notify.send_replace(steps);
    }

    fn start(&self, generation: i64, stage: OperationStage) -> i64 {
        let (id, entries) = {
            let mut state = self.inner.state.lock().unwrap();
            state.next_id += 1;
            let id = state.next_id;
            if state.closed || generation != state.generation {
                return id;
            }
            let mut entries = state.steps.clone();
            entries.push(OperationStep::new(
                id,
                stage,
                OperationStepStatus::Running,
            ));
            // Keep long batch downloads bounded while preserving active steps.
            while entries.len() > 12 {
                match entries
                    .iter()
                    .position(|step| step.status != OperationStepStatus::Running)
                {
                    Some(index) => {
                        entries.remove(index);
                    }
                    None => break,
                }
            }
            (id, entries)
        };
        self.publish(entries);
        id
    }

    fn finish(&self, generation: i64, id: i64, status: OperationStepStatus) {
        let steps = {
            let state = self.inner.state.lock().unwrap();
            if state.closed || generation != state.generation {
                return;
            }
            state
                .steps
                .iter()
                .map(|step| {
                    if step.id == id {
                        OperationStep {
                            id,
                            stage: step.stage,
                            status,
                            items_read: step.items_read,
                            items: step.items,
                            queue_position: step.queue_position,
                            waiting_for_retry: false,
                            copied_bytes: step.copied_bytes,
                            total_bytes: step.total_bytes,
                        }
                    } else {
                        *step
                    }
                })
                .collect::<Vec<_>>()
        };
        self.publish(steps);
    }

    fn server_stage(
        &self,
        generation: i64,
        id: i64,
        stage: OperationStage,
        position: Option<i64>,
    ) {
        let steps = {
            let state = self.inner.state.lock().unwrap();
            if state.closed || generation != state.generation {
                return;
            }
            let Some(index) = state
                .steps
                .iter()
                .position(|step| step.id == id && step.status == OperationStepStatus::Running)
            else {
                return;
            };
            if state.steps[index].stage == stage && state.steps[index].queue_position == position {
                return;
            }
            let mut entries = state.steps.clone();
            entries[index] = OperationStep {
                id,
                stage,
                status: OperationStepStatus::Running,
                items_read: None,
                items: state.steps[index].items,
                queue_position: if stage == OperationStage::ParserQueue {
                    position
                } else {
                    None
                },
                waiting_for_retry: false,
                copied_bytes: None,
                total_bytes: None,
            };
            entries
        };
        self.publish(steps);
    }

    fn files(&self, generation: i64, id: i64, count: i64, waiting_for_retry: bool) {
        let steps = {
            let state = self.inner.state.lock().unwrap();
            if state.closed || generation != state.generation {
                return;
            }
            let Some(index) = state.steps.iter().position(|step| {
                step.id == id
                    && step.stage == OperationStage::ReadFiles
                    && step.status == OperationStepStatus::Running
            }) else {
                return;
            };
            let step = state.steps[index];
            if step.items_read == Some(count) && step.waiting_for_retry == waiting_for_retry {
                return;
            }
            let mut entries = state.steps.clone();
            entries[index] = OperationStep {
                id,
                stage: step.stage,
                status: step.status,
                items_read: Some(count),
                items: step.items,
                queue_position: None,
                waiting_for_retry,
                copied_bytes: None,
                total_bytes: None,
            };
            entries
        };
        self.publish(steps);
    }

    fn items(&self, generation: i64, id: i64, items: OperationItems) {
        let steps = {
            let state = self.inner.state.lock().unwrap();
            if state.closed || generation != state.generation {
                return;
            }
            let Some(index) = state
                .steps
                .iter()
                .position(|step| step.id == id && step.status == OperationStepStatus::Running)
            else {
                return;
            };
            let step = state.steps[index];
            if step.items == Some(items) {
                return;
            }
            let mut entries = state.steps.clone();
            entries[index] = OperationStep {
                id,
                stage: step.stage,
                status: step.status,
                items_read: step.items_read,
                items: Some(items),
                queue_position: step.queue_position,
                waiting_for_retry: step.waiting_for_retry,
                copied_bytes: step.copied_bytes,
                total_bytes: step.total_bytes,
            };
            entries
        };
        self.publish(steps);
    }

    fn report_step_bytes(&self, generation: i64, id: i64, copied: i64, total: i64) {
        let steps = {
            let state = self.inner.state.lock().unwrap();
            if state.closed || generation != state.generation {
                return;
            }
            let Some(index) = state
                .steps
                .iter()
                .position(|step| step.id == id && step.status == OperationStepStatus::Running)
            else {
                return;
            };
            let step = state.steps[index];
            let mut entries = state.steps.clone();
            entries[index] = OperationStep {
                id,
                stage: step.stage,
                status: step.status,
                items_read: None,
                items: step.items,
                queue_position: None,
                waiting_for_retry: false,
                copied_bytes: Some(copied),
                total_bytes: Some(total),
            };
            entries
        };
        self.publish(steps);
    }

    pub fn close(&self, cancelled: bool, failed: bool) {
        let steps = {
            let mut state = self.inner.state.lock().unwrap();
            if state.closed {
                return;
            }
            state.closed = true;
            state.generation += 1;
            if cancelled || failed {
                let status = if cancelled {
                    OperationStepStatus::Cancelled
                } else {
                    OperationStepStatus::Failed
                };
                state
                    .steps
                    .iter()
                    .map(|step| {
                        if step.status == OperationStepStatus::Running {
                            OperationStep {
                                id: step.id,
                                stage: step.stage,
                                status,
                                items_read: step.items_read,
                                items: step.items,
                                queue_position: step.queue_position,
                                waiting_for_retry: false,
                                copied_bytes: None,
                                total_bytes: None,
                            }
                        } else {
                            *step
                        }
                    })
                    .collect::<Vec<_>>()
            } else {
                return;
            }
        };
        self.publish(steps);
    }

    pub fn clear(&self) {
        self.close(false, false);
        self.publish(Vec::new());
    }

    pub fn dispose(&self) {
        self.close(false, false);
    }
}

impl Default for OperationProgress {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{OperationItems, OperationProgress, OperationStage, OperationStepStatus};
    use crate::error::AppResult;

    #[tokio::test]
    async fn tracks_steps_and_items() {
        let progress = OperationProgress::new();
        let result = progress
            .run(|| async {
                OperationProgress::step(
                    OperationStage::ReadFiles,
                    || async {
                        OperationProgress::report_files(3, false);
                        OperationProgress::report_items(OperationItems::new(1, 3));
                        Ok::<i64, crate::error::AppError>(7)
                    },
                    None,
                )
                .await
                .unwrap();
                let failed: AppResult<()> = OperationProgress::step(
                    OperationStage::Transfer,
                    || async { Ok(()) },
                    None,
                )
                .await;
                assert!(failed.is_ok());
                42
            })
            .await;
        assert_eq!(result, 42);
        let steps = progress.value();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].status, OperationStepStatus::Completed);
        assert_eq!(steps[0].items_read, Some(3));
        assert_eq!(steps[0].items.unwrap().processed, 1);
        assert_eq!(steps[1].status, OperationStepStatus::Completed);
    }

    #[tokio::test]
    async fn marks_failed_steps_and_cancels_on_close() {
        let progress = OperationProgress::new();
        let _ = progress
            .run(|| async {
                let result: AppResult<()> = OperationProgress::step(
                    OperationStage::VerifyShare,
                    || async { Err(crate::error::AppError::new("boom")) },
                    None,
                )
                .await;
                assert!(result.is_err());
            })
            .await;
        assert_eq!(progress.value()[0].status, OperationStepStatus::Failed);

        let progress = OperationProgress::new();
        let cloned = progress.clone();
        let _ = progress
            .run(|| async move {
                let _: AppResult<()> = OperationProgress::step(
                    OperationStage::Transfer,
                    || async {
                        cloned.close(true, false);
                        tokio::task::yield_now().await;
                        Ok(())
                    },
                    None,
                )
                .await;
            })
            .await;
        assert_eq!(progress.value()[0].status, OperationStepStatus::Cancelled);
    }
}
