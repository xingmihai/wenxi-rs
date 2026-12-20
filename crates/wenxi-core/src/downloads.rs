//! Port of `lib/domain/downloads.dart` and `lib/domain/download_eta.dart`.

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::error::{require, AppError, AppResult};
use crate::json::{as_json, Json, JsonExt};
use crate::models::{BrowseSession, CloudFile, CloudPlatform, DownloadSpec};
use crate::settings::{DEFAULT_DOWNLOAD_RETRIES, MAX_DOWNLOAD_RETRIES};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadStatus {
    Pending,
    Running,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl DownloadStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "等待中",
            Self::Running => "下载中",
            Self::Paused => "已暂停",
            Self::Completed => "已完成",
            Self::Failed => "下载失败",
            Self::Cancelled => "已取消",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        Some(match value {
            "pending" => Self::Pending,
            "running" => Self::Running,
            "paused" => Self::Paused,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadRecoveryAction {
    None,
    UcAuthorization,
}

impl DownloadRecoveryAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::UcAuthorization => "ucAuthorization",
        }
    }

    pub fn from_str(value: &str) -> Self {
        if value == "ucAuthorization" {
            Self::UcAuthorization
        } else {
            Self::None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadBatchAction {
    Pause,
    Resume,
    Delete,
}

impl DownloadBatchAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pause => "暂停",
            Self::Resume => "继续",
            Self::Delete => "删除",
        }
    }

    pub fn accepts(self, task: &DownloadTask) -> bool {
        match self {
            Self::Pause => task.active(),
            Self::Resume => matches!(
                task.status,
                DownloadStatus::Paused | DownloadStatus::Failed
            ),
            Self::Delete => true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DownloadBatchResult {
    pub succeeded: Vec<String>,
    pub skipped: Vec<String>,
    pub failed: HashMap<String, String>,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteIdentity {
    pub total: i64,
    pub etag: Option<String>,
    pub modified: Option<String>,
}

impl RemoteIdentity {
    pub fn new(total: i64, etag: Option<String>, modified: Option<String>) -> Self {
        Self { total, etag, modified }
    }

    pub fn strong_etag(&self) -> Option<String> {
        let etag = self.etag.as_deref()?.trim();
        if !etag.is_empty() && !etag.to_uppercase().starts_with("W/") {
            Some(etag.to_string())
        } else {
            None
        }
    }

    pub fn if_range(&self) -> Option<String> {
        self.strong_etag().or_else(|| {
            self.modified
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string)
        })
    }

    pub fn can_resume(&self, next: &RemoteIdentity) -> bool {
        self.total > 0
            && self.total == next.total
            && match self.strong_etag() {
                Some(etag) => Some(etag) == next.strong_etag(),
                None => match self.if_range() {
                    Some(value) => Some(value) == next.if_range(),
                    None => false,
                },
            }
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "total": self.total,
            "etag": self.etag,
            "modified": self.modified,
        }))
    }

    pub fn from_json(j: &Json) -> Self {
        Self {
            total: j.integer("total"),
            etag: j.get("etag").and_then(|v| v.as_str()).map(str::to_string),
            modified: j.get("modified").and_then(|v| v.as_str()).map(str::to_string),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DownloadOrigin {
    pub session: BrowseSession,
    pub file: CloudFile,
    pub account_revision: Option<i64>,
}

impl DownloadOrigin {
    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "version": 1,
            "platform": self.session.platform.key(),
            "session": self.session.to_json(),
            "file": self.file.to_json(),
            "accountRevision": self.account_revision,
        }))
    }

    pub fn from_json(j: &Json) -> AppResult<Self> {
        require(j.integer_or("version", 1) == 1, "无法读取此下载的来源")?;
        let session_json = if j.get("session").map(|v| v.is_object()).unwrap_or(false) {
            j.obj("session")
        } else {
            let mut map = j.clone();
            let share = j.get("share").filter(|v| v.is_object()).map(|v| {
                let mut s = as_json(v);
                s.insert("platform".into(), j.get("platform").cloned().unwrap_or(Value::Null));
                s.insert("kind".into(), json!("cloudShare"));
                s
            });
            map.insert("sourceLink".into(), share.map(Value::Object).unwrap_or(Value::Null));
            map
        };
        Ok(Self {
            session: BrowseSession::from_json(&session_json)?,
            file: CloudFile::from_json(&j.obj("file")),
            account_revision: j
                .get("accountRevision")
                .filter(|v| !v.is_null())
                .map(|v| v.as_i64().unwrap_or(0)),
        })
    }
}

#[derive(Debug, Clone)]
pub struct DownloadTask {
    pub id: String,
    pub spec: DownloadSpec,
    pub created_at: i64,
    pub status: DownloadStatus,
    pub downloaded: i64,
    pub total: i64,
    pub speed: i64,
    pub connections: i64,
    pub retries: i64,
    pub speed_limit: i64,
    pub destination: Option<String>,
    pub saved_path: Option<String>,
    pub error: String,
    pub recovery_action: DownloadRecoveryAction,
    pub phase: String,
    pub identity: RemoteIdentity,
    pub payload_ready: bool,
    pub direct_output: bool,
    pub hls: Json,
    pub connection_options: HashMap<String, i64>,
}

impl DownloadTask {
    pub fn new(id: impl Into<String>, spec: DownloadSpec, created_at: i64) -> Self {
        Self {
            id: id.into(),
            spec,
            created_at,
            status: DownloadStatus::Pending,
            downloaded: 0,
            total: 0,
            speed: 0,
            connections: 64,
            retries: DEFAULT_DOWNLOAD_RETRIES,
            speed_limit: 0,
            destination: None,
            saved_path: None,
            error: String::new(),
            recovery_action: DownloadRecoveryAction::None,
            phase: String::new(),
            identity: RemoteIdentity::default(),
            payload_ready: false,
            direct_output: false,
            hls: Json::new(),
            connection_options: HashMap::new(),
        }
    }

    pub fn is_streaming_playlist(&self) -> bool {
        if !self.hls.is_empty() {
            return true;
        }
        let re = regex::Regex::new(r"(?i)\.(m3u8|mpd)$").unwrap();
        let path = url::Url::parse(&self.spec.url)
            .ok()
            .map(|u| u.path().to_string())
            .unwrap_or_default();
        re.is_match(&path) || re.is_match(&self.spec.file_name)
    }

    pub fn active(&self) -> bool {
        matches!(self.status, DownloadStatus::Pending | DownloadStatus::Running)
    }

    pub fn terminal(&self) -> bool {
        matches!(self.status, DownloadStatus::Completed | DownloadStatus::Cancelled)
    }

    pub fn needs_uc_authorization(&self) -> bool {
        if self.status != DownloadStatus::Failed {
            return false;
        }
        if self.spec.platform() != Some(CloudPlatform::Uc) {
            return false;
        }
        self.recovery_action == DownloadRecoveryAction::UcAuthorization
            || (self.error.contains("TV 播放授权")
                && (self.error.contains("UC 返回的内容与所选文件不一致")
                    || self.error.contains("UC TV")))
    }

    pub fn progress(&self) -> f64 {
        if self.total > 0 {
            (self.downloaded as f64 / self.total as f64).clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map = json!({
            "id": self.id,
            "spec": self.spec.to_json(),
            "createdAt": self.created_at,
            "status": self.status.as_str(),
            "downloaded": self.downloaded,
            "total": self.total,
            "speed": self.speed,
            "connections": self.connections,
            "retries": self.retries,
            "speedLimit": self.speed_limit,
            "destination": self.destination,
            "savedPath": self.saved_path,
            "error": self.error,
            "phase": self.phase,
            "identity": self.identity.to_json(),
            "payloadReady": self.payload_ready,
            "hls": self.hls,
        });
        if self.recovery_action != DownloadRecoveryAction::None {
            map["recoveryAction"] = json!(self.recovery_action.as_str());
        }
        if self.direct_output {
            map["directOutput"] = json!(true);
        }
        if !self.connection_options.is_empty() {
            map["connectionOptions"] = json!(self.connection_options);
        }
        as_json(&map)
    }

    pub fn from_json(j: &Json) -> Self {
        let mut connection_options = HashMap::new();
        for (key, value) in j.obj("connectionOptions") {
            let parsed = match value {
                Value::Number(n) => n.as_i64().unwrap_or(64),
                Value::String(s) => s.parse::<i64>().unwrap_or(64),
                _ => 64,
            };
            connection_options.insert(key, parsed.clamp(1, 512));
        }
        Self {
            id: j.str("id"),
            spec: DownloadSpec::from_json(&j.obj("spec")),
            created_at: j.integer("createdAt"),
            status: DownloadStatus::from_str(&j.str("status")).unwrap_or(DownloadStatus::Paused),
            downloaded: j.integer("downloaded"),
            total: j.integer("total"),
            speed: j.integer("speed"),
            connections: j.integer_or("connections", 64).clamp(1, 512),
            retries: j
                .integer_or("retries", DEFAULT_DOWNLOAD_RETRIES)
                .clamp(0, MAX_DOWNLOAD_RETRIES),
            speed_limit: j.integer("speedLimit"),
            destination: j.get("destination").and_then(|v| v.as_str()).map(str::to_string),
            saved_path: j.get("savedPath").and_then(|v| v.as_str()).map(str::to_string),
            error: j.str("error"),
            recovery_action: DownloadRecoveryAction::from_str(&j.str("recoveryAction")),
            phase: j.str("phase"),
            identity: RemoteIdentity::from_json(&j.obj("identity")),
            payload_ready: j.boolean("payloadReady"),
            direct_output: j.boolean("directOutput"),
            hls: j.obj("hls"),
            connection_options,
        }
    }

    pub fn update(&self, fields: &Json) -> Self {
        // Progress arrives several times a second. Keep the unchanged source,
        // headers and checkpoint metadata instead of decoding the whole record.
        let progress_only = fields
            .keys()
            .all(|k| matches!(k.as_str(), "downloaded" | "total" | "speed" | "phase"));
        if progress_only {
            let next_downloaded = if fields.contains_key("downloaded") {
                fields.integer("downloaded")
            } else {
                self.downloaded
            };
            let next_total = if fields.contains_key("total") {
                fields.integer("total")
            } else {
                self.total
            };
            let next_speed = if fields.contains_key("speed") {
                fields.integer("speed")
            } else {
                self.speed
            };
            let next_phase = if fields.contains_key("phase") {
                fields.str("phase")
            } else {
                self.phase.clone()
            };
            if next_downloaded == self.downloaded
                && next_total == self.total
                && next_speed == self.speed
                && next_phase == self.phase
            {
                return self.clone();
            }
            let mut next = self.clone();
            next.downloaded = next_downloaded;
            next.total = next_total;
            next.speed = next_speed;
            next.phase = next_phase;
            return next;
        }
        let mut merged = self.to_json();
        for (k, v) in fields {
            merged.insert(k.clone(), v.clone());
        }
        Self::from_json(&merged)
    }
}

/// Uses the same current speed as the download row. Finishing work is not
/// network transfer and cannot be estimated from bytes per second.
pub fn download_eta(task: &DownloadTask) -> Option<String> {
    if task.status != DownloadStatus::Running
        || task.payload_ready
        || matches!(task.phase.as_str(), "等待校验 / 保存" | "校验文件" | "保存文件")
    {
        return None;
    }
    if task.total <= 0 || task.speed <= 0 {
        return Some("剩余时间估算中".to_string());
    }
    let remaining = task.total - task.downloaded;
    if remaining <= 0 {
        return None;
    }
    let seconds = (remaining + task.speed - 1) / task.speed;
    if seconds < 60 {
        return Some(format!("约剩 {seconds} 秒"));
    }
    let minutes = (seconds + 59) / 60;
    if minutes < 60 {
        return Some(format!("约剩 {minutes} 分钟"));
    }
    let hours = minutes / 60;
    let rest = minutes % 60;
    if hours < 24 {
        return Some(format!(
            "约剩 {hours} 小时{}",
            if rest > 0 { format!(" {rest} 分钟") } else { String::new() }
        ));
    }
    Some(format!("约剩 {} 天 {} 小时", hours / 24, hours % 24))
}

/// Validate a transfer name (Dart `validateTransferName`).
pub fn validate_transfer_name(name: &str) -> AppResult<()> {
    require(
        !name.trim().is_empty()
            && name != "."
            && name != ".."
            && !name
                .chars()
                .any(|c| c == '/' || c == '\\' || c <= '\u{1f}' || c == '\u{7f}'),
        "文件名称无效",
    )
}

/// Error helper mirroring `AppException` for callers that only need a message.
pub fn app_exception(message: impl Into<String>) -> AppError {
    AppError::new(message)
}
