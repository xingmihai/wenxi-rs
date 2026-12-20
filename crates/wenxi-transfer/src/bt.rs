//! BitTorrent engine backed by `librqbit` (the Rust replacement for the Go
//! gopeed BT session in `native/gopeed/bind/asterlink/torrent.go`).

use std::path::PathBuf;
use std::sync::Arc;

use librqbit::{AddTorrent, AddTorrentOptions, ManagedTorrent, Session, TorrentStatsState};

type ManagedTorrentHandle = Arc<ManagedTorrent>;
use serde_json::{json, Value};

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::new_id;
use wenxi_core::torrent::TorrentInfo;

#[derive(Debug, Clone)]
pub struct BtStats {
    pub total_bytes: i64,
    pub progress_bytes: i64,
    pub uploaded_bytes: i64,
    pub finished: bool,
    pub state: String,
    pub error: Option<String>,
    pub file_progress: Vec<i64>,
}

impl BtStats {
    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "totalBytes": self.total_bytes,
            "progressBytes": self.progress_bytes,
            "uploadedBytes": self.uploaded_bytes,
            "finished": self.finished,
            "state": self.state,
            "error": self.error,
            "fileProgress": self.file_progress,
        }))
    }
}

pub struct BtSession {
    session: Arc<Session>,
    output_dir: PathBuf,
}

impl BtSession {
    pub async fn new(output_dir: impl Into<PathBuf>) -> AppResult<Self> {
        let output_dir = output_dir.into();
        tokio::fs::create_dir_all(&output_dir)
            .await
            .map_err(|e| AppError::new(format!("无法创建 BT 下载目录：{e}")))?;
        let session = Session::new(output_dir.clone())
            .await
            .map_err(|e| AppError::new(format!("无法启动 BT 引擎：{e}")))?;
        Ok(Self { session, output_dir })
    }

    pub fn output_dir(&self) -> &PathBuf {
        &self.output_dir
    }

    /// Add a magnet link or .torrent URL.
    pub async fn add_url(&self, url: &str) -> AppResult<ManagedTorrentHandle> {
        let response = self
            .session
            .add_torrent(
                AddTorrent::from_url(url.to_string()),
                Some(AddTorrentOptions {
                    overwrite: true,
                    ..Default::default()
                }),
            )
            .await
            .map_err(|e| AppError::new(format!("添加 BT 任务失败：{e}")))?;
        response
            .into_handle()
            .ok_or_else(|| AppError::new("BT 任务未生成下载句柄"))
    }

    /// Add raw .torrent bytes (e.g. decoded from a `data:` URI).
    pub async fn add_bytes(&self, bytes: Vec<u8>) -> AppResult<ManagedTorrentHandle> {
        let response = self
            .session
            .add_torrent(
                AddTorrent::from_bytes(bytes),
                Some(AddTorrentOptions {
                    overwrite: true,
                    ..Default::default()
                }),
            )
            .await
            .map_err(|e| AppError::new(format!("添加 BT 种子失败：{e}")))?;
        response
            .into_handle()
            .ok_or_else(|| AppError::new("BT 任务未生成下载句柄"))
    }

    /// Add from a DownloadSpec.torrent JSON object (TorrentInfo shape).
    pub async fn add_from_spec(&self, torrent: &Json) -> AppResult<ManagedTorrentHandle> {
        let info = TorrentInfo::from_json(torrent)?;
        let data = info.data.strip_prefix(wenxi_core::torrent::TORRENT_DATA_PREFIX);
        if let Some(encoded) = data {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded))
                .map_err(|_| AppError::new("种子数据编码无效"))?;
            return self.add_bytes(bytes).await;
        }
        let magnet = torrent.str("magnet");
        let magnet = if magnet.is_empty() {
            info.magnet()
        } else {
            magnet
        };
        self.add_url(&magnet).await
    }

    pub fn stats(handle: &ManagedTorrentHandle) -> BtStats {
        let stats = handle.stats();
        let state = match stats.state {
            TorrentStatsState::Live => "live",
            TorrentStatsState::Paused => "paused",
            TorrentStatsState::Initializing { .. } => "initializing",
            TorrentStatsState::Error => "error",
        }
        .to_string();
        BtStats {
            total_bytes: stats.total_bytes as i64,
            progress_bytes: stats.progress_bytes as i64,
            uploaded_bytes: stats.uploaded_bytes as i64,
            finished: stats.finished,
            state,
            error: stats.error,
            file_progress: stats.file_progress.into_iter().map(|v| v as i64).collect(),
        }
    }

    pub async fn wait(handle: &ManagedTorrentHandle) {
        handle.wait_until_completed().await;
    }

    pub async fn pause(&self, handle: &ManagedTorrentHandle) -> AppResult<()> {
        self.session
            .pause(handle)
            .await
            .map_err(|e| AppError::new(format!("暂停 BT 任务失败：{e}")))
    }

    pub async fn unpause(&self, handle: &ManagedTorrentHandle) -> AppResult<()> {
        self.session
            .unpause(handle)
            .await
            .map_err(|e| AppError::new(format!("继续 BT 任务失败：{e}")))
    }

    pub async fn remove(&self, handle: &ManagedTorrentHandle, delete_files: bool) -> AppResult<()> {
        let id = librqbit::api::TorrentIdOrHash::Id(handle.id());
        self.session
            .delete(id, delete_files)
            .await
            .map_err(|e| AppError::new(format!("删除 BT 任务失败：{e}")))
    }

    /// Pause every managed torrent.
    pub async fn pause_all(&self) {
        let handles: Vec<ManagedTorrentHandle> = self
            .session
            .with_torrents(|iter| iter.map(|(_, h)| h.clone()).collect());
        for handle in handles {
            let _ = self.session.pause(&handle).await;
        }
    }

    pub async fn stop(&self) {
        self.session.stop().await;
    }

    /// File list of a torrent (from metadata), with names and sizes.
    pub fn files(handle: &ManagedTorrentHandle) -> Vec<Value> {
        let mut out = Vec::new();
        handle.with_metadata(|metadata| {
            let info = &metadata.info;
            let base = handle
                .name()
                .or_else(|| info.name().map(|n| n.into_owned()))
                .unwrap_or_else(|| "torrent".to_string());
            if let Some(files) = info.info().files.as_ref() {
                for (index, file) in files.iter().enumerate() {
                    let path: Vec<String> = file
                        .path
                        .iter()
                        .map(|part| String::from_utf8_lossy(part.as_ref()).into_owned())
                        .collect();
                    out.push(json!({
                        "index": index,
                        "path": format!("{base}/{}", path.join("/")),
                        "size": file.length,
                    }));
                }
            } else {
                out.push(json!({
                    "index": 0,
                    "path": base,
                    "size": info.lengths().total_length(),
                }));
            }
        });
        out
    }
}

/// A simple unique key for BT tasks (used by callers that need a handle map).
pub fn bt_task_key() -> String {
    new_id()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bt_session_starts() {
        let dir = std::env::temp_dir().join(format!("wenxi-bt-{}", new_id()));
        let session = BtSession::new(&dir).await.unwrap();
        assert_eq!(session.output_dir(), &dir);
        session.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
