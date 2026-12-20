//! Port of `lib/domain/uploads.dart`.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::Stream;

use crate::error::{require, AppError, AppResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadPhase {
    Preparing,
    Uploading,
    Finishing,
}

impl UploadPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Uploading => "uploading",
            Self::Finishing => "finishing",
        }
    }

    pub fn from_str(value: &str) -> Self {
        match value {
            "uploading" => Self::Uploading,
            "finishing" => Self::Finishing,
            _ => Self::Preparing,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct UploadProgress {
    pub phase: UploadPhase,
    pub sent: i64,
    pub total: i64,
}

impl UploadProgress {
    pub fn new(phase: UploadPhase, sent: i64, total: i64) -> Self {
        Self { phase, sent, total }
    }

    pub fn fraction(&self) -> Option<f64> {
        if self.total > 0 {
            Some((self.sent as f64 / self.total as f64).clamp(0.0, 1.0))
        } else {
            None
        }
    }
}

pub type UploadProgressCallback = Arc<dyn Fn(UploadProgress) + Send + Sync>;

/// A reopenable byte source. Large files stay streamed from the source.
pub type ByteStream = Pin<Box<dyn Stream<Item = AppResult<Bytes>> + Send>>;

pub trait ByteSource: Send + Sync {
    fn read_range(&self, start: u64, end: u64) -> ByteStream;
}

/// In-memory byte source used by tests and small files.
pub struct MemorySource {
    data: Arc<Vec<u8>>,
}

impl MemorySource {
    pub fn new(data: Vec<u8>) -> Self {
        Self { data: Arc::new(data) }
    }
}

impl ByteSource for MemorySource {
    fn read_range(&self, start: u64, end: u64) -> ByteStream {
        let data = self.data.clone();
        Box::pin(futures::stream::once(async move {
            let start = start as usize;
            let end = end as usize;
            if start > end || end > data.len() {
                return Err(AppError::new("文件读取范围无效"));
            }
            Ok(Bytes::copy_from_slice(&data[start..end]))
        }))
    }
}

/// A local file byte source.
pub struct FileSource {
    path: std::path::PathBuf,
}

impl FileSource {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl ByteSource for FileSource {
    fn read_range(&self, start: u64, end: u64) -> ByteStream {
        let path = self.path.clone();
        Box::pin(async_stream_range(path, start, end))
    }
}

fn async_stream_range(
    path: std::path::PathBuf,
    start: u64,
    end: u64,
) -> impl Stream<Item = AppResult<Bytes>> + Send {
    futures::stream::once(async move {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let mut file = tokio::fs::File::open(&path)
            .await
            .map_err(|e| AppError::new(e.to_string()))?;
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .map_err(|e| AppError::new(e.to_string()))?;
        if end < start {
            return Err(AppError::new("文件读取范围无效"));
        }
        let mut remaining = end - start;
        let mut out = Vec::with_capacity(remaining.min(1 << 20) as usize);
        let mut buf = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = file
                .read(&mut buf[..want])
                .await
                .map_err(|e| AppError::new(e.to_string()))?;
            if n == 0 {
                return Err(AppError::new("本地文件读取不完整，请重新选择"));
            }
            out.extend_from_slice(&buf[..n]);
            remaining -= n as u64;
        }
        Ok(Bytes::from(out))
    })
}

#[derive(Clone)]
pub struct UploadFile {
    pub name: String,
    pub size: i64,
    pub mime_type: String,
    pub modified_at: DateTime<Utc>,
    pub source: Arc<dyn ByteSource>,
    pub validate: Option<Arc<dyn Fn() -> AppResult<()> + Send + Sync>>,
    pub verified_hashes: HashMap<String, String>,
}

impl UploadFile {
    pub fn new(
        name: impl Into<String>,
        size: i64,
        source: Arc<dyn ByteSource>,
        mime_type: impl Into<String>,
    ) -> AppResult<Self> {
        let name = name.into();
        require(size >= 0, "无法读取本地文件大小")?;
        let valid = !name.trim().is_empty()
            && name != "."
            && name != ".."
            && !name
                .chars()
                .any(|c| c == '/' || c == '\\' || c <= '\u{1f}' || c == '\u{7f}');
        require(valid, "文件名称无效")?;
        Ok(Self {
            name,
            size,
            mime_type: mime_type.into(),
            modified_at: Utc::now(),
            source,
            validate: None,
            verified_hashes: HashMap::new(),
        })
    }

    pub fn from_bytes(name: impl Into<String>, data: Vec<u8>) -> AppResult<Self> {
        let size = data.len() as i64;
        Self::new(
            name,
            size,
            Arc::new(MemorySource::new(data)),
            "application/octet-stream",
        )
    }

    pub fn read_range(&self, start: i64, end: i64) -> AppResult<ByteStream> {
        let stop = end;
        require(start >= 0 && stop >= start && stop <= self.size, "文件读取范围无效")?;
        if let Some(validate) = &self.validate {
            validate()?;
        }
        let stream = self.source.read_range(start as u64, stop as u64);
        let expected = (stop - start) as usize;
        let validate_after = self.validate.clone();
        use futures::StreamExt;
        let counted = stream
            .map(move |chunk| {
                let chunk = chunk?;
                if chunk.len() > expected {
                    Err(AppError::new("本地文件内容已变化，请重新选择"))
                } else {
                    Ok(chunk)
                }
            })
            .chain(futures::stream::once(async move {
                if let Some(v) = &validate_after {
                    v()?;
                }
                Ok(Bytes::new())
            }));
        Ok(Box::pin(counted))
    }
}

/// Utility to validate a file name for transfer.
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
