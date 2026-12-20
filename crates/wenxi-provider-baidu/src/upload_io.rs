//! The subset of `lib/data/uploads/upload_io.dart` used by Baidu's chunked
//! upload (`precreate` -> `superfile2` parts -> `create` commit).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use futures::StreamExt;
use md5::{Digest, Md5};
use regex::Regex;

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgress, UploadProgressCallback};
use wenxi_http::{HttpResult, HttpUpload, JsonHttp, RequestBody};

fn upload_phase_value(phase: UploadPhase) -> UploadPhase {
    phase
}

#[derive(Default)]
struct TrackerState {
    sent_parts: HashMap<(i64, i64), i64>,
    sent: i64,
    last_sent: i64,
}

/// Progress and retransmission accounting for Baidu's independent parts.
#[derive(Clone)]
pub struct BaiduUploadIo {
    http: JsonHttp,
    file: UploadFile,
    on_progress: Option<UploadProgressCallback>,
    state: Arc<Mutex<TrackerState>>,
}

impl BaiduUploadIo {
    pub fn new(
        http: JsonHttp,
        file: UploadFile,
        on_progress: Option<UploadProgressCallback>,
    ) -> Self {
        Self {
            http,
            file,
            on_progress,
            state: Arc::new(Mutex::new(TrackerState::default())),
        }
    }

    pub fn file(&self) -> &UploadFile {
        &self.file
    }

    pub fn not_saved_yet(&self) {
        // The Rust Http client has no cross-request WriteRequestScope; this is
        // a documented no-op that keeps the Dart call sequence readable.
    }

    pub fn progress(&self, phase: UploadPhase, bytes: i64) {
        if let Some(callback) = &self.on_progress {
            let clamped = bytes.clamp(0, self.file.size);
            callback(UploadProgress::new(
                upload_phase_value(phase),
                clamped,
                self.file.size,
            ));
        }
    }

    fn part_progress(&self, start: i64, end: i64, bytes: i64) {
        let value = bytes.clamp(0, end - start);
        let mut state = self.state.lock().unwrap();
        let previous = *state.sent_parts.get(&(start, end)).unwrap_or(&0);
        state.sent_parts.insert((start, end), value);
        state.sent += value - previous;
        state.last_sent = state.last_sent.max(state.sent);
        let last_sent = state.last_sent;
        drop(state);
        self.progress(UploadPhase::Uploading, last_sent);
    }

    /// Precreate may acknowledge existing blocks. They contribute to completion
    /// but are seeded before uploading begins so they are not counted as traffic.
    pub fn reuse_part(&self, start: i64, end: i64) -> AppResult<()> {
        require(
            start >= 0 && end >= start && end <= self.file.size,
            "上传分段范围无效",
        )?;
        let mut state = self.state.lock().unwrap();
        let previous = *state.sent_parts.get(&(start, end)).unwrap_or(&0);
        state.sent_parts.insert((start, end), end - start);
        state.sent += end - start - previous;
        state.last_sent = state.last_sent.max(state.sent);
        drop(state);
        self.progress(UploadPhase::Uploading, {
            let state = self.state.lock().unwrap();
            state.last_sent
        });
        Ok(())
    }

    /// Compute the whole MD5, per-part MD5 list and 256 KiB prefix MD5 in one
    /// bounded read pass. `chunk_size` is 4 MiB for Baidu.
    pub async fn hashes(
        &self,
        chunk_size: i64,
        prefix_size: i64,
    ) -> AppResult<(String, Vec<String>, String)> {
        let size = self.file.size;
        let count = if size <= 0 {
            0
        } else {
            ((size + chunk_size - 1) / chunk_size).max(1)
        };
        let mut whole = Md5::new();
        let mut prefix = Md5::new();
        let mut parts: Vec<String> = Vec::with_capacity(count as usize);
        let mut processed: i64 = 0;
        for index in 0..count {
            let start = index * chunk_size;
            let end = size.min((index + 1) * chunk_size);
            let mut part = Md5::new();
            let mut stream = self.file.read_range(start, end)?;
            let mut offset = start;
            while let Some(chunk) = stream.next().await {
                let bytes = chunk?;
                if bytes.is_empty() {
                    continue;
                }
                whole.update(&bytes);
                part.update(&bytes);
                if offset < prefix_size {
                    let take = (bytes.len() as i64).min(prefix_size - offset) as usize;
                    prefix.update(&bytes[..take]);
                }
                offset += bytes.len() as i64;
                processed += bytes.len() as i64;
                self.progress(UploadPhase::Preparing, processed);
            }
            parts.push(hex::encode(part.finalize()));
            if processed < end {
                // read_range validation already requires the full range; keep
                // the same failure mode when a source returns short data.
                return Err(AppError::new("本地文件读取不完整，请重新选择"));
            }
        }
        let whole = hex::encode(whole.finalize());
        let prefix = hex::encode(prefix.finalize());
        Ok((whole, parts, prefix))
    }

    /// Upload one independent part with a multipart body (`fields: {}` in Dart).
    pub async fn send_part(
        &self,
        url: &str,
        start: i64,
        end: i64,
        headers: &HashMap<String, String>,
    ) -> AppResult<HttpResult> {
        let file = self.file.clone();
        let open = Arc::new(move || match file.read_range(start, end) {
            Ok(stream) => stream,
            Err(error) => Box::pin(futures::stream::once(async move { Err(error) })),
        });
        let state = self.state.clone();
        let callback = self.on_progress.clone();
        let size = self.file.size;
        let progress: wenxi_http::UploadProgress = Arc::new(move |sent, total| {
            let bytes = if total > 0 {
                (end - start) * sent / total
            } else {
                0
            };
            let value = bytes.clamp(0, end - start);
            let mut guard = state.lock().unwrap();
            let previous = *guard.sent_parts.get(&(start, end)).unwrap_or(&0);
            guard.sent_parts.insert((start, end), value);
            guard.sent += value - previous;
            guard.last_sent = guard.last_sent.max(guard.sent);
            let last_sent = guard.last_sent;
            drop(guard);
            if let Some(cb) = &callback {
                cb(UploadProgress::new(
                    UploadPhase::Uploading,
                    last_sent.clamp(0, size),
                    size,
                ));
            }
        });
        let upload = HttpUpload {
            open,
            length: end - start,
            fields: Some(HashMap::new()),
            file_name: self.file.name.clone(),
            field_name: "file".to_string(),
            on_progress: Some(progress),
            binary_response: false,
        };
        let result = self
            .http
            .request(
                "POST",
                url,
                Some(RequestBody::Upload(upload)),
                headers,
                false,
                None,
            )
            .await?;
        if !result.successful() {
            return Err(upload_response_error(&result));
        }
        self.part_progress(start, end, end - start);
        Ok(result)
    }
}

fn upload_code(response: &HttpResult) -> String {
    let body = if response.body.len() > 16384 {
        &response.body[..16384]
    } else {
        &response.body
    };
    static TAG: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let tag = TAG.get_or_init(|| Regex::new(r"<Code>([\s\S]*?)</Code>").unwrap());
    let mut value = tag
        .captures(body)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().trim().to_string())
        .unwrap_or_default();
    if value.is_empty() && body.trim_start().starts_with('{') {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) {
            if let Some(map) = parsed.as_object() {
                let from_json = map
                    .get("code")
                    .or_else(|| map.get("Code"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                value = from_json;
            }
        }
    }
    static CODE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = CODE.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_-]{0,79}$").unwrap());
    if re.is_match(&value) {
        value
    } else {
        String::new()
    }
}

/// Dart `UploadResponseFailure`: bounded status/code message, transient flag.
pub fn upload_response_error(response: &HttpResult) -> AppError {
    let code = upload_code(response);
    let message = if code.is_empty() {
        format!("文件上传失败（HTTP {}）", response.status)
    } else {
        format!("文件上传失败（HTTP {}，{code}）", response.status)
    };
    let transient = matches!(response.status, 408 | 429 | 500 | 502 | 503 | 504);
    AppError::new(message)
        .kind(ErrorKind::WriteUnknown)
        .status(response.status)
        .retryable(transient)
}

/// Validate and collect unique part indexes from a JSON `block_list` value.
pub fn parse_block_indexes(
    needed: &[serde_json::Value],
    count: i64,
) -> AppResult<Vec<i64>> {
    let mut uploaded: HashSet<i64> = HashSet::new();
    let mut indexes: Vec<i64> = Vec::new();
    for raw in needed {
        let text = match raw {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let index = text.parse::<i64>().ok();
        let Some(index) = index else {
            return Err(AppError::new("百度返回的上传分段序号无效"));
        };
        if index < 0 || index >= count || !uploaded.insert(index) {
            return Err(AppError::new("百度返回的上传分段序号无效"));
        }
        indexes.push(index);
    }
    Ok(indexes)
}
