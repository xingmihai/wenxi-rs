//! Port of `lib/data/app_update_service.dart` and
//! `lib/data/github_update_service.dart`.
//!
//! The GitHub release check (network + version selection) and the update
//! package resolution/integrity rules live here. Platform installers
//! (Android MethodChannel / Windows shell / macOS `open`) are UI-platform
//! concerns and stay outside this crate.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use wenxi_core::downloads::{DownloadStatus, DownloadTask};
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::github::GitHubLink;
use wenxi_core::github_update::GitHubReleaseParser;
use wenxi_core::links::LinkParser;
use wenxi_core::models::{DownloadSpec, LinkKind};
use wenxi_core::remote_control::{https_uri, RemoteControlConfig, RemoteUpdate};
use wenxi_http::JsonHttp;

use crate::cloud_repository::CloudRepository;
use wenxi_transfer::DownloadManager;

pub const GITHUB_REFRESH_INTERVAL: Duration = Duration::minutes(15);
pub const GITHUB_FAILURE_INTERVAL: Duration = Duration::minutes(5);

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn supports_name(name: &str, platform: &str) -> bool {
    let lower = name.to_lowercase();
    match platform {
        "android" => lower.ends_with(".apk"),
        "macos" => lower.ends_with(".dmg") || lower.ends_with(".zip"),
        "windows" => lower.ends_with(".exe") || lower.ends_with(".zip"),
        _ => false,
    }
}

pub fn require_package_name(name: &str, platform: &str) -> AppResult<()> {
    let message = if platform == "android" {
        "安卓更新链接必须是单个 APK 安装包"
    } else if platform == "macos" {
        "macOS 更新链接必须是单个 DMG 镜像或 ZIP 压缩包"
    } else {
        "Windows 更新链接必须是单个 EXE 安装包或 ZIP 压缩包"
    };
    require(supports_name(name, platform), message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileAvailability {
    Present,
    Missing,
    Unavailable,
}

fn file_availability(path: &str) -> FileAvailability {
    if path.is_empty() {
        return FileAvailability::Missing;
    }
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => FileAvailability::Present,
        Ok(_) => FileAvailability::Unavailable,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => FileAvailability::Missing,
        Err(_) => FileAvailability::Unavailable,
    }
}

fn read_exact_at(file: &mut std::fs::File, position: u64, length: usize) -> AppResult<Vec<u8>> {
    file.seek(SeekFrom::Start(position))
        .map_err(|_| AppError::new("无法读取更新安装包，请检查目录权限或重新下载"))?;
    let mut buffer = vec![0u8; length];
    let mut read = 0usize;
    while read < length {
        let count = file
            .read(&mut buffer[read..])
            .map_err(|_| AppError::new("无法读取更新安装包，请检查目录权限或重新下载"))?;
        if count == 0 {
            break;
        }
        read += count;
    }
    buffer.truncate(read);
    Ok(buffer)
}

pub struct AppUpdateService {
    platform: String,
    cloud: Option<Arc<CloudRepository>>,
    downloads: Option<DownloadManager>,
    pending: Mutex<HashSet<String>>,
    errors: Mutex<HashMap<String, String>>,
    stages: Mutex<HashMap<String, String>>,
    closed: AtomicBool,
}

impl AppUpdateService {
    pub fn new(platform: impl Into<String>) -> Self {
        Self {
            platform: platform.into(),
            cloud: None,
            downloads: None,
            pending: Mutex::new(HashSet::new()),
            errors: Mutex::new(HashMap::new()),
            stages: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        }
    }

    pub fn with_cloud(mut self, cloud: Arc<CloudRepository>) -> Self {
        self.cloud = Some(cloud);
        self
    }

    pub fn with_downloads(mut self, downloads: DownloadManager) -> Self {
        self.downloads = Some(downloads);
        self
    }

    pub fn platform(&self) -> &str {
        &self.platform
    }

    pub fn supported(&self) -> bool {
        matches!(self.platform.as_str(), "android" | "windows" | "macos")
    }

    pub fn key_for(&self, update: &RemoteUpdate) -> String {
        let mut values: Vec<Value> = vec![
            json!(self.platform),
            json!(update.key()),
            json!(update.version),
            json!(update.app_download_url().to_string()),
            json!(update.in_app_passcode),
        ];
        if !update.package_sha256.is_empty() || update.package_size > 0 {
            values.push(json!(update.package_sha256.to_lowercase()));
            values.push(json!(update.package_size));
        }
        let encoded = serde_json::to_string(&values).unwrap_or_default();
        sha256_hex(encoded.as_bytes())
    }

    pub fn task_in<'a>(
        &self,
        update: &RemoteUpdate,
        tasks: &'a [DownloadTask],
    ) -> Option<&'a DownloadTask> {
        let key = self.key_for(update);
        tasks.iter().find(|task| {
            task.spec.app_update_key.as_deref() == Some(key.as_str())
                && task.status != DownloadStatus::Cancelled
        })
    }

    pub async fn task_for(&self, update: &RemoteUpdate) -> Option<DownloadTask> {
        let downloads = self.downloads.as_ref()?;
        let key = self.key_for(update);
        downloads
            .snapshot()
            .await
            .into_iter()
            .find(|task| {
                task.spec.app_update_key.as_deref() == Some(key.as_str())
                    && task.status != DownloadStatus::Cancelled
            })
    }

    pub fn busy(&self, update: &RemoteUpdate) -> bool {
        self.pending.lock().unwrap().contains(&self.key_for(update))
    }

    pub fn stage(&self, update: &RemoteUpdate) -> String {
        self.stages
            .lock()
            .unwrap()
            .get(&self.key_for(update))
            .cloned()
            .unwrap_or_default()
    }

    pub fn error(&self, update: &RemoteUpdate) -> Option<String> {
        self.errors.lock().unwrap().get(&self.key_for(update)).cloned()
    }

    fn set_stage(&self, update: &RemoteUpdate, text: &str) {
        self.stages
            .lock()
            .unwrap()
            .insert(self.key_for(update), text.to_string());
    }

    pub fn require_integrity(&self, update: &RemoteUpdate) -> AppResult<()> {
        static SHA256: OnceLock<Regex> = OnceLock::new();
        let sha256 = SHA256.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{64}$").unwrap());
        require(
            (self.platform != "windows" && update.package_sha256.is_empty())
                || sha256.is_match(&update.package_sha256),
            "此更新缺少安装包完整性校验信息，请使用浏览器更新",
        )?;
        require(update.package_size >= 0, "更新安装包大小无效，请刷新更新信息")?;
        Ok(())
    }

    fn package_spec(&self, spec: DownloadSpec, update: &RemoteUpdate) -> AppResult<DownloadSpec> {
        require(
            update.package_size <= 0
                || spec.expected_size <= 0
                || spec.expected_size == update.package_size,
            "更新安装包大小与发布信息不一致，请刷新更新信息或使用浏览器更新",
        )?;
        let mut json = spec.to_json();
        if update.package_size > 0 {
            json.insert("expectedSize".into(), json!(update.package_size));
        }
        if !update.package_sha256.is_empty() {
            json.insert("checksumType".into(), json!("sha256"));
            json.insert(
                "checksumValue".into(),
                json!(update.package_sha256.to_lowercase()),
            );
        }
        Ok(DownloadSpec::from_json(&json))
    }

    pub async fn resolve(&self, update: &RemoteUpdate) -> AppResult<DownloadSpec> {
        self.require_integrity(update)?;
        let url = https_uri(update.app_download_url().as_str())?;
        // Release installation links remain independent of the optional GitHub
        // account/provider and its API quota, including the fallback update feed.
        if GitHubLink::parse(&url)
            .map(|link| link.is_release_asset())
            .unwrap_or(false)
        {
            let name = url
                .path_segments()
                .and_then(|segments| segments.last())
                .unwrap_or("")
                .to_string();
            require_package_name(&name, &self.platform)?;
            return self.package_spec(DownloadSpec::new(url.as_str(), name), update);
        }
        let links = LinkParser::parse(url.as_str());
        require(links.len() == 1, "更新链接无效，请使用浏览器更新")?;
        let mut link = links.into_iter().next().unwrap();
        if !update.in_app_passcode.is_empty() {
            link = link.with_passcode(Some(update.in_app_passcode.clone()));
        }
        if link.kind == LinkKind::CloudShare {
            if let Some(platform) = link.platform {
                let cloud = self
                    .cloud
                    .as_ref()
                    .ok_or_else(|| AppError::new("网盘服务尚未就绪"))?;
                let session = cloud.open_share(platform, &link).await?;
                let entries = cloud.list(&session, &session.root_id).await?;
                require(
                    entries.len() == 1 && !entries[0].is_directory,
                    "更新链接必须只包含一个安装包，不能包含文件夹或多个文件，请使用浏览器更新",
                )?;
                let file = &entries[0];
                require_package_name(&file.name, &self.platform)?;
                let spec = cloud.download(&session, file).await?;
                return self.package_spec(spec, update);
            }
        }
        require(
            link.kind == LinkKind::Direct && link.platform.is_none(),
            "暂不支持解析此更新链接，请使用浏览器更新",
        )?;
        let name = url
            .path_segments()
            .and_then(|segments| segments.last())
            .unwrap_or("")
            .to_string();
        require(
            supports_name(&name, &self.platform),
            "此地址不是可识别的安装包直链或已支持的网盘分享，请使用浏览器更新",
        )?;
        self.package_spec(DownloadSpec::new(url.as_str(), name), update)
    }

    pub async fn start(&self, update: &RemoteUpdate, redownload: bool) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        let key = self.key_for(update);
        {
            let mut pending = self.pending.lock().unwrap();
            if pending.contains(&key) {
                return false;
            }
            pending.insert(key.clone());
        }
        self.errors.lock().unwrap().remove(&key);
        let result = self.start_inner(update, redownload).await;
        self.pending.lock().unwrap().remove(&key);
        self.stages.lock().unwrap().remove(&key);
        match result {
            Ok(()) => true,
            Err(error) => {
                if !self.closed.load(Ordering::SeqCst) {
                    let message = if error.message.is_empty() {
                        "更新操作失败，请重试或使用浏览器更新".to_string()
                    } else {
                        error.message.clone()
                    };
                    self.errors.lock().unwrap().insert(key, message);
                }
                false
            }
        }
    }

    async fn start_inner(&self, update: &RemoteUpdate, redownload: bool) -> AppResult<()> {
        require(self.supported(), "当前平台请使用浏览器更新")?;
        self.require_integrity(update)?;
        if let Some(existing) = self.task_for(update).await {
            if existing.active() {
                return Ok(());
            }
            let downloads = self
                .downloads
                .as_ref()
                .ok_or_else(|| AppError::new("下载管理器尚未就绪"))?;
            if redownload {
                downloads.remove(&existing.id).await?;
            } else if existing.status == DownloadStatus::Completed {
                let path = existing.saved_path.clone().unwrap_or_default();
                match file_availability(&path) {
                    FileAvailability::Present => return Ok(()),
                    FileAvailability::Missing => {
                        downloads.remove(&existing.id).await?;
                    }
                    FileAvailability::Unavailable => {
                        return Err(AppError::new(
                            "无法访问已下载的安装包，请恢复下载目录权限后重试",
                        ))
                    }
                }
            } else {
                downloads.resume(&existing.id).await?;
                return Ok(());
            }
        }
        self.set_stage(update, "正在解析更新链接…");
        let mut spec = self.resolve(update).await?;
        spec.app_update_key = Some(self.key_for(update));
        let downloads = self
            .downloads
            .as_ref()
            .ok_or_else(|| AppError::new("下载管理器尚未就绪"))?;
        downloads.enqueue(spec).await;
        Ok(())
    }

    pub async fn pause(&self, update: &RemoteUpdate) -> AppResult<()> {
        if let Some(task) = self.task_for(update).await {
            if let Some(downloads) = &self.downloads {
                downloads.pause(&task.id).await?;
            }
        }
        Ok(())
    }

    /// Verify a completed update package before opening the platform installer
    /// (port of `AppUpdateInstaller.prepare` without the Android MethodChannel
    /// copy step).
    pub fn verify_downloaded_package(
        &self,
        update: &RemoteUpdate,
        task: &DownloadTask,
    ) -> AppResult<String> {
        require_package_name(&task.spec.file_name, &self.platform)?;
        let path = task
            .saved_path
            .clone()
            .ok_or_else(|| AppError::new("安装包尚未下载完成"))?;
        let read_error = || AppError::new("无法读取更新安装包，请检查目录权限或重新下载");
        if self.platform == "windows" || !update.package_sha256.is_empty() {
            self.require_integrity(update)?;
            let metadata = std::fs::metadata(&path).map_err(|_| read_error())?;
            let size = metadata.len() as i64;
            require(size > 0, "安装包不完整，请重新下载")?;
            for expected in [update.package_size, task.spec.expected_size, task.total] {
                require(
                    expected <= 0 || size == expected,
                    "安装包大小不一致，请重新下载",
                )?;
            }
            let mut file = std::fs::File::open(&path).map_err(|_| read_error())?;
            let mut hasher = Sha256::new();
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let count = file.read(&mut buffer).map_err(|_| read_error())?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
            }
            let digest = hex::encode(hasher.finalize());
            require(
                digest == update.package_sha256.to_lowercase(),
                "安装包完整性校验失败，请重新下载或使用浏览器更新",
            )?;
        }
        if self.platform == "android" {
            return Ok(path);
        }
        let lower_name = task.spec.file_name.to_lowercase();
        let mut file = std::fs::File::open(&path).map_err(|_| read_error())?;
        if self.platform == "macos" {
            if lower_name.ends_with(".dmg") {
                let length = file.metadata().map_err(|_| read_error())?.len();
                require(length >= 512, "安装镜像不完整，请重新下载")?;
                let tail = read_exact_at(&mut file, length - 512, 4)?;
                require(
                    tail.as_slice() == b"koly",
                    "下载内容不是有效的 DMG 镜像",
                )?;
            } else {
                let header = read_exact_at(&mut file, 0, 4)?;
                require(
                    header.as_slice() == [0x50, 0x4b, 0x03, 0x04],
                    "下载内容不是有效的 ZIP 压缩包",
                )?;
            }
            return Ok(path);
        }
        require(self.platform == "windows", "当前平台请使用浏览器更新")?;
        let length = file.metadata().map_err(|_| read_error())?.len();
        let header = read_exact_at(&mut file, 0, 4)?;
        let zip = lower_name.ends_with(".zip");
        let valid_header = header.len() == 4
            && if zip {
                header.as_slice() == [0x50, 0x4b, 0x03, 0x04]
            } else {
                header[0] == 0x4d && header[1] == 0x5a
            };
        require(
            valid_header,
            "下载内容不是有效的安装包，请重试或使用浏览器更新",
        )?;
        if !zip {
            // Reject HTML or other data renamed to .exe, including an MZ prefix
            // without a valid portable-executable header.
            let offset_bytes = read_exact_at(&mut file, 0x3c, 4)?;
            require(offset_bytes.len() == 4, "安装包不完整，请重新下载")?;
            let offset = u32::from_le_bytes([
                offset_bytes[0],
                offset_bytes[1],
                offset_bytes[2],
                offset_bytes[3],
            ]) as u64;
            require(
                offset >= 64 && offset + 4 <= length,
                "安装包格式有误",
            )?;
            let signature = read_exact_at(&mut file, offset, 4)?;
            require(signature.as_slice() == b"PE\0\0", "安装包格式有误")?;
        }
        Ok(path)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AppUpdateStageSnapshot {
    pub key: String,
    pub busy: bool,
    pub stage: String,
    pub error: Option<String>,
}

pub fn update_package_sha256_matches(value: &str) -> bool {
    let value = value.trim();
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// GitHub release update source
// ---------------------------------------------------------------------------

struct CheckState {
    last_attempt: Option<DateTime<Utc>>,
    next_attempt: Option<DateTime<Utc>>,
    latest: Option<RemoteUpdate>,
    failure: Option<String>,
}

pub struct GitHubUpdateService {
    platform: String,
    architecture: String,
    repository: String,
    http: JsonHttp,
    clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    state: tokio::sync::Mutex<CheckState>,
    fetch_gate: tokio::sync::Mutex<()>,
    closed: AtomicBool,
}

impl GitHubUpdateService {
    pub const BUILD_REPOSITORY: &'static str = "";
    pub const REFRESH_INTERVAL: Duration = GITHUB_REFRESH_INTERVAL;
    pub const FAILURE_INTERVAL: Duration = GITHUB_FAILURE_INTERVAL;

    pub fn new(
        platform: impl Into<String>,
        architecture: impl Into<String>,
        repository: impl Into<String>,
        http: JsonHttp,
    ) -> Self {
        Self {
            platform: platform.into(),
            architecture: architecture.into(),
            repository: repository.into(),
            http,
            clock: Arc::new(Utc::now),
            state: tokio::sync::Mutex::new(CheckState {
                last_attempt: None,
                next_attempt: None,
                latest: None,
                failure: None,
            }),
            fetch_gate: tokio::sync::Mutex::new(()),
            closed: AtomicBool::new(false),
        }
    }

    pub fn with_clock(
        mut self,
        clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    ) -> Self {
        self.clock = clock;
        self
    }

    /// Best-effort host architecture matching Dart `runtimeArchitecture`.
    pub fn runtime_architecture() -> &'static str {
        match std::env::consts::ARCH {
            "aarch64" | "arm64" => "arm64",
            "x86_64" => "x64",
            "arm" => "arm",
            "x86" | "i686" => "x86",
            _ => "unsupported",
        }
    }

    pub fn platform(&self) -> &str {
        &self.platform
    }

    pub fn architecture(&self) -> &str {
        &self.architecture
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn configured(&self) -> bool {
        static REPOSITORY: OnceLock<Regex> = OnceLock::new();
        let repository = REPOSITORY.get_or_init(|| {
            Regex::new(
                r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$",
            )
            .unwrap()
        });
        matches!(self.platform.as_str(), "android" | "windows" | "macos")
            && matches!(self.architecture.as_str(), "arm64" | "x64" | "arm" | "x86")
            && repository.is_match(&self.repository)
    }

    async fn fetch_release_text(&self, url: &str) -> AppResult<String> {
        let headers = wenxi_http::headers(&[
            ("Accept", "application/vnd.github+json"),
            ("User-Agent", "AsterLink"),
            ("Cache-Control", "no-cache"),
        ]);
        let response = self.http.get(url, &headers).await?;
        if response.status == 404 {
            return Err(AppError::new("配置服务未返回完整文件").status(404));
        }
        if response.status != 200 {
            return Err(
                AppError::new("配置服务未返回完整文件").status(response.status)
            );
        }
        if response.body.chars().count() > RemoteControlConfig::MAX_BYTES
            || response.body.len() > RemoteControlConfig::MAX_BYTES
        {
            return Err(AppError::new("配置文件超过 256 KiB"));
        }
        Ok(response.body)
    }

    async fn check_remote(&self) -> AppResult<Option<RemoteUpdate>> {
        let url = format!(
            "https://api.github.com/repos/{}/releases/latest",
            self.repository
        );
        let text = match self.fetch_release_text(&url).await {
            Ok(text) => Some(text),
            Err(error) if error.status == Some(404) => None,
            Err(error) => return Err(error),
        };
        let mut latest = match &text {
            Some(text) => GitHubReleaseParser::parse(
                text,
                &self.repository,
                &self.platform,
                &self.architecture,
            )?,
            None => None,
        };
        if let (Some(text), Some(update)) = (&text, &latest) {
            if update.package_sha256.is_empty() {
                if let Some(manifest) =
                    GitHubReleaseParser::checksum_url(text, &update.download_url)?
                {
                    let manifest_text = self.fetch_release_text(manifest.as_str()).await?;
                    let file_name = update
                        .download_url
                        .path_segments()
                        .and_then(|segments| segments.last())
                        .unwrap_or("")
                        .to_string();
                    let digest =
                        GitHubReleaseParser::checksum_for(&manifest_text, &file_name)?;
                    latest = Some(
                        RemoteUpdate::new(
                            update.version.clone(),
                            update.build,
                            update.download_url.clone(),
                            update.notes.clone(),
                        )
                        .with_release_key(update.release_key.clone())
                        .with_package_sha256(digest)
                        .with_package_size(update.package_size),
                    );
                }
            }
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::new("GitHub 更新检查已关闭"));
        }
        Ok(latest)
    }

    pub async fn check(&self, force: bool) -> AppResult<Option<RemoteUpdate>> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::new("GitHub 更新检查已关闭"));
        }
        if !self.configured() {
            return Err(AppError::new("GitHub 更新来源未配置"));
        }
        let _gate = self.fetch_gate.lock().await;
        let now = (self.clock)();
        {
            let state = self.state.lock().await;
            if !force {
                if let (Some(last), Some(next)) = (state.last_attempt, state.next_attempt) {
                    if now >= last && now < next {
                        return match &state.failure {
                            Some(failure) => Err(AppError::new(failure.clone())),
                            None => Ok(state.latest.clone()),
                        };
                    }
                }
            }
        }
        {
            let mut state = self.state.lock().await;
            state.last_attempt = Some(now);
        }
        let result = self.check_remote().await;
        let finished_at = (self.clock)();
        let mut state = self.state.lock().await;
        match result {
            Ok(latest) => {
                state.latest = latest.clone();
                state.failure = None;
                state.next_attempt = Some(finished_at + GITHUB_REFRESH_INTERVAL);
                Ok(latest)
            }
            Err(error) => {
                if !self.closed.load(Ordering::SeqCst) {
                    state.failure = Some(error.message.clone());
                    state.next_attempt = Some(finished_at + GITHUB_FAILURE_INTERVAL);
                }
                Err(error)
            }
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// Timeout used by Dart's GitHub fetcher (8 seconds). Exposed for callers that
/// wrap the HTTP client with their own deadline.
pub fn github_update_timeout() -> StdDuration {
    StdDuration::from_secs(8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;
    use wenxi_core::models::CloudPlatform;

    fn make_update(url: &str, sha: &str, size: i64) -> RemoteUpdate {
        let mut update = RemoteUpdate::new(
            "2.4.5",
            245,
            Url::parse(url).unwrap(),
            "notes",
        );
        update.package_sha256 = sha.to_string();
        update.package_size = size;
        update
    }

    #[test]
    fn key_depends_on_platform_version_and_integrity() {
        let service = AppUpdateService::new("android");
        let first = make_update("https://example.com/app.apk", &"a".repeat(64), 100);
        let key = service.key_for(&first);
        assert_eq!(key.len(), 64);
        assert_eq!(key, service.key_for(&first));
        let mut changed = first.clone();
        changed.version = "2.4.6".into();
        assert_ne!(key, service.key_for(&changed));
        let windows = AppUpdateService::new("windows");
        assert_ne!(key, windows.key_for(&first));
    }

    #[test]
    fn package_names_follow_platform_rules() {
        assert!(supports_name("app.apk", "android"));
        assert!(!supports_name("app.zip", "android"));
        assert!(supports_name("app.dmg", "macos"));
        assert!(supports_name("app.zip", "macos"));
        assert!(supports_name("app.exe", "windows"));
        assert!(supports_name("app.zip", "windows"));
        assert_eq!(
            require_package_name("app.zip", "android")
                .unwrap_err()
                .message,
            "安卓更新链接必须是单个 APK 安装包"
        );
    }

    #[tokio::test]
    async fn resolves_direct_package_with_checksum() {
        let sha = "A".repeat(64);
        let service = AppUpdateService::new("android");
        let update = make_update("https://example.com/downloads/app-2.4.5.apk", &sha, 1234);
        let spec = service.resolve(&update).await.unwrap();
        assert_eq!(spec.file_name, "app-2.4.5.apk");
        assert_eq!(spec.expected_size, 1234);
        assert_eq!(spec.checksum_type.as_deref(), Some("sha256"));
        assert_eq!(spec.checksum_value.as_deref(), Some("a".repeat(64).as_str()));
        assert!(spec.app_update_key.is_none());

        let unsupported = make_update("https://example.com/downloads/app.txt", &sha, 0);
        assert_eq!(
            service.resolve(&unsupported).await.unwrap_err().message,
            "此地址不是可识别的安装包直链或已支持的网盘分享，请使用浏览器更新"
        );
    }

    #[tokio::test]
    async fn windows_requires_integrity_and_reports_missing_source() {
        let service = AppUpdateService::new("windows");
        let update = make_update("https://example.com/app.exe", "", 0);
        assert_eq!(
            service.resolve(&update).await.unwrap_err().message,
            "此更新缺少安装包完整性校验信息，请使用浏览器更新"
        );
        assert!(service.require_integrity(&update).is_err());
        assert!(service
            .require_integrity(&make_update("https://example.com/app.exe", &"b".repeat(64), 10))
            .is_ok());

        let github = GitHubUpdateService::new("android", "arm64", "", JsonHttp::new());
        assert!(!github.configured());
        assert_eq!(
            github.check(true).await.unwrap_err().message,
            "GitHub 更新来源未配置"
        );
        let configured = GitHubUpdateService::new(
            "android",
            "arm64",
            "z7786/wenxi",
            JsonHttp::new(),
        );
        assert!(configured.configured());
        assert!(!GitHubUpdateService::new("linux", "x64", "z7786/wenxi", JsonHttp::new())
            .configured());
    }

    #[test]
    fn verifies_downloaded_package_digest_and_size() {
        let dir = std::env::temp_dir().join(format!("wenxi-update-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.apk");
        std::fs::write(&path, b"hello").unwrap();
        let digest = sha256_hex(b"hello");
        let service = AppUpdateService::new("android");
        let update = make_update("https://example.com/app.apk", &digest, 5);
        let mut spec = DownloadSpec::new("https://example.com/app.apk", "app.apk");
        spec.expected_size = 5;
        let mut task = DownloadTask::new("t1", spec, 0);
        task.total = 5;
        task.saved_path = Some(path.to_string_lossy().to_string());
        assert!(service.verify_downloaded_package(&update, &task).is_ok());

        let wrong = make_update("https://example.com/app.apk", &"c".repeat(64), 5);
        assert_eq!(
            service
                .verify_downloaded_package(&wrong, &task)
                .unwrap_err()
                .message,
            "安装包完整性校验失败，请重新下载或使用浏览器更新"
        );
        let mut wrong_size = update.clone();
        wrong_size.package_size = 6;
        assert_eq!(
            service
                .verify_downloaded_package(&wrong_size, &task)
                .unwrap_err()
                .message,
            "安装包大小不一致，请重新下载"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cloud_platform_is_not_confused_with_update_platform() {
        // Keeps the import list honest for downstream callers that need the
        // platform type alongside update checks.
        let _ = CloudPlatform::Quark;
        // Dart maps the host Abi at runtime; assert the host mapping instead
        // of hard-coding one architecture.
        let architecture = GitHubUpdateService::runtime_architecture();
        match std::env::consts::ARCH {
            "aarch64" | "arm64" => assert_eq!(architecture, "arm64"),
            "x86_64" => assert_eq!(architecture, "x64"),
            "arm" => assert_eq!(architecture, "arm"),
            "x86" | "i686" => assert_eq!(architecture, "x86"),
            _ => assert_eq!(architecture, "unsupported"),
        }
    }
}
