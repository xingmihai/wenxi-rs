//! Port of `lib/data/providers/uc.dart`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use wenxi_core::download_network_policy::DownloadNetworkPolicy;
use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::file_types::{file_kind, FileKind};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform, Credential,
    DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::CredentialStore;
use wenxi_http::JsonHttp;

use crate::cloud::{
    cloud_account, cloud_list_entry, cloud_open_personal, cloud_open_share, cloud_session,
    prepare_download, prepare_stream as cloud_prepare_stream, probe_download, try_share_download,
    CloudShared, DirectShareDownloadFn, NowFn, ProtocolOps, Session, StageCleanupFn, StreamResolver,
    UC_ORIGINAL_CONTENT_MISMATCH,
};
use crate::hls::HlsPlaylist;
use crate::quark_uc::{
    create_folder_op, create_share_op, delete_op, move_op, prepare_file_inner, rename_op,
    resolve_file_default, save_shared_files_default, save_share_op,
};
use crate::uc_tv::{UcTvAuthorization, UcTvService};
use crate::uc_video_download::{label_for, resolution_rank, UcVideoDownload};

pub const WEB_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
pub const CLOUD_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) uc-cloud-drive/1.6.1 Chrome/100.0.4896.160 Electron/18.3.5.16-b62cf9c50d Safari/537.36 Channel/ucpan_other_ch";

pub struct UcConnector {
    shared: Arc<CloudShared>,
    tv: Arc<UcTvService>,
}

impl UcConnector {
    pub fn new(http: JsonHttp) -> Self {
        let now: NowFn = Arc::new(|| chrono::Utc::now().timestamp_millis());
        let task_delay = Duration::from_millis(750);
        let shared = Arc::new(CloudShared {
            platform: CloudPlatform::Uc,
            transport: http.clone(),
            store: None,
            web_ua: WEB_UA.to_string(),
            api_ua: CLOUD_UA.to_string(),
            now: now.clone(),
            task_delay,
            stage_cleanup: None,
            direct_share_download_enabled: None,
            temp_root_gate: tokio::sync::Mutex::new(()),
            refresh_gate: tokio::sync::Mutex::new(()),
        });
        let tv = Arc::new(UcTvService::new(http, None, now));
        Self { shared, tv }
    }

    fn rebuild_tv(&mut self) {
        self.tv = Arc::new(UcTvService::new(
            self.shared.transport.clone(),
            self.shared.store.clone(),
            self.shared.now.clone(),
        ));
    }

    pub fn with_store(mut self, store: Arc<dyn CredentialStore>) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("connector not shared yet")
            .store = Some(store);
        self.rebuild_tv();
        self
    }

    pub fn with_task_delay(mut self, delay: Duration) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("connector not shared yet")
            .task_delay = delay;
        self
    }

    pub fn with_stage_cleanup(mut self, cleanup: StageCleanupFn) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("connector not shared yet")
            .stage_cleanup = Some(cleanup);
        self
    }

    pub fn with_now(mut self, now: NowFn) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("connector not shared yet")
            .now = now;
        self.rebuild_tv();
        self
    }

    pub fn with_direct_share_download_enabled(mut self, enabled: DirectShareDownloadFn) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("connector not shared yet")
            .direct_share_download_enabled = Some(enabled);
        self
    }

    pub fn tv(&self) -> &Arc<UcTvService> {
        &self.tv
    }

    /// `UcConnector.downloadPlayable`: explicit alternative to original-file
    /// download, using web playback permissions.
    pub async fn download_playable(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
        resolution: Option<&str>,
    ) -> AppResult<DownloadSpec> {
        let public_route = session.mode == BrowseMode::Share
            && session.meta("publicShareParser") == "remote";
        require(
            !public_route && !file.is_directory && file_kind(&file.name, false) == FileKind::Video,
            "此功能仅支持 UC 视频文件",
        )?;
        let Some(credential) = credential else {
            return Err(AppError::login_required(
                "请先登录 UC 网盘，再下载可播放版本",
            ));
        };
        require(
            resolution.is_none() || resolution.and_then(label_for).is_some(),
            "UC 下载画质信息无效，请重新选择",
        )?;
        let shared = self.shared.clone();
        let file_clone = file.clone();
        let resolution_owned = resolution.map(|value| value.to_string());
        let resolve: StreamResolver = Arc::new(move |ctx, fid| {
            let shared = shared.clone();
            let file = file_clone.clone();
            let resolution = resolution_owned.clone();
            Box::pin(async move {
                resolve_playable_video(
                    &shared,
                    ctx,
                    &fid,
                    &file,
                    resolution.as_deref(),
                )
                .await
            })
        });
        cloud_prepare_stream(self, session, file, credential, resolve, false).await
    }

    /// `QuarkUcConnector.prepareFile`.
    #[allow(dead_code)]
    pub(crate) async fn prepare_file(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
        for_playback: bool,
    ) -> AppResult<DownloadSpec> {
        let mut ctx = cloud_session(&self.shared, credential, &session.meta("cookie"))?;
        prepare_file_inner(
            self,
            &mut ctx,
            session,
            file,
            credential,
            for_playback,
            None,
        )
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn prepare_stream(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: &Credential,
        resolve: StreamResolver,
        for_playback: bool,
    ) -> AppResult<DownloadSpec> {
        cloud_prepare_stream(self, session, file, credential, resolve, for_playback).await
    }

    pub async fn begin_tv_authorization(&self) -> AppResult<UcTvAuthorization> {
        self.tv.begin_authorization().await
    }

    pub async fn poll_tv_authorization(
        &self,
        authorization: &UcTvAuthorization,
    ) -> AppResult<bool> {
        self.tv.poll_authorization(authorization).await
    }

    fn account_checkpoint(&self, bound_revision: Option<i64>) -> AppResult<()> {
        self.shared.transport.checkpoint()?;
        if let Some(revision) = bound_revision {
            let current = self
                .tv
                .store
                .as_ref()
                .and_then(|store| store.credential(CloudPlatform::Uc));
            require(
                current.map(|value| value.updated_at) == Some(revision),
                "UC 账号已变化，请重新打开文件列表",
            )?;
        }
        Ok(())
    }

    async fn guest_download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
    ) -> AppResult<DownloadSpec> {
        let mut fresh_session = session.clone();
        let mut fresh_file = file.clone();
        let direct = try_share_download(
            self,
            &mut fresh_session,
            &mut fresh_file,
            None,
            true,
            false,
            None,
        )
        .await?;
        match direct {
            Some(spec) => Ok(spec),
            None => Err(AppError::login_required(
                "UC 此文件不支持游客下载，请登录后重试",
            )),
        }
    }

    async fn account_download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        let mut authorized: Option<Credential> = None;
        if !file.is_directory && UcTvService::authorized(credential) {
            let expected = credential.unwrap();
            match self.tv.ensure_authorized(expected).await {
                Ok(current) => authorized = Some(current),
                Err(error) if error.kind == ErrorKind::UcTvAuthorizationRequired => {
                    self.shared.transport.checkpoint()?;
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(current) = authorized {
            let tv = self.tv.clone();
            let current_clone = current.clone();
            let file_clone = file.clone();
            let resolve: StreamResolver = Arc::new(move |_ctx, fid| {
                let tv = tv.clone();
                let current = current_clone.clone();
                let file = file_clone.clone();
                Box::pin(async move { tv.download(&current, &fid, &file).await })
            });
            return cloud_prepare_stream(self, session, file, &current, resolve, false).await;
        }
        match prepare_download(self, session, file, credential, false).await {
            Ok(spec) => Ok(spec),
            Err(error) if error.message == UC_ORIGINAL_CONTENT_MISMATCH => {
                Err(AppError::uc_authorization_required(format!(
                    "{}。可尝试「TV 播放授权」后重试原文件，或选择「下载可播放版本」",
                    error.message
                )))
            }
            Err(error) => Err(error),
        }
    }
}

fn hls_track(item: &Json) -> bool {
    let info = item.obj("video_info");
    let supports = matches!(
        item.str("supports_format").as_str(),
        "m3u8" | "fmp4" | "fmp4_av" | "p_qv"
    );
    let format = info.str("format") == "m3u8" || info.str("file_format") == "m3u8";
    let url_ok = url::Url::parse(&info.str("url"))
        .ok()
        .map(|u| u.path().to_lowercase().ends_with(".m3u8"))
        .unwrap_or(false);
    supports && format && url_ok
}

fn accessible_flag(item: &Json) -> bool {
    match item.get("accessable") {
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_f64() == Some(1.0),
        Some(Value::String(value)) => value == "true" || value == "1",
        _ => false,
    }
}

fn regex_00_total() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"^bytes 0-0/(\d+)$").unwrap())
}

async fn resolve_playable_video(
    shared: &Arc<CloudShared>,
    ctx: &mut Session,
    fid: &str,
    file: &CloudFile,
    resolution: Option<&str>,
) -> AppResult<DownloadSpec> {
    let data = ctx
        .post(
            "file/v2/play",
            &json!({
                "fid": fid,
                "resolutions": "low,normal,high,super,2k,4k",
                "supports": "fmp4_av,m3u8",
            }),
            "",
            &[],
        )
        .await?;
    ctx.checkpoint().await?;
    let same_file = (data.str("fid").is_empty() || data.str("fid") == fid)
        && (file.size <= 0 || data.integer("size") <= 0 || data.integer("size") == file.size);
    require(
        same_file,
        "UC 返回的视频与所选文件不一致，请刷新列表后重试",
    )?;
    let mut choices: Vec<Json> = data
        .list("video_list")
        .into_iter()
        .filter(|item| {
            let info = item.obj("video_info");
            let chosen_resolution = item.str("resolution");
            accessible_flag(item)
                && label_for(&chosen_resolution).is_some()
                && (resolution.is_none() || Some(chosen_resolution.as_str()) == resolution)
                && item.str_or("trans_status", "success") == "success"
                && (item.str("supports_format") == "mp4" || hls_track(item))
                && info.str_or("hls_type", "none") == "none"
                && !info.str("url").is_empty()
        })
        .collect();
    choices.sort_by(|a, b| {
        let rank_a = resolution_rank(&a.str("resolution")).unwrap_or(0);
        let rank_b = resolution_rank(&b.str("resolution")).unwrap_or(0);
        rank_b.cmp(&rank_a)
    });
    require(
        !choices.is_empty(),
        if resolution.is_none() {
            "UC 暂未提供可下载的可播放版本，请稍后重试或尝试原文件下载"
        } else {
            "UC 原选画质已不可用，无法续传；请重新选择可播放版本"
        },
    )?;
    let chosen = &choices[0];
    let info = chosen.obj("video_info");
    let address = info.str("url");
    let parsed = url::Url::parse(&address).ok();
    let valid_url = parsed
        .as_ref()
        .map(|u| {
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.host_str()
                    .map(|h| h == "uc.cn" || h.ends_with(".uc.cn"))
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    require(valid_url, "UC 未返回有效的可播放版本下载地址")?;
    let mut download_headers = ctx.headers("", false);
    download_headers.insert("Accept-Encoding".to_string(), "identity".to_string());
    let mut format = "mp4".to_string();
    let mut policy: Option<DownloadNetworkPolicy> = None;
    if hls_track(chosen) {
        let created = DownloadNetworkPolicy::from_json(&{
            let mut map = Json::new();
            map.insert("hosts".to_string(), json!(["uc.cn", "*.uc.cn"]));
            map.insert("schemes".to_string(), json!(["https"]));
            map.insert("ports".to_string(), json!([443]));
            map
        })?;
        created.checked_url(&address)?;
        let playlist = probe_download(
            shared,
            &address,
            &download_headers,
            false,
            512 * 1024,
        )
        .await?;
        require(
            playlist.successful()
                && matches!(
                    playlist.header("content-encoding").to_lowercase().as_str(),
                    "" | "identity"
                ),
            format!("UC 可播放版本连接失败（HTTP {}），请重试", playlist.status),
        )?;
        require(
            !playlist.body.contains("#EXT-X-STREAM-INF")
                && playlist.body.trim_end().ends_with("#EXT-X-ENDLIST"),
            "UC 视频播放列表不完整或格式不支持，请稍后重试",
        )?;
        let media = HlsPlaylist::media(&address, &playlist.body)?;
        for url in &media.urls {
            created.checked_url(url)?;
        }
        format = if media.fragmented_mp4 {
            "hls_mp4".to_string()
        } else {
            "hls_ts".to_string()
        };
        policy = Some(created);
    }
    let mut quality_json = Json::new();
    quality_json.insert(
        "resolution".to_string(),
        json!(chosen.str("resolution")),
    );
    quality_json.insert(
        "width".to_string(),
        info.get("width").cloned().unwrap_or(Value::Null),
    );
    quality_json.insert(
        "height".to_string(),
        info.get("height").cloned().unwrap_or(Value::Null),
    );
    quality_json.insert(
        "size".to_string(),
        info.get("size").cloned().unwrap_or(Value::Null),
    );
    quality_json.insert("format".to_string(), json!(format));
    let quality = UcVideoDownload::from_json(&quality_json)?;
    if !quality.segmented() {
        let probe = probe_download(shared, &address, &download_headers, false, 1).await?;
        require(
            probe.successful(),
            format!("UC 可播放版本连接失败（HTTP {}），请重试", probe.status),
        )?;
        let range = regex_00_total()
            .captures(&probe.header("content-range"))
            .and_then(|caps| caps.get(1))
            .and_then(|m| m.as_str().parse::<i64>().ok());
        let length = probe
            .header("content-length")
            .parse::<i64>()
            .ok();
        let total = if probe.status == 206
            && range.is_some()
            && (length.is_none() || length == Some(1))
        {
            range
        } else if probe.status == 200 {
            length
        } else {
            None
        };
        let encoding = probe.header("content-encoding").to_lowercase();
        require(
            (encoding.is_empty() || encoding == "identity") && total == Some(quality.size),
            "UC 可播放版本的实际大小不一致，请重新获取下载链接",
        )?;
    }
    let source = {
        let mut map = Json::new();
        map.insert("ucVideo".to_string(), Value::Object(quality.to_json()));
        Some(as_json(&Value::Object(map)))
    };
    Ok(DownloadSpec {
        url: address,
        file_name: quality.file_name(&file.name),
        expected_size: if quality.segmented() { 0 } else { quality.size },
        headers: download_headers,
        source,
        network_policy: policy,
        ..Default::default()
    })
}

#[async_trait]
impl ProtocolOps for UcConnector {
    fn shared(&self) -> &Arc<CloudShared> {
        &self.shared
    }

    async fn resolve_file(
        &self,
        ctx: &mut Session,
        fid: &str,
        name: &str,
        cookie: &str,
        for_playback: bool,
    ) -> AppResult<Json> {
        resolve_file_default(self, ctx, fid, name, cookie, for_playback).await
    }

    async fn save_shared_files(
        &self,
        ctx: &mut Session,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        cookie: &str,
    ) -> AppResult<Vec<String>> {
        save_shared_files_default(self, ctx, session, files, target, cookie).await
    }
}

#[async_trait]
impl CloudConnector for UcConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Uc
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        cloud_account(&self.shared, credential).await
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        cloud_open_share(&self.shared, link, credential).await
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        cloud_open_personal(&self.shared, credential)
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        cloud_list_entry(self, session, parent_id, credential).await
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        if session.mode != BrowseMode::Share {
            return self.account_download(session, file, credential).await;
        }
        require(!file.is_directory, "文件夹不能直接下载")?;
        let Some(credential) = credential else {
            return self.guest_download(session, file).await;
        };
        let owner = self
            .tv
            .store
            .as_ref()
            .and_then(|store| store.credential(CloudPlatform::Uc));
        let bound_revision = match &owner {
            Some(owner) if owner.same_as(credential) => Some(owner.updated_at),
            _ => None,
        };
        match self.account_download(session, file, Some(credential)).await {
            Ok(spec) => Ok(spec),
            Err(error) => {
                self.account_checkpoint(bound_revision)?;
                let direct_enabled = self
                    .shared
                    .direct_share_download_enabled
                    .as_ref()
                    .map(|enabled| enabled(false))
                    .unwrap_or(true);
                if !direct_enabled {
                    return Err(error);
                }
                match self.guest_download(session, file).await {
                    Ok(guest) => {
                        self.account_checkpoint(bound_revision)?;
                        Ok(guest)
                    }
                    Err(_) => {
                        self.account_checkpoint(bound_revision)?;
                        Err(error)
                    }
                }
            }
        }
    }

    async fn playback(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        if file_kind(&file.name, false) != FileKind::Video {
            return prepare_download(self, session, file, credential, true).await;
        }
        let Some(credential) = credential else {
            return Err(AppError::login_required(
                "请先完成 UC 网页登录，再授权 TV 播放",
            ));
        };
        let current = self.tv.ensure_authorized(credential).await?;
        let tv = self.tv.clone();
        let current_clone = current.clone();
        let name = file.name.clone();
        let resolve: StreamResolver = Arc::new(move |_ctx, fid| {
            let tv = tv.clone();
            let current = current_clone.clone();
            let name = name.clone();
            Box::pin(async move { tv.playback(&current, &fid, &name).await })
        });
        cloud_prepare_stream(self, session, file, &current, resolve, true).await
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        let mut ctx = cloud_session(&self.shared, Some(credential), "")?;
        create_folder_op(self, &mut ctx, session, parent, name, credential).await
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        let mut ctx = cloud_session(&self.shared, Some(credential), "")?;
        rename_op(self, &mut ctx, session, file, name, credential).await
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        let mut ctx = cloud_session(&self.shared, Some(credential), "")?;
        move_op(self, &mut ctx, session, files, target, credential).await
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        let mut ctx = cloud_session(&self.shared, Some(credential), "")?;
        delete_op(self, &mut ctx, session, files, credential).await
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        let mut ctx = cloud_session(&self.shared, Some(credential), "")?;
        create_share_op(self, &mut ctx, session, files, options, credential).await
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        let mut ctx = cloud_session(&self.shared, Some(credential), "")?;
        save_share_op(self, &mut ctx, session, files, target, credential).await
    }
}
