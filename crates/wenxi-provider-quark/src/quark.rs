//! Port of `lib/data/providers/quark.dart`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use wenxi_core::error::AppResult;
use wenxi_core::json::Json;
use wenxi_core::models::{
    BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform, Credential,
    DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::CredentialStore;
use wenxi_http::JsonHttp;

use crate::cloud::{
    cloud_account, cloud_list_entry, cloud_open_personal, cloud_open_share, cloud_session,
    prepare_download, prefers_mobile, prepare_stream, try_share_download, CloudShared,
    DirectShareDownloadFn, NowFn, ProtocolOps, Session, StageCleanupFn, StreamResolver,
};
use crate::quark_mobile_transfer::{
    MobileError, QuarkMobileTransfer, QuarkTransferDevice,
};
use crate::quark_playback::QuarkPlaybackSource;
use crate::quark_uc::{
    create_folder_op, create_share_op, delete_op, move_op, prepare_file_inner, rename_op,
    resolve_file_default, save_shared_files_default, save_share_op,
};

pub const WEB_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 QuarkPC/6.0.8.649";
pub const CLOUD_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) quark-cloud-drive/2.5.20 Chrome/100.0.4896.160 Electron/18.3.5.12-a038f7b798 Safari/537.36 Channel/pckk_other_ch";

pub struct QuarkConnector {
    shared: Arc<CloudShared>,
    mobile: QuarkMobileTransfer,
    playback: QuarkPlaybackSource,
}

impl QuarkConnector {
    pub fn new(http: JsonHttp) -> Self {
        let now: NowFn = Arc::new(|| chrono::Utc::now().timestamp_millis());
        let task_delay = Duration::from_millis(750);
        let shared = Arc::new(CloudShared {
            platform: CloudPlatform::Quark,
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
        let mobile = QuarkMobileTransfer::new(
            http,
            QuarkTransferDevice::unsupported(),
            now,
            task_delay,
        );
        Self {
            shared,
            mobile,
            playback: QuarkPlaybackSource::new(),
        }
    }

    pub fn with_store(mut self, store: Arc<dyn CredentialStore>) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("connector not shared yet")
            .store = Some(store);
        self
    }

    pub fn with_task_delay(mut self, delay: Duration) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("connector not shared yet")
            .task_delay = delay;
        self.mobile.task_delay = delay;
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
            .now = now.clone();
        self.mobile.now = now;
        self
    }

    pub fn with_direct_share_download_enabled(mut self, enabled: DirectShareDownloadFn) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("connector not shared yet")
            .direct_share_download_enabled = Some(enabled);
        self
    }

    pub fn with_transfer_device(mut self, device: QuarkTransferDevice) -> Self {
        self.mobile.device = device;
        self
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

    /// `QuarkUcConnector.prepareStream`.
    #[allow(dead_code)]
    pub(crate) async fn prepare_stream(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: &Credential,
        resolve: StreamResolver,
        for_playback: bool,
    ) -> AppResult<DownloadSpec> {
        prepare_stream(self, session, file, credential, resolve, for_playback).await
    }

}

#[async_trait]
impl ProtocolOps for QuarkConnector {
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
        if for_playback {
            self.playback.resolve(ctx, fid, name).await
        } else {
            resolve_file_default(self, ctx, fid, name, cookie, for_playback).await
        }
    }

    async fn save_shared_files(
        &self,
        ctx: &mut Session,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        cookie: &str,
    ) -> AppResult<Vec<String>> {
        if self.mobile.device.supported() && prefers_mobile(session) {
            ctx.checkpoint().await?;
            match self.mobile.save(ctx, session, files, target).await {
                Ok(ids) => return Ok(ids),
                Err(MobileError::Unavailable { .. }) => {
                    ctx.checkpoint().await?;
                }
                Err(other) => return Err(other.into_app()),
            }
        }
        save_shared_files_default(self, ctx, session, files, target, cookie).await
    }
}

#[async_trait]
impl CloudConnector for QuarkConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Quark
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
        let mut fresh_session = session.clone();
        let mut fresh_file = file.clone();
        let direct = self.shared.direct_share_download_enabled.clone();
        let guest_enabled = credential.is_none()
            || direct.as_ref().map(|enabled| enabled(false)).unwrap_or(true);
        let account_enabled = credential.is_some()
            && direct.as_ref().map(|enabled| enabled(true)).unwrap_or(true);
        let direct_spec = try_share_download(
            self,
            &mut fresh_session,
            &mut fresh_file,
            credential,
            guest_enabled,
            account_enabled,
            None,
        )
        .await?;
        if let Some(spec) = direct_spec {
            return Ok(spec);
        }
        prepare_download(self, &fresh_session, &fresh_file, credential, false).await
    }

    async fn playback(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        prepare_download(self, session, file, credential, true).await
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
