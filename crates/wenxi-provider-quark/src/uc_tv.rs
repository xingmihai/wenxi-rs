//! Port of `lib/data/providers/uc_tv.dart`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::json::JsonExt;
use wenxi_core::models::{
    new_id, CloudFile, CloudPlatform, Credential, DownloadSpec,
};
use wenxi_core::CredentialStore;
use wenxi_http::JsonHttp;

use crate::cloud::NowFn;
use crate::uc_tv_protocol::{UcTvProtocol, UcTvQrCode, UcTvTokens};
use crate::util::{parse_i64_opt, plausible};

pub const UC_TV_AUTHORIZATION_REQUIRED_MESSAGE: &str =
    "请先扫码授权 UC TV 播放，并使用与网页登录相同的 UC 账号";

const KEYS: [&str; 7] = [
    "tv_access_token",
    "tv_refresh_token",
    "tv_access_token_expires_at",
    "tv_device_id",
    "tv_grant_id",
    "tv_status",
    "tv_nickname",
];

pub struct UcTvAuthorization {
    pub qr: UcTvQrCode,
    pub device: String,
    pub owner: Credential,
    pub generation: i64,
    pub grant: String,
    polling: AtomicBool,
    complete: AtomicBool,
}

impl UcTvAuthorization {
    fn new(qr: UcTvQrCode, device: String, owner: Credential, generation: i64) -> Self {
        Self {
            qr,
            device,
            owner,
            generation,
            grant: new_id(),
            polling: AtomicBool::new(false),
            complete: AtomicBool::new(false),
        }
    }
}

/// TV grants belong to the current explicit web login. Automatic Cookie/token
/// renewal preserves its revision; another web login drops the TV fields.
pub struct UcTvService {
    pub store: Option<Arc<dyn CredentialStore>>,
    pub protocol: UcTvProtocol,
    refresh_gate: tokio::sync::Mutex<()>,
    authorization_generation: AtomicI64,
}


impl UcTvService {
    pub fn new(http: JsonHttp, store: Option<Arc<dyn CredentialStore>>, now: NowFn) -> Self {
        Self {
            store,
            protocol: UcTvProtocol::new(http, now),
            refresh_gate: tokio::sync::Mutex::new(()),
            authorization_generation: AtomicI64::new(0),
        }
    }

    fn now_ms(&self) -> i64 {
        (self.protocol.now)()
    }

    pub fn authorized(credential: Option<&Credential>) -> bool {
        let Some(credential) = credential else {
            return false;
        };
        !credential.primary().is_empty()
            && credential.field("tv_status") != "expired"
            && !credential.field("tv_grant_id").is_empty()
            && UcTvProtocol::valid_device(&credential.field("tv_device_id"))
            && (UcTvProtocol::valid_secret(&credential.field("tv_access_token"))
                || UcTvProtocol::valid_secret(&credential.field("tv_refresh_token")))
    }

    pub fn status(credential: Option<&Credential>) -> String {
        if Self::authorized(credential) {
            "已授权 · 自动选择最高可用画质".to_string()
        } else if credential.map(|c| c.field("tv_status") == "expired").unwrap_or(false) {
            "授权已失效 · 请重新扫码".to_string()
        } else {
            "未授权 · 扫码后可使用 TV 播放".to_string()
        }
    }

    fn owner(&self, expected: &Credential) -> AppResult<Credential> {
        self.protocol.http.checkpoint()?;
        let current = match &self.store {
            None => Some(expected.clone()),
            Some(store) => store.credential(CloudPlatform::Uc),
        };
        match current {
            Some(current)
                if current.updated_at == expected.updated_at && current.label == expected.label =>
            {
                Ok(current)
            }
            _ => Err(AppError::new("UC 账号已变化，请重新打开授权页面或文件列表")),
        }
    }

    fn grant(&self, expected: &Credential) -> AppResult<Credential> {
        let current = self.owner(expected)?;
        if !Self::authorized(Some(&current)) {
            return Err(AppError::uc_authorization_required(
                UC_TV_AUTHORIZATION_REQUIRED_MESSAGE,
            ));
        }
        require(
            current.field("tv_grant_id") == expected.field("tv_grant_id"),
            "UC TV 授权已变化，请重新播放",
        )?;
        Ok(current)
    }

    pub fn cancel_authorization(&self) {
        self.authorization_generation.fetch_add(1, Ordering::SeqCst);
    }

    fn check_authorization(&self, authorization: &UcTvAuthorization) -> AppResult<()> {
        require(
            authorization.generation == self.authorization_generation.load(Ordering::SeqCst),
            "UC TV 扫码已取消，请重新获取二维码",
        )?;
        let current = self.owner(&authorization.owner)?;
        require(
            current.field("tv_grant_id") == authorization.owner.field("tv_grant_id"),
            "UC TV 授权已变化，请重新打开授权页面",
        )?;
        require(
            self.now_ms() < authorization.qr.expires_at,
            "二维码已超时，请重新获取",
        )?;
        Ok(())
    }

    pub async fn begin_authorization(&self) -> AppResult<UcTvAuthorization> {
        let generation = self.authorization_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let owner = self
            .store
            .as_ref()
            .and_then(|store| store.credential(CloudPlatform::Uc));
        let owner = match owner {
            Some(owner) if plausible(CloudPlatform::Uc, &owner.primary()) => owner,
            _ => {
                return Err(AppError::login_required(
                    "请先完成 UC 网页登录，再授权 TV 播放",
                ))
            }
        };
        let previous_device = owner.field("tv_device_id");
        let device = if UcTvProtocol::valid_device(&previous_device) {
            previous_device
        } else {
            new_id().replace('-', "")
        };
        let qr = self.protocol.authorize(&device).await?;
        let authorization = UcTvAuthorization::new(qr, device, owner, generation);
        self.check_authorization(&authorization)?;
        Ok(authorization)
    }

    pub async fn poll_authorization(&self, authorization: &UcTvAuthorization) -> AppResult<bool> {
        if authorization.complete.load(Ordering::SeqCst) {
            let current = self.owner(&authorization.owner)?;
            require(
                current.field("tv_grant_id") == authorization.grant
                    && Self::authorized(Some(&current)),
                "UC TV 授权已变化，请重新打开授权页面",
            )?;
            return Ok(true);
        }
        self.check_authorization(authorization)?;
        if authorization.polling.load(Ordering::SeqCst) {
            return Err(AppError::new("正在等待扫码确认"));
        }
        authorization.polling.store(true, Ordering::SeqCst);
        let result: AppResult<bool> = async {
            let code = self
                .protocol
                .poll_code(&authorization.device, &authorization.qr.query_token)
                .await?;
            self.check_authorization(authorization)?;
            let Some(code) = code else {
                return Ok(false);
            };
            let tokens = self
                .protocol
                .exchange(&authorization.device, &code, "")
                .await?;
            self.check_authorization(authorization)?;
            let user = self
                .protocol
                .user_info(&authorization.device, &tokens.access)
                .await?;
            self.check_authorization(authorization)?;
            let mut fields = HashMap::new();
            fields.insert("tv_access_token".to_string(), tokens.access);
            fields.insert("tv_refresh_token".to_string(), tokens.refresh);
            fields.insert(
                "tv_access_token_expires_at".to_string(),
                tokens.expires_at.to_string(),
            );
            fields.insert("tv_device_id".to_string(), authorization.device.clone());
            fields.insert("tv_grant_id".to_string(), authorization.grant.clone());
            fields.insert("tv_status".to_string(), "authorized".to_string());
            let nickname = {
                let raw = user.str("nickname");
                if raw.is_empty() {
                    user.str("nick_name")
                } else {
                    raw
                }
            };
            fields.insert("tv_nickname".to_string(), nickname);
            let generation = authorization.generation;
            let can_commit = || self.authorization_generation.load(Ordering::SeqCst) == generation;
            self.write(&authorization.owner, fields, Some(&can_commit))
                .await?;
            authorization.complete.store(true, Ordering::SeqCst);
            Ok(true)
        }
        .await;
        authorization.polling.store(false, Ordering::SeqCst);
        result
    }

    async fn write(
        &self,
        expected: &Credential,
        fields: HashMap<String, String>,
        can_commit: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> AppResult<Credential> {
        for _ in 0..4 {
            let current = self.owner(expected)?;
            let allowed = can_commit.map(|f| f()).unwrap_or(true);
            require(
                current.field("tv_grant_id") == expected.field("tv_grant_id") && allowed,
                "UC TV 授权已变化，请重新操作",
            )?;
            let replacement = current.with_fields_preserve(fields.clone());
            let Some(store) = &self.store else {
                return Ok(replacement);
            };
            let latest = store.credential(CloudPlatform::Uc);
            let matches = latest
                .as_ref()
                .map(|value| value.same_as(&current))
                .unwrap_or(false);
            let allowed = can_commit.map(|f| f()).unwrap_or(true);
            let saved = if matches && allowed {
                store
                    .put_credential(CloudPlatform::Uc, replacement.clone())
                    .await?;
                true
            } else {
                false
            };
            self.protocol.http.checkpoint()?;
            if saved {
                return Ok(replacement);
            }
        }
        Err(AppError::new("UC 登录信息正在更新，请稍后重试"))
    }

    pub async fn remove_authorization(&self) -> AppResult<()> {
        self.cancel_authorization();
        let Some(store) = &self.store else {
            return Ok(());
        };
        let Some(owner) = store.credential(CloudPlatform::Uc) else {
            return Ok(());
        };
        let mut fields = HashMap::new();
        for key in KEYS {
            fields.insert(key.to_string(), String::new());
        }
        fields.insert("tv_grant_id".to_string(), new_id());
        self.write(&owner, fields, None).await?;
        Ok(())
    }

    async fn fresh(
        &self,
        expected: &Credential,
        rejected_access: Option<&str>,
    ) -> AppResult<Credential> {
        let _guard = self.refresh_gate.lock().await;
        let current = self.grant(expected)?;
        let access = current.field("tv_access_token");
        let expires_at = parse_i64_opt(&current.field("tv_access_token_expires_at")).unwrap_or(0);
        let usable = UcTvProtocol::valid_secret(&access)
            && match rejected_access {
                Some(rejected) => access != rejected,
                None => expires_at > self.now_ms() + 60000,
            };
        if usable {
            return Ok(current);
        }
        let refresh = current.field("tv_refresh_token");
        if !UcTvProtocol::valid_secret(&refresh) {
            self.mark_expired(&current).await?;
            return Err(AppError::uc_authorization_required(
                "UC TV 播放授权已过期，请重新扫码",
            ));
        }
        let tokens: UcTvTokens = match self
            .protocol
            .exchange(&current.field("tv_device_id"), "", &refresh)
            .await
        {
            Ok(tokens) => tokens,
            Err(error) if error.kind == ErrorKind::UcTvAuthorizationRequired => {
                self.mark_expired(&current).await?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        self.grant(&current)?;
        let mut fields = HashMap::new();
        fields.insert("tv_access_token".to_string(), tokens.access);
        fields.insert("tv_refresh_token".to_string(), tokens.refresh);
        fields.insert(
            "tv_access_token_expires_at".to_string(),
            tokens.expires_at.to_string(),
        );
        fields.insert("tv_status".to_string(), "authorized".to_string());
        self.write(&current, fields, None).await
    }

    async fn mark_expired(&self, expected: &Credential) -> AppResult<()> {
        let current = match &self.store {
            None => Some(expected.clone()),
            Some(store) => store.credential(CloudPlatform::Uc),
        };
        let Some(current) = current else {
            return Ok(());
        };
        if current.updated_at != expected.updated_at
            || current.field("tv_grant_id") != expected.field("tv_grant_id")
        {
            return Ok(());
        }
        let mut fields = HashMap::new();
        fields.insert("tv_status".to_string(), "expired".to_string());
        match self.write(expected, fields, None).await {
            Ok(_) => Ok(()),
            Err(error) => {
                let latest = self
                    .store
                    .as_ref()
                    .and_then(|store| store.credential(CloudPlatform::Uc));
                let same = self.store.is_none()
                    || latest
                        .as_ref()
                        .map(|value| {
                            value.updated_at == expected.updated_at
                                && value.field("tv_grant_id") == expected.field("tv_grant_id")
                        })
                        .unwrap_or(false);
                if same {
                    Err(error)
                } else {
                    Ok(())
                }
            }
        }
    }

    pub async fn ensure_authorized(&self, expected: &Credential) -> AppResult<Credential> {
        self.fresh(expected, None).await
    }

    pub async fn download(
        &self,
        expected: &Credential,
        fid: &str,
        file: &CloudFile,
    ) -> AppResult<DownloadSpec> {
        let mut current = self.fresh(expected, None).await?;
        for attempt in 0..2 {
            let cookie = self.grant(&current)?.primary();
            let result = self
                .protocol
                .download(
                    &current.field("tv_device_id"),
                    &current.field("tv_access_token"),
                    fid,
                    file,
                    Some(&cookie),
                )
                .await;
            match result {
                Ok(spec) => {
                    self.grant(&current)?;
                    return Ok(spec);
                }
                Err(error) if error.kind == ErrorKind::UcTvAuthorizationRequired => {
                    if attempt == 1 {
                        self.mark_expired(&current).await?;
                        return Err(error);
                    }
                    let rejected = current.field("tv_access_token");
                    current = self.fresh(&current, Some(&rejected)).await?;
                }
                Err(error) => return Err(error),
            }
        }
        Err(AppError::uc_authorization_required(
            UC_TV_AUTHORIZATION_REQUIRED_MESSAGE,
        ))
    }

    pub async fn playback(
        &self,
        expected: &Credential,
        fid: &str,
        name: &str,
    ) -> AppResult<DownloadSpec> {
        let mut current = self.fresh(expected, None).await?;
        for attempt in 0..2 {
            let result = self
                .protocol
                .streaming(
                    &current.field("tv_device_id"),
                    &current.field("tv_access_token"),
                    fid,
                    name,
                )
                .await;
            match result {
                Ok(spec) => {
                    self.grant(&current)?;
                    return Ok(spec);
                }
                Err(error) if error.kind == ErrorKind::UcTvAuthorizationRequired => {
                    if attempt == 1 {
                        self.mark_expired(&current).await?;
                        return Err(error);
                    }
                    let rejected = current.field("tv_access_token");
                    current = self.fresh(&current, Some(&rejected)).await?;
                }
                Err(error) => return Err(error),
            }
        }
        Err(AppError::uc_authorization_required(
            UC_TV_AUTHORIZATION_REQUIRED_MESSAGE,
        ))
    }
}
