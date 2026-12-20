//! Central cloud account/session repository (port of
//! `lib/data/cloud_repository.dart` in a simplified, registry-driven form).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use serde_json::{json, Value};

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::json::JsonExt;
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudFilePage,
    CloudPlatform, CloudSpace, Credential, DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{UploadFile, UploadProgressCallback};
use wenxi_core::CredentialStore;

use crate::state_store::StateStore;

/// Default account vault: one active credential per platform plus secrets.
pub struct Vault {
    credentials: RwLock<HashMap<CloudPlatform, Credential>>,
    secrets: RwLock<HashMap<String, String>>,
    store: Option<Arc<StateStore>>,
}

impl Vault {
    pub fn new() -> Self {
        Self {
            credentials: RwLock::new(HashMap::new()),
            secrets: RwLock::new(HashMap::new()),
            store: None,
        }
    }

    pub fn with_store(store: Arc<StateStore>) -> Self {
        let vault = Self {
            credentials: RwLock::new(HashMap::new()),
            secrets: RwLock::new(HashMap::new()),
            store: Some(store),
        };
        vault.load();
        vault
    }

    pub fn load(&self) {
        let Some(store) = &self.store else {
            return;
        };
        let data = store.data();
        let credentials = data.obj("credentials");
        let mut map = self.credentials.write().unwrap();
        for (key, value) in credentials {
            if let Some(platform) = CloudPlatform::from_key(&key) {
                map.insert(platform, Credential::from_json(&wenxi_core::json::as_json(&value)));
            }
        }
        let secrets = data.obj("secrets");
        let mut secret_map = self.secrets.write().unwrap();
        for (key, value) in secrets {
            if let Some(text) = value.as_str() {
                secret_map.insert(key, text.to_string());
            }
        }
    }

    pub fn credential(&self, platform: CloudPlatform) -> Option<Credential> {
        self.credentials.read().unwrap().get(&platform).cloned()
    }

    pub fn set_credential(&self, platform: CloudPlatform, credential: Credential) {
        self.credentials
            .write()
            .unwrap()
            .insert(platform, credential.clone());
        if let Some(store) = &self.store {
            let data = store.data();
            let mut credentials = data.obj("credentials");
            credentials.insert(platform.key().to_string(), Value::Object(credential.to_json()));
            // Persist synchronously in memory; StateStore::save() writes the
            // snapshot to disk when the application flushes state.
            store.set_in_memory("credentials", Value::Object(credentials));
        }
    }

    pub fn remove_credential(&self, platform: CloudPlatform) {
        self.credentials.write().unwrap().remove(&platform);
        if let Some(store) = &self.store {
            let data = store.data();
            let mut credentials = data.obj("credentials");
            credentials.remove(platform.key());
            store.set_in_memory("credentials", Value::Object(credentials));
        }
    }

    pub fn secret(&self, key: &str) -> Option<String> {
        self.secrets.read().unwrap().get(key).cloned()
    }

    pub fn set_secret(&self, key: &str, value: &str) {
        self.secrets
            .write()
            .unwrap()
            .insert(key.to_string(), value.to_string());
        if let Some(store) = &self.store {
            let data = store.data();
            let mut secrets = data.obj("secrets");
            secrets.insert(key.to_string(), json!(value));
            store.set_in_memory("secrets", Value::Object(secrets));
        }
    }

    pub fn platforms(&self) -> Vec<CloudPlatform> {
        self.credentials.read().unwrap().keys().copied().collect()
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl CredentialStore for Vault {
    fn credential(&self, platform: CloudPlatform) -> Option<Credential> {
        Vault::credential(self, platform)
    }

    async fn put_credential(&self, platform: CloudPlatform, credential: Credential) -> AppResult<()> {
        self.set_credential(platform, credential);
        Ok(())
    }

    fn secret(&self, key: &str) -> Option<String> {
        Vault::secret(self, key)
    }

    async fn put_secret(&self, key: &str, value: &str) -> AppResult<()> {
        self.set_secret(key, value);
        Ok(())
    }
}

/// Registry-driven repository of cloud connectors and active credentials.
pub struct CloudRepository {
    connectors: HashMap<CloudPlatform, Arc<dyn CloudConnector>>,
    pub vault: Arc<Vault>,
    refresh_credentials: RwLock<HashMap<CloudPlatform, i64>>,
}

impl CloudRepository {
    pub fn new(connectors: HashMap<CloudPlatform, Arc<dyn CloudConnector>>, vault: Arc<Vault>) -> Self {
        Self {
            connectors,
            vault,
            refresh_credentials: RwLock::new(HashMap::new()),
        }
    }

    pub fn empty() -> Self {
        Self::new(HashMap::new(), Arc::new(Vault::new()))
    }

    pub fn register(&mut self, connector: Arc<dyn CloudConnector>) {
        self.connectors.insert(connector.platform(), connector);
    }

    pub fn connector(&self, platform: CloudPlatform) -> AppResult<Arc<dyn CloudConnector>> {
        self.connectors
            .get(&platform)
            .cloned()
            .ok_or_else(|| AppError::new(format!("{} 连接器未注册", platform.label())))
    }

    pub fn has_connector(&self, platform: CloudPlatform) -> bool {
        self.connectors.contains_key(&platform)
    }

    pub fn platforms(&self) -> Vec<CloudPlatform> {
        self.connectors.keys().copied().collect()
    }

    /// Resolve the credential for a session. Share sessions only use an account
    /// when the platform requires one (or one is already active).
    pub fn credential_for(&self, session: &BrowseSession) -> Option<Credential> {
        if session.mode == BrowseMode::Share && !session.platform.share_requires_account() {
            return None;
        }
        self.vault.credential(session.platform)
    }

    pub async fn account(&self, platform: CloudPlatform) -> AppResult<CloudAccount> {
        let connector = self.connector(platform)?;
        let credential = self
            .vault
            .credential(platform)
            .ok_or_else(|| AppError::login_required(format!("请先登录{}", platform.short_name())))?;
        connector.account(&credential).await
    }

    pub async fn open_share(
        &self,
        platform: CloudPlatform,
        link: &ParsedLink,
    ) -> AppResult<BrowseSession> {
        let connector = self.connector(platform)?;
        let credential = self.vault.credential(platform);
        connector.open_share(link, credential.as_ref()).await
    }

    pub async fn open_personal(&self, platform: CloudPlatform) -> AppResult<BrowseSession> {
        let connector = self.connector(platform)?;
        let credential = self
            .vault
            .credential(platform)
            .ok_or_else(|| AppError::login_required(format!("请先登录{}", platform.short_name())))?;
        connector.open_personal(&credential).await
    }

    pub async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
    ) -> AppResult<Vec<CloudFile>> {
        let connector = self.connector(session.platform)?;
        let credential = self.credential_for(session);
        connector.list(session, parent_id, credential.as_ref()).await
    }

    pub async fn list_page(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        cursor: Option<&str>,
    ) -> AppResult<CloudFilePage> {
        let connector = self.connector(session.platform)?;
        let credential = self.credential_for(session);
        connector
            .list_page(session, parent_id, credential.as_ref(), cursor)
            .await
    }

    pub async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
    ) -> AppResult<DownloadSpec> {
        let connector = self.connector(session.platform)?;
        let credential = self.credential_for(session);
        connector.download(session, file, credential.as_ref()).await
    }

    pub async fn playback(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
    ) -> AppResult<DownloadSpec> {
        let connector = self.connector(session.platform)?;
        let credential = self.credential_for(session);
        connector.playback(session, file, credential.as_ref()).await
    }

    pub async fn personal_spaces(&self, platform: CloudPlatform) -> AppResult<Vec<CloudSpace>> {
        let connector = self.connector(platform)?;
        let credential = self
            .vault
            .credential(platform)
            .ok_or_else(|| AppError::login_required("请先登录网盘"))?;
        connector.personal_spaces(&credential).await
    }

    pub async fn family_spaces(&self, platform: CloudPlatform) -> AppResult<Vec<CloudSpace>> {
        let connector = self.connector(platform)?;
        let credential = self
            .vault
            .credential(platform)
            .ok_or_else(|| AppError::login_required("请先登录网盘"))?;
        connector.family_spaces(&credential).await
    }

    pub async fn create_folder(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        name: &str,
    ) -> AppResult<CloudFile> {
        let connector = self.connector(session.platform)?;
        let credential = self.require_credential(session)?;
        connector.create_folder(session, parent_id, name, &credential).await
    }

    pub async fn upload(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        source: &UploadFile,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        let connector = self.connector(session.platform)?;
        let credential = self.require_credential(session)?;
        connector
            .upload(session, parent_id, source, &credential, on_progress)
            .await
    }

    pub async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
    ) -> AppResult<()> {
        let connector = self.connector(session.platform)?;
        let credential = self.require_credential(session)?;
        connector.rename(session, file, name, &credential).await
    }

    pub async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
    ) -> AppResult<()> {
        let connector = self.connector(session.platform)?;
        let credential = self.require_credential(session)?;
        connector.move_file(session, files, target, &credential).await
    }

    pub async fn delete(&self, session: &BrowseSession, files: &[CloudFile]) -> AppResult<()> {
        let connector = self.connector(session.platform)?;
        let credential = self.require_credential(session)?;
        connector.delete(session, files, &credential).await
    }

    pub async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
    ) -> AppResult<ShareCreation> {
        let connector = self.connector(session.platform)?;
        let credential = self.require_credential(session)?;
        connector
            .create_share(session, files, options, &credential)
            .await
    }

    pub async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
    ) -> AppResult<()> {
        let connector = self.connector(session.platform)?;
        let credential = self.require_credential(session)?;
        connector.save_share(session, files, target, &credential).await
    }

    fn require_credential(&self, session: &BrowseSession) -> AppResult<Credential> {
        self.vault.credential(session.platform).ok_or_else(|| {
            AppError::login_required(format!("请先登录 {} 网盘", session.platform.short_name()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_round_trips_credentials() {
        let vault = Vault::new();
        let credential = Credential::new("label", HashMap::from([("primary".to_string(), "cookie".to_string())]));
        vault.set_credential(CloudPlatform::Quark, credential);
        assert_eq!(
            vault.credential(CloudPlatform::Quark).unwrap().primary(),
            "cookie"
        );
    }

    #[test]
    fn repository_reports_missing_connector() {
        let repo = CloudRepository::empty();
        assert!(repo.connector(CloudPlatform::Quark).is_err());
    }
}
