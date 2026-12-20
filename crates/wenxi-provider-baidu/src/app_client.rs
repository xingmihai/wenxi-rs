//! Port of `lib/data/providers/baidu_app_client.dart`.
//!
//! One installation identity is shared by SAPI, preview and ordinary requests.
//! It is independent of account cookies and never uses hardware identifiers.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use regex::Regex;
use serde_json::json;

use wenxi_core::error::AppResult;
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::new_id;
use wenxi_core::CredentialStore;

use crate::http_helpers::encode_query_component;

pub const BAIDU_APP_VERSION: &str = "13.15.4";
pub const BAIDU_DOWNLOAD_VERSION: &str = BAIDU_APP_VERSION;
pub const BAIDU_FALLBACK_USER_AGENT: &str =
    "netdisk;13.15.4;AsterLink;android-android;13;JSbridge4.4.0;jointBridge;1.1.0;";
const DEVICE_KEY: &str = "baidu.installation_device";

/// Android-compatible installation identity.
pub struct BaiduAppClient {
    store: Option<Arc<dyn CredentialStore>>,
    read_environment: Option<Arc<dyn Fn() -> Json + Send + Sync>>,
    device_id: Mutex<String>,
    environment: Mutex<Json>,
    initialized: AtomicBool,
    init_lock: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for BaiduAppClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaiduAppClient")
            .field("device_id", &self.device_id())
            .field("has_store", &self.store.is_some())
            .finish()
    }
}

impl BaiduAppClient {
    pub fn new(store: Option<Arc<dyn CredentialStore>>) -> Self {
        let device_id = format!("{}|0", new_id().replace('-', "").to_uppercase());
        Self {
            store,
            read_environment: None,
            device_id: Mutex::new(device_id),
            environment: Mutex::new(Json::new()),
            initialized: AtomicBool::new(false),
            init_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Use a fixed native environment snapshot (model/osVersion/networkType).
    pub fn with_environment(self, environment: Json) -> Self {
        *self.environment.lock().unwrap() = environment;
        self
    }

    /// Read the environment before every request (Dart `_nativeEnvironment`).
    pub fn with_environment_reader(
        self,
        reader: Arc<dyn Fn() -> Json + Send + Sync>,
    ) -> Self {
        Self {
            read_environment: Some(reader),
            ..self
        }
    }

    pub fn version(&self) -> &'static str {
        BAIDU_APP_VERSION
    }

    pub fn download_version(&self) -> &'static str {
        BAIDU_DOWNLOAD_VERSION
    }

    pub fn device_id(&self) -> String {
        self.device_id.lock().unwrap().clone()
    }

    pub fn model(&self) -> String {
        let model = self.environment.lock().unwrap().str("model").trim().to_string();
        if model.is_empty() {
            "AsterLink".to_string()
        } else {
            model
        }
    }

    pub fn release(&self) -> String {
        let release = self
            .environment
            .lock()
            .unwrap()
            .str("osVersion")
            .trim()
            .to_string();
        if release.is_empty() {
            "13".to_string()
        } else {
            release
        }
    }

    fn agent_for_version(&self, agent_version: &str) -> String {
        // Android uses Java URLEncoder for these two UA fields.
        format!(
            "netdisk;{};{};android-android;{};JSbridge4.4.0;jointBridge;1.1.0;",
            agent_version,
            encode_query_component(&self.model()),
            encode_query_component(&self.release())
        )
    }

    pub fn user_agent(&self) -> String {
        self.agent_for_version(self.version())
    }

    pub fn download_user_agent(&self) -> String {
        self.agent_for_version(self.download_version())
    }

    pub fn channel(&self) -> String {
        format!(
            "android_{}_{}_bd-netdisk_1",
            self.release(),
            self.model()
        )
    }

    pub fn service_device(&self) -> Json {
        let env = self.environment.lock().unwrap().clone();
        let subtype = env.integer("networkSubtype").clamp(0, 100);
        as_json(&json!({
            "downloadVersion": self.download_version(),
            "id": self.device_id(),
            "model": self.model(),
            "osVersion": self.release(),
            "networkType": env.str("networkType"),
            "networkSubtype": subtype,
        }))
    }

    pub fn parameters(&self) -> Json {
        let env = self.environment.lock().unwrap().clone();
        let network = env.str("networkType").to_lowercase();
        let valid = Regex::new(r"^[a-z0-9._-]{1,64}$")
            .map(|re| re.is_match(&network))
            .unwrap_or(false);
        let subtype = env.integer("networkSubtype").clamp(0, 100);
        let apn = match network.as_str() {
            "wifi" => 1,
            "3gnet" => 21,
            "3gwap" => 22,
            "cmnet" => 31,
            "uninet" => 32,
            "ctnet" => 33,
            "cmwap" => 41,
            "uniwap" => 42,
            "ctwap" => 43,
            _ => 0,
        };
        let device_id = self.device_id();
        let mut out = Json::new();
        out.insert("devuid".into(), json!(device_id));
        out.insert("cuid".into(), json!(device_id));
        if valid {
            out.insert("network_type".into(), json!(network));
        }
        out.insert(
            "apn_id".into(),
            json!(if valid {
                format!("{apn}_{subtype}")
            } else {
                "0_0".to_string()
            }),
        );
        out.insert("freeisp".into(), json!(0));
        // The App's default is 2 (no configured traffic-free query). A value of
        // 0 is rejected by locatedownload with errno 31023.
        out.insert("queryfree".into(), json!(2));
        out
    }

    pub async fn prepare(&self) -> AppResult<()> {
        let _guard = self.init_lock.lock().await;
        if !self.initialized.load(Ordering::SeqCst) {
            self.load_identity().await?;
            self.initialized.store(true, Ordering::SeqCst);
        }
        drop(_guard);
        if let Some(reader) = &self.read_environment {
            let next = reader();
            *self.environment.lock().unwrap() = next;
        }
        Ok(())
    }

    async fn load_identity(&self) -> AppResult<()> {
        let saved = self.store.as_ref().and_then(|store| store.secret(DEVICE_KEY));
        let valid = Regex::new(r"^[A-Fa-f0-9]{32}\|0$")
            .map(|re| saved.as_deref().map(|s| re.is_match(s)).unwrap_or(false))
            .unwrap_or(false);
        if valid {
            if let Some(saved) = saved {
                *self.device_id.lock().unwrap() = saved;
            }
        } else if let Some(store) = &self.store {
            let current = self.device_id();
            store.put_secret(DEVICE_KEY, &current).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_and_parameters_match_dart() {
        let env = as_json(&json!({
            "model": "Pixel 8",
            "osVersion": "14",
            "networkType": "WIFI",
            "networkSubtype": 120
        }));
        let client = BaiduAppClient::new(None).with_environment(env);
        assert_eq!(
            client.user_agent(),
            "netdisk;13.15.4;Pixel+8;android-android;14;JSbridge4.4.0;jointBridge;1.1.0;"
        );
        assert_eq!(client.channel(), "android_14_Pixel 8_bd-netdisk_1");
        let params = client.parameters();
        assert_eq!(params.str("devuid"), client.device_id());
        assert_eq!(params.str("network_type"), "wifi");
        assert_eq!(params.str("apn_id"), "1_100");
        assert_eq!(params.integer("queryfree"), 2);
        assert!(Regex::new(r"^[A-F0-9]{32}\|0$")
            .unwrap()
            .is_match(&client.device_id()));
    }

    #[test]
    fn fallback_identity_and_invalid_network() {
        let client = BaiduAppClient::new(None);
        assert_eq!(
            client.user_agent(),
            "netdisk;13.15.4;AsterLink;android-android;13;JSbridge4.4.0;jointBridge;1.1.0;"
        );
        let params = client.parameters();
        assert!(!params.has("network_type"));
        assert_eq!(params.str("apn_id"), "0_0");
        assert_eq!(BAIDU_FALLBACK_USER_AGENT, client.user_agent());
    }
}
