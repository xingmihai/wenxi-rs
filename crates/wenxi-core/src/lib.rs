//! `wenxi-core`: pure domain logic shared by every AsterLink (文析助手) crate.
//!
//! This crate is the Rust port of `lib/core/` and `lib/domain/` from the
//! Flutter implementation. It contains no network or UI code so it can be
//! reused by the CLI, GUI, LAN server and tests.

pub mod aliyun_share;
pub mod appearance;
pub mod background;
pub mod c139_passcode;
pub mod cloud_file_time;
pub mod download_eta {
    pub use crate::downloads::download_eta;
}
pub mod download_network_policy;
pub mod downloads;
pub mod ed2k;
pub mod error;
pub mod file_types;
pub mod github;
pub mod github_acceleration;
pub mod json;
pub mod link_obfuscation;
pub mod links;
pub mod models;
pub mod natural_name;
pub mod rapid_transfer;
pub mod settings;
pub mod torrent;
pub mod uploads;

pub use error::{AppError, AppResult, ErrorKind};

/// Persistent credential storage abstraction used by connectors that refresh
/// cookies/tokens in place (Dart `CredentialStore` in state_store.dart).
#[async_trait::async_trait]
pub trait CredentialStore: Send + Sync {
    fn credential(&self, platform: CloudPlatform) -> Option<Credential>;
    async fn put_credential(&self, platform: CloudPlatform, credential: Credential) -> AppResult<()>;
    fn secret(&self, key: &str) -> Option<String>;
    async fn put_secret(&self, key: &str, value: &str) -> AppResult<()>;
}
pub use json::{as_json, form, objects, query, strings, Json, JsonExt};
pub use models::*;
pub mod auth;
pub mod login_crypto;
pub mod operation_progress;
pub mod playback_domain;
pub mod resource_search_domain;
pub mod remote_control;
pub mod github_update;
pub mod announcements;
pub mod misc_domain;
pub mod diagnostics;
pub mod account_login_info;
pub mod aliyun_web_password;
pub mod backend_endpoints;
pub mod baidu_share_route;
pub mod baidu_web_login;
pub mod crypto_box;
pub mod ctfile_captcha;
pub mod html_entities;
pub mod pikpak_web_login;
pub mod public_share_route;
pub mod quark_share_transfer;
pub mod quark_sms_verification;
pub mod tianyi_share;
pub mod tianyi_web_login;
pub mod uc_published_command;
pub mod uc_video_download;
pub mod web_tokens;
pub mod weiyun_web_login;
pub mod xunlei_kouling;
pub mod xunlei_web_login;
