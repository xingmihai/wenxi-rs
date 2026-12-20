//! Baidu Netdisk provider (port of `lib/data/providers/baidu*.dart`).
//!
//! The crate implements [`BaiduConnector`] for `wenxi_core::CloudConnector`
//! plus the supporting pieces of the Dart implementation:
//!
//! - [`app_client`]: Android-compatible installation identity/user agent
//! - [`local_preview`] / [`download_resolver`]: on-device download link
//!   resolution (SAPI preview session, locatedownload, RC4 activation info)
//! - [`playback`]: App/DLNA video link resolution with bounded media probing
//! - [`public_parser`] / [`public_password`] / [`public_command`]: the
//!   `mf_dg22` public share parser, its daily password cache and the Yuque
//!   command page reader
//! - [`auth`], [`route`], [`transfer_md5`], [`upload_io`]: Baidu-specific
//!   helpers used by the connector
//!
//! See the crate README section in `connector.rs` and the handoff notes for
//! the two intentionally simplified areas (parser-rule hub routing and the
//! UC-share based password source, both of which need crates that are still
//! placeholders in this workspace).

pub mod app_client;
pub mod auth;
pub mod connector;
pub mod crypto;
pub mod download_resolver;
pub mod http_helpers;
pub mod local_preview;
pub mod playback;
pub mod public_command;
pub mod public_parser;
pub mod public_password;
pub mod resolved_link;
pub mod route;
pub mod transfer_md5;
pub mod uc_command;
pub mod upload_io;

pub use app_client::{
    BaiduAppClient, BAIDU_APP_VERSION, BAIDU_DOWNLOAD_VERSION, BAIDU_FALLBACK_USER_AGENT,
};
pub use connector::{
    BaiduConnector, BaiduConnectorOptions, BaiduLoginResult, StageCleanup, StageCleanupFuture,
    DEFAULT_APP_ID, NETDISK_UA, WEB_UA,
};
pub use download_resolver::BaiduDownloadResolver;
pub use local_preview::BaiduLocalPreview;
pub use playback::BaiduPlaybackClient;
pub use public_command::BaiduPublicCommandSource;
pub use public_parser::{
    BaiduPublicParser, BaiduPublicPasswordsProvider, PublicPasswordProvider,
    StaticPublicPasswordProvider,
};
pub use public_password::{
    BaiduPublicPassword, BaiduPublicPasswordSource, BaiduPublicPasswords, PublicPasswordFetch,
};
pub use resolved_link::{BaiduLinkLookup, BaiduResolvedLink};
pub use route::BaiduShareRoute;
