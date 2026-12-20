//! Quark / UC cloud drive connectors.
//!
//! This crate ports `cookie_cloud.dart`, `quark_uc.dart`, `quark.dart`,
//! `uc.dart`, `quark_playback.dart`, `quark_mobile_transfer.dart`,
//! `uc_tv.dart`, `uc_tv_protocol.dart` and `uploads/quark_upload.dart` from
//! the Flutter project. Both connectors implement
//! [`wenxi_core::CloudConnector`].

mod cloud;
mod hls;
mod quark;
mod quark_mobile_transfer;
mod quark_playback;
mod quark_uc;
mod uc;
mod uc_tv;
mod uc_tv_protocol;
mod uc_video_download;
mod util;

pub use cloud::{
    DirectShareDownloadFn, NowFn, StageCleanupFn,
};
pub use quark::QuarkConnector;
pub use quark_mobile_transfer::{QuarkTransferDevice, QuarkTransferDeviceInfo};
pub use uc::UcConnector;
pub use uc_tv::{UcTvAuthorization, UcTvService, UC_TV_AUTHORIZATION_REQUIRED_MESSAGE};
pub use uc_tv_protocol::{UcTvProtocol, UcTvQrCode, UcTvTokens};
pub use uc_video_download::UcVideoDownload;

#[cfg(test)]
mod tests;
