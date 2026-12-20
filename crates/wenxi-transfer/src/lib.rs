//! `wenxi-transfer`: download manager, upload queue, HLS and transfer helpers.
//!
//! Rust rewrite of `lib/download/`, `lib/upload/` and the transfer-related
//! parts of `lib/transfer/`.

pub mod bt;
pub mod download;
pub mod hls;
pub mod http;
pub mod upload;

pub use bt::{BtSession, BtStats};
pub use download::{DownloadEvent, DownloadManager};
pub use hls::{HlsMedia, HlsPlaylist};
pub use upload::{UploadEvent, UploadManager, UploadStatus, UploadTask};
