//! Aliyun Drive and 123 Pan connectors ported from
//! `lib/data/providers/aliyun.dart`, `aliyun_playback.dart`,
//! `aliyun_signature.dart` and `pan123.dart`.
//!
//! Deliberate simplifications (also listed in the porting report):
//! - There is no `CredentialStore`/`TokenSessions` vault in the Rust trait, so
//!   refreshed tokens and device signatures live in a connector-scoped memory
//!   map keyed by account owner. Callers keep passing the original credential;
//!   the connector resolves the newest cached revision for that owner.
//! - `RequestScope`, `OperationProgress`, `DiagnosticLog` and
//!   `WriteRequestScope.acceptedId` have no Rust counterparts here. Cancellation
//!   still flows through `JsonHttp::checkpoint`; file-operation progress events
//!   and diagnostics are omitted.
//! - Aliyun's optional `stageCleanup` callback is not part of the constructor;
//!   the temporary-folder cleanup action is still returned on `DownloadSpec`
//!   and the folder is trashed immediately when a share download fails.
//! - Aliyun list throttling keeps the local retry loop and retry-after parsing,
//!   but does not track the caller's shared `ReadRetryScope` budget.
//! - 123 concurrent token renewal is serialized through one gate instead of
//!   sharing a per-revision in-flight future; listing pacing is preserved.
//! - Upload part retry keeps bounded retries for transient statuses/network
//!   failures, without Dart's XML `Code`-specific expired-token classification.

pub mod aliyun;
pub mod aliyun_signature;
pub mod pan123;
pub mod upload;
pub mod util;

pub use aliyun::AliyunConnector;
pub use pan123::Pan123Connector;

use wenxi_core::models::{CloudAccount, Credential};

/// Port of Dart `LoginResult` (auth.dart).
#[derive(Debug, Clone)]
pub struct LoginResult {
    pub credential: Credential,
    pub account: CloudAccount,
}
