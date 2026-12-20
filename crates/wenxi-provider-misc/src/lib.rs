//! Port of the misc Flutter connectors: 115, Xunlei, GitHub and WebDAV.
//!
//! Mirrors `lib/data/providers/{pan115,pan115_crypto,xunlei,xunlei_login,
//! xunlei_protocol,github,github_write,webdav}.dart` and the supporting
//! `lib/domain/{xunlei_kouling,webdav,github}.dart` helpers.

pub mod github;
pub mod github_write;
pub mod helpers;
pub mod pan115;
pub mod pan115_crypto;
pub mod webdav;
pub mod xunlei;
pub mod xunlei_login;
pub mod xunlei_protocol;

pub use github::GitHubConnector;
pub use pan115::Pan115Connector;
pub use pan115_crypto::Pan115Cipher;
pub use webdav::{WebDavClient, WebDavConnector, WebDavLocation};
pub use xunlei::XunleiConnector;
pub use xunlei_login::{SmsChallenge, XunleiLoginError, XunleiLoginService, XunleiVerificationRequired};
pub use xunlei_protocol::{XunleiDevice, XunleiDevices, XunleiProtocol, XunleiWebLogin};
