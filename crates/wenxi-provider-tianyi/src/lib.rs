//! Tianyi (天翼云盘), China Mobile Cloud (中国移动云盘), China Unicom Cloud
//! (中国联通云盘) and Guangya Cloud (光鸭云盘) connectors.
//!
//! Ported from `lib/data/providers/{tianyi,c139,wopan,guangya}.dart` plus
//! their `*_login.dart`, `*_captcha.dart` and `uploads/*.dart` helpers.

pub mod c139;
pub mod crypto;
pub mod guangya;
pub mod tianyi;
pub mod upload;
pub mod util;
pub mod wopan;

pub use c139::C139Connector;
pub use guangya::GuangyaConnector;
pub use tianyi::TianyiConnector;
pub use wopan::WopanConnector;
