//! Storage providers: Lanzou (蓝奏云), ILanzou (蓝奏云优享版), Ctfile (城通),
//! Feijipan (小飞机), PikPak and Weiyun (微云).

pub mod common;
pub mod ctfile;
pub mod ctfile_captcha;
pub mod ctfile_web;
pub mod feijipan;
pub mod hash;
pub mod html;
pub mod ilanzou;
pub mod lanzou;
pub mod lanzou_protocol;
pub mod pikpak;
pub mod weiyun;
pub mod weiyun_login;

pub use ctfile::CtfileConnector;
pub use feijipan::FeijipanConnector;
pub use ilanzou::ILanzouConnector;
pub use lanzou::LanzouConnector;
pub use pikpak::PikPakConnector;
pub use weiyun::WeiyunConnector;
