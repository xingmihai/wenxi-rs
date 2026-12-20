//! Port of `lib/domain/baidu_share_route.dart`.

use crate::json::{as_json, JsonExt};
use crate::models::{BrowseMode, BrowseSession, CloudPlatform, DownloadSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaiduShareRoute {
    Account,
    PublicParser,
}

impl BaiduShareRoute {
    pub fn key(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::PublicParser => "mf_dg22",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Account => "账号下载",
            Self::PublicParser => "公益解析",
        }
    }
}

pub const BAIDU_SHARE_ROUTE_METADATA_KEY: &str = "baiduShareRoute";
pub const BAIDU_PUBLIC_DOWNLOAD_PROFILE: &str = "baidu_public";

impl BaiduShareRoute {
    pub fn from_session(session: &BrowseSession) -> BaiduShareRoute {
        if session.platform == CloudPlatform::Baidu
            && session.mode == BrowseMode::Share
            && session.meta(BAIDU_SHARE_ROUTE_METADATA_KEY) == Self::PublicParser.key()
        {
            Self::PublicParser
        } else {
            Self::Account
        }
    }

    pub fn uses_public_parser(session: &BrowseSession) -> bool {
        Self::from_session(session) == Self::PublicParser
    }

    pub fn uses_public_download(spec: &DownloadSpec) -> bool {
        if spec.profile.as_deref() == Some(BAIDU_PUBLIC_DOWNLOAD_PROFILE) {
            return true;
        }
        if spec.platform() != Some(CloudPlatform::Baidu) {
            return false;
        }
        let session = spec
            .source
            .as_ref()
            .and_then(|source| source.get("session"))
            .map(as_json)
            .unwrap_or_default();
        session.str("mode").to_lowercase() == "share"
            && session.obj("metadata").str(BAIDU_SHARE_ROUTE_METADATA_KEY)
                == Self::PublicParser.key()
    }

    pub fn download_profile(spec: &DownloadSpec) -> Option<String> {
        if Self::uses_public_download(spec) {
            Some(BAIDU_PUBLIC_DOWNLOAD_PROFILE.to_string())
        } else {
            spec.profile.clone()
        }
    }

    pub fn uses_account_download(spec: &DownloadSpec) -> bool {
        !Self::uses_public_download(spec)
            && (spec.platform() == Some(CloudPlatform::Baidu)
                || spec
                    .profile
                    .as_deref()
                    .map(|profile| matches!(profile, "baidu" | "baidu_preview" | "baidu_direct"))
                    .unwrap_or(false))
    }
}
