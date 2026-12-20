//! Port of `lib/domain/baidu_share_route.dart`.

use wenxi_core::json::{as_json, JsonExt};
use wenxi_core::models::{BrowseMode, BrowseSession, CloudPlatform, DownloadSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaiduShareRoute {
    Account,
    PublicParser,
}

impl BaiduShareRoute {
    pub const METADATA_KEY: &'static str = "baiduShareRoute";
    pub const PUBLIC_DOWNLOAD_PROFILE: &'static str = "baidu_public";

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

    pub fn from_session(session: &BrowseSession) -> Self {
        if session.platform == CloudPlatform::Baidu
            && session.mode == BrowseMode::Share
            && session.meta(Self::METADATA_KEY) == Self::PublicParser.key()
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
        if spec.profile.as_deref() == Some(Self::PUBLIC_DOWNLOAD_PROFILE) {
            return true;
        }
        if spec.platform() != Some(CloudPlatform::Baidu) {
            return false;
        }
        let source = spec.source.as_ref();
        let session = source
            .and_then(|value| value.get("session"))
            .map(as_json)
            .unwrap_or_default();
        session.str("mode").to_lowercase() == "share"
            && session.obj("metadata").str(Self::METADATA_KEY) == Self::PublicParser.key()
    }

    pub fn download_profile(spec: &DownloadSpec) -> Option<String> {
        if Self::uses_public_download(spec) {
            Some(Self::PUBLIC_DOWNLOAD_PROFILE.to_string())
        } else {
            spec.profile.clone()
        }
    }

    pub fn uses_account_download(spec: &DownloadSpec) -> bool {
        !Self::uses_public_download(spec)
            && (spec.platform() == Some(CloudPlatform::Baidu)
                || matches!(
                    spec.profile.as_deref(),
                    Some("baidu") | Some("baidu_preview") | Some("baidu_direct")
                ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::models::CloudPlatform;

    fn session(mode: BrowseMode, route: Option<&str>) -> BrowseSession {
        let mut s = BrowseSession::new(CloudPlatform::Baidu, mode, "t", "/");
        if let Some(route) = route {
            s.metadata
                .insert(BaiduShareRoute::METADATA_KEY.to_string(), route.to_string());
        }
        s
    }

    #[test]
    fn route_selection_is_share_only() {
        assert_eq!(
            BaiduShareRoute::from_session(&session(BrowseMode::Share, Some("mf_dg22"))),
            BaiduShareRoute::PublicParser
        );
        assert_eq!(
            BaiduShareRoute::from_session(&session(BrowseMode::Personal, Some("mf_dg22"))),
            BaiduShareRoute::Account
        );
        assert_eq!(
            BaiduShareRoute::from_session(&session(BrowseMode::Share, None)),
            BaiduShareRoute::Account
        );
    }

    #[test]
    fn public_download_profile_detection() {
        let mut spec = DownloadSpec::new("https://example.com/a", "a.bin");
        spec.profile = Some("baidu_public".into());
        assert!(BaiduShareRoute::uses_public_download(&spec));
        assert_eq!(
            BaiduShareRoute::download_profile(&spec).as_deref(),
            Some("baidu_public")
        );
        assert!(!BaiduShareRoute::uses_account_download(&spec));

        let mut account = DownloadSpec::new("https://example.com/a", "a.bin");
        account.profile = Some("baidu_preview".into());
        assert!(BaiduShareRoute::uses_account_download(&account));
        assert_eq!(
            BaiduShareRoute::download_profile(&account).as_deref(),
            Some("baidu_preview")
        );
    }
}
