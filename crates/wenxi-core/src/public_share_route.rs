//! Port of `lib/domain/public_share_route.dart`.

use crate::baidu_share_route::BaiduShareRoute;
use crate::models::{BrowseMode, BrowseSession, CloudPlatform};

/// A share parser is independent of the personal drive's account connector.
pub struct PublicShareRoute;

impl PublicShareRoute {
    pub const PLATFORMS: [CloudPlatform; 6] = [
        CloudPlatform::Baidu,
        CloudPlatform::Quark,
        CloudPlatform::Uc,
        CloudPlatform::Xunlei,
        CloudPlatform::Pan123,
        CloudPlatform::C139,
    ];
    pub const METADATA_KEY: &'static str = "publicShareParser";

    pub fn uses(session: &BrowseSession) -> bool {
        BaiduShareRoute::uses_public_parser(session)
            || (session.mode == BrowseMode::Share
                && Self::PLATFORMS.contains(&session.platform)
                && session.meta(Self::METADATA_KEY) == "remote")
    }

    pub fn profile(platform: CloudPlatform) -> String {
        if platform == CloudPlatform::Baidu {
            crate::baidu_share_route::BAIDU_PUBLIC_DOWNLOAD_PROFILE.to_string()
        } else {
            format!("{}_public", platform.name())
        }
    }
}
