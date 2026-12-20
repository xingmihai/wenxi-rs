//! Port of `lib/domain/quark_share_transfer.dart`.
//!
//! Search, recommendation and update shares retain this preference on reopen.

use crate::models::{BrowseMode, BrowseSession, CloudPlatform};

pub struct QuarkShareTransfer;

impl QuarkShareTransfer {
    pub const PREFERENCE_KEY: &'static str = "quarkMobileTransfer";

    pub fn prefers_mobile(session: &BrowseSession) -> bool {
        session.platform == CloudPlatform::Quark
            && session.mode == BrowseMode::Share
            && session.meta(Self::PREFERENCE_KEY) == "true"
    }

    pub fn prefer_mobile(session: &BrowseSession) -> BrowseSession {
        if session.platform == CloudPlatform::Quark && session.mode == BrowseMode::Share {
            let mut metadata = session.metadata.clone();
            metadata.insert(Self::PREFERENCE_KEY.to_string(), "true".to_string());
            BrowseSession {
                platform: session.platform,
                mode: session.mode,
                title: session.title.clone(),
                root_id: session.root_id.clone(),
                metadata,
                source_link: session.source_link.clone(),
            }
        } else {
            session.clone()
        }
    }

    pub fn inherit(source: &BrowseSession, reopened: &BrowseSession) -> BrowseSession {
        if Self::prefers_mobile(source) {
            Self::prefer_mobile(reopened)
        } else {
            reopened.clone()
        }
    }
}
