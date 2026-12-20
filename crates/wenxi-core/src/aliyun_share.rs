//! Port of `lib/domain/aliyun_share.dart` and the GitHub browser coordinates
//! from `lib/domain/github.dart`.


use crate::error::{AppError, AppResult};
use crate::json::{as_json, Json, JsonExt};
use crate::models::{BrowseMode, BrowseSession, CloudPlatform};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliyunShareLink {
    pub id: String,
    pub fast_transfer: bool,
}

impl AliyunShareLink {
    pub fn new(id: impl Into<String>, fast_transfer: bool) -> Self {
        Self { id: id.into(), fast_transfer }
    }

    pub fn parse(uri: &url::Url) -> Option<Self> {
        if !matches!(uri.scheme(), "http" | "https") {
            return None;
        }
        if !uri.username().is_empty() || uri.password().is_some() {
            return None;
        }
        if CloudPlatform::from_host(uri.host_str()?) != Some(CloudPlatform::Aliyun) {
            return None;
        }
        let mut paths = vec![uri.path().to_string()];
        if (uri.path().is_empty() || uri.path() == "/")
            && uri.fragment().map(|f| f.starts_with('/')).unwrap_or(false)
        {
            if let Ok(frag) = url::Url::parse(uri.fragment().unwrap()) {
                paths.push(frag.path().to_string());
            }
        }
        let re = fancy_regex::Regex::new(r"^/(s|t)/([A-Za-z0-9]+)(?=/|$)").unwrap();
        for path in paths {
            if let Ok(Some(caps)) = re.captures(&path) {
                return Some(Self {
                    id: caps[2].to_string(),
                    fast_transfer: &caps[1] == "t",
                });
            }
        }
        None
    }

    pub fn is_fast_transfer(session: &BrowseSession) -> bool {
        session.platform == CloudPlatform::Aliyun
            && session.mode == BrowseMode::Share
            && session.meta("aliyunShareType") == "fastTransfer"
    }

    pub fn bundle_id(share_id: &str) -> String {
        format!("aliyun-fast-transfer:{share_id}")
    }
}
