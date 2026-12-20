//! `wenxi-providers`: registry of all AsterLink cloud connectors.
//!
//! Each platform connector lives in its own crate and implements
//! [`wenxi_core::CloudConnector`]. This crate wires them together so the app,
//! CLI and GUI can look up a connector by [`CloudPlatform`].

use std::collections::HashMap;
use std::sync::Arc;

use wenxi_core::models::{CloudConnector, CloudPlatform};
use wenxi_http::JsonHttp;

pub use wenxi_provider_aliyun::{AliyunConnector, Pan123Connector};
pub use wenxi_provider_baidu::{BaiduConnector, BaiduConnectorOptions};
pub use wenxi_provider_misc::{
    GitHubConnector, Pan115Connector, WebDavConnector, XunleiConnector,
};
pub use wenxi_provider_quark::{QuarkConnector, UcConnector};
pub use wenxi_provider_storage::{
    CtfileConnector, FeijipanConnector, ILanzouConnector, LanzouConnector, PikPakConnector,
    WeiyunConnector,
};
pub use wenxi_provider_tianyi::{C139Connector, GuangyaConnector, TianyiConnector, WopanConnector};

/// Build the default connector map with one connector per platform.
pub fn default_connectors(http: &JsonHttp) -> HashMap<CloudPlatform, Arc<dyn CloudConnector>> {
    let mut map: HashMap<CloudPlatform, Arc<dyn CloudConnector>> = HashMap::new();
    let http = http.clone();
    map.insert(CloudPlatform::Quark, Arc::new(QuarkConnector::new(http.clone())));
    map.insert(CloudPlatform::Uc, Arc::new(UcConnector::new(http.clone())));
    map.insert(CloudPlatform::Baidu, Arc::new(BaiduConnector::new(http.clone())));
    map.insert(CloudPlatform::Aliyun, Arc::new(AliyunConnector::new(http.clone())));
    map.insert(CloudPlatform::Pan123, Arc::new(Pan123Connector::new(http.clone())));
    map.insert(CloudPlatform::Tianyi, Arc::new(TianyiConnector::new(http.clone())));
    map.insert(CloudPlatform::C139, Arc::new(C139Connector::new(http.clone())));
    map.insert(CloudPlatform::Wopan, Arc::new(WopanConnector::new(http.clone())));
    map.insert(CloudPlatform::Guangya, Arc::new(GuangyaConnector::new(http.clone())));
    map.insert(CloudPlatform::Lanzou, Arc::new(LanzouConnector::new(http.clone())));
    map.insert(CloudPlatform::ILanzou, Arc::new(ILanzouConnector::new(http.clone())));
    map.insert(CloudPlatform::Ctfile, Arc::new(CtfileConnector::new(http.clone())));
    map.insert(CloudPlatform::Feijipan, Arc::new(FeijipanConnector::new(http.clone())));
    map.insert(CloudPlatform::Pikpak, Arc::new(PikPakConnector::new(http.clone())));
    map.insert(CloudPlatform::Weiyun, Arc::new(WeiyunConnector::new(http.clone())));
    map.insert(CloudPlatform::Pan115, Arc::new(Pan115Connector::new(http.clone())));
    map.insert(CloudPlatform::Xunlei, Arc::new(XunleiConnector::new(http.clone())));
    map.insert(CloudPlatform::Github, Arc::new(GitHubConnector::new(http.clone())));
    map.insert(CloudPlatform::Webdav, Arc::new(WebDavConnector::new(http.clone())));
    map
}

/// Convenience: build the default connector map and look up one platform.
pub fn connector_for(
    http: &JsonHttp,
    platform: CloudPlatform,
) -> Option<Arc<dyn CloudConnector>> {
    default_connectors(http).get(&platform).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_contains_all_platforms() {
        let http = JsonHttp::new();
        let connectors = default_connectors(&http);
        for platform in CloudPlatform::ALL {
            assert!(
                connectors.contains_key(&platform),
                "missing connector for {}",
                platform.key()
            );
            assert_eq!(
                connectors.get(&platform).unwrap().platform(),
                platform
            );
        }
    }
}
