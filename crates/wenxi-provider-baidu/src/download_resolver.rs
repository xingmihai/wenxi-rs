//! Port of `lib/data/providers/baidu_download_resolver.dart`.
//!
//! Account downloads always resolve on the device, regardless of file size.

use wenxi_core::error::AppResult;
use wenxi_core::json::Json;
use wenxi_http::JsonHttp;

use crate::local_preview::BaiduLocalPreview;
use crate::resolved_link::{BaiduLinkLookup, BaiduResolvedLink};

/// Account download link resolver, backed by [`BaiduLocalPreview`] unless a
/// custom [`BaiduLinkLookup`] is injected.
pub struct BaiduDownloadResolver {
    local: Box<dyn BaiduLinkLookup>,
}

impl BaiduDownloadResolver {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            local: Box::new(LocalPreviewLookup(BaiduLocalPreview::new(http))),
        }
    }

    pub fn with_lookup(lookup: Box<dyn BaiduLinkLookup>) -> Self {
        Self { local: lookup }
    }

    pub async fn resolve(
        &self,
        cookie: &str,
        path: &str,
        file_id: &str,
        app_id: &str,
        device: &Json,
        _file_size: i64,
    ) -> AppResult<BaiduResolvedLink> {
        self.local
            .resolve(cookie, path, file_id, app_id, device)
            .await
    }
}

struct LocalPreviewLookup(BaiduLocalPreview);

#[async_trait::async_trait]
impl BaiduLinkLookup for LocalPreviewLookup {
    async fn resolve(
        &self,
        cookie: &str,
        path: &str,
        file_id: &str,
        app_id: &str,
        device: &Json,
    ) -> AppResult<BaiduResolvedLink> {
        self.0
            .resolve(cookie, path, file_id, app_id, device)
            .await
    }
}
