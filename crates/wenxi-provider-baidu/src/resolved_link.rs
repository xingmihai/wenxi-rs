//! Port of `lib/data/providers/baidu_resolved_link.dart`.

use async_trait::async_trait;

use wenxi_core::error::AppResult;
use wenxi_core::json::Json;

/// A download link resolved on the device through Baidu's own APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaiduResolvedLink {
    pub url: String,
    pub preview: bool,
}

impl BaiduResolvedLink {
    pub fn new(url: impl Into<String>, preview: bool) -> Self {
        Self {
            url: url.into(),
            preview,
        }
    }

    pub fn profile(&self) -> &'static str {
        if self.preview {
            "baidu_preview"
        } else {
            "baidu"
        }
    }
}

/// Dart `BaiduLinkLookup` typedef. The default implementation is
/// [`crate::local_preview::BaiduLocalPreview`].
#[async_trait]
pub trait BaiduLinkLookup: Send + Sync {
    async fn resolve(
        &self,
        cookie: &str,
        path: &str,
        file_id: &str,
        app_id: &str,
        device: &Json,
    ) -> AppResult<BaiduResolvedLink>;
}
