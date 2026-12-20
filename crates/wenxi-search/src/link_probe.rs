//! Anonymous link health checks (port of the general flow of
//! `lib/data/resource_link_probe.dart` / `resource_link_checks.dart`).

use std::collections::HashMap;
use std::time::Duration;

use serde_json::Value;

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{CloudPlatform, LinkKind};
use wenxi_http::JsonHttp;

use crate::models::ResourceSearchHit;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceLinkState {
    Valid,
    Invalid,
    Unknown,
    Unsupported,
}

impl ResourceLinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn from_str(value: &str) -> Self {
        match value {
            "valid" => Self::Valid,
            "invalid" => Self::Invalid,
            "unsupported" => Self::Unsupported,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResourceLinkHealth {
    pub state: ResourceLinkState,
    pub checked_at: i64,
    pub message: String,
}

impl ResourceLinkHealth {
    pub fn checked(state: ResourceLinkState, checked_at: i64) -> Self {
        Self { state, checked_at, message: String::new() }
    }

    pub fn to_json(&self) -> Json {
        as_json(&serde_json::json!({
            "state": self.state.as_str(),
            "checkedAt": self.checked_at,
            "message": self.message,
        }))
    }

    pub fn from_json(value: &Json) -> Self {
        Self {
            state: ResourceLinkState::from_str(&value.str("state")),
            checked_at: value.integer("checkedAt"),
            message: value.str("message"),
        }
    }
}

pub fn can_check_resource_link(hit: &ResourceSearchHit) -> bool {
    let Some(link) = &hit.link else {
        return false;
    };
    if !matches!(link.kind, LinkKind::CloudShare) {
        return false;
    }
    link.share_id.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
        && !matches!(
            link.platform,
            Some(
                CloudPlatform::ILanzou
                    | CloudPlatform::Weiyun
                    | CloudPlatform::Webdav
                    | CloudPlatform::Github
                    | CloudPlatform::Lanzou
                    | CloudPlatform::Ctfile
                    | CloudPlatform::Feijipan
                    | CloudPlatform::Pikpak
            )
        )
}

/// Generic anonymous probe: fetch the share page with browser headers and
/// classify the result. Platform-specific deep probes are intentionally
/// reduced to this generic check in the Rust port.
pub async fn check_link(
    http: &JsonHttp,
    hit: &ResourceSearchHit,
    timeout: Duration,
) -> ResourceLinkHealth {
    let now = chrono::Utc::now().timestamp_millis();
    if !can_check_resource_link(hit) {
        return ResourceLinkHealth::checked(ResourceLinkState::Unsupported, now);
    }
    let Some(link) = &hit.link else {
        return ResourceLinkHealth::checked(ResourceLinkState::Unsupported, now);
    };
    let headers = HashMap::from([
        (
            "User-Agent".to_string(),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36".to_string(),
        ),
        ("Accept".to_string(), "text/html,application/json".to_string()),
    ]);
    let result = tokio::time::timeout(timeout, http.get(&link.url, &headers)).await;
    let response = match result {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            return ResourceLinkHealth {
                state: ResourceLinkState::Unknown,
                checked_at: now,
                message: error.message,
            }
        }
        Err(_) => {
            return ResourceLinkHealth {
                state: ResourceLinkState::Unknown,
                checked_at: now,
                message: "检测超时".to_string(),
            }
        }
    };
    let state = match response.status {
        200..=299 => {
            let body = response.body.to_lowercase();
            if body.contains("分享已失效")
                || body.contains("链接已失效")
                || body.contains("share not found")
                || body.contains("file not found")
            {
                ResourceLinkState::Invalid
            } else {
                ResourceLinkState::Valid
            }
        }
        404 | 410 => ResourceLinkState::Invalid,
        401 | 403 => ResourceLinkState::Unknown,
        _ => ResourceLinkState::Unknown,
    };
    ResourceLinkHealth {
        state,
        checked_at: now,
        message: String::new(),
    }
}

/// Sort hits by health: valid → unknown → invalid (stable).
pub fn sort_hits_by_health(
    hits: Vec<ResourceSearchHit>,
    health: &HashMap<String, ResourceLinkHealth>,
) -> Vec<ResourceSearchHit> {
    let rank = |hit: &ResourceSearchHit| -> i32 {
        match health.get(&hit.identity()).map(|h| h.state) {
            Some(ResourceLinkState::Valid) => 0,
            Some(ResourceLinkState::Unknown) => 1,
            Some(ResourceLinkState::Invalid) => 2,
            Some(ResourceLinkState::Unsupported) => 1,
            None => 1,
        }
    };
    let mut hits = hits;
    hits.sort_by_key(rank);
    hits
}

/// Parse a health snapshot saved in state (`resourceLinkHealth`).
pub fn parse_health_map(value: Option<&Value>) -> HashMap<String, ResourceLinkHealth> {
    let mut out = HashMap::new();
    if let Some(Value::Object(map)) = value {
        for (key, item) in map {
            out.insert(key.clone(), ResourceLinkHealth::from_json(&as_json(item)));
        }
    }
    out
}

/// Dummy helper to keep `AppResult` used in this module's public surface.
pub fn validate_hit(hit: &ResourceSearchHit) -> AppResult<()> {
    if hit.url.is_empty() {
        return Err(AppError::new("资源链接无效"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_sort_orders_valid_first() {
        use crate::models::ResourceSearchHit;
        let make = |url: &str| {
            let raw = serde_json::json!({"title": "t", "url": url});
            ResourceSearchHit::from_raw(&raw).unwrap()
        };
        let hits = vec![
            make("https://pan.quark.cn/s/aaa"),
            make("https://pan.quark.cn/s/bbb"),
            make("https://pan.quark.cn/s/ccc"),
        ];
        let mut health = HashMap::new();
        health.insert(
            hits[0].identity(),
            ResourceLinkHealth::checked(ResourceLinkState::Invalid, 0),
        );
        health.insert(
            hits[2].identity(),
            ResourceLinkHealth::checked(ResourceLinkState::Valid, 0),
        );
        let sorted = sort_hits_by_health(hits, &health);
        assert_eq!(sorted[0].url, "https://pan.quark.cn/s/ccc");
        assert_eq!(sorted[2].url, "https://pan.quark.cn/s/aaa");
    }
}
