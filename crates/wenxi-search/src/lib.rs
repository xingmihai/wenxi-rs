//! `wenxi-search`: public resource search client, result models, SSE decoding
//! and anonymous link health checks.
//!
//! Rust rewrite of `lib/domain/resource_search.dart`,
//! `lib/data/resource_search_api.dart`, `search_security.dart` and the generic
//! parts of `resource_link_probe.dart` / `resource_link_checks.dart`.

pub mod api;
pub mod rules;
pub mod link_probe;
pub mod models;

pub use api::{HttpResourceSearchApi, DEFAULT_SEARCH_ENDPOINT};
pub use link_probe::{
    can_check_resource_link, check_link, parse_health_map, sort_hits_by_health,
    ResourceLinkHealth, ResourceLinkState,
};
pub use models::{
    ResourceCatalog, ResourceCategory, ResourceSearchBatch, ResourceSearchFileSelection,
    ResourceSearchHit, ResourceSearchHistory, ResourceSearchLink, ResourceSearchOpenResult,
    SearchEventDecoder,
};
