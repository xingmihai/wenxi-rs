//! Port of `lib/domain/github_acceleration.dart`.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::{json, Value};

use crate::error::{require, AppError, AppResult};
use crate::json::{as_json, Json, JsonExt};
use crate::models::DownloadSpec;

fn has_bad_escape(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !(bytes[i + 1] as char).is_ascii_hexdigit()
                || !(bytes[i + 2] as char).is_ascii_hexdigit()
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

fn presets() -> &'static HashMap<&'static str, &'static str> {
    static PRESETS: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    PRESETS.get_or_init(|| {
        HashMap::from([
            ("gh-proxy.com", "https://gh-proxy.com/"),
            ("ghproxy.net", "https://ghproxy.net/"),
            ("ghfast.top", "https://ghfast.top/"),
        ])
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubAcceleration {
    pub mode: String,
    pub custom_url: String,
}

impl Default for GitHubAcceleration {
    fn default() -> Self {
        Self { mode: Self::DEFAULT_MODE.to_string(), custom_url: String::new() }
    }
}

impl GitHubAcceleration {
    pub const DEFAULT_MODE: &'static str = "gh-proxy.com";
    pub const TEST_URL: &'static str =
        "https://raw.githubusercontent.com/octocat/Hello-World/master/README";
    pub const RANGE_TEST_URL: &'static str =
        "https://raw.githubusercontent.com/git/git/master/COPYING";

    pub fn label(&self) -> String {
        match self.mode.as_str() {
            "custom" => "自定义代理".to_string(),
            mode if presets().contains_key(mode) => mode.to_string(),
            _ => "直连".to_string(),
        }
    }

    pub fn prefix(&self) -> String {
        if self.mode == "custom" {
            Self::valid_prefix(&self.custom_url).unwrap_or_default()
        } else {
            presets().get(self.mode.as_str()).copied().unwrap_or("").to_string()
        }
    }

    pub fn normalize_prefix(input: &str) -> AppResult<String> {
        let text = input.trim();
        require(
            !text.is_empty() && text.chars().count() <= 2048,
            "请输入有效的 GitHub 加速地址",
        )?;
        require(
            !text
                .chars()
                .any(|c| c.is_whitespace() || c <= '\u{20}' || c == '\u{7f}' || c == '\\'),
            "加速地址不能包含空格或控制字符",
        )?;
        let value = if text.contains("://") {
            text.to_string()
        } else {
            format!("https://{text}")
        };
        let uri = url::Url::parse(&value).ok();
        let valid = uri
            .as_ref()
            .map(|u| {
                matches!(u.scheme(), "http" | "https")
                    && !u.host_str().unwrap_or("").is_empty()
                    && u.port_or_known_default().map(|p| (1..=65535).contains(&p)).unwrap_or(false)
                    && u.username().is_empty()
                    && u.password().is_none()
                    && u.query().is_none()
                    && u.fragment().is_none()
                    && !u.path().contains("://")
                    && !has_bad_escape(&value)
            })
            .unwrap_or(false);
        require(
            valid,
            "请输入 HTTP 或 HTTPS 地址，不要包含账号、密码、查询参数或待下载链接",
        )?;
        let normalized = uri.unwrap().to_string();
        Ok(if normalized.ends_with('/') {
            normalized
        } else {
            format!("{normalized}/")
        })
    }

    pub fn valid_prefix(input: &str) -> Option<String> {
        Self::normalize_prefix(input).ok()
    }

    /// Only anonymous public file URLs go to a third-party download proxy.
    /// Signed URLs, API calls and caller-specific headers retain their origin.
    pub fn permits(url: &str, headers: &HashMap<String, String>) -> bool {
        let Ok(uri) = url::Url::parse(url) else {
            return false;
        };
        if uri.scheme() != "https" || uri.port() != Some(443) {
            return false;
        }
        if !uri.username().is_empty() || uri.password().is_some() {
            return false;
        }
        if uri.query().is_some() || uri.fragment().is_some() {
            return false;
        }
        let allowed = [
            "user-agent",
            "accept",
            "accept-encoding",
            "accept-language",
            "range",
            "if-range",
            "if-match",
            "if-none-match",
            "if-modified-since",
            "if-unmodified-since",
            "cache-control",
        ];
        if headers
            .keys()
            .any(|key| !allowed.contains(&key.to_lowercase().as_str()))
        {
            return false;
        }
        let segments: Vec<&str> = uri
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        if segments.len() < 4 {
            return false;
        }
        match uri.host_str().map(|h| h.to_lowercase()).unwrap_or_default().as_str() {
            "raw.githubusercontent.com" => true,
            "codeload.github.com" => {
                matches!(segments[2], "zip" | "tar.gz" | "legacy.zip" | "legacy.tar.gz")
            }
            "github.com" => {
                segments[2] == "archive"
                    || segments[2] == "raw"
                    || (segments.len() >= 6
                        && segments[2] == "releases"
                        && (segments[3] == "download"
                            || (segments[3] == "latest" && segments[4] == "download")))
            }
            _ => false,
        }
    }

    pub fn url_for(&self, url: &str, headers: &HashMap<String, String>) -> String {
        let base = self.prefix();
        if !base.is_empty() && Self::permits(url, headers) {
            format!("{base}{url}")
        } else {
            url.to_string()
        }
    }

    pub fn apply(&self, spec: &DownloadSpec) -> DownloadSpec {
        if spec.network_policy.is_some() || spec.is_torrent() || spec.is_ed2k() {
            return spec.clone();
        }
        let url = self.url_for(&spec.url, &spec.headers);
        if url == spec.url {
            spec.clone()
        } else {
            let mut next = spec.clone();
            next.url = url;
            next
        }
    }

    pub fn download_candidates(&self, spec: &DownloadSpec) -> Vec<DownloadSpec> {
        let preferred = self.apply(spec);
        if preferred.url == spec.url || !Self::permits(&spec.url, &spec.headers) {
            return vec![preferred];
        }
        let mut urls: Vec<String> = Vec::new();
        urls.push(preferred.url.clone());
        urls.push(spec.url.clone());
        for prefix in presets().values() {
            urls.push(format!("{prefix}{}", spec.url));
        }
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for url in urls {
            if !seen.insert(url.clone()) {
                continue;
            }
            if url == spec.url {
                out.push(spec.clone());
            } else {
                let mut next = spec.clone();
                next.url = url;
                out.push(next);
            }
        }
        out
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({"mode": self.mode, "customUrl": self.custom_url}))
    }

    pub fn from_json(data: &Json, migrate_legacy_default: bool) -> Self {
        let custom = Self::valid_prefix(&data.str("customUrl")).unwrap_or_default();
        let saved_mode = data.str_or("mode", Self::DEFAULT_MODE);
        let mode = if migrate_legacy_default && saved_mode == "direct" {
            Self::DEFAULT_MODE.to_string()
        } else {
            saved_mode
        };
        let mode = if presets().contains_key(mode.as_str())
            || (mode == "custom" && !custom.is_empty())
        {
            mode
        } else {
            "direct".to_string()
        };
        Self { mode, custom_url: custom }
    }
}
