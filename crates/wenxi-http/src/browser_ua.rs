//! Port of `lib/data/desktop_browser_ua.dart` and the parts of
//! `lib/data/cloud_browser_ua.dart` that do not need the credential store.

use std::collections::HashSet;
use std::sync::Mutex;

use rand::seq::SliceRandom;
use rand::Rng;
use regex::Regex;

use wenxi_core::models::CloudPlatform;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopBrowserUa {
    pub value: String,
    pub model: String,
    pub version: String,
}

impl DesktopBrowserUa {
    pub fn new(value: impl Into<String>, model: impl Into<String>, version: impl Into<String>) -> Self {
        Self { value: value.into(), model: model.into(), version: version.into() }
    }

    pub fn built_in() -> Vec<Self> {
        let windows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";
        let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)";
        let linux = "Mozilla/5.0 (X11; Linux x86_64)";
        let webkit = "AppleWebKit/537.36 (KHTML, like Gecko)";
        let mut out = Vec::new();
        for platform in [windows, mac, linux] {
            for version in ["153", "152"] {
                out.push(Self::new(
                    format!("{platform} {webkit} Chrome/{version}.0.0.0 Safari/537.36"),
                    "chrome",
                    version,
                ));
            }
        }
        for platform in [windows, mac] {
            for version in ["153", "152"] {
                out.push(Self::new(
                    format!("{platform} {webkit} Chrome/{version}.0.0.0 Safari/537.36 Edg/{version}.0.0.0"),
                    "edge",
                    version,
                ));
            }
        }
        for platform in [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:145.0) Gecko/20100101 Firefox/145.0",
            "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
        ] {
            out.push(Self::new(platform, "firefox", "145"));
        }
        out
    }
}

/// Draw without replacement, then reshuffle when the pool is exhausted.
pub struct DesktopBrowserUaPool {
    remaining: Mutex<Vec<DesktopBrowserUa>>,
}

impl Default for DesktopBrowserUaPool {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopBrowserUaPool {
    pub fn new() -> Self {
        Self { remaining: Mutex::new(Vec::new()) }
    }

    pub fn next(&self, excluding: &HashSet<String>) -> DesktopBrowserUa {
        let mut guard = self.remaining.lock().unwrap();
        if !guard.iter().any(|ua| !excluding.contains(&ua.value)) {
            guard.clear();
            guard.extend(DesktopBrowserUa::built_in());
            let mut rng = rand::thread_rng();
            guard.shuffle(&mut rng);
        }
        let index = guard
            .iter()
            .rposition(|ua| !excluding.contains(&ua.value))
            .unwrap_or(0);
        guard.remove(index)
    }

    pub fn start(self: &std::sync::Arc<Self>) -> DesktopBrowserUaSession {
        let current = self.next(&HashSet::new());
        DesktopBrowserUaSession {
            pool: self.clone(),
            used: {
                let mut set = HashSet::new();
                set.insert(current.value.clone());
                set
            },
            current,
        }
    }
}

/// The selected identity stays fixed through a successful request chain.
pub struct DesktopBrowserUaSession {
    pool: std::sync::Arc<DesktopBrowserUaPool>,
    pub current: DesktopBrowserUa,
    used: HashSet<String>,
}

impl DesktopBrowserUaSession {
    pub const MAX_ATTEMPTS: usize = 3;

    pub fn rotate(&mut self) -> bool {
        if self.used.len() >= Self::MAX_ATTEMPTS {
            return false;
        }
        self.current = self.pool.next(&self.used);
        self.used.insert(self.current.value.clone());
        true
    }
}

/// Port of the browser identity policy. The credential store parts are
/// reduced to an in-memory pool; callers that persist a pinned UA can pass it
/// via `pin`.
#[derive(Default)]
pub struct CloudBrowserUa {
    pool: std::sync::Arc<DesktopBrowserUaPool>,
    pinned: Mutex<Option<String>>,
}

impl CloudBrowserUa {
    pub fn new() -> Self {
        Self {
            pool: std::sync::Arc::new(DesktopBrowserUaPool::new()),
            pinned: Mutex::new(None),
        }
    }

    pub fn supports(platform: CloudPlatform) -> bool {
        !matches!(
            platform,
            CloudPlatform::Baidu
                | CloudPlatform::Quark
                | CloudPlatform::Github
                | CloudPlatform::Webdav
                | CloudPlatform::Feijipan
        )
    }

    pub fn ordinary(value: &str) -> bool {
        Regex::new(
            r"^Mozilla/5\.0 \(Windows NT 10\.0; Win64; x64\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/(120|124|127|131)\.0\.0\.0 Safari/537\.36$",
        )
        .unwrap()
        .is_match(value)
    }

    pub fn pooled(value: &str) -> bool {
        DesktopBrowserUa::built_in().iter().any(|ua| ua.value == value)
    }

    pub fn secret_key(platform: CloudPlatform) -> String {
        format!("{}.browser_user_agent", platform.name())
    }

    pub fn selected(&self, _platform: CloudPlatform) -> String {
        if let Ok(guard) = self.pinned.lock() {
            if let Some(value) = guard.as_ref() {
                if Self::pooled(value) {
                    return value.clone();
                }
            }
        }
        let mut rng = rand::thread_rng();
        let built_in = DesktopBrowserUa::built_in();
        built_in[rng.gen_range(0..built_in.len())].value.clone()
    }

    pub fn pin(&self, user_agent: Option<String>) {
        if let Ok(mut guard) = self.pinned.lock() {
            *guard = user_agent.filter(|ua| Self::pooled(ua));
        }
    }

    pub fn headers(
        &self,
        platform: CloudPlatform,
        source: &std::collections::HashMap<String, String>,
    ) -> std::collections::HashMap<String, String> {
        if !Self::supports(platform) {
            return source.clone();
        }
        let mut out = source.clone();
        for (key, value) in source {
            if key.eq_ignore_ascii_case("user-agent") && Self::ordinary(value) {
                out.insert(key.clone(), self.selected(platform));
            }
        }
        out
    }

    /// Recognizable HTML edge-security page (Cloudflare/ESA/access denied).
    pub fn browser_blocked(response: &crate::HttpResult) -> bool {
        if response.status != 403 {
            return false;
        }
        let body: String = response.body.chars().take(32768).collect();
        let body = body.trim_start().to_lowercase();
        (body.starts_with("<!doctype html") || body.starts_with("<html"))
            && Regex::new(
                r"cloudflare|\besa\b|access denied|request blocked|browser|浏览器|请求被拦截|访问被拦截",
            )
            .unwrap()
            .is_match(&body)
    }
}
