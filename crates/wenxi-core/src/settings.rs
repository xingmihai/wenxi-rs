//! Port of `lib/domain/settings.dart`.

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::appearance::{AppPalette, GlassStyle};
use crate::background::BackgroundSettings;
use crate::github_acceleration::GitHubAcceleration;
use crate::json::{as_json, Json, JsonExt};
use crate::models::CloudPlatform;

pub const DEFAULT_DOWNLOAD_RETRIES: i64 = 64;
pub const MAX_DOWNLOAD_RETRIES: i64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserDisplaySettings {
    pub view: String,
    pub sort: String,
    pub ascending: bool,
    pub search_subfolders: bool,
}

impl Default for BrowserDisplaySettings {
    fn default() -> Self {
        Self {
            view: "list".to_string(),
            sort: "name".to_string(),
            ascending: true,
            search_subfolders: false,
        }
    }
}

impl BrowserDisplaySettings {
    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "view": self.view,
            "sort": self.sort,
            "ascending": self.ascending,
            "searchSubfolders": self.search_subfolders,
        }))
    }

    pub fn from_json(j: &Json) -> Self {
        Self {
            view: if j.str("view") == "grid" { "grid".into() } else { "list".into() },
            sort: match j.str("sort").as_str() {
                "size" => "size".into(),
                "date" => "date".into(),
                _ => "name".into(),
            },
            ascending: j.boolean_or("ascending", true),
            search_subfolders: j.boolean("searchSubfolders"),
        }
    }
}

pub fn connection_profiles() -> &'static HashMap<&'static str, (&'static str, i64)> {
    static PROFILES: std::sync::OnceLock<HashMap<&'static str, (&'static str, i64)>> =
        std::sync::OnceLock::new();
    PROFILES.get_or_init(|| {
        HashMap::from([
            ("github", ("GitHub", 8)),
            ("webdav", ("WebDAV", 8)),
            ("pikpak", ("PikPak网盘", 8)),
            ("feijipan", ("小飞机网盘", 8)),
            ("ctfile", ("城通网盘", 8)),
            ("baidu", ("百度网盘", 8)),
            ("baidu_direct", ("百度网盘 · 账号直链", 3)),
            ("baidu_public", ("百度网盘 · 公益解析", 64)),
            ("quark_route_1", ("夸克 · 直链", 512)),
            ("quark_route_2", ("夸克 · 快传", 64)),
            ("uc", ("UC网盘", 512)),
            ("xunlei", ("迅雷网盘", 8)),
            ("pan123", ("123网盘", 64)),
            ("guangya", ("光鸭云盘", 64)),
            ("aliyun", ("阿里云盘", 8)),
            ("yidong", ("中国移动云盘", 64)),
            ("tianyi", ("天翼云盘", 64)),
            ("ilanzou", ("蓝奏云优享版", 64)),
            ("weiyun", ("腾讯微云", 64)),
            ("pan115", ("115网盘", 16)),
            ("wopan", ("中国联通云盘", 64)),
        ])
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct AppSettings {
    pub theme: String,
    pub theme_palette: AppPalette,
    pub glass_style: GlassStyle,
    pub glass_controls: bool,
    pub glass_low_power: bool,
    pub background: BackgroundSettings,
    pub hide_resource_navigation: bool,
    pub font_scale_percent: i64,
    pub threads: i64,
    pub concurrent: i64,
    pub cross_transfer_concurrent: i64,
    pub retries: i64,
    pub speed_limit: i64,
    pub bt_upload_limit: i64,
    pub thread_overrides: HashMap<String, i64>,
    pub github_acceleration: GitHubAcceleration,
    pub destination: Option<String>,
    pub ask_download_destination: bool,
    pub browser_view: String,
    pub browser_displays: HashMap<String, BrowserDisplaySettings>,
    pub clipboard_recognition: bool,
    pub quark_guest_direct_download: bool,
    pub uc_guest_direct_download: bool,
    pub quark_authenticated_direct_download: bool,
    pub hide_guest_download_notice: bool,
    pub hide_baidu_download_notice: bool,
    pub baidu_download_notice_read: bool,
    pub warn_on_mobile_data_download: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "System".to_string(),
            theme_palette: AppPalette::Blue,
            glass_style: GlassStyle::Clear,
            glass_controls: false,
            glass_low_power: false,
            background: BackgroundSettings::default(),
            hide_resource_navigation: false,
            font_scale_percent: 100,
            threads: 64,
            concurrent: 3,
            cross_transfer_concurrent: 3,
            retries: DEFAULT_DOWNLOAD_RETRIES,
            speed_limit: 0,
            bt_upload_limit: 512 * 1024,
            thread_overrides: HashMap::new(),
            github_acceleration: GitHubAcceleration::default(),
            destination: None,
            ask_download_destination: false,
            browser_view: "list".to_string(),
            browser_displays: HashMap::new(),
            clipboard_recognition: true,
            quark_guest_direct_download: false,
            uc_guest_direct_download: true,
            quark_authenticated_direct_download: false,
            hide_guest_download_notice: false,
            hide_baidu_download_notice: false,
            baidu_download_notice_read: false,
            warn_on_mobile_data_download: true,
        }
    }
}

impl AppSettings {
    pub const MIN_FONT_SCALE_PERCENT: i64 = 80;
    pub const MAX_FONT_SCALE_PERCENT: i64 = 180;
    pub const MAX_CONCURRENT_DOWNLOADS: i64 = 32;
    pub const MAX_CONCURRENT_CROSS_TRANSFERS: i64 = 8;
    pub const QUARK_DIRECT_CONNECTION_POLICY_VERSION: i64 = 1;

    pub fn needs_quark_direct_connection_migration(j: &Json) -> bool {
        j.integer("quarkDirectConnectionPolicy") < Self::QUARK_DIRECT_CONNECTION_POLICY_VERSION
    }

    pub fn browser_display_for(&self, platform: CloudPlatform) -> BrowserDisplaySettings {
        self.browser_displays
            .get(platform.key())
            .cloned()
            .unwrap_or_else(|| BrowserDisplaySettings {
                view: self.browser_view.clone(),
                ..BrowserDisplaySettings::default()
            })
    }

    pub fn connection_profile_for(
        &self,
        platform: Option<CloudPlatform>,
        profile: Option<&str>,
    ) -> Option<String> {
        if let Some(p) = profile {
            if p == "baidu_preview" || connection_profiles().contains_key(p) {
                return Some(p.to_string());
            }
        }
        match platform? {
            CloudPlatform::Webdav => Some("webdav".into()),
            CloudPlatform::Github => Some("github".into()),
            CloudPlatform::Pikpak => Some("pikpak".into()),
            CloudPlatform::Feijipan => Some("feijipan".into()),
            CloudPlatform::Ctfile => Some("ctfile".into()),
            CloudPlatform::Baidu => Some("baidu".into()),
            CloudPlatform::Quark => Some("quark_route_1".into()),
            CloudPlatform::Uc => Some("uc".into()),
            CloudPlatform::Xunlei => Some("xunlei".into()),
            CloudPlatform::Pan123 => Some("pan123".into()),
            CloudPlatform::Guangya => Some("guangya".into()),
            CloudPlatform::Aliyun => Some("aliyun".into()),
            CloudPlatform::C139 => Some("yidong".into()),
            CloudPlatform::Tianyi => Some("tianyi".into()),
            CloudPlatform::ILanzou => Some("ilanzou".into()),
            CloudPlatform::Weiyun => Some("weiyun".into()),
            CloudPlatform::Pan115 => Some("pan115".into()),
            CloudPlatform::Wopan => Some("wopan".into()),
            CloudPlatform::Lanzou => None,
        }
    }

    pub fn connections_for(&self, platform: Option<CloudPlatform>, profile: Option<&str>) -> i64 {
        if profile == Some("lan") && platform.is_none() {
            return self.threads.clamp(1, 4);
        }
        let resolved = self.connection_profile_for(platform, profile);
        let key = resolved
            .as_deref()
            .map(|r| if r == "baidu_preview" { "baidu" } else { r });
        let Some(key) = key else {
            return self.threads.clamp(1, 512);
        };
        let override_value = self.thread_overrides.get(key).copied();
        let default_connections = connection_profiles()
            .get(key)
            .map(|(_, c)| *c)
            .unwrap_or(self.threads);
        let configured = match override_value {
            None => default_connections,
            Some(0) => self.threads,
            Some(v) => v,
        }
        .clamp(1, 512);
        if matches!(key, "aliyun" | "baidu_direct") {
            configured.clamp(1, 8)
        } else {
            configured
        }
    }

    pub fn to_json(&self) -> Json {
        let mut displays = serde_json::Map::new();
        for (key, value) in &self.browser_displays {
            displays.insert(key.clone(), Value::Object(value.to_json()));
        }
        as_json(&json!({
            "theme": self.theme,
            "themePalette": self.theme_palette.name(),
            "glassStyle": self.glass_style.name(),
            "glassControls": self.glass_controls,
            "glassLowPower": self.glass_low_power,
            "background": self.background.to_json(),
            "hideResourceNavigation": self.hide_resource_navigation,
            "fontScalePercent": self.font_scale_percent,
            "threads": self.threads,
            "concurrent": self.concurrent,
            "crossTransferConcurrent": self.cross_transfer_concurrent,
            "retries": self.retries,
            "downloadRetryPolicy": 1,
            "speedLimit": self.speed_limit,
            "btUploadLimit": self.bt_upload_limit,
            "downloadThreadOverrides": self.thread_overrides,
            "quarkDirectConnectionPolicy": Self::QUARK_DIRECT_CONNECTION_POLICY_VERSION,
            "githubAcceleration": self.github_acceleration.to_json(),
            "githubAccelerationPolicy": 1,
            "destination": self.destination,
            "askDownloadDestination": self.ask_download_destination,
            "browserView": self.browser_view,
            "browserDisplays": displays,
            "clipboardRecognition": self.clipboard_recognition,
            "quarkGuestDirectDownload": self.quark_guest_direct_download,
            "ucGuestDirectDownload": self.uc_guest_direct_download,
            "ucGuestDownloadPolicy": 1,
            "quarkAuthenticatedDirectDownload": self.quark_authenticated_direct_download,
            "hideGuestDownloadNotice": self.hide_guest_download_notice,
            "hideBaiduDownloadNotice": self.hide_baidu_download_notice,
            "baiduDownloadNoticeRead": self.baidu_download_notice_read,
            "warnOnMobileDataDownload": self.warn_on_mobile_data_download,
        }))
    }

    pub fn from_json(j: &Json) -> Self {
        let mut browser_displays = HashMap::new();
        for (key, value) in j.obj("browserDisplays") {
            if CloudPlatform::from_key(&key).is_some() && value.is_object() {
                browser_displays.insert(
                    key,
                    BrowserDisplaySettings::from_json(&as_json(&value)),
                );
            }
        }
        let mut thread_overrides = HashMap::new();
        let needs_migration = Self::needs_quark_direct_connection_migration(j);
        for (key, value) in j.obj("downloadThreadOverrides") {
            if connection_profiles().contains_key(key.as_str())
                && (key != "quark_route_1" || !needs_migration)
            {
                let parsed = match &value {
                    Value::Number(n) => n.as_i64().unwrap_or(0),
                    Value::String(s) => s.parse::<i64>().unwrap_or(0),
                    _ => 0,
                };
                thread_overrides.insert(key, parsed.clamp(0, 512));
            }
        }
        let retries = if j.integer("downloadRetryPolicy") < 1
            && j.integer_or("retries", DEFAULT_DOWNLOAD_RETRIES) == 3
        {
            DEFAULT_DOWNLOAD_RETRIES
        } else {
            j.integer_or("retries", DEFAULT_DOWNLOAD_RETRIES)
                .clamp(0, MAX_DOWNLOAD_RETRIES)
        };
        Self {
            theme: match j.str("theme").as_str() {
                "Light" => "Light".into(),
                "Dark" => "Dark".into(),
                _ => "System".into(),
            },
            theme_palette: AppPalette::parse(j.get("themePalette")),
            glass_style: GlassStyle::parse(j.get("glassStyle")),
            glass_controls: j.boolean("glassControls"),
            glass_low_power: j.boolean("glassLowPower"),
            background: BackgroundSettings::from_json(&j.obj("background")),
            hide_resource_navigation: j.boolean("hideResourceNavigation"),
            font_scale_percent: j
                .integer_or("fontScalePercent", 100)
                .clamp(Self::MIN_FONT_SCALE_PERCENT, Self::MAX_FONT_SCALE_PERCENT),
            threads: j.integer_or("threads", 64).clamp(1, 512),
            concurrent: j
                .integer_or("concurrent", 3)
                .clamp(1, Self::MAX_CONCURRENT_DOWNLOADS),
            cross_transfer_concurrent: j
                .integer_or("crossTransferConcurrent", 3)
                .clamp(1, Self::MAX_CONCURRENT_CROSS_TRANSFERS),
            retries,
            speed_limit: j.integer("speedLimit").clamp(0, 1 << 50),
            bt_upload_limit: j
                .integer_or("btUploadLimit", 512 * 1024)
                .clamp(0, 10_000_000 * 1024),
            thread_overrides,
            github_acceleration: GitHubAcceleration::from_json(
                &j.obj("githubAcceleration"),
                j.integer("githubAccelerationPolicy") < 1,
            ),
            destination: j.get("destination").and_then(|v| v.as_str()).map(str::to_string),
            ask_download_destination: j.boolean("askDownloadDestination"),
            browser_view: if j.str("browserView") == "grid" {
                "grid".into()
            } else {
                "list".into()
            },
            browser_displays,
            clipboard_recognition: j.boolean_or("clipboardRecognition", true),
            quark_guest_direct_download: j.boolean_or("quarkGuestDirectDownload", false),
            uc_guest_direct_download: if j.integer("ucGuestDownloadPolicy") >= 1 {
                j.boolean_or("ucGuestDirectDownload", true)
            } else {
                true
            },
            quark_authenticated_direct_download: j
                .boolean_or("quarkAuthenticatedDirectDownload", false),
            hide_guest_download_notice: j.boolean_or("hideGuestDownloadNotice", false),
            hide_baidu_download_notice: j.boolean_or("hideBaiduDownloadNotice", false),
            baidu_download_notice_read: j.boolean_or("baiduDownloadNoticeRead", false),
            warn_on_mobile_data_download: j.boolean_or("warnOnMobileDataDownload", true),
        }
    }

    pub fn update(&self, fields: &Json) -> Self {
        let mut merged = self.to_json();
        for (k, v) in fields {
            merged.insert(k.clone(), v.clone());
        }
        Self::from_json(&merged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_round_trip() {
        let settings = AppSettings::default();
        let json = settings.to_json();
        let back = AppSettings::from_json(&json);
        assert_eq!(back.retries, DEFAULT_DOWNLOAD_RETRIES);
        assert_eq!(back.threads, 64);
        assert_eq!(back.uc_guest_direct_download, true);
    }

    #[test]
    fn connection_profiles_resolve() {
        let settings = AppSettings::default();
        assert_eq!(settings.connections_for(Some(CloudPlatform::Quark), None), 512);
        assert_eq!(settings.connections_for(Some(CloudPlatform::Aliyun), None), 8);
        assert_eq!(settings.connections_for(Some(CloudPlatform::Github), None), 8);
    }
}
