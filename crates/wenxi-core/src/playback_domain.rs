//! Port of `lib/domain/playback.dart`, `playback_source.dart`,
//! `playback_screen_display.dart` and `playback_folder.dart`.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::downloads::DownloadOrigin;
use crate::json::{as_json, Json, JsonExt};
use crate::models::{BrowseMode, BrowseSession, CloudFile, CloudPlatform, LinkKind};
use crate::torrent::TorrentFile;

/// Dart `CloudPlatform.key` (used in persisted maps and playback identities).
///
/// The Rust `CloudPlatform::key()` helper keeps `Pikpak`/`Github`/`Webdav`
/// capitalized differently from the Flutter enum, so storage-facing code in
/// this module uses the original Dart spellings.
pub fn dart_platform_key(platform: CloudPlatform) -> &'static str {
    match platform {
        CloudPlatform::Pan115 => "Pan115",
        CloudPlatform::Baidu => "Baidu",
        CloudPlatform::Quark => "Quark",
        CloudPlatform::Uc => "Uc",
        CloudPlatform::Xunlei => "Xunlei",
        CloudPlatform::Pan123 => "Pan123",
        CloudPlatform::Guangya => "Guangya",
        CloudPlatform::Aliyun => "Aliyun",
        CloudPlatform::C139 => "C139",
        CloudPlatform::Tianyi => "Tianyi",
        CloudPlatform::ILanzou => "ILanzou",
        CloudPlatform::Weiyun => "Weiyun",
        CloudPlatform::Wopan => "Wopan",
        CloudPlatform::Lanzou => "Lanzou",
        CloudPlatform::Ctfile => "Ctfile",
        CloudPlatform::Feijipan => "Feijipan",
        CloudPlatform::Pikpak => "PikPak",
        CloudPlatform::Github => "GitHub",
        CloudPlatform::Webdav => "WebDAV",
    }
}

/// Resolves a platform from Dart key, Dart name, or the Rust spellings.
pub fn platform_from_storage_key(value: &str) -> Option<CloudPlatform> {
    if let Some(platform) = CloudPlatform::from_key(value) {
        return Some(platform);
    }
    CloudPlatform::ALL
        .iter()
        .copied()
        .find(|platform| platform.name() == value || dart_platform_key(*platform) == value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlaybackFit {
    Contain,
    Cover,
    Stretch,
}

impl PlaybackFit {
    pub const ALL: [PlaybackFit; 3] = [Self::Contain, Self::Cover, Self::Stretch];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Contain => "contain",
            Self::Cover => "cover",
            Self::Stretch => "stretch",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|item| item.as_str() == value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlaybackOrientation {
    System,
    Portrait,
    Landscape,
}

impl PlaybackOrientation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Portrait => "portrait",
            Self::Landscape => "landscape",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlaybackPlaylistOrder {
    Source,
    Ascending,
    Descending,
}

impl PlaybackPlaylistOrder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Ascending => "ascending",
            Self::Descending => "descending",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        match value {
            "source" => Some(Self::Source),
            "ascending" => Some(Self::Ascending),
            "descending" => Some(Self::Descending),
            _ => None,
        }
    }
}

/// Dart `playbackFolderFields`.
pub const PLAYBACK_FOLDER_FIELDS: [&str; 15] = [
    "rate",
    "skipIntroSeconds",
    "skipOutroSeconds",
    "subtitles",
    "subtitleSize",
    "subtitleBottom",
    "subtitleBackground",
    "subtitleBackgroundColor",
    "subtitleBackgroundOpacity",
    "fit",
    "aspectRatio",
    "videoScale",
    "videoOffsetX",
    "videoOffsetY",
    "videoRotation",
];

/// Dart `playbackAspectRatios`.
pub const PLAYBACK_ASPECT_RATIOS: [(&str, f64); 6] = [
    ("原始比例", 0.0),
    ("16:9", 16.0 / 9.0),
    ("4:3", 4.0 / 3.0),
    ("21:9", 21.0 / 9.0),
    ("1:1", 1.0),
    ("9:16", 9.0 / 16.0),
];

pub fn playback_aspect_label(ratio: f64) -> String {
    for (label, value) in PLAYBACK_ASPECT_RATIOS {
        if (value - ratio).abs() < 0.00001 {
            return label.to_string();
        }
    }
    format!("{ratio:.2}:1")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubtitleBackground {
    None,
    Black,
    Custom,
}

impl SubtitleBackground {
    pub const ALL: [SubtitleBackground; 3] = [Self::None, Self::Black, Self::Custom];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Black => "black",
            Self::Custom => "custom",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|item| item.as_str() == value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlaybackScreenItem {
    Time,
    Network,
    Resolution,
    Progress,
    Title,
    Parameters,
    Media,
}

impl PlaybackScreenItem {
    pub const ALL: [PlaybackScreenItem; 7] = [
        Self::Time,
        Self::Network,
        Self::Resolution,
        Self::Progress,
        Self::Title,
        Self::Parameters,
        Self::Media,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Time => "time",
            Self::Network => "network",
            Self::Resolution => "resolution",
            Self::Progress => "progress",
            Self::Title => "title",
            Self::Parameters => "parameters",
            Self::Media => "media",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|item| item.as_str() == value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlaybackScreenStyle {
    Outline,
    Background,
}

impl PlaybackScreenStyle {
    pub const ALL: [PlaybackScreenStyle; 2] = [Self::Outline, Self::Background];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Outline => "outline",
            Self::Background => "background",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|item| item.as_str() == value)
    }
}

/// Global viewing preferences, independent of a video's folder and layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybackScreenDisplay {
    pub enabled: bool,
    pub style: PlaybackScreenStyle,
    pub items: HashSet<PlaybackScreenItem>,
}

impl Default for PlaybackScreenDisplay {
    fn default() -> Self {
        Self {
            enabled: false,
            style: PlaybackScreenStyle::Outline,
            items: HashSet::from([
                PlaybackScreenItem::Time,
                PlaybackScreenItem::Network,
                PlaybackScreenItem::Resolution,
                PlaybackScreenItem::Progress,
                PlaybackScreenItem::Title,
            ]),
        }
    }
}

impl PlaybackScreenDisplay {
    pub fn visible(&self) -> bool {
        self.enabled && !self.items.is_empty()
    }

    pub fn from_json(json: &Json) -> Self {
        let saved = json.get("items");
        let items = match saved {
            Some(Value::Array(values)) => PlaybackScreenItem::ALL
                .iter()
                .copied()
                .filter(|item| values.iter().any(|v| v.as_str() == Some(item.as_str())))
                .collect(),
            _ => Self::default().items,
        };
        Self {
            enabled: json.boolean("enabled"),
            style: PlaybackScreenStyle::from_str(&json.str("style"))
                .unwrap_or(PlaybackScreenStyle::Outline),
            items,
        }
    }

    pub fn to_json(&self) -> Json {
        let items: Vec<Value> = PlaybackScreenItem::ALL
            .iter()
            .filter(|item| self.items.contains(item))
            .map(|item| json!(item.as_str()))
            .collect();
        as_json(&json!({
            "enabled": self.enabled,
            "style": self.style.as_str(),
            "items": items,
        }))
    }

    pub fn copy_with(
        &self,
        enabled: Option<bool>,
        style: Option<PlaybackScreenStyle>,
    ) -> Self {
        Self {
            enabled: enabled.unwrap_or(self.enabled),
            style: style.unwrap_or(self.style),
            items: self.items.clone(),
        }
    }

    pub fn with_item(&self, item: PlaybackScreenItem, show: bool) -> Self {
        let mut items = self.items.clone();
        if show {
            items.insert(item);
        } else {
            items.remove(&item);
        }
        Self { enabled: self.enabled, style: self.style, items }
    }
}

/// Display dimensions include pixel aspect ratio and rotation, exactly once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VideoGeometry {
    pub width: i64,
    pub height: i64,
}

impl VideoGeometry {
    pub fn new(width: i64, height: i64) -> Self {
        Self { width, height }
    }

    pub fn aspect_ratio(&self) -> f64 {
        self.width as f64 / self.height as f64
    }

    pub fn from_metadata(
        width: Option<i64>,
        height: Option<i64>,
        rotation: i64,
        pixel_aspect: f64,
    ) -> Option<Self> {
        let (width, height) = (width?, height?);
        if width <= 0
            || height <= 0
            || width > 65536
            || height > 65536
            || !pixel_aspect.is_finite()
            || pixel_aspect <= 0.0
            || pixel_aspect > 100.0
        {
            return None;
        }
        let angle = ((rotation % 360) + 360) % 360;
        let radians = angle as f64 * std::f64::consts::PI / 180.0;
        let w = width as f64 * pixel_aspect;
        let h = height as f64;
        let display_width = (w * radians.cos().abs() + h * radians.sin().abs()).round();
        let display_height = (w * radians.sin().abs() + h * radians.cos().abs()).round();
        if !(1.0..=65536.0).contains(&display_width)
            || !(1.0..=65536.0).contains(&display_height)
        {
            return None;
        }
        Some(Self {
            width: display_width as i64,
            height: display_height as i64,
        })
    }

    pub fn from_json(value: &Json) -> Option<Self> {
        Self::from_metadata(
            Some(value.integer("width")),
            Some(value.integer("height")),
            0,
            1.0,
        )
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({"width": self.width, "height": self.height}))
    }
}

/// Unknown sizes preserve direction; near-square videos follow the system.
pub fn playback_orientation(
    video: bool,
    automatic: bool,
    width: Option<i64>,
    height: Option<i64>,
) -> Option<PlaybackOrientation> {
    if !video || !automatic {
        return Some(PlaybackOrientation::System);
    }
    let (width, height) = (width?, height?);
    if width <= 0 || height <= 0 {
        return None;
    }
    if (width as f64 / height as f64 - 1.0).abs() <= 0.02 {
        return Some(PlaybackOrientation::System);
    }
    Some(if width > height {
        PlaybackOrientation::Landscape
    } else {
        PlaybackOrientation::Portrait
    })
}

pub fn finite_range(value: f64, fallback: f64, min: f64, max: f64) -> f64 {
    let value = if value.is_finite() { value } else { fallback };
    value.clamp(min, max)
}

fn number_or(value: &Json, key: &str, fallback: f64) -> f64 {
    match value.get(key) {
        Some(Value::Number(number)) => number.as_f64().unwrap_or(fallback),
        Some(Value::String(text)) => text.parse::<f64>().unwrap_or(fallback),
        _ => fallback,
    }
}

fn integer_or(value: &Json, key: &str, fallback: i64) -> i64 {
    match value.get(key) {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_u64().map(|v| v as i64))
            .or_else(|| number.as_f64().map(|v| v as i64))
            .unwrap_or(fallback),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(fallback),
        _ => fallback,
    }
}

fn strict_int_value(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|v| i64::try_from(v).ok())),
        Value::String(text) => text.parse::<i64>().ok(),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlaybackPreferences {
    pub rate: f64,
    pub boost_rate: f64,
    pub volume: f64,
    pub auto_next: bool,
    pub auto_rotate: bool,
    pub resume: bool,
    pub subtitles: bool,
    pub subtitle_size: f64,
    pub subtitle_bottom: f64,
    pub subtitle_background: SubtitleBackground,
    pub subtitle_background_color: i64,
    pub subtitle_background_opacity: f64,
    pub fit: PlaybackFit,
    pub aspect_ratio: f64,
    pub video_scale: f64,
    pub video_offset_x: f64,
    pub video_offset_y: f64,
    pub video_rotation: f64,
    pub controls_scale: f64,
    pub show_resolution: bool,
    pub show_cast_button: bool,
    pub show_speed_button: bool,
    pub show_playlist_button: bool,
    pub show_next_button: bool,
    pub show_lock_button: bool,
    pub show_screenshot_button: bool,
    pub panel_layout: String,
    pub screen_display: PlaybackScreenDisplay,
    pub connections: i64,
    pub drive_connections: HashMap<String, i64>,
    pub segment_size_mib: i64,
    pub hardware_acceleration: bool,
    pub decoder_compatibility: bool,
    pub automatic_render_quality: bool,
    pub skip_intro_seconds: i64,
    pub skip_outro_seconds: i64,
}

impl Default for PlaybackPreferences {
    fn default() -> Self {
        Self {
            rate: 1.0,
            boost_rate: 2.0,
            volume: 100.0,
            auto_next: true,
            auto_rotate: true,
            resume: true,
            subtitles: true,
            subtitle_size: 22.0,
            subtitle_bottom: 0.04,
            subtitle_background: SubtitleBackground::None,
            subtitle_background_color: 0x202020,
            subtitle_background_opacity: 0.5,
            fit: PlaybackFit::Contain,
            aspect_ratio: 0.0,
            video_scale: 1.0,
            video_offset_x: 0.0,
            video_offset_y: 0.0,
            video_rotation: 0.0,
            controls_scale: 1.0,
            show_resolution: true,
            show_cast_button: true,
            show_speed_button: true,
            show_playlist_button: true,
            show_next_button: true,
            show_lock_button: true,
            show_screenshot_button: true,
            panel_layout: "auto".to_string(),
            screen_display: PlaybackScreenDisplay::default(),
            connections: 8,
            drive_connections: HashMap::new(),
            segment_size_mib: 4,
            hardware_acceleration: true,
            decoder_compatibility: false,
            automatic_render_quality: true,
            skip_intro_seconds: 0,
            skip_outro_seconds: 0,
        }
    }
}

impl PlaybackPreferences {
    pub const MIN_CONNECTIONS: i64 = 1;
    pub const MAX_CONNECTIONS: i64 = 512;
    pub const CONNECTION_PRESETS: [i64; 9] = [1, 2, 4, 8, 12, 16, 32, 64, 128];
    pub const RATES: [f64; 9] = [0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0];
    pub const MIN_RATE: f64 = 0.25;
    pub const MAX_RATE: f64 = 4.0;
    pub const MIN_BOOST_RATE: f64 = 1.25;
    pub const MAX_BOOST_RATE: f64 = 4.0;
    pub const MIN_SUBTITLE_SIZE: f64 = 14.0;
    pub const MAX_SUBTITLE_SIZE: f64 = 120.0;
    pub const MAX_VIDEO_OFFSET: f64 = 16.0;

    pub fn subtitle_background_argb(&self) -> Option<i64> {
        if self.subtitle_background == SubtitleBackground::None {
            return None;
        }
        let alpha = (self.subtitle_background_opacity * 255.0).round() as i64;
        let color = if self.subtitle_background == SubtitleBackground::Black {
            0
        } else {
            self.subtitle_background_color
        };
        Some((alpha << 24) | color)
    }

    pub fn connections_for(&self, platform: Option<CloudPlatform>) -> i64 {
        if let Some(platform) = platform {
            if let Some(saved) = self.drive_connections.get(dart_platform_key(platform)) {
                return *saved;
            }
            return match platform {
                CloudPlatform::Quark => 128,
                CloudPlatform::Baidu => 4,
                _ => 8,
            };
        }
        self.connections
    }

    fn normalize_video_rotation(degrees: f64) -> f64 {
        if !degrees.is_finite() {
            return 0.0;
        }
        let wrapped = (degrees + 180.0).rem_euclid(360.0) - 180.0;
        if wrapped == -180.0 && degrees > 0.0 {
            180.0
        } else {
            wrapped
        }
    }

    pub fn from_json(value: &Json) -> Self {
        let mut drive_connections: HashMap<String, i64> = HashMap::new();
        let connections = integer_or(value, "connections", 8)
            .clamp(Self::MIN_CONNECTIONS, Self::MAX_CONNECTIONS);
        if !value.contains_key("driveConnections") && value.contains_key("connections") {
            for platform in CloudPlatform::ALL {
                drive_connections.insert(dart_platform_key(platform).to_string(), connections);
            }
        }
        if let Some(Value::Object(entries)) = value.get("driveConnections") {
            for (key, entry) in entries {
                if let Some(platform) = platform_from_storage_key(key) {
                    if let Some(parsed) = strict_int_value(entry) {
                        drive_connections.insert(
                            dart_platform_key(platform).to_string(),
                            parsed.clamp(Self::MIN_CONNECTIONS, Self::MAX_CONNECTIONS),
                        );
                    }
                }
            }
        }
        let panel_layout = value.str("panelLayout");
        let panel_layout = if matches!(panel_layout.as_str(), "auto" | "side" | "bottom") {
            panel_layout
        } else {
            "auto".to_string()
        };
        let aspect_ratio_value = number_or(value, "aspectRatio", 0.0);
        let aspect_ratio = if aspect_ratio_value.is_finite()
            && (0.1..=10.0).contains(&aspect_ratio_value)
        {
            aspect_ratio_value
        } else {
            0.0
        };
        Self {
            rate: finite_range(
                number_or(value, "rate", 1.0),
                1.0,
                Self::MIN_RATE,
                Self::MAX_RATE,
            ),
            boost_rate: finite_range(
                number_or(value, "boostRate", 2.0),
                2.0,
                Self::MIN_BOOST_RATE,
                Self::MAX_BOOST_RATE,
            ),
            volume: finite_range(number_or(value, "volume", 100.0), 100.0, 0.0, 100.0),
            connections,
            drive_connections,
            segment_size_mib: integer_or(value, "segmentSizeMiB", 4).clamp(1, 16),
            hardware_acceleration: value.boolean_or("hardwareAcceleration", true),
            decoder_compatibility: value.boolean_or("decoderCompatibility", false),
            automatic_render_quality: value.boolean_or("automaticRenderQuality", true),
            skip_intro_seconds: integer_or(value, "skipIntroSeconds", 0).clamp(0, 600),
            skip_outro_seconds: integer_or(value, "skipOutroSeconds", 0).clamp(0, 600),
            subtitle_size: finite_range(
                number_or(value, "subtitleSize", 22.0),
                22.0,
                Self::MIN_SUBTITLE_SIZE,
                Self::MAX_SUBTITLE_SIZE,
            ),
            subtitle_bottom: finite_range(
                number_or(value, "subtitleBottom", 0.04),
                0.04,
                0.0,
                0.4,
            ),
            auto_next: value.boolean_or("autoNext", true),
            subtitle_background: SubtitleBackground::from_str(&value.str("subtitleBackground"))
                .unwrap_or(SubtitleBackground::None),
            subtitle_background_color: integer_or(value, "subtitleBackgroundColor", 0x202020)
                .clamp(0, 0xffffff),
            subtitle_background_opacity: finite_range(
                number_or(value, "subtitleBackgroundOpacity", 0.5),
                0.5,
                0.0,
                1.0,
            ),
            auto_rotate: value.boolean_or("autoRotate", true),
            resume: value.boolean_or("resume", true),
            subtitles: value.boolean_or("subtitles", true),
            fit: PlaybackFit::from_str(&value.str("fit")).unwrap_or(PlaybackFit::Contain),
            video_scale: finite_range(number_or(value, "videoScale", 1.0), 1.0, 0.5, 3.0),
            video_offset_x: finite_range(
                number_or(value, "videoOffsetX", 0.0),
                0.0,
                -Self::MAX_VIDEO_OFFSET,
                Self::MAX_VIDEO_OFFSET,
            ),
            video_offset_y: finite_range(
                number_or(value, "videoOffsetY", 0.0),
                0.0,
                -Self::MAX_VIDEO_OFFSET,
                Self::MAX_VIDEO_OFFSET,
            ),
            video_rotation: Self::normalize_video_rotation(number_or(
                value,
                "videoRotation",
                0.0,
            )),
            controls_scale: finite_range(
                number_or(value, "controlsScale", 1.0),
                1.0,
                0.8,
                1.4,
            ),
            show_resolution: value.boolean_or("showResolution", true),
            show_cast_button: value.boolean_or("showCastButton", true),
            show_speed_button: value.boolean_or("showSpeedButton", true),
            show_playlist_button: value.boolean_or("showPlaylistButton", true),
            show_next_button: value.boolean_or("showNextButton", true),
            show_lock_button: value.boolean_or("showLockButton", true),
            show_screenshot_button: value.boolean_or("showScreenshotButton", true),
            screen_display: PlaybackScreenDisplay::from_json(&value.obj("screenDisplay")),
            panel_layout,
            aspect_ratio,
        }
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "rate": self.rate,
            "boostRate": self.boost_rate,
            "volume": self.volume,
            "autoNext": self.auto_next,
            "autoRotate": self.auto_rotate,
            "resume": self.resume,
            "subtitles": self.subtitles,
            "subtitleSize": self.subtitle_size,
            "subtitleBottom": self.subtitle_bottom,
            "subtitleBackground": self.subtitle_background.as_str(),
            "subtitleBackgroundColor": self.subtitle_background_color,
            "subtitleBackgroundOpacity": self.subtitle_background_opacity,
            "fit": self.fit.as_str(),
            "aspectRatio": self.aspect_ratio,
            "videoScale": self.video_scale,
            "videoOffsetX": self.video_offset_x,
            "videoOffsetY": self.video_offset_y,
            "videoRotation": self.video_rotation,
            "controlsScale": self.controls_scale,
            "showResolution": self.show_resolution,
            "showCastButton": self.show_cast_button,
            "showSpeedButton": self.show_speed_button,
            "showPlaylistButton": self.show_playlist_button,
            "showNextButton": self.show_next_button,
            "showLockButton": self.show_lock_button,
            "showScreenshotButton": self.show_screenshot_button,
            "panelLayout": self.panel_layout,
            "screenDisplay": self.screen_display.to_json(),
            "connections": self.connections,
            "driveConnections": self.drive_connections,
            "segmentSizeMiB": self.segment_size_mib,
            "hardwareAcceleration": self.hardware_acceleration,
            "decoderCompatibility": self.decoder_compatibility,
            "automaticRenderQuality": self.automatic_render_quality,
            "skipIntroSeconds": self.skip_intro_seconds,
            "skipOutroSeconds": self.skip_outro_seconds,
        }))
    }

    pub fn copy_with(&self, patch: &PlaybackPreferencesPatch) -> Self {
        let mut value = self.to_json();
        if let Some(v) = patch.rate {
            value.insert("rate".into(), json!(v));
        }
        if let Some(v) = patch.boost_rate {
            value.insert("boostRate".into(), json!(v));
        }
        if let Some(v) = patch.volume {
            value.insert("volume".into(), json!(v));
        }
        if let Some(v) = patch.subtitle_size {
            value.insert("subtitleSize".into(), json!(v));
        }
        if let Some(v) = patch.subtitle_bottom {
            value.insert("subtitleBottom".into(), json!(v));
        }
        if let Some(v) = patch.subtitle_background {
            value.insert("subtitleBackground".into(), json!(v.as_str()));
        }
        if let Some(v) = patch.subtitle_background_color {
            value.insert("subtitleBackgroundColor".into(), json!(v));
        }
        if let Some(v) = patch.subtitle_background_opacity {
            value.insert("subtitleBackgroundOpacity".into(), json!(v));
        }
        if let Some(v) = patch.auto_next {
            value.insert("autoNext".into(), json!(v));
        }
        if let Some(v) = patch.auto_rotate {
            value.insert("autoRotate".into(), json!(v));
        }
        if let Some(v) = patch.resume {
            value.insert("resume".into(), json!(v));
        }
        if let Some(v) = patch.subtitles {
            value.insert("subtitles".into(), json!(v));
        }
        if let Some(v) = patch.fit {
            value.insert("fit".into(), json!(v.as_str()));
        }
        if let Some(v) = patch.aspect_ratio {
            value.insert("aspectRatio".into(), json!(v));
        }
        if let Some(v) = patch.video_scale {
            value.insert("videoScale".into(), json!(v));
        }
        if let Some(v) = patch.video_offset_x {
            value.insert("videoOffsetX".into(), json!(v));
        }
        if let Some(v) = patch.video_offset_y {
            value.insert("videoOffsetY".into(), json!(v));
        }
        if let Some(v) = patch.video_rotation {
            value.insert("videoRotation".into(), json!(v));
        }
        if let Some(v) = patch.controls_scale {
            value.insert("controlsScale".into(), json!(v));
        }
        if let Some(v) = patch.show_resolution {
            value.insert("showResolution".into(), json!(v));
        }
        if let Some(v) = patch.show_cast_button {
            value.insert("showCastButton".into(), json!(v));
        }
        if let Some(v) = patch.show_speed_button {
            value.insert("showSpeedButton".into(), json!(v));
        }
        if let Some(v) = patch.show_playlist_button {
            value.insert("showPlaylistButton".into(), json!(v));
        }
        if let Some(v) = patch.show_next_button {
            value.insert("showNextButton".into(), json!(v));
        }
        if let Some(v) = patch.show_lock_button {
            value.insert("showLockButton".into(), json!(v));
        }
        if let Some(v) = patch.show_screenshot_button {
            value.insert("showScreenshotButton".into(), json!(v));
        }
        if let Some(v) = &patch.panel_layout {
            value.insert("panelLayout".into(), json!(v));
        }
        if let Some(v) = &patch.screen_display {
            value.insert("screenDisplay".into(), Value::Object(v.to_json()));
        }
        if let Some(v) = patch.connections {
            value.insert("connections".into(), json!(v));
        }
        if let Some(v) = &patch.drive_connections {
            value.insert(
                "driveConnections".into(),
                serde_json::to_value(v).unwrap_or(Value::Null),
            );
        }
        if let Some(v) = patch.segment_size_mib {
            value.insert("segmentSizeMiB".into(), json!(v));
        }
        if let Some(v) = patch.hardware_acceleration {
            value.insert("hardwareAcceleration".into(), json!(v));
        }
        if let Some(v) = patch.decoder_compatibility {
            value.insert("decoderCompatibility".into(), json!(v));
        }
        if let Some(v) = patch.automatic_render_quality {
            value.insert("automaticRenderQuality".into(), json!(v));
        }
        if let Some(v) = patch.skip_intro_seconds {
            value.insert("skipIntroSeconds".into(), json!(v));
        }
        if let Some(v) = patch.skip_outro_seconds {
            value.insert("skipOutroSeconds".into(), json!(v));
        }
        Self::from_json(&value)
    }

    pub fn with_layout(&self, layout: &PlaybackPreferences) -> Self {
        self.copy_with(&PlaybackPreferencesPatch {
            controls_scale: Some(layout.controls_scale),
            show_resolution: Some(layout.show_resolution),
            show_cast_button: Some(layout.show_cast_button),
            show_speed_button: Some(layout.show_speed_button),
            show_playlist_button: Some(layout.show_playlist_button),
            show_next_button: Some(layout.show_next_button),
            show_lock_button: Some(layout.show_lock_button),
            show_screenshot_button: Some(layout.show_screenshot_button),
            panel_layout: Some(layout.panel_layout.clone()),
            ..Default::default()
        })
    }
}

/// Patch accepted by [`PlaybackPreferences::copy_with`].
#[derive(Debug, Clone, Default)]
pub struct PlaybackPreferencesPatch {
    pub rate: Option<f64>,
    pub boost_rate: Option<f64>,
    pub volume: Option<f64>,
    pub subtitle_size: Option<f64>,
    pub subtitle_bottom: Option<f64>,
    pub subtitle_background: Option<SubtitleBackground>,
    pub subtitle_background_color: Option<i64>,
    pub subtitle_background_opacity: Option<f64>,
    pub auto_next: Option<bool>,
    pub auto_rotate: Option<bool>,
    pub resume: Option<bool>,
    pub subtitles: Option<bool>,
    pub fit: Option<PlaybackFit>,
    pub aspect_ratio: Option<f64>,
    pub video_scale: Option<f64>,
    pub video_offset_x: Option<f64>,
    pub video_offset_y: Option<f64>,
    pub video_rotation: Option<f64>,
    pub controls_scale: Option<f64>,
    pub show_resolution: Option<bool>,
    pub show_cast_button: Option<bool>,
    pub show_speed_button: Option<bool>,
    pub show_playlist_button: Option<bool>,
    pub show_next_button: Option<bool>,
    pub show_lock_button: Option<bool>,
    pub show_screenshot_button: Option<bool>,
    pub panel_layout: Option<String>,
    pub screen_display: Option<PlaybackScreenDisplay>,
    pub connections: Option<i64>,
    pub drive_connections: Option<HashMap<String, i64>>,
    pub segment_size_mib: Option<i64>,
    pub hardware_acceleration: Option<bool>,
    pub decoder_compatibility: Option<bool>,
    pub automatic_render_quality: Option<bool>,
    pub skip_intro_seconds: Option<i64>,
    pub skip_outro_seconds: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlaybackBookmark {
    pub position_ms: i64,
    pub duration_ms: i64,
    pub updated_at: i64,
    pub completed: bool,
    pub name: String,
    pub source: Option<PlaybackSource>,
}

impl PlaybackBookmark {
    pub fn resume_position_ms(&self) -> i64 {
        if self.completed || self.duration_ms <= 0 || self.position_ms / 1000 < 5 {
            return 0;
        }
        let remaining_ms = self.duration_ms - self.position_ms;
        let duration_seconds = self.duration_ms / 1000;
        let tail = (duration_seconds as f64 * 0.02).min(30.0).max(5.0);
        if (remaining_ms / 1000) as f64 <= tail {
            0
        } else {
            self.position_ms
        }
    }

    pub fn from_json(value: &Json) -> Self {
        Self {
            position_ms: integer_or(value, "position", 0).clamp(0, 31_536_000_000),
            duration_ms: integer_or(value, "duration", 0).clamp(0, 31_536_000_000),
            updated_at: integer_or(value, "updatedAt", 0),
            completed: value.boolean("completed"),
            name: value.str("name"),
            source: PlaybackSource::try_from_json(value.get("source")),
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map = json!({
            "position": self.position_ms,
            "duration": self.duration_ms,
            "updatedAt": self.updated_at,
            "completed": self.completed,
            "name": self.name,
        });
        if let Some(source) = &self.source {
            map["source"] = Value::Object(source.to_json());
        }
        as_json(&map)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlaybackEntry {
    pub id: String,
    pub key: String,
    pub name: String,
    pub video: bool,
    pub platform: Option<CloudPlatform>,
    pub torrent: bool,
    pub source: Option<PlaybackSource>,
    pub settings_folder: Option<String>,
}

impl PlaybackEntry {
    pub fn new(id: impl Into<String>, key: impl Into<String>, name: impl Into<String>, video: bool) -> Self {
        Self {
            id: id.into(),
            key: key.into(),
            name: name.into(),
            video,
            platform: None,
            torrent: false,
            source: None,
            settings_folder: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlaybackRecord {
    pub key: String,
    pub bookmark: PlaybackBookmark,
}

impl PlaybackRecord {
    pub fn name(&self) -> &str {
        &self.bookmark.name
    }

    pub fn source(&self) -> Option<&PlaybackSource> {
        self.bookmark.source.as_ref()
    }
}

fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn playback_key(identity: &Value) -> String {
    let encoded = serde_json::to_string(identity).unwrap_or_default();
    sha256_hex(&encoded)
}

pub fn cloud_playback_key(
    session: &BrowseSession,
    file: &CloudFile,
    account_revision: Option<i64>,
) -> String {
    let mut identity: Vec<Value> = vec![
        json!(dart_platform_key(session.platform)),
        json!(session.mode.as_str()),
        json!(account_revision),
        json!(session
            .source_link
            .as_ref()
            .and_then(|link| link.share_id.clone())
            .unwrap_or_else(|| session.root_id.clone())),
        json!(file.id),
        json!(file.size),
        json!(file.modified_at),
        json!(file.hash_type.clone()),
        json!(file.hash_value.clone()),
    ];
    if session.is_family() {
        identity.push(json!(["family", session.family_id()]));
    }
    if !session.personal_space_id().is_empty() {
        identity.push(json!(["drive", session.personal_space_id()]));
    }
    playback_key(&Value::Array(identity))
}

pub fn clamp_playback_position(position_ms: i64, duration_ms: i64) -> i64 {
    position_ms.clamp(0, duration_ms.max(0))
}

pub fn playback_time(time_ms: i64) -> String {
    let seconds = (time_ms / 1000).max(0);
    let hours = seconds / 3600;
    let minutes = (seconds / 60) % 60;
    let remainder = seconds % 60;
    if hours > 0 {
        format!("{hours}:{minutes:02}:{remainder:02}")
    } else {
        format!("{minutes:02}:{remainder:02}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlaybackSourceKind {
    Cloud,
    Local,
    Torrent,
    Download,
}

impl PlaybackSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloud => "cloud",
            Self::Local => "local",
            Self::Torrent => "torrent",
            Self::Download => "download",
        }
    }
}

/// Durable media identity. Short-lived playback URLs, cookies and cleanup
/// leases belong to the active session, never to a history entry.
#[derive(Debug, Clone)]
pub struct PlaybackSource {
    pub kind: PlaybackSourceKind,
    pub cloud: Option<DownloadOrigin>,
    pub path: String,
    pub download_id: String,
    pub torrent_hash: String,
    pub size: i64,
    pub torrent_index: i64,
    /// In-memory context, persisted once per info hash by PlaybackStore.
    pub torrent_data: String,
    pub torrent_files: Vec<TorrentFile>,
}

impl PartialEq for PlaybackSource {
    fn eq(&self, other: &Self) -> bool {
        let cloud_equal = match (&self.cloud, &other.cloud) {
            (None, None) => true,
            (Some(left), Some(right)) => {
                left.session == right.session
                    && left.file == right.file
                    && left.account_revision == right.account_revision
            }
            _ => false,
        };
        self.kind == other.kind
            && cloud_equal
            && self.path == other.path
            && self.download_id == other.download_id
            && self.torrent_hash == other.torrent_hash
            && self.size == other.size
            && self.torrent_index == other.torrent_index
            && self.torrent_data == other.torrent_data
            && self.torrent_files == other.torrent_files
    }
}

impl PlaybackSource {
    pub fn cloud(origin: DownloadOrigin) -> Self {
        Self {
            kind: PlaybackSourceKind::Cloud,
            cloud: Some(origin),
            path: String::new(),
            download_id: String::new(),
            torrent_hash: String::new(),
            size: 0,
            torrent_index: -1,
            torrent_data: String::new(),
            torrent_files: Vec::new(),
        }
    }

    pub fn local(
        path: impl Into<String>,
        download_id: impl Into<String>,
        size: i64,
    ) -> Self {
        Self {
            kind: PlaybackSourceKind::Local,
            cloud: None,
            path: path.into(),
            download_id: download_id.into(),
            torrent_hash: String::new(),
            size,
            torrent_index: -1,
            torrent_data: String::new(),
            torrent_files: Vec::new(),
        }
    }

    pub fn download(download_id: impl Into<String>, size: i64) -> Self {
        Self {
            kind: PlaybackSourceKind::Download,
            cloud: None,
            path: String::new(),
            download_id: download_id.into(),
            torrent_hash: String::new(),
            size,
            torrent_index: -1,
            torrent_data: String::new(),
            torrent_files: Vec::new(),
        }
    }

    pub fn torrent(
        hash: impl Into<String>,
        file: &TorrentFile,
        torrent_data: impl Into<String>,
        torrent_files: Vec<TorrentFile>,
    ) -> Self {
        Self {
            kind: PlaybackSourceKind::Torrent,
            cloud: None,
            path: file.path.clone(),
            download_id: String::new(),
            torrent_hash: hash.into(),
            size: file.size,
            torrent_index: file.index,
            torrent_data: torrent_data.into(),
            torrent_files,
        }
    }

    pub fn label(&self) -> String {
        match self.kind {
            PlaybackSourceKind::Cloud => {
                let origin = self.cloud.as_ref().expect("cloud source has origin");
                if origin.session.is_family() {
                    format!("{}家庭云", origin.session.platform.short_name())
                } else {
                    origin.session.platform.label().to_string()
                }
            }
            PlaybackSourceKind::Local => "本地文件".to_string(),
            PlaybackSourceKind::Torrent => "BT 在线播放".to_string(),
            PlaybackSourceKind::Download => "边下边播".to_string(),
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map = Json::new();
        map.insert("version".into(), json!(1));
        map.insert("kind".into(), json!(self.kind.as_str()));
        if let Some(cloud) = &self.cloud {
            let mut origin = cloud.to_json();
            let mut session = cloud.session.to_json();
            session.insert("metadata".into(), json!(cloud.session.space_metadata()));
            origin.insert("session".into(), Value::Object(session));
            let mut file = cloud.file.to_json();
            file.insert("token".into(), json!(""));
            origin.insert("file".into(), Value::Object(file));
            map.insert("origin".into(), Value::Object(origin));
        }
        if self.kind != PlaybackSourceKind::Cloud {
            map.insert("path".into(), json!(self.path));
            map.insert("size".into(), json!(self.size));
        }
        if matches!(
            self.kind,
            PlaybackSourceKind::Local | PlaybackSourceKind::Download
        ) {
            map.insert("downloadId".into(), json!(self.download_id));
        }
        if self.kind == PlaybackSourceKind::Torrent {
            map.insert("hash".into(), json!(self.torrent_hash));
            map.insert("index".into(), json!(self.torrent_index));
        }
        map
    }

    pub fn try_from_json(value: Option<&Value>) -> Option<Self> {
        let value = value?;
        if !value.is_object() {
            return None;
        }
        let json = as_json(value);
        if integer_or(&json, "version", 0) != 1 {
            return None;
        }
        match json.str("kind").as_str() {
            "download" => {
                let download_id = json.str("downloadId");
                if !download_id_matches(&download_id) {
                    return None;
                }
                Some(Self::download(download_id, integer_or(&json, "size", 0)))
            }
            "cloud" => {
                let origin = DownloadOrigin::from_json(&json.obj("origin")).ok()?;
                let session = &origin.session;
                let share_ok = session
                    .source_link
                    .as_ref()
                    .map(|link| {
                        link.kind == LinkKind::CloudShare
                            && link.platform == Some(session.platform)
                    })
                    .unwrap_or(false);
                if origin.file.id.is_empty()
                    || origin.file.is_directory
                    || !(session.mode == BrowseMode::Personal || share_ok)
                {
                    return None;
                }
                Some(Self::cloud(origin))
            }
            "local" => {
                let path = json.str("path");
                if path.is_empty() {
                    return None;
                }
                Some(Self::local(
                    path,
                    json.str("downloadId"),
                    integer_or(&json, "size", 0),
                ))
            }
            "torrent" => {
                let hash = json.str("hash");
                let index = integer_or(&json, "index", -1);
                let path = json.str("path");
                let size = integer_or(&json, "size", 0);
                if !torrent_hash_matches(&hash) || index < 0 || path.is_empty() || size <= 0 {
                    return None;
                }
                let file = TorrentFile::new(index, path, size);
                Some(Self::torrent(hash, &file, "", Vec::new()))
            }
            _ => None,
        }
    }
}

fn download_id_matches(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{1,100}$").unwrap())
        .is_match(value)
}

fn torrent_hash_matches(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{40}$").unwrap())
        .is_match(value)
}

/// A folder identity must not depend on expiring URLs or credential refreshes.
pub fn playback_folder(entry: &PlaybackEntry) -> Option<String> {
    entry
        .settings_folder
        .clone()
        .or_else(|| playback_source_folder(entry.source.as_ref()))
}

pub fn playback_source_folder(source: Option<&PlaybackSource>) -> Option<String> {
    let source = source?;
    match source.kind {
        PlaybackSourceKind::Cloud => {
            let origin = source.cloud.as_ref()?;
            let session = &origin.session;
            if origin.file.parent_id.is_empty() {
                return None;
            }
            let account = session.account_id().unwrap_or_default().trim().to_string();
            // An unbound personal origin must never share settings with another
            // account. Legacy sources can fall back to their credential revision.
            if session.mode == BrowseMode::Personal
                && account.is_empty()
                && origin.account_revision.is_none()
            {
                return None;
            }
            let account_value = if !account.is_empty() {
                Value::String(account)
            } else {
                match origin.account_revision {
                    Some(revision) => json!(revision),
                    None => Value::Null,
                }
            };
            let identity = json!([
                "folder-v1",
                dart_platform_key(session.platform),
                session.mode.as_str(),
                account_value,
                session.root_id,
                session.family_id(),
                session.personal_space_id(),
                session.source_link.as_ref().and_then(|link| link.share_id.clone()),
                origin.file.parent_id,
            ]);
            Some(playback_key(&identity))
        }
        PlaybackSourceKind::Local => {
            let path = &source.path;
            if path.is_empty() {
                return None;
            }
            if let Ok(uri) = Url::parse(path) {
                if uri.scheme() == "content" {
                    // Only document IDs describe directories; media-store row IDs do not.
                    let segments = decoded_path_segments(&uri)?;
                    let at = segments.iter().position(|segment| segment == "document")?;
                    if at + 1 >= segments.len() {
                        return None;
                    }
                    let document = &segments[at + 1];
                    if !document.contains('/') {
                        return None;
                    }
                    let authority = match uri.port() {
                        Some(port) => format!("{}:{port}", uri.host_str().unwrap_or("")),
                        None => uri.host_str().unwrap_or("").to_string(),
                    };
                    let identity = json!([
                        "document-folder",
                        authority,
                        posix_dirname(document),
                    ]);
                    return Some(playback_key(&identity));
                }
                if uri.scheme() == "file" {
                    let windows = file_uri_windows_path(&uri);
                    let file_path = uri_to_file_path(&uri, windows)?;
                    return local_folder(&file_path);
                }
            }
            local_folder(path)
        }
        PlaybackSourceKind::Torrent => {
            let path = source.path.replace('\\', "/");
            let identity = json!([
                "torrent-folder",
                source.torrent_hash,
                posix_dirname(&path),
            ]);
            Some(playback_key(&identity))
        }
        PlaybackSourceKind::Download => None,
    }
}

fn local_folder(path: &str) -> Option<String> {
    let windows = windows_path_regex().is_match(path);
    if !is_absolute_path(path, windows) {
        return None;
    }
    let folder = normalize_path(&dirname(path, windows), windows);
    let key = if windows {
        folder.to_lowercase()
    } else {
        folder
    };
    Some(playback_key(&json!(["local-folder", key])))
}

fn windows_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z]:[\\/]|^\\\\").unwrap())
}

fn file_uri_windows_path(uri: &Url) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^/[A-Za-z]:").unwrap());
    re.is_match(uri.path())
}

fn percent_decode_path(value: &str) -> Option<String> {
    percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .ok()
        .map(|decoded| decoded.into_owned())
}

fn decoded_path_segments(uri: &Url) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    for segment in uri.path_segments()? {
        segments.push(percent_decode_path(segment)?);
    }
    Some(segments)
}

fn uri_to_file_path(uri: &Url, windows: bool) -> Option<String> {
    let decoded = percent_decode_path(uri.path())?;
    if windows {
        let without_leading = if decoded.len() >= 3
            && decoded.as_bytes()[0] == b'/'
            && (decoded.as_bytes()[1] as char).is_ascii_alphabetic()
            && decoded.as_bytes()[2] == b':'
        {
            &decoded[1..]
        } else {
            decoded.as_str()
        };
        Some(without_leading.replace('/', "\\"))
    } else {
        Some(decoded)
    }
}

fn is_absolute_path(path: &str, windows: bool) -> bool {
    if windows {
        let bytes = path.as_bytes();
        if path.starts_with("\\\\") {
            return true;
        }
        bytes.len() >= 3
            && (bytes[0] as char).is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
    } else {
        path.starts_with('/')
    }
}

fn posix_dirname(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rfind('/') {
        None => ".".to_string(),
        Some(0) => "/".to_string(),
        Some(index) => {
            let parent = trimmed[..index].trim_end_matches('/');
            if parent.is_empty() {
                "/".to_string()
            } else {
                parent.to_string()
            }
        }
    }
}

fn windows_root(path: &str) -> (String, usize) {
    if let Some(rest) = path.strip_prefix("\\\\") {
        let mut parts = rest.splitn(3, '\\');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        let root = format!("\\\\{server}\\{share}");
        let root_len = root.len();
        return (root, root_len);
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && (bytes[0] as char).is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let root = format!("{}\\", &path[..2]);
        let root_len = 3;
        return (root, root_len);
    }
    (String::new(), 0)
}

fn windows_relative<'a>(path: &'a str, root_len: usize) -> &'a str {
    path[root_len.min(path.len())..].trim_matches(|c| c == '\\' || c == '/')
}

fn dirname(path: &str, windows: bool) -> String {
    if !windows {
        return posix_dirname(path);
    }
    let normalized = path.replace('/', "\\");
    let (root, root_len) = windows_root(&normalized);
    let remaining = windows_relative(&normalized, root_len);
    if remaining.is_empty() {
        return if root.is_empty() { ".".to_string() } else { root };
    }
    let parts: Vec<&str> = remaining.split('\\').filter(|part| !part.is_empty()).collect();
    if parts.len() <= 1 {
        return if root.is_empty() { ".".to_string() } else { root };
    }
    let parent = parts[..parts.len() - 1].join("\\");
    if root.starts_with("\\\\") {
        format!("{root}\\{parent}")
    } else {
        format!("{root}{parent}")
    }
}

fn normalize_path(path: &str, windows: bool) -> String {
    if !windows {
        let absolute = path.starts_with('/');
        let mut parts: Vec<&str> = Vec::new();
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if let Some(last) = parts.last() {
                        if *last != ".." {
                            parts.pop();
                        } else if !absolute {
                            parts.push("..");
                        }
                    } else if !absolute {
                        parts.push("..");
                    }
                }
                other => parts.push(other),
            }
        }
        let joined = parts.join("/");
        if absolute {
            format!("/{joined}")
        } else if joined.is_empty() {
            ".".to_string()
        } else {
            joined
        }
    } else {
        let normalized = path.replace('/', "\\");
        let (root, root_len) = windows_root(&normalized);
        let remaining = windows_relative(&normalized, root_len);
        let mut parts: Vec<&str> = Vec::new();
        for part in remaining.split('\\') {
            match part {
                "" | "." => {}
                ".." => {
                    if let Some(last) = parts.last() {
                        if *last != ".." {
                            parts.pop();
                        } else if root.is_empty() {
                            parts.push("..");
                        }
                    } else if root.is_empty() {
                        parts.push("..");
                    }
                }
                other => parts.push(other),
            }
        }
        let joined = parts.join("\\");
        if root.is_empty() {
            if joined.is_empty() {
                ".".to_string()
            } else {
                joined
            }
        } else if joined.is_empty() {
            root
        } else if root.starts_with("\\\\") {
            format!("{root}\\{joined}")
        } else {
            format!("{root}{joined}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_round_trip_and_defaults() {
        let input = as_json(&json!({
            "rate": 2.0,
            "connections": 32,
            "videoRotation": -90.0,
            "panelLayout": "side",
        }));
        let prefs = PlaybackPreferences::from_json(&input);
        assert_eq!(prefs.rate, 2.0);
        assert_eq!(prefs.connections, 32);
        assert_eq!(prefs.connections_for(Some(CloudPlatform::Quark)), 32);
        assert_eq!(prefs.video_rotation, -90.0);
        assert_eq!(prefs.panel_layout, "side");
        let value = prefs.to_json();
        assert_eq!(value["subtitleBackground"], "none");
        let round_trip = PlaybackPreferences::from_json(&value);
        assert_eq!(prefs, round_trip);
    }

    #[test]
    fn playback_time_and_geometry() {
        assert_eq!(playback_time(3_723_000), "1:02:03");
        assert_eq!(playback_time(65_000), "01:05");
        assert_eq!(playback_time(-1), "00:00");
        let geo = VideoGeometry::from_metadata(Some(1920), Some(1080), 90, 1.0).unwrap();
        assert_eq!(geo.width, 1080);
        assert_eq!(geo.height, 1920);
        assert_eq!(playback_aspect_label(16.0 / 9.0), "16:9");
    }

    #[test]
    fn playback_folder_paths() {
        let local = PlaybackSource::local("/storage/emulated/0/Movies/a.mp4", "", 10);
        let folder = playback_source_folder(Some(&local)).unwrap();
        assert_eq!(folder, playback_key(&json!(["local-folder", "/storage/emulated/0/Movies"])));

        let doc = PlaybackSource::local(
            "content://com.android.externalstorage.documents/document/primary%3AMovies%2Fa.mp4",
            "",
            10,
        );
        assert_eq!(
            playback_source_folder(Some(&doc)).unwrap(),
            playback_key(&json!([
                "document-folder",
                "com.android.externalstorage.documents",
                "primary:Movies"
            ]))
        );

        let windows = PlaybackSource::local("C:\\Users\\Alice\\Videos\\a.mp4", "", 10);
        assert_eq!(
            playback_source_folder(Some(&windows)).unwrap(),
            playback_key(&json!(["local-folder", "c:\\users\\alice\\videos"]))
        );
        let unc = PlaybackSource::local("\\\\Server\\Share\\Dir\\a.mp4", "", 10);
        assert_eq!(
            playback_source_folder(Some(&unc)).unwrap(),
            playback_key(&json!(["local-folder", "\\\\server\\share\\dir"]))
        );
    }

    #[test]
    fn bookmark_resume_rules() {
        let bookmark = PlaybackBookmark {
            position_ms: 60_000,
            duration_ms: 3_600_000,
            updated_at: 0,
            completed: false,
            name: "a".into(),
            source: None,
        };
        assert_eq!(bookmark.resume_position_ms(), 60_000);
        let near_end = PlaybackBookmark { position_ms: 3_590_000, ..bookmark.clone() };
        assert_eq!(near_end.resume_position_ms(), 0);
        let short = PlaybackBookmark { position_ms: 4_000, ..bookmark };
        assert_eq!(short.resume_position_ms(), 0);
    }
}
