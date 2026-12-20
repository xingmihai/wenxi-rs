//! Port of `lib/domain/uc_video_download.dart`.
//!
//! Describes the downloaded transcode, independently of the original file.

use serde_json::json;

use crate::error::{require, AppResult};
use crate::json::{as_json, Json, JsonExt};
use crate::models::DownloadSpec;

pub const UC_VIDEO_LABELS: [(&str, &str); 6] = [
    ("low", "流畅"),
    ("normal", "标清"),
    ("high", "高清"),
    ("super", "超清"),
    ("2k", "2K"),
    ("4k", "4K"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UcVideoDownload {
    pub resolution: String,
    pub format: String,
    pub width: i64,
    pub height: i64,
    pub size: i64,
}

impl UcVideoDownload {
    pub fn new(
        resolution: impl Into<String>,
        width: i64,
        height: i64,
        size: i64,
        format: Option<&str>,
    ) -> Self {
        Self {
            resolution: resolution.into(),
            format: format.unwrap_or("mp4").to_string(),
            width,
            height,
            size,
        }
    }

    pub fn segmented(&self) -> bool {
        self.format != "mp4"
    }

    pub fn extension(&self) -> &'static str {
        if self.format == "hls_ts" {
            "ts"
        } else {
            "mp4"
        }
    }

    pub fn label(&self) -> &str {
        UC_VIDEO_LABELS
            .iter()
            .find(|(key, _)| *key == self.resolution)
            .map(|(_, label)| *label)
            .unwrap_or(self.resolution.as_str())
    }

    pub fn dimensions(&self) -> String {
        format!("{}×{}", self.width, self.height)
    }

    pub fn same_as(&self, other: &UcVideoDownload) -> bool {
        self.resolution == other.resolution
            && self.width == other.width
            && self.height == other.height
            && self.size == other.size
            && self.format == other.format
    }

    pub fn file_name(&self, original: &str) -> String {
        let dot = original.rfind('.');
        let stem = match dot {
            Some(index) if index > 0 => &original[..index],
            _ => original,
        };
        format!(
            "{stem}（{} {}）.{}",
            self.label(),
            self.dimensions(),
            self.extension()
        )
    }

    pub fn to_json(&self) -> Json {
        let mut value = json!({
            "resolution": self.resolution,
            "width": self.width,
            "height": self.height,
            "size": self.size,
        });
        if self.format != "mp4" {
            value["format"] = json!(self.format);
        }
        as_json(&value)
    }

    pub fn from_json(json: &Json) -> AppResult<Self> {
        let resolution = json.str("resolution");
        let format = json.str_or("format", "mp4");
        let width = json.integer("width");
        let height = json.integer("height");
        let size = json.integer("size");
        require(
            UC_VIDEO_LABELS.iter().any(|(key, _)| *key == resolution)
                && matches!(format.as_str(), "mp4" | "hls_ts" | "hls_mp4")
                && width > 0
                && width <= 32768
                && height > 0
                && height <= 32768
                && size > 0,
            "UC 可播放版本的画质或大小信息不完整，请重新打开文件列表",
        )?;
        Ok(Self {
            resolution,
            format,
            width,
            height,
            size,
        })
    }

    pub fn from_spec(spec: &DownloadSpec) -> AppResult<Option<Self>> {
        let Some(value) = spec
            .source
            .as_ref()
            .and_then(|source| source.get("ucVideo"))
        else {
            return Ok(None);
        };
        let json = as_json(value);
        UcVideoDownload::from_json(&json).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::UcVideoDownload;

    #[test]
    fn formats_file_names_and_roundtrips() {
        let video = UcVideoDownload::new("super", 1920, 1080, 1024, Some("hls_ts"));
        assert_eq!(video.file_name("电影.mp4"), "电影（超清 1920×1080）.ts");
        assert!(video.segmented());
        let json = video.to_json();
        let parsed = UcVideoDownload::from_json(&json).unwrap();
        assert!(parsed.same_as(&video));
    }

    #[test]
    fn validates_missing_metadata() {
        let json = crate::json::as_json(&serde_json::json!({"resolution": "super", "width": 0}));
        assert_eq!(
            UcVideoDownload::from_json(&json).unwrap_err().message,
            "UC 可播放版本的画质或大小信息不完整，请重新打开文件列表"
        );
    }
}
