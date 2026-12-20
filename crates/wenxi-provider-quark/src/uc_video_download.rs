//! Port of `lib/domain/uc_video_download.dart`.

use serde_json::json;
use wenxi_core::error::{require, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::DownloadSpec;

/// Describes the downloaded transcode, independently of the original file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UcVideoDownload {
    pub resolution: String,
    pub format: String,
    pub width: i64,
    pub height: i64,
    pub size: i64,
}

pub fn label_for(resolution: &str) -> Option<&'static str> {
    Some(match resolution {
        "low" => "流畅",
        "normal" => "标清",
        "high" => "高清",
        "super" => "超清",
        "2k" => "2K",
        "4k" => "4K",
        _ => return None,
    })
}

pub fn resolution_rank(resolution: &str) -> Option<usize> {
    Some(match resolution {
        "low" => 0,
        "normal" => 1,
        "high" => 2,
        "super" => 3,
        "2k" => 4,
        "4k" => 5,
        _ => return None,
    })
}

impl UcVideoDownload {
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

    pub fn label(&self) -> &'static str {
        label_for(&self.resolution).unwrap_or("")
    }

    pub fn dimensions(&self) -> String {
        format!("{}×{}", self.width, self.height)
    }

    pub fn same_as(&self, other: &UcVideoDownload) -> bool {
        self == other
    }

    pub fn file_name(&self, original: &str) -> String {
        let dot = original.rfind('.');
        let stem = match dot {
            Some(position) if position > 0 => &original[..position],
            _ => original,
        };
        format!(
            "{}（{} {}）.{}",
            stem,
            self.label(),
            self.dimensions(),
            self.extension()
        )
    }

    pub fn to_json(&self) -> Json {
        let mut map = Json::new();
        map.insert("resolution".to_string(), json!(self.resolution));
        map.insert("width".to_string(), json!(self.width));
        map.insert("height".to_string(), json!(self.height));
        map.insert("size".to_string(), json!(self.size));
        if self.format != "mp4" {
            map.insert("format".to_string(), json!(self.format));
        }
        map
    }

    pub fn from_json(json: &Json) -> AppResult<Self> {
        let resolution = json.str("resolution");
        let format = json.str_or("format", "mp4");
        let width = json.integer("width");
        let height = json.integer("height");
        let size = json.integer("size");
        require(
            label_for(&resolution).is_some()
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
        let Some(video) = spec.source.as_ref().and_then(|source| source.get("ucVideo")) else {
            return Ok(None);
        };
        Ok(Some(Self::from_json(&as_json(video))?))
    }
}
