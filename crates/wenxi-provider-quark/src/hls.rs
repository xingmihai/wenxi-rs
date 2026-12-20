//! Minimal port of the media inspection part of `lib/download/hls.dart`.

use std::sync::OnceLock;

use regex::Regex;
use wenxi_core::error::{require, AppError, AppResult};

pub(crate) struct HlsMedia {
    pub urls: Vec<String>,
    pub fragmented_mp4: bool,
}

fn attributes_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?:^|,)([A-Z0-9-]+)=("[^"]*"|[^,]*)"#).unwrap())
}

fn map_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"#EXT-X-MAP:[^\n]*URI="([^"]+)""#).unwrap())
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let value = match tag.find(':') {
        Some(index) => &tag[index + 1..],
        None => tag,
    };
    for caps in attributes_regex().captures_iter(value) {
        if caps.get(1).map(|m| m.as_str()) != Some(name) {
            continue;
        }
        let attribute = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let stripped = if attribute.len() >= 2
            && attribute.starts_with('"')
            && attribute.ends_with('"')
        {
            &attribute[1..attribute.len() - 1]
        } else {
            attribute
        };
        return Some(stripped.to_string());
    }
    None
}

pub(crate) struct HlsPlaylist;

impl HlsPlaylist {
    fn has_encryption(text: &str) -> bool {
        text.split('\n').any(|line| {
            let trimmed = line.trim();
            (trimmed.starts_with("#EXT-X-KEY") || trimmed.starts_with("#EXT-X-SESSION-KEY"))
                && attribute(trimmed, "METHOD").as_deref() != Some("NONE")
        })
    }

    fn resolve(base: &str, reference: &str) -> AppResult<String> {
        let base_url = url::Url::parse(base).map_err(|_| AppError::new("播放列表格式错误"))?;
        let uri = base_url
            .join(reference)
            .map_err(|_| AppError::new("播放列表含无效分片地址"))?;
        let valid = matches!(uri.scheme(), "http" | "https")
            && uri.host_str().map(|h| !h.is_empty()).unwrap_or(false)
            && uri.username().is_empty()
            && uri.password().is_none();
        require(valid, "播放列表含无效分片地址")?;
        Ok(uri.to_string())
    }

    pub fn media(base: &str, text: &str) -> AppResult<HlsMedia> {
        require(
            text.trim_start().starts_with("#EXTM3U"),
            "播放列表格式错误",
        )?;
        if Self::has_encryption(text) {
            return Err(AppError::new("暂不支持下载加密 HLS 视频"));
        }
        require(
            !text.contains("#EXT-X-BYTERANGE") && !text.contains("BYTERANGE="),
            "暂不支持此分片范围格式，请使用在线播放",
        )?;
        require(
            text.contains("#EXT-X-ENDLIST"),
            "直播流无法保存为完整文件，请使用在线播放",
        )?;
        let maps: Vec<String> = map_regex()
            .captures_iter(text)
            .filter_map(|caps| caps.get(1).map(|m| m.as_str().to_string()))
            .collect();
        require(maps.len() <= 1, "此视频包含多个初始化分片，请使用在线播放")?;
        let mut urls: Vec<String> = Vec::new();
        if let Some(map) = maps.first() {
            urls.push(Self::resolve(base, map)?);
        }
        for line in text.split('\n') {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            urls.push(Self::resolve(base, trimmed)?);
        }
        require(!urls.is_empty() && urls.len() <= 100000, "视频分片数量无效")?;
        Ok(HlsMedia {
            urls,
            fragmented_mp4: !maps.is_empty(),
        })
    }
}
