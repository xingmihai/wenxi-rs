//! Port of `lib/download/hls.dart`.

use std::sync::OnceLock;

use regex::Regex;

use wenxi_core::error::{require, AppResult};

fn attributes_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?:^|,)([A-Z0-9-]+)=("[^"]*"|[^,]*)"#).unwrap())
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let value = match tag.find(':') {
        Some(i) => &tag[i + 1..],
        None => return None,
    };
    for caps in attributes_re().captures_iter(value) {
        if &caps[1] != name {
            continue;
        }
        let attribute = &caps[2];
        return Some(
            if attribute.len() >= 2 && attribute.starts_with('"') && attribute.ends_with('"') {
                attribute[1..attribute.len() - 1].to_string()
            } else {
                attribute.to_string()
            },
        );
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HlsMedia {
    pub urls: Vec<String>,
    pub fragmented_mp4: bool,
}

pub struct HlsPlaylist;

impl HlsPlaylist {
    pub fn validate_encryption(text: &str) -> AppResult<()> {
        let encrypted = text
            .split('\n')
            .map(|l| l.trim())
            .any(|l| {
                (l.starts_with("#EXT-X-KEY") || l.starts_with("#EXT-X-SESSION-KEY"))
                    && attribute(l, "METHOD").as_deref() != Some("NONE")
            });
        require(!encrypted, "暂不支持下载加密 HLS 视频")
    }

    pub fn resolve(base: &str, reference: &str) -> AppResult<String> {
        let base_url = url::Url::parse(base).map_err(|_| {
            wenxi_core::AppError::new("播放列表含无效分片地址")
        })?;
        let uri = base_url
            .join(reference)
            .map_err(|_| wenxi_core::AppError::new("播放列表含无效分片地址"))?;
        let valid = matches!(uri.scheme(), "http" | "https")
            && !uri.host_str().unwrap_or("").is_empty()
            && uri.username().is_empty()
            && uri.password().is_none();
        require(valid, "播放列表含无效分片地址")?;
        Ok(uri.to_string())
    }

    pub fn choose(base: &str, text: &str) -> AppResult<String> {
        Self::validate_encryption(text)?;
        let lines: Vec<String> = text.split('\n').map(|l| l.trim().to_string()).collect();
        let mut best: i64 = -1;
        let mut result = base.to_string();
        for (i, line) in lines.iter().enumerate() {
            if !line.starts_with("#EXT-X-STREAM-INF:") {
                continue;
            }
            require(
                attribute(line, "AUDIO").is_none(),
                "此视频使用独立音轨，请使用在线播放",
            )?;
            let bandwidth = attribute(line, "BANDWIDTH")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let path = lines
                .iter()
                .skip(i + 1)
                .find(|l| !l.is_empty() && !l.starts_with('#'));
            if let Some(path) = path {
                if bandwidth > best {
                    best = bandwidth;
                    result = Self::resolve(base, path)?;
                }
            }
        }
        Ok(result)
    }

    pub fn media(base: &str, text: &str) -> AppResult<HlsMedia> {
        require(text.trim_start().starts_with("#EXTM3U"), "播放列表格式错误")?;
        let lines: Vec<String> = text.split('\n').map(|l| l.trim().to_string()).collect();
        Self::validate_encryption(text)?;
        require(
            !text.contains("#EXT-X-BYTERANGE") && !text.contains("BYTERANGE="),
            "暂不支持此分片范围格式，请使用在线播放",
        )?;
        require(
            text.contains("#EXT-X-ENDLIST"),
            "直播流无法保存为完整文件，请使用在线播放",
        )?;
        let map_re = Regex::new(r#"#EXT-X-MAP:[^\n]*URI="([^"]+)""#).unwrap();
        let maps: Vec<&str> = map_re
            .captures_iter(text)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
            .collect();
        require(maps.len() <= 1, "此视频包含多个初始化分片，请使用在线播放")?;
        let mut urls: Vec<String> = Vec::new();
        if let Some(map) = maps.first() {
            urls.push(Self::resolve(base, map)?);
        }
        for line in &lines {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            urls.push(Self::resolve(base, line)?);
        }
        require(
            !urls.is_empty() && urls.len() <= 100_000,
            "视频分片数量无效",
        )?;
        Ok(HlsMedia {
            urls,
            fragmented_mp4: !maps.is_empty(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chooses_highest_bandwidth() {
        let text = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100\nlow.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=500\nhigh.m3u8\n";
        let chosen = HlsPlaylist::choose("https://example.com/master.m3u8", text).unwrap();
        assert_eq!(chosen, "https://example.com/high.m3u8");
    }

    #[test]
    fn parses_media_playlist() {
        let text = "#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\nseg1.m4s\nseg2.m4s\n#EXT-X-ENDLIST\n";
        let media = HlsPlaylist::media("https://example.com/v/index.m3u8", text).unwrap();
        assert!(media.fragmented_mp4);
        assert_eq!(media.urls.len(), 3);
    }

    #[test]
    fn rejects_encryption() {
        assert!(HlsPlaylist::media(
            "https://example.com/v/index.m3u8",
            "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"k\"\n#EXT-X-ENDLIST\n"
        )
        .is_err());
    }
}
