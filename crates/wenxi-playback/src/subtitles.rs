//! Port of `lib/playback/subtitle_matching.dart` plus local subtitle parsing
//! (SRT / WebVTT / ASS) for the Rust playback pipeline.

use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybackSubtitle {
    pub id: String,
    pub name: String,
    pub uri: String,
    pub provider: String,
    pub language: String,
}

impl PlaybackSubtitle {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            uri: String::new(),
            provider: String::new(),
            language: String::new(),
        }
    }

    pub fn online(&self) -> bool {
        !self.uri.is_empty()
    }
}

fn decoration_words() -> &'static std::collections::HashSet<&'static str> {
    static SET: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "chs", "cht", "zh", "cn", "tw", "hans", "hant", "zhcn", "zhtw", "zh-cn",
            "zh-tw", "chi", "zho", "sc", "tc", "en", "eng", "english", "ja", "jpn",
            "jp", "简体", "简体中文", "繁體中文", "繁体中文", "繁体", "简中", "繁中",
            "中文", "中英", "双语", "中字", "简繁", "简英", "繁英", "h264", "h265",
            "x264", "x265", "hevc", "avc", "av1", "aac", "dts", "bluray", "bdrip",
            "webrip", "webdl", "web", "dl", "hdr", "10bit",
        ]
        .into_iter()
        .collect()
    })
}

fn basename_without_extension(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| name.to_string());
    match base.rfind('.') {
        Some(i) if i > 0 => base[..i].to_string(),
        _ => base,
    }
}

fn stem(name: &str) -> String {
    let value = basename_without_extension(name).to_lowercase();
    let separators = Regex::new(r"[\s._\-\[\]()（）【】]+").unwrap();
    let spaced = separators.replace_all(&value, " ").trim().to_string();
    spaced
        .split(' ')
        .filter(|word| {
            !matches!(*word, "2160p" | "2160i" | "1080p" | "1080i" | "720p" | "720i" | "480p" | "480i")
                && !decoration_words().contains(*word)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn episode(value: &str) -> Option<String> {
    let series = Regex::new(r"\bs(\d{1,2})\s*e(\d{1,3})\b").unwrap();
    if let Some(caps) = series.captures(value) {
        let season: u32 = caps[1].parse().unwrap_or(0);
        let ep: u32 = caps[2].parse().unwrap_or(0);
        return Some(format!("s{season}e{ep}"));
    }
    let ep_re = Regex::new(r"(?:\bep?\s*|第\s*)(\d{1,3})(?:\b|\s*[集话話])").unwrap();
    let tail_re = Regex::new(r"(?:^|\s)(\d{1,3})$").unwrap();
    let caps = ep_re
        .captures(value)
        .or_else(|| tail_re.captures(value))?;
    let ep: u32 = caps[1].parse().unwrap_or(0);
    Some(format!("e{ep}"))
}

pub fn subtitle_match_score(video: &str, subtitle: &str) -> i32 {
    let a = stem(video);
    let b = stem(subtitle);
    let episode_a = episode(&a);
    let episode_b = episode(&b);
    if episode_a != episode_b && (episode_a.is_some() || episode_b.is_some()) {
        return 0;
    }
    if a.is_empty() || a != b {
        return 0;
    }
    let chinese = Regex::new(r"(?i)(?:\b(?:chs|zh|zhcn|chi|zho|sc)\b|简|中)")
        .unwrap()
        .is_match(subtitle);
    if chinese {
        110
    } else {
        100
    }
}

pub fn sort_subtitles(video: &str, mut candidates: Vec<PlaybackSubtitle>) -> Vec<PlaybackSubtitle> {
    candidates.sort_by(|a, b| {
        let score = subtitle_match_score(video, &b.name)
            .cmp(&subtitle_match_score(video, &a.name));
        if score != std::cmp::Ordering::Equal {
            score
        } else {
            a.name.cmp(&b.name)
        }
    });
    candidates
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SubtitleCue {
    pub start_ms: i64,
    pub end_ms: i64,
    pub text: String,
}

fn parse_timestamp(value: &str, comma: bool) -> Option<i64> {
    let text = value.trim().replace(',', ".");
    let (clock, millis) = match text.split_once('.') {
        Some((clock, frac)) => {
            let frac = format!("{frac:0<3}");
            (clock, frac[..3].parse::<i64>().ok()?)
        }
        None => (text.as_str(), 0),
    };
    let parts: Vec<&str> = clock.split(':').collect();
    if parts.len() != 3 && parts.len() != 2 {
        return None;
    }
    let mut total = 0i64;
    for part in &parts {
        total = total * 60 + part.parse::<i64>().ok()?;
    }
    let _ = comma;
    Some(total * 1000 + millis)
}

/// Parse SRT, WebVTT or ASS subtitle text into cues.
pub fn parse_subtitles(text: &str) -> Vec<SubtitleCue> {
    let trimmed = text.trim_start_matches('\u{feff}');
    if trimmed.starts_with("[Script Info]") || trimmed.contains("[Events]") {
        return parse_ass(trimmed);
    }
    if trimmed.starts_with("WEBVTT") {
        return parse_srt_like(trimmed, true);
    }
    parse_srt_like(trimmed, false)
}

fn parse_srt_like(text: &str, _vtt: bool) -> Vec<SubtitleCue> {
    let time_re = Regex::new(
        r"(\d{1,2}:\d{2}(?::\d{2})?[.,]\d{1,3})\s*-->\s*(\d{1,2}:\d{2}(?::\d{2})?[.,]\d{1,3})",
    )
    .unwrap();
    let mut cues = Vec::new();
    let blocks: Vec<&str> = text.split("\n\n").collect();
    for block in blocks {
        let lines: Vec<&str> = block.lines().collect();
        let Some(time_line_index) = lines.iter().position(|l| time_re.is_match(l)) else {
            continue;
        };
        let caps = time_re.captures(lines[time_line_index]).unwrap();
        let (Some(start), Some(end)) = (
            parse_timestamp(&caps[1], true),
            parse_timestamp(&caps[2], true),
        ) else {
            continue;
        };
        let content = lines[time_line_index + 1..]
            .join("\n")
            .trim()
            .to_string();
        if content.is_empty() {
            continue;
        }
        cues.push(SubtitleCue { start_ms: start, end_ms: end, text: content });
    }
    cues.sort_by_key(|cue| cue.start_ms);
    cues
}

fn parse_ass(text: &str) -> Vec<SubtitleCue> {
    let mut cues = Vec::new();
    let mut in_events = false;
    let mut format_fields: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line == "[Events]" {
            in_events = true;
            continue;
        }
        if line.starts_with('[') {
            in_events = false;
            continue;
        }
        if !in_events {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Format:") {
            format_fields = rest
                .split(',')
                .map(|f| f.trim().to_lowercase())
                .collect();
            continue;
        }
        let Some(rest) = line.strip_prefix("Dialogue:") else {
            continue;
        };
        let fields: Vec<&str> = rest.splitn(format_fields.len().max(10), ',').collect();
        let start_idx = format_fields
            .iter()
            .position(|f| f == "start")
            .unwrap_or(1);
        let end_idx = format_fields
            .iter()
            .position(|f| f == "end")
            .unwrap_or(2);
        let text_idx = format_fields
            .iter()
            .position(|f| f == "text")
            .unwrap_or(fields.len().saturating_sub(1));
        let (Some(start), Some(end), Some(raw)) = (
            fields.get(start_idx),
            fields.get(end_idx),
            fields.get(text_idx),
        ) else {
            continue;
        };
        let (Some(start_ms), Some(end_ms)) = (parse_ass_time(start), parse_ass_time(end)) else {
            continue;
        };
        let cleaned = strip_ass_tags(raw);
        if cleaned.is_empty() {
            continue;
        }
        cues.push(SubtitleCue { start_ms, end_ms, text: cleaned });
    }
    cues.sort_by_key(|cue| cue.start_ms);
    cues
}

fn parse_ass_time(value: &str) -> Option<i64> {
    let parts: Vec<&str> = value.trim().split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let hours: i64 = parts[0].parse().ok()?;
    let minutes: i64 = parts[1].parse().ok()?;
    let seconds: f64 = parts[2].parse().ok()?;
    Some(hours * 3_600_000 + minutes * 60_000 + (seconds * 1000.0) as i64)
}

fn strip_ass_tags(text: &str) -> String {
    let tag_re = Regex::new(r"\{[^}]*\}").unwrap();
    tag_re
        .replace_all(text, "")
        .replace("\\N", "\n")
        .replace("\\n", "\n")
        .replace("\\h", " ")
        .trim()
        .to_string()
}

/// Find the cue active at `position_ms`.
pub fn cue_at(cues: &[SubtitleCue], position_ms: i64) -> Option<&SubtitleCue> {
    cues.iter().rev().find(|cue| cue.start_ms <= position_ms && position_ms < cue.end_ms)
}

/// Detect a subtitle language from a file name.
pub fn detect_language(name: &str) -> &'static str {
    let lower = name.to_lowercase();
    if lower.contains("chs") || lower.contains("简体") || lower.contains("zh-cn") {
        "zh-CN"
    } else if lower.contains("cht") || lower.contains("繁体") || lower.contains("zh-tw") {
        "zh-TW"
    } else if lower.contains("eng") || lower.contains(".en.") || lower.ends_with(".en.srt") {
        "en"
    } else if lower.contains("jpn") || lower.contains("ja.") || lower.contains("日") {
        "ja"
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_subtitles_to_video() {
        let score = subtitle_match_score("Show.S01E02.1080p.mkv", "Show.S01E02.chs.srt");
        assert_eq!(score, 110);
        assert_eq!(subtitle_match_score("Show.S01E02.mkv", "Show.S01E03.chs.srt"), 0);
    }

    #[test]
    fn parses_srt() {
        let text = "1\n00:00:01,000 --> 00:00:02,500\nHello\n\n2\n00:00:03,000 --> 00:00:04,000\nWorld\n";
        let cues = parse_subtitles(text);
        assert_eq!(cues.len(), 2);
        assert_eq!(cues[0].start_ms, 1000);
        assert_eq!(cues[0].end_ms, 2500);
        assert_eq!(cues[0].text, "Hello");
    }

    #[test]
    fn parses_ass() {
        let text = "[Script Info]\nTitle: test\n\n[Events]\nFormat: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\nDialogue: 0,0:00:01.00,0:00:02.50,Default,,0,0,0,,{\\i1}Hi\\Nthere\n";
        let cues = parse_subtitles(text);
        assert_eq!(cues.len(), 1);
        assert_eq!(cues[0].text, "Hi\nthere");
    }
}
