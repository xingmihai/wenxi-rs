//! Port of `lib/domain/uc_published_command.dart` (the subset the Baidu
//! public password page needs).
//!
//! The Dart implementation uses the `package:html` parser. This crate has no
//! HTML dependency, so the same extraction rules are implemented with small
//! regular-expression helpers: Yuque's markdown export wraps the command in
//! `<pre><code>` blocks, which is the primary path. Script/style/hidden nodes
//! are removed before text extraction; malformed HTML is treated as data.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};

use crate::http_helpers::decode_component;

const MAXIMUM_LENGTH: usize = 2000;

fn invisible_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\u{200b}-\u{200d}\u{2060}\u{FEFF}]").unwrap())
}

fn label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"口令\s*[:：]\s*(.+)$").unwrap())
}

fn clean(text: &str) -> String {
    invisible_re().replace_all(text, "").trim().to_string()
}

fn unquote(text: &str) -> String {
    let value = clean(text);
    let chars: Vec<char> = value.chars().collect();
    if chars.len() >= 2 {
        let first = chars[0];
        let last = chars[chars.len() - 1];
        let paired = match first {
            '「' => last == '」',
            '『' => last == '』',
            '“' => last == '”',
            '"' => last == '"',
            '`' => last == '`',
            _ => false,
        };
        if paired {
            let inner: String = chars[1..chars.len() - 1].iter().collect();
            return clean(&inner);
        }
    }
    value
}

fn fenced_blocks(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut marker: Option<char> = None;
    let mut width = 0usize;
    let mut lines: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let trimmed = line.trim_start();
        match marker {
            None => {
                let Some(first) = trimmed.chars().next() else {
                    continue;
                };
                if first != '`' && first != '~' {
                    continue;
                }
                if !trimmed.starts_with("```") && !trimmed.starts_with("~~~") {
                    continue;
                }
                width = trimmed.chars().take_while(|c| *c == first).count();
                marker = Some(first);
            }
            Some(mark) => {
                let trimmed_end = trimmed.trim_end();
                let is_close = trimmed_end.chars().count() >= width
                    && trimmed_end.chars().all(|c| c == mark);
                if is_close {
                    out.push(lines.join("\n"));
                    lines.clear();
                    marker = None;
                    width = 0;
                } else {
                    lines.push(line.to_string());
                }
            }
        }
    }
    out
}

fn window(text: &str, start: usize) -> &str {
    if start >= text.len() {
        return "";
    }
    let mut end = (start + 160).min(text.len());
    while end > start && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[start..end]
}

fn bootstrap_literal(page: &str) -> AppResult<Option<String>> {
    static START: OnceLock<Regex> = OnceLock::new();
    static END: OnceLock<Regex> = OnceLock::new();
    let start_re = START.get_or_init(|| {
        Regex::new(r"^window\.appData\s*=\s*JSON\.parse\(\s*decodeURIComponent\(\s*").unwrap()
    });
    let end_re = END.get_or_init(|| Regex::new(r"^\s*\)\s*\)").unwrap());
    const MARKER: &str = "window.appData";
    let bytes = page.as_bytes();
    let mut offset = 0usize;
    loop {
        let Some(relative) = page[offset..].find(MARKER) else {
            return Ok(None);
        };
        let start = offset + relative;
        if let Some(header) = start_re.find(window(page, start)) {
            let quote = start + header.end();
            if quote >= bytes.len() || bytes[quote] != b'"' {
                return Err(AppError::new("每日口令页面数据格式异常"));
            }
            let mut cursor = quote + 1;
            while cursor < bytes.len() {
                match bytes[cursor] {
                    b'\\' => cursor += 2,
                    b'"' => {
                        let end = cursor + 1;
                        if !end_re.is_match(window(page, end)) {
                            return Err(AppError::new("每日口令页面数据不完整"));
                        }
                        return Ok(Some(page[quote..end].to_string()));
                    }
                    _ => cursor += 1,
                }
            }
            return Err(AppError::new("每日口令页面数据不完整"));
        }
        offset = start + MARKER.len();
    }
}

fn decode_entities(text: &str) -> String {
    let mut value = text
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");
    // Numeric character references.
    static NUMERIC: OnceLock<Regex> = OnceLock::new();
    let numeric = NUMERIC.get_or_init(|| Regex::new(r"&#(?:x([0-9a-fA-F]+)|(\d+));").unwrap());
    value = numeric
        .replace_all(&value, |caps: &regex::Captures| {
            let code = if let Some(hex) = caps.get(1) {
                u32::from_str_radix(hex.as_str(), 16).ok()
            } else {
                caps.get(2).and_then(|d| d.as_str().parse::<u32>().ok())
            };
            code.and_then(char::from_u32)
                .map(|c| c.to_string())
                .unwrap_or_default()
        })
        .into_owned();
    value.replace("&amp;", "&")
}

fn strip_tags(html: &str) -> String {
    static BR: OnceLock<Regex> = OnceLock::new();
    static BLOCK_END: OnceLock<Regex> = OnceLock::new();
    static TAGS: OnceLock<Regex> = OnceLock::new();
    let br = BR.get_or_init(|| Regex::new(r"(?i)<br\s*/?>").unwrap());
    let block_end = BLOCK_END
        .get_or_init(|| Regex::new(r"(?i)</(?:p|li|blockquote|div|h[1-6]|tr|pre)\s*>").unwrap());
    let tags = TAGS.get_or_init(|| Regex::new(r"(?s)<[^>]*>").unwrap());
    let with_breaks = br.replace_all(html, "\n");
    let with_breaks = block_end.replace_all(&with_breaks, "\n");
    let stripped = tags.replace_all(&with_breaks, "");
    decode_entities(&stripped)
}

fn remove_elements(html: &str, tags: &[&str]) -> String {
    let mut out = html.to_string();
    for tag in tags {
        let pattern = format!(r"(?is)<{tag}\b[^>]*>.*?</{tag}\s*>");
        if let Ok(re) = Regex::new(&pattern) {
            out = re.replace_all(&out, "").into_owned();
        } else {
            // Fall back to removing the opening/closing tags themselves.
            if let Ok(open) = Regex::new(&format!(r"(?is)<{tag}\b[^>]*>")) {
                out = open.replace_all(&out, "").into_owned();
            }
        }
    }
    out
}

fn collect_tag_text(html: &str, tag: &str) -> Vec<String> {
    let pattern = format!(r"(?is)<{tag}\b[^>]*>(.*?)</{tag}\s*>");
    let Ok(re) = Regex::new(&pattern) else {
        return Vec::new();
    };
    re.captures_iter(html)
        .filter_map(|caps| caps.get(1).map(|m| strip_tags(m.as_str())))
        .collect()
}

fn add_candidate(candidates: &mut Vec<String>, text: &str) -> AppResult<()> {
    let value = clean(text);
    if value.is_empty() {
        return Ok(());
    }
    require(
        value.chars().count() <= MAXIMUM_LENGTH,
        "每日口令内容过长",
    )?;
    if !candidates.iter().any(|existing| existing == &value) {
        candidates.push(value);
    }
    Ok(())
}

fn add_snippet(candidates: &mut Vec<String>, snippet: &str) -> AppResult<()> {
    let text = clean(snippet);
    if let Some(caps) = label_re().captures(&text) {
        if let Some(value) = caps.get(1) {
            add_candidate(candidates, &unquote(value.as_str()))?;
        }
    } else {
        let unquoted = unquote(&text);
        if unquoted != text {
            add_candidate(candidates, &unquoted)?;
        }
    }
    Ok(())
}

/// Parse the published UC command without executing any document scripts.
pub fn extract(page: &str) -> AppResult<String> {
    let mut content = page.to_string();
    if let Some(literal) = bootstrap_literal(page)? {
        let encoded: String = serde_json::from_str(&literal)
            .map_err(|_| AppError::new("每日口令页面数据格式异常"))?;
        let decoded = decode_component(&encoded)
            .map_err(|_| AppError::new("每日口令页面数据格式异常"))?;
        let root_value: Value = serde_json::from_str(&decoded)
            .map_err(|_| AppError::new("每日口令页面数据格式异常"))?;
        let root: Json = as_json(&root_value);
        let doc = root.obj("doc");
        let bodies = [
            doc.str("body_html"),
            doc.obj("_cachedContent").str("body"),
            doc.str("body"),
        ];
        content = bodies
            .into_iter()
            .find(|body| !body.trim().is_empty())
            .unwrap_or_default();
        require(!content.is_empty(), "每日口令页面没有公开正文")?;
    }

    let cleaned = remove_elements(
        &content,
        &["script", "style", "noscript", "template", "img", "svg"],
    );
    let mut candidates: Vec<String> = Vec::new();

    // The publisher's copyable blocks identify the input. The UC endpoint
    // validates it, so changing token prefixes or suffixes needs no app update.
    for tag in ["pre", "code"] {
        for block in collect_tag_text(&cleaned, tag) {
            add_candidate(&mut candidates, &block)?;
        }
    }
    if candidates.is_empty() {
        let text = strip_tags(&cleaned);
        for block in fenced_blocks(&text) {
            add_candidate(&mut candidates, &block)?;
        }
    }
    if candidates.is_empty() {
        let text = strip_tags(&cleaned);
        for line in text.lines() {
            add_snippet(&mut candidates, line)?;
        }
    }
    if candidates.is_empty()
        && !content.contains('<')
        && !content.contains('>')
        && !content.contains('\r')
        && !content.contains('\n')
        && !clean(&content).is_empty()
    {
        add_candidate(&mut candidates, &content)?;
    }
    require(candidates.len() == 1, "每日口令页面没有唯一的 UC 口令")?;
    Ok(candidates.remove(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_code_block_command() {
        let page = "<article><p>说明</p><pre><code>執每日更新铁观音生效</code></pre></article>";
        assert_eq!(extract(page).unwrap(), "執每日更新铁观音生效");
    }

    #[test]
    fn extracts_labelled_line_and_unquotes() {
        let page = "<div><p>每日口令：「測試口令」</p><p>其他内容</p></div>";
        assert_eq!(extract(page).unwrap(), "測試口令");
    }

    #[test]
    fn extracts_fenced_block_without_html() {
        let page = "说明文字\n```\n執心每日生效\n```\n后记";
        assert_eq!(extract(page).unwrap(), "執心每日生效");
    }

    #[test]
    fn parses_window_app_data_bootstrap() {
        let inner = "<article><pre><code>執心每日生效</code></pre></article>";
        let doc = serde_json::json!({"doc": {"body_html": inner}}).to_string();
        let encoded = crate::http_helpers::encode_component(&doc);
        let page = format!(
            "<html><script>window.appData = JSON.parse(decodeURIComponent(\"{}\"));</script></html>",
            encoded
        );
        assert_eq!(extract(&page).unwrap(), "執心每日生效");
    }

    #[test]
    fn rejects_ambiguous_pages() {
        let page = "<pre><code>甲</code></pre><pre><code>乙</code></pre>";
        assert_eq!(
            extract(page).unwrap_err().message,
            "每日口令页面没有唯一的 UC 口令"
        );
        assert_eq!(
            extract("<pre><code></code></pre><p>无</p>").unwrap_err().message,
            "每日口令页面没有唯一的 UC 口令"
        );
    }
}
