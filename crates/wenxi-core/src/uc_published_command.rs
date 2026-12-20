//! Port of `lib/domain/uc_published_command.dart`.
//!
//! Parses a published UC command without executing any document scripts.

use regex::Regex;
use scraper::node::Element;
use scraper::{ElementRef, Html, Node};
use serde_json::Value;

use crate::error::{require, AppError, AppResult};
use crate::json::{as_json, JsonExt};

pub struct UcPublishedCommand;

const MAXIMUM_LENGTH: usize = 2000;

fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(*c, '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}'))
        .collect::<String>()
        .trim()
        .to_string()
}

fn unquote(text: &str) -> String {
    let value = clean(text);
    let pairs = [('「', '」'), ('『', '』'), ('“', '”'), ('"', '"'), ('`', '`')];
    let mut chars = value.chars();
    if let (Some(first), Some(last)) = (chars.next(), chars.next_back()) {
        if value.chars().count() >= 2 && pairs.iter().any(|(open, close)| *open == first && *close == last) {
            let start = first.len_utf8();
            let end = value.len() - last.len_utf8();
            return clean(&value[start..end]);
        }
    }
    value
}

fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'\r' {
            lines.push(&text[start..index]);
            if index + 1 < bytes.len() && bytes[index + 1] == b'\n' {
                index += 2;
            } else {
                index += 1;
            }
            start = index;
        } else if bytes[index] == b'\n' {
            lines.push(&text[start..index]);
            index += 1;
            start = index;
        } else {
            index += 1;
        }
    }
    if start < bytes.len() {
        lines.push(&text[start..]);
    }
    lines
}

fn fenced_blocks(text: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut marker = '\0';
    let mut width = 0usize;
    let mut lines: Vec<String> = Vec::new();
    for line in split_lines(text) {
        let trimmed = line.trim_start();
        if marker == '\0' {
            if !trimmed.starts_with("```") && !trimmed.starts_with("~~~") {
                continue;
            }
            marker = trimmed.chars().next().unwrap_or('\0');
            width = trimmed.chars().take_while(|c| *c == marker).count();
        } else if trimmed.starts_with(&marker.to_string().repeat(width))
            && trimmed.trim_end().chars().all(|c| c == marker)
        {
            blocks.push(lines.join("\n"));
            lines.clear();
            marker = '\0';
        } else {
            lines.push(line.to_string());
        }
    }
    blocks
}

fn decode_component(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[index + 1] as char).to_digit(16)?;
            let lo = (bytes[index + 2] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn window_slice(text: &str, start: usize) -> &str {
    let mut end = (start + 160).min(text.len());
    while end > start && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[start..end]
}

fn bootstrap_literal(page: &str) -> AppResult<Option<String>> {
    let marker = "window.appData";
    let start_pattern = Regex::new(
        r"^window\.appData\s*=\s*JSON\.parse\(\s*decodeURIComponent\(\s*",
    )
    .unwrap();
    let end_pattern = Regex::new(r"^\s*\)\s*\)").unwrap();
    let mut offset = 0usize;
    loop {
        let Some(relative) = page[offset..].find(marker) else {
            return Ok(None);
        };
        let start = offset + relative;
        let header = start_pattern.find(window_slice(page, start));
        let Some(header) = header else {
            offset = start + marker.len();
            continue;
        };
        let quote = start + header.end();
        require(
            quote < page.len() && page.as_bytes()[quote] == b'"',
            "每日口令页面数据格式异常",
        )?;
        let mut cursor = quote + 1;
        while cursor < page.len() {
            let byte = page.as_bytes()[cursor];
            if byte == b'\\' {
                cursor += 2;
            } else if byte == b'"' {
                let end = cursor + 1;
                require(
                    end_pattern.is_match(window_slice(page, end)),
                    "每日口令页面数据不完整",
                )?;
                return Ok(Some(page[quote..end].to_string()));
            } else {
                cursor += 1;
            }
        }
        return Err(AppError::new("每日口令页面数据不完整"));
    }
}

fn is_excluded(element: &Element) -> bool {
    matches!(
        element.name(),
        "script" | "style" | "noscript" | "template" | "img" | "svg"
    ) || element.attr("hidden").is_some()
        || element.attr("aria-hidden") == Some("true")
}

fn has_class(element: &Element, class: &str) -> bool {
    element
        .attr("class")
        .map(|value| value.split_ascii_whitespace().any(|item| item == class))
        .unwrap_or(false)
}

fn is_target(element: &Element) -> bool {
    matches!(element.name(), "article" | "main")
        || has_class(element, "markdown-body")
        || has_class(element, "ne-viewer-body")
}

fn find_first<'a>(
    element: ElementRef<'a>,
    predicate: &dyn Fn(&Element) -> bool,
) -> Option<ElementRef<'a>> {
    for child in element.children() {
        if let Node::Element(node_element) = child.value() {
            if is_excluded(node_element) {
                continue;
            }
            if predicate(node_element) {
                return ElementRef::wrap(child);
            }
            if let Some(child_element) = ElementRef::wrap(child) {
                if let Some(found) = find_first(child_element, predicate) {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn text_of(element: ElementRef<'_>) -> String {
    let mut out = String::new();
    for child in element.children() {
        match child.value() {
            Node::Text(text) => out.push_str(text.text.as_ref()),
            Node::Element(node_element) => {
                if is_excluded(node_element) {
                    continue;
                }
                if let Some(child_element) = ElementRef::wrap(child) {
                    out.push_str(&text_of(child_element));
                }
            }
            _ => {}
        }
    }
    out
}

fn collect_texts<'a>(
    element: ElementRef<'a>,
    predicate: &dyn Fn(&Element) -> bool,
    out: &mut Vec<String>,
) {
    for child in element.children() {
        if let Node::Element(node_element) = child.value() {
            if is_excluded(node_element) {
                continue;
            }
            if let Some(child_element) = ElementRef::wrap(child) {
                if predicate(node_element) {
                    out.push(text_of(child_element));
                }
                collect_texts(child_element, predicate, out);
            }
        }
    }
}

impl UcPublishedCommand {
    pub fn extract(page: &str) -> AppResult<String> {
        let mut content = page.to_string();
        if let Some(literal) = bootstrap_literal(page)? {
            let encoded = match serde_json::from_str::<Value>(&literal) {
                Ok(Value::String(value)) => value,
                _ => return Err(AppError::new("每日口令页面数据格式异常")),
            };
            let decoded = decode_component(&encoded)
                .ok_or_else(|| AppError::new("每日口令页面数据格式异常"))?;
            let parsed: Value = serde_json::from_str(&decoded)
                .map_err(|_| AppError::new("每日口令页面数据格式异常"))?;
            let root = as_json(&parsed);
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

        let document = Html::parse_document(&content);
        let root_element = document.root_element();
        let body = find_first(root_element, &is_target)
            .or_else(|| find_first(root_element, &|el| el.name() == "body"))
            .ok_or_else(|| AppError::new("每日口令页面没有有效正文"))?;

        let mut candidates: Vec<String> = Vec::new();
        let add = |text: &str, candidates: &mut Vec<String>| -> AppResult<()> {
            let value = clean(text);
            if value.is_empty() {
                return Ok(());
            }
            require(
                utf16_len(&value) <= MAXIMUM_LENGTH,
                "每日口令内容过长",
            )?;
            if !candidates.contains(&value) {
                candidates.push(value);
            }
            Ok(())
        };

        let mut code_texts = Vec::new();
        collect_texts(
            body,
            &|el| matches!(el.name(), "pre" | "code"),
            &mut code_texts,
        );
        for text in &code_texts {
            add(text, &mut candidates)?;
        }

        let body_text = text_of(body);
        if candidates.is_empty() {
            for block in fenced_blocks(&body_text) {
                add(&block, &mut candidates)?;
            }
        }
        if candidates.is_empty() {
            let mut snippet_nodes = Vec::new();
            collect_texts(
                body,
                &|el| matches!(el.name(), "p" | "li" | "blockquote"),
                &mut snippet_nodes,
            );
            let label_pattern = Regex::new(r"口令\s*[:：]\s*(.+)$").unwrap();
            let add_snippet = |snippet: &str, candidates: &mut Vec<String>| -> AppResult<()> {
                let text = clean(snippet);
                if let Some(captures) = label_pattern.captures(&text) {
                    let value = captures.get(1).map(|m| m.as_str()).unwrap_or("");
                    add(&unquote(value), candidates)?;
                } else {
                    let value = unquote(&text);
                    if value != text {
                        add(&value, candidates)?;
                    }
                }
                Ok(())
            };
            for snippet in &snippet_nodes {
                add_snippet(snippet, &mut candidates)?;
            }
            if candidates.is_empty() {
                for line in split_lines(&body_text) {
                    add_snippet(line, &mut candidates)?;
                }
            }
        }
        if candidates.is_empty()
            && !content.contains(['<', '>', '\r', '\n'])
            && !clean(&content).is_empty()
        {
            add(&content, &mut candidates)?;
        }
        require(
            candidates.len() == 1,
            "每日口令页面没有唯一的 UC 口令",
        )?;
        Ok(candidates.remove(0))
    }
}

#[cfg(test)]
mod tests {
    use super::UcPublishedCommand;

    #[test]
    fn extracts_pre_code_and_label_commands() {
        let page = "<html><body><article><pre>UC-CODE-123</pre></article></body></html>";
        assert_eq!(UcPublishedCommand::extract(page).unwrap(), "UC-CODE-123");

        let page = "<html><body><p>每日口令：「ABCD1234」</p></body></html>";
        assert_eq!(UcPublishedCommand::extract(page).unwrap(), "ABCD1234");
    }

    #[test]
    fn extracts_fenced_blocks_and_bootstrap_json() {
        let page = "<html><body><main>\n```\nFENCE123\n```\n</main></body></html>";
        assert_eq!(UcPublishedCommand::extract(page).unwrap(), "FENCE123");

        let encoded = "%7B%22doc%22%3A%7B%22body_html%22%3A%22%3Cpre%3EBOOT456%3C%2Fpre%3E%22%7D%7D";
        let page = format!(
            "<html><head><script>window.appData = JSON.parse(decodeURIComponent(\"{}\"));</script></head><body></body></html>",
            encoded
        );
        assert_eq!(UcPublishedCommand::extract(&page).unwrap(), "BOOT456");
    }

    #[test]
    fn rejects_ambiguous_or_missing_commands() {
        let page = "<html><body><pre>A</pre><pre>B</pre></body></html>";
        assert_eq!(
            UcPublishedCommand::extract(page).unwrap_err().message,
            "每日口令页面没有唯一的 UC 口令"
        );
    }
}
