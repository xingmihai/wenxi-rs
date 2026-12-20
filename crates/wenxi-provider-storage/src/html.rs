//! Minimal HTML parser.
//!
//! The Dart providers use `package:html` only for a handful of selectors
//! (`script`, `title`, `meta`, forms, anchors). This module keeps a small,
//! dependency-free DOM so page scraping stays byte-for-byte compatible without
//! pulling in an HTML5 parser crate.

#[derive(Debug, Clone)]
pub struct HtmlNode {
    pub tag: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<HtmlChild>,
}

#[derive(Debug, Clone)]
pub enum HtmlChild {
    Element(HtmlNode),
    Text(String),
}

const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
    "param", "source", "track", "wbr",
];

const RAW_TEXT_TAGS: &[&str] = &["script", "style"];

impl HtmlNode {
    pub fn root() -> Self {
        Self { tag: "#document".to_string(), attrs: Vec::new(), children: Vec::new() }
    }

    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    pub fn has_class(&self, class: &str) -> bool {
        self.attr("class")
            .map(|value| value.split_whitespace().any(|c| c == class))
            .unwrap_or(false)
    }

    pub fn id(&self) -> &str {
        self.attr("id").unwrap_or("")
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        self.collect_text(&mut out);
        out
    }

    fn collect_text(&self, out: &mut String) {
        for child in &self.children {
            match child {
                HtmlChild::Text(text) => out.push_str(text),
                HtmlChild::Element(element) => element.collect_text(out),
            }
        }
    }

    pub fn descendants<'a>(&'a self, pred: &dyn Fn(&HtmlNode) -> bool) -> Vec<&'a HtmlNode> {
        let mut out = Vec::new();
        self.collect_descendants(pred, &mut out);
        out
    }

    fn collect_descendants<'a>(
        &'a self,
        pred: &dyn Fn(&HtmlNode) -> bool,
        out: &mut Vec<&'a HtmlNode>,
    ) {
        for child in &self.children {
            if let HtmlChild::Element(element) = child {
                if pred(element) {
                    out.push(element);
                }
                element.collect_descendants(pred, out);
            }
        }
    }

    pub fn first(&self, pred: &dyn Fn(&HtmlNode) -> bool) -> Option<&HtmlNode> {
        self.find_first(pred)
    }

    fn find_first<'a>(&'a self, pred: &dyn Fn(&HtmlNode) -> bool) -> Option<&'a HtmlNode> {
        for child in &self.children {
            if let HtmlChild::Element(element) = child {
                if pred(element) {
                    return Some(element);
                }
                if let Some(found) = element.find_first(pred) {
                    return Some(found);
                }
            }
        }
        None
    }

    pub fn select_tag(&self, tag: &str) -> Vec<&HtmlNode> {
        self.descendants(&|node| node.tag == tag)
    }

    pub fn first_tag(&self, tag: &str) -> Option<&HtmlNode> {
        self.first(&|node| node.tag == tag)
    }

    pub fn select_class(&self, class: &str) -> Vec<&HtmlNode> {
        self.descendants(&|node| node.has_class(class))
    }

    pub fn first_class(&self, class: &str) -> Option<&HtmlNode> {
        self.first(&|node| node.has_class(class))
    }

    pub fn first_id(&self, id: &str) -> Option<&HtmlNode> {
        self.first(&|node| node.id() == id)
    }

    pub fn direct_children(&self) -> Vec<&HtmlNode> {
        self.children
            .iter()
            .filter_map(|child| match child {
                HtmlChild::Element(element) => Some(element),
                HtmlChild::Text(_) => None,
            })
            .collect()
    }
}

pub fn parse_html(source: &str) -> HtmlNode {
    parse_fragment(source)
}

fn append_child(stack: &mut Vec<HtmlNode>, child: HtmlChild) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(child);
    }
}

fn parse_fragment(source: &str) -> HtmlNode {
    let mut stack: Vec<HtmlNode> = vec![HtmlNode::root()];
    let bytes = source.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let next = source[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
            let text = decode_entities(&source[i..next]);
            if let Some(parent) = stack.last_mut() {
                parent.children.push(HtmlChild::Text(text));
            }
            i = next;
            continue;
        }
        if source[i..].starts_with("<!--") {
            let end = source[i + 4..].find("-->").map(|p| i + 4 + p + 3).unwrap_or(bytes.len());
            i = end;
            continue;
        }
        if source[i..].starts_with("<!") || source[i..].starts_with("<?") {
            let end = source[i..].find('>').map(|p| i + p + 1).unwrap_or(bytes.len());
            i = end;
            continue;
        }
        if source[i..].starts_with("</") {
            let close_end = source[i..].find('>').map(|p| i + p).unwrap_or(bytes.len());
            let inner = source[i + 2..close_end].trim();
            let name = inner
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if let Some(pos) = stack.iter().rposition(|node| node.tag == name) {
                while stack.len() > pos {
                    let node = stack.pop().unwrap();
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(HtmlChild::Element(node));
                    }
                }
            }
            i = if close_end < bytes.len() { close_end + 1 } else { bytes.len() };
            continue;
        }
        // Start tag; find '>' while respecting quoted attribute values.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'\'' || b == b'"' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() {
            break;
        }
        let mut inner = &source[i + 1..j];
        let trimmed_end = inner.trim_end();
        let self_close = trimmed_end.ends_with('/');
        if self_close {
            inner = trimmed_end[..trimmed_end.len() - 1].trim_end();
        }
        let inner = inner.trim_start();
        let mut split = inner.splitn(2, |c: char| c.is_whitespace());
        let tag = split.next().unwrap_or("").to_ascii_lowercase();
        let rest = split.next().unwrap_or("");
        i = j + 1;
        if tag.is_empty() || !tag.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false) {
            if let Some(parent) = stack.last_mut() {
                parent.children.push(HtmlChild::Text("<".to_string()));
            }
            continue;
        }
        let attrs = parse_attrs(rest);
        if RAW_TEXT_TAGS.contains(&tag.as_str()) && !self_close {
            let needle = format!("</{tag}");
            if let Some(pos) = find_ci(&source[i..], &needle) {
                let text = source[i..i + pos].to_string();
                let close_end = source[i + pos..]
                    .find('>')
                    .map(|p| i + pos + p + 1)
                    .unwrap_or(bytes.len());
                let node = HtmlNode {
                    tag: tag.clone(),
                    attrs,
                    children: vec![HtmlChild::Text(text)],
                };
                append_child(&mut stack, HtmlChild::Element(node));
                i = close_end;
            } else {
                let node = HtmlNode {
                    tag,
                    attrs,
                    children: vec![HtmlChild::Text(source[i..].to_string())],
                };
                append_child(&mut stack, HtmlChild::Element(node));
                i = bytes.len();
            }
        } else if VOID_TAGS.contains(&tag.as_str()) || self_close {
            append_child(
                &mut stack,
                HtmlChild::Element(HtmlNode { tag, attrs, children: Vec::new() }),
            );
        } else {
            stack.push(HtmlNode { tag, attrs, children: Vec::new() });
        }
    }
    while stack.len() > 1 {
        let node = stack.pop().unwrap();
        if let Some(parent) = stack.last_mut() {
            parent.children.push(HtmlChild::Element(node));
        }
    }
    stack.pop().unwrap_or_else(HtmlNode::root)
}

fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    for start in 0..=h.len() - n.len() {
        if h[start..start + n.len()]
            .iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(start);
        }
    }
    None
}

fn parse_attrs(input: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = input[name_start..i].to_ascii_lowercase();
        if name.is_empty() {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let value_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = decode_entities(&input[value_start..i]);
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let value_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = decode_entities(&input[value_start..i]);
            }
        }
        attrs.push((name, value));
    }
    attrs
}

pub fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi_rel) = input[i..].find(';') {
                let semi = i + semi_rel;
                let entity = &input[i + 1..semi];
                if !entity.is_empty() && entity.len() <= 12 {
                    let decoded = if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                        u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                    } else if let Some(dec) = entity.strip_prefix('#') {
                        dec.parse::<u32>().ok().and_then(char::from_u32)
                    } else {
                        match entity {
                            "amp" => Some('&'),
                            "lt" => Some('<'),
                            "gt" => Some('>'),
                            "quot" => Some('"'),
                            "apos" => Some('\''),
                            "nbsp" => Some('\u{a0}'),
                            "hellip" => Some('…'),
                            "mdash" => Some('—'),
                            "ndash" => Some('–'),
                            "middot" => Some('·'),
                            "copy" => Some('©'),
                            "reg" => Some('®'),
                            "times" => Some('×'),
                            "laquo" => Some('«'),
                            "raquo" => Some('»'),
                            _ => None,
                        }
                    };
                    if let Some(ch) = decoded {
                        out.push(ch);
                        i = semi + 1;
                        continue;
                    }
                }
            }
            out.push('&');
            i += 1;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scripts_attrs_and_entities() {
        let doc = parse_html(
            r#"<html><head><title>a &amp; b</title></head><body>
            <div id="pwdload" class="box x" data-v="1"><span>hello</span></div>
            <input type="password" value="x">
            <script>var a = 1 < 2 && x > 0;</script>
            <!-- <script>var ignored = 1;</script> -->
            <a href="/s/abc" title="t">link</a>
            </body></html>"#,
        );
        assert_eq!(doc.first_tag("title").unwrap().text(), "a & b");
        assert!(doc.first_id("pwdload").is_some());
        assert!(doc.first_class("x").is_some());
        let scripts = doc.select_tag("script");
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].text(), "var a = 1 < 2 && x > 0;");
        let anchors = doc.select_tag("a");
        assert_eq!(anchors[0].attr("href"), Some("/s/abc"));
        assert_eq!(anchors[0].attr("title"), Some("t"));
        assert_eq!(anchors[0].text(), "link");
    }

    #[test]
    fn parses_fragments_for_ctfile_cells() {
        let doc = parse_html(
            r#"<a href="/f/123-abc" title="file.txt">file.txt</a> <input value="f123">"#,
        );
        let anchor = doc.select_tag("a")[0];
        assert_eq!(anchor.attr("href"), Some("/f/123-abc"));
        let input = doc.select_tag("input")[0];
        assert_eq!(input.attr("value"), Some("f123"));
    }
}
