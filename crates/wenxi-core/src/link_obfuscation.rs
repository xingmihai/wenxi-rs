//! Port of `lib/domain/link_obfuscation.dart`.

use std::sync::OnceLock;

use fancy_regex::Regex;
use regex::Regex as RRegex;

fn re(pattern: &'static str) -> &'static Regex {
    static CACHE: OnceLock<std::sync::Mutex<std::collections::HashMap<&'static str, &'static Regex>>> =
        OnceLock::new();
    // Leaked per-pattern regexes are acceptable: the set of patterns is tiny
    // and static. Use a simple global cache to avoid recompiling.
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = cache.lock().unwrap();
    if let Some(found) = guard.get(pattern) {
        return found;
    }
    let compiled: &'static Regex = Box::leak(Box::new(Regex::new(pattern).unwrap()));
    guard.insert(pattern, compiled);
    compiled
}

fn marker_re() -> &'static Regex {
    re(r"(?i)(?:删|%e5%88%a0)")
}

fn marker_runs_re() -> &'static Regex {
    re(r"(?i)(?:删|%e5%88%a0)+")
}

fn http_re() -> &'static Regex {
    re(r#"(?i)(?:https://|http://)[^\s<>"'，。；！、【】《》「」“”‘’\u3000\u200b]+"#)
}

fn bare_re() -> &'static Regex {
    re(r#"(?i)(?<![A-Za-z0-9./_@%删-])(?:[A-Za-z0-9.-]|(?:删|%e5%88%a0))+(?::(?:[0-9]|(?:删|%e5%88%a0))+)?/[^\s<>"'，。；！、【】《》「」“”‘’\u3000\u200b]+"#)
}

fn han_re() -> &'static Regex {
    re(r"[\u3400-\u9fff\uf900-\ufaff]")
}

fn encoded_han_re() -> &'static Regex {
    re(r"(?i)^(?:%[0-9a-f]{2}){3}$")
}

fn scheme_re() -> &'static Regex {
    re(r"^[A-Za-z][A-Za-z0-9+.-]*://")
}

fn host_label_re() -> &'static Regex {
    re(r"(?i)^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
}

fn bad_escape_re() -> &'static Regex {
    re(r"%(?![0-9a-fA-F]{2})")
}

pub struct LinkObfuscation;

impl LinkObfuscation {
    /// Repairs pasted HTTP links that use an isolated "删" as a deletion marker.
    pub fn clean_text(text: &str) -> String {
        if !marker_re().is_match(text).unwrap_or(false) {
            return text.to_string();
        }
        let mut out = String::new();
        let mut last = 0usize;
        for caps in http_re().find_iter(text).flatten() {
            out.push_str(&text[last..caps.start()]);
            out.push_str(&Self::clean_url(caps.as_str()));
            last = caps.end();
        }
        out.push_str(&text[last..]);
        let first = out.clone();
        let mut second = String::new();
        let mut last = 0usize;
        for caps in bare_re().find_iter(&first).flatten() {
            second.push_str(&first[last..caps.start()]);
            second.push_str(&Self::clean_url(caps.as_str()));
            last = caps.end();
        }
        second.push_str(&first[last..]);
        second
    }

    pub fn clean_url(value: &str) -> String {
        if !marker_re().is_match(value).unwrap_or(false) {
            return value.to_string();
        }
        let mut cleaned = value.to_string();
        for _ in 0..2 {
            let input = cleaned.clone();
            let mut out = String::new();
            let mut last = 0usize;
            for caps in marker_runs_re().find_iter(&input).flatten() {
                out.push_str(&input[last..caps.start()]);
                if han_before(&input, caps.start()) || han_after(&input, caps.end()) {
                    out.push_str(caps.as_str());
                }
                last = caps.end();
            }
            out.push_str(&input[last..]);
            if out == input {
                break;
            }
            cleaned = out;
        }
        if cleaned == value || bad_escape_re().is_match(&cleaned).unwrap_or(false) {
            return value.to_string();
        }
        let candidate = if scheme_re().is_match(&cleaned).unwrap_or(false) {
            cleaned.clone()
        } else {
            format!("https://{cleaned}")
        };
        let Ok(uri) = url::Url::parse(&candidate) else {
            return value.to_string();
        };
        if !matches!(uri.scheme(), "http" | "https") {
            return value.to_string();
        }
        if !uri.username().is_empty() || uri.password().is_some() {
            return value.to_string();
        }
        let host = uri.host_str().unwrap_or("");
        if !host.contains('.') {
            return value.to_string();
        }
        let label_re = RRegex::new(r"(?i)^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$").unwrap();
        if !host.split('.').all(|label| label_re.is_match(label)) {
            return value.to_string();
        }
        cleaned
    }
}

fn han_before(text: &str, offset: usize) -> bool {
    let prefix = &text[..offset];
    let prev = prefix.chars().last();
    if let Some(c) = prev {
        if han_re().is_match(&c.to_string()).unwrap_or(false) {
            return true;
        }
    }
    if offset >= 9 {
        return is_encoded_han(&text[offset - 9..offset]);
    }
    false
}

fn han_after(text: &str, offset: usize) -> bool {
    let rest = &text[offset..];
    if let Some(c) = rest.chars().next() {
        if han_re().is_match(&c.to_string()).unwrap_or(false) {
            return true;
        }
    }
    if rest.len() >= 9 {
        return is_encoded_han(&rest[..9]);
    }
    false
}

fn is_encoded_han(text: &str) -> bool {
    if !encoded_han_re().is_match(text).unwrap_or(false) {
        return false;
    }
    let decoded = urlencoding_decode(text);
    decoded
        .map(|s| han_re().is_match(&s).unwrap_or(false))
        .unwrap_or(false)
}

fn urlencoding_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}
