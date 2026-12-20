//! Small shared helpers ported from `lib/core/json.dart`, `lib/domain/auth.dart`
//! and `lib/core/html_entities.dart`.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::models::{CloudPlatform, Credential};

/// `[\x00-\x1f\x7f]` (and optionnally the C1 range `\x80-\x9f`).
pub(crate) fn has_control(value: &str, include_c1: bool) -> bool {
    value.chars().any(|c| {
        let u = c as u32;
        u <= 0x1f || u == 0x7f || (include_c1 && (0x80..=0x9f).contains(&u))
    })
}

/// `raw.trim().replaceFirst(RegExp(r'^cookie:', caseSensitive: false), '').trim()`
pub(crate) fn strip_cookie_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("cookie:") {
        trimmed[7..].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

/// `LoginCredentials.cookiePairs`.
pub(crate) fn cookie_pairs(raw: &str) -> Vec<(String, String)> {
    let value = strip_cookie_prefix(raw);
    let mut out: Vec<(String, String)> = Vec::new();
    for part in value.split(';') {
        let Some(sep) = part.find('=') else { continue };
        if sep == 0 {
            continue;
        }
        let name = part[..sep].trim();
        let val = part[sep + 1..].trim();
        if !name.is_empty()
            && !val.is_empty()
            && !out.iter().any(|(existing, _)| existing == name)
        {
            out.push((name.to_string(), val.to_string()));
        }
    }
    out
}

#[allow(dead_code)]
pub(crate) fn cookie_value(pairs: &[(String, String)], key: &str) -> Option<String> {
    pairs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
}

/// `LoginCredentials.mergeCookies`.
#[allow(dead_code)]
pub(crate) fn merge_cookies(values: &[String]) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for raw in values {
        for (name, value) in cookie_pairs(raw) {
            if !pairs.iter().any(|(existing, _)| existing == &name) {
                pairs.push((name, value));
            }
        }
    }
    join_cookie_pairs(&pairs)
}

pub(crate) fn join_cookie_pairs(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// `LoginCredentials.sameUcSession`.
pub(crate) fn same_uc_session(expected: Option<&Credential>, current: Option<&Credential>) -> bool {
    match (expected, current) {
        (None, None) => true,
        (Some(a), Some(b)) => a.updated_at == b.updated_at && a.label == b.label,
        _ => false,
    }
}

pub(crate) fn hint(platform: CloudPlatform) -> &'static str {
    match platform {
        CloudPlatform::Quark | CloudPlatform::Uc => "Cookie 需同时包含非空的 __pus 和 __puus",
        _ => "登录信息不完整，请重新登录",
    }
}

/// `LoginCredentials.plausible` for the Quark/UC cookie protocols.
pub(crate) fn plausible(platform: CloudPlatform, raw: &str) -> bool {
    if raw.trim().is_empty() || has_control(raw, true) {
        return false;
    }
    let pairs = cookie_pairs(raw);
    match platform {
        CloudPlatform::Quark | CloudPlatform::Uc => {
            pairs.iter().any(|(k, _)| k == "__pus") && pairs.iter().any(|(k, _)| k == "__puus")
        }
        _ => false,
    }
}

/// `LoginCredentials.normalize` for the Quark/UC cookie protocols.
pub(crate) fn normalize_credential(platform: CloudPlatform, raw: &str) -> AppResult<String> {
    let value = strip_cookie_prefix(raw);
    require(plausible(platform, &value), hint(platform))?;
    Ok(value)
}

/// Dart `value?.toString() ?? ''` as used by `JsonRead.str`.
pub(crate) fn json_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(other) => other.to_string(),
    }
}

/// Dart `'$value'` interpolation (JSON null becomes `null`).
pub(crate) fn interpolate(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "null".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(other) => other.to_string(),
    }
}

/// Dart `int.tryParse`.
pub(crate) fn parse_i64_opt(value: &str) -> Option<i64> {
    value.parse::<i64>().ok()
}

/// Ordered query parameters with Dart `Map` update semantics (overriding a key
/// keeps its original position).
#[derive(Debug, Clone, Default)]
pub(crate) struct Params(Vec<(String, String)>);

impl Params {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn set(&mut self, key: &str, value: impl Into<String>) -> &mut Self {
        let value = value.into();
        if let Some(entry) = self.0.iter_mut().find(|(k, _)| k == key) {
            entry.1 = value;
        } else {
            self.0.push((key.to_string(), value));
        }
        self
    }

    pub fn extend(&mut self, extra: &[(&str, String)]) -> &mut Self {
        for (key, value) in extra {
            self.set(key, value.clone());
        }
        self
    }

    pub fn to_query(&self) -> String {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in &self.0 {
            serializer.append_pair(key, value);
        }
        serializer.finish()
    }

    pub fn url(&self, base: &str) -> String {
        let separator = if base.contains('?') { '&' } else { '?' };
        format!("{base}{separator}{}", self.to_query())
    }

    pub fn pairs(&self) -> &[(String, String)] {
        &self.0
    }
}

/// Percent-decode like Dart `Uri.decodeComponent` (does not treat `+` as space).
pub(crate) fn percent_decode(value: &str) -> Option<String> {
    percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .ok()
        .map(|v| v.into_owned())
}

fn html_entity_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);").unwrap())
}

fn named_entity(name: &str) -> Option<&'static str> {
    Some(match name {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => "\u{a0}",
        "ensp" => "\u{2002}",
        "emsp" => "\u{2003}",
        "copy" => "©",
        "reg" => "®",
        "trade" => "™",
        "hellip" => "…",
        "mdash" => "—",
        "ndash" => "–",
        "lsquo" => "‘",
        "rsquo" => "’",
        "ldquo" => "“",
        "rdquo" => "”",
        "middot" => "·",
        "times" => "×",
        "divide" => "÷",
        "plusmn" => "±",
        "deg" => "°",
        "yen" => "¥",
        "euro" => "€",
        "pound" => "£",
        "cent" => "¢",
        "sect" => "§",
        "para" => "¶",
        "laquo" => "«",
        "raquo" => "»",
        "bull" => "•",
        "dagger" => "†",
        "Dagger" => "‡",
        "permil" => "‰",
        "lsaquo" => "‹",
        "rsaquo" => "›",
        "larr" => "←",
        "uarr" => "↑",
        "rarr" => "→",
        "darr" => "↓",
        "harr" => "↔",
        "spades" => "♠",
        "clubs" => "♣",
        "hearts" => "♥",
        "diams" => "♦",
        _ => return None,
    })
}

/// Port of `unescapeDisplayName`: decode complete character references once,
/// preserving literal markup, ordinary ampersands and unknown references.
/// The full HTML5 named-entity table is not vendored; common named entities and
/// numeric references are decoded (see the crate-level notes).
pub(crate) fn unescape_display_name(name: &str) -> String {
    html_entity_re()
        .replace_all(name, |caps: &regex::Captures| {
            let reference = &caps[0];
            let body = &reference[1..reference.len() - 1];
            let decoded = if let Some(rest) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X")) {
                u32::from_str_radix(rest, 16)
                    .ok()
                    .and_then(char::from_u32)
            } else if let Some(rest) = body.strip_prefix('#') {
                rest.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                named_entity(body).and_then(|v| v.chars().next())
            };
            match decoded {
                Some(c) if c as u32 != 0 => c.to_string(),
                _ => reference.to_string(),
            }
        })
        .into_owned()
}

/// Lowercase 32-hex MD5 check (`^[0-9a-f]{32}$`).
pub(crate) fn is_lower_hex32(value: &str) -> bool {
    value.len() == 32 && value.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub(crate) fn capacity_error() -> AppError {
    AppError::new("网盘空间不足，可尝试打开实用性功能的突破文件大小限制再试")
}
