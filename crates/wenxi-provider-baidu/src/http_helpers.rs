//! Small helpers that mirror Dart's `core/json.dart` and `Uri` encoding rules.
//!
//! `wenxi_core::json::{form, query}` uses `application/x-www-form-urlencoded`
//! encoding, while Dart's `Uri.encodeQueryComponent` leaves `!~'()` unescaped
//! and writes a literal space as `+`. The Baidu protocol signs forms with the
//! Dart rules, so the crate keeps its own encoder.

use serde_json::Value;

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::json::Json;

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
}

fn push_hex(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0f) as usize] as char);
}

/// Dart `Uri.encodeQueryComponent`: space becomes `+`.
pub fn encode_query_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte == b' ' {
            out.push('+');
        } else if is_unreserved(byte) {
            out.push(byte as char);
        } else {
            push_hex(&mut out, byte);
        }
    }
    out
}

/// Dart `Uri.encodeComponent`: space becomes `%20`.
pub fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if is_unreserved(byte) {
            out.push(byte as char);
        } else {
            push_hex(&mut out, byte);
        }
    }
    out
}

/// Dart `Uri.decodeComponent`: `%XX` sequences, no `+` to space conversion.
pub fn decode_component(value: &str) -> AppResult<String> {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(AppError::new("无效的百分号编码"));
            }
            let hi = hex_value(bytes[i + 1]);
            let lo = hex_value(bytes[i + 2]);
            match (hi, lo) {
                (Some(hi), Some(lo)) => {
                    out.push((hi << 4) | lo);
                    i += 3;
                }
                _ => return Err(AppError::new("无效的百分号编码")),
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| AppError::new("无效的百分号编码"))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Dart `'${value?.toString() ?? ''}'` used by `form`/`query`.
pub fn dart_value_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Dart `form(Map<String, Object?>)`: array values expand into repeated keys.
pub fn form_from_json(values: &Json) -> String {
    let mut fields: Vec<(String, String)> = Vec::new();
    for (key, value) in values {
        match value {
            Value::Array(items) => {
                for item in items {
                    fields.push((key.clone(), dart_value_string(item)));
                }
            }
            other => fields.push((key.clone(), dart_value_string(other))),
        }
    }
    form_pairs(&fields)
}

/// Dart `form` over explicit ordered pairs.
pub fn form_pairs(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                encode_query_component(key),
                encode_query_component(value)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Dart `form` over borrowed `(&str, &str)` pairs.
pub fn form_str_pairs(pairs: &[(&str, &str)]) -> String {
    let owned: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    form_pairs(&owned)
}

/// Dart `query(base, values)`.
pub fn query_from_json(base: &str, values: &Json) -> String {
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}{}", form_from_json(values))
}

/// Dart `query(base, values)` for explicit string pairs.
pub fn query_str_pairs(base: &str, pairs: &[(&str, &str)]) -> String {
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}{}", form_str_pairs(pairs))
}

/// Dart `BaiduLocalPreview.sortedForm`: sort keys, then encode.
/// The custom encoder already leaves `~` unescaped.
pub fn sorted_form_from_json(values: &Json) -> String {
    let mut keys: Vec<&String> = values.keys().collect();
    keys.sort();
    let mut fields: Vec<(String, String)> = Vec::new();
    for key in keys {
        let Some(value) = values.get(key) else { continue };
        match value {
            Value::Array(items) => {
                for item in items {
                    fields.push((key.clone(), dart_value_string(item)));
                }
            }
            other => fields.push((key.clone(), dart_value_string(other))),
        }
    }
    form_pairs(&fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn query_component_matches_dart_rules() {
        assert_eq!(encode_query_component("a b+c/d"), "a+b%2Bc%2Fd");
        assert_eq!(encode_query_component("a~b!'()*"), "a~b!'()*");
        assert_eq!(encode_component("a b+c~"), "a%20b%2Bc~");
        assert_eq!(decode_component("a%2Bb%2Fc%3D").unwrap(), "a+b/c=");
        assert!(decode_component("%E4%B8").is_err());
        assert!(decode_component("%zz").is_err());
    }

    #[test]
    fn form_expands_arrays_like_dart() {
        let values = json!({"a": [1, 2], "b": "x y", "c": true});
        let map = wenxi_core::json::as_json(&values);
        assert_eq!(form_from_json(&map), "a=1&a=2&b=x+y&c=true");
    }
}
