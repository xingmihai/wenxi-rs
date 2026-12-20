//! Shared helpers ported from Dart `token_session.dart`, `web_tokens.dart`,
//! `file_types.dart` and the provider-local validators.

use base64::Engine;
use chrono::{DateTime, Utc};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use regex::Regex;
use serde_json::Value;
use url::Url;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{Json, JsonExt};

pub const DESKTOP_UA_PREFIX: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ";
pub const DESKTOP_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Dart `Uri.encodeComponent` leaves these characters unescaped.
const DART_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

pub fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

/// Dart `RegExp(r'[\x00-\x20\x7f]')`.
pub fn has_url_control(value: &str) -> bool {
    value
        .chars()
        .any(|c| (c as u32) <= 0x20 || c as u32 == 0x7f)
}

pub fn parse_cloud_url(raw: &str) -> Option<Url> {
    if has_url_control(raw) {
        return None;
    }
    let uri = Url::parse(raw).ok()?;
    if !matches!(uri.scheme(), "http" | "https") {
        return None;
    }
    if uri.host_str().map(|h| h.is_empty()).unwrap_or(true) {
        return None;
    }
    if !uri.username().is_empty() || uri.password().is_some() {
        return None;
    }
    Some(uri)
}

/// `checkedCloudUrl` from token_session.dart.
pub fn checked_cloud_url(value: &str, message: &str) -> AppResult<String> {
    require(parse_cloud_url(value).is_some(), message)?;
    Ok(value.to_string())
}

/// `cloudChecksum` from token_session.dart.
pub fn cloud_checksum(kind: &str, value: &str) -> (Option<String>, Option<String>) {
    let algorithm = kind.to_lowercase().replace('-', "");
    let length = match algorithm.as_str() {
        "md5" => 32,
        "sha1" => 40,
        "sha256" => 64,
        _ => return (None, None),
    };
    let re = Regex::new(&format!("^[a-fA-F0-9]{{{length}}}$")).unwrap();
    if re.is_match(value) {
        (Some(algorithm), Some(value.to_lowercase()))
    } else {
        (None, None)
    }
}

/// `cloudFileName` from token_session.dart.
pub fn cloud_file_name(name: &str) -> AppResult<()> {
    let trimmed = name.trim();
    let invalid = trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || name
            .chars()
            .any(|c| c == '/' || c == '\\' || (c as u32) <= 0x1f);
    require(!invalid, "文件名不能包含路径分隔符或控制字符")
}

/// `WebTokens.validToken`.
pub fn valid_token(value: &str) -> bool {
    let len = value.len();
    if len < 16 || len > 16384 {
        return false;
    }
    if value == "null" || value == "undefined" {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '+' | '/' | '=' | '-'))
}

fn decode_base64_loose(input: &str, url_safe: bool) -> Option<Vec<u8>> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .trim_end_matches('=')
        .to_string();
    if cleaned.is_empty() {
        return None;
    }
    if url_safe {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cleaned.as_bytes())
            .ok()
    } else {
        base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(cleaned.as_bytes())
            .ok()
    }
}

/// Dart `WebTokens.epochMilliseconds`.
pub fn epoch_milliseconds(value: &str) -> i64 {
    if let Ok(number) = value.trim().parse::<i64>() {
        if number > 0 {
            return if number < 100_000_000_000 {
                number * 1000
            } else {
                number
            };
        }
    }
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.timestamp_millis())
        .unwrap_or(0)
}

/// Dart `WebTokens.jwtExpiry` (milliseconds, 0 on failure).
pub fn jwt_expiry_ms(token: &str) -> i64 {
    match jwt_payload(token) {
        Some(payload) => payload.integer("exp") * 1000,
        None => 0,
    }
}

/// Pan123 `_expiresSoon` payload parse (seconds).
pub fn jwt_expiry_seconds(token: &str) -> Option<i64> {
    let payload = jwt_payload(token)?;
    let exp = payload.str("exp");
    if exp.is_empty() {
        return None;
    }
    exp.trim().parse::<i64>().ok()
}

fn jwt_payload(token: &str) -> Option<Json> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || token.len() > 16384 {
        return None;
    }
    let bytes = decode_base64_loose(parts[1], true)?;
    let text = String::from_utf8(bytes).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    match value {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Dart `HttpDate.parse(value).difference(DateTime.now().toUtc())` in ms.
pub fn http_date_millis(value: &str) -> Option<i64> {
    if let Ok(dt) = DateTime::parse_from_rfc2822(value) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(value) {
        return Some(dt.timestamp_millis());
    }
    // chrono's rfc2822 parser accepts `GMT`; keep a tolerant fallback for the
    // common RFC 1123 shape as well.
    DateTime::parse_from_str(value, "%a, %d %b %Y %H:%M:%S GMT")
        .ok()
        .map(|dt| dt.timestamp_millis())
}

/// Dart `Uri.encodeComponent`.
pub fn dart_encode_component(value: &str) -> String {
    utf8_percent_encode(value, DART_COMPONENT).to_string()
}

/// Dart `Uri.decodeComponent` (lenient UTF-8 decoding).
pub fn dart_decode_component(value: &str) -> String {
    percent_decode_str(value).decode_utf8_lossy().into_owned()
}

/// Dart `DateTime.toIso8601String()` for a UTC millisecond timestamp.
pub fn dart_iso8601(ms: i64) -> String {
    match DateTime::<Utc>::from_timestamp_millis(ms) {
        Some(dt) => dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        None => String::new(),
    }
}

/// Dart `value?.toString() ?? ''` for query/string building.
pub fn value_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Query parameters from a JSON object, matching Dart `query(base, map)`.
pub fn json_query_pairs(value: &Json) -> Vec<(String, String)> {
    value
        .iter()
        .map(|(k, v)| (k.clone(), value_text(v)))
        .collect()
}

pub fn base64_decode_standard(value: &str) -> Option<Vec<u8>> {
    decode_base64_loose(value, false)
}

/// Helper for `Credential` field access.
pub fn cred_field(credential: &wenxi_core::models::Credential, key: &str) -> String {
    credential.field(key)
}

pub fn parse_i64(value: &str) -> Option<i64> {
    value.trim().parse::<i64>().ok()
}

pub fn login_error<T>(message: impl Into<String>) -> AppResult<T> {
    Err(AppError::login_required(message))
}

pub fn api_error<T>(message: impl Into<String>) -> AppResult<T> {
    Err(AppError::new(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wenxi_core::json::as_json;

    #[test]
    fn cloud_checksum_recognises_supported_algorithms() {
        assert_eq!(
            cloud_checksum("MD5", "ABCDEF0123456789ABCDEF0123456789"),
            (
                Some("md5".to_string()),
                Some("abcdef0123456789abcdef0123456789".to_string())
            )
        );
        assert_eq!(
            cloud_checksum("sha-1", &"a".repeat(40)),
            (Some("sha1".to_string()), Some("a".repeat(40)))
        );
        assert_eq!(cloud_checksum("sha1", "not-a-hash"), (None, None));
        assert_eq!(cloud_checksum("crc32", "1234"), (None, None));
    }

    #[test]
    fn checked_cloud_url_rejects_unsafe_urls() {
        assert_eq!(
            checked_cloud_url("https://example.com/a?b=1", "bad").unwrap(),
            "https://example.com/a?b=1"
        );
        assert!(checked_cloud_url("javascript:alert(1)", "bad").is_err());
        assert!(checked_cloud_url("https://user:pass@example.com/a", "bad").is_err());
        assert!(checked_cloud_url("https://example.com/a b", "bad").is_err());
        assert!(checked_cloud_url("file:///etc/passwd", "bad").is_err());
    }

    #[test]
    fn cloud_file_name_rejects_separators() {
        assert!(cloud_file_name("normal name.txt").is_ok());
        assert!(cloud_file_name("").is_err());
        assert!(cloud_file_name("..").is_err());
        assert!(cloud_file_name("a/b").is_err());
        assert!(cloud_file_name("a\u{1}b").is_err());
    }

    #[test]
    fn valid_token_checks_shape() {
        assert!(valid_token("abcdefghijklmnop"));
        assert!(!valid_token("short"));
        assert!(!valid_token("null"));
        assert!(!valid_token("abcdefghijklmnop qrst"));
    }

    #[test]
    fn epoch_and_jwt_helpers() {
        assert_eq!(epoch_milliseconds("1700000000"), 1_700_000_000_000);
        assert_eq!(epoch_milliseconds("1700000000000"), 1_700_000_000_000);
        assert_eq!(epoch_milliseconds(""), 0);
        let payload = "eyJleHAiOjk5OTk5OTk5OTl9";
        let token = format!("a.{payload}.c");
        assert_eq!(jwt_expiry_ms(&token), 9_999_999_999_000);
        assert_eq!(jwt_expiry_seconds(&token), Some(9_999_999_999));
        assert_eq!(jwt_expiry_ms("not-a-jwt"), 0);
    }

    #[test]
    fn http_date_parses_rfc1123() {
        assert_eq!(
            http_date_millis("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1_445_412_480_000)
        );
        assert_eq!(http_date_millis("garbage"), None);
    }

    #[test]
    fn dart_component_encoding() {
        assert_eq!(dart_encode_component("a b/c:d"), "a%20b%2Fc%3Ad");
        assert_eq!(dart_decode_component("a%20b%2Fc"), "a b/c");
        assert_eq!(dart_encode_component("A-z_0.9!~*'()"), "A-z_0.9!~*'()");
    }

    #[test]
    fn dart_iso8601_always_has_millis() {
        assert_eq!(dart_iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(dart_iso8601(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
    }

    #[test]
    fn json_query_pairs_stringifies_values() {
        let json = as_json(&json!({"a": 1, "b": true, "c": null, "d": "x"}));
        let mut pairs = json_query_pairs(&json);
        pairs.sort();
        assert_eq!(
            pairs,
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "true".to_string()),
                ("c".to_string(), String::new()),
                ("d".to_string(), "x".to_string()),
            ]
        );
    }

    #[test]
    fn base64_decode_accepts_missing_padding() {
        assert_eq!(
            String::from_utf8(base64_decode_standard("aHR0cHM6Ly9leGFtcGxlLmNvbS9maWxlP3g9MQ").unwrap()).unwrap(),
            "https://example.com/file?x=1"
        );
    }
}
