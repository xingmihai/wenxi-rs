//! Shared helpers used by the misc providers.
//!
//! Ports the small utility functions that the Dart connectors imported from
//! `token_session.dart`, `domain/auth.dart` and `domain/uploads.dart`:
//! credential plausibility, URL checks, checksum normalisation, form encoding
//! and range-based upload helpers.

use std::collections::HashMap;

use bytes::Bytes;
use futures::StreamExt;
use serde_json::Value;

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::json::Json;
use wenxi_core::uploads::{ByteStream, UploadFile, UploadPhase, UploadProgress, UploadProgressCallback};

/// `WebLoginTarget.desktopUserAgent` in the Dart client.
pub const DESKTOP_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Dart `String.ifEmpty`.
pub trait StringExt {
    fn if_empty(self, fallback: impl Into<String>) -> String;
}

impl StringExt for String {
    fn if_empty(self, fallback: impl Into<String>) -> String {
        if self.is_empty() {
            fallback.into()
        } else {
            self
        }
    }
}

impl StringExt for &str {
    fn if_empty(self, fallback: impl Into<String>) -> String {
        if self.is_empty() {
            fallback.into()
        } else {
            self.to_string()
        }
    }
}

/// Dart `LoginCredentials.cookiePairs`.
pub fn cookie_pairs(raw: &str) -> HashMap<String, String> {
    let trimmed = raw.trim();
    let trimmed = if trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"cookie:") {
        &trimmed[7..]
    } else {
        trimmed
    };
    let mut result = HashMap::new();
    for part in trimmed.split(';') {
        let Some(separator) = part.find('=') else {
            continue;
        };
        if separator == 0 {
            continue;
        }
        let name = part[..separator].trim();
        let value = part[separator + 1..].trim();
        if !name.is_empty() && !value.is_empty() {
            result.entry(name.to_string()).or_insert_with(|| value.to_string());
        }
    }
    result
}

/// Dart `LoginCredentials.plausible` for the 115 cookie platform.
pub fn plausible_pan115(raw: &str) -> bool {
    if raw.trim().is_empty()
        || raw
            .chars()
            .any(|c| (c as u32) <= 0x1f || (c as u32) == 0x7f || (0x80..=0x9f).contains(&(c as u32)))
    {
        return false;
    }
    let pairs = cookie_pairs(raw);
    ["UID", "CID", "SEID"].iter().all(|k| pairs.contains_key(*k))
}

/// Dart `LoginCredentials.normalize(CloudPlatform.github, raw)`.
pub fn normalize_github_token(raw: &str) -> AppResult<String> {
    let value = raw.trim();
    // Dart: replaceFirst(RegExp(r'^(?:Bearer|token)\s+', caseSensitive: false), '')
    let stripped = regex::Regex::new(r"(?i)^(?:Bearer|token)\s+")
        .unwrap()
        .replace(value, "")
        .trim()
        .to_string();
    let valid = !stripped.is_empty()
        && stripped.len() >= 20
        && stripped.len() <= 255
        && stripped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        return Err(AppError::new(
            "请粘贴 GitHub 个人访问令牌；管理文件需要所选仓库的 Contents 读写权限",
        ));
    }
    Ok(stripped)
}

/// Dart `checkedCloudUrl`.
pub fn checked_cloud_url(value: &str, message: &str) -> AppResult<String> {
    let parsed = url::Url::parse(value).map_err(|_| AppError::new(message))?;
    let bad_chars = value
        .chars()
        .any(|c| (c as u32) <= 0x20 || (c as u32) == 0x7f);
    let ok = matches!(parsed.scheme(), "http" | "https")
        && !parsed.host_str().unwrap_or("").is_empty()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && !bad_chars;
    if !ok {
        return Err(AppError::new(message));
    }
    Ok(value.to_string())
}

/// Dart `cloudChecksum`.
pub fn cloud_checksum(kind: &str, value: &str) -> (Option<String>, Option<String>) {
    let algorithm = kind.to_lowercase().replace('-', "");
    let length = match algorithm.as_str() {
        "md5" => 32,
        "sha1" => 40,
        "sha256" => 64,
        _ => return (None, None),
    };
    if value.len() == length && value.chars().all(|c| c.is_ascii_hexdigit()) {
        (Some(algorithm), Some(value.to_lowercase()))
    } else {
        (None, None)
    }
}

/// Dart `cloudFileName`.
pub fn cloud_file_name(name: &str) -> AppResult<()> {
    let trimmed = name.trim();
    let valid = !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || (c as u32) <= 0x1f);
    if valid {
        Ok(())
    } else {
        Err(AppError::new("文件名不能包含路径分隔符或控制字符"))
    }
}

/// Value to string used by Dart's JSON form/query serialization.
pub fn value_to_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Dart `form(Json)` using `Uri.encodeQueryComponent` semantics.
pub fn json_form(values: &Json) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in values {
        serializer.append_pair(key, &value_to_text(value));
    }
    serializer.finish()
}

/// Dart `query(base, Json)`.
pub fn json_query(base: &str, values: &Json) -> String {
    if values.is_empty() {
        return base.to_string();
    }
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}{}", json_form(values))
}

/// Dart `query(base, Map<String, Object?>)` for explicit ordered/repeated keys.
pub fn query_pairs(base: &str, values: &[(String, String)]) -> String {
    if values.is_empty() {
        return base.to_string();
    }
    let separator = if base.contains('?') { '&' } else { '?' };
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in values {
        serializer.append_pair(key, value);
    }
    format!("{base}{separator}{}", serializer.finish())
}

pub fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

pub fn string_pairs(items: &[(&str, String)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

/// Dart `Uri.encodeComponent` (leaves `-_.!~*'()` unescaped).
pub fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        let c = *byte as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')') {
            out.push(c);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Percent-decode a single URL path segment with Dart's strict behaviour.
pub fn decode_component(segment: &str) -> AppResult<String> {
    let bytes = segment.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(AppError::new("WebDAV 路径编码无效"));
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                }
                _ => return Err(AppError::new("WebDAV 路径编码无效")),
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| AppError::new("WebDAV 路径编码无效"))
}

/// Encode non-ASCII bytes the way Dart does before `decodeComponent`.
pub fn encode_non_ascii(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if (ch as u32) <= 0x7f {
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for byte in ch.encode_utf8(&mut buf).as_bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}

/// SHA-1 (kept local so the crate does not need an extra dependency).
pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha1_hex(data: &[u8]) -> String {
    hex::encode(sha1_bytes(data))
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

pub fn md5_hex(data: &[u8]) -> String {
    use md5::{Digest, Md5};
    hex::encode(Md5::digest(data))
}

/// Lazily read a byte range of an upload source in bounded chunks.
pub fn file_chunks(file: &UploadFile, start: i64, end: i64, chunk: i64) -> ByteStream {
    let file = file.clone();
    let chunk = chunk.max(1);
    Box::pin(futures::stream::unfold(start, move |pos| {
        let file = file.clone();
        async move {
            if pos >= end {
                return None;
            }
            let stop = (pos + chunk).min(end);
            let mut source = match file.read_range(pos, stop) {
                Ok(s) => s,
                Err(error) => return Some((Err(error), end)),
            };
            let mut buffer = Vec::new();
            while let Some(part) = source.next().await {
                match part {
                    Ok(bytes) => buffer.extend_from_slice(&bytes),
                    Err(error) => return Some((Err(error), end)),
                }
            }
            Some((Ok(Bytes::from(buffer)), stop))
        }
    }))
}

/// Collect a byte range of an upload source into memory.
pub async fn collect_range_async(file: &UploadFile, start: i64, end: i64) -> AppResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut source = file_chunks(file, start, end, (end - start).max(1));
    while let Some(chunk) = source.next().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(out)
}

/// Reopenable raw-body stream for `HttpUpload`.
pub fn upload_stream(
    file: UploadFile,
    start: i64,
    end: i64,
    chunk: i64,
) -> wenxi_http::UploadOpen {
    std::sync::Arc::new(move || file_chunks(&file, start, end, chunk))
}

/// Report upload progress with the Dart clamp to `[0, size]`.
pub fn report_progress(
    callback: &Option<UploadProgressCallback>,
    phase: UploadPhase,
    sent: i64,
    total: i64,
) {
    if let Some(cb) = callback {
        let bound = total.max(0);
        cb(UploadProgress::new(phase, sent.clamp(0, bound), total));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_known_vectors() {
        assert_eq!(
            sha1_hex(b""),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            sha1_hex(b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            sha1_hex(b"The quick brown fox jumps over the lazy dog"),
            "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
        );
    }

    #[test]
    fn cookie_pairs_and_plausibility() {
        let pairs = cookie_pairs("Cookie: UID=1_2; CID=abc; SEID=xyz; UID=other");
        assert_eq!(pairs.get("UID").map(String::as_str), Some("1_2"));
        assert_eq!(pairs.get("CID").map(String::as_str), Some("abc"));
        assert_eq!(pairs.get("SEID").map(String::as_str), Some("xyz"));
        assert!(plausible_pan115("UID=1_2; CID=abc; SEID=xyz"));
        assert!(!plausible_pan115("UID=1_2; CID=abc"));
        assert!(!plausible_pan115("UID=1_2; CID=abc; SEID=xyz\r\nX: y"));
    }

    #[test]
    fn github_token_normalization() {
        let token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        assert_eq!(normalize_github_token(token).unwrap(), token);
        assert_eq!(
            normalize_github_token(&format!("Bearer {token}")).unwrap(),
            token
        );
        assert_eq!(
            normalize_github_token(&format!("token   {token}")).unwrap(),
            token
        );
        let err = normalize_github_token("short").unwrap_err();
        assert!(err.message.contains("GitHub 个人访问令牌"));
    }

    #[test]
    fn checksum_and_file_name_rules() {
        assert_eq!(
            cloud_checksum("SHA-1", "0123456789ABCDEF0123456789abcdef01234567"),
            (
                Some("sha1".to_string()),
                Some("0123456789abcdef0123456789abcdef01234567".to_string())
            )
        );
        assert_eq!(cloud_checksum("md5", "xyz"), (None, None));
        assert!(cloud_file_name("normal.txt").is_ok());
        assert_eq!(
            cloud_file_name("a/b").unwrap_err().message,
            "文件名不能包含路径分隔符或控制字符"
        );
        assert!(cloud_file_name("..").is_err());
    }

    #[test]
    fn encode_component_matches_dart_uri_encoding() {
        assert_eq!(encode_component("a b/c?d"), "a%20b%2Fc%3Fd");
        assert_eq!(encode_component("中文"), "%E4%B8%AD%E6%96%87");
        assert_eq!(decode_component("%E4%B8%AD%E6%96%87").unwrap(), "中文");
        assert_eq!(
            decode_component("%ZZ").unwrap_err().message,
            "WebDAV 路径编码无效"
        );
    }
}
