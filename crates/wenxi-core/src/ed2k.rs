//! Port of `lib/domain/ed2k.dart`.

use regex::Regex;

use crate::error::{require, AppError, AppResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kLink {
    pub url: String,
    pub name: String,
    pub size: i64,
    pub hash: String,
}

impl Ed2kLink {
    pub const MAX_SIZE: i64 = 256 * 1024 * 1024 * 1024;

    pub fn parse(text: &str) -> AppResult<Self> {
        let input = text.trim();
        require(input.len() <= 64 * 1024, "ED2K 链接过长")?;
        require(
            input.to_lowercase().starts_with("ed2k://"),
            "请输入 ED2K 文件链接",
        )?;
        let mut body = input[7..].to_string();
        if body.to_lowercase().starts_with("%7c") {
            body = Regex::new(r"(?i)%7c")
                .unwrap()
                .replace_all(&body, "|")
                .to_string();
        }
        let fields: Vec<&str> = body.split('|').collect();
        require(
            fields.len() >= 6
                && fields[0].is_empty()
                && fields[1].to_lowercase() == "file"
                && *fields.last().unwrap() == "/"
                && fields.iter().skip(5).any(|f| *f == "/"),
            "ED2K 文件链接格式错误",
        )?;
        let name = percent_decode(fields[2]).ok_or_else(|| AppError::new("ED2K 文件名编码无效"))?;
        require(
            !name.is_empty()
                && !name
                    .chars()
                    .any(|c| c <= '\u{1f}' || c == '\u{7f}'),
            "ED2K 文件名无效",
        )?;
        let size_text = fields[3];
        let digits = Regex::new(r"^\d+$").unwrap();
        let size = size_text.parse::<i64>().ok();
        require(
            digits.is_match(size_text)
                && size.map(|s| s > 0 && s <= Self::MAX_SIZE).unwrap_or(false),
            "ED2K 文件大小无效（最大 256 GiB）",
        )?;
        let hash = fields[4].to_lowercase();
        require(
            Regex::new(r"^[a-f0-9]{32}$").unwrap().is_match(&hash),
            "ED2K 文件校验值无效",
        )?;
        require(
            fields.iter().skip(5).all(|field| {
                !field
                    .chars()
                    .any(|c| c.is_whitespace() || c <= '\u{1f}' || c == '\u{7f}')
            }),
            "ED2K 扩展字段无效",
        )?;
        let encoded_name = encode_component(&name);
        let mut normalized = vec![String::new(), "file".to_string(), encoded_name, size.unwrap().to_string(), hash.clone()];
        for field in fields.iter().skip(5) {
            normalized.push(field.to_string());
        }
        let url = format!("ed2k://{}", normalized.join("|"));
        Ok(Self { url, name, size: size.unwrap(), hash })
    }
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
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

/// Dart `Uri.encodeComponent`: keeps RFC 3986 unreserved characters and
/// percent-encodes everything else with upper-case hex.
pub fn encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(*byte, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')');
        if keep {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}
