//! Port of `lib/domain/xunlei_kouling.dart`.
//!
//! Request and response helpers for Xunlei share commands.

use regex::Regex;

use crate::error::{AppError, AppResult};
use crate::json::{Json, JsonExt};

pub struct XunleiKouling;

const DECORATIONS: &str =
    r#"「」『』【】《》〈〉“”‘’"'`()（）[]{}<>.,，。;；:：!！?？、|"#;

fn encode_query_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char);
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{:02X}", other)),
        }
    }
    out
}

impl XunleiKouling {
    pub const JUMP_API: &'static str =
        "https://api-shoulei-ssl.xunlei.com/xlppc.searcher.api/jump";
    pub const ORIGIN: &'static str = "https://sl-m-ssl.xunlei.com";
    pub const REFERER: &'static str = "https://sl-m-ssl.xunlei.com/";
    pub const USER_AGENT: &'static str =
        "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 \
(KHTML, like Gecko) Chrome/108.0.5359.215 Safari/537.36 \
TBC/1.3.3.999 Thunder/12.4.4.3740";

    pub fn normalize(value: &str) -> String {
        let mut normalized = value.trim().to_string();
        loop {
            let Some(first) = normalized.chars().next() else {
                break;
            };
            if !DECORATIONS.contains(first) {
                break;
            }
            normalized = normalized[first.len_utf8()..].trim_start().to_string();
        }
        loop {
            let Some(last) = normalized.chars().last() else {
                break;
            };
            if !DECORATIONS.contains(last) {
                break;
            }
            let next_len = normalized.len() - last.len_utf8();
            normalized = normalized[..next_len].trim_end().to_string();
        }
        normalized
    }

    pub fn jump_url(keyword: &str) -> String {
        let encoded = encode_query_component(keyword);
        format!(
            "{}?noredirect=1&t=20&wd={}&tn=15007414_5_dg&src=lm&ls=sm3016480&lm_extend=ctype:31",
            XunleiKouling::JUMP_API, encoded
        )
    }

    pub fn share_url_from_location(location: Option<&str>) -> Option<String> {
        let value = location?.trim();
        if value.is_empty() {
            return None;
        }
        let share_id = Regex::new(r"(?i)https?://pan\.xunlei\.com/s/([A-Za-z0-9_-]+)")
            .ok()?
            .captures(value)?
            .get(1)?
            .as_str()
            .to_string();
        let password = Regex::new(r"(?i)[?&]pwd=([A-Za-z0-9]+)")
            .ok()
            .and_then(|re| re.captures(value))
            .and_then(|captures| captures.get(1).map(|m| m.as_str().to_string()));
        let mut url = format!("https://pan.xunlei.com/s/{share_id}");
        if let Some(password) = password {
            url.push_str("?pwd=");
            url.push_str(&password);
        }
        Some(url)
    }

    pub fn share_url_from_response(status: i64, json: &Json) -> AppResult<String> {
        if !(200..300).contains(&status) {
            return Err(AppError::new(format!(
                "迅雷口令解析失败（HTTP {status}）"
            )));
        }
        let kind = json.obj("ext").str("kouling_type");
        let location = json.str("location");
        let url = XunleiKouling::share_url_from_location(Some(&location));
        match url {
            Some(url) if kind == "share_page" => Ok(url),
            _ => Err(AppError::new("该迅雷口令没有对应的网盘分享")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::XunleiKouling;
    use crate::json::as_json;
    use serde_json::json;

    #[test]
    fn normalizes_and_parses_share_links() {
        assert_eq!(XunleiKouling::normalize("「迅雷口令：abc」"), "迅雷口令：abc");
        assert_eq!(
            XunleiKouling::share_url_from_location(Some(
                "https://pan.xunlei.com/s/VABC123?pwd=xy9#frag"
            ))
            .unwrap(),
            "https://pan.xunlei.com/s/VABC123?pwd=xy9"
        );
        assert!(XunleiKouling::jump_url("a b").contains("wd=a+b"));
        let json = as_json(&json!({"ext": {"kouling_type": "share_page"}, "location": "https://pan.xunlei.com/s/VABC123"}));
        assert_eq!(
            XunleiKouling::share_url_from_response(200, &json).unwrap(),
            "https://pan.xunlei.com/s/VABC123"
        );
        assert_eq!(
            XunleiKouling::share_url_from_response(500, &json)
                .unwrap_err()
                .message,
            "迅雷口令解析失败（HTTP 500）"
        );
    }
}
