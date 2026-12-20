//! Port of `lib/domain/weiyun_web_login.dart` (decode/encode helpers).

use std::collections::HashMap;

use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::json::{as_json, Json, JsonExt};

pub fn decode(value: Option<&Value>) -> Json {
    match value {
        Some(Value::Object(_)) => as_json(value.unwrap()),
        Some(Value::String(text)) => {
            if text.encode_utf16().count() > 131072 || !text.trim_start().starts_with('{') {
                return Json::new();
            }
            serde_json::from_str::<Value>(text).ok().map(|v| as_json(&v)).unwrap_or_default()
        }
        _ => Json::new(),
    }
}

pub fn cookie(raw: &str) -> String {
    if raw.trim_start().starts_with('{') {
        decode(Some(&Value::String(raw.to_string()))).str("cookie")
    } else {
        raw.to_string()
    }
}

fn fields(
    raw: &Json,
    numbers: &[&str],
    strings: &[&str],
) -> Json {
    let mut result = Json::new();
    for name in numbers {
        if let Ok(number) = raw.str(name).parse::<i64>() {
            if (0..=0x7fff_ffff).contains(&number) {
                result.insert((*name).to_string(), json!(number));
            }
        }
    }
    let control = Regex::new(r"[\x00-\x1f\x7f-\x9f]").unwrap();
    for name in strings {
        let value = raw.str(name);
        if !value.is_empty() && value.encode_utf16().count() <= 8192 && !control.is_match(&value) {
            result.insert((*name).to_string(), Value::String(value));
        }
    }
    result
}

pub fn token_info(raw: Option<&Value>) -> Json {
    let decoded = decode(raw);
    fields(
        &decoded,
        &["token_type", "login_key_type", "env_id"],
        &["openid", "qq_openid", "open_appid", "access_token", "login_key_value"],
    )
}

pub fn request_header(raw: Option<&Value>) -> Json {
    let decoded = decode(raw);
    fields(
        &decoded,
        &[
            "user_flag",
            "env_id",
            "appid",
            "type",
            "version",
            "major_version",
            "minor_version",
            "fix_version",
        ],
        &["uin", "qq_openid", "wx_openid"],
    )
}

pub fn csrf(value: Option<&Value>) -> String {
    let raw = match value {
        Some(Value::String(text)) => text.as_str(),
        _ => "",
    };
    if raw.len() <= 512 && Regex::new(r"^[A-Za-z0-9_-]+$").unwrap().is_match(raw) {
        raw.to_string()
    } else {
        String::new()
    }
}

pub fn encode(cookie_value: &str, captured: &Json) -> String {
    let info = token_info(captured.get("tokenInfo"));
    let header = request_header(captured.get("requestHeader"));
    let token = csrf(captured.get("csrf"));
    if info.is_empty() && header.is_empty() && token.is_empty() {
        return cookie_value.to_string();
    }
    let mut out = Json::new();
    out.insert("cookie".to_string(), json!(cookie_value));
    if !info.is_empty() {
        out.insert("tokenInfo".to_string(), Value::Object(info));
    }
    if !header.is_empty() {
        out.insert("requestHeader".to_string(), Value::Object(header));
    }
    if !token.is_empty() {
        out.insert("csrf".to_string(), json!(token));
    }
    serde_json::to_string(&Value::Object(out)).unwrap_or_default()
}

pub fn fields_for_credential(raw: &str) -> Vec<(String, String)> {
    let captured = decode(Some(&Value::String(raw.to_string())));
    let info = token_info(captured.get("tokenInfo"));
    let header = request_header(captured.get("requestHeader"));
    let mut out: Vec<(String, String)> = vec![("primary".to_string(), cookie(raw))];
    if !info.is_empty() {
        out.push((
            "weiyunTokenInfo".to_string(),
            serde_json::to_string(&Value::Object(info)).unwrap_or_default(),
        ));
    }
    if !header.is_empty() {
        out.push((
            "weiyunRequestHeader".to_string(),
            serde_json::to_string(&Value::Object(header)).unwrap_or_default(),
        ));
    }
    let token = csrf(captured.get("csrf"));
    if !token.is_empty() {
        out.push(("weiyunCsrf".to_string(), token));
    }
    out
}

fn request_ready(raw: &str) -> bool {
    let captured = decode(Some(&Value::String(raw.to_string())));
    let info = token_info(captured.get("tokenInfo"));
    if !info.contains_key("token_type") || !info.contains_key("login_key_type") {
        return false;
    }
    let cookie_text = captured.str("cookie");
    !csrf(captured.get("csrf")).is_empty()
        || crate::common::cookie_pairs(&cookie_text).contains_key("wyctoken")
}

/// `LoginCredentials.plausible(CloudPlatform.weiyun, raw)`.
pub fn plausible(raw: &str) -> bool {
    if raw.trim().is_empty()
        || raw
            .chars()
            .any(|c| c <= '\u{1f}' || ('\u{7f}'..='\u{9f}').contains(&c))
    {
        return false;
    }
    let cookie_value = cookie(raw);
    if cookie_value
        .chars()
        .any(|c| c <= '\u{1f}' || ('\u{7f}'..='\u{9f}').contains(&c))
    {
        return false;
    }
    let p = crate::common::cookie_pairs(&cookie_value);
    (p.contains_key("openid") && p.contains_key("access_token") && p.contains_key("wy_appid"))
        || p.contains_key("weiyun_qq_openid")
        || p.contains_key("weiyun_wx_openid")
        || (p.contains_key("p_skey") && (p.contains_key("uin") || p.contains_key("p_uin")))
        || (!p.is_empty() && request_ready(raw))
}

pub fn token_info_from_cookies(cookies: &HashMap<String, String>) -> Json {
    let get = |key: &str| cookies.get(key).cloned().unwrap_or_default();
    let kind = if cookies.contains_key("weiyun_qq_openid") || cookies.contains_key("weiyun_wx_openid") {
        "2".to_string()
    } else if cookies.contains_key("openid") && cookies.contains_key("access_token") {
        "1".to_string()
    } else {
        get("wy_uf")
    };
    let mut info = Json::new();
    match kind.as_str() {
        "1" => {
            info.insert("token_type".to_string(), json!(1));
            info.insert("openid".to_string(), json!(get("openid")));
            info.insert("open_appid".to_string(), json!(get("wy_appid")));
            info.insert("access_token".to_string(), json!(get("access_token")));
            info.insert("login_key_type".to_string(), json!(192));
            info.insert("login_key_value".to_string(), json!(get("access_token")));
        }
        "2" => {
            info.insert("token_type".to_string(), json!(3));
            info.insert("login_key_type".to_string(), json!(1540));
            if !get("weiyun_qq_openid").is_empty() {
                info.insert("qq_openid".to_string(), json!(get("weiyun_qq_openid")));
            }
            if !get("weiyun_wx_openid").is_empty() {
                info.insert("openid".to_string(), json!(get("weiyun_wx_openid")));
            }
        }
        _ => {
            info.insert("token_type".to_string(), json!(0));
            info.insert("login_key_type".to_string(), json!(27));
            info.insert("login_key_value".to_string(), json!(get("p_skey")));
            info.insert("openid".to_string(), json!(""));
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_plausibility() {
        assert!(plausible("openid=o; access_token=a; wy_appid=w"));
        assert!(plausible("weiyun_qq_openid=o"));
        assert!(plausible("p_skey=s; uin=1"));
        assert!(!plausible("foo=bar"));
        assert!(!plausible(""));
    }

    #[test]
    fn token_info_variants() {
        let mut cookies = HashMap::new();
        cookies.insert("openid".to_string(), "o".to_string());
        cookies.insert("access_token".to_string(), "a".to_string());
        cookies.insert("wy_appid".to_string(), "w".to_string());
        cookies.insert("wy_uf".to_string(), "1".to_string());
        let info = token_info_from_cookies(&cookies);
        assert_eq!(info.integer("token_type"), 1);
        assert_eq!(info.integer("login_key_type"), 192);
        assert_eq!(info.str("login_key_value"), "a");

        let mut cookies = HashMap::new();
        cookies.insert("weiyun_qq_openid".to_string(), "q".to_string());
        let info = token_info_from_cookies(&cookies);
        assert_eq!(info.integer("token_type"), 3);
        assert_eq!(info.integer("login_key_type"), 1540);
        assert_eq!(info.str("qq_openid"), "q");

        let mut cookies = HashMap::new();
        cookies.insert("p_skey".to_string(), "s".to_string());
        let info = token_info_from_cookies(&cookies);
        assert_eq!(info.integer("token_type"), 0);
        assert_eq!(info.integer("login_key_type"), 27);
        assert_eq!(info.str("login_key_value"), "s");
    }

    #[test]
    fn encodes_and_decodes_captured_credentials() {
        let captured = as_json(&json!({
            "tokenInfo": {"token_type": 1, "login_key_type": 192, "openid": "o", "access_token": "a"},
            "requestHeader": {"uin": "123"},
            "csrf": "csrf_token",
        }));
        let encoded = encode("cookie=1; wyctoken=2", &captured);
        assert!(encoded.starts_with('{'));
        assert_eq!(cookie(&encoded), "cookie=1; wyctoken=2");
        let fields = fields_for_credential(&encoded);
        let map: HashMap<_, _> = fields.into_iter().collect();
        assert_eq!(map.get("primary").map(String::as_str), Some("cookie=1; wyctoken=2"));
        assert!(map.get("weiyunTokenInfo").unwrap().contains("token_type"));
        assert_eq!(map.get("weiyunCsrf").map(String::as_str), Some("csrf_token"));
        assert!(plausible(&encoded));
    }

    #[test]
    fn plain_cookie_passes_through() {
        assert_eq!(cookie("a=1; b=2"), "a=1; b=2");
        assert_eq!(encode("a=1", &Json::new()), "a=1");
    }
}
