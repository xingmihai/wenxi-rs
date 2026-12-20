//! Port of `lib/domain/web_tokens.dart`.
//!
//! The public web clients store token objects, rather than login cookies.

use std::collections::HashMap;

use base64::Engine;
use chrono::{DateTime, NaiveDate, NaiveDateTime};
use regex::Regex;
use serde_json::Value;

use crate::json::{as_json, Json, JsonExt};
use crate::models::CloudPlatform;
use crate::pikpak_web_login::PikPakWebLogin;
use crate::xunlei_web_login::XunleiWebLogin;

pub struct WebTokens;

fn has_control(value: &str, extended: bool) -> bool {
    value.chars().any(|c| {
        let code = c as u32;
        code <= 0x1f || code == 0x7f || (extended && (0x80..=0x9f).contains(&code))
    })
}

fn json_value_to_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

impl WebTokens {
    pub fn supports(platform: CloudPlatform) -> bool {
        matches!(
            platform,
            CloudPlatform::Pikpak
                | CloudPlatform::Feijipan
                | CloudPlatform::Aliyun
                | CloudPlatform::Guangya
                | CloudPlatform::Xunlei
                | CloudPlatform::Wopan
                | CloudPlatform::ILanzou
        )
    }

    pub fn valid_token(value: &str) -> bool {
        if value.len() < 16 || value.len() > 16384 || value == "null" || value == "undefined" {
            return false;
        }
        value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-'))
    }

    pub fn decode(raw: &str) -> Json {
        let mut value: Value = match serde_json::from_str(raw) {
            Ok(value) => value,
            Err(_) => return Json::new(),
        };
        if let Value::String(text) = &value {
            if text.trim_start().starts_with('{') {
                value = match serde_json::from_str(text) {
                    Ok(parsed) => parsed,
                    Err(_) => return Json::new(),
                };
            }
        }
        let mut result = as_json(&value);
        for _ in 0..2 {
            if result.contains_key("access_token")
                || result.contains_key("accessToken")
                || result.contains_key("refresh_token")
                || result.contains_key("refreshToken")
            {
                break;
            }
            let nested = result
                .get("credentials")
                .filter(|value| !value.is_null())
                .or_else(|| result.get("token").filter(|value| !value.is_null()))
                .or_else(|| result.get("data").filter(|value| !value.is_null()));
            let nested = match nested {
                Some(Value::Object(_)) => nested.unwrap(),
                _ => break,
            };
            result = as_json(nested);
        }
        result
    }

    pub fn fields(platform: CloudPlatform, raw: &str) -> HashMap<String, String> {
        if platform == CloudPlatform::Feijipan {
            let decoded = WebTokens::decode(raw);
            let common = decoded.obj("common");
            let source = if !common.is_empty() {
                serde_json::to_string(&common).unwrap_or_default()
            } else {
                raw.to_string()
            };
            return WebTokens::ilanzou_fields(&source);
        }
        if platform == CloudPlatform::ILanzou {
            return WebTokens::ilanzou_fields(raw);
        }

        let mut value = raw.trim().to_string();
        if value.starts_with('"') {
            match serde_json::from_str::<Value>(&value) {
                Ok(Value::String(string)) => value = string.trim().to_string(),
                Ok(_) => {}
                Err(_) => return HashMap::new(),
            }
        }
        let data = WebTokens::decode(&value);

        for key in ["access_token", "accessToken", "refresh_token", "refreshToken"] {
            if let Some(token) = data.get(key) {
                match token {
                    Value::String(text) if !has_control(text, false) => {}
                    _ => return HashMap::new(),
                }
            }
        }

        let pick = |keys: &[&str]| -> String {
            for key in keys {
                let Some(item) = data.get(*key) else {
                    continue;
                };
                let Some(text) = json_value_to_text(item) else {
                    continue;
                };
                let text = text.trim().to_string();
                if !text.is_empty() && !has_control(&text, false) {
                    return text;
                }
            }
            String::new()
        };

        let mut access = pick(&["access_token", "accessToken"]);
        let mut refresh = pick(&["refresh_token", "refreshToken"]);
        if data.is_empty() {
            value = strip_bearer(&value);
            if platform == CloudPlatform::Aliyun || platform == CloudPlatform::Wopan {
                refresh = value.clone();
            } else {
                access = value.clone();
            }
        }
        if (!access.is_empty() && !WebTokens::valid_token(&access))
            || (!refresh.is_empty() && !WebTokens::valid_token(&refresh))
            || (platform == CloudPlatform::Aliyun && refresh.is_empty())
            || (access.is_empty() && refresh.is_empty())
        {
            return HashMap::new();
        }

        let expiry = pick(&["expires_at", "expire_time", "expiresAt", "expireTime"]);
        let expires = WebTokens::epoch_milliseconds(&expiry);
        let mut fields: HashMap<String, String> = HashMap::new();
        let primary = if platform == CloudPlatform::Aliyun || platform == CloudPlatform::Wopan {
            refresh.clone()
        } else {
            access.clone()
        };
        fields.insert("primary".into(), primary);
        fields.insert("accessToken".into(), access);
        fields.insert("refreshToken".into(), refresh);
        fields.insert("authType".into(), "webToken".into());
        fields.insert("userId".into(), pick(&["user_id", "userId", "sub"]));
        fields.insert(
            "nickname".into(),
            pick(&["nick_name", "nickname", "name", "user_name"]),
        );
        if matches!(
            platform,
            CloudPlatform::Guangya | CloudPlatform::Xunlei | CloudPlatform::Pikpak
        ) {
            fields.insert("deviceId".into(), pick(&["device_id", "deviceId"]));
        }
        if platform == CloudPlatform::Xunlei {
            fields.insert("clientId".into(), XunleiWebLogin::CLIENT_ID.into());
            let captcha = pick(&["captcha_token", "captchaToken"]);
            if WebTokens::valid_token(&captcha) {
                fields.insert("captchaToken".into(), captcha);
            }
        }
        if platform == CloudPlatform::Pikpak {
            if pick(&["client_id", "clientId"]) == PikPakWebLogin::CLIENT_ID {
                fields.insert("clientId".into(), PikPakWebLogin::CLIENT_ID.into());
            }
            let captcha = pick(&["captcha_token", "captchaToken"]);
            if WebTokens::valid_token(&captcha) {
                fields.insert("captchaToken".into(), captcha);
            }
        }
        if platform == CloudPlatform::Guangya {
            let sign = pick(&["device_sign", "deviceSign"]);
            if WebTokens::valid_token(&sign) {
                fields.insert("deviceSign".into(), sign);
            }
        }
        if expires > 0 {
            fields.insert("expiresAt".into(), expires.to_string());
        }
        fields.insert(
            "defaultDriveId".into(),
            pick(&["default_drive_id", "defaultDriveId"]),
        );
        fields.insert(
            "resourceDriveId".into(),
            pick(&["resource_drive_id", "resourceDriveId"]),
        );
        fields.insert(
            "backupDriveId".into(),
            pick(&["backup_drive_id", "backupDriveId"]),
        );
        fields.retain(|_, value| !value.is_empty());
        fields
    }

    pub fn valid_ilanzou_token(value: &str) -> bool {
        if value.len() < 16 || value.len() > 16384 {
            return false;
        }
        value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b':' | b'!' | b'%' | b'&' | b'?' | b'-'
                )
        })
    }

    fn ilanzou_fields(raw: &str) -> HashMap<String, String> {
        let value = raw.trim();
        let data = WebTokens::decode(value);
        let mut token = data.str("appToken");
        if token.is_empty() {
            token = data.str("accessToken");
        }
        if token.is_empty() && data.is_empty() {
            token = value.to_string();
        }
        let uuid = data.str("uuid");
        let valid_uuid = uuid.is_empty()
            || (Regex::new(r"^[A-Za-z0-9_-]{8,128}$")
                .map(|re| re.is_match(&uuid))
                .unwrap_or(false));
        if !WebTokens::valid_ilanzou_token(&token) || !valid_uuid {
            return HashMap::new();
        }
        let mut fields = HashMap::new();
        fields.insert("primary".into(), token.clone());
        fields.insert("accessToken".into(), token);
        fields.insert("authType".into(), "webToken".into());
        if !uuid.is_empty() {
            fields.insert("uuid".into(), uuid);
        }
        fields
    }

    pub fn epoch_milliseconds(value: &str) -> i64 {
        if let Ok(number) = value.parse::<i64>() {
            if number > 0 {
                return if number < 100_000_000_000 {
                    number * 1000
                } else {
                    number
                };
            }
        }
        if let Ok(parsed) = DateTime::parse_from_rfc3339(value) {
            return parsed.timestamp_millis();
        }
        for format in [
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%d %H:%M:%S%.f%z",
            "%Y-%m-%dT%H:%M:%S%.f%z",
        ] {
            if let Ok(parsed) = DateTime::parse_from_str(value, format) {
                return parsed.timestamp_millis();
            }
            if let Ok(parsed) = NaiveDateTime::parse_from_str(value, format) {
                return parsed.and_utc().timestamp_millis();
            }
        }
        if let Ok(parsed) = NaiveDate::parse_from_str(value, "%Y-%m-%d") {
            if let Some(datetime) = parsed.and_hms_opt(0, 0, 0) {
                return datetime.and_utc().timestamp_millis();
            }
        }
        0
    }

    pub fn jwt_expiry(token: &str) -> i64 {
        let result = (|| -> Option<i64> {
            let part = token.split('.').nth(1)?;
            let mut padded = part.to_string();
            while padded.len() % 4 != 0 {
                padded.push('=');
            }
            let bytes = base64::engine::general_purpose::URL_SAFE
                .decode(padded.as_bytes())
                .ok()?;
            let text = String::from_utf8(bytes).ok()?;
            let value: Value = serde_json::from_str(&text).ok()?;
            let body = as_json(&value);
            Some(body.integer("exp") * 1000)
        })();
        result.unwrap_or(0)
    }
}

fn strip_bearer(value: &str) -> String {
    let re = Regex::new(r"(?i)^Bearer\s+").unwrap();
    re.replace(value, "").into_owned()
}

#[cfg(test)]
mod tests {
    use super::WebTokens;
    use crate::json::JsonExt;
    use crate::models::CloudPlatform;

    #[test]
    fn decodes_nested_token_objects() {
        let raw = r#"{"data":{"credentials":{"accessToken":"abcdefghijklmnop","refreshToken":"qrstuvwxyzabcdef"}}}"#;
        let decoded = WebTokens::decode(raw);
        assert_eq!(decoded.str("accessToken"), "abcdefghijklmnop");
    }

    #[test]
    fn parses_aliyun_refresh_token() {
        let fields = WebTokens::fields(
            CloudPlatform::Aliyun,
            r#"{"refresh_token":"abcdefghijklmnopqrstuv","access_token":"qrstuvwxyzabcdefghijkl","expires_in":3600,"expires_at":1700000000}"#,
        );
        assert_eq!(fields.get("primary").unwrap(), "abcdefghijklmnopqrstuv");
        assert_eq!(fields.get("authType").unwrap(), "webToken");
        assert_eq!(fields.get("expiresAt").unwrap(), "1700000000000");
    }

    #[test]
    fn validates_tokens_and_expiry() {
        assert!(WebTokens::valid_token("abcdefghijklmnop"));
        assert!(!WebTokens::valid_token("short"));
        assert_eq!(WebTokens::epoch_milliseconds("1700000000"), 1700000000000);
        assert_eq!(WebTokens::jwt_expiry("a.eyJleHAiOjE3MDAwMDAwMDB9.c"), 1700000000000);
    }
}
