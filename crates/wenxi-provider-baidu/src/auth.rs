//! The Baidu slice of `lib/domain/auth.dart` (`LoginCredentials`).
//!
//! The full `LoginCredentials` type lives in `wenxi-core` (still a placeholder
//! at the time of this port), so the cookie helpers Baidu needs are kept here.

use std::sync::OnceLock;

use regex::Regex;

use wenxi_core::error::{AppError, AppResult};
use wenxi_core::models::Credential;

use crate::crypto::md5_hex;
use crate::http_helpers::{decode_component, encode_component};

/// Dart `LoginCredentials.cookiePairs`: first non-empty value wins, order is
/// preserved so `shareCookie` emits the same Cookie header as Dart.
pub fn cookie_pairs(raw: &str) -> Vec<(String, String)> {
    static PREFIX: OnceLock<Regex> = OnceLock::new();
    let prefix = PREFIX.get_or_init(|| Regex::new(r"(?i)^cookie:").unwrap());
    let trimmed = raw.trim();
    let without_prefix = prefix.replace(trimmed, "");
    let mut result: Vec<(String, String)> = Vec::new();
    for part in without_prefix.split(';') {
        let Some(separator) = part.find('=') else { continue };
        if separator == 0 {
            continue;
        }
        let name = part[..separator].trim();
        let value = part[separator + 1..].trim();
        if name.is_empty() || value.is_empty() {
            continue;
        }
        if !result.iter().any(|(existing, _)| existing == name) {
            result.push((name.to_string(), value.to_string()));
        }
    }
    result
}

/// Dart `cookiePairs(raw)[key] ?? ''` (case-sensitive key lookup).
pub fn cookie_value(raw: &str, key: &str) -> String {
    cookie_pairs(raw)
        .into_iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .unwrap_or_default()
}

fn has_control(value: &str) -> bool {
    value
        .chars()
        .any(|c| c <= '\u{1f}' || c == '\u{7f}' || ('\u{80}'..='\u{9f}').contains(&c))
}

/// Dart `LoginCredentials.plausible(CloudPlatform.baidu, raw)`.
pub fn plausible(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_control(raw) {
        return false;
    }
    let pairs = cookie_pairs(trimmed);
    pairs.iter().any(|(name, _)| name == "BDUSS")
}

/// Dart `LoginCredentials.normalize(CloudPlatform.baidu, raw)`.
pub fn normalize(raw: &str) -> AppResult<String> {
    static PREFIX: OnceLock<Regex> = OnceLock::new();
    let prefix = PREFIX.get_or_init(|| Regex::new(r"(?i)^Cookie:").unwrap());
    let value = raw.trim();
    let value = prefix.replace(value, "").trim().to_string();
    if !plausible(&value) {
        return Err(AppError::new("Cookie 需包含非空的 BDUSS"));
    }
    Ok(value)
}

/// Connector `cookie(credential)`.
pub fn cookie(credential: &Credential) -> AppResult<String> {
    let primary = credential.primary();
    if !plausible(&primary) {
        return Err(AppError::login_required("百度登录信息不完整，请重新网页登录"));
    }
    normalize(&primary)
}

/// Connector `appId(credential)`.
pub fn app_id(credential: &Credential) -> AppResult<String> {
    let mut id = credential.field("appId").trim().to_string();
    if id.is_empty() {
        id = credential.secondary().trim().to_string();
    }
    if id.is_empty() {
        id = crate::connector::DEFAULT_APP_ID.to_string();
    }
    static DIGITS: OnceLock<Regex> = OnceLock::new();
    let digits = DIGITS.get_or_init(|| Regex::new(r"^\d+$").unwrap());
    if !digits.is_match(&id) {
        return Err(AppError::new(
            "百度应用 ID 格式无效，可清空后使用默认值",
        ));
    }
    Ok(id)
}

/// Connector `_appToken`: MD5(BDUSS) used as the Android CSRF token.
pub fn app_token(cookie: &str) -> String {
    let bduss = cookie_value(cookie, "BDUSS");
    if bduss.is_empty() {
        String::new()
    } else {
        md5_hex(bduss.as_bytes())
    }
}

/// Connector `_shareKey`: `randsk` arrives URL-encoded; reject control chars.
pub fn share_key(value: &str) -> AppResult<String> {
    let key = decode_component(value)
        .map_err(|_| AppError::new("百度分享凭证无效，请重新解析"))?;
    if key.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}') {
        return Err(AppError::new("百度分享凭证无效，请重新解析"));
    }
    Ok(key)
}

/// Connector `_shareCookie`: replace BDCLND with the encoded share key.
pub fn share_cookie(cookie: &str, sekey: &str) -> AppResult<String> {
    let mut pairs: Vec<(String, String)> = cookie_pairs(cookie)
        .into_iter()
        .filter(|(name, _)| name.to_lowercase() != "bdclnd")
        .collect();
    if !sekey.is_empty() {
        let key = share_key(sekey)?;
        pairs.push(("BDCLND".to_string(), encode_component(&key)));
    }
    Ok(pairs
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; "))
}

/// Port of the Baidu branch of `LoginCredentials.candidate`.
pub fn candidate(raw: &str, existing: Option<&Credential>) -> AppResult<Credential> {
    let value = normalize(raw)?;
    let mut fields = std::collections::HashMap::new();
    fields.insert("primary".to_string(), value);
    let app = existing
        .map(|c| {
            let field = c.field("appId");
            if field.is_empty() {
                c.secondary()
            } else {
                field
            }
        })
        .unwrap_or_default();
    if !app.is_empty() {
        fields.insert("appId".to_string(), app);
    }
    Ok(Credential::new("百度网盘", fields))
}

/// `LoginCredentials.hint(CloudPlatform.baidu)`.
pub const BAIDU_COOKIE_HINT: &str = "Cookie 需包含非空的 BDUSS";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_pairs_keeps_first_value_and_strips_prefix() {
        let pairs = cookie_pairs("Cookie: BDUSS=one; STOKEN=two; BDUSS=three; empty=; =x");
        assert_eq!(
            pairs,
            vec![
                ("BDUSS".to_string(), "one".to_string()),
                ("STOKEN".to_string(), "two".to_string())
            ]
        );
        assert_eq!(cookie_value("BDUSS=abc", "BDUSS"), "abc");
        assert_eq!(cookie_value("BDUSS=abc", "bduss"), "");
    }

    #[test]
    fn normalize_requires_bduss() {
        assert_eq!(normalize("Cookie: BDUSS=abc; STOKEN=x").unwrap(), "BDUSS=abc; STOKEN=x");
        assert_eq!(normalize("STOKEN=x").unwrap_err().message, BAIDU_COOKIE_HINT);
        assert!(plausible("BDUSS=abc"));
        assert!(!plausible("BDUSS=;"));
        assert!(!plausible("BDUSS=abc\nSTOKEN=x"));
    }

    #[test]
    fn share_cookie_replaces_bdclnd_with_encoded_key() {
        let cookie = "BDUSS=abc; BDCLND=old; bdclnd=also-old";
        let result = share_cookie(cookie, "a%2Bb%2Fc%3D").unwrap();
        assert_eq!(result, "BDUSS=abc; BDCLND=a%2Bb%2Fc%3D");
        assert_eq!(share_cookie(cookie, "").unwrap(), "BDUSS=abc");
    }

    #[test]
    fn share_key_rejects_control_characters() {
        assert_eq!(share_key("a%2Bb").unwrap(), "a+b");
        assert_eq!(
            share_key("a%0Ab").unwrap_err().message,
            "百度分享凭证无效，请重新解析"
        );
        assert_eq!(
            share_key("%zz").unwrap_err().message,
            "百度分享凭证无效，请重新解析"
        );
    }

    #[test]
    fn app_token_is_md5_of_bduss() {
        assert_eq!(
            app_token("BDUSS=abc; STOKEN=x"),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(app_token("STOKEN=x"), "");
    }
}
