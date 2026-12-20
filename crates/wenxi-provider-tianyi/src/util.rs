//! Shared helpers ported from `lib/domain/auth.dart`, `web_tokens.dart`,
//! `token_session.dart`, `personal_cloud.dart` and `lib/core/json.dart`.

use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use wenxi_core::cloud_file_time::{cloud_file_date, format_cloud_file_time};
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};

pub const DESKTOP_PREFIX: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ";
pub const DESKTOP_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const COMPONENT_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// Dart `Uri.encodeComponent`.
pub fn encode_component(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, COMPONENT_SET).to_string()
}

/// Dart `Uri.encodeQueryComponent` (space becomes `+`).
pub fn encode_query_component(value: &str) -> String {
    encode_component(value).replace("%20", "+")
}

/// Dart `Uri.decodeComponent`.  Returns `None` on invalid UTF-8/percent data.
pub fn decode_component(value: &str) -> Option<String> {
    percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .ok()
        .map(|v| v.into_owned())
}

pub fn has_control_chars(value: &str, include_space: bool) -> bool {
    value.chars().any(|c| {
        let code = c as u32;
        if include_space {
            code <= 0x20 || (0x7f..=0x9f).contains(&code)
        } else {
            code <= 0x1f || code == 0x7f || (0x80..=0x9f).contains(&code)
        }
    })
}

pub fn decode_base64_flexible(value: &str) -> AppResult<Vec<u8>> {
    let cleaned: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    let mut padded = cleaned.clone();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    if cleaned.contains('-') || cleaned.contains('_') {
        URL_SAFE_NO_PAD
            .decode(cleaned.trim_end_matches('='))
            .or_else(|_| STANDARD.decode(&padded))
            .map_err(|_| AppError::new("Base64 数据无效"))
    } else {
        STANDARD
            .decode(&padded)
            .map_err(|_| AppError::new("Base64 数据无效"))
    }
}

pub fn encode_base64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Dart `LoginCredentials.cookiePairs`.
pub fn cookie_pairs(raw: &str) -> Vec<(String, String)> {
    let trimmed = raw.trim();
    let without_prefix = if trimmed.as_bytes().len() >= 7
        && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"cookie:")
    {
        &trimmed[7..]
    } else {
        trimmed
    };
    let mut out: Vec<(String, String)> = Vec::new();
    for part in without_prefix.split(';') {
        let Some(sep) = part.find('=') else { continue };
        if sep == 0 {
            continue;
        }
        let name = part[..sep].trim();
        let value = part[sep + 1..].trim();
        if name.is_empty() || value.is_empty() {
            continue;
        }
        if !out.iter().any(|(k, _)| k == name) {
            out.push((name.to_string(), value.to_string()));
        }
    }
    out
}

pub fn cookie_map(raw: &str) -> HashMap<String, String> {
    cookie_pairs(raw).into_iter().collect()
}

pub fn cookie_header(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn merge_cookie_header(values: &[String]) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for raw in values {
        for (k, v) in cookie_pairs(raw) {
            if !pairs.iter().any(|(name, _)| *name == k) {
                pairs.push((k, v));
            }
        }
    }
    cookie_header(&pairs)
}

/// Dart `LoginCredentials.c139Cookie`: decode percent-encoded values and
/// reject control characters.
pub fn c139_cookie(raw: &str, key: &str) -> String {
    let Some((_, value)) = cookie_pairs(raw)
        .into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
    else {
        return String::new();
    };
    let Some(decoded) = decode_component(&value) else {
        return String::new();
    };
    if has_control_chars(&decoded, false) {
        String::new()
    } else {
        decoded.trim().to_string()
    }
}

pub fn c139_authorization_from_cookie(cookie: &str) -> String {
    let explicit = c139_cookie(cookie, "authorization");
    if !explicit.is_empty() {
        return explicit;
    }
    let token = c139_cookie(cookie, "auth_token");
    let account = decode_base64_flexible(&c139_cookie(cookie, "ORCHES-I-ACCOUNT-ENCRYPT"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let re = regex::Regex::new(r"^\+?\d{6,20}$").unwrap();
    if token.is_empty() || !re.is_match(&account) {
        return String::new();
    }
    let encoded = encode_base64(format!("pc:{account}:{token}").as_bytes());
    format!("Basic {encoded}")
}

/// Dart `LoginCredentials.c139Authorization` on a credential.
pub fn c139_authorization(credential: &wenxi_core::Credential) -> String {
    let value = {
        let explicit = credential.field("authorization");
        if explicit.is_empty() {
            credential.secondary()
        } else {
            explicit
        }
    };
    if value.is_empty() {
        c139_authorization_from_cookie(&credential.primary())
    } else {
        c139_cookie(&format!("authorization={value}"), "authorization")
    }
}

pub fn c139_plausible(raw: &str) -> bool {
    !c139_authorization_from_cookie(raw).is_empty()
        || (!c139_cookie(raw, "Os_SSo_Sid").is_empty()
            && !c139_cookie(raw, "RMKEY").is_empty())
}

/// Dart `LoginCredentials.c139Account` account id from Basic auth.
pub fn c139_account_id(auth: &str) -> String {
    let stripped = auth.trim();
    let stripped = if stripped.as_bytes().len() >= 5
        && stripped.as_bytes()[..5].eq_ignore_ascii_case(b"basic")
    {
        stripped[5..].trim()
    } else {
        stripped
    };
    let Ok(bytes) = decode_base64_flexible(stripped) else {
        return String::new();
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return String::new();
    };
    text.split(':').nth(1).unwrap_or("").to_string()
}

pub fn tianyi_plausible(raw: &str) -> bool {
    let cookie = tianyi_cookie(raw);
    if cookie.trim().is_empty() || has_control_chars(&cookie, false) {
        return false;
    }
    cookie_pairs(&cookie)
        .iter()
        .any(|(k, _)| k == "COOKIE_LOGIN_USER" || k == "LOGIN_USER")
}

/// Dart `TianyiWebLogin.decode`.
pub fn tianyi_decode(value: &str) -> Json {
    if value.len() > 131_072 || !value.trim_start().starts_with('{') {
        return Json::new();
    }
    serde_json::from_str::<Value>(value)
        .map(|v| as_json(&v))
        .unwrap_or_default()
}

/// Dart `TianyiWebLogin.cookie`.
pub fn tianyi_cookie(raw: &str) -> String {
    if raw.trim_start().starts_with('{') {
        tianyi_decode(raw).str("cookie")
    } else {
        raw.to_string()
    }
}

pub fn tianyi_browser_id(value: &str) -> String {
    let re = regex::Regex::new(r"^[A-Za-z0-9_-]{8,256}$").unwrap();
    if re.is_match(value) {
        value.to_string()
    } else {
        String::new()
    }
}

pub const TIANYI_MAX_COOKIE_CANDIDATES: usize = 3;

/// Dart `TianyiWebLogin.cookieCandidates`.
pub fn tianyi_cookie_candidates(raw: &str) -> Vec<String> {
    let decoded = tianyi_decode(raw);
    let Some(values) = decoded.get("cookieCandidates").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let re = regex::Regex::new(r"(?:^|;)\s*(?:COOKIE_LOGIN_USER|LOGIN_USER)=[^;\s]+").unwrap();
    let mut out: Vec<String> = Vec::new();
    for value in values.iter().take(TIANYI_MAX_COOKIE_CANDIDATES) {
        let Some(text) = value.as_str() else { continue };
        if text.len() > 16_384 || has_control_chars(text, false) || !re.is_match(text) {
            continue;
        }
        let trimmed = text.trim().to_string();
        if !out.contains(&trimmed) {
            out.push(trimmed);
        }
    }
    out
}

/// Dart `TianyiWebLogin.encode`.
pub fn tianyi_encode(cookie: &str, browser_id: &str, candidates: &[String]) -> String {
    let id = tianyi_browser_id(browser_id);
    let valid_candidates = tianyi_cookie_candidates(&json!({
        "cookieCandidates": candidates
    })
    .to_string());
    if id.is_empty() && valid_candidates.len() < 2 {
        return cookie.to_string();
    }
    let mut out = json!({ "cookie": cookie });
    if !id.is_empty() {
        out["browserId"] = json!(id);
    }
    if valid_candidates.len() > 1 {
        out["cookieCandidates"] = json!({ "cookieCandidates": valid_candidates });
    }
    out.to_string()
}

/// Dart `LoginCredentials.normalize` for Tianyi.
pub fn normalize_tianyi(raw: &str) -> AppResult<String> {
    let value = raw.trim();
    let decoded = tianyi_decode(value);
    let cookie = tianyi_cookie(value);
    let merged = merge_cookie_header(&[cookie]);
    let browser_id = tianyi_browser_id(&decoded.str("browserId"));
    let candidates = tianyi_cookie_candidates(value);
    let encoded = tianyi_encode(&merged, &browser_id, &candidates);
    require(tianyi_plausible(&encoded), "请粘贴天翼官网登录后的完整 Cookie，需包含 COOKIE_LOGIN_USER 或 LOGIN_USER")?;
    Ok(encoded)
}

pub fn valid_token(value: &str) -> bool {
    if value.len() < 16 || value.len() > 16_384 || value == "null" || value == "undefined" {
        return false;
    }
    regex::Regex::new(r"^[A-Za-z0-9._~+/=-]+$")
        .unwrap()
        .is_match(value)
}

/// Dart `WebTokens.decode`: unwrap a JSON string and up to two nested objects.
pub fn web_tokens_decode(raw: &str) -> Json {
    let mut value: Value = match serde_json::from_str(raw) {
        Ok(Value::String(inner)) if inner.trim_start().starts_with('{') => {
            serde_json::from_str(&inner).unwrap_or(Value::Null)
        }
        Ok(other) => other,
        Err(_) => return Json::new(),
    };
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
            .or_else(|| result.get("token"))
            .or_else(|| result.get("data"))
            .cloned();
        match nested {
            Some(Value::Object(map)) => result = map,
            _ => break,
        }
    }
    let _ = &mut value;
    result
}

pub fn epoch_milliseconds(value: &str) -> i64 {
    let raw = value.trim();
    if let Ok(number) = raw.parse::<i64>() {
        if number > 0 {
            return if number < 100_000_000_000 {
                number * 1000
            } else {
                number
            };
        }
    }
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|d| d.timestamp_millis())
        .unwrap_or(0)
}

pub fn jwt_expiry(token: &str) -> i64 {
    let Some(part) = token.split('.').nth(1) else {
        return 0;
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(part) else {
        return 0;
    };
    let Ok(json) = serde_json::from_slice::<Value>(&bytes) else {
        return 0;
    };
    let map = as_json(&json);
    map.integer("exp") * 1000
}

fn pick_string(data: &Json, keys: &[&str]) -> String {
    for key in keys {
        let Some(value) = data.get(*key) else { continue };
        let text = match value {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        let text = text.trim().to_string();
        if !text.is_empty() && !has_control_chars(&text, false) {
            return text;
        }
    }
    String::new()
}

/// Dart `WebTokens.fields` for the web-token platforms (Wopan / Guangya).
pub fn web_token_fields(platform: wenxi_core::CloudPlatform, raw: &str) -> HashMap<String, String> {
    let mut value = raw.trim().to_string();
    if value.starts_with('"') {
        if let Ok(Value::String(inner)) = serde_json::from_str::<Value>(&value) {
            value = inner.trim().to_string();
        }
    }
    let data = web_tokens_decode(&value);
    for key in ["access_token", "accessToken", "refresh_token", "refreshToken"] {
        if let Some(token) = data.get(key) {
            match token {
                Value::String(s) if !has_control_chars(s, false) => {}
                _ => return HashMap::new(),
            }
        }
    }
    let mut access = pick_string(&data, &["access_token", "accessToken"]);
    let mut refresh = pick_string(&data, &["refresh_token", "refreshToken"]);
    if data.is_empty() {
        let stripped = value
            .trim_start_matches(|c: char| c.is_whitespace())
            .to_string();
        let stripped = regex::Regex::new(r"(?i)^Bearer\s+")
            .unwrap()
            .replace(&stripped, "")
            .to_string();
        if platform == wenxi_core::CloudPlatform::Wopan
            || platform == wenxi_core::CloudPlatform::Aliyun
        {
            refresh = stripped;
        } else {
            access = stripped;
        }
    }
    if (!access.is_empty() && !valid_token(&access))
        || (!refresh.is_empty() && !valid_token(&refresh))
        || (access.is_empty() && refresh.is_empty())
    {
        return HashMap::new();
    }
    let expiry = pick_string(
        &data,
        &["expires_at", "expire_time", "expiresAt", "expireTime"],
    );
    let expires = epoch_milliseconds(&expiry);
    let mut out = HashMap::new();
    out.insert(
        "primary".to_string(),
        if platform == wenxi_core::CloudPlatform::Wopan
            || platform == wenxi_core::CloudPlatform::Aliyun
        {
            refresh.clone()
        } else {
            access.clone()
        },
    );
    out.insert("accessToken".to_string(), access);
    out.insert("refreshToken".to_string(), refresh);
    out.insert("authType".to_string(), "webToken".to_string());
    let user_id = pick_string(&data, &["user_id", "userId", "sub"]);
    if !user_id.is_empty() {
        out.insert("userId".to_string(), user_id);
    }
    let nickname = pick_string(&data, &["nick_name", "nickname", "name", "user_name"]);
    if !nickname.is_empty() {
        out.insert("nickname".to_string(), nickname);
    }
    if platform == wenxi_core::CloudPlatform::Guangya {
        let device_id = pick_string(&data, &["device_id", "deviceId"]);
        if !device_id.is_empty() {
            out.insert("deviceId".to_string(), device_id);
        }
        let device_sign = pick_string(&data, &["device_sign", "deviceSign"]);
        if valid_token(&device_sign) {
            out.insert("deviceSign".to_string(), device_sign);
        }
    }
    if expires > 0 {
        out.insert("expiresAt".to_string(), expires.to_string());
    }
    for (src, dst) in [
        ("default_drive_id", "defaultDriveId"),
        ("resource_drive_id", "resourceDriveId"),
        ("backup_drive_id", "backupDriveId"),
    ] {
        let v = pick_string(&data, &[src]);
        if !v.is_empty() {
            out.insert(dst.to_string(), v);
        }
    }
    out
}

/// Dart `TokenSessions.refreshedFields`.
pub fn refreshed_token_fields(
    platform: wenxi_core::CloudPlatform,
    access: &str,
    refresh: &str,
    data: &Json,
    now: i64,
) -> AppResult<HashMap<String, String>> {
    let new_access = {
        let a = data.str("access_token");
        if a.is_empty() {
            data.str("accessToken")
        } else {
            a
        }
    };
    let new_refresh = {
        let r = data.str("refresh_token");
        if !r.is_empty() {
            r
        } else {
            let r = data.str("refreshToken");
            if r.is_empty() {
                refresh.to_string()
            } else {
                r
            }
        }
    };
    require(valid_token(&new_access), "未返回有效登录凭据")?;
    require(
        new_refresh.is_empty() || valid_token(&new_refresh),
        "返回的续期凭据无效",
    )?;
    let mut expires = {
        let t = data.str("expire_time");
        if t.is_empty() {
            data.str("expires_at")
        } else {
            t
        }
    };
    expires = epoch_milliseconds(&expires).to_string();
    let mut expires_num: i64 = expires.parse().unwrap_or(0);
    let seconds = {
        let s = data.integer("expires_in");
        if s == 0 {
            data.integer("expiresIn")
        } else {
            s
        }
    };
    if expires_num == 0 && seconds > 0 {
        expires_num = now + seconds * 1000;
    }
    if expires_num == 0 {
        expires_num = jwt_expiry(&new_access);
    }
    let mut out = HashMap::new();
    out.insert(
        "primary".to_string(),
        if platform == wenxi_core::CloudPlatform::Wopan
            || platform == wenxi_core::CloudPlatform::Aliyun
        {
            new_refresh.clone()
        } else {
            new_access.clone()
        },
    );
    out.insert("accessToken".to_string(), new_access);
    out.insert("refreshToken".to_string(), new_refresh);
    out.insert("expiresAt".to_string(), expires_num.to_string());
    let user_id = {
        let a = data.str("user_id");
        if a.is_empty() {
            data.str("sub")
        } else {
            a
        }
    };
    if !user_id.is_empty() {
        out.insert("userId".to_string(), user_id);
    }
    let nickname = {
        let a = data.str("nick_name");
        if a.is_empty() {
            data.str("nickname")
        } else {
            a
        }
    };
    if !nickname.is_empty() {
        out.insert("nickname".to_string(), nickname);
    }
    for (src, dst) in [
        ("default_drive_id", "defaultDriveId"),
        ("resource_drive_id", "resourceDriveId"),
        ("backup_drive_id", "backupDriveId"),
    ] {
        let v = data.str(src);
        if !v.is_empty() {
            out.insert(dst.to_string(), v);
        }
    }
    let _ = access;
    Ok(out)
}

/// Dart `TokenSessions.expired`: missing/expired access token (60 s margin).
pub fn token_expired(access: &str, expires_at: &str, now: i64) -> bool {
    let expiry = expires_at
        .parse::<i64>()
        .ok()
        .unwrap_or_else(|| jwt_expiry(access));
    access.is_empty() || (expiry > 0 && expiry <= now + 60_000)
}

pub fn credential_with_fields(
    credential: &wenxi_core::Credential,
    fields: &HashMap<String, String>,
) -> wenxi_core::Credential {
    let mut merged = credential.fields.clone();
    for (k, v) in fields {
        merged.insert(k.clone(), v.clone());
    }
    wenxi_core::Credential {
        label: credential.label.clone(),
        fields: merged,
        updated_at: credential.updated_at,
    }
}

/// Dart `personalCloudDate`.
pub fn personal_cloud_date(value: &str) -> String {
    let raw = value.trim();
    let numeric = regex::Regex::new(r"^\d+(?:\.\d+)?$").unwrap();
    if !numeric.is_match(raw) {
        return value.to_string();
    }
    let Some(date) = cloud_file_date(raw) else {
        return value.to_string();
    };
    if raw.len() == 8 {
        return format_cloud_file_time(raw);
    }
    let formatted = date.format("%Y-%m-%d %H:%M:%S%.3f").to_string();
    formatted.replace(".000", "")
}

/// Dart `checkedCloudUrl`.
pub fn checked_cloud_url(value: &str, message: &str) -> AppResult<String> {
    let parsed = url::Url::parse(value).map_err(|_| AppError::new(message))?;
    let scheme = parsed.scheme();
    let valid = (scheme == "http" || scheme == "https")
        && parsed.host_str().map(|h| !h.is_empty()).unwrap_or(false)
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && !value
            .chars()
            .any(|c| (c as u32) <= 0x20 || (c as u32) == 0x7f);
    if !valid {
        return Err(AppError::new(message));
    }
    Ok(value.to_string())
}

pub fn cloud_filename(name: &str) -> AppResult<()> {
    let trimmed = name.trim();
    let valid = !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && !name
            .chars()
            .any(|c| matches!(c, '/' | '\\') || (c as u32) <= 0x1f);
    require(valid, "文件名不能包含路径分隔符或控制字符")?;
    Ok(())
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
    let re = regex::Regex::new(&format!("^[a-fA-F0-9]{{{length}}}$")).unwrap();
    if re.is_match(value) {
        (Some(algorithm), Some(value.to_lowercase()))
    } else {
        (None, None)
    }
}

pub fn first_nonempty(data: &Json, names: &[&str]) -> String {
    for name in names {
        let value = data.str(name);
        if !value.is_empty() {
            return value;
        }
    }
    String::new()
}

pub fn json_value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        Value::Number(n) => Some(n.to_string()),
        other => Some(other.to_string()),
    }
}

pub fn value_flag(value: Option<&Value>) -> Option<bool> {
    match value {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) => match s.as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        Some(Value::Number(n)) => match n.as_i64() {
            Some(1) => Some(true),
            Some(0) => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub fn bool_flag(value: &Value) -> bool {
    value_flag(Some(value)).unwrap_or(false)
}

pub fn upload_progress(
    callback: &Option<wenxi_core::uploads::UploadProgressCallback>,
    phase: wenxi_core::uploads::UploadPhase,
    sent: i64,
    total: i64,
) {
    if let Some(cb) = callback {
        cb(wenxi_core::uploads::UploadProgress::new(
            phase,
            sent.clamp(0, total.max(0)),
            total.max(0),
        ));
    }
}

/// Dart `UploadIO.xmlValue`.
pub fn xml_value(text: &str, tag: &str) -> String {
    let re = regex::Regex::new(&format!(r"<{tag}>([\s\S]*?)</{tag}>")).unwrap();
    let raw = re
        .captures(text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .unwrap_or("");
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

pub fn xml_error(body: &str) -> bool {
    regex::Regex::new(r"<(?:[\w-]+:)?Error(?:\s|>)")
        .unwrap()
        .is_match(body)
}

pub fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn complete_xml(etags: &[String]) -> String {
    let parts: Vec<String> = etags
        .iter()
        .enumerate()
        .map(|(i, etag)| {
            format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                i + 1,
                xml_escape(etag)
            )
        })
        .collect();
    format!(
        "<CompleteMultipartUpload>{}</CompleteMultipartUpload>",
        parts.join("")
    )
}

pub fn http_date_now() -> String {
    chrono::Utc::now()
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

/// `appError` helper for login-required failures.
pub fn login_required(message: impl Into<String>) -> AppError {
    AppError::login_required(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_pairs_keep_first_value() {
        let pairs = cookie_pairs("a=1; b=2; a=3; =x; c=");
        assert_eq!(pairs, vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string())
        ]);
    }

    #[test]
    fn c139_cookie_derives_authorization() {
        let cookie = "auth_token=abcdef123456; ORCHES-I-ACCOUNT-ENCRYPT=MTM4MDAxMzgwMDA%3D";
        let auth = c139_authorization_from_cookie(cookie);
        assert!(auth.starts_with("Basic "));
        assert_eq!(c139_account_id(&auth), "13800138000");
    }

    #[test]
    fn tianyi_encode_keeps_plain_cookie() {
        assert_eq!(tianyi_encode("LOGIN_USER=abc", "", &[]), "LOGIN_USER=abc");
    }

    #[test]
    fn tianyi_normalize_merges_cookie_pairs() {
        let out = normalize_tianyi(" Cookie: LOGIN_USER=abc; JSESSIONID=xyz ").unwrap();
        assert_eq!(out, "LOGIN_USER=abc; JSESSIONID=xyz");
    }

    #[test]
    fn web_token_fields_parse_wopan_json() {
        let raw = r#"{"access_token":"aaaaaaaaaaaaaaaaaaaa","refresh_token":"bbbbbbbbbbbbbbbbbbbb","expires_in":3600}"#;
        let fields = web_token_fields(wenxi_core::CloudPlatform::Wopan, raw);
        assert_eq!(fields.get("accessToken").unwrap(), "aaaaaaaaaaaaaaaaaaaa");
        assert_eq!(fields.get("refreshToken").unwrap(), "bbbbbbbbbbbbbbbbbbbb");
        assert_eq!(fields.get("primary").unwrap(), "bbbbbbbbbbbbbbbbbbbb");
    }
}
