//! Port of `lib/data/parser_rules/codecs.dart`: request body codecs
//! (`checkrand`, `kdown_csrf`, `kdown_download`) and response decoders
//! (`json`, `text`, `kdown`).

use std::collections::HashMap;
use std::sync::OnceLock;

use base64::Engine;
use regex::Regex;
use serde_json::{Map, Value};

use wenxi_core::json::{Json, JsonExt};

use super::crypto;
use super::error::{ParserRuleError, RuleResult};
use super::expression::WorkflowExpression;

pub fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn timestamp_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]{10,13}$").unwrap())
}

fn base64_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/]*={0,2}$").unwrap())
}

fn json_encode(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// Dart `.toString()` for form/query values.
pub fn form_value_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(form_value_text).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(key, value)| format!("{key}: {}", form_value_text(value)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Dart `form(Map<String, Object?> values)`: list values expand into repeated
/// keys, keys and values use `Uri.encodeQueryComponent`.
pub fn form_json(values: &Json) -> String {
    let mut pairs = Vec::new();
    for (key, value) in values {
        let encoded_key = WorkflowExpression::encode_query_component(key);
        match value {
            Value::Array(items) => {
                for item in items {
                    pairs.push(format!(
                        "{encoded_key}={}",
                        WorkflowExpression::encode_query_component(&form_value_text(item))
                    ));
                }
            }
            other => pairs.push(format!(
                "{encoded_key}={}",
                WorkflowExpression::encode_query_component(&form_value_text(other))
            )),
        }
    }
    pairs.join("&")
}

/// Dart `query(base, values)`.
pub fn query_json(base: &str, values: &Json) -> String {
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}{}", form_json(values))
}

pub struct ParserRuleCodecs;

impl ParserRuleCodecs {
    pub fn request_content_type(codec: &str, headers: &HashMap<String, String>) -> String {
        let mut value = if codec == "form" {
            "application/x-www-form-urlencoded".to_string()
        } else {
            "application/json;charset=utf-8".to_string()
        };
        for (key, header_value) in headers {
            if key.eq_ignore_ascii_case("content-type") {
                value = header_value.clone();
            }
        }
        value
    }

    /// Dart `ParserRuleCodecs.encode(codec, body, options, device)`.
    pub fn encode(
        codec: &str,
        body: Option<Json>,
        options: &Json,
        device: &str,
    ) -> RuleResult<(Option<Json>, HashMap<String, String>)> {
        Self::encode_at(codec, body, options, device, now_millis())
    }

    pub fn encode_at(
        codec: &str,
        body: Option<Json>,
        options: &Json,
        device: &str,
        now: i64,
    ) -> RuleResult<(Option<Json>, HashMap<String, String>)> {
        if codec == "json" || codec == "form" {
            return Ok((body, HashMap::new()));
        }
        let Some(body) = body else {
            return Err(ParserRuleError::new("RULE_BODY", "解析请求体缺失"));
        };
        if codec == "checkrand" {
            let mut clean = body;
            clean.remove("rand1");
            clean.remove("rand2");
            clean.remove("rand3");
            let rand = crypto::random_hex(16);
            let rand1 = hex::encode(crypto::sha1(
                json_encode(&Value::Object(clean.clone())).as_bytes(),
            ));
            let rand3 = hex::encode(crypto::sha1(rand.as_bytes()));
            let mut out = clean;
            out.insert("rand1".into(), Value::String(rand1));
            out.insert("rand2".into(), Value::String(rand.clone()));
            out.insert("rand3".into(), Value::String(rand3));
            return Ok((Some(out), HashMap::new()));
        }
        let nonce = crypto::random_hex(6);
        if codec == "kdown_csrf" {
            let password = options.str_or("password", "csrf");
            let text = format!(
                "{now}#{password}#{}#{nonce}",
                json_encode(&Value::Object(body.clone()))
            );
            let mut hash: i64 = 0;
            for byte in text.as_bytes() {
                hash = (hash * 31 + *byte as i64) & 0xffff_ffff;
            }
            if hash >= 0x8000_0000 {
                hash -= 0x1_0000_0000;
            }
            let mut payload = Json::new();
            payload.insert("data".into(), Value::Object(body));
            payload.insert("password".into(), Value::String(password));
            payload.insert("timestamp".into(), Value::Number(now.into()));
            payload.insert("nonce".into(), Value::String(nonce));
            let mut extra = HashMap::new();
            extra.insert("X-Sign".to_string(), format!("{:x}", hash.abs()));
            return Ok((Some(payload), extra));
        }
        if codec != "kdown_download" {
            return Err(ParserRuleError::new(
                "RULE_ALGORITHM",
                "解析规则需要新版算法",
            ));
        }
        let password = body.str("password");
        let csrf = options.str("csrf");
        if password.is_empty() || csrf.is_empty() {
            return Err(ParserRuleError::new(
                "interaction_required",
                "解析密码或会话校验缺失",
            ));
        }
        let seed = options.str_or("fingerprintSeed", "KDown_2024_Seed");
        let fp = hex::encode(crypto::sha256(format!("{seed}|{device}").as_bytes()));
        let plain = json_encode(&Value::Object(body.clone())).into_bytes();
        let key = password.as_bytes();
        let encrypted_bytes: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ key[index % key.len()])
            .collect();
        let encrypted =
            base64::engine::general_purpose::STANDARD.encode(&encrypted_bytes);
        let signature = hex::encode(crypto::md5(
            format!("{now}#{password}#{encrypted}#{nonce}#{fp}#{csrf}").as_bytes(),
        ));
        let mut request = Json::new();
        request.insert("encrypted".into(), Value::String(encrypted.clone()));
        request.insert("password".into(), Value::String(password.clone()));
        request.insert("timestamp".into(), Value::Number(now.into()));
        request.insert("fingerprint".into(), Value::String(fp.clone()));
        request.insert("csrf_token".into(), Value::String(csrf.clone()));
        request.insert("nonce".into(), Value::String(nonce.clone()));
        request.insert("signature".into(), Value::String(signature));

        let second = now / 1000;
        let mut extra_fields = Map::new();
        for field in ["uk", "shareid", "surl", "size"] {
            if let Some(value) = body.get(field) {
                extra_fields.insert(field.to_string(), value.clone());
            }
        }
        let mut base = Json::new();
        base.insert("ts".into(), Value::Number(second.into()));
        base.insert("fp".into(), Value::String(fp.clone()));
        base.insert("dev".into(), Value::String(device.to_string()));

        let mut session = base.clone();
        session.insert(
            "sk".into(),
            body.get("sekey").cloned().unwrap_or(Value::String(String::new())),
        );
        session.insert("ex".into(), Value::Object(extra_fields.clone()));
        let session_text = json_encode(&Value::Object(session));

        let mut cc = base.clone();
        cc.insert("cc".into(), Value::String(device.to_string()));
        cc.insert("ex".into(), Value::Object(extra_fields));
        let cc_bytes = json_encode(&Value::Object(cc)).into_bytes();

        let mut cipher: Option<Vec<u8>> = None;
        let blob = options.str("publicKeyBlob");
        if !blob.is_empty() && blob.chars().count() < 16384 {
            let attempt = (|| -> Option<Vec<u8>> {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(blob.trim().as_bytes())
                    .ok()?;
                let key_bytes = options.str_or(
                    "rsaBlobKey",
                    "a12b2c3d4e5f678901234567890abcdef",
                );
                let pem_bytes = crypto::rc4(&decoded, key_bytes.as_bytes())?;
                let pem = String::from_utf8(pem_bytes).ok()?;
                if !pem.trim().starts_with("-----BEGIN PUBLIC KEY-----") {
                    return None;
                }
                let public_key = crypto::parse_rsa_public_key_pem(&pem)?;
                crypto::rsa_oaep_sha1_encrypt(&public_key, &cc_bytes)
            })();
            cipher = attempt;
        }
        let cipher = cipher.unwrap_or_else(|| {
            let cc_key = options.str_or("ccKey", "KDOWN_PUBLIC_CC_KEY_2024");
            crypto::rc4(&cc_bytes, cc_key.as_bytes()).unwrap_or_else(|| cc_bytes.clone())
        });

        let envelope = |value: &[u8]| -> String {
            format!(
                "{}|TIMESTAMP|{}|NONCE|{}",
                base64::engine::general_purpose::STANDARD.encode(value),
                second,
                crypto::random_hex(4)
            )
        };
        let session_key = options.str_or("sessionKey", "KDOWN_PUBLIC_SESSION_KEY_2024");
        let session_cipher =
            crypto::rc4(session_text.as_bytes(), session_key.as_bytes())
                .unwrap_or_else(|| session_text.as_bytes().to_vec());
        let mut headers = HashMap::new();
        headers.insert(
            "X-Sign".to_string(),
            hex::encode(crypto::md5(
                format!("{now}#{password}#{encrypted}#{nonce}").as_bytes(),
            )),
        );
        headers.insert("X-Session-Pub".to_string(), envelope(&session_cipher));
        headers.insert("X-CC-Pub".to_string(), envelope(&cipher));
        Ok((Some(request), headers))
    }

    /// Dart `ParserRuleCodecs.decode(codec, text)`.
    pub fn decode(codec: &str, text: &str) -> RuleResult<Value> {
        if codec == "text" {
            return Ok(Value::String(text.to_string()));
        }
        if codec == "json" {
            return serde_json::from_str::<Value>(text)
                .map_err(|error| ParserRuleError::format(error.to_string()));
        }
        if codec != "kdown" {
            return Err(ParserRuleError::new(
                "RULE_ALGORITHM",
                "响应算法不受支持",
            ));
        }
        let mut plain = text.trim().to_string();
        if plain.contains("|TIMESTAMP|") {
            let parts: Vec<&str> = plain.split("|TIMESTAMP|").collect();
            if parts.len() != 2
                || !timestamp_regex().is_match(parts[1])
                || parts[0].chars().count() < 60
                || plain.chars().count() > 1_048_576
            {
                return Err(ParserRuleError::new("RULE_RESPONSE", "解析响应格式异常"));
            }
            let encoded = parts[0];
            let timestamp = parts[1];
            let length = encoded.len().saturating_sub(16);
            let first = length / 4;
            let second = ((length + 8) * 3) / 4;
            if first + 8 > encoded.len() || second + 8 > encoded.len() || first > second {
                return Err(ParserRuleError::new("RULE_RESPONSE", "解析响应格式异常"));
            }
            let hints = format!(
                "{}{}",
                &encoded[first..first + 8],
                &encoded[second..second + 8]
            );
            let b64 = format!(
                "{}{}{}",
                &encoded[..first],
                &encoded[first + 8..second],
                &encoded[second + 8..]
            );
            if !base64_regex().is_match(&b64) {
                return Err(ParserRuleError::new("RULE_RESPONSE", "解析响应编码异常"));
            }
            let data = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|error| ParserRuleError::format(error.to_string()))?;
            if data.len() < 32 || data.len() % 16 != 0 {
                return Err(ParserRuleError::new("RULE_RESPONSE", "解析响应长度异常"));
            }
            let password = format!("{hints}KDown_{timestamp}_V3");
            let key = crypto::pbkdf2_hmac_sha256(
                password.as_bytes(),
                hints.as_bytes(),
                10000,
                32,
            );
            let decrypted = crypto::aes_cbc_decrypt(&data[16..], &key, &data[..16])
                .ok_or_else(|| ParserRuleError::new("RULE_RESPONSE", "解析响应校验失败"))?;
            plain = String::from_utf8(decrypted)
                .map_err(|error| ParserRuleError::format(error.to_string()))?;
        }
        let mut decoded = Value::String(plain);
        for _ in 0..2 {
            if let Value::String(source) = &decoded {
                decoded = serde_json::from_str::<Value>(source)
                    .map_err(|error| ParserRuleError::format(error.to_string()))?;
            } else {
                break;
            }
        }
        match decoded {
            Value::Object(map) => Ok(Value::Object(map)),
            _ => Err(ParserRuleError::new("RULE_RESPONSE", "解析响应不是有效对象")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn checkrand_hashes_and_drops_stale_fields() {
        let body = wenxi_core::json::as_json(&json!({
            "parse_password": " 长度不限-中文! ",
            "rand1": "old",
            "rand2": "old",
            "rand3": "old"
        }));
        let (payload, headers) = ParserRuleCodecs::encode("checkrand", Some(body), &Json::new(), "dev").unwrap();
        assert!(headers.is_empty());
        let mut payload = payload.unwrap();
        let rand1 = payload.remove("rand1").unwrap().as_str().unwrap().to_string();
        let rand2 = payload.remove("rand2").unwrap().as_str().unwrap().to_string();
        let rand3 = payload.remove("rand3").unwrap().as_str().unwrap().to_string();
        assert_eq!(rand2.len(), 32);
        assert_eq!(rand3, hex::encode(crypto::sha1(rand2.as_bytes())));
        let clean = Value::Object(payload);
        assert_eq!(
            rand1,
            hex::encode(crypto::sha1(serde_json::to_string(&clean).unwrap().as_bytes()))
        );
    }

    #[test]
    fn kdown_csrf_signs_payload() {
        let body = wenxi_core::json::as_json(&json!({"parse_password": "p", "x": 1}));
        let options = wenxi_core::json::as_json(&json!({"password": "csrf"}));
        let (payload, headers) =
            ParserRuleCodecs::encode_at("kdown_csrf", Some(body), &options, "dev", 1_700_000_000_000)
                .unwrap();
        let payload = payload.unwrap();
        assert_eq!(payload.get("password").and_then(|v| v.as_str()), Some("csrf"));
        assert_eq!(payload.get("timestamp").and_then(|v| v.as_i64()), Some(1_700_000_000_000));
        let nonce = payload.get("nonce").and_then(|v| v.as_str()).unwrap().to_string();
        let text = format!(
            "{}#csrf#{}#{nonce}",
            1_700_000_000_000i64,
            serde_json::to_string(&json!({"parse_password": "p", "x": 1})).unwrap()
        );
        let mut hash: i64 = 0;
        for byte in text.as_bytes() {
            hash = (hash * 31 + *byte as i64) & 0xffff_ffff;
        }
        if hash >= 0x8000_0000 {
            hash -= 0x1_0000_0000;
        }
        let expected = format!("{:x}", hash.abs());
        assert_eq!(headers.get("X-Sign"), Some(&expected));
    }

    #[test]
    fn kdown_download_encrypts_and_signs() {
        let body = wenxi_core::json::as_json(&json!({
            "password": "pass",
            "uk": 1,
            "sekey": "sk",
            "data": "payload"
        }));
        let options = wenxi_core::json::as_json(&json!({"csrf": "token"}));
        let (payload, headers) =
            ParserRuleCodecs::encode_at("kdown_download", Some(body), &options, "device", 1_700_000_000_000)
                .unwrap();
        let payload = payload.unwrap();
        assert_eq!(payload.str("password"), "pass");
        assert_eq!(payload.str("csrf_token"), "token");
        assert!(!payload.str("encrypted").is_empty());
        assert_eq!(headers.get("X-Sign").map(|s| s.len()), Some(32));
        assert!(headers.get("X-Session-Pub").unwrap().contains("|TIMESTAMP|1700000000|NONCE|"));
        assert!(headers.get("X-CC-Pub").unwrap().contains("|TIMESTAMP|1700000000|NONCE|"));

        let missing = ParserRuleCodecs::encode_at(
            "kdown_download",
            Some(wenxi_core::json::as_json(&json!({"password": ""}))),
            &options,
            "device",
            0,
        );
        assert_eq!(missing.unwrap_err().code, "interaction_required");
    }

    fn make_kdown_envelope(plain: &str, timestamp: &str, hints: &str) -> String {
        // Build the obfuscated payload the same way the server does.
        let password = format!("{hints}KDown_{timestamp}_V3");
        let key = crypto::pbkdf2_hmac_sha256(password.as_bytes(), hints.as_bytes(), 10000, 32);
        let iv = [0u8; 16];
        let mut data = iv.to_vec();
        data.extend(crypto::aes_cbc_encrypt(plain.as_bytes(), &key, &iv).unwrap());
        let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
        // encode = first | hints[0..8] | middle | hints[8..16] | tail
        let length = b64.len();
        let first = length / 4;
        let second = ((length + 8) * 3) / 4;
        let body_first = &b64[..first];
        let body_second = &b64[first..second - 8];
        let body_third = &b64[second - 8..];
        let encoded = format!(
            "{}{}{}{}{}",
            body_first,
            &hints[..8],
            body_second,
            &hints[8..],
            body_third
        );
        format!("{encoded}|TIMESTAMP|{timestamp}")
    }

    #[test]
    fn kdown_decode_roundtrips_and_rejects_bad_padding() {
        let plain = serde_json::to_string(&json!({"code": 0, "data": {"x": 1}})).unwrap();
        let envelope = make_kdown_envelope(&plain, "1700000000", "abcdefghijklmnop");
        let decoded = ParserRuleCodecs::decode("kdown", &envelope).unwrap();
        assert_eq!(decoded, json!({"code": 0, "data": {"x": 1}}));

        let mut broken = envelope.into_bytes();
        broken[0] = if broken[0] == b'A' { b'B' } else { b'A' };
        let broken = String::from_utf8(broken).unwrap();
        assert!(ParserRuleCodecs::decode("kdown", &broken).is_err());
    }

    #[test]
    fn json_and_text_codecs_and_form_encoding() {
        assert_eq!(ParserRuleCodecs::decode("text", " hi ").unwrap(), json!(" hi "));
        assert_eq!(ParserRuleCodecs::decode("json", "{\"a\":1}").unwrap(), json!({"a": 1}));
        assert_eq!(
            ParserRuleCodecs::decode("json", "not json").unwrap_err().code,
            "RULE_FORMAT"
        );
        assert_eq!(
            ParserRuleCodecs::decode("other", "").unwrap_err().code,
            "RULE_ALGORITHM"
        );
        let values = wenxi_core::json::as_json(&json!({
            "a": "x y",
            "b": [1, "2"],
            "c": true,
            "d": null
        }));
        assert_eq!(form_json(&values), "a=x+y&b=1&b=2&c=true&d=");
        assert_eq!(query_json("https://example.com/a?q=1", &values), "https://example.com/a?q=1&a=x+y&b=1&b=2&c=true&d=");
    }
}
