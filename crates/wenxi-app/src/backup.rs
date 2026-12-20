//! Port of `lib/data/backup.dart` (plain backup v2 + legacy encrypted v1).

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use pbkdf2::pbkdf2_hmac;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};

pub const BACKUP_V2: &str = "asterlink-backup-v2";
pub const BACKUP_V1: &str = "asterlink-backup-v1";

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn b64_decode(value: &str) -> AppResult<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| AppError::new("备份文件已损坏"))
}

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Encode a plain `asterlink-backup-v2` payload.
pub fn encode_plain_backup(payload: &Json) -> Vec<u8> {
    let serialized = serde_json::to_string(&Value::Object(payload.clone())).unwrap_or_default();
    let checksum = sha256_hex(serialized.as_bytes());
    let envelope = format!(
        "{{\n  \"format\": \"{BACKUP_V2}\",\n  \"sha256\": \"{checksum}\",\n  \"data\": {serialized}\n}}"
    );
    envelope.into_bytes()
}

pub fn is_plain_backup(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .map(|v| as_json(&v).str("format") == BACKUP_V2)
        .unwrap_or(false)
}

fn derive_key(password: &str, salt: &[u8], rounds: u32) -> AppResult<[u8; 32]> {
    require(
        (100_000..=2_000_000).contains(&rounds)
            && (16..=64).contains(&salt.len()),
        "备份密钥参数无效",
    )?;
    let mut key = [0u8; 32];
    pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(), salt, rounds, &mut key);
    Ok(key)
}

/// Encrypt a payload as legacy `asterlink-backup-v1` (AES-256-GCM).
pub fn encrypt_backup(payload: &Json, password: &str) -> AppResult<Vec<u8>> {
    use rand::RngCore;
    let mut rng = rand::thread_rng();
    let mut salt = [0u8; 16];
    rng.fill_bytes(&mut salt);
    let key = derive_key(password, &salt, 210_000)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| AppError::new("备份密钥参数无效"))?;
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plain = serde_json::to_vec(&Value::Object(payload.clone())).unwrap_or_default();
    let ciphertext = cipher
        .encrypt(nonce, plain.as_ref())
        .map_err(|_| AppError::new("备份加密失败"))?;
    let envelope = json!({
        "format": BACKUP_V1,
        "kdf": "PBKDF2WithHmacSHA1",
        "iterations": 210000,
        "salt": b64_encode(&salt),
        "iv": b64_encode(&nonce_bytes),
        "data": b64_encode(&ciphertext),
    });
    Ok(serde_json::to_vec_pretty(&envelope).unwrap_or_default())
}

/// Decode a backup (plain v2 or encrypted v1) into its payload.
pub fn decrypt_backup(bytes: &[u8], password: &str) -> AppResult<Json> {
    require(bytes.len() <= 16 * 1024 * 1024, "备份文件过大")?;
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| AppError::new("不是有效的文析助手备份文件"))?;
    let envelope = as_json(&value);
    if envelope.str("format") == BACKUP_V2 {
        require(
            envelope.get("data").map(|v| v.is_object()).unwrap_or(false),
            "备份文件已损坏",
        )?;
        let payload = envelope.obj("data");
        let serialized =
            serde_json::to_string(&Value::Object(payload.clone())).unwrap_or_default();
        require(
            envelope.str("sha256") == sha256_hex(serialized.as_bytes()),
            "备份文件已损坏",
        )?;
        check_payload(&payload)?;
        return Ok(payload);
    }
    require(password.len() >= 6, "备份密码至少需要 6 位")?;
    let format = envelope.str("format");
    require(
        format == BACKUP_V1 || format == "wenxi-backup-v1",
        "不是有效的文析助手备份文件",
    )?;
    require(
        envelope.str_or("kdf", "PBKDF2WithHmacSHA1") == "PBKDF2WithHmacSHA1",
        "不支持此备份的加密方式",
    )?;
    let salt = b64_decode(&envelope.str("salt"))?;
    let iv = b64_decode(&envelope.str("iv"))?;
    let encrypted = b64_decode(&envelope.str("data"))?;
    require(iv.len() == 12 && encrypted.len() >= 16, "备份文件已损坏")?;
    let rounds = envelope.integer_or("iterations", 210_000) as u32;
    let key = derive_key(password, &salt, rounds)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| AppError::new("备份密钥参数无效"))?;
    let nonce = Nonce::from_slice(&iv);
    let plain = cipher
        .decrypt(nonce, encrypted.as_ref())
        .map_err(|_| AppError::new("备份密码错误或文件已损坏"))?;
    let payload_value: Value = serde_json::from_slice(&plain)
        .map_err(|_| AppError::new("备份密码错误或文件已损坏"))?;
    let payload = as_json(&payload_value);
    check_payload(&payload)?;
    Ok(payload)
}

fn check_payload(payload: &Json) -> AppResult<()> {
    require(
        matches!(
            payload.str("package").as_str(),
            "com.asterlink.app" | "com.wenxi.app"
        ),
        "备份文件不属于当前应用",
    )?;
    require(
        payload.integer_or("schema", 1) == 1,
        "此备份版本暂不支持",
    )?;
    Ok(())
}

/// Create a backup payload from a state snapshot (Dart `BackupRepository.create`
/// payload shape, without background image bytes).
pub fn build_backup_payload(state: &Json, now_ms: i64) -> Json {
    let settings = {
        let mut s = state.obj("settings");
        s.remove("destination");
        if let Some(background) = s.get_mut("background").and_then(|v| v.as_object_mut()) {
            background.insert("day".into(), Value::Null);
            background.insert("night".into(), Value::Null);
        }
        s
    };
    let credentials = state.obj("credentials");
    let secrets = state.obj("secrets");
    let credentials_list: Vec<Value> = credentials
        .iter()
        .map(|(platform, credential)| {
            json!({"platform": platform, "credential": credential})
        })
        .collect();
    let secret_keys = [
        "pan123.login_uuid",
        "pan123.access_token",
        "xunlei.device_id",
        "xunlei.peer_id",
        "xunlei.device_sign",
    ];
    let mut secret_map = Json::new();
    for key in secret_keys {
        if let Some(value) = secrets.get(key) {
            secret_map.insert(key.to_string(), value.clone());
        }
    }
    let mut payload = Json::new();
    payload.insert("schema".into(), json!(1));
    payload.insert("package".into(), json!("com.asterlink.app"));
    payload.insert("createdAt".into(), json!(now_ms));
    payload.insert("settings".into(), Value::Object(settings));
    payload.insert("credentials".into(), Value::Array(credentials_list));
    payload.insert("secrets".into(), Value::Object(secret_map));
    payload.insert(
        "cloudFavorites".into(),
        state
            .get("cloudFavorites")
            .cloned()
            .unwrap_or(Value::Array(Vec::new())),
    );
    payload.insert(
        "cloudFavoriteFolders".into(),
        state
            .get("cloudFavoriteFolders")
            .cloned()
            .unwrap_or(Value::Array(Vec::new())),
    );
    payload.insert(
        "cloudFavoriteSort".into(),
        json!(state.str_or("cloudFavoriteSort", "manual")),
    );
    payload
}

/// Apply a backup payload onto the given state snapshot (restoring settings,
/// credentials, secrets and favorites).
pub fn apply_backup(state: &mut Json, payload: &Json) {
    if let Some(settings) = payload.get("settings").and_then(|v| v.as_object()) {
        state.insert("settings".into(), Value::Object(settings.clone()));
    }
    let mut credentials = Json::new();
    if let Some(list) = payload.get("credentials").and_then(|v| v.as_array()) {
        for item in list {
            let item = as_json(item);
            let platform = item.str("platform");
            if !platform.is_empty() {
                if let Some(cred) = item.get("credential") {
                    credentials.insert(platform, cred.clone());
                }
            }
        }
    }
    state.insert("credentials".into(), Value::Object(credentials));
    if let Some(secrets) = payload.get("secrets").and_then(|v| v.as_object()) {
        state.insert("secrets".into(), Value::Object(secrets.clone()));
    }
    if let Some(favorites) = payload.get("cloudFavorites") {
        state.insert("cloudFavorites".into(), favorites.clone());
    }
    if let Some(folders) = payload.get("cloudFavoriteFolders") {
        state.insert("cloudFavoriteFolders".into(), folders.clone());
    }
    if payload.has("cloudFavoriteSort") {
        state.insert(
            "cloudFavoriteSort".into(),
            json!(payload.str_or("cloudFavoriteSort", "manual")),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload() -> Json {
        let mut payload = Json::new();
        payload.insert("schema".into(), json!(1));
        payload.insert("package".into(), json!("com.asterlink.app"));
        payload.insert("createdAt".into(), json!(123));
        payload.insert("settings".into(), json!({"theme": "Dark"}));
        payload
    }

    #[test]
    fn plain_backup_round_trips() {
        let payload = sample_payload();
        let bytes = encode_plain_backup(&payload);
        assert!(is_plain_backup(&bytes));
        let back = decrypt_backup(&bytes, "").unwrap();
        assert_eq!(back.obj("settings").str("theme"), "Dark");
    }

    #[test]
    fn encrypted_backup_round_trips() {
        let payload = sample_payload();
        let bytes = encrypt_backup(&payload, "secret123").unwrap();
        assert!(!is_plain_backup(&bytes));
        let back = decrypt_backup(&bytes, "secret123").unwrap();
        assert_eq!(back.str("package"), "com.asterlink.app");
        assert!(decrypt_backup(&bytes, "wrongpass").is_err());
    }

    #[test]
    fn payload_omits_background_images_and_destination() {
        let state = as_json(&json!({
            "settings": {
                "destination": "/tmp/x",
                "background": {"day": {"id": "a"}, "brightness": 0.9}
            }
        }));
        let payload = build_backup_payload(&state, 1);
        let settings = payload.obj("settings");
        assert!(!settings.has("destination"));
        assert!(settings.obj("background").get("day").map(|v| v.is_null()).unwrap_or(true));
    }
}
