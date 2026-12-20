//! Port of `lib/data/state_store.dart` (plain `asterlink-state-v2` snapshots
//! with SHA-256 checksum and atomic backup rotation).

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};

pub const STATE_FORMAT: &str = "asterlink-state-v2";

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Serialize state into the plain envelope used by `state-v2.json`.
pub fn encode_plain_state(data: &Json) -> Vec<u8> {
    let serialized = serde_json::to_string(&Value::Object(data.clone())).unwrap_or_default();
    let checksum = sha256_hex(serialized.as_bytes());
    format!(
        "{{\"format\":\"{STATE_FORMAT}\",\"sha256\":\"{checksum}\",\"data\":{serialized}}}"
    )
    .into_bytes()
}

/// Decode and verify a plain state snapshot.
pub fn decode_plain_state(bytes: &[u8]) -> AppResult<Json> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| AppError::new("本地数据格式错误"))?;
    let envelope = as_json(&value);
    require(
        envelope.str("format") == STATE_FORMAT
            && envelope.get("data").map(|v| v.is_object()).unwrap_or(false),
        "本地数据格式错误",
    )?;
    let data = envelope.obj("data");
    let serialized = serde_json::to_string(&Value::Object(data.clone())).unwrap_or_default();
    require(
        sha256_hex(serialized.as_bytes()) == envelope.str("sha256"),
        "本地数据文件已损坏",
    )?;
    require(
        data.integer_or("schema", 1) == 1,
        "本地数据来自更新版本，请更新应用",
    )?;
    Ok(data)
}

pub struct StateStore {
    file: Option<PathBuf>,
    data: RwLock<Json>,
    gate: Mutex<()>,
}

impl StateStore {
    /// Open `<directory>/state-v2.json`, falling back to `.tmp` / `.bak`.
    pub fn open(directory: impl AsRef<Path>) -> AppResult<Self> {
        let directory = directory.as_ref();
        std::fs::create_dir_all(directory).map_err(|e| AppError::new(e.to_string()))?;
        let file = directory.join("state-v2.json");
        let candidates = [
            file.clone(),
            directory.join("state-v2.json.tmp"),
            directory.join("state-v2.json.bak"),
        ];
        for candidate in candidates {
            let Ok(bytes) = std::fs::read(&candidate) else {
                continue;
            };
            match decode_plain_state(&bytes) {
                Ok(data) => {
                    if candidate != file {
                        let _ = std::fs::copy(&candidate, directory.join("state-v2.json.recovery"));
                        if file.exists() {
                            let _ = std::fs::rename(
                                &file,
                                directory.join(format!(
                                    "state-v2.json.corrupt-{}",
                                    chrono::Utc::now().timestamp_micros()
                                )),
                            );
                        }
                        let _ = std::fs::copy(&candidate, &file);
                    }
                    return Ok(Self {
                        file: Some(file),
                        data: RwLock::new(data),
                        gate: Mutex::new(()),
                    });
                }
                Err(error) if error.message == "本地数据来自更新版本，请更新应用" => {
                    return Err(error)
                }
                Err(_) => continue,
            }
        }
        Ok(Self {
            file: Some(file),
            data: RwLock::new(Json::new()),
            gate: Mutex::new(()),
        })
    }

    /// In-memory store (used by backups/tests).
    pub fn memory(data: Json) -> Self {
        Self {
            file: None,
            data: RwLock::new(data),
            gate: Mutex::new(()),
        }
    }

    pub fn file(&self) -> Option<&PathBuf> {
        self.file.as_ref()
    }

    pub fn data(&self) -> Json {
        self.data.read().unwrap().clone()
    }

    pub fn get(&self, key: &str) -> Option<Value> {
        self.data.read().unwrap().get(key).cloned()
    }

    pub fn obj(&self, key: &str) -> Json {
        self.data.read().unwrap().obj(key)
    }

    pub fn str_value(&self, key: &str) -> String {
        self.data.read().unwrap().str(key)
    }

    pub fn set_in_memory(&self, key: &str, value: Value) {
        self.data.write().unwrap().insert(key.to_string(), value);
    }

    /// Persist one key and write the snapshot atomically.
    pub async fn put(&self, key: &str, value: Value) -> AppResult<()> {
        let _guard = self.gate.lock().await;
        {
            let mut data = self.data.write().unwrap();
            data.insert(key.to_string(), value);
        }
        self.save_locked().await
    }

    /// Replace the whole snapshot and write it.
    pub async fn replace(&self, data: Json) -> AppResult<()> {
        let _guard = self.gate.lock().await;
        *self.data.write().unwrap() = data;
        self.save_locked().await
    }

    pub async fn save(&self) -> AppResult<()> {
        let _guard = self.gate.lock().await;
        self.save_locked().await
    }

    async fn save_locked(&self) -> AppResult<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        let data = self.data();
        let bytes = encode_plain_state(&data);
        let tmp = file.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .map_err(|e| AppError::new(format!("无法保存本地数据：{e}")))?;
        if file.exists() {
            let bak = file.with_extension("json.bak");
            let _ = tokio::fs::copy(file, &bak).await;
        }
        tokio::fs::rename(&tmp, file)
            .await
            .map_err(|e| AppError::new(format!("无法保存本地数据：{e}")))?;
        Ok(())
    }
}

/// Default state keys used by the Flutter app (`state_key.dart`).
pub fn default_state() -> Json {
    as_json(&json!({
        "schema": 1,
        "settings": {},
        "credentials": {},
        "secrets": {},
        "cloudFavorites": [],
        "cloudFavoriteFolders": [],
        "downloadTasks": [],
        "uploadTasks": [],
        "lanInbox": [],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_state_round_trips_and_verifies() {
        let mut data = Json::new();
        data.insert("schema".into(), json!(1));
        data.insert("hello".into(), json!("世界"));
        let bytes = encode_plain_state(&data);
        let back = decode_plain_state(&bytes).unwrap();
        assert_eq!(back.str("hello"), "世界");
        let text = String::from_utf8(bytes).unwrap();
        let tampered = text.replace("世界", "世界!");
        assert!(decode_plain_state(tampered.as_bytes()).is_err());
    }

    #[tokio::test]
    async fn store_persists_and_reloads() {
        let dir = std::env::temp_dir().join(format!("wenxi-state-{}", uuid::Uuid::new_v4()));
        let store = StateStore::open(&dir).unwrap();
        store.put("schema", json!(1)).await.unwrap();
        store.put("settings", json!({"theme": "Dark"})).await.unwrap();
        let reopened = StateStore::open(&dir).unwrap();
        assert_eq!(reopened.obj("settings").str("theme"), "Dark");
        let _ = std::fs::remove_dir_all(dir);
    }
}
