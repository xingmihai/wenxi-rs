//! Port of the core of `lib/data/startup_recovery.dart`: restore a backup into
//! a new plain-state snapshot while archiving the old data first, or
//! reinitialize the store, with rollback when the replacement write fails.
//!
//! `lib/core/crypto_box.dart` / `LocalStateKey` (encrypted state keys and
//! secure storage) have no Rust counterpart yet; the Rust `StateStore` keeps
//! plain `state-v2.json` snapshots, so key unlocking is not part of this port.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde_json::{json, Value};
use tokio::sync::Mutex;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json};

use crate::backup::{apply_backup, decrypt_backup};
use crate::state_store::{decode_plain_state, encode_plain_state, StateStore};

/// Files that belong to a previous snapshot/key generation and are archived
/// before the replacement state is published (Dart `_snapshots`).
pub const RECOVERY_SNAPSHOTS: [&str; 11] = [
    "state-v2.json",
    "state-v2.json.bak",
    "state-v2.json.tmp",
    "state-v1.enc",
    "state-v1.enc.bak",
    "state-v1.enc.tmp",
    "state-key-location.json",
    "state-key-location.json.tmp",
    "state-key-location.json.bak",
    "state-key-recovery.json",
    "state-key-recovery.json.tmp",
];

fn gate() -> &'static Mutex<()> {
    static GATE: OnceLock<Mutex<()>> = OnceLock::new();
    GATE.get_or_init(|| Mutex::new(()))
}

fn write_flush(path: &Path, bytes: &[u8]) -> AppResult<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn random_generation() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupRecoveryResult {
    pub archive: PathBuf,
    pub accounts: i64,
}

impl StartupRecoveryResult {
    pub fn new(archive: PathBuf, accounts: i64) -> Self {
        Self { archive, accounts }
    }
}

/// Recovery never opens a cloud connection or starts the download engine.
pub struct StartupRecovery {
    directory: PathBuf,
}

impl StartupRecovery {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    fn require_unreadable(&self) -> AppResult<()> {
        // Plain-state port of Dart `_requireUnreadable`: a snapshot that still
        // decodes means normal startup should be attempted instead.
        for name in ["state-v2.json", "state-v2.json.tmp", "state-v2.json.bak"] {
            let path = self.directory.join(name);
            if let Ok(bytes) = std::fs::read(&path) {
                if decode_plain_state(&bytes).is_ok() {
                    return Err(AppError::new(
                        "本地数据已经可以读取，请点击重试进入应用",
                    ));
                }
            }
        }
        // Dart `StateStore.open` succeeds with an empty store when no snapshot
        // and no legacy/sidecar marker exists; recovery must refuse then too.
        let exists = |names: &[&str]| {
            names
                .iter()
                .any(|name| self.directory.join(name).exists())
        };
        let plain_exists = exists(&[
            "state-v2.json",
            "state-v2.json.tmp",
            "state-v2.json.bak",
        ]);
        let legacy_exists = exists(&RECOVERY_SNAPSHOTS[3..]);
        if !plain_exists && !legacy_exists {
            return Err(AppError::new(
                "本地数据已经可以读取，请点击重试进入应用",
            ));
        }
        Ok(())
    }

    pub async fn restore(
        &self,
        bytes: &[u8],
        password: &str,
    ) -> AppResult<StartupRecoveryResult> {
        // Reject invalid packages before touching the data directory.
        let payload = decrypt_backup(bytes, password)?;
        let mut prepared = as_json(&json!({"legacyImported": true}));
        apply_backup(&mut prepared, &payload);
        prepared.remove("backupUndo");
        let _guard = gate().lock().await;
        self.require_unreadable()?;
        self.commit_inner(&prepared, 0)
    }

    pub async fn reinitialize(&self) -> AppResult<StartupRecoveryResult> {
        let _guard = gate().lock().await;
        self.require_unreadable()?;
        let data = as_json(&json!({"schema": 1, "legacyImported": true}));
        self.commit_inner(&data, 0)
    }

    /// Replace the data directory with an explicit state snapshot.
    pub async fn replace(
        &self,
        data: &Json,
        accounts: i64,
    ) -> AppResult<StartupRecoveryResult> {
        let _guard = gate().lock().await;
        self.require_unreadable()?;
        self.commit_inner(data, accounts)
    }

    /// Publish a replacement state snapshot. The caller holds `gate()`.
    pub async fn commit(
        &self,
        data: &Json,
        accounts: i64,
    ) -> AppResult<StartupRecoveryResult> {
        let _guard = gate().lock().await;
        self.commit_inner(data, accounts)
    }

    fn commit_inner(
        &self,
        data: &Json,
        accounts: i64,
    ) -> AppResult<StartupRecoveryResult> {
        let mut data = data.clone();
        data.insert("schema".into(), json!(1));
        data.insert(
            "engineStorageGeneration".into(),
            json!(random_generation()),
        );
        let archive_root = self.directory.join("state-recovery");
        std::fs::create_dir_all(&archive_root)?;
        let archive = archive_root.join(format!("saved-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&archive)?;
        let mut originals: HashSet<&'static str> = HashSet::new();
        // Durable copies are made before any snapshot changes.
        for name in RECOVERY_SNAPSHOTS {
            let original = self.directory.join(name);
            if !original.exists() {
                continue;
            }
            let bytes = std::fs::read(&original)?;
            let copy = archive.join(name);
            write_flush(&copy, &bytes)?;
            require(
                std::fs::read(&copy).map(|saved| saved == bytes).unwrap_or(false),
                "原数据保存失败，已停止恢复",
            )?;
            originals.insert(name);
        }
        let next = archive.join("replacement.json");
        let state_bytes = encode_plain_state(&data);
        write_flush(&next, &state_bytes)?;
        require(
            std::fs::read(&next)
                .map(|saved| saved == state_bytes)
                .unwrap_or(false),
            "恢复数据写入失败，原文件未修改",
        )?;
        let mut snapshots_changed = false;
        let outcome = (|| -> AppResult<StartupRecoveryResult> {
            snapshots_changed = true;
            for name in RECOVERY_SNAPSHOTS.iter().skip(1) {
                let old = self.directory.join(name);
                if old.exists() {
                    std::fs::rename(&old, archive.join(format!("retired-{name}")))?;
                }
            }
            // Startup repair can finish the pending snapshot after a process loss.
            let pending = self.directory.join("state-v2.json.tmp");
            std::fs::rename(&next, &pending)?;
            let target = self.directory.join("state-v2.json");
            if target.exists() {
                // Dart `File.rename` replaces the destination on every platform.
                std::fs::remove_file(&target)?;
            }
            std::fs::rename(&pending, &target)?;
            let reopened = StateStore::open(&self.directory)?;
            let expected = serde_json::to_string(&Value::Object(data.clone()))
                .unwrap_or_default();
            let actual = serde_json::to_string(&Value::Object(reopened.data()))
                .unwrap_or_default();
            require(expected == actual, "恢复数据保存校验失败")?;
            Ok(StartupRecoveryResult::new(archive.clone(), accounts))
        })();
        match outcome {
            Ok(result) => Ok(result),
            Err(error) => {
                match self.rollback(&archive, &originals, snapshots_changed) {
                    Ok(()) => Err(error),
                    Err(_) => Err(AppError::new(
                        "恢复未完成，原数据文件已单独保存。请导出故障日志，暂勿卸载或清除数据",
                    )),
                }
            }
        }
    }

    fn rollback(
        &self,
        archive: &Path,
        originals: &HashSet<&'static str>,
        snapshots_changed: bool,
    ) -> AppResult<()> {
        if !snapshots_changed {
            return Ok(());
        }
        for name in RECOVERY_SNAPSHOTS {
            let target = self.directory.join(name);
            if originals.contains(name) {
                let copy = archive.join(name);
                let rollback = self.directory.join(format!("{name}.rollback"));
                let bytes = std::fs::read(&copy)?;
                write_flush(&rollback, &bytes)?;
                if target.exists() {
                    std::fs::remove_file(&target)?;
                }
                std::fs::rename(&rollback, &target)?;
            } else if target.exists() {
                std::fs::remove_file(&target)?;
            }
        }
        Ok(())
    }

    /// The Rust state store is plain JSON; encrypted-key unlocking is not
    /// implemented yet, so `can_unlock` is always false.
    pub fn can_unlock(&self) -> bool {
        false
    }

    pub async fn unlock(&self, _password: &str) -> AppResult<()> {
        Err(AppError::new("本地数据未使用加密密钥，无需解锁"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::json::JsonExt;
    use serde_json::json;

    use crate::backup::{build_backup_payload, encode_plain_backup};

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("wenxi-recovery-{tag}-{}", uuid::Uuid::new_v4()))
    }

    #[tokio::test]
    async fn reinitialize_archives_old_snapshots_and_writes_new_state() {
        let dir = temp_dir("reinit");
        std::fs::create_dir_all(&dir).unwrap();
        // Recovery is only entered when the old snapshot cannot be read
        // (Dart `_requireUnreadable`); keep the original bytes for archiving.
        std::fs::write(dir.join("state-v2.json"), b"corrupt-old-state").unwrap();
        std::fs::write(dir.join("state-key-location.json"), b"{\"namespace\":null}").unwrap();
        let recovery = StartupRecovery::new(&dir);
        let result = recovery.reinitialize().await.unwrap();
        assert_eq!(result.accounts, 0);
        assert!(result.archive.exists());
        assert!(result.archive.join("state-v2.json").exists());
        assert!(result.archive.join("state-key-location.json").exists());
        assert!(result.archive.join("retired-state-key-location.json").exists());
        // Dart renames `replacement.json` into the active snapshot, so it is
        // no longer present in the archive after a successful commit.
        assert!(!result.archive.join("replacement.json").exists());

        let reopened = StateStore::open(&dir).unwrap();
        let data = reopened.data();
        assert_eq!(data.integer("schema"), 1);
        assert!(data.boolean("legacyImported"));
        assert_eq!(data.str("engineStorageGeneration").len(), 32);
        assert!(!data.has("settings"));

        // Once the replacement is readable, recovery refuses to run again.
        assert_eq!(
            recovery.reinitialize().await.unwrap_err().message,
            "本地数据已经可以读取，请点击重试进入应用"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn restore_applies_plain_backup_and_keeps_corrupt_original() {
        let dir = temp_dir("restore");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("state-v2.json"), b"corrupt-data").unwrap();
        let mut state = Json::new();
        state.insert("settings".into(), json!({"theme": "Light"}));
        state.insert("secrets".into(), json!({"pan123.login_uuid": "abc"}));
        let payload = build_backup_payload(&state, 123);
        let bytes = encode_plain_backup(&payload);
        let recovery = StartupRecovery::new(&dir);
        let result = recovery.restore(&bytes, "").await.unwrap();
        assert_eq!(result.accounts, 0);
        assert_eq!(
            std::fs::read(result.archive.join("state-v2.json")).unwrap(),
            b"corrupt-data"
        );
        let reopened = StateStore::open(&dir).unwrap().data();
        assert!(reopened.boolean("legacyImported"));
        assert_eq!(reopened.obj("settings").str("theme"), "Light");
        assert_eq!(reopened.obj("secrets").str("pan123.login_uuid"), "abc");
        assert!(!reopened.has("backupUndo"));

        // Bad backups are rejected before the directory is touched.
        let bad = temp_dir("restore-bad");
        std::fs::create_dir_all(&bad).unwrap();
        let recovery = StartupRecovery::new(&bad);
        assert!(recovery.restore(b"not a backup", "").await.is_err());
        assert!(!bad.join("state-recovery").exists());

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(bad);
    }
}
