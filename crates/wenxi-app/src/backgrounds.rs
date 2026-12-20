//! Port of `lib/data/backgrounds.dart`: content-addressed background image
//! storage, validation and backup import/export (pure file operations).
//!
//! Image decoding and resizing (`prepareBackgroundImage` in Flutter) belong to
//! the platform layer. This port expects already-prepared PNG bytes; callers
//! must convert/resize source images before calling `import_file`/`save`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::io::Write;

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as AsyncMutex;

use wenxi_core::background::{
    valid_background_id, BackgroundPicture, BackgroundSettings, BACKGROUND_MAX_BYTES,
    BACKGROUND_MAX_SIDE, BACKGROUND_SOURCE_MAX_BYTES,
};
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json};

pub type BackgroundSettingsSource =
    Arc<dyn Fn() -> BackgroundSettings + Send + Sync>;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Dart `backgroundPngSize`: reads the IHDR dimensions of a PNG.
pub fn background_png_size(bytes: &[u8]) -> AppResult<(i64, i64)> {
    const SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    require(
        bytes.len() >= 33 && bytes.len() as i64 <= BACKGROUND_MAX_BYTES,
        "背景图片大小无效",
    )?;
    require(
        bytes[..8] == SIGNATURE && &bytes[12..16] == b"IHDR",
        "背景图片格式无效",
    )?;
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as i64;
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as i64;
    require(
        width > 0
            && height > 0
            && width <= BACKGROUND_MAX_SIDE
            && height <= BACKGROUND_MAX_SIDE,
        "背景图片尺寸无效",
    )?;
    Ok((width, height))
}

/// Dart `validateBackgroundImage`. The header/dimension checks are identical;
/// the Flutter decoder step is not re-implemented here.
pub fn validate_background_image(bytes: &[u8]) -> AppResult<()> {
    background_png_size(bytes)?;
    Ok(())
}

pub struct BackgroundRepository {
    directory: PathBuf,
    current: BackgroundSettingsSource,
    gate: AsyncMutex<()>,
    drafts: Mutex<HashMap<u64, HashSet<String>>>,
    next_draft: AtomicU64,
}

impl BackgroundRepository {
    pub fn new(
        data_directory: impl AsRef<Path>,
        current: BackgroundSettingsSource,
    ) -> Self {
        Self {
            directory: data_directory.as_ref().join("backgrounds"),
            current,
            gate: AsyncMutex::new(()),
            drafts: Mutex::new(HashMap::new()),
            next_draft: AtomicU64::new(1),
        }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn begin_draft(&self) -> u64 {
        let token = self.next_draft.fetch_add(1, Ordering::SeqCst);
        let ids = (self.current)().ids().into_iter().collect();
        self.drafts.lock().unwrap().insert(token, ids);
        token
    }

    pub fn file(&self, id: &str) -> AppResult<PathBuf> {
        require(valid_background_id(id), "背景图片标识无效")?;
        Ok(self.directory.join(id))
    }

    /// Import an already-prepared PNG file. Source files larger than 24 MB are
    /// rejected, matching Dart's bounded read.
    pub async fn import_file(
        &self,
        source: impl AsRef<Path>,
        draft: u64,
    ) -> AppResult<BackgroundPicture> {
        let metadata = std::fs::metadata(source.as_ref()).ok();
        if let Some(metadata) = &metadata {
            require(
                metadata.len() as i64 <= BACKGROUND_SOURCE_MAX_BYTES,
                "请选择不超过 24 MB 的图片",
            )?;
        }
        let bytes = std::fs::read(source.as_ref()).map_err(|error| AppError::new(error.to_string()))?;
        require(
            !bytes.is_empty() && bytes.len() as i64 <= BACKGROUND_SOURCE_MAX_BYTES,
            "请选择不超过 24 MB 的图片",
        )?;
        self.save(&bytes, draft).await
    }

    /// Import prepared bytes (the Dart `_save` step after `prepareBackgroundImage`).
    pub async fn import_bytes(
        &self,
        bytes: Vec<u8>,
        draft: u64,
    ) -> AppResult<BackgroundPicture> {
        require(
            !bytes.is_empty() && bytes.len() as i64 <= BACKGROUND_SOURCE_MAX_BYTES,
            "请选择不超过 24 MB 的图片",
        )?;
        self.save(&bytes, draft).await
    }

    pub async fn save(&self, bytes: &[u8], draft: u64) -> AppResult<BackgroundPicture> {
        let _guard = self.gate.lock().await;
        require(
            self.drafts.lock().unwrap().contains_key(&draft),
            "已取消背景设置",
        )?;
        let (width, height) = background_png_size(bytes)?;
        let digest = sha256_hex(bytes);
        let id = format!("{digest}.png");
        std::fs::create_dir_all(&self.directory)?;
        let target = self.file(&id)?;
        let intact = target.exists()
            && std::fs::metadata(&target)
                .map(|metadata| metadata.len() == bytes.len() as u64)
                .unwrap_or(false)
            && std::fs::read(&target)
                .map(|existing| sha256_hex(&existing) == digest)
                .unwrap_or(false);
        if !intact {
            let pending = PathBuf::from(format!("{}.tmp", target.display()));
            let write_result = (|| -> AppResult<()> {
                let mut file = std::fs::File::create(&pending)?;
                file.write_all(bytes)?;
                file.sync_all()?;
                if target.exists() {
                    let _ = std::fs::remove_file(&target);
                }
                std::fs::rename(&pending, &target)?;
                Ok(())
            })();
            if pending.exists() {
                let _ = std::fs::remove_file(&pending);
            }
            write_result?;
        }
        // The user may close the editor while the file write is finishing.
        if let Some(ids) = self.drafts.lock().unwrap().get_mut(&draft) {
            ids.insert(id.clone());
        }
        Ok(BackgroundPicture::new(id, width, height))
    }

    pub async fn export_images(&self, settings: &BackgroundSettings) -> AppResult<Json> {
        let _guard = self.gate.lock().await;
        let mut result = Json::new();
        for id in settings.ids() {
            let source = self.file(&id)?;
            require(
                source.exists(),
                "背景图片已丢失，请重新选择或取消携带背景图",
            )?;
            let length = std::fs::metadata(&source)
                .map(|metadata| metadata.len() as i64)
                .map_err(|error| AppError::new(error.to_string()))?;
            require(length <= BACKGROUND_MAX_BYTES, "背景图片过大")?;
            let bytes = std::fs::read(&source).map_err(|error| AppError::new(error.to_string()))?;
            require(
                format!("{}.png", sha256_hex(&bytes)) == id,
                "背景图片已损坏，请重新选择",
            )?;
            background_png_size(&bytes)?;
            result.insert(
                id,
                json!(base64::engine::general_purpose::STANDARD.encode(&bytes)),
            );
        }
        Ok(result)
    }

    pub async fn restore_images(
        &self,
        settings: &BackgroundSettings,
        raw: Option<&Value>,
        draft: u64,
    ) -> AppResult<BackgroundSettings> {
        let Some(raw) = raw else {
            return Ok(settings.without_images());
        };
        require(
            raw.is_object() && raw.as_object().map(|map| map.len() <= 2).unwrap_or(false),
            "备份背景图片格式错误",
        )?;
        let images = as_json(raw);
        let ids = settings.ids();
        require(
            images
                .keys()
                .all(|id| ids.iter().any(|expected| expected == id)),
            "备份包含未使用的背景图片",
        )?;
        let max_encoded = ((BACKGROUND_MAX_BYTES + 2) / 3) * 4;
        let mut decoded: Vec<(String, Vec<u8>)> = Vec::new();
        // Validate every image before writing any of them.
        for id in &ids {
            let Some(Value::String(encoded)) = images.get(id) else {
                return Err(AppError::new("备份中的背景图片缺失或过大"));
            };
            require(
                encoded.chars().count() as i64 <= max_encoded,
                "备份中的背景图片缺失或过大",
            )?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| AppError::new("备份背景图片格式错误"))?;
            require(
                format!("{}.png", sha256_hex(&bytes)) == *id,
                "备份中的背景图片校验失败",
            )?;
            validate_background_image(&bytes)?;
            decoded.push((id.clone(), bytes));
        }
        let mut pictures: HashMap<String, BackgroundPicture> = HashMap::new();
        for (id, bytes) in decoded {
            pictures.insert(id, self.save(&bytes, draft).await?);
        }
        let restore = |old: Option<&BackgroundPicture>| -> AppResult<Option<BackgroundPicture>> {
            let Some(old) = old else {
                return Ok(None);
            };
            let restored = pictures
                .get(&old.id)
                .cloned()
                .ok_or_else(|| AppError::new("备份中的背景图片校验失败"))?;
            Ok(Some(
                restored
                    .with_crop(old.phone, false)
                    .with_crop(old.desktop, true),
            ))
        };
        Ok(settings
            .with_picture(restore(settings.day.as_ref())?, false)
            .with_picture(restore(settings.night.as_ref())?, true))
    }

    pub async fn end_draft(&self, token: u64) -> AppResult<()> {
        self.drafts.lock().unwrap().remove(&token);
        self.collect_unused().await
    }

    pub async fn collect_unused(&self) -> AppResult<()> {
        let _guard = self.gate.lock().await;
        let mut keep: HashSet<String> = (self.current)().ids().into_iter().collect();
        for ids in self.drafts.lock().unwrap().values() {
            keep.extend(ids.iter().cloned());
        }
        if !self.directory.exists() {
            return Ok(());
        }
        let Ok(entries) = std::fs::read_dir(&self.directory) else {
            return Ok(());
        };
        // Only our content-addressed files are eligible; never follow links.
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if valid_background_id(&name) && !keep.contains(&name) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::json::JsonExt;

    fn fake_png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 33];
        bytes[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
        bytes[12..16].copy_from_slice(b"IHDR");
        bytes[16..20].copy_from_slice(&width.to_be_bytes());
        bytes[20..24].copy_from_slice(&height.to_be_bytes());
        bytes
    }

    #[test]
    fn png_header_validation_matches_background_rules() {
        assert_eq!(background_png_size(&fake_png(1920, 1080)).unwrap(), (1920, 1080));
        let mut bad_signature = fake_png(10, 10);
        bad_signature[0] = 0;
        assert_eq!(
            background_png_size(&bad_signature).unwrap_err().message,
            "背景图片格式无效"
        );
        assert_eq!(
            background_png_size(&fake_png(4096, 10)).unwrap_err().message,
            "背景图片尺寸无效"
        );
        assert_eq!(
            background_png_size(&[0u8; 10]).unwrap_err().message,
            "背景图片大小无效"
        );
    }

    #[tokio::test]
    async fn saves_exports_restores_and_collects_unused_images() {
        let root = std::env::temp_dir().join(format!("wenxi-bg-{}", uuid::Uuid::new_v4()));
        let current = Arc::new(Mutex::new(BackgroundSettings::default()));
        let current_for_closure = current.clone();
        let repository = BackgroundRepository::new(
            &root,
            Arc::new(move || current_for_closure.lock().unwrap().clone()),
        );
        let draft = repository.begin_draft();
        let bytes = fake_png(640, 480);
        let picture = repository.import_bytes(bytes.clone(), draft).await.unwrap();
        assert_eq!(picture.id, format!("{}.png", sha256_hex(&bytes)));
        assert_eq!(picture.width, 640);
        assert_eq!(picture.height, 480);

        let mut settings = BackgroundSettings::default();
        settings = settings.with_picture(Some(picture.clone()), false);
        *current.lock().unwrap() = settings.clone();
        let exported = repository.export_images(&settings).await.unwrap();
        let encoded = exported.str(&picture.id);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .unwrap(),
            bytes
        );

        // Restore into an empty repository with crops from the old picture.
        let restore_root = root.join("restore");
        let restored_repo = BackgroundRepository::new(
            &restore_root,
            Arc::new(BackgroundSettings::default),
        );
        let restore_draft = restored_repo.begin_draft();
        let mut old = picture.clone();
        old.phone.x = 0.25;
        old.desktop.zoom = 2.0;
        let target = BackgroundSettings {
            day: Some(old),
            night: None,
            ..BackgroundSettings::default()
        };
        let restored = restored_repo
            .restore_images(&target, Some(&Value::Object(exported.clone())), restore_draft)
            .await
            .unwrap();
        let day = restored.day.as_ref().unwrap();
        assert_eq!(day.id, picture.id);
        assert_eq!(day.phone.x, 0.25);
        assert_eq!(day.desktop.zoom, 2.0);

        // Images not referenced by the current settings or a draft are removed.
        let extra = fake_png(100, 100);
        let extra_picture = repository.import_bytes(extra, draft).await.unwrap();
        assert!(repository.file(&extra_picture.id).unwrap().exists());
        repository.end_draft(draft).await.unwrap();
        assert!(repository.file(&picture.id).unwrap().exists());
        assert!(!repository.file(&extra_picture.id).unwrap().exists());

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn restore_rejects_missing_or_mismatched_images() {
        let root = std::env::temp_dir().join(format!("wenxi-bg-{}", uuid::Uuid::new_v4()));
        let repository = BackgroundRepository::new(&root, Arc::new(BackgroundSettings::default));
        let draft = repository.begin_draft();
        let bytes = fake_png(64, 64);
        let picture = repository.import_bytes(bytes, draft).await.unwrap();
        let settings = BackgroundSettings::default().with_picture(Some(picture.clone()), false);
        let error = repository
            .restore_images(&settings, Some(&json!({})), draft)
            .await
            .unwrap_err();
        assert_eq!(error.message, "备份中的背景图片缺失或过大");
        let mut wrong_encoding = Json::new();
        wrong_encoding.insert(picture.id.clone(), json!("not-base64"));
        let error = repository
            .restore_images(
                &settings,
                Some(&Value::Object(wrong_encoding)),
                draft,
            )
            .await
            .unwrap_err();
        assert_eq!(error.message, "备份背景图片格式错误");
        let error = repository
            .restore_images(
                &settings,
                Some(&json!({"bad.png": "AAAA"})),
                draft,
            )
            .await
            .unwrap_err();
        assert_eq!(error.message, "备份包含未使用的背景图片");
        let _ = repository.end_draft(draft).await;
        let _ = std::fs::remove_dir_all(root);
    }
}
