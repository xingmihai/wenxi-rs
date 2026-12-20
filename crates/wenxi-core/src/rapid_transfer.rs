//! Port of `lib/domain/rapid_transfer.dart`.

use regex::Regex;

use crate::error::{require, AppError, AppResult, ErrorKind};

/// Returns the lower-case content MD5 when the value is a valid 32-hex string.
pub fn content_md5(value: Option<&str>) -> Option<String> {
    let hash = value?.trim().to_lowercase();
    let re = Regex::new(r"^[0-9a-f]{32}$").unwrap();
    if re.is_match(&hash) {
        Some(hash)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RapidTransferFile {
    pub name: String,
    pub size: i64,
    pub md5: String,
}

impl RapidTransferFile {
    pub fn new(name: impl Into<String>, size: i64, md5: &str) -> AppResult<Self> {
        let name = name.into();
        let md5 = content_md5(Some(md5)).ok_or_else(|| AppError::new("文件 MD5 无效"))?;
        require(size >= 0, "文件大小无效")?;
        crate::uploads::validate_transfer_name(&name)?;
        Ok(Self { name, size, md5 })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RapidTransferResult {
    pub file_id: Option<String>,
}

impl RapidTransferResult {
    pub fn missed() -> Self {
        Self { file_id: None }
    }

    pub fn reused(id: impl Into<String>) -> Self {
        Self { file_id: Some(id.into()) }
    }

    pub fn is_reused(&self) -> bool {
        self.file_id.as_deref().map(|id| !id.is_empty()).unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
pub struct RapidTransferUnavailable {
    pub message: String,
    pub may_have_saved: bool,
}

impl RapidTransferUnavailable {
    pub fn new(message: impl Into<String>, may_have_saved: bool) -> Self {
        Self { message: message.into(), may_have_saved }
    }
}

impl From<RapidTransferUnavailable> for AppError {
    fn from(value: RapidTransferUnavailable) -> Self {
        let mut err = AppError::new(value.message).kind(ErrorKind::RapidTransferUnavailable);
        err.may_have_saved = value.may_have_saved;
        err
    }
}
