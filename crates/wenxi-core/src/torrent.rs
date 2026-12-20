//! Port of `lib/domain/torrent.dart`.

use regex::Regex;
use serde_json::{json, Value};

use crate::error::{require, AppResult};
use crate::file_types::{file_kind, FileKind};
use crate::json::{as_json, Json, JsonExt};

pub const TORRENT_DATA_PREFIX: &str = "data:application/x-bittorrent;base64,";
pub const MAX_TORRENT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_TORRENT_FILES: usize = 10000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentFile {
    pub index: i64,
    pub path: String,
    pub size: i64,
}

impl TorrentFile {
    pub fn new(index: i64, path: impl Into<String>, size: i64) -> Self {
        Self { index, path: path.into(), size }
    }

    pub fn playable(&self) -> bool {
        self.size > 0 && matches!(file_kind(self.name(), false), FileKind::Video | FileKind::Audio)
    }

    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    pub fn directory(&self) -> &str {
        match self.path.rfind('/') {
            Some(i) => &self.path[..i],
            None => "",
        }
    }

    pub fn from_json(j: &Json) -> Self {
        Self {
            index: j.integer("index"),
            path: j.str("path"),
            size: j.integer("size"),
        }
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({"index": self.index, "path": self.path, "size": self.size}))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentInfo {
    pub hash: String,
    pub name: String,
    pub data: String,
    pub files: Vec<TorrentFile>,
    pub piece_length: i64,
}

impl TorrentInfo {
    pub fn new(
        hash: impl Into<String>,
        name: impl Into<String>,
        data: impl Into<String>,
        files: Vec<TorrentFile>,
        piece_length: i64,
    ) -> Self {
        Self {
            hash: hash.into(),
            name: name.into(),
            data: data.into(),
            files,
            piece_length,
        }
    }

    pub fn size(&self) -> i64 {
        self.files.iter().map(|f| f.size).sum()
    }

    pub fn magnet(&self) -> String {
        format!("magnet:?xt=urn:btih:{}", self.hash)
    }

    pub fn from_json(j: &Json) -> AppResult<Self> {
        let files: Vec<TorrentFile> = j.list("files").iter().map(TorrentFile::from_json).collect();
        let hash_re = Regex::new(r"^[0-9a-f]{40}$").unwrap();
        let data = j.str("data");
        let piece_length = j.integer("pieceLength");
        require(
            hash_re.is_match(&j.str("hash"))
                && data.starts_with(TORRENT_DATA_PREFIX)
                && !files.is_empty()
                && files.len() <= MAX_TORRENT_FILES
                && piece_length > 0
                && piece_length <= 64 * 1024 * 1024
                && data.len() <= MAX_TORRENT_BYTES * 4 / 3 + 100,
            "种子信息无效",
        )?;
        require(
            files
                .iter()
                .enumerate()
                .all(|(i, f)| i as i64 == f.index && f.size >= 0 && !f.path.is_empty()),
            "种子文件列表无效",
        )?;
        Ok(Self {
            hash: j.str("hash"),
            name: j.str("name"),
            data,
            files,
            piece_length,
        })
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "hash": self.hash,
            "name": self.name,
            "data": self.data,
            "files": self.files.iter().map(|f| Value::Object(f.to_json())).collect::<Vec<_>>(),
            "pieceLength": self.piece_length,
        }))
    }
}
