//! Port of `lib/data/cloud_favorites.dart`: saved shares/files/folders with
//! custom names, categories, pinning and manual sorting.

use std::collections::HashMap;

use serde_json::{json, Value};

use wenxi_core::error::AppResult;
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{new_id, BrowseMode, BrowseSession, CloudFile};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloudFavoriteSort {
    #[default]
    Manual,
    Newest,
    Recent,
    Name,
}

impl CloudFavoriteSort {
    pub fn from_name(value: &str) -> Self {
        match value {
            "newest" => Self::Newest,
            "recent" => Self::Recent,
            "name" => Self::Name,
            _ => Self::Manual,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Newest => "newest",
            Self::Recent => "recent",
            Self::Name => "name",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Manual => "手动排序",
            Self::Newest => "最近收藏",
            Self::Recent => "最近使用",
            Self::Name => "名称排序",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CloudFavoriteFolder {
    pub id: String,
    pub name: String,
}

impl CloudFavoriteFolder {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self { id: id.into(), name: name.into() }
    }

    pub fn to_json(&self) -> Json {
        as_json(&json!({"id": self.id, "name": self.name}))
    }

    pub fn from_json(j: &Json) -> Self {
        Self { id: j.str("id"), name: j.str("name").trim().to_string() }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CloudFavorite {
    pub id: String,
    pub session: BrowseSession,
    pub file: CloudFile,
    pub directory_id: String,
    pub trail: Vec<(String, String)>,
    pub created_at: i64,
    pub is_share_link: bool,
    pub custom_name: String,
    pub pinned: bool,
    pub sort_order: Option<i64>,
    pub last_opened_at: i64,
    pub folder_id: String,
}

impl CloudFavorite {
    pub fn new(session: BrowseSession, file: CloudFile) -> Self {
        Self {
            id: new_id(),
            session,
            file,
            directory_id: String::new(),
            trail: Vec::new(),
            created_at: chrono::Utc::now().timestamp_millis(),
            is_share_link: false,
            custom_name: String::new(),
            pinned: false,
            sort_order: None,
            last_opened_at: 0,
            folder_id: String::new(),
        }
    }

    pub fn name(&self) -> String {
        if self.custom_name.trim().is_empty() {
            self.file.display_name.clone()
        } else {
            self.custom_name.trim().to_string()
        }
    }

    pub fn location(&self) -> String {
        if self.is_share_link {
            let url = self
                .session
                .source_link
                .as_ref()
                .map(|l| l.url.clone())
                .unwrap_or_default();
            return format!("分享链接 / {url}");
        }
        let root = if self.session.is_family() {
            let family = self.session.meta("familyName");
            if family.is_empty() { "家庭云".to_string() } else { family }
        } else if self.session.mode == BrowseMode::Share {
            "分享文件".to_string()
        } else {
            let drive = self.session.meta("driveName");
            if drive.is_empty() { "个人网盘".to_string() } else { drive }
        };
        let mut parts = vec![root];
        for (_, name) in self.trail.iter().skip(1) {
            parts.push(name.clone());
        }
        parts.join(" / ")
    }

    pub fn to_json(&self) -> Json {
        let session = BrowseSession {
            platform: self.session.platform,
            mode: self.session.mode,
            title: self.session.title.clone(),
            root_id: self.session.root_id.clone(),
            metadata: {
                let mut metadata = self.session.space_metadata();
                metadata.insert(
                    "accountId".into(),
                    self.session.account_id().unwrap_or_default(),
                );
                metadata
            },
            source_link: self.session.source_link.clone(),
        };
        let mut file = self.file.to_json();
        file.insert("token".into(), json!(""));
        let mut map = json!({
            "id": self.id,
            "platform": session.platform.key(),
            "accountId": session.account_id().unwrap_or_default(),
            "session": session.to_json(),
            "file": file,
            "directoryId": self.directory_id,
            "trail": self.trail.iter().map(|(id, name)| json!({"id": id, "name": name})).collect::<Vec<_>>(),
            "createdAt": self.created_at,
            "isShareLink": self.is_share_link,
            "customName": self.custom_name,
            "pinned": self.pinned,
            "lastOpenedAt": self.last_opened_at,
        });
        if let Some(order) = self.sort_order {
            map["sortOrder"] = json!(order);
        }
        if !self.folder_id.is_empty() {
            map["folderId"] = json!(self.folder_id);
        }
        as_json(&map)
    }

    pub fn from_json(j: &Json) -> AppResult<Self> {
        let sort_order = j
            .get("sortOrder")
            .and_then(|v| v.as_i64())
            .filter(|v| *v >= 0);
        Ok(Self {
            id: j.str("id"),
            session: BrowseSession::from_json(&j.obj("session"))?,
            file: CloudFile::from_json(&j.obj("file")),
            directory_id: j.str("directoryId"),
            trail: j
                .list("trail")
                .iter()
                .map(|e| (e.str("id"), e.str("name")))
                .collect(),
            created_at: j.integer("createdAt"),
            is_share_link: j.boolean("isShareLink"),
            custom_name: j.str("customName").trim().to_string(),
            pinned: j.boolean("pinned"),
            sort_order,
            last_opened_at: j.integer("lastOpenedAt").max(0),
            folder_id: j.str("folderId"),
        })
    }
}

/// In-memory + persisted favorite collection (state keys match Dart:
/// `cloudFavorites`, `cloudFavoriteFolders`, `cloudFavoriteSort`).
#[derive(Debug, Clone, Default)]
pub struct CloudFavorites {
    pub favorites: Vec<CloudFavorite>,
    pub folders: Vec<CloudFavoriteFolder>,
    pub sort: CloudFavoriteSort,
}

impl CloudFavorites {
    pub fn from_state(data: &Json) -> Self {
        let favorites = data
            .list("cloudFavorites")
            .iter()
            .filter_map(|j| CloudFavorite::from_json(j).ok())
            .filter(|f| !f.id.is_empty())
            .collect();
        let folders = data
            .list("cloudFavoriteFolders")
            .iter()
            .map(CloudFavoriteFolder::from_json)
            .filter(|f| !f.id.is_empty() && !f.name.is_empty())
            .collect();
        Self {
            favorites,
            folders,
            sort: CloudFavoriteSort::from_name(&data.str_or("cloudFavoriteSort", "manual")),
        }
    }

    pub fn to_state(&self) -> HashMap<&'static str, Value> {
        let mut out = HashMap::new();
        out.insert(
            "cloudFavorites",
            Value::Array(
                self.favorites
                    .iter()
                    .map(|f| Value::Object(f.to_json()))
                    .collect(),
            ),
        );
        out.insert(
            "cloudFavoriteFolders",
            Value::Array(
                self.folders
                    .iter()
                    .map(|f| Value::Object(f.to_json()))
                    .collect(),
            ),
        );
        out.insert("cloudFavoriteSort", json!(self.sort.name()));
        out
    }

    pub fn add(&mut self, mut favorite: CloudFavorite) {
        if favorite.id.is_empty() {
            favorite.id = new_id();
        }
        self.favorites.push(favorite);
    }

    pub fn remove(&mut self, id: &str) {
        self.favorites.retain(|f| f.id != id);
    }

    pub fn edit(&mut self, id: &str, custom_name: &str, folder_id: &str) -> AppResult<()> {
        let Some(favorite) = self.favorites.iter_mut().find(|f| f.id == id) else {
            return Err(wenxi_core::AppError::new("收藏不存在"));
        };
        favorite.custom_name = custom_name.trim().to_string();
        favorite.folder_id = folder_id.to_string();
        Ok(())
    }

    pub fn create_folder(&mut self, name: &str) -> CloudFavoriteFolder {
        let folder = CloudFavoriteFolder::new(new_id(), name.trim());
        self.folders.push(folder.clone());
        folder
    }

    pub fn remove_folder(&mut self, id: &str) {
        self.folders.retain(|f| f.id != id);
        for favorite in &mut self.favorites {
            if favorite.folder_id == id {
                favorite.folder_id.clear();
            }
        }
    }

    pub fn move_favorite(&mut self, id: &str, folder_id: &str) -> AppResult<()> {
        if !folder_id.is_empty() && !self.folders.iter().any(|f| f.id == folder_id) {
            return Err(wenxi_core::AppError::new("收藏分类不存在，请重新选择"));
        }
        let Some(favorite) = self.favorites.iter_mut().find(|f| f.id == id) else {
            return Err(wenxi_core::AppError::new("收藏不存在"));
        };
        favorite.folder_id = folder_id.to_string();
        Ok(())
    }

    pub fn set_pinned(&mut self, id: &str, pinned: bool) -> AppResult<()> {
        let Some(favorite) = self.favorites.iter_mut().find(|f| f.id == id) else {
            return Err(wenxi_core::AppError::new("收藏不存在"));
        };
        favorite.pinned = pinned;
        Ok(())
    }

    pub fn touch(&mut self, id: &str) {
        if let Some(favorite) = self.favorites.iter_mut().find(|f| f.id == id) {
            favorite.last_opened_at = chrono::Utc::now().timestamp_millis();
        }
    }

    /// Sorted view for a folder (`None` = all favorites).
    pub fn sorted(&self, folder_id: Option<&str>) -> Vec<CloudFavorite> {
        let mut items: Vec<CloudFavorite> = self
            .favorites
            .iter()
            .filter(|f| match folder_id {
                Some(id) if id.is_empty() => f.folder_id.is_empty(),
                Some(id) => f.folder_id == id,
                None => true,
            })
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            match self.sort {
                CloudFavoriteSort::Manual => {
                    // Pinned first, then explicit sortOrder, then creation time.
                    b.pinned
                        .cmp(&a.pinned)
                        .then(a.sort_order.unwrap_or(i64::MAX).cmp(&b.sort_order.unwrap_or(i64::MAX)))
                        .then(a.created_at.cmp(&b.created_at))
                }
                CloudFavoriteSort::Newest => {
                    b.pinned.cmp(&a.pinned).then(b.created_at.cmp(&a.created_at))
                }
                CloudFavoriteSort::Recent => {
                    b.pinned.cmp(&a.pinned).then(b.last_opened_at.cmp(&a.last_opened_at))
                }
                CloudFavoriteSort::Name => {
                    b.pinned
                        .cmp(&a.pinned)
                        .then(wenxi_core::natural_name::NaturalName::new(&a.name())
                            .cmp(&wenxi_core::natural_name::NaturalName::new(&b.name())))
                }
            }
        });
        items
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::models::CloudPlatform;

    fn favorite(name: &str) -> CloudFavorite {
        let session = BrowseSession::new(CloudPlatform::Quark, BrowseMode::Share, "t", "r");
        let file = CloudFile::new("id", name);
        CloudFavorite::new(session, file)
    }

    #[test]
    fn favorites_round_trip() {
        let mut fav = favorite("file.bin");
        fav.custom_name = "自定义".into();
        let json = fav.to_json();
        let back = CloudFavorite::from_json(&json).unwrap();
        assert_eq!(back.name(), "自定义");
        assert_eq!(back.session.platform, CloudPlatform::Quark);
    }

    #[test]
    fn folders_move_and_delete_keep_favorites() {
        let mut favorites = CloudFavorites::default();
        let folder = favorites.create_folder("分类");
        let fav = favorite("a");
        let id = fav.id.clone();
        favorites.add(fav);
        favorites.move_favorite(&id, &folder.id).unwrap();
        assert_eq!(favorites.favorites[0].folder_id, folder.id);
        favorites.remove_folder(&folder.id);
        assert_eq!(favorites.favorites.len(), 1);
        assert_eq!(favorites.favorites[0].folder_id, "");
    }
}
