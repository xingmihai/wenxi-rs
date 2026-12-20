//! Port of `lib/data/external_player_history.dart`: remembered external player
//! executables (Windows `.exe` / macOS `.app`), validated and bounded.

use std::sync::Arc;

use serde_json::{json, Value};

use wenxi_core::error::{require, AppResult};
use wenxi_core::json::{Json, JsonExt};

use crate::state_store::StateStore;

pub const EXTERNAL_PLAYER_HISTORY_LIMIT: usize = 12;

pub struct ExternalPlayerHistory {
    store: Arc<StateStore>,
}

fn has_control_chars(path: &str) -> bool {
    path.chars().any(|c| (c as u32) <= 0x1f)
}

fn windows_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    if let Some(rest) = path.strip_prefix("\\\\").or_else(|| path.strip_prefix("//")) {
        let mut parts = rest
            .split(|c| c == '\\' || c == '/')
            .filter(|part| !part.is_empty());
        return parts.next().is_some() && parts.next().is_some();
    }
    false
}

fn windows_extension(path: &str) -> String {
    let name = path
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("");
    match name.rfind('.') {
        Some(index) if index > 0 => name[index..].to_lowercase(),
        _ => String::new(),
    }
}

fn valid_windows_path(path: &str) -> bool {
    path.chars().count() <= 4096
        && windows_absolute(path)
        && windows_extension(path) == ".exe"
        && !has_control_chars(path)
}

fn valid_mac_path(path: &str) -> bool {
    path.chars().count() <= 4096
        && path.starts_with('/')
        && path.to_lowercase().ends_with(".app")
        && !has_control_chars(path)
}

fn normalize_windows(path: &str) -> String {
    let mut value = path.replace('/', "\\").to_lowercase();
    while value.len() > 1
        && value.ends_with('\\')
        && !value.ends_with(":\\")
        && !value.ends_with(":\\\\")
    {
        value.pop();
    }
    value
}

fn windows_equals(left: &str, right: &str) -> bool {
    normalize_windows(left) == normalize_windows(right)
}

impl ExternalPlayerHistory {
    pub fn new(store: Arc<StateStore>) -> Self {
        Self { store }
    }

    fn mac_paths(data: &Json) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        if let Some(Value::Array(items)) = data.get("macosExternalPlayers") {
            for item in items {
                let Some(path) = item.as_str() else {
                    continue;
                };
                if !valid_mac_path(path) {
                    continue;
                }
                if result.iter().any(|existing| existing == path) {
                    continue;
                }
                result.push(path.to_string());
                if result.len() >= EXTERNAL_PLAYER_HISTORY_LIMIT {
                    break;
                }
            }
        }
        result
    }

    fn paths(data: &Json) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        let single = data.str("windowsExternalPlayer");
        if valid_windows_path(&single) {
            result.push(single);
        }
        if let Some(Value::Array(items)) = data.get("windowsExternalPlayers") {
            for item in items {
                let Some(path) = item.as_str() else {
                    continue;
                };
                if !valid_windows_path(path) {
                    continue;
                }
                if result.iter().any(|existing| existing == path) {
                    continue;
                }
                result.push(path.to_string());
                if result.len() >= EXTERNAL_PLAYER_HISTORY_LIMIT {
                    break;
                }
            }
        }
        result
    }

    pub fn windows(&self) -> Vec<String> {
        Self::paths(&self.store.data())
    }

    pub fn macos(&self) -> Vec<String> {
        Self::mac_paths(&self.store.data())
    }

    pub async fn used(&self, path: &str, platform: &str) -> AppResult<()> {
        if platform == "macos" {
            require(valid_mac_path(path), "播放器路径无效")?;
            let mut data = self.store.data();
            let mut list = vec![path.to_string()];
            for existing in Self::mac_paths(&data) {
                if existing != path {
                    list.push(existing);
                }
            }
            list.truncate(EXTERNAL_PLAYER_HISTORY_LIMIT);
            data.insert(
                "macosExternalPlayers".into(),
                Value::Array(list.into_iter().map(Value::String).collect()),
            );
            return self.store.replace(data).await;
        }
        require(valid_windows_path(path), "播放器路径无效")?;
        let mut data = self.store.data();
        let previous = Self::paths(&data);
        data.insert("windowsExternalPlayer".into(), json!(path));
        let mut list = vec![path.to_string()];
        for existing in previous {
            if !windows_equals(&existing, path) {
                list.push(existing);
            }
        }
        list.truncate(EXTERNAL_PLAYER_HISTORY_LIMIT);
        data.insert(
            "windowsExternalPlayers".into(),
            Value::Array(list.into_iter().map(Value::String).collect()),
        );
        self.store.replace(data).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation_matches_platform_rules() {
        assert!(valid_windows_path(r"C:\Program Files\Player\vlc.exe"));
        assert!(valid_windows_path(r"\\server\share\player.EXE"));
        assert!(!valid_windows_path(r"player.exe"));
        assert!(!valid_windows_path(r"C:\Player\player.mp4"));
        assert!(!valid_windows_path("C:\\Player\\a\u{0001}.exe"));
        assert!(valid_mac_path("/Applications/IINA.app"));
        assert!(!valid_mac_path("Applications/IINA.app"));
        assert!(!valid_mac_path("/Applications/IINA"));
        assert!(windows_equals(r"C:\Player\VLC.EXE", "c:/player/vlc.exe"));
    }

    #[tokio::test]
    async fn used_keeps_recent_entries_and_dedupes() {
        let store = Arc::new(StateStore::memory(Json::new()));
        let history = ExternalPlayerHistory::new(store.clone());
        history
            .used(r"C:\Player\one.exe", "windows")
            .await
            .unwrap();
        history
            .used(r"C:\Player\two.exe", "windows")
            .await
            .unwrap();
        history
            .used(r"c:/player/ONE.exe", "windows")
            .await
            .unwrap();
        assert_eq!(
            history.windows(),
            vec![
                r"c:/player/ONE.exe".to_string(),
                r"C:\Player\two.exe".to_string()
            ]
        );
        assert_eq!(
            store.data().str("windowsExternalPlayer"),
            r"c:/player/ONE.exe"
        );

        history
            .used("/Applications/IINA.app", "macos")
            .await
            .unwrap();
        history
            .used("/Applications/VLC.app", "macos")
            .await
            .unwrap();
        assert_eq!(
            history.macos(),
            vec![
                "/Applications/VLC.app".to_string(),
                "/Applications/IINA.app".to_string()
            ]
        );

        let error = history
            .used("relative/player.exe", "windows")
            .await
            .unwrap_err();
        assert_eq!(error.message, "播放器路径无效");
        let error = history
            .used("/Applications/VLC", "macos")
            .await
            .unwrap_err();
        assert_eq!(error.message, "播放器路径无效");
    }
}
