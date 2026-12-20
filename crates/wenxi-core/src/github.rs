//! Port of `lib/domain/github.dart`: durable GitHub browser coordinates and
//! GitHub link recognition.

use base64::Engine;
use regex::Regex;

use crate::error::{require, AppError, AppResult};
use crate::json::{as_json, Json, JsonExt};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHubNodeKind {
    Account,
    Owner,
    Repository,
    Branches,
    Code,
    Releases,
    Release,
    File,
    Asset,
    Archive,
}

impl GitHubNodeKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Owner => "owner",
            Self::Repository => "repository",
            Self::Branches => "branches",
            Self::Code => "code",
            Self::Releases => "releases",
            Self::Release => "release",
            Self::File => "file",
            Self::Asset => "asset",
            Self::Archive => "archive",
        }
    }

    pub fn from_name(value: &str) -> Option<Self> {
        Some(match value {
            "account" => Self::Account,
            "owner" => Self::Owner,
            "repository" => Self::Repository,
            "branches" => Self::Branches,
            "code" => Self::Code,
            "releases" => Self::Releases,
            "release" => Self::Release,
            "file" => Self::File,
            "asset" => Self::Asset,
            "archive" => Self::Archive,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubLocation {
    pub kind: GitHubNodeKind,
    pub owner: String,
    pub repo: String,
    pub r#ref: String,
    pub path: String,
    pub release_id: String,
    pub asset_id: String,
    pub branch: bool,
    pub writable: bool,
}

impl GitHubLocation {
    pub fn new(kind: GitHubNodeKind, owner: impl Into<String>) -> Self {
        Self {
            kind,
            owner: owner.into(),
            repo: String::new(),
            r#ref: String::new(),
            path: String::new(),
            release_id: String::new(),
            asset_id: String::new(),
            branch: true,
            writable: false,
        }
    }

    pub fn repository(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }

    pub fn is_code(&self) -> bool {
        matches!(self.kind, GitHubNodeKind::Code | GitHubNodeKind::File)
    }

    pub fn is_code_item(&self) -> bool {
        self.is_code() && !self.path.is_empty() && self.branch && self.writable
    }

    pub fn id(&self) -> String {
        let mut map = serde_json::Map::new();
        map.insert("k".into(), json!(self.kind.name()));
        map.insert("o".into(), json!(self.owner));
        if !self.repo.is_empty() {
            map.insert("r".into(), json!(self.repo));
        }
        if !self.r#ref.is_empty() {
            map.insert("b".into(), json!(self.r#ref));
        }
        if !self.path.is_empty() {
            map.insert("p".into(), json!(self.path));
        }
        if !self.release_id.is_empty() {
            map.insert("l".into(), json!(self.release_id));
        }
        if !self.asset_id.is_empty() {
            map.insert("a".into(), json!(self.asset_id));
        }
        if !self.branch {
            map.insert("tag".into(), json!(true));
        }
        if self.writable {
            map.insert("w".into(), json!(true));
        }
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&Value::Object(map)).unwrap_or_default());
        format!("gh1:{encoded}")
    }

    pub fn try_parse(id: &str) -> Option<Self> {
        let rest = id.strip_prefix("gh1:")?;
        if id.len() > 20000 {
            return None;
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(rest)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(rest))
            .ok()?;
        let value: Value = serde_json::from_slice(&bytes).ok()?;
        let j = as_json(&value);
        let kind = GitHubNodeKind::from_name(&j.str("k"))?;
        if !Self::valid_owner(&j.str("o"))
            || (!j.str("r").is_empty() && !Self::valid_repo(&j.str("r")))
            || !Self::valid_path(&j.str("p"))
            || !Self::valid_ref(&j.str("b"))
        {
            return None;
        }
        for key in ["l", "a"] {
            let v = j.str(key);
            if !v.is_empty() && !Regex::new(r"^[1-9][0-9]*$").unwrap().is_match(&v) {
                return None;
            }
        }
        Some(Self {
            kind,
            owner: j.str("o"),
            repo: j.str("r"),
            r#ref: j.str("b"),
            path: j.str("p"),
            release_id: j.str("l"),
            asset_id: j.str("a"),
            branch: !j.boolean("tag"),
            writable: j.boolean("w"),
        })
    }

    pub fn parse(id: &str) -> AppResult<Self> {
        Self::try_parse(id).ok_or_else(|| AppError::new("GitHub 目录信息无效，请重新打开仓库"))
    }

    pub fn valid_owner(value: &str) -> bool {
        Regex::new(r"^[A-Za-z0-9][A-Za-z0-9-]{0,99}$")
            .unwrap()
            .is_match(value)
    }

    pub fn valid_repo(value: &str) -> bool {
        Regex::new(r"^[A-Za-z0-9_.-]{1,100}$").unwrap().is_match(value)
            && value != "."
            && value != ".."
    }

    pub fn valid_path(value: &str) -> bool {
        value.is_empty()
            || (!value.chars().any(|c| c == '\\' || c <= '\u{1f}' || c == '\u{7f}')
                && value
                    .split('/')
                    .all(|p| !p.is_empty() && p != "." && p != ".."))
    }

    pub fn valid_ref(value: &str) -> bool {
        value.is_empty()
            || (Self::valid_path(value)
                && !Regex::new(r"[\s~^:?*\[\\]").unwrap().is_match(value)
                && !value.contains("..")
                && !value.contains("@{"))
    }

    pub fn check_name(name: &str) -> AppResult<()> {
        require(
            !name.trim().is_empty()
                && !name.contains('/')
                && Self::valid_path(name)
                && name.to_lowercase() != ".git",
            "文件名无效，不能包含路径分隔符或使用 .git",
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubLink {
    pub owner: String,
    pub repo: String,
    pub route: String,
    pub tail: Vec<String>,
}

impl GitHubLink {
    pub fn new(
        owner: impl Into<String>,
        repo: impl Into<String>,
        route: impl Into<String>,
        tail: Vec<String>,
    ) -> Self {
        Self { owner: owner.into(), repo: repo.into(), route: route.into(), tail }
    }

    pub fn is_raw_file(uri: &url::Url) -> bool {
        if uri.scheme() != "https" || uri.port() != Some(443) {
            return false;
        }
        if !uri.username().is_empty() || uri.password().is_some() {
            return false;
        }
        let segments: Vec<&str> = uri.path_segments().map(|s| s.collect()).unwrap_or_default();
        let host_ok = uri.host_str() == Some("raw.githubusercontent.com")
            || (uri.host_str() == Some("github.com")
                && segments.len() >= 5
                && segments[2] == "raw");
        host_ok && Self::parse(uri).map(|l| l.route == "blob").unwrap_or(false)
    }

    pub fn is_release_asset(&self) -> bool {
        self.route == "releases"
            && ((self.tail.len() >= 3 && self.tail[0] == "download")
                || (self.tail.len() == 3 && self.tail[0] == "latest" && self.tail[1] == "download"))
    }

    pub fn parse(uri: &url::Url) -> Option<Self> {
        if !uri.username().is_empty() || uri.password().is_some() {
            return None;
        }
        if !matches!(uri.scheme(), "http" | "https") {
            return None;
        }
        if let Some(port) = uri.port() {
            if port != 80 && port != 443 {
                return None;
            }
        }
        let host = uri.host_str()?.to_lowercase();
        let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
        let parts: Vec<String> = uri
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).map(str::to_string).collect())
            .unwrap_or_default();
        if parts.is_empty() || !GitHubLocation::valid_owner(&parts[0]) {
            return None;
        }
        let reserved = [
            "login", "logout", "signup", "settings", "search", "explore", "marketplace",
            "features", "topics", "collections", "sponsors", "notifications", "new", "about",
            "pricing", "enterprise", "security", "site", "apps", "organizations",
        ];
        if reserved.contains(&parts[0].to_lowercase().as_str()) {
            return None;
        }
        if host == "github.com"
            && parts[0] == "orgs"
            && (parts.len() == 2 || (parts.len() == 3 && parts[2] == "repositories"))
            && GitHubLocation::valid_owner(&parts[1])
        {
            return Some(Self::new(&parts[1], "", "owner", vec![]));
        }
        if host == "github.com" && parts.len() == 1 {
            return Some(Self::new(&parts[0], "", "owner", vec![]));
        }
        if parts.len() < 2 {
            return None;
        }
        let repo = parts[1].trim_end_matches(".git");
        if !GitHubLocation::valid_repo(repo) {
            return None;
        }
        if host == "raw.githubusercontent.com" {
            return if parts.len() >= 4 {
                Some(Self::new(&parts[0], repo, "blob", parts[2..].to_vec()))
            } else {
                None
            };
        }
        if host == "codeload.github.com" {
            return if parts.len() >= 4 && parts[2] == "zip" {
                Some(Self::new(&parts[0], repo, "archive", parts[3..].to_vec()))
            } else {
                None
            };
        }
        if host != "github.com" {
            return None;
        }
        if parts.len() == 2 {
            return Some(Self::new(&parts[0], repo, "repository", vec![]));
        }
        let route = parts[2].clone();
        let tail = parts[3..].to_vec();
        if matches!(route.as_str(), "tree" | "blob" | "raw") && !tail.is_empty() {
            return Some(Self::new(
                &parts[0],
                repo,
                if route == "tree" { "tree" } else { "blob" },
                tail,
            ));
        }
        if route == "releases"
            && (tail.is_empty()
                || (tail.len() == 1 && tail[0] == "latest")
                || (tail.len() == 3 && tail[0] == "latest" && tail[1] == "download")
                || (tail.len() >= 2
                    && matches!(tail[0].as_str(), "tag" | "download" | "expanded_assets")))
        {
            return Some(Self::new(&parts[0], repo, route, tail));
        }
        if route == "archive" && !tail.is_empty() && tail.last().unwrap().ends_with(".zip") {
            return Some(Self::new(&parts[0], repo, route, tail));
        }
        None
    }
}

/// JSON helper for GitHub location-like values.
pub fn github_json(location: &GitHubLocation) -> Json {
    as_json(&json!({
        "kind": location.kind.name(),
        "owner": location.owner,
        "repo": location.repo,
        "ref": location.r#ref,
        "path": location.path,
        "releaseId": location.release_id,
        "assetId": location.asset_id,
    }))
}
