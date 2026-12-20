//! Port of `lib/domain/github_update.dart`.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::sync::OnceLock;

use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::error::{AppError, AppResult};
use crate::remote_control::{https_uri, RemoteUpdate};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseVersion {
    pub parts: Vec<i64>,
    pub build: Option<i64>,
}

impl ReleaseVersion {
    pub fn new(parts: Vec<i64>, build: Option<i64>) -> Self {
        Self { parts, build }
    }

    pub fn core(&self) -> String {
        self.parts
            .iter()
            .map(|part| part.to_string())
            .collect::<Vec<_>>()
            .join(".")
    }

    pub fn parse(value: &str) -> Option<Self> {
        if value.chars().count() > 128 {
            return None;
        }
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| {
            Regex::new(
                r"(?i)^v?(\d+)\.(\d+)(?:\.(\d+))?(?:\+([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?$",
            )
            .unwrap()
        });
        let captures = re.captures(value.trim())?;
        let mut parts = Vec::with_capacity(3);
        for index in 1..=3 {
            let text = captures
                .get(index)
                .map(|m| m.as_str())
                .unwrap_or("0");
            let part = text.parse::<i64>().ok()?;
            if part > 2_147_483_647 {
                return None;
            }
            parts.push(part);
        }
        let metadata = captures.get(4).map(|m| m.as_str());
        let mut build = None;
        if let Some(metadata) = metadata {
            static DIGITS: OnceLock<Regex> = OnceLock::new();
            let digits = DIGITS.get_or_init(|| Regex::new(r"^\d+$").unwrap());
            if digits.is_match(metadata) {
                let parsed = metadata.parse::<i64>().ok()?;
                if parsed <= 0 || parsed > 2_147_483_647 {
                    return None;
                }
                build = Some(parsed);
            }
        }
        Some(Self { parts, build })
    }

    pub fn compare_to(&self, other: &Self) -> Ordering {
        for index in 0..self.parts.len().min(other.parts.len()) {
            let result = self.parts[index].cmp(&other.parts[index]);
            if result != Ordering::Equal {
                return result;
            }
        }
        Ordering::Equal
    }
}

impl Ord for ReleaseVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.compare_to(other)
    }
}

impl PartialOrd for ReleaseVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub struct GitHubReleaseParser;

struct AssetCandidate {
    name: String,
    url: Url,
    score: i64,
    build: i64,
    digest: String,
    size: i64,
}

fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() > max {
        value.chars().take(max).collect()
    } else {
        value.to_string()
    }
}

fn percent_decode_segment(segment: &str) -> Option<String> {
    percent_encoding::percent_decode_str(segment)
        .decode_utf8()
        .ok()
        .map(|value| value.into_owned())
}

impl GitHubReleaseParser {
    pub fn newer_than(update: &RemoteUpdate, current_version: &str, current_build: i64) -> bool {
        let Some(release) = ReleaseVersion::parse(&update.version) else {
            return false;
        };
        let Some(current) = ReleaseVersion::parse(current_version) else {
            return false;
        };
        let comparison = release.compare_to(&current);
        if comparison == Ordering::Less {
            return false;
        }
        if update.build > 0 {
            return update.build > current_build;
        }
        comparison == Ordering::Greater
    }

    pub fn parse(
        text: &str,
        repository: &str,
        platform: &str,
        architecture: &str,
    ) -> AppResult<Option<RemoteUpdate>> {
        let json: Value = serde_json::from_str(text)?;
        let Some(object) = json.as_object() else {
            return Err(AppError::new("GitHub 版本信息格式有误"));
        };
        let shape_ok = matches!(object.get("draft"), Some(Value::Bool(_)))
            && matches!(object.get("prerelease"), Some(Value::Bool(_)))
            && matches!(object.get("tag_name"), Some(Value::String(_)))
            && matches!(object.get("assets"), Some(Value::Array(_)));
        if !shape_ok {
            return Err(AppError::new("GitHub 版本信息格式有误"));
        }
        if object.get("draft").and_then(|v| v.as_bool()) == Some(true)
            || object.get("prerelease").and_then(|v| v.as_bool()) == Some(true)
        {
            return Ok(None);
        }
        let tag = object
            .get("tag_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let Some(version) = ReleaseVersion::parse(&tag) else {
            return Ok(None);
        };
        let assets_value = object.get("assets").and_then(|v| v.as_array()).unwrap();
        let mut candidates: Vec<AssetCandidate> = Vec::new();
        for asset in assets_value {
            let Some(asset) = asset.as_object() else {
                continue;
            };
            let Some(name) = asset.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(download_url) = asset.get("browser_download_url").and_then(|v| v.as_str())
            else {
                continue;
            };
            let state_ok = match asset.get("state") {
                None | Some(Value::Null) => true,
                Some(Value::String(state)) => state == "uploaded",
                _ => false,
            };
            if !state_ok {
                continue;
            }
            if name.is_empty() || name.chars().count() > 300 {
                continue;
            }
            let Some(score) = Self::asset_score(name, platform, architecture) else {
                continue;
            };
            let Ok(url) = https_uri(download_url) else {
                continue;
            };
            let Some(raw_segments) = url.path_segments() else {
                continue;
            };
            let mut parts: Vec<String> = Vec::new();
            let mut decode_failed = false;
            for segment in raw_segments {
                match percent_decode_segment(segment) {
                    Some(decoded) => parts.push(decoded),
                    None => {
                        decode_failed = true;
                        break;
                    }
                }
            }
            if decode_failed {
                continue;
            }
            let repository_matches = parts.len() >= 2
                && format!("{}/{}", parts[0], parts[1]).to_lowercase()
                    == repository.to_lowercase();
            if url.host_str() != Some("github.com")
                || url.port().map(|port| port != 443).unwrap_or(false)
                || url.query().is_some()
                || url.fragment().is_some()
                || parts.len() != 6
                || !repository_matches
                || parts[2] != "releases"
                || parts[3] != "download"
                || parts[4] != tag
                || parts[5] != name
            {
                continue;
            }
            let named_version = named_version(name);
            let named = named_version
                .as_deref()
                .and_then(ReleaseVersion::parse);
            if named_version.is_some() {
                let mismatch = match &named {
                    None => true,
                    Some(named) => {
                        named.compare_to(&version) != Ordering::Equal
                            || (named.build.is_some()
                                && version.build.is_some()
                                && named.build != version.build)
                    }
                };
                if mismatch {
                    continue;
                }
            }
            let build = version
                .build
                .or_else(|| named.as_ref().and_then(|value| value.build))
                .unwrap_or(0);
            let digest = match asset.get("digest") {
                Some(Value::String(digest)) if sha256_digest_regex().is_match(digest) => {
                    digest[7..].to_lowercase()
                }
                _ => String::new(),
            };
            let size = match asset.get("size") {
                Some(Value::Number(number)) if number.as_i64().map(|v| v > 0).unwrap_or(false) => {
                    number.as_i64().unwrap_or(0)
                }
                _ => 0,
            };
            candidates.push(AssetCandidate {
                name: name.to_string(),
                url,
                score,
                build,
                digest,
                size,
            });
        }
        if candidates.is_empty() {
            return Ok(None);
        }
        candidates.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.build.cmp(&a.build))
                .then_with(|| a.name.cmp(&b.name))
        });
        let selected = &candidates[0];
        let notes = match object.get("body") {
            Some(Value::String(body)) => truncate_chars(body, 8000),
            _ => String::new(),
        };
        let release_key = format!(
            "github:{}:{platform}:{architecture}:{}+{}",
            repository.to_lowercase(),
            version.core(),
            selected.build
        );
        Ok(Some(
            RemoteUpdate::new(
                version.core(),
                selected.build,
                selected.url.clone(),
                notes,
            )
            .with_package_sha256(selected.digest.clone())
            .with_package_size(selected.size)
            .with_release_key(Some(release_key)),
        ))
    }

    /// Older releases can provide the same checksum file generated by our
    /// release workflow. Match the exact selected asset; never guess a digest.
    pub fn checksum_url(text: &str, package: &Url) -> AppResult<Option<Url>> {
        let json: Value = serde_json::from_str(text)?;
        let Some(object) = json.as_object() else {
            return Ok(None);
        };
        let Some(assets) = object.get("assets").and_then(|v| v.as_array()) else {
            return Ok(None);
        };
        for asset in assets {
            let Some(asset) = asset.as_object() else {
                continue;
            };
            if asset.get("name").and_then(|v| v.as_str()) != Some("SHA256SUMS.txt") {
                continue;
            }
            let Some(download_url) = asset.get("browser_download_url").and_then(|v| v.as_str())
            else {
                continue;
            };
            let state_ok = match asset.get("state") {
                None | Some(Value::Null) => true,
                Some(Value::String(state)) => state == "uploaded",
                _ => false,
            };
            if !state_ok {
                continue;
            }
            let Some(raw_segments) = package.path_segments() else {
                continue;
            };
            let mut segments: Vec<String> = Vec::new();
            let mut decode_failed = false;
            for segment in raw_segments {
                match percent_decode_segment(segment) {
                    Some(decoded) => segments.push(decoded),
                    None => {
                        decode_failed = true;
                        break;
                    }
                }
            }
            if decode_failed {
                continue;
            }
            let mut expected = package.clone();
            let Ok(mut builder) = expected.path_segments_mut() else {
                continue;
            };
            builder.clear();
            for segment in segments.iter().take(5) {
                builder.push(segment);
            }
            builder.push("SHA256SUMS.txt");
            drop(builder);
            if download_url == expected.as_str() {
                return Ok(Some(expected));
            }
        }
        Ok(None)
    }

    pub fn checksum_for(text: &str, file_name: &str) -> AppResult<String> {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| Regex::new(r"^([0-9a-fA-F]{64}) [ *](.+)$").unwrap());
        let mut digests: HashSet<String> = HashSet::new();
        for line in text.split(|c| c == '\n' || c == '\r') {
            if let Some(captures) = re.captures(line) {
                if captures.get(2).map(|m| m.as_str()) == Some(file_name) {
                    if let Some(digest) = captures.get(1) {
                        digests.insert(digest.as_str().to_lowercase());
                    }
                }
            }
        }
        if digests.len() > 1 {
            return Err(AppError::new("安装包校验清单存在冲突"));
        }
        Ok(digests.into_iter().next().unwrap_or_default())
    }

    fn asset_score(name: &str, platform: &str, architecture: &str) -> Option<i64> {
        let lower = name.to_lowercase();
        let kind: i64 = if platform == "android" {
            if !lower.ends_with(".apk") {
                return None;
            }
            1
        } else if platform == "windows" {
            if lower.ends_with(".exe") {
                5
            } else if lower.ends_with(".msi") {
                4
            } else if lower.ends_with(".msix") || lower.ends_with(".msixbundle") {
                3
            } else if lower.ends_with(".zip")
                && windows_zip_regex().is_match(&lower)
            {
                1
            } else {
                return None;
            }
        } else if platform == "macos" {
            if mac_test_regex().is_match(&lower) {
                return None;
            }
            if !mac_platform_regex().is_match(&lower) {
                return None;
            }
            if lower.ends_with(".dmg") {
                5
            } else if lower.ends_with(".zip") {
                1
            } else {
                return None;
            }
        } else {
            return None;
        };
        let mut declared: HashSet<&'static str> = HashSet::new();
        if fancy_matches(arm64_regex(), &lower) {
            declared.insert("arm64");
        }
        if fancy_matches(x64_regex(), &lower) {
            declared.insert("x64");
        }
        if fancy_matches(arm_regex(), &lower) {
            declared.insert("arm");
        }
        if fancy_matches(x86_regex(), &lower) {
            declared.insert("x86");
        }
        if !declared.is_empty() && !declared.contains(architecture) {
            return None;
        }
        let architecture_rank = if declared.contains(architecture) {
            3
        } else if universal_regex().is_match(&lower) {
            2
        } else {
            1
        };
        Some(architecture_rank * 10 + kind)
    }
}

fn named_version(name: &str) -> Option<String> {
    static RE: OnceLock<FancyRegex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        FancyRegex::new(
            r"(?i)(?:^|[-_ ])v?(\d+\.\d+\.\d+(?:\+\d+)?)(?=[-_. ]|$)",
        )
        .unwrap()
    });
    re.captures(name)
        .ok()
        .flatten()
        .and_then(|captures| captures.get(1).map(|m| m.as_str().to_string()))
}

fn sha256_digest_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^sha256:[0-9a-fA-F]{64}$").unwrap())
}

fn windows_zip_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|[-_. ])(?:windows|win(?:32|64)?)(?:[-_. ]|$)").unwrap())
}

fn mac_test_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|[-_. ])test(?:[-_. ]|$)").unwrap())
}

fn mac_platform_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|[-_. ])(?:macos|darwin|mac)(?:[-_. ]|$)").unwrap())
}

fn universal_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:universal|all[-_]?abi|all[-_]?arch)").unwrap())
}

fn arm64_regex() -> &'static FancyRegex {
    static RE: OnceLock<FancyRegex> = OnceLock::new();
    RE.get_or_init(|| {
        FancyRegex::new(
            r"(?<![a-z0-9])(?:arm64(?:[-_]v8a)?|aarch64)(?![a-z0-9])",
        )
        .unwrap()
    })
}

fn x64_regex() -> &'static FancyRegex {
    static RE: OnceLock<FancyRegex> = OnceLock::new();
    RE.get_or_init(|| {
        FancyRegex::new(
            r"(?<![a-z0-9])(?:x86[-_]64|x64|amd64|win64)(?![a-z0-9])",
        )
        .unwrap()
    })
}

fn arm_regex() -> &'static FancyRegex {
    static RE: OnceLock<FancyRegex> = OnceLock::new();
    RE.get_or_init(|| {
        FancyRegex::new(
            r"(?<![a-z0-9])(?:armeabi(?:[-_]v7a)?|armv7a?|arm32|arm)(?![a-z0-9])",
        )
        .unwrap()
    })
}

fn x86_regex() -> &'static FancyRegex {
    static RE: OnceLock<FancyRegex> = OnceLock::new();
    RE.get_or_init(|| {
        FancyRegex::new(
            r"(?<![a-z0-9])(?:x86(?![-_]64)|ia32|i[3-6]86|win32)(?![a-z0-9])",
        )
        .unwrap()
    })
}

fn fancy_matches(re: &FancyRegex, text: &str) -> bool {
    re.is_match(text).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions() {
        let version = ReleaseVersion::parse("v2.4.5+245").unwrap();
        assert_eq!(version.core(), "2.4.5");
        assert_eq!(version.build, Some(245));
        let short = ReleaseVersion::parse("1.2").unwrap();
        assert_eq!(short.parts, vec![1, 2, 0]);
        assert_eq!(short.build, None);
        assert!(ReleaseVersion::parse("not-a-version").is_none());
        assert!(ReleaseVersion::parse("1.2.3+0").is_none());
        let a = ReleaseVersion::parse("2.4.5").unwrap();
        let b = ReleaseVersion::parse("2.4.4").unwrap();
        assert_eq!(a.compare_to(&b), Ordering::Greater);
    }

    #[test]
    fn parses_github_release_and_selects_asset() {
        let text = r#"{
            "draft": false,
            "prerelease": false,
            "tag_name": "v2.4.5+245",
            "body": "notes",
            "assets": [
                {
                    "name": "wenxi-2.4.5-android-arm64.apk",
                    "browser_download_url": "https://github.com/z7786/wenxi/releases/download/v2.4.5+245/wenxi-2.4.5-android-arm64.apk",
                    "state": "uploaded",
                    "size": 1234,
                    "digest": "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                },
                {
                    "name": "wenxi-2.4.5-android-x64.apk",
                    "browser_download_url": "https://github.com/z7786/wenxi/releases/download/v2.4.5+245/wenxi-2.4.5-android-x64.apk",
                    "state": "uploaded",
                    "size": 100
                }
            ]
        }"#;
        let update = GitHubReleaseParser::parse(text, "z7786/wenxi", "android", "arm64")
            .unwrap()
            .unwrap();
        assert_eq!(update.version, "2.4.5");
        assert_eq!(update.build, 245);
        assert_eq!(update.package_size, 1234);
        assert_eq!(
            update.package_sha256,
            "a".repeat(64)
        );
        assert_eq!(
            update.release_key.as_deref(),
            Some("github:z7786/wenxi:android:arm64:2.4.5+245")
        );
        assert!(GitHubReleaseParser::newer_than(&update, "2.4.4", 200));
        assert!(!GitHubReleaseParser::newer_than(&update, "2.4.5", 245));
    }

    #[test]
    fn parses_checksums() {
        let text = format!(
            "{}  app.apk\n{} *other.apk\n",
            "A".repeat(64),
            "B".repeat(64)
        );
        assert_eq!(
            GitHubReleaseParser::checksum_for(&text, "app.apk").unwrap(),
            "a".repeat(64)
        );
        let conflicting = format!(
            "{}  app.apk\n{}  app.apk\n",
            "A".repeat(64),
            "B".repeat(64)
        );
        assert!(GitHubReleaseParser::checksum_for(&conflicting, "app.apk").is_err());
    }

    #[test]
    fn checksum_url_matches_exact_asset() {
        let package = Url::parse(
            "https://github.com/z7786/wenxi/releases/download/v2.4.5/wenxi-2.4.5.apk",
        )
        .unwrap();
        let text = r#"{
            "assets": [
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/z7786/wenxi/releases/download/v2.4.5/SHA256SUMS.txt",
                    "state": "uploaded"
                }
            ]
        }"#;
        let url = GitHubReleaseParser::checksum_url(text, &package)
            .unwrap()
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://github.com/z7786/wenxi/releases/download/v2.4.5/SHA256SUMS.txt"
        );
    }
}
