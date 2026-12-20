//! Port of `lib/domain/c139_passcode.dart`.

use std::sync::OnceLock;

use fancy_regex::Regex;
use regex::Regex as RRegex;

use crate::models::{CloudPlatform, LinkKind, ParsedLink};

fn re(pattern: &'static str) -> &'static Regex {
    let mut cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = cache.lock().unwrap();
    if let Some(found) = guard.get(pattern) {
        return found;
    }
    let compiled: &'static Regex = Box::leak(Box::new(Regex::new(pattern).unwrap()));
    guard.insert(pattern, compiled);
    compiled
}

static CACHE: OnceLock<std::sync::Mutex<std::collections::HashMap<&'static str, &'static Regex>>> =
    OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C139Passcode {
    pub code: String,
    pub password: Option<String>,
}

impl C139Passcode {
    pub fn new(code: impl Into<String>, password: Option<String>) -> Self {
        Self { code: code.into(), password }
    }

    pub fn code_type(&self) -> i32 {
        if re(r"^[\u4e00-\u9fa5]{9}$").is_match(&self.code).unwrap_or(false) {
            2
        } else {
            1
        }
    }

    pub fn parse(text: &str, allow_chinese_text: bool) -> Option<Self> {
        if text.len() > 2000 {
            return None;
        }
        let symbolic = text.contains("/*");
        let pattern = if symbolic {
            re(r"/\*([^\r\n]*?):/")
        } else {
            re(r"(?<![\u4e00-\u9fa5])([\u4e00-\u9fa5]{9})(?![\u4e00-\u9fa5])")
        };
        let mut candidates = std::collections::BTreeSet::new();
        for caps in pattern.captures_iter(text).flatten() {
            if let Some(m) = caps.get(1) {
                candidates.insert(m.as_str().to_string());
            }
        }
        if candidates.len() != 1 {
            return None;
        }
        let code = candidates.into_iter().next().unwrap();
        if code.is_empty()
            || code.len() > 128
            || code.chars().any(|c| c <= '\u{1f}')
        {
            return None;
        }
        let remaining = if symbolic {
            text.replace(&format!("/*{code}:/"), "")
        } else {
            text.replace(&code, "")
        };
        if !symbolic && !allow_chinese_text {
            let other_command = RRegex::new(r"^(?:咐置.*叩苓|[觸触].*就[緒绪])$").unwrap();
            if other_command.is_match(&code) {
                return None;
            }
            let excluded = RRegex::new(r"(?i)夸克|迅雷|UC\s*网盘").unwrap();
            if excluded.is_match(text) {
                return None;
            }
            let label = RRegex::new(r"移动云盘|和彩云").unwrap();
            let password_re = re(
                r"(?:提取码|访问码|密码)\s*(?:为|是)?\s*[:：=]?\s*[【\[(（]?\s*([A-Za-z0-9]{4,8})(?![A-Za-z0-9])",
            );
            let wrapping = RRegex::new(
                r#"(?i)[\s\u{200b}\u{feff}"'“”‘’「」『』【】\[\]（）(),，。!！:：;；/]+"#,
            )
            .unwrap();
            let stripped = password_re.replace_all(&remaining, "").to_string();
            let stripped = wrapping.replace_all(&stripped, "").to_string();
            if !label.is_match(text) && !stripped.is_empty() {
                return None;
            }
        }
        let explicit = re(
            r"(?:提取码|访问码|密码)\s*(?:为|是)?\s*[:：=]?\s*[【\[(（]?\s*([A-Za-z0-9]{4,8})(?![A-Za-z0-9])",
        )
        .captures(&remaining)
        .ok()
        .flatten()
        .and_then(|c| c.get(1).map(|m| m.as_str().to_string()));
        let inferred = RRegex::new(r"[a-zA-Z0-9]{4,8}")
            .unwrap()
            .find(&remaining)
            .map(|m| m.as_str().to_string())
            .filter(|v| !v.contains("http"));
        let password = explicit.or(inferred);
        Some(Self { code, password })
    }

    pub fn to_link(&self, source: &str) -> ParsedLink {
        let mut url = url::Url::parse("https://yun.139.com/shareweb/").unwrap();
        url.query_pairs_mut().append_pair("linkCode", &self.code);
        ParsedLink::new(source, url.to_string(), LinkKind::CloudShare)
            .with_platform(Some(CloudPlatform::C139))
            .with_share_id(Some(self.code.clone()))
            .with_passcode(self.password.clone())
    }

    pub fn from_link(link: &ParsedLink) -> Option<Self> {
        if link.platform != Some(CloudPlatform::C139) {
            return None;
        }
        let uri = url::Url::parse(&link.url).ok()?;
        let mut code = None;
        for (k, v) in uri.query_pairs() {
            if k == "linkCode" {
                code = Some(v.to_string());
                break;
            }
        }
        let code = code.filter(|c| !c.is_empty())?;
        Some(Self { code, password: link.passcode.clone() })
    }
}
