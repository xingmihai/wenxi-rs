//! Port of `lib/domain/links.dart`: link recognition and normalization.

use std::collections::HashMap;
use std::sync::OnceLock;

use fancy_regex::Regex as FancyRegex;
use regex::Regex;

use crate::aliyun_share::AliyunShareLink;
use crate::c139_passcode::C139Passcode;
use crate::ed2k::Ed2kLink;
use crate::error::{require, AppError, AppResult};
use crate::github::GitHubLink;
use crate::link_obfuscation::LinkObfuscation;
use crate::models::{
    CloudPlatform, LinkKind, ParsedLink, UnsupportedCloudPlatform, LANZOU_HOST_PATTERN,
    PAN123_HOST_PATTERN, SUBDOMAIN_HOST_PATTERN,
};

fn fancy(pattern: &'static str) -> &'static FancyRegex {
    static CACHE: OnceLock<std::sync::Mutex<HashMap<&'static str, &'static FancyRegex>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap();
    if let Some(found) = guard.get(pattern) {
        return found;
    }
    let compiled: &'static FancyRegex = Box::leak(Box::new(FancyRegex::new(pattern).unwrap()));
    guard.insert(pattern, compiled);
    compiled
}

fn re(pattern: &'static str) -> &'static Regex {
    static CACHE: OnceLock<std::sync::Mutex<HashMap<&'static str, &'static Regex>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap();
    if let Some(found) = guard.get(pattern) {
        return found;
    }
    let compiled: &'static Regex = Box::leak(Box::new(Regex::new(pattern).unwrap()));
    guard.insert(pattern, compiled);
    compiled
}

const TAIL: &str = r#"[^\s<>"'，。；！、【】《》「」“”‘’\u3000\u200b]+"#;

fn known_hosts_pattern() -> String {
    let mut hosts: Vec<String> = Vec::new();
    for platform in CloudPlatform::ALL {
        for host in platform.hosts() {
            hosts.push(regex::escape(host));
        }
    }
    for platform in [
        UnsupportedCloudPlatform::Aliyun,
        UnsupportedCloudPlatform::Guangya,
        UnsupportedCloudPlatform::Weiyun,
    ] {
        for host in platform.hosts() {
            hosts.push(regex::escape(host));
        }
    }
    hosts.join("|")
}

fn urls_re() -> &'static Regex {
    let pattern: &'static str = Box::leak(format!(r#"(?i)https?\\?://{TAIL}"#).into_boxed_str());
    re(pattern)
}

fn bare_re() -> &'static FancyRegex {
    let known = known_hosts_pattern();
    let pattern = format!(
        r"(?i)(?<![A-Za-z0-9./_@%删-])(?:{SUBDOMAIN_HOST_PATTERN}(?:{known})|{LANZOU_HOST_PATTERN}|{PAN123_HOST_PATTERN})/{TAIL}"
    );
    fancy(Box::leak(pattern.into_boxed_str()))
}

fn magnets_re() -> &'static Regex {
    re(r"(?i)magnet:\?xt=urn:btih:[A-Za-z0-9]+[^\s<>\u3000]*")
}

fn ed2k_re() -> &'static Regex {
    re(r"(?i)ed2k://\|file\|[^|\r\n]+\|[0-9]+\|[a-f0-9]{32}\|(?:[^|\s]*\|)*/(?:\|sources,[^|\s]+\|/)?|ed2k://%7cfile%7c[^\s<>]+")
}

fn code_re() -> &'static FancyRegex {
    fancy(r"(?i)(?:提取码|访问码|密码|口令|(?<![A-Za-z0-9_])pwd)\s*(?:为|是)?\s*[:：=]?\s*[【\[(（]?\s*([A-Za-z0-9]{1,12})")
}

fn lanzou_code_label_re() -> &'static FancyRegex {
    fancy(r"(?i)(?<!/)(?:提取码|访问码|密码|口令)\s*(?:为|是)?\s*[:：=]?\s*[【\[(（]?\s*[A-Za-z0-9]{1,12}")
}

fn raw_code_re() -> &'static Regex {
    re(r"(?i)[?&](?:pwd|pass|passcode|password)=([A-Za-z0-9]{4})")
}

fn raw_lanzou_code_re() -> &'static Regex {
    re(r"(?i)[?&](?:pwd|pass|passcode|password)=([A-Za-z0-9]{1,12})")
}

fn code_whitespace_re() -> &'static Regex {
    re(r"[\s\u3000\u00a0]+")
}

fn legacy_code_re() -> &'static Regex {
    re(r"^[A-Za-z0-9]{1,12}$")
}

fn punctuation_re() -> &'static Regex {
    re("[。，,；;！!)）\\]】}》\"'’\u{3000}]+$")
}

fn tianyi_copy_starts_re() -> &'static FancyRegex {
    let mut starts: Vec<String> = Vec::new();
    for value in ["(", "（", "访", "提", "密", "口"] {
        starts.push(regex::escape(value));
        starts.push(regex::escape(&percent_encode_component(value)));
    }
    let pattern = format!("(?i){}", starts.join("|"));
    fancy(Box::leak(pattern.into_boxed_str()))
}

fn tianyi_copy_label_re() -> &'static Regex {
    re(r"^[（(]?\s*(?:访问码|提取码|密码|口令)\s*(?:为|是)?\s*[:：=]?\s*([A-Za-z0-9]{4})\s*[)）]?$")
}

fn percent_encode_component(input: &str) -> String {
    crate::ed2k::encode_component(input)
}

fn decode_query_component(value: &str) -> Option<String> {
    let replaced = value.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_params(query: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.to_lowercase(), v.into_owned()))
        .collect()
}

fn parse_route(fragment: &str) -> Option<url::Url> {
    let base = "https://route.invalid";
    if fragment.starts_with('/') {
        url::Url::parse(&format!("{base}{fragment}")).ok()
    } else {
        url::Url::parse(&format!("{base}/?{fragment}")).ok()
    }
}

fn parts(uri: &url::Url) -> Vec<url::Url> {
    let fragment = uri.fragment().unwrap_or("");
    let mut out = vec![uri.clone()];
    if let Some(route) = parse_route(fragment) {
        out.push(route);
    }
    out
}

fn path_id(parts: &[url::Url], pattern: &str) -> Option<String> {
    let expr = fancy_regex::Regex::new(&format!("{pattern}(?=/|$)")).ok()?;
    for part in parts {
        if let Ok(Some(caps)) = expr.captures(part.path()) {
            if let Some(m) = caps.get(1) {
                return Some(m.as_str().to_string());
            }
        }
    }
    None
}

fn query_id(parts: &[url::Url], key: &str) -> Option<String> {
    let valid = Regex::new(r"^[A-Za-z0-9_-]+$").unwrap();
    for part in parts {
        for field in part.query().unwrap_or("").split('&') {
            let Some((k, v)) = field.split_once('=') else {
                continue;
            };
            if k != key {
                continue;
            }
            if let Some(decoded) = decode_query_component(v) {
                if valid.is_match(&decoded) {
                    return Some(decoded);
                }
            }
        }
    }
    None
}

pub struct LinkParser;

#[derive(Debug, Clone)]
struct LinkCandidate {
    start: usize,
    end: usize,
    has_embedded_code: bool,
    link: ParsedLink,
}

impl LinkParser {
    pub fn normalize(input: &str) -> AppResult<String> {
        let mut value = LinkObfuscation::clean_url(input.trim());
        // Markdown can escape the scheme colon; preserve all other URL bytes.
        if let Some(caps) = re(r"(?i)^(https?)\\://").captures(&value) {
            let scheme = caps.get(1).unwrap().as_str().to_string();
            value = format!("{scheme}://{}", &value[caps.get(0).unwrap().end()..]);
        }
        require(!value.is_empty(), "请输入链接")?;
        require(
            !value.chars().any(|c| c <= ' ' || c == '\u{7f}'),
            "链接包含空格或控制字符",
        )?;
        if !re(r"^[A-Za-z][A-Za-z0-9+.-]*://").is_match(&value) {
            value = format!("https://{value}");
        }
        let uri = url::Url::parse(&value).ok();
        require(
            uri.as_ref()
                .map(|u| matches!(u.scheme(), "http" | "https"))
                .unwrap_or(false),
            "仅支持 HTTP 或 HTTPS 链接",
        )?;
        let uri = uri.unwrap();
        require(!uri.host_str().unwrap_or("").is_empty(), "链接缺少域名")?;
        require(
            uri.username().is_empty() && uri.password().is_none(),
            "链接中不能包含用户名或密码",
        )?;
        require(
            !fancy(r"%(?![0-9a-fA-F]{2})").is_match(&value).unwrap_or(false),
            "链接转义格式错误",
        )?;
        // Change only scheme/host. Keep signed paths, escapes and query order byte-for-byte.
        let prefix = re(r"^([^:]+)://([^/?#]+)").captures(&value).unwrap();
        let scheme = prefix.get(1).unwrap().as_str().to_lowercase();
        let host = prefix.get(2).unwrap().as_str().to_lowercase();
        let rest = &value[prefix.get(0).unwrap().end()..];
        Ok(format!("{scheme}://{host}{rest}"))
    }

    pub fn parse(text: &str) -> Vec<ParsedLink> {
        let cleaned = LinkObfuscation::clean_text(text);
        let links = Self::parse_clean(&cleaned, text);
        if links.is_empty() {
            if let Some(command) = C139Passcode::parse(text, false) {
                return vec![command.to_link(text)];
            }
        }
        links
    }

    fn parse_clean(text: &str, source_text: &str) -> Vec<ParsedLink> {
        // (start, end, matched text)
        let mut matches: Vec<(usize, usize, String)> = Vec::new();
        for m in urls_re().find_iter(text) {
            matches.push((m.start(), m.end(), m.as_str().to_string()));
        }
        for m in bare_re().find_iter(text).flatten() {
            matches.push((m.start(), m.end(), m.as_str().to_string()));
        }
        for m in magnets_re().find_iter(text) {
            matches.push((m.start(), m.end(), m.as_str().to_string()));
        }
        for m in ed2k_re().find_iter(text) {
            matches.push((m.start(), m.end(), m.as_str().to_string()));
        }
        matches.sort_by_key(|m| m.0);

        let mut candidates: Vec<LinkCandidate> = Vec::new();
        let mut end: isize = -1;
        for (start, match_end, raw_match) in matches {
            if (start as isize) < end {
                continue;
            }
            end = match_end as isize;
            let mut raw = punctuation_re().replace(&raw_match, "").to_string();
            if raw.to_lowercase().starts_with("ed2k://") {
                match Ed2kLink::parse(&raw) {
                    Ok(file) => {
                        candidates.push(LinkCandidate {
                            start,
                            end: match_end,
                            has_embedded_code: false,
                            link: ParsedLink {
                                id: crate::models::new_id(),
                                source: raw,
                                url: file.url,
                                kind: LinkKind::Ed2k,
                                platform: None,
                                unsupported_platform: None,
                                share_id: None,
                                passcode: None,
                            },
                        });
                    }
                    Err(_) => continue,
                }
                continue;
            }
            if raw.to_lowercase().starts_with("magnet:") {
                candidates.push(LinkCandidate {
                    start,
                    end: start + raw.len(),
                    has_embedded_code: false,
                    link: ParsedLink::new(raw.clone(), raw, LinkKind::Magnet),
                });
                continue;
            }
            let candidate = (|| -> AppResult<LinkCandidate> {
                let mut url = Self::normalize(&raw)?;
                let mut uri = url::Url::parse(&url)?;
                let platform = uri.host_str().and_then(CloudPlatform::from_host);
                if matches!(
                    platform,
                    Some(
                        CloudPlatform::Github
                            | CloudPlatform::Ctfile
                            | CloudPlatform::Aliyun
                            | CloudPlatform::Tianyi
                            | CloudPlatform::Feijipan
                            | CloudPlatform::Pikpak
                    )
                ) && raw.contains("](")
                {
                    raw = raw[..raw.find("](").unwrap()].to_string();
                    url = Self::normalize(&raw)?;
                    uri = url::Url::parse(&url)?;
                }
                let mut copied_code: Option<String> = None;
                if platform == Some(CloudPlatform::Tianyi) {
                    if let Some((copied_url, copied_passcode)) = Self::tianyi_copied_link(&url) {
                        let drop_chars = url.chars().count() - copied_url.chars().count();
                        let keep = raw.chars().count().saturating_sub(drop_chars);
                        raw = raw.chars().take(keep).collect();
                        url = copied_url;
                        uri = url::Url::parse(&url)?;
                        copied_code = Some(copied_passcode);
                    }
                }
                if platform == Some(CloudPlatform::Feijipan) && raw.ends_with('`') {
                    raw = raw.trim_end_matches('`').to_string();
                    url = Self::normalize(&raw)?;
                    uri = url::Url::parse(&url)?;
                }
                let unsupported = if platform.is_none() {
                    uri.host_str().and_then(UnsupportedCloudPlatform::from_host)
                } else {
                    None
                };
                // Most share IDs are ASCII; Lanzou also accepts custom Unicode paths.
                // Separate adjacent code labels without cutting those custom names.
                if platform != Some(CloudPlatform::Github)
                    && (platform.is_some() || unsupported.is_some())
                {
                    let prose_start: Option<usize> = if platform == Some(CloudPlatform::Lanzou) {
                        let slice = &text[start.min(text.len())..];
                        lanzou_code_label_re()
                            .find(slice)
                            .ok()
                            .flatten()
                            .map(|m| m.start())
                    } else {
                        re(r"[\u3400-\u9fff]").find(&raw).map(|m| m.start())
                    };
                    if let Some(prose_start) = prose_start {
                        if prose_start < raw.len() {
                            raw = punctuation_re()
                                .replace(&raw[..prose_start], "")
                                .to_string();
                            if matches!(
                                platform,
                                Some(
                                    CloudPlatform::Ctfile
                                        | CloudPlatform::Feijipan
                                        | CloudPlatform::Aliyun
                                        | CloudPlatform::Tianyi
                                        | CloudPlatform::Pikpak
                                )
                            ) {
                                raw = re(r"[(（]+$").replace(&raw, "").to_string();
                            }
                            url = Self::normalize(&raw)?;
                            uri = url::Url::parse(&url)?;
                        }
                    }
                }
                let id = if let Some(platform) = platform {
                    Self::share_id(platform, &url)
                } else if let Some(unsupported) = unsupported {
                    Self::unsupported_share_id(unsupported, &uri)
                } else {
                    None
                };
                let embedded_code = if id.is_some() {
                    Self::embedded_code(&url, &uri)
                } else {
                    None
                };
                let kind = if unsupported.is_some() {
                    LinkKind::UnsupportedCloud
                } else if id.is_some() {
                    LinkKind::CloudShare
                } else if uri.path().to_lowercase().ends_with(".torrent") {
                    LinkKind::Torrent
                } else {
                    LinkKind::Direct
                };
                let passcode = if id.is_none() {
                    None
                } else {
                    embedded_code.clone().or(copied_code)
                };
                Ok(LinkCandidate {
                    start,
                    end: start + raw.len(),
                    has_embedded_code: embedded_code.is_some(),
                    link: ParsedLink {
                        id: crate::models::new_id(),
                        source: raw,
                        url,
                        kind,
                        platform,
                        unsupported_platform: unsupported,
                        share_id: id,
                        passcode,
                    },
                })
            })();
            if let Ok(candidate) = candidate {
                candidates.push(candidate);
            }
        }

        // Keep the former convenience of accepting one scheme-less direct URL.
        if candidates.is_empty()
            && re(r"^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}(?::\d+)?(?:/[^\s]*)?$")
                .is_match(text.trim())
        {
            return Self::parse_clean(&format!("https://{}", text.trim()), source_text);
        }

        let mut codes: Vec<(usize, usize, String)> = Vec::new();
        for caps in code_re().captures_iter(text).flatten() {
            let whole = caps.get(0).unwrap();
            let inside = candidates
                .iter()
                .any(|c| whole.start() >= c.start && whole.start() < c.end);
            if inside {
                continue;
            }
            if let Some(m) = caps.get(1) {
                codes.push((whole.start(), whole.end(), m.as_str().to_string()));
            }
        }
        let leading_codes = !codes.is_empty()
            && !candidates.is_empty()
            && codes[0].0 < candidates[0].start;
        for (code_start, code_end, value) in &codes {
            let before_idx = candidates
                .iter()
                .rposition(|c| c.end <= *code_start);
            let after_idx = candidates.iter().position(|c| c.start >= *code_end);
            let owner_idx: Option<usize> = match (before_idx, after_idx) {
                (None, after) => after,
                (before, None) => before,
                (Some(before), Some(after)) => {
                    let left = &text[candidates[before].end..*code_start];
                    let right = &text[*code_end..candidates[after].start];
                    let blank = re(r"\r?\n[ \t]*\r?\n");
                    if !left.contains('\n') {
                        Some(before)
                    } else if !right.contains('\n') {
                        Some(after)
                    } else if blank.is_match(left) && !blank.is_match(right) {
                        Some(after)
                    } else if blank.is_match(right) && !blank.is_match(left) {
                        Some(before)
                    } else if leading_codes {
                        Some(after)
                    } else {
                        Some(before)
                    }
                }
            };
            if let Some(idx) = owner_idx {
                let owner = &mut candidates[idx];
                if owner.link.platform != Some(CloudPlatform::Github)
                    && owner.link.is_cloud_share()
                    && !owner.has_embedded_code
                {
                    let is_valid = Self::is_code(value)
                        && (owner.link.platform == Some(CloudPlatform::Lanzou)
                            || owner.link.platform == Some(CloudPlatform::Ctfile)
                            || (owner.link.platform == Some(CloudPlatform::Pikpak)
                                && value.chars().count() >= 4
                                && value.chars().count() <= 10)
                            || value.chars().count() == 4);
                    if is_valid {
                        // MoePal keeps the last valid label. Embedded URL codes still win.
                        owner.link = owner.link.with_passcode_trimmed(value);
                    }
                }
            }
        }

        // Deduplicate after assigning codes: a repeated URL may carry the code
        // only in its second occurrence. Never apply a global code to many shares.
        let mut result: Vec<ParsedLink> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        for candidate in candidates {
            let link = candidate.link;
            match index.get(&link.url).copied() {
                Some(i) => {
                    let known = &result[i];
                    if (known.passcode.is_none() && link.passcode.is_some())
                        || known.id.is_empty()
                    {
                        result[i] = link;
                    }
                }
                None => {
                    index.insert(link.url.clone(), result.len());
                    result.push(link);
                }
            }
        }
        let single = result.len() == 1;
        result
            .into_iter()
            .map(|link| {
                let source = if single {
                    source_text.to_string()
                } else {
                    format!(
                        "{}{}",
                        link.url,
                        link.passcode
                            .as_ref()
                            .map(|p| format!("\n提取码：{p}"))
                            .unwrap_or_default()
                    )
                };
                ParsedLink { source, ..link }
            })
            .collect()
    }

    fn embedded_code(url: &str, uri: &url::Url) -> Option<String> {
        let platform = uri.host_str().and_then(CloudPlatform::from_host)?;
        if platform == CloudPlatform::Github {
            return None;
        }
        if platform == CloudPlatform::Ctfile {
            return Self::ctfile_code(uri);
        }
        if platform == CloudPlatform::Feijipan {
            return Self::feijipan_code(uri);
        }
        if platform == CloudPlatform::Pikpak {
            for part in parts(uri) {
                let params = parse_params(part.query().unwrap_or(""));
                for key in ["pass_code", "pwd", "pass", "passcode", "password"] {
                    if let Some(value) = params.get(key) {
                        if re(r"^[A-Za-z0-9]{4,10}$").is_match(value) && Self::is_code(value) {
                            return Some(value.clone());
                        }
                    }
                }
            }
            return None;
        }
        let lanzou = platform == CloudPlatform::Lanzou;
        // VLa: decoded query -> hash-route query -> raw URL -> text labels.
        let query_code = Self::map_code(&parse_params(uri.query().unwrap_or("")), lanzou);
        if query_code.is_some() {
            return query_code;
        }
        let fragment = uri.fragment().unwrap_or("").trim().to_string();
        let question = fragment.find('?');
        if let Some(q) = question {
            if q + 1 < fragment.len() {
                let fragment_code =
                    Self::map_code(&parse_params(&fragment[q + 1..]), lanzou);
                if fragment_code.is_some() {
                    return fragment_code;
                }
            }
        }
        let raw_re = if lanzou { raw_lanzou_code_re() } else { raw_code_re() };
        if let Some(caps) = raw_re.captures(url) {
            if let Some(raw) = caps.get(1) {
                if Self::is_code(raw.as_str()) {
                    return Some(raw.as_str().to_string());
                }
            }
        }
        // Preserve existing #pwd=..., #abcd and provider-specific parameters.
        if question.is_none() {
            let fragment_code = Self::map_code(&parse_params(&fragment), lanzou);
            if fragment_code.is_some() {
                return fragment_code;
            }
        }
        for part in parts(uri) {
            for (key, value) in parse_params(part.query().unwrap_or("")) {
                let allowed = (platform == CloudPlatform::Wopan && key == "sharecode")
                    || key == "accesscode"
                    || (key == "code" && platform != CloudPlatform::Tianyi);
                if allowed
                    && legacy_code_re().is_match(&value)
                    && Self::is_code(&value)
                {
                    return Some(value);
                }
            }
        }
        if legacy_code_re().is_match(&fragment) && Self::is_code(&fragment) {
            Some(fragment)
        } else {
            None
        }
    }

    fn is_code(value: &str) -> bool {
        !value.is_empty() && !matches!(value.to_lowercase().as_str(), "http" | "https")
    }

    fn ctfile_code(uri: &url::Url) -> Option<String> {
        for part in parts(uri) {
            let params = parse_params(part.query().unwrap_or(""));
            for key in ["p", "pwd", "pass", "passcode", "password", "accesscode", "code"] {
                if let Some(value) = params.get(key) {
                    let value = value.trim();
                    if legacy_code_re().is_match(value) && Self::is_code(value) {
                        return Some(value.to_string());
                    }
                }
            }
        }
        let fragment = uri.fragment().unwrap_or("").trim();
        if legacy_code_re().is_match(fragment) && Self::is_code(fragment) {
            Some(fragment.to_string())
        } else {
            None
        }
    }

    fn ctfile_share_id(uri: &url::Url) -> Option<String> {
        // Match only actual share routes, never redirect queries or nested help paths.
        let expr = re(r"^/(f|file|d|dir|s)/([A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*)/?$");
        for part in parts(uri).iter().rev() {
            if let Some(caps) = expr.captures(part.path()) {
                return Some(format!("{}/{}", &caps[1], &caps[2]));
            }
        }
        None
    }

    fn feijipan_share_id(uri: &url::Url) -> Option<String> {
        let route = re(r"^/s/([A-Za-z0-9]{4,64})/?$");
        if let Some(caps) = route.captures(uri.path()) {
            return Some(caps[1].to_string());
        }
        if !uri.path().is_empty() && uri.path() != "/" {
            return None;
        }
        let fragment = uri.fragment().unwrap_or("");
        if !fragment.starts_with('/') {
            return None;
        }
        let frag_uri = url::Url::parse(&format!("https://route.invalid{fragment}")).ok()?;
        route.captures(frag_uri.path()).map(|c| c[1].to_string())
    }

    fn feijipan_code(uri: &url::Url) -> Option<String> {
        let valid = re(r"^[A-Za-z0-9]{4}$");
        let accepted = |value: &str| valid.is_match(value) && Self::is_code(value);
        for part in parts(uri) {
            let params = parse_params(part.query().unwrap_or(""));
            for key in ["code", "pwd", "pass", "passcode", "password", "accesscode"] {
                if let Some(value) = params.get(key) {
                    let value = value.trim();
                    if accepted(value) {
                        return Some(value.to_string());
                    }
                }
            }
        }
        let fragment = uri.fragment().unwrap_or("").trim();
        if accepted(fragment) {
            Some(fragment.to_string())
        } else {
            None
        }
    }

    fn map_code(parameters: &HashMap<String, String>, lanzou: bool) -> Option<String> {
        let mut value: Option<String> = None;
        for key in ["pwd", "pass", "passcode", "password"] {
            if let Some(found) = parameters.get(key) {
                value = Some(found.clone());
                break;
            }
        }
        let value = value?;
        let value = code_whitespace_re().replace_all(value.trim(), "").to_string();
        let limit = if lanzou { 12 } else { 4 };
        let value: String = value.chars().take(limit).collect();
        if Self::is_code(&value) && (lanzou || value.chars().count() == 4) {
            Some(value)
        } else {
            None
        }
    }

    fn tianyi_share_id(uri: &url::Url) -> Option<String> {
        let parts = parts(uri);
        if uri.path() == "/web/share" {
            if let Some(id) = query_id(&[uri.clone()], "code") {
                return Some(id);
            }
        }
        path_id(&parts, r"/t/([A-Za-z0-9]+)")
            .or_else(|| query_id(&parts, "code"))
    }

    fn tianyi_copied_link(url: &str) -> Option<(String, String)> {
        for m in tianyi_copy_starts_re().find_iter(url).flatten() {
            let start = m.start();
            let tail = &url[start..];
            // Decode only the appended copy label, preserving all URL bytes.
            let label = re(r"(?i)(?:%[0-9a-f]{2})+")
                .replace_all(tail, |caps: &regex::Captures| {
                    decode_query_component(&caps[0]).unwrap_or_else(|| caps[0].to_string())
                })
                .to_string();
            let code = match tianyi_copy_label_re().captures(&label) {
                Some(caps) => caps[1].to_string(),
                None => continue,
            };
            if !Self::is_code(&code) {
                continue;
            }
            let address = &url[..start];
            let uri = match url::Url::parse(address) {
                Ok(u) => u,
                Err(_) => continue,
            };
            if Self::tianyi_share_id(&uri).is_none() {
                continue;
            }
            // A label inside an unrelated query value is not appended share prose.
            let question = address.rfind('?');
            let hash = address.rfind('#');
            if let Some(q) = question {
                if hash.map(|h| q > h).unwrap_or(true) {
                    let field = address[q + 1..].split('&').last().unwrap_or("");
                    let Some(sep) = field.find('=') else {
                        continue;
                    };
                    let _ = sep;
                    let params = parse_params(field);
                    let allowed = params.keys().any(|key| {
                        matches!(
                            key.as_str(),
                            "code" | "accesscode" | "pwd" | "pass" | "passcode" | "password"
                        )
                    });
                    if !allowed {
                        continue;
                    }
                }
            }
            return Some((address.to_string(), code));
        }
        None
    }

    pub fn share_id(platform: CloudPlatform, url: &str) -> Option<String> {
        let uri = url::Url::parse(url).ok()?;
        if !matches!(uri.scheme(), "http" | "https") {
            return None;
        }
        if !uri.username().is_empty() || uri.password().is_some() {
            return None;
        }
        if uri.host_str().and_then(CloudPlatform::from_host) != Some(platform) {
            return None;
        }
        let parts = parts(&uri);
        match platform {
            CloudPlatform::Webdav => None,
            CloudPlatform::Github => {
                GitHubLink::parse(&uri).map(|_| format!("{}{}", uri.host_str().unwrap_or(""), uri.path()))
            }
            CloudPlatform::Pikpak => path_id(&parts, r"^/s/([A-Za-z0-9_-]+)"),
            CloudPlatform::Feijipan => Self::feijipan_share_id(&uri),
            CloudPlatform::Ctfile => Self::ctfile_share_id(&uri),
            CloudPlatform::Baidu => query_id(&parts, "surl").or_else(|| {
                path_id(&parts, r"/s/[A-Za-z0-9_-]([A-Za-z0-9_-]+)")
            }),
            CloudPlatform::Quark | CloudPlatform::Uc => path_id(&parts, r"/s/([A-Za-z0-9]+)"),
            CloudPlatform::Pan115 => path_id(&parts, r"/s/([A-Za-z0-9]+)"),
            CloudPlatform::Xunlei => path_id(&parts, r"/s/([A-Za-z0-9_-]+)"),
            CloudPlatform::Guangya => path_id(&parts, r"/s/([A-Za-z0-9_-]+)"),
            CloudPlatform::Aliyun => AliyunShareLink::parse(&uri).map(|l| l.id),
            CloudPlatform::ILanzou => path_id(&parts, r"/s/([A-Za-z0-9_-]+)"),
            CloudPlatform::Weiyun => {
                if uri.host_str() == Some("share.weiyun.com") {
                    path_id(&parts, r"/(?:s/)?([A-Za-z0-9_-]+)")
                } else {
                    None
                }
            }
            CloudPlatform::Wopan => query_id(&parts, "surl")
                .or_else(|| query_id(&parts, "shareId"))
                .or_else(|| path_id(&parts, r"/s/([A-Za-z0-9_-]+)")),
            CloudPlatform::C139 => Self::mobile_share_id(url),
            CloudPlatform::Lanzou => uri
                .path_segments()
                .and_then(|s| s.filter(|p| !p.trim().is_empty()).last().map(str::to_string)),
            CloudPlatform::Tianyi => {
                let effective = Self::tianyi_copied_link(url)
                    .map(|(u, _)| u)
                    .unwrap_or_else(|| url.to_string());
                let parsed = url::Url::parse(&effective).ok()?;
                Self::tianyi_share_id(&parsed)
            }
            CloudPlatform::Pan123 => path_id(&parts, r"/(?:s|123pan)/([A-Za-z0-9_-]+)")
                .or_else(|| query_id(&parts, "sk")),
        }
    }

    fn mobile_share_id(url: &str) -> Option<String> {
        let mut cleaned = re(r"(?i)\s+|%(?:20|0a|0d)").replace_all(url, "").to_string();
        if let Some(comment) = cleaned.find("/*") {
            cleaned = cleaned[..comment].to_string();
        }
        cleaned = re(r"/+$").replace(&cleaned, "").to_string();
        let uri = url::Url::parse(&cleaned).ok()?;
        let params = parse_params(uri.query().unwrap_or(""));
        if let Some(command) = params.get("linkCode") {
            if !command.is_empty()
                && command.chars().count() <= 128
                && !command.chars().any(|c| c <= '\u{1f}')
            {
                return Some(command.clone());
            }
        }
        let parts = parts(&uri);
        if let Some(web_id) = path_id(&parts, r"/w/i/([A-Za-z0-9_-]+)") {
            return Some(web_id);
        }
        for part in &parts {
            if !part.path().ends_with("/m/i") {
                continue;
            }
            let query = part.query().unwrap_or("");
            if let Some(m) = re(r"^([A-Za-z0-9]+)(?:&|$)").captures(query) {
                return Some(m[1].to_string());
            }
        }
        if let Some(query_id) = query_id(&parts, "linkID") {
            return Some(query_id);
        }
        if let Some(short_id) = path_id(&parts, r"/w/([A-Za-z0-9]+)") {
            if !mobile_pages().contains(&short_id.to_lowercase().as_str()) {
                return Some(short_id);
            }
        }
        for part in parts.iter().rev() {
            if let Some(caps) = re(r"/([A-Za-z0-9]+)$").captures(part.path()) {
                let last = caps[1].to_lowercase();
                if !mobile_pages().contains(&last.as_str()) {
                    return Some(caps[1].to_string());
                }
            }
        }
        // MoePal also searches for an 8+ character token. Keep the fallback in
        // path/query values so a host, page name or password cannot become an ID.
        for part in &parts {
            let mut values: Vec<String> = part
                .path()
                .split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            for (key, value) in parse_params(part.query().unwrap_or("")) {
                if !matches!(
                    key.as_str(),
                    "pwd" | "pass" | "passcode" | "password" | "code" | "accesscode"
                ) {
                    values.push(value);
                }
            }
            for value in values {
                if re(r"^[A-Za-z0-9]{8,}$").is_match(&value)
                    && !mobile_pages().contains(&value.to_lowercase().as_str())
                {
                    return Some(value);
                }
            }
        }
        None
    }

    fn unsupported_share_id(platform: UnsupportedCloudPlatform, uri: &url::Url) -> Option<String> {
        match platform {
            UnsupportedCloudPlatform::Aliyun => path_id(&parts(uri), r"/s/([A-Za-z0-9]+)"),
            UnsupportedCloudPlatform::Guangya => path_id(&parts(uri), r"/s/([^/?#]+)"),
            UnsupportedCloudPlatform::Weiyun => re(r"^/(?:s/)?([A-Za-z0-9_-]+)/?$")
                .captures(uri.path())
                .map(|c| c[1].to_string()),
        }
    }
}

fn mobile_pages() -> &'static [&'static str] {
    &[
        "shareweb", "share", "login", "register", "account", "index", "download",
        "passport", "help", "w", "m", "i",
    ]
}

/// Convenience: parse a single link, returning the first match.
pub fn parse_link(text: &str) -> Option<ParsedLink> {
    LinkParser::parse(text).into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quark_share_with_code() {
        let links = LinkParser::parse(
            "https://pan.quark.cn/s/abcdef123456 提取码：abcd",
        );
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].platform, Some(CloudPlatform::Quark));
        assert_eq!(links[0].share_id.as_deref(), Some("abcdef123456"));
        assert_eq!(links[0].passcode.as_deref(), Some("abcd"));
        assert_eq!(links[0].kind, LinkKind::CloudShare);
    }

    #[test]
    fn normalizes_scheme_and_host() {
        let url = LinkParser::normalize("HTTP://Pan.Baidu.COM/s/1abc?pwd=1234").unwrap();
        assert!(url.starts_with("http://pan.baidu.com/s/1abc"));
    }

    #[test]
    fn rejects_space_in_link() {
        assert!(LinkParser::normalize("https://example.com/a b").is_err());
    }
}

