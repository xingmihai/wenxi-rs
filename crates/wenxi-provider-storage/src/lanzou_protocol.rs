//! Port of `lib/data/providers/lanzou_protocol.dart`.
//!
//! Ported from LanzouAPI 1.3.110 (MIT, MHanL); folder fields also follow
//! LanZouCloud-API (MIT, zaxtyson). Only reads page data. Scripts, ads and
//! external resources are never run.

use std::collections::{HashMap, HashSet};

use regex::Regex;

use wenxi_core::error::{require, AppResult};

use crate::html::{parse_html, HtmlChild, HtmlNode};

#[derive(Clone)]
pub struct LanzouPage {
    pub document: HtmlNode,
    pub script: String,
    pub variables: HashMap<String, String>,
}

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

impl LanzouPage {
    pub fn new(source: &str) -> Self {
        let document = parse_html(source);
        let scripts: Vec<String> = document
            .select_tag("script")
            .into_iter()
            .map(|node| node.text())
            .collect();
        let script = without_comments(&scripts.join("\n"));
        let mut variables: HashMap<String, String> = HashMap::new();
        let assignment = re(r#"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")"#);
        for caps in assignment.captures_iter(&script) {
            if let Some(value) = literal(&caps[2]) {
                if !value.is_empty() {
                    variables.insert(caps[1].to_string(), value);
                }
            }
        }
        let numeric =
            re(r"\b(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(\d+)\s*(?:;|,|$)");
        for caps in numeric.captures_iter(&script) {
            variables
                .entry(caps[1].to_string())
                .or_insert_with(|| caps[2].to_string());
        }
        Self { document, script, variables }
    }

    pub fn account_parameters(&self) -> AppResult<Vec<(String, String)>> {
        let fields = self.properties(&self.script);
        let uid = re(r#"uid=([^'"&;\s]+)"#)
            .captures(&self.script)
            .map(|c| c[1].to_string())
            .or_else(|| fields.get("uid").cloned())
            .or_else(|| self.variables.get("uid").cloned())
            .unwrap_or_default();
        let vei = fields
            .get("vei")
            .cloned()
            .or_else(|| self.variables.get("vei").cloned())
            .unwrap_or_default();
        require(
            re(r"^\d{1,20}$").is_match(&uid) && re(r"^[A-Za-z0-9_-]{1,128}$").is_match(&vei),
            "蓝奏登录尚未完成，请在网页登录后进入文件列表",
        )?;
        Ok(vec![("uid".to_string(), uid), ("vei".to_string(), vei)])
    }

    pub fn password_required(&self) -> bool {
        re(r"\bfunction\s+down_p\s*\(").is_match(&self.script)
            || self.has_password_input()
    }

    fn has_password_input(&self) -> bool {
        self.document
            .first(&|node| {
                node.tag == "input" && node.attr("type").map(|v| v.eq_ignore_ascii_case("password")).unwrap_or(false)
            })
            .is_some()
    }

    pub fn unavailable(&self) -> bool {
        let body_text = self
            .document
            .first_tag("body")
            .map(|body| body.text())
            .unwrap_or_default();
        re(r"文件(?:夹)?取消分享了|文件(?:夹)?不存在|文件(?:夹)?已取消分享|来晚了.*取消")
            .is_match(&body_text)
    }

    pub fn folder_password_required(&self) -> bool {
        self.has_password_input()
            || self.document.first_id("pwdload").is_some()
            || self.document.first_id("passwddiv").is_some()
    }

    pub fn is_folder(&self) -> bool {
        re(r#"(?:\burl|['"]url['"])\s*:\s*['"](?:\./|/)?filemoreajax\.php(?:\?[^'"]*)?['"]"#)
            .is_match(&self.script)
    }

    pub fn folder_name(&self) -> String {
        let title = re(
            r#"\bdocument\.title\s*=\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|[A-Za-z_$][A-Za-z0-9_$]*)"#,
        )
        .captures(&self.script)
        .map(|c| c[1].to_string());
        let candidates: Vec<String> = vec![
            title
                .as_deref()
                .and_then(|token| {
                    literal(token).or_else(|| self.variables.get(token).cloned())
                })
                .unwrap_or_default(),
            self.document
                .first_class("user-title")
                .map(|node| node.text())
                .unwrap_or_default(),
            self.name(),
        ];
        for value in candidates {
            let text = value.trim();
            if !text.is_empty() && text.encode_utf16().count() <= 1024 && text != "蓝奏云" {
                return text.to_string();
            }
        }
        "蓝奏云文件夹".to_string()
    }

    pub fn folder_page_size(&self) -> Option<usize> {
        let assign = re(
            r"\b(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[A-Za-z_$][A-Za-z0-9_$]*\.text\s*;",
        );
        for caps in assign.captures_iter(&self.script) {
            let rows = regex::escape(&caps[1]);
            let pattern = format!(
                r#"\bif\s*\(\s*{rows}\.length\s*<\s*50\s*\)\s*\{{\s*document\.getElementById\(\s*['"]filemore['"]\s*\)\.style\.display\s*=\s*['"]none['"]"#
            );
            let matched = caps
                .get(0)
                .map(|m| re(&pattern).is_match(&self.script[m.end()..]))
                .unwrap_or(false);
            if matched {
                return Some(50);
            }
        }
        None
    }

    pub fn folder_parameters(&self, passcode: Option<&str>) -> AppResult<Vec<(String, String)>> {
        require(
            !self.folder_password_required()
                || passcode.map(|p| !p.is_empty()).unwrap_or(false),
            "此蓝奏分享需要提取码，请填写后重新解析",
        )?;
        require(self.is_folder(), "蓝奏文件夹页面格式已变化，请稍后重试")?;
        let data_re = re(r#"(?s)(?:\bdata|['"]data['"])\s*:\s*\{([^{}]*)\}"#);
        let mut found: Option<HashMap<String, String>> = None;
        for caps in data_re.captures_iter(&self.script) {
            let fields = self.properties(&caps[1]);
            let complete = ["lx", "fid", "t", "k"]
                .iter()
                .all(|key| fields.get(*key).map(|v| !v.is_empty()).unwrap_or(false));
            if complete {
                found = Some(fields);
            }
        }
        let fields = found.ok_or_else(|| wenxi_core::AppError::new("蓝奏文件夹缺少列表参数，请稍后重试"))?;
        let lx = fields.get("lx").cloned().unwrap_or_default();
        let fid = fields.get("fid").cloned().unwrap_or_default();
        let t = fields.get("t").cloned().unwrap_or_default();
        let k = fields.get("k").cloned().unwrap_or_default();
        let valid = re(r"^\d{1,2}$").is_match(&lx)
            && re(r"^\d{1,20}$").is_match(&fid)
            && t.encode_utf16().count() <= 128
            && k.encode_utf16().count() <= 4096
            && !re(r"[\x00-\x1f]").is_match(&format!("{t}{k}"));
        require(valid, "蓝奏文件夹缺少列表参数，请稍后重试")?;
        Ok(vec![
            ("lx".to_string(), lx),
            ("fid".to_string(), fid),
            ("t".to_string(), t),
            ("k".to_string(), k),
            ("pwd".to_string(), passcode.unwrap_or("").to_string()),
        ])
    }

    pub fn subfolders(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for folder in self.document.select_class("mbxfolder") {
            for anchor in folder.descendants(&|node| node.tag == "a" && node.attr("href").is_some()) {
                let url = anchor.attr("href").unwrap_or("").trim().to_string();
                let label_node = anchor
                    .first(&|node| node.has_class("filename"))
                    .unwrap_or(anchor);
                let name = folder_label(label_node).trim().to_string();
                out.push((url, name));
            }
        }
        out
    }

    pub fn size_from_label(label: &str) -> i64 {
        let pattern = re(r"(?i)^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)(?:i?B)?\s*$");
        let Some(caps) = pattern.captures(label) else {
            return 0;
        };
        let value = caps[1].parse::<f64>().unwrap_or(0.0);
        if !value.is_finite() {
            return 0;
        }
        let power = ["", "K", "M", "G", "T"]
            .iter()
            .position(|unit| *unit == caps[2].to_uppercase())
            .unwrap_or(0) as i32;
        let scaled = value * 1024f64.powi(power.max(0));
        scaled.round().clamp(0.0, (1u64 << 53) as f64) as i64
    }

    pub fn name(&self) -> String {
        let mut candidates: Vec<String> = Vec::new();
        if let Some(node) = self.document.first_class("n_box_3fn") {
            candidates.push(node.text());
        }
        if let Some(node) = self.document.first(&|node| {
            node.tag == "div"
                && node
                    .attr("style")
                    .map(|style| re(r"font-size\s*:\s*30px").is_match(style))
                    .unwrap_or(false)
        }) {
            candidates.push(node.text());
        }
        if let Some(value) = self.variables.get("filename") {
            candidates.push(value.clone());
        }
        if let Some(div_b) = self.document.first(&|node| node.tag == "div" && node.has_class("b")) {
            if let Some(span) = div_b
                .direct_children()
                .into_iter()
                .find(|child| child.tag == "span")
            {
                candidates.push(span.text());
            }
        }
        if let Some(title) = self.document.first_tag("title") {
            let cleaned = re(r"(?i)\s*[-—|]\s*蓝奏(?:云|网盘).*$")
                .replace(&title.text(), "")
                .to_string();
            candidates.push(cleaned);
        }
        for value in candidates {
            let text = value.trim();
            if !text.is_empty() && text.encode_utf16().count() <= 1024 && text != "蓝奏云" {
                return text.to_string();
            }
        }
        String::new()
    }

    pub fn display_size(&self) -> i64 {
        let filesize = self
            .document
            .first_class("n_filesize")
            .map(|node| node.text())
            .unwrap_or_default();
        let description = self
            .document
            .first(&|node| {
                node.tag == "meta"
                    && node
                        .attr("name")
                        .map(|v| v.eq_ignore_ascii_case("description"))
                        .unwrap_or(false)
            })
            .and_then(|node| node.attr("content"))
            .unwrap_or("")
            .to_string();
        let body_text = self
            .document
            .first_tag("body")
            .map(|node| node.text())
            .unwrap_or_default();
        let text = format!("{filesize} {description} {body_text}");
        let pattern = re(r"(?i)(?:文件大小|大小)\s*[:：]\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)(?:i?B)?\b");
        let Some(caps) = pattern.captures(&text) else {
            return 0;
        };
        let value = caps[1].parse::<f64>().unwrap_or(0.0);
        let power = ["", "K", "M", "G", "T"]
            .iter()
            .position(|unit| *unit == caps[2].to_uppercase())
            .unwrap_or(0) as i32;
        let scaled = (value * 1024f64.powi(power.max(0))).round();
        scaled.clamp(0.0, (1u64 << 53) as f64) as i64
    }

    pub fn iframe(&self) -> String {
        self.document
            .descendants(&|node| node.tag == "iframe" && node.attr("src").is_some())
            .into_iter()
            .map(|node| node.attr("src").unwrap_or("").trim().to_string())
            .find(|value| !value.is_empty())
            .unwrap_or_default()
    }

    pub fn ajax_url(&self) -> String {
        self.ajax_urls().into_iter().next().unwrap_or_default()
    }

    pub fn ajax_urls(&self) -> Vec<String> {
        let mut aliases: HashMap<String, Vec<String>> = HashMap::new();
        let alias_re = re(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*;");
        for caps in alias_re.captures_iter(&self.script) {
            aliases
                .entry(caps[1].to_string())
                .or_default()
                .push(caps[2].to_string());
        }
        fn resolve(
            variables: &HashMap<String, String>,
            aliases: &HashMap<String, Vec<String>>,
            name: &str,
            seen: &mut HashSet<String>,
        ) -> Vec<String> {
            if seen.len() >= 32 || !seen.insert(name.to_string()) {
                return Vec::new();
            }
            if let Some(literal) = variables.get(name) {
                return vec![literal.clone()];
            }
            let mut values: Vec<String> = Vec::new();
            if let Some(targets) = aliases.get(name) {
                for target in targets.iter().rev() {
                    let mut next_seen = seen.clone();
                    for value in resolve(variables, aliases, target, &mut next_seen) {
                        if !values.contains(&value) {
                            values.push(value);
                        }
                        if values.len() >= 32 {
                            break;
                        }
                    }
                    if values.len() >= 32 {
                        break;
                    }
                }
            }
            values.truncate(32);
            values
        }
        let url_re = re(
            r#"(?:\burl|['"]url['"])\s*:\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|[A-Za-z_$][A-Za-z0-9_$]*)"#,
        );
        for caps in url_re.captures_iter(&self.script) {
            let token = caps[1].to_string();
            let values: Vec<String> = match literal(&token) {
                Some(value) => vec![value],
                None => resolve(&self.variables, &aliases, &token, &mut HashSet::new()),
            };
            let mut endpoints: Vec<String> = Vec::new();
            for value in values {
                let Ok(uri) = url::Url::parse(&value) else { continue };
                let path_ok = re(r"(?:^|/)ajax(?:m|files?)\.php$").is_match(uri.path());
                let file_ok = uri
                    .query_pairs()
                    .any(|(key, value)| key == "file" && re(r"^\d+$").is_match(&value));
                if path_ok && file_ok && !endpoints.contains(&value) {
                    endpoints.push(value);
                }
            }
            if !endpoints.is_empty() {
                return endpoints;
            }
        }
        Vec::new()
    }

    pub fn download_confirmation(&self) -> Option<Vec<(String, String)>> {
        if !re(r"\bfunction\s+down_r\s*\(\s*el\s*\)").is_match(&self.script)
            || !re(r#"\burl\s*:\s*['"](?:\./)?ajax\.php['"]"#).is_match(&self.script)
        {
            return None;
        }
        let data_re = re(r"(?s)\bdata\s*:\s*\{([^{}]*)\}");
        for caps in data_re.captures_iter(&self.script) {
            let fields = self.properties(&caps[1]);
            let file = fields.get("file").cloned().unwrap_or_default();
            let sign = fields.get("sign").cloned().unwrap_or_default();
            if !file.is_empty()
                && file.encode_utf16().count() <= 8192
                && !sign.is_empty()
                && sign.encode_utf16().count() <= 4096
            {
                return Some(vec![
                    ("file".to_string(), file),
                    ("el".to_string(), "2".to_string()),
                    ("sign".to_string(), sign),
                ]);
            }
        }
        None
    }

    pub fn parameters(&self, passcode: Option<&str>) -> AppResult<Vec<(String, String)>> {
        let data_re = re(r"(?s)\bdata\s*:\s*\{([^{}]*)\}");
        let mut objects: Vec<HashMap<String, String>> = Vec::new();
        for caps in data_re.captures_iter(&self.script) {
            let fields = self.properties(&caps[1]);
            if fields.get("action").map(|v| v == "downprocess").unwrap_or(false) {
                objects.push(fields);
            }
        }
        let fields = objects
            .into_iter()
            .rev()
            .find(|fields| fields.get("sign").map(|v| !v.is_empty()).unwrap_or(false))
            .unwrap_or_default();
        let sign = fields
            .get("sign")
            .cloned()
            .or_else(|| self.variables.get("wp_sign").cloned())
            .unwrap_or_default();
        require(
            !sign.is_empty() && !self.ajax_url().is_empty(),
            "蓝奏分享页面格式已变化，请稍后重试",
        )?;
        if self.password_required() {
            require(
                passcode.map(|p| !p.is_empty()).unwrap_or(false),
                "此蓝奏分享需要提取码，请填写后重新解析",
            )?;
            return Ok(vec![
                ("action".to_string(), "downprocess".to_string()),
                ("sign".to_string(), sign),
                ("p".to_string(), passcode.unwrap_or("").to_string()),
                ("kd".to_string(), "1".to_string()),
            ]);
        }
        let ajax_data = self
            .variables
            .get("ajaxdata")
            .cloned()
            .or_else(|| fields.get("signs").cloned())
            .unwrap_or_default();
        let key = fields
            .get("websignkey")
            .cloned()
            .or_else(|| {
                if ajax_data.is_empty() {
                    None
                } else {
                    Some(ajax_data.clone())
                }
            })
            .unwrap_or_default();
        require(!key.is_empty(), "蓝奏分享页面缺少下载参数，请稍后重试")?;
        let mut out = vec![
            ("action".to_string(), "downprocess".to_string()),
            ("sign".to_string(), sign),
        ];
        if !ajax_data.is_empty() {
            out.push(("signs".to_string(), ajax_data));
        }
        out.push(("websignkey".to_string(), key));
        out.push((
            "websign".to_string(),
            fields.get("websign").cloned().unwrap_or_default(),
        ));
        out.push(("kd".to_string(), "1".to_string()));
        out.push(("ves".to_string(), "1".to_string()));
        Ok(out)
    }

    fn properties(&self, source: &str) -> HashMap<String, String> {
        let mut result = HashMap::new();
        let pattern = re(
            r#"(?:['"]([A-Za-z_$][A-Za-z0-9_$]*)['"]|([A-Za-z_$][A-Za-z0-9_$]*))\s*:\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|[A-Za-z_$][A-Za-z0-9_$]*|\d+)"#,
        );
        for caps in pattern.captures_iter(source) {
            let value = caps[3].to_string();
            let resolved = literal(&value)
                .or_else(|| self.variables.get(&value).cloned())
                .or_else(|| {
                    if re(r"^\d+$").is_match(&value) {
                        Some(value.clone())
                    } else {
                        None
                    }
                });
            if let Some(resolved) = resolved {
                let key = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
                result.insert(key, resolved);
            }
        }
        result
    }
}

fn folder_label(node: &HtmlNode) -> String {
    if node.has_class("filesize") {
        return String::new();
    }
    let mut out = String::new();
    for child in &node.children {
        match child {
            HtmlChild::Text(text) => out.push_str(text),
            HtmlChild::Element(element) => out.push_str(&folder_label(element)),
        }
    }
    out
}

pub fn literal(token: &str) -> Option<String> {
    let bytes = token.as_bytes();
    if bytes.len() < 2 || (bytes[0] != b'\'' && bytes[0] != b'"') {
        return None;
    }
    let quote = bytes[0] as char;
    if !token.ends_with(quote) {
        return None;
    }
    let inner = &token[1..token.len() - 1];
    let escape = re(r#"\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)"#);
    let mut out = String::with_capacity(inner.len());
    let mut last = 0usize;
    for caps in escape.captures_iter(inner) {
        let m = caps.get(0).unwrap();
        out.push_str(&inner[last..m.start()]);
        let esc = &m.as_str()[1..];
        if (esc.starts_with('u') && esc.len() == 5) || (esc.starts_with('x') && esc.len() == 3) {
            if let Ok(code) = u32::from_str_radix(&esc[1..], 16) {
                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
            }
        } else {
            match esc {
                "n" => out.push('\n'),
                "r" => out.push('\r'),
                "t" => out.push('\t'),
                _ => out.push_str(esc),
            }
        }
        last = m.end();
    }
    out.push_str(&inner[last..]);
    Some(out)
}

pub fn without_comments(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut result = String::with_capacity(source.len());
    let mut quote: Option<char> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        let next = if i + 1 < chars.len() { chars[i + 1] } else { '\0' };
        if let Some(q) = quote {
            result.push(ch);
            if ch == '\\' && next != '\0' {
                result.push(next);
                i += 2;
                continue;
            } else if ch == q {
                quote = None;
            }
            i += 1;
        } else if ch == '\'' || ch == '"' || ch == '`' {
            quote = Some(ch);
            result.push(ch);
            i += 1;
        } else if ch == '/' && next == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            result.push('\n');
        } else if ch == '/' && next == '*' {
            let mut end = None;
            let mut j = i + 2;
            while j + 1 < chars.len() {
                if chars[j] == '*' && chars[j + 1] == '/' {
                    end = Some(j);
                    break;
                }
                j += 1;
            }
            i = match end {
                Some(pos) => pos + 2,
                None => chars.len(),
            };
            result.push(' ');
        } else {
            result.push(ch);
            i += 1;
        }
    }
    result
}

/// Fixed public acw_sc__v2 transform used by LanzouAPI; no JS execution.
pub fn lanzou_challenge_cookie(source: &str) -> Option<String> {
    let arg = re(r#"(?i)\bvar\s+arg1\s*=\s*['"]([0-9a-f]{40})['"]"#)
        .captures(source)
        .map(|c| c[1].to_string())?;
    const POSITIONS: [usize; 40] = [
        15, 35, 29, 24, 33, 16, 1, 38, 10, 9, 19, 31, 40, 27, 22, 23, 25, 13, 6, 11, 39,
        18, 20, 8, 14, 21, 32, 26, 2, 30, 7, 4, 17, 5, 3, 28, 34, 37, 12, 36,
    ];
    const MASK: &str = "3000176000856006061501533003690027800375";
    let bytes = arg.as_bytes();
    let shuffled: String = POSITIONS
        .iter()
        .map(|index| bytes[index - 1] as char)
        .collect();
    let mut out = String::with_capacity(40);
    let mut i = 0usize;
    while i + 1 < shuffled.len() && i + 1 < MASK.len() {
        let a = u8::from_str_radix(&shuffled[i..i + 2], 16).ok()?;
        let b = u8::from_str_radix(&MASK[i..i + 2], 16).ok()?;
        out.push_str(&format!("{:02x}", a ^ b));
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_size_labels() {
        assert_eq!(LanzouPage::size_from_label("1.5 MB"), 1_572_864);
        assert_eq!(LanzouPage::size_from_label("12 KB"), 12_288);
        assert_eq!(LanzouPage::size_from_label("1024 B"), 1024);
        assert_eq!(LanzouPage::size_from_label("n/a"), 0);
    }

    #[test]
    fn parses_download_parameters_and_strips_comments() {
        let html = r#"
        <html><head><title>demo.txt - 蓝奏云</title></head><body>
        <div class="n_box_3fn">demo.txt</div>
        <script>
        // var ajaxdata = 'decoy';
        var ajaxdata = 'realajax';
        var wp_sign = 'real-sign';
        $.ajax({
          url: 'https://developer.lanzoug.com/ajaxm.php?file=1234',
          data: { action: 'downprocess', sign: 'sign-123', websignkey: 'key-1', websign: '1', signs: 'ajax-sign' },
        });
        /* data: { action: 'downprocess', sign: 'commented' } */
        </script>
        </body></html>"#;
        let page = LanzouPage::new(html);
        assert_eq!(page.name(), "demo.txt");
        assert_eq!(page.ajax_url(), "https://developer.lanzoug.com/ajaxm.php?file=1234");
        let params = page.parameters(None).unwrap();
        let map: HashMap<_, _> = params.into_iter().collect();
        assert_eq!(map.get("action").map(String::as_str), Some("downprocess"));
        assert_eq!(map.get("sign").map(String::as_str), Some("sign-123"));
        assert_eq!(map.get("signs").map(String::as_str), Some("realajax"));
        assert_eq!(map.get("websignkey").map(String::as_str), Some("key-1"));
        assert_eq!(map.get("kd").map(String::as_str), Some("1"));
        assert_eq!(map.get("ves").map(String::as_str), Some("1"));
    }

    #[test]
    fn parses_folder_page_and_parameters() {
        let html = r#"
        <html><body>
        <div class="user-title">资料夹</div>
        <div class="mbxfolder"><a href="/folder123"><span class="filename">子目录</span><span class="filesize">3M</span></a></div>
        <script>
        var x = 'filemoreajax.php';
        $.ajax({ url: 'filemoreajax.php', data: { lx: '2', fid: '123', t: 'token', k: 'key' } });
        var rows = xx.text;
        if (rows.length < 50) { document.getElementById('filemore').style.display = 'none'; }
        </script>
        </body></html>"#;
        let page = LanzouPage::new(html);
        assert!(page.is_folder());
        assert_eq!(page.folder_name(), "资料夹");
        assert_eq!(page.folder_page_size(), Some(50));
        let params = page.folder_parameters(None).unwrap();
        let map: HashMap<_, _> = params.into_iter().collect();
        assert_eq!(map.get("lx").map(String::as_str), Some("2"));
        assert_eq!(map.get("fid").map(String::as_str), Some("123"));
        assert_eq!(map.get("pwd").map(String::as_str), Some(""));
        let subs = page.subfolders();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].0, "/folder123");
        assert_eq!(subs[0].1, "子目录");
    }

    #[test]
    fn computes_challenge_cookie() {
        let source = r#"<script>var arg1='0123456789abcdef0123456789abcdef01234567';</script>"#;
        assert_eq!(
            lanzou_challenge_cookie(source).as_deref(),
            Some("d2c7186598ab1a508a4f6064e4fa746323ab17c6")
        );
        assert!(lanzou_challenge_cookie("no challenge").is_none());
    }

    #[test]
    fn falls_back_to_title_and_display_size() {
        let html = r#"<html><head><title>示例文件.txt - 蓝奏云</title>
        <meta name="description" content="文件大小：1.5 MB"></head><body></body></html>"#;
        let page = LanzouPage::new(html);
        assert_eq!(page.name(), "示例文件.txt");
        assert_eq!(page.display_size(), 1_572_864);
    }

    #[test]
    fn detects_password_and_unavailable() {
        let html = r#"<html><body>文件已取消分享<script>function down_p(){}</script></body></html>"#;
        let page = LanzouPage::new(html);
        assert!(page.password_required());
        assert!(page.unavailable());
    }
}
