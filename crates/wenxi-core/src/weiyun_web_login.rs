//! Port of `lib/domain/weiyun_web_login.dart`.

use std::collections::HashMap;

use regex::Regex;
use serde_json::Value;

use crate::json::{as_json, Json, JsonExt};

pub struct WeiyunWebLogin;

const ORIGINS: [&str; 3] = [
    "https://www.weiyun.com",
    "https://weiyun.com",
    "https://user.weiyun.com",
];

fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

fn has_extended_control(value: &str) -> bool {
    value.chars().any(|c| {
        let code = c as u32;
        code <= 0x1f || code == 0x7f || (0x80..=0x9f).contains(&code)
    })
}

fn url_origin(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{}://{}:{}", url.scheme(), host, port),
        None => format!("{}://{}", url.scheme(), host),
    }
}

impl WeiyunWebLogin {
    pub fn trusted(url: Option<&str>) -> bool {
        let Some(value) = url else {
            return false;
        };
        let Ok(uri) = url::Url::parse(value) else {
            return false;
        };
        let has_authority = uri.host_str().is_some();
        uri.scheme() == "https"
            && has_authority
            && uri.port_or_known_default() == Some(443)
            && uri.username().is_empty()
            && uri.password().is_none()
            && ORIGINS.contains(&url_origin(&uri).as_str())
    }

    pub fn decode_str(raw: &str) -> Json {
        if utf16_len(raw) > 131072 || !raw.trim_start().starts_with('{') {
            return Json::new();
        }
        match serde_json::from_str::<Value>(raw) {
            Ok(value) => as_json(&value),
            Err(_) => Json::new(),
        }
    }

    pub fn decode(value: Option<&Value>) -> Json {
        match value {
            Some(Value::Object(_)) => value.map(as_json).unwrap_or_default(),
            Some(Value::String(raw)) => WeiyunWebLogin::decode_str(raw),
            _ => Json::new(),
        }
    }

    pub fn cookie(raw: &str) -> String {
        if raw.trim_start().starts_with('{') {
            WeiyunWebLogin::decode_str(raw).str("cookie")
        } else {
            raw.to_string()
        }
    }

    pub fn token_info(raw: Option<&Value>) -> Json {
        WeiyunWebLogin::fields_of(
            WeiyunWebLogin::decode(raw),
            &["token_type", "login_key_type", "env_id"],
            &[
                "openid",
                "qq_openid",
                "open_appid",
                "access_token",
                "login_key_value",
            ],
        )
    }

    pub fn request_header(raw: Option<&Value>) -> Json {
        WeiyunWebLogin::fields_of(
            WeiyunWebLogin::decode(raw),
            &[
                "user_flag",
                "env_id",
                "appid",
                "type",
                "version",
                "major_version",
                "minor_version",
                "fix_version",
            ],
            &["uin", "qq_openid", "wx_openid"],
        )
    }

    fn fields_of(raw: Json, numbers: &[&str], strings: &[&str]) -> Json {
        let mut result = Json::new();
        for name in numbers {
            let text = raw.str(name);
            if let Ok(number) = text.trim().parse::<i64>() {
                if (0..=0x7fff_ffff).contains(&number) {
                    result.insert((*name).to_string(), Value::from(number));
                }
            }
        }
        for name in strings {
            let value = raw.str(name);
            if !value.is_empty() && utf16_len(&value) <= 8192 && !has_extended_control(&value) {
                result.insert((*name).to_string(), Value::String(value));
            }
        }
        result
    }

    pub fn csrf(value: Option<&Value>) -> String {
        let raw = match value {
            Some(Value::String(raw)) => raw.as_str(),
            _ => "",
        };
        if raw.len() <= 512
            && Regex::new(r"^[A-Za-z0-9_-]+$")
                .map(|re| re.is_match(raw))
                .unwrap_or(false)
        {
            raw.to_string()
        } else {
            String::new()
        }
    }

    fn encode_json(entries: Vec<(&str, Value)>) -> String {
        let mut out = String::from("{");
        for (index, (key, value)) in entries.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&serde_json::to_string(key).unwrap_or_default());
            out.push(':');
            out.push_str(&serde_json::to_string(value).unwrap_or_default());
        }
        out.push('}');
        out
    }

    pub fn encode(cookie: &str, captured: &Json) -> String {
        let info = WeiyunWebLogin::token_info(captured.get("tokenInfo"));
        let header = WeiyunWebLogin::request_header(captured.get("requestHeader"));
        let token = WeiyunWebLogin::csrf(captured.get("csrf"));
        if info.is_empty() && header.is_empty() && token.is_empty() {
            return cookie.to_string();
        }
        let mut entries: Vec<(&str, Value)> = vec![("cookie", Value::String(cookie.to_string()))];
        if !info.is_empty() {
            entries.push(("tokenInfo", Value::Object(info)));
        }
        if !header.is_empty() {
            entries.push(("requestHeader", Value::Object(header)));
        }
        if !token.is_empty() {
            entries.push(("csrf", Value::String(token)));
        }
        WeiyunWebLogin::encode_json(entries)
    }

    pub fn fields(raw: &str) -> HashMap<String, String> {
        let captured = WeiyunWebLogin::decode_str(raw);
        let info = WeiyunWebLogin::token_info(captured.get("tokenInfo"));
        let header = WeiyunWebLogin::request_header(captured.get("requestHeader"));
        let csrf = WeiyunWebLogin::csrf(captured.get("csrf"));
        let mut fields = HashMap::new();
        fields.insert("primary".into(), WeiyunWebLogin::cookie(raw));
        if !info.is_empty() {
            fields.insert(
                "weiyunTokenInfo".into(),
                serde_json::to_string(&Value::Object(info)).unwrap_or_default(),
            );
        }
        if !header.is_empty() {
            fields.insert(
                "weiyunRequestHeader".into(),
                serde_json::to_string(&Value::Object(header)).unwrap_or_default(),
            );
        }
        if !csrf.is_empty() {
            fields.insert("weiyunCsrf".into(), csrf);
        }
        fields
    }

    pub fn bootstrap_script() -> &'static str {
        BOOTSTRAP_SCRIPT
    }

    pub fn read_script() -> &'static str {
        READ_SCRIPT
    }
}

pub const BOOTSTRAP_SCRIPT: &str = r####"(() => {
    if (window.top !== window || !['https://www.weiyun.com', 'https://weiyun.com', 'https://user.weiyun.com'].includes(location.origin)) return;
    if (window.__asterWeiyunLogin) return;
    let latest = {};
    const parse = value => {
      if (value && typeof value === 'object') return value;
      if (typeof value !== 'string' || value.length > 131072) return {};
      try { return JSON.parse(value); } catch (_) { return {}; }
    };
    const capture = (address, body) => {
      try {
        const url = new URL(address, location.href);
        if (url.origin !== 'https://www.weiyun.com' || !url.pathname.startsWith('/webapp/json/')) return;
        if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) body = body.toString();
        let data = parse(body);
        if (typeof FormData !== 'undefined' && body instanceof FormData) {
          data = {req_body: body.get('req_body'), req_header: body.get('req_header')};
        }
        if (!data.req_body && typeof body === 'string') {
          const form = new URLSearchParams(body);
          data = {req_body: form.get('req_body'), req_header: form.get('req_header')};
        }
        const request = parse(data.req_body);
        const header = parse(data.req_header);
        const info = request.ReqMsg_body?.ext_req_head?.token_info;
        if (!info || typeof info !== 'object' || info.token_type == null || info.login_key_type == null) return;
        latest = {tokenInfo: info, requestHeader: header, csrf: url.searchParams.get('g_tk') || ''};
      } catch (_) {}
    };
    window.__asterWeiyunLogin = {read: () => ({...latest, cookie: document.cookie || ''})};
    if (typeof XMLHttpRequest !== 'undefined') {
      const urls = new WeakMap();
      const open = XMLHttpRequest.prototype.open;
      const send = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.open = function(method, url) {
        urls.set(this, String(url));
        return open.apply(this, arguments);
      };
      XMLHttpRequest.prototype.send = function(body) {
        capture(urls.get(this), body);
        return send.apply(this, arguments);
      };
    }
    if (typeof window.fetch === 'function') {
      const fetch = window.fetch;
      window.fetch = function(input, init) {
        const address = typeof input === 'string' || input instanceof URL ? String(input) : input?.url;
        if (init?.body != null) capture(address, init.body instanceof URLSearchParams ? init.body.toString() : init.body);
        else if (typeof Request !== 'undefined' && input instanceof Request) {
          try { input.clone().text().then(body => capture(address, body)).catch(() => {}); } catch (_) {}
        }
        return fetch.apply(this, arguments);
      };
    }
  })()"####;

pub const READ_SCRIPT: &str = r####"(() => {
    if (window.top !== window || !['https://www.weiyun.com', 'https://weiyun.com', 'https://user.weiyun.com'].includes(location.origin)) return '';
    return JSON.stringify(window.__asterWeiyunLogin?.read() || {cookie: document.cookie || ''});
  })()"####;
