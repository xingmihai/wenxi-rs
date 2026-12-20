//! Port of `lib/domain/tianyi_web_login.dart`.

use std::collections::HashMap;

use regex::Regex;
use serde_json::Value;

use crate::json::{as_json, Json, JsonExt};

pub struct TianyiWebLogin;

fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

fn url_origin(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{}://{}:{}", url.scheme(), host, port),
        None => format!("{}://{}", url.scheme(), host),
    }
}

fn has_extended_control(value: &str) -> bool {
    value.chars().any(|c| {
        let code = c as u32;
        code <= 0x1f || code == 0x7f || (0x80..=0x9f).contains(&code)
    })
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

impl TianyiWebLogin {
    // The official parent creates the browser fingerprint and passes it to the
    // SSO iframe. Opening the portal API directly skips that initialization.
    pub const LOGIN_URL: &'static str = "https://cloud.189.cn/web/login.html";

    pub const IDENTITY_URL: &'static str =
        "https://cloud.189.cn/api/open/user/getUserInfoForPortal.action";
    // Only scopes which can actually send cookies to the portal identity API.
    // The WAP callback and /web path can hold unrelated same-name sessions.
    pub const COOKIE_URLS: [&'static str; 3] = [
        TianyiWebLogin::IDENTITY_URL,
        "https://cloud.189.cn/api/",
        "https://cloud.189.cn/",
    ];

    pub const ORIGINS: [&'static str; 3] = [
        "https://cloud.189.cn",
        "https://m.cloud.189.cn",
        "https://h5.cloud.189.cn",
    ];

    pub const MAX_COOKIE_CANDIDATES: usize = 3;

    pub fn trusted(address: Option<&str>) -> bool {
        let Some(value) = address else {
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
            && TianyiWebLogin::ORIGINS.contains(&url_origin(&uri).as_str())
    }

    pub fn is_completion_landing(address: Option<&str>) -> bool {
        if !TianyiWebLogin::trusted(address) {
            return false;
        }
        let Ok(uri) = url::Url::parse(address.unwrap_or("")) else {
            return false;
        };
        let host = uri.host_str().unwrap_or("");
        let path = uri.path();
        match host {
            "cloud.189.cn" => matches!(path, "/web/redirect.html" | "/web/main" | "/web/main/"),
            "m.cloud.189.cn" => path == "/main.action",
            "h5.cloud.189.cn" => matches!(path, "/" | "/home.html"),
            _ => false,
        }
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
            Some(Value::String(raw)) => TianyiWebLogin::decode_str(raw),
            _ => Json::new(),
        }
    }

    pub fn cookie(raw: &str) -> String {
        if raw.trim_start().starts_with('{') {
            TianyiWebLogin::decode_str(raw).str("cookie")
        } else {
            raw.to_string()
        }
    }

    pub fn browser_id(value: Option<&Value>) -> String {
        match value {
            Some(Value::String(raw))
                if raw.len() <= 256
                    && Regex::new(r"^[A-Za-z0-9_-]{8,256}$")
                        .map(|re| re.is_match(raw))
                        .unwrap_or(false) =>
            {
                raw.clone()
            }
            _ => String::new(),
        }
    }

    pub fn cookie_candidates(raw: Option<&Value>) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        let decoded = TianyiWebLogin::decode(raw);
        let values = match decoded.get("cookieCandidates") {
            Some(Value::Array(values)) => values,
            _ => return result,
        };
        let pattern = Regex::new(r"(?:^|;)\s*(?:COOKIE_LOGIN_USER|LOGIN_USER)=[^;\s]+").unwrap();
        for value in values.iter().take(TianyiWebLogin::MAX_COOKIE_CANDIDATES) {
            let text = match value {
                Value::String(text) => text,
                _ => continue,
            };
            if utf16_len(text) > 16384
                || has_extended_control(text)
                || !pattern.is_match(text)
            {
                continue;
            }
            let trimmed = text.trim().to_string();
            if !result.contains(&trimmed) {
                result.push(trimmed);
            }
        }
        result
    }

    pub fn encode(cookie: &str, browser: Option<&Value>, candidates: &[String]) -> String {
        let id = TianyiWebLogin::browser_id(browser);
        let candidate_values = Value::Array(
            candidates
                .iter()
                .map(|value| Value::String(value.clone()))
                .collect(),
        );
        let headers = TianyiWebLogin::cookie_candidates(Some(&candidate_values));
        if id.is_empty() && headers.len() < 2 {
            return cookie.to_string();
        }
        let mut entries: Vec<(&str, Value)> = vec![("cookie", Value::String(cookie.to_string()))];
        if !id.is_empty() {
            entries.push(("browserId", Value::String(id)));
        }
        if headers.len() > 1 {
            let mut nested = Json::new();
            nested.insert(
                "cookieCandidates".into(),
                Value::Array(headers.into_iter().map(Value::String).collect()),
            );
            entries.push(("cookieCandidates", Value::Object(nested)));
        }
        encode_json(entries)
    }

    pub fn fields(raw: &str) -> HashMap<String, String> {
        let decoded = TianyiWebLogin::decode_str(raw);
        let mut fields = HashMap::new();
        fields.insert("primary".into(), TianyiWebLogin::cookie(raw));
        let browser_id = TianyiWebLogin::browser_id(decoded.get("browserId"));
        if !browser_id.is_empty() {
            fields.insert("browserId".into(), browser_id);
        }
        let candidates = TianyiWebLogin::cookie_candidates(Some(&Value::String(raw.to_string())));
        if candidates.len() > 1 {
            let mut nested = Json::new();
            nested.insert(
                "cookieCandidates".into(),
                Value::Array(candidates.into_iter().map(Value::String).collect()),
            );
            fields.insert(
                "cookieCandidates".into(),
                serde_json::to_string(&Value::Object(nested)).unwrap_or_default(),
            );
        }
        fields
    }

    pub fn form_script() -> &'static str {
        FORM_SCRIPT
    }

    pub fn touch_script() -> &'static str {
        TOUCH_SCRIPT
    }

    pub fn bootstrap_script() -> &'static str {
        BOOTSTRAP_SCRIPT
    }

    pub fn read_script() -> &'static str {
        READ_SCRIPT
    }
}

pub const FORM_SCRIPT: &str = r####"(() => {
    if (location.origin !== 'https://open.e.189.cn' ||
        location.pathname !== '/api/logbox/separate/web/index.html' ||
        new URL(location.href).searchParams.get('appId') !== 'cloud' || window.__asterTianyiForm) return;
    if (window.top !== window) {
      try {
        const parent = new URL(document.referrer);
        if (window.parent !== window.top || parent.origin !== 'https://cloud.189.cn' ||
            parent.username || parent.password) return;
      } catch (_) { return; }
    }
    window.__asterTianyiForm = true;
    let observer, accountSelected = false;
    const visible = el => el && el.getClientRects().length && !el.disabled;
    const select = () => {
      const sms = document.getElementById('j-jump-sms');
      if (visible(sms)) {
        observer.disconnect();
        sms.click();
        return;
      }
      const account = document.getElementById('tab-pw');
      if (!accountSelected && visible(account)) {
        accountSelected = true;
        account.click();
      }
    };
    observer = new MutationObserver(select);
    observer.observe(document, {childList: true, subtree: true, attributes: true, attributeFilter: ['class', 'style', 'hidden']});
    select();
    setTimeout(() => observer.disconnect(), 15000);
  })()"####;

pub const TOUCH_SCRIPT: &str = r####"(() => {
    if (location.origin !== 'https://open.e.189.cn' ||
        location.pathname !== '/api/logbox/separate/web/index.html' ||
        new URL(location.href).searchParams.get('appId') !== 'cloud' ||
        !navigator.maxTouchPoints || !window.MouseEvent || window.__asterTianyiTouch ||
        /(phone|pad|pod|iPhone|iPod|ios|iPad|Android|Mobile|BlackBerry|IEMobile|MQQBrowser|JUC|Fennec|wOSBrowser|BrowserNG|WebOS|Symbian|Windows Phone)/i.test(navigator.userAgent)) return;
    if (window.top !== window) {
      try {
        const parent = new URL(document.referrer);
        if (window.parent !== window.top || parent.origin !== 'https://cloud.189.cn' ||
            parent.username || parent.password) return;
      } catch (_) { return; }
    }
    window.__asterTianyiTouch = true;
    let active = null;
    const style = () => {
      if (!document.head || document.getElementById('aster-tianyi-captcha-touch')) return;
      const node = document.createElement('style');
      node.id = 'aster-tianyi-captcha-touch';
      node.textContent = '#j__21cn_ecaptch_slider,#j__21cn_ecaptch_jigsaw{touch-action:none!important}';
      document.head.appendChild(node);
    };
    const mouse = (element, type, touch) => element.dispatchEvent(new MouseEvent(type, {
      bubbles: true, cancelable: true, view: window,
      clientX: touch.clientX, clientY: touch.clientY,
      screenX: touch.screenX, screenY: touch.screenY,
      button: 0, buttons: type === 'mouseup' ? 0 : 1,
    }));
    const cancel = () => {
      const previous = active;
      active = null;
      if (previous?.element.isConnected) document.getElementById('j__21cn_ecaptch_refresh')?.click();
    };
    style();
    if (!document.head) document.addEventListener('DOMContentLoaded', style, {once: true});
    document.addEventListener('touchstart', event => {
      if (active || event.touches.length !== 1) { cancel(); return; }
      const element = event.target?.closest?.('#j__21cn_ecaptch_slider,#j__21cn_ecaptch_jigsaw');
      if (!element || !['j__21cn_ecaptch_slider', 'j__21cn_ecaptch_jigsaw'].includes(element.id) ||
          element.ownerDocument !== document) return;
      style();
      active = {element, id: event.touches[0].identifier};
      if (event.cancelable) event.preventDefault();
      mouse(element, 'mousedown', event.touches[0]);
    }, {capture: true, passive: false});
    const move = (event, type) => {
      if (!active) return;
      if (!active.element.isConnected) { active = null; return; }
      if (event.touches.length > 1) { cancel(); return; }
      const touch = Array.from(event.changedTouches).find(touch => touch.identifier === active.id);
      if (!touch) return;
      const element = active.element;
      if (type === 'mouseup') active = null;
      if (event.cancelable) event.preventDefault();
      mouse(element, type, touch);
    };
    document.addEventListener('touchmove', event => move(event, 'mousemove'), {capture: true, passive: false});
    document.addEventListener('touchend', event => move(event, 'mouseup'), {capture: true, passive: false});
    document.addEventListener('touchcancel', cancel, {capture: true, passive: false});
  })()"####;

pub const BOOTSTRAP_SCRIPT: &str = r####"(() => {
    if (window.top !== window || !['https://cloud.189.cn', 'https://m.cloud.189.cn', 'https://h5.cloud.189.cn'].includes(location.origin)) return;
    if (window.__asterTianyiLogin) return;
    let latest = '';
    const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_-]{8,256}$/.test(value) ? value : '';
    const api = address => {
      try {
        const url = new URL(address, location.href);
        return url.origin === 'https://cloud.189.cn' && !url.username && !url.password && url.pathname.startsWith('/api/') ? url : null;
      } catch (_) { return null; }
    };
    const remember = (address, value) => {
      const id = identifier(value);
      if (id && api(address)) latest = id;
    };
    window.__asterTianyiLogin = {read: () => {
      const frame = document.getElementById('udb_login');
      const url = frame?.src ? api(frame.src) : null;
      if (url?.pathname === '/api/portal/loginUrl.action') remember(url.href, url.searchParams.get('browserId'));
      return {browserId: latest};
    }};
    if (typeof XMLHttpRequest !== 'undefined') {
      const requests = new WeakMap();
      const open = XMLHttpRequest.prototype.open;
      const setHeader = XMLHttpRequest.prototype.setRequestHeader;
      const send = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.open = function(method, address) {
        requests.set(this, {address: String(address), id: ''});
        return open.apply(this, arguments);
      };
      XMLHttpRequest.prototype.setRequestHeader = function(name, value) {
        const request = requests.get(this);
        if (request && String(name).toLowerCase() === 'browser-id') request.id = identifier(value);
        return setHeader.apply(this, arguments);
      };
      XMLHttpRequest.prototype.send = function() {
        const request = requests.get(this);
        if (request) remember(request.address, request.id);
        return send.apply(this, arguments);
      };
    }
    if (typeof window.fetch === 'function') {
      const fetch = window.fetch;
      window.fetch = function(input, init) {
        try {
          const address = typeof input === 'string' || input instanceof URL ? String(input) : input?.url;
          const headers = new Headers(init?.headers ?? input?.headers);
          remember(address, headers.get('Browser-Id'));
        } catch (_) {}
        return fetch.apply(this, arguments);
      };
    }
  })()"####;

pub const READ_SCRIPT: &str = r####"(() => {
    if (window.top !== window || !['https://cloud.189.cn', 'https://m.cloud.189.cn', 'https://h5.cloud.189.cn'].includes(location.origin)) return '';
    return JSON.stringify(window.__asterTianyiLogin?.read() || {});
  })()"####;
