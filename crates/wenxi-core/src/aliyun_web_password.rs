//! Port of `lib/domain/aliyun_web_password.dart`.
//!
//! A single, short-lived submission to Aliyun's official password form. The
//! frame scripts contain no credentials; only the ready, trusted frame chain
//! receives the values after the native form is submitted.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::models::new_id;

fn render_template(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = String::new();
    let mut rest = template;
    while !rest.is_empty() {
        let mut earliest: Option<(usize, &str, &str)> = None;
        for (token, value) in replacements {
            if let Some(index) = rest.find(token) {
                if earliest.map(|(current, _, _)| index < current).unwrap_or(true) {
                    earliest = Some((index, token, value));
                }
            }
        }
        let Some((index, token, value)) = earliest else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..index]);
        out.push_str(value);
        rest = &rest[index + token.len()..];
    }
    out
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

pub struct AliyunWebPassword {
    pub id: String,
    clock: Instant,
    username: String,
    password: String,
    remembered_username: String,
    remembered_password: String,
}

impl AliyunWebPassword {
    pub fn new(username: &str, password: &str) -> Self {
        Self {
            id: new_id(),
            clock: Instant::now(),
            username: username.to_string(),
            password: password.to_string(),
            remembered_username: username.to_string(),
            remembered_password: password.to_string(),
        }
    }

    pub fn remembered_login(&self) -> HashMap<String, String> {
        if self.remembered_username.is_empty() || self.remembered_password.is_empty() {
            return HashMap::new();
        }
        let mut map = HashMap::new();
        map.insert("loginUsername".into(), self.remembered_username.clone());
        map.insert("loginPassword".into(), self.remembered_password.clone());
        map
    }

    pub fn pending(&self) -> bool {
        !self.username.is_empty() && !self.password.is_empty()
    }

    pub fn expired(&self) -> bool {
        self.clock.elapsed() >= Duration::from_secs(60)
    }

    pub fn clear(&mut self) {
        self.username.clear();
        self.password.clear();
        self.remembered_username.clear();
        self.remembered_password.clear();
    }

    pub fn status_script(&self) -> String {
        let id = json_string(&self.id);
        render_template(STATUS_SCRIPT_TEMPLATE, &[("__JSON_ID__", id.as_str())])
    }

    pub fn take_submission_script(&mut self) -> Option<String> {
        if !self.pending() || self.expired() {
            self.clear();
            return None;
        }
        let values = serde_json::to_string(&(&self.username, &self.password))
            .unwrap_or_else(|_| "[]".to_string());
        self.username.clear();
        self.password.clear();
        let id = json_string(&self.id);
        Some(render_template(
            TAKE_SUBMISSION_SCRIPT_TEMPLATE,
            &[("__JSON_ID__", id.as_str()), ("__VALUES__", values.as_str())],
        ))
    }

    pub fn bootstrap_script(&self) -> String {
        let id = json_string(&self.id);
        render_template(BOOTSTRAP_SCRIPT_TEMPLATE, &[("__JSON_ID__", id.as_str())])
    }
}

impl AliyunWebPassword {
    pub const ORIGINS: [&'static str; 5] = [
        "https://www.alipan.com",
        "https://auth.alipan.com",
        "https://auth.aliyundrive.com",
        "https://passport.alipan.com",
        "https://passport.aliyundrive.com",
    ];
}

pub const STATUS_SCRIPT_TEMPLATE: &str = r####"(() => {
    if (location.origin !== 'https://www.alipan.com') return 'unavailable';
    const bridge = window.__asterAliPassword;
    return bridge && bridge.id === __JSON_ID__ ? bridge.status : 'waiting';
  })()"####;

pub const TAKE_SUBMISSION_SCRIPT_TEMPLATE: &str = r####"(() => {
      if (location.origin !== 'https://www.alipan.com') return 'unavailable';
      const bridge = window.__asterAliPassword;
      if (!bridge || bridge.id !== __JSON_ID__ || bridge.status !== 'ready') return 'unavailable';
      return bridge.submit(...__VALUES__);
    })()"####;

pub const BOOTSTRAP_SCRIPT_TEMPLATE: &str = r####"(() => {
    const id = __JSON_ID__;
    const main = 'https://www.alipan.com';
    const auth = ['https://auth.alipan.com', 'https://auth.aliyundrive.com'];
    const passport = ['https://passport.alipan.com', 'https://passport.aliyundrive.com'];
    const origin = location.origin;
    if (![main, ...auth, ...passport].includes(origin) || window.__asterAliPasswordInstalled === id) return;
    window.__asterAliPasswordInstalled = id;
    const deadline = Date.now() + 60000;
    const valid = event => event.data && event.data.asterLogin === id && Date.now() < deadline;
    const child = (event, origins) => {
      if (!origins.includes(event.origin)) return null;
      return [...document.querySelectorAll('iframe')].find(frame => {
        try {
          return frame.contentWindow === event.source && new URL(frame.src, location.href).origin === event.origin;
        } catch (_) { return false; }
      });
    };
    const send = (target, targetOrigin, kind, extra = {}) => {
      target.postMessage({asterLogin: id, kind, ...extra}, targetOrigin);
    };
    if (origin === main && window === window.top) {
      let frame = null, frameOrigin = '';
      const bridge = window.__asterAliPassword = {
        id, status: 'waiting',
        submit: (username, password) => {
          if (Date.now() >= deadline || bridge.status !== 'ready' || !frame || !frame.isConnected ||
              new URL(frame.src, location.href).origin !== frameOrigin) return 'unavailable';
          try { localStorage.removeItem('token'); }
          catch (_) { return 'unavailable'; }
          bridge.status = 'sent';
          send(frame.contentWindow, frameOrigin, 'credentials', {username, password});
          return 'sent';
        }
      };
      window.addEventListener('message', event => {
        if (!valid(event)) return;
        const sender = child(event, auth);
        if (!sender) return;
        if (event.data.kind === 'ready' && bridge.status === 'waiting') {
          frame = sender; frameOrigin = event.origin; bridge.status = 'ready';
        } else if (sender === frame && ['submitted', 'unavailable'].includes(event.data.kind)) {
          bridge.status = event.data.kind;
        }
      });
      return;
    }
    if (auth.includes(origin) && window !== window.top) {
      let frame = null, frameOrigin = '', sent = false;
      window.addEventListener('message', event => {
        if (!valid(event)) return;
        const sender = child(event, passport);
        if (sender) {
          if (event.data.kind === 'ready' && !sent) {
            frame = sender; frameOrigin = event.origin;
            send(parent, main, 'ready');
          } else if (sender === frame && ['submitted', 'unavailable'].includes(event.data.kind)) {
            send(parent, main, event.data.kind);
          }
        } else if (!sent && event.source === parent && event.origin === main && event.data.kind === 'credentials') {
          sent = true;
          if (!frame || !frame.isConnected || new URL(frame.src, location.href).origin !== frameOrigin) {
            send(parent, main, 'unavailable'); return;
          }
          send(frame.contentWindow, frameOrigin, 'credentials', {
            username: event.data.username, password: event.data.password
          });
        }
      });
      return;
    }
    if (!passport.includes(origin) || window === window.top || location.pathname !== '/mini_login.htm') return;
    let accepted = false, switchCount = 0;
    const fields = () => {
      const username = document.getElementById('fm-login-id');
      const password = document.getElementById('fm-login-password');
      const form = password && password.closest('form');
      const button = form && form.querySelector('button[type="submit"], button.password-login');
      return username && password && password.getClientRects().length && button ? {username, password, button} : null;
    };
    const announce = () => {
      if (accepted || Date.now() >= deadline) { clearInterval(timer); return; }
      if (fields()) {
        for (const target of auth) send(parent, target, 'ready');
      } else if (switchCount < 3) {
        const tab = [...document.querySelectorAll('a')].find(link => link.textContent.trim() === '账号登录');
        if (tab) { switchCount++; tab.click(); }
      }
    };
    window.addEventListener('message', event => {
      if (!valid(event) || accepted || event.source !== parent || !auth.includes(event.origin) || event.data.kind !== 'credentials') return;
      accepted = true;
      clearInterval(timer);
      const form = fields();
      if (!form || typeof event.data.username !== 'string' || typeof event.data.password !== 'string') {
        send(parent, event.origin, 'unavailable'); return;
      }
      const set = (input, value) => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value);
        input.dispatchEvent(new Event('input', {bubbles: true}));
        input.dispatchEvent(new Event('change', {bubbles: true}));
      };
      set(form.username, event.data.username);
      set(form.password, event.data.password);
      const replyOrigin = event.origin;
      setTimeout(() => {
        if (!form.button.isConnected || form.button.disabled) {
          send(parent, replyOrigin, 'unavailable'); return;
        }
        form.button.click();
        send(parent, replyOrigin, 'submitted');
      }, 80);
    });
    const timer = setInterval(announce, 200);
    announce();
  })();"####;
