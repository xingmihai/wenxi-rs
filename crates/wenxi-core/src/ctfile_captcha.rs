//! Port of `lib/domain/ctfile_captcha.dart`.
//!
//! Uses the official hosted verification widgets for login and public shares.
//! A proof belongs to one challenge and is consumed by its official endpoint.

use std::collections::HashMap;
use std::fmt;

use regex::Regex;
use serde_json::Value;

use crate::error::{require, AppError, AppResult};
use crate::json::as_json;
use crate::models::new_id;
use crate::web_tokens::WebTokens;

#[derive(Clone, PartialEq, Eq)]
pub struct CtfileCaptchaChallenge {
    pub kind: String,
    pub state: String,
    pub message: String,
    pub share: bool,
    pub image_headers: HashMap<String, String>,
}

pub const CTFILE_CAPTCHA_TYPES: [&str; 4] = ["image", "altcha", "cap", "turnstile"];
pub const CTFILE_CAPTCHA_ORIGIN: &str = "https://h5.ctfile.com";
pub const CTFILE_REST_ORIGIN: &str = "https://rest.ctfile.com";

fn json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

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

impl CtfileCaptchaChallenge {
    pub fn new(
        kind: &str,
        message: Option<&str>,
        share: bool,
        image_headers: HashMap<String, String>,
    ) -> AppResult<Self> {
        require(
            CTFILE_CAPTCHA_TYPES.contains(&kind),
            "城通验证方式已变化，请使用官网登录后的 Session Token",
        )?;
        Ok(Self {
            kind: kind.to_string(),
            state: new_id(),
            message: message.unwrap_or("请完成城通安全验证").to_string(),
            share,
            image_headers,
        })
    }

    pub fn with_defaults(kind: &str) -> AppResult<Self> {
        CtfileCaptchaChallenge::new(kind, None, false, HashMap::new())
    }

    pub fn is_image(&self) -> bool {
        self.kind == "image"
    }

    fn source(&self) -> &'static str {
        if self.kind == "turnstile" {
            "ctfile-turnstile"
        } else {
            "ctfile-captcha"
        }
    }

    pub fn url(&self) -> AppResult<url::Url> {
        require(!self.is_image(), "请使用图片验证码")?;
        let mut url = url::Url::parse(&format!(
            "{}/captcha/{}.html",
            CTFILE_CAPTCHA_ORIGIN, self.kind
        ))
        .map_err(|_| AppError::new("城通验证地址无效"))?;
        url.query_pairs_mut()
            .append_pair("source", if self.share { "urlweb" } else { "p8" })
            .append_pair(
                "action",
                if self.share {
                    "share_passcode"
                } else {
                    "login"
                },
            )
            .append_pair("lang", "zh-hans")
            .append_pair("theme", "light")
            .append_pair(
                "api",
                if self.share {
                    "https://urlapi.ctfile.com"
                } else {
                    CTFILE_REST_ORIGIN
                },
            );
        Ok(url)
    }

    pub fn trusted_page(&self, value: Option<&str>) -> bool {
        if self.is_image() {
            return false;
        }
        let Some(value) = value else {
            return false;
        };
        let Ok(uri) = url::Url::parse(value) else {
            return false;
        };
        let Ok(expected) = self.url() else {
            return false;
        };
        if uri.scheme() != "https"
            || uri.host_str() != expected.host_str()
            || uri.port_or_known_default() != Some(443)
            || !uri.username().is_empty()
            || uri.password().is_some()
            || uri.path() != expected.path()
        {
            return false;
        }
        let actual: Vec<(String, String)> = uri
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        expected.query_pairs().all(|(key, value)| {
            let matches: Vec<&str> = actual
                .iter()
                .filter(|(candidate, _)| candidate == key.as_ref())
                .map(|(_, candidate)| candidate.as_str())
                .collect();
            matches.len() == 1 && matches[0] == value.as_ref()
        })
    }

    pub fn image_url(&self, id: &str) -> AppResult<url::Url> {
        require(
            self.is_image()
                && Regex::new(r"^[a-f0-9]{32}$")
                    .map(|re| re.is_match(id))
                    .unwrap_or(false),
            "城通验证码标识无效",
        )?;
        let mut url = url::Url::parse(&format!(
            "{}/p8/public/captcha/get",
            CTFILE_REST_ORIGIN
        ))
        .map_err(|_| AppError::new("城通验证地址无效"))?;
        url.query_pairs_mut()
            .append_pair("act", "login")
            .append_pair("id", id)
            .append_pair("lang", "zh-hans");
        Ok(url)
    }

    pub fn image_proof(&self, id: &str, answer: &str) -> AppResult<CtfileCaptchaProof> {
        self.image_url(id)?;
        let value = answer.trim();
        require(
            Regex::new(r"^[A-Za-z0-9]{5}$")
                .map(|re| re.is_match(value))
                .unwrap_or(false),
            "请输入图片中的五位验证码",
        )?;
        Ok(CtfileCaptchaProof::new(
            self.state.clone(),
            self.kind.clone(),
            value.to_string(),
            id.to_string(),
        ))
    }

    pub fn proof_from_message(&self, value: Option<&Value>) -> Option<CtfileCaptchaProof> {
        let data = value.map(as_json).unwrap_or_default();
        if self.is_image()
            || data.get("source").and_then(Value::as_str) != Some(self.source())
            || data.get("type").and_then(Value::as_str) != Some(self.kind.as_str())
            || data.get("event").and_then(Value::as_str) != Some("success")
        {
            return None;
        }
        let token = data.get("token").and_then(Value::as_str)?;
        if !WebTokens::valid_token(token) {
            return None;
        }
        Some(CtfileCaptchaProof::new(
            self.state.clone(),
            self.kind.clone(),
            token.to_string(),
            String::new(),
        ))
    }

    fn page_guard(&self) -> AppResult<String> {
        let url = self.url()?;
        Ok(format!(
            "window === window.top && location.origin === '{CTFILE_CAPTCHA_ORIGIN}' && location.pathname === {}",
            json_string(url.path())
        ))
    }

    pub fn install_script(&self) -> AppResult<String> {
        let guard = self.page_guard()?;
        let source = json_string(self.source());
        let kind = json_string(&self.kind);
        Ok(render_template(
            INSTALL_SCRIPT_TEMPLATE,
            &[
                ("__PAGE_GUARD__", guard.as_str()),
                ("__JSON_SOURCE__", source.as_str()),
                ("__JSON_TYPE__", kind.as_str()),
            ],
        ))
    }

    pub fn capture_script(&self) -> AppResult<String> {
        let guard = self.page_guard()?;
        Ok(render_template(
            CAPTURE_SCRIPT_TEMPLATE,
            &[("__PAGE_GUARD__", guard.as_str())],
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtfileShareVerificationRequired {
    pub challenge: CtfileCaptchaChallenge,
}

impl CtfileShareVerificationRequired {
    pub fn new(challenge: CtfileCaptchaChallenge) -> Self {
        Self { challenge }
    }

    pub fn message(&self) -> &str {
        &self.challenge.message
    }

    pub fn into_app_error(self) -> AppError {
        AppError::new(self.challenge.message.clone())
    }
}

impl fmt::Display for CtfileShareVerificationRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.challenge.message)
    }
}

impl std::error::Error for CtfileShareVerificationRequired {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtfileCaptchaProof {
    state: String,
    kind: String,
    value: String,
    id: String,
}

impl CtfileCaptchaProof {
    fn new(state: String, kind: String, value: String, id: String) -> Self {
        Self {
            state,
            kind,
            value,
            id,
        }
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn belongs_to(&self, challenge: &CtfileCaptchaChallenge) -> bool {
        self.state == challenge.state && self.kind == challenge.kind
    }

    pub fn fields(&self) -> HashMap<String, String> {
        let mut fields = HashMap::new();
        if self.kind == "image" {
            fields.insert("captcha_id".into(), self.id.clone());
            fields.insert("captcha".into(), self.value.clone());
        } else {
            fields.insert(format!("{}_token", self.kind), self.value.clone());
        }
        fields
    }
}

impl fmt::Debug for CtfileCaptchaChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtfileCaptchaChallenge")
            .field("kind", &self.kind)
            .field("state", &self.state)
            .field("message", &self.message)
            .field("share", &self.share)
            .finish()
    }
}

pub const INSTALL_SCRIPT_TEMPLATE: &str = r####"(() => {
    if (!(__PAGE_GUARD__) || window.__asterCtfileCaptureInstalled) return;
    window.__asterCtfileCaptureInstalled = true;
    const receive = raw => {
      let message;
      try { message = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch (_) { return; }
      if (!message || message.source !== __JSON_SOURCE__ ||
          message.type !== __JSON_TYPE__ ||
          !['ready','verifying','interactive','success','expired','error'].includes(message.event)) return;
      window.__asterCtfileCaptcha = {
        source: message.source, type: message.type, event: message.event,
        token: typeof message.token === 'string' ? message.token : '',
        error: typeof message.error === 'string' ? message.error : ''
      };
    };
    window.ReactNativeWebView = {postMessage: receive};
    // Older WebViews may inject at page-start after the widget has loaded.
    // Collect an already verified official widget, or its next verified event.
    if (__JSON_TYPE__ === 'altcha') {
      const attach = () => {
        const widget = document.querySelector('altcha-widget');
        if (!widget) return;
        const success = token => receive({source: 'ctfile-captcha', type: 'altcha', event: 'success', token});
        widget.addEventListener('verified', event => success(event.detail?.payload || ''));
        if (widget.querySelector('.altcha')?.getAttribute('data-state') === 'verified') {
          success(widget.querySelector('input[type="hidden"]')?.value || '');
        }
      };
      if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', attach, {once:true});
      else attach();
    }
  })();"####;

pub const CAPTURE_SCRIPT_TEMPLATE: &str = r####"(() => {
    if (!(__PAGE_GUARD__)) return '';
    const message = window.__asterCtfileCaptcha;
    window.__asterCtfileCaptcha = null;
    return message ? JSON.stringify(message) : '';
  })();"####;
