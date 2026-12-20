//! Port of `lib/domain/ctfile_captcha.dart` (protocol data only).
//!
//! The Flutter WebView install/capture scripts are not needed in this crate;
//! the challenge/proof types preserve the official widget contract for callers
//! that host the verification page themselves.

use std::collections::HashMap;

use regex::Regex;
use serde_json::Value;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::new_id;

pub const TYPES: [&str; 4] = ["image", "altcha", "cap", "turnstile"];
pub const ORIGIN: &str = "https://h5.ctfile.com";
pub const REST_ORIGIN: &str = "https://rest.ctfile.com";

#[derive(Debug, Clone)]
pub struct CtfileCaptchaChallenge {
    pub kind: String,
    pub state: String,
    pub message: String,
    pub share: bool,
    pub image_headers: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct CtfileCaptchaProof {
    state: String,
    pub kind: String,
    value: String,
    id: String,
}

impl CtfileCaptchaChallenge {
    pub fn new(
        kind: &str,
        message: &str,
        share: bool,
        image_headers: HashMap<String, String>,
    ) -> AppResult<Self> {
        require(
            TYPES.contains(&kind),
            "城通验证方式已变化，请使用官网登录后的 Session Token",
        )?;
        Ok(Self {
            kind: kind.to_string(),
            state: new_id(),
            message: message.to_string(),
            share,
            image_headers,
        })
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

    pub fn url(&self) -> AppResult<String> {
        require(!self.is_image(), "请使用图片验证码")?;
        let params = [
            ("source", if self.share { "urlweb" } else { "p8" }),
            ("action", if self.share { "share_passcode" } else { "login" }),
            ("lang", "zh-hans"),
            ("theme", "light"),
            (
                "api",
                if self.share {
                    "https://urlapi.ctfile.com"
                } else {
                    REST_ORIGIN
                },
            ),
        ];
        let query = params
            .iter()
            .map(|(key, value)| {
                format!(
                    "{}={}",
                    crate::common::encode_query_component(key),
                    crate::common::encode_query_component(value)
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        Ok(format!("{ORIGIN}/captcha/{}.html?{query}", self.kind))
    }

    pub fn trusted_page(&self, value: Option<&str>) -> bool {
        if self.is_image() {
            return false;
        }
        let Some(value) = value else { return false };
        let (Ok(actual), Ok(expected)) = (url::Url::parse(value), self.url().and_then(|u| url::Url::parse(&u).map_err(|e| AppError::new(e.to_string())))) else {
            return false;
        };
        actual.scheme() == "https"
            && actual.host_str() == expected.host_str()
            && actual.port_or_known_default() == Some(443)
            && actual.username().is_empty()
            && actual.password().is_none()
            && actual.path() == expected.path()
            && expected.query_pairs().all(|(key, value)| {
                actual.query_pairs().filter(|(k, _)| k == &key).count() == 1
                    && actual.query_pairs().any(|(k, v)| k == key && v == value)
            })
    }

    pub fn image_url(&self, id: &str) -> AppResult<String> {
        require(
            self.is_image() && Regex::new(r"^[a-f0-9]{32}$").unwrap().is_match(id),
            "城通验证码标识无效",
        )?;
        Ok(format!(
            "{REST_ORIGIN}/p8/public/captcha/get?act=login&id={}&lang=zh-hans",
            crate::common::encode_query_component(id)
        ))
    }

    pub fn image_proof(&self, id: &str, answer: &str) -> AppResult<CtfileCaptchaProof> {
        self.image_url(id)?;
        let value = answer.trim();
        require(
            Regex::new(r"^[A-Za-z0-9]{5}$").unwrap().is_match(value),
            "请输入图片中的五位验证码",
        )?;
        Ok(CtfileCaptchaProof {
            state: self.state.clone(),
            kind: self.kind.clone(),
            value: value.to_string(),
            id: id.to_string(),
        })
    }

    pub fn proof_from_message(&self, value: &Value) -> Option<CtfileCaptchaProof> {
        let data: Json = as_json(value);
        let token = data.str("token");
        if self.is_image()
            || data.str("source") != self.source()
            || data.str("type") != self.kind
            || data.str("event") != "success"
            || !crate::common::valid_token(&token)
        {
            return None;
        }
        Some(CtfileCaptchaProof {
            state: self.state.clone(),
            kind: self.kind.clone(),
            value: token,
            id: String::new(),
        })
    }
}

impl CtfileCaptchaProof {
    pub fn belongs_to(&self, challenge: &CtfileCaptchaChallenge) -> bool {
        self.state == challenge.state && self.kind == challenge.kind
    }

    pub fn fields(&self) -> Vec<(String, String)> {
        if self.kind == "image" {
            vec![
                ("captcha_id".to_string(), self.id.clone()),
                ("captcha".to_string(), self.value.clone()),
            ]
        } else {
            vec![(format!("{}_token", self.kind), self.value.clone())]
        }
    }
}
