//! Xunlei wire protocol helpers. Port of `xunlei_protocol.dart` and
//! `domain/xunlei_web_login.dart` constants.

use std::sync::Arc;

use serde_json::Value;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, AsyncGate, Json};
use wenxi_core::models::Credential;
use wenxi_core::CredentialStore;

use crate::helpers::{md5_hex, sha1_hex};

/// `XunleiWebLogin` constants used by the protocol helpers.
pub struct XunleiWebLogin;

impl XunleiWebLogin {
    pub const CLIENT_ID: &'static str = "Xqp0kJBXWhwaTpB6";
    pub const STORAGE_KEY: &'static str = "credentials_Xqp0kJBXWhwaTpB6";
    pub const STORAGE_ORIGIN: &'static str = "https://pan.xunlei.com";
    pub const ACCOUNT_ORIGIN: &'static str = "https://i.xunlei.com";
    pub const ACCOUNT_CLIENT_ID: &'static str = "XW5SkOhLDjnOZP7J";
    pub const LOGIN_URL: &'static str =
        "https://i.xunlei.com/center/account/personal/login/?redirect_url=https%3A%2F%2Fpan.xunlei.com%2F";
}

/// `XunleiProtocol`.
pub struct XunleiProtocol;

impl XunleiProtocol {
    pub const AUTH_BASE: &'static str = "https://xluser-ssl.xunlei.com";
    pub const CLIENT_ID: &'static str = "Xp6vsxz_7IYVw2BB";
    pub const CLIENT_SECRET: &'static str = "Xp6vsy4tN9toTVdMSpomVdXpRmES";
    pub const VERSION: &'static str = "8.31.0.9726";
    pub const PACKAGE_NAME: &'static str = "com.xunlei.downloadprovider";
    pub const WEB_VERSION: &'static str = "1.93.9";
    pub const WEB_PACKAGE_NAME: &'static str = "pan.xunlei.com";
    pub const APP_UA: &'static str = "ANDROID-com.xunlei.downloadprovider/8.31.0.9726 netWorkType/5G appid/40 deviceName/Xiaomi_M2004j7ac deviceModel/M2004J7AC OSVersion/12 protocolVersion/301 platformVersion/10 sdkVersion/512000 Oauth2Client/0.9 (Linux 4_14_186-perf-gddfs8vbb238b) (JAVA 0)";

    const SALTS: [&'static str; 10] = [
        "9uJNVj/wLmdwKrJaVj/omlQ",
        "Oz64Lp0GigmChHMf/6TNfxx7O9PyopcczMsnf",
        "Eb+L7Ce+Ej48u",
        "jKY0",
        "ASr0zCl6v8W4aidjPK5KHd1Lq3t+vBFf41dqv5+fnOd",
        "wQlozdg6r1qxh0eRmt3QgNXOvSZO6q/GXK",
        "gmirk+ciAvIgA/cxUUCema47jr/YToixTT+Q6O",
        "5IiCoM9B1/788ntB",
        "P07JH0h6qoM6TSUAK2aL9T5s2QBVeY9JWvalf",
        "+oK0AN",
    ];

    const WEB_SALTS: [&'static str; 15] = [
        "nSRZ+dnDOmo6D1T2nSKYP2qJ",
        "IYXEGQcnn9EPsfbBGN7mOTeo",
        "KsNB42qr58JR7sZw/ZJpH+cy2",
        "GxVMxHYFNwWCjtPE",
        "+QoEaqp",
        "hsCZLjlslE/6v6uziIzGCnw7mL",
        "1X5EmnTRduq9YHHJrna",
        "vtWp5chbRbIiVvNn+l",
        "Zfk0F",
        "l",
        "Wj+LeMfybKPoZep3m6T3k",
        "lybzZGLYzhgBwM3CDO",
        "7oNGgod8jui69+Z",
        "pGW",
        "+gjRQKugSO3PXtWKa31cYZKI+z",
    ];

    pub fn device_sign(id: &str) -> String {
        let inner = sha1_hex(format!("{id}{}4034a062aaa22f906fca4fefe9fb3a3021", Self::PACKAGE_NAME).as_bytes());
        format!("div101.{id}{}", md5_hex(inner.as_bytes()))
    }

    pub fn captcha_sign(id: &str, timestamp: &str) -> String {
        let mut digest = format!(
            "{}{}{}{id}{timestamp}",
            Self::CLIENT_ID,
            Self::VERSION,
            Self::PACKAGE_NAME
        );
        for salt in Self::SALTS {
            digest = md5_hex(format!("{digest}{salt}").as_bytes());
        }
        format!("1.{digest}")
    }

    /// The official web client's qrImg signing chain (version 1.93.9).
    pub fn web_captcha_sign(id: &str, timestamp: &str) -> String {
        let mut digest = format!(
            "{}{}{}{id}{timestamp}",
            XunleiWebLogin::CLIENT_ID,
            Self::WEB_VERSION,
            Self::WEB_PACKAGE_NAME
        );
        for salt in Self::WEB_SALTS {
            digest = md5_hex(format!("{digest}{salt}").as_bytes());
        }
        format!("1.{digest}")
    }

    pub fn trusted_page(value: Option<&str>) -> bool {
        let Some(value) = value else {
            return false;
        };
        let Ok(uri) = url::Url::parse(value) else {
            return false;
        };
        uri.scheme() == "https"
            && uri.username().is_empty()
            && uri.password().is_none()
            && uri.port_or_known_default() == Some(443)
            && uri
                .host_str()
                .map(|host| host == "xunlei.com" || host.ends_with(".xunlei.com"))
                .unwrap_or(false)
    }

    pub fn trusted_callback(value: Option<&str>) -> bool {
        let Some(value) = value else {
            return false;
        };
        let Ok(uri) = url::Url::parse(value) else {
            return false;
        };
        uri.scheme() == "xlaccsdk01"
            && uri.host_str() == Some("xunlei.com")
            && uri.username().is_empty()
            && uri.password().is_none()
            && uri.port().is_none()
            && uri.path() == "/callback"
    }

    pub fn with_device_sign(url: &str, sign: &str) -> AppResult<String> {
        require(
            Self::trusted_page(Some(url)) && sign.starts_with("div101.") && sign.len() == 71,
            "无法打开此验证页面",
        )?;
        let mut uri = url::Url::parse(url).map_err(|_| AppError::new("无法打开此验证页面"))?;
        let existing: Vec<(String, String)> = uri
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let mut replaced = false;
        let mut next: Vec<(String, String)> = Vec::with_capacity(existing.len() + 1);
        for (key, value) in existing {
            if key == "deviceid" {
                next.push((key, sign.to_string()));
                replaced = true;
            } else {
                next.push((key, value));
            }
        }
        if !replaced {
            next.push(("deviceid".to_string(), sign.to_string()));
        }
        uri.query_pairs_mut().clear().extend_pairs(next);
        Ok(uri.to_string())
    }

    pub fn jwt(token: &str) -> Json {
        let Some(part) = token.split('.').nth(1) else {
            return Json::new();
        };
        let trimmed = part.trim_end_matches('=');
        use base64::Engine;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(part))
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(part));
        let Ok(bytes) = bytes else {
            return Json::new();
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            return Json::new();
        };
        as_json(&value)
    }
}

/// `XunleiDevice`.
#[derive(Debug, Clone)]
pub struct XunleiDevice {
    pub id: String,
    pub peer: String,
}

impl XunleiDevice {
    pub fn new(id: impl Into<String>, peer: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            peer: peer.into(),
        }
    }

    pub fn sign(&self) -> String {
        XunleiProtocol::device_sign(&self.id)
    }
}

/// `XunleiDevices`: stable per-installation device identity. When a
/// `CredentialStore` is supplied the ids are persisted under the same secret
/// keys as Dart; otherwise they live for the lifetime of the connector
/// (simplification: Rust `CloudConnector` methods do not receive a store).
pub struct XunleiDevices {
    vault: Option<Arc<dyn CredentialStore>>,
    cached: std::sync::Mutex<Option<XunleiDevice>>,
    gate: AsyncGate,
}

impl XunleiDevices {
    pub fn new(vault: Option<Arc<dyn CredentialStore>>) -> Self {
        Self {
            vault,
            cached: std::sync::Mutex::new(None),
            gate: AsyncGate::new(),
        }
    }

    pub async fn get(&self) -> AppResult<XunleiDevice> {
        self.gate
            .run(|| async {
                if let Some(vault) = &self.vault {
                    let identifier = |key: &'static str| async move {
                        let old = vault.secret(key);
                        if let Some(value) = old {
                            if value.len() == 32 && value.chars().all(|c| c.is_ascii_hexdigit()) {
                                return Ok::<String, AppError>(value);
                            }
                        }
                        let id = wenxi_core::models::new_id().replace('-', "");
                        vault.put_secret(key, &id).await?;
                        Ok(id)
                    };
                    let id = identifier("xunlei.device_id").await?;
                    let peer = identifier("xunlei.peer_id").await?;
                    let device = XunleiDevice::new(id, peer);
                    if vault.secret("xunlei.device_sign").as_deref() != Some(device.sign().as_str())
                    {
                        vault.put_secret("xunlei.device_sign", &device.sign()).await?;
                    }
                    return Ok(device);
                }
                if let Ok(cached) = self.cached.lock() {
                    if let Some(device) = cached.as_ref() {
                        return Ok(device.clone());
                    }
                }
                let id = wenxi_core::models::new_id().replace('-', "");
                let peer = wenxi_core::models::new_id().replace('-', "");
                let device = XunleiDevice::new(id, peer);
                if let Ok(mut cached) = self.cached.lock() {
                    *cached = Some(device.clone());
                }
                Ok(device)
            })
            .await
    }
}

/// Credential field helper shared by login and connector code.
pub fn credential_value(credential: &Credential, one: &str, two: &str) -> String {
    let first = credential.field(one).trim().to_string();
    if !first.is_empty() {
        first
    } else {
        credential.field(two).trim().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::json::JsonExt;

    #[test]
    fn device_sign_has_expected_shape() {
        let id = "0123456789abcdef0123456789abcdef";
        let sign = XunleiProtocol::device_sign(id);
        assert!(sign.starts_with(&format!("div101.{id}")));
        assert_eq!(sign.len(), 71);
    }

    #[test]
    fn captcha_sign_chains_salts() {
        let sign = XunleiProtocol::captcha_sign("device", "1700000000000");
        assert!(sign.starts_with("1."));
        assert_eq!(sign.len(), 34);
        let web = XunleiProtocol::web_captcha_sign("device", "1700000000000");
        assert!(web.starts_with("1."));
        assert_eq!(web.len(), 34);
        assert_ne!(sign, web);
    }

    #[test]
    fn trusted_page_and_callback_rules() {
        assert!(XunleiProtocol::trusted_page(Some(
            "https://xunlei.com/verify?x=1"
        )));
        assert!(XunleiProtocol::trusted_page(Some(
            "https://i.xunlei.com/a"
        )));
        assert!(!XunleiProtocol::trusted_page(Some(
            "http://xunlei.com/verify"
        )));
        assert!(!XunleiProtocol::trusted_page(Some(
            "https://xunlei.com.evil.example/"
        )));
        assert!(!XunleiProtocol::trusted_page(Some(
            "https://user@xunlei.com/"
        )));
        assert!(XunleiProtocol::trusted_callback(Some(
            "xlaccsdk01://xunlei.com/callback"
        )));
        assert!(!XunleiProtocol::trusted_callback(Some(
            "xlaccsdk01://xunlei.com/other"
        )));
    }

    #[test]
    fn jwt_decodes_payload_and_tolerates_garbage() {
        use base64::Engine;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"sub":"42","exp":1700000000}"#);
        let token = format!("x.{payload}.y");
        let claims = XunleiProtocol::jwt(&token);
        assert_eq!(claims.str("sub"), "42");
        assert_eq!(claims.integer("exp"), 1_700_000_000);
        assert!(XunleiProtocol::jwt("not-a-jwt").is_empty());
    }

    #[test]
    fn with_device_sign_validates_and_replaces() {
        let sign = XunleiProtocol::device_sign("0123456789abcdef0123456789abcdef");
        let url = XunleiProtocol::with_device_sign("https://xunlei.com/verify?a=1", &sign).unwrap();
        assert!(url.contains("a=1"));
        assert!(url.contains(&format!("deviceid={sign}")));
        let replaced = XunleiProtocol::with_device_sign(
            &format!("https://xunlei.com/verify?deviceid=old"),
            &sign,
        )
        .unwrap();
        assert!(replaced.contains(&format!("deviceid={sign}")));
        assert!(!replaced.contains("old"));
        let err = XunleiProtocol::with_device_sign("https://evil.example/", &sign).unwrap_err();
        assert_eq!(err.message, "无法打开此验证页面");
    }
}
