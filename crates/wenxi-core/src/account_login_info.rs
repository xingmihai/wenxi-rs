//! Port of `lib/domain/account_login_info.dart`.

use serde_json::Value;

use crate::auth::LoginCredentials;
use crate::json::{Json, JsonExt};
use crate::models::{CloudPlatform, Credential};
use crate::web_tokens::WebTokens;
use crate::weiyun_web_login::WeiyunWebLogin;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountLoginField {
    pub key: String,
    pub label: String,
    pub value: String,
}

impl AccountLoginField {
    pub fn new(key: impl Into<String>, label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            label: label.into(),
            value: value.into(),
        }
    }
}

/// A view of saved authentication material, independent of the active account.
/// Login passwords and application secrets are never part of this export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountLoginInfo {
    pub fields: Vec<AccountLoginField>,
    pub preferred_key: Option<String>,
}

fn plain(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed != "null"
        && trimmed != "undefined"
        && !value.chars().any(|c| {
            let code = c as u32;
            code <= 0x1f || code == 0x7f || (0x80..=0x9f).contains(&code)
        })
}

fn read_value(credential: &Credential, data: &Json, keys: &[&str]) -> String {
    for key in keys {
        if let Some(value) = credential.fields.get(*key) {
            if plain(value) {
                return value.trim().to_string();
            }
        }
    }
    for key in keys {
        if let Some(Value::String(value)) = data.get(*key) {
            if plain(value) {
                return value.trim().to_string();
            }
        }
    }
    String::new()
}

fn add_field(
    fields: &mut Vec<AccountLoginField>,
    platform: CloudPlatform,
    key: &str,
    label: &str,
    value: String,
) {
    if value.is_empty() {
        return;
    }
    // Aliyun device sessions are generated locally. Export only the saved
    // account credentials, without device parameters or client defaults.
    if platform == CloudPlatform::Aliyun
        && !matches!(key, "cookie" | "accessToken" | "refreshToken" | "userId")
    {
        return;
    }
    fields.push(AccountLoginField::new(key, label, value));
}

fn if_empty(value: String, fallback: String) -> String {
    if value.is_empty() {
        fallback
    } else {
        value
    }
}

impl AccountLoginInfo {
    pub fn field(&self, key: &str) -> Option<&AccountLoginField> {
        self.fields.iter().find(|field| field.key == key)
    }

    pub fn preferred(&self) -> Option<&AccountLoginField> {
        self.preferred_key
            .as_deref()
            .and_then(|key| self.field(key))
    }

    pub fn has_cookie(&self) -> bool {
        self.field("cookie").is_some()
    }

    pub fn copy_label(&self) -> &'static str {
        match self.preferred_key.as_deref() {
            None => "复制登录信息",
            Some("webdavUrl") => "复制连接地址",
            Some("cookie") => "复制 Cookie",
            Some("authorization") => "复制授权信息",
            Some("tokenInfo") => "复制登录信息",
            _ => "复制 Token",
        }
    }

    pub fn method(&self) -> &'static str {
        if self.field("webdavUrl").is_some() {
            return "WebDAV 连接";
        }
        if self.has_cookie() {
            let plain_cookie = self.preferred_key.as_deref() == Some("cookie")
                && !self
                    .fields
                    .iter()
                    .any(|field| field.key.to_lowercase().contains("token"));
            return if plain_cookie {
                "Cookie 登录"
            } else {
                "Cookie / Token 登录"
            };
        }
        if self.preferred().is_some() {
            "Token 登录"
        } else {
            "暂无登录凭据"
        }
    }

    pub fn json(&self) -> String {
        if self.fields.is_empty() {
            return "{}".to_string();
        }
        let mut out = String::from("{\n");
        for (index, field) in self.fields.iter().enumerate() {
            if index > 0 {
                out.push_str(",\n");
            }
            out.push_str("  ");
            out.push_str(&serde_json::to_string(&field.key).unwrap_or_default());
            out.push_str(": ");
            out.push_str(&serde_json::to_string(&field.value).unwrap_or_default());
        }
        out.push_str("\n}");
        out
    }

    pub fn from(
        platform: CloudPlatform,
        credential: Option<&Credential>,
        legacy_access_token: &str,
    ) -> AccountLoginInfo {
        let Some(credential) = credential else {
            return AccountLoginInfo {
                fields: Vec::new(),
                preferred_key: None,
            };
        };
        if platform == CloudPlatform::Webdav {
            let mut fields = vec![AccountLoginField::new(
                "webdavUrl",
                "WebDAV 目录地址",
                credential.primary(),
            )];
            if !credential.field("username").is_empty() {
                fields.push(AccountLoginField::new(
                    "username",
                    "用户名",
                    credential.field("username"),
                ));
            }
            return AccountLoginInfo {
                fields,
                preferred_key: Some("webdavUrl".to_string()),
            };
        }

        let mut data = WebTokens::decode(&credential.primary());
        if (platform == CloudPlatform::Feijipan || platform == CloudPlatform::ILanzou)
            && !data.obj("common").is_empty()
        {
            data = data.obj("common");
        }

        let mut fields: Vec<AccountLoginField> = Vec::new();
        let cookie = LoginCredentials::saved_cookie(platform, Some(credential)).unwrap_or_default();
        add_field(&mut fields, platform, "cookie", "Cookie", cookie.clone());

        let mut access = read_value(
            credential,
            &data,
            &["accessToken", "access_token", "authorToken"],
        );
        if platform == CloudPlatform::Pan123 && access.is_empty() && plain(legacy_access_token) {
            access = legacy_access_token.to_string();
        }
        let mut refresh = read_value(credential, &data, &["refreshToken", "refresh_token"]);
        let primary = credential.primary();
        let plain_primary = plain(&primary)
            && !primary.starts_with('{')
            && !primary.starts_with('[')
            && !primary.starts_with('"');
        if WebTokens::supports(platform) && plain_primary {
            if platform == CloudPlatform::Aliyun || platform == CloudPlatform::Wopan {
                if refresh.is_empty() {
                    refresh = primary.clone();
                }
            } else if access.is_empty() {
                access = primary.clone();
            }
        }
        if platform == CloudPlatform::Pan123
            && access.is_empty()
            && plain_primary
            && (matches!(
                credential.field("authType").as_str(),
                "webToken" | "passwordToken"
            ) || (credential.secondary().is_empty() && WebTokens::valid_token(&primary)))
        {
            access = primary.clone();
        }
        if platform == CloudPlatform::Xunlei
            && refresh.is_empty()
            && WebTokens::valid_token(&credential.secondary())
        {
            refresh = credential.secondary();
        }
        if platform == CloudPlatform::Feijipan || platform == CloudPlatform::ILanzou {
            add_field(
                &mut fields,
                platform,
                "appToken",
                "应用令牌（appToken）",
                if_empty(read_value(credential, &data, &["appToken"]), access.clone()),
            );
        } else {
            add_field(
                &mut fields,
                platform,
                "accessToken",
                "访问令牌（Access Token）",
                access.clone(),
            );
        }
        add_field(
            &mut fields,
            platform,
            "refreshToken",
            "刷新令牌（Refresh Token）",
            refresh.clone(),
        );
        if platform == CloudPlatform::Github && plain_primary {
            add_field(
                &mut fields,
                platform,
                "token",
                "个人访问令牌（Token）",
                primary.clone(),
            );
        }
        if platform == CloudPlatform::Ctfile
            && cookie.is_empty()
            && plain_primary
            && WebTokens::valid_token(&primary)
        {
            add_field(
                &mut fields,
                platform,
                "sessionToken",
                "会话令牌（Session Token）",
                primary.clone(),
            );
        }
        add_field(
            &mut fields,
            platform,
            "authorization",
            "授权信息（Authorization）",
            read_value(credential, &data, &["authorization", "Authorization"]),
        );
        if platform == CloudPlatform::Weiyun {
            let raw_tokens = if !credential.field("weiyunTokenInfo").is_empty() {
                Value::String(credential.field("weiyunTokenInfo"))
            } else {
                data.get("tokenInfo").cloned().unwrap_or(Value::Null)
            };
            let tokens = WeiyunWebLogin::token_info(Some(&raw_tokens));
            if !tokens.is_empty() {
                add_field(
                    &mut fields,
                    platform,
                    "tokenInfo",
                    "登录令牌信息（JSON）",
                    serde_json::to_string(&Value::Object(tokens)).unwrap_or_default(),
                );
            }
            let raw_header = if !credential.field("weiyunRequestHeader").is_empty() {
                Value::String(credential.field("weiyunRequestHeader"))
            } else {
                data.get("requestHeader").cloned().unwrap_or(Value::Null)
            };
            let header = WeiyunWebLogin::request_header(Some(&raw_header));
            if !header.is_empty() {
                add_field(
                    &mut fields,
                    platform,
                    "requestHeader",
                    "会话请求信息（JSON）",
                    serde_json::to_string(&Value::Object(header)).unwrap_or_default(),
                );
            }
            add_field(
                &mut fields,
                platform,
                "csrf",
                "会话校验值（CSRF）",
                read_value(credential, &data, &["weiyunCsrf", "csrf"]),
            );
        }

        let mut preferred_keys: Vec<&str> = vec!["cookie"];
        if platform == CloudPlatform::Aliyun || platform == CloudPlatform::Wopan {
            preferred_keys.push("refreshToken");
        }
        preferred_keys.extend([
            "accessToken",
            "appToken",
            "token",
            "sessionToken",
            "refreshToken",
            "authorization",
            "tokenInfo",
        ]);
        let preferred = preferred_keys
            .iter()
            .find(|key| fields.iter().any(|field| field.key == **key))
            .map(|key| (*key).to_string());
        if preferred.is_some() {
            let extras: [(&str, &str, &[&str]); 4] = [
                ("userId", "用户标识", &["userId", "user_id"]),
                ("deviceId", "设备标识", &["deviceId", "device_id"]),
                ("uuid", "设备编号（UUID）", &["uuid"]),
                (
                    "captchaToken",
                    "验证令牌（Captcha Token）",
                    &["captchaToken", "captcha_token"],
                ),
            ];
            for (key, label, aliases) in extras {
                let value = read_value(credential, &data, aliases);
                add_field(&mut fields, platform, key, label, value);
            }
        }
        AccountLoginInfo {
            fields,
            preferred_key: preferred,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AccountLoginInfo;
    use crate::models::{CloudPlatform, Credential};
    use std::collections::HashMap;

    #[test]
    fn exports_webdav_and_cookie_fields() {
        let mut fields = HashMap::new();
        fields.insert("primary".to_string(), "https://dav.example.com".to_string());
        fields.insert("username".to_string(), "alice".to_string());
        let credential = Credential::new("WebDAV", fields);
        let info = AccountLoginInfo::from(CloudPlatform::Webdav, Some(&credential), "");
        assert_eq!(info.preferred_key.as_deref(), Some("webdavUrl"));
        assert_eq!(info.copy_label(), "复制连接地址");
        assert_eq!(info.method(), "WebDAV 连接");
        assert!(info.json().contains("\"webdavUrl\": \"https://dav.example.com\""));

        let mut fields = HashMap::new();
        fields.insert("primary".to_string(), "BDUSS=abc".to_string());
        let credential = Credential::new("百度网盘", fields);
        let info = AccountLoginInfo::from(CloudPlatform::Baidu, Some(&credential), "");
        assert_eq!(info.field("cookie").unwrap().value, "BDUSS=abc");
        assert_eq!(info.method(), "Cookie 登录");
        assert_eq!(info.copy_label(), "复制 Cookie");
    }
}
