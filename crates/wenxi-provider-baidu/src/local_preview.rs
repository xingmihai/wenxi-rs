//! Port of `lib/data/providers/baidu_local_preview.dart`.
//!
//! Account preview resolution runs on the device with per-request state.

use std::sync::OnceLock;

use base64::Engine;
use regex::Regex;
use serde_json::json;

use wenxi_core::error::{AppError, AppResult, ErrorKind};
use wenxi_core::json::{Json, JsonExt};
use wenxi_core::models::now_millis;
use wenxi_http::{JsonHttp, RequestBody};

use crate::auth::cookie_value;
use crate::crypto::{md5_hex, rc4, sha1_hex};
use crate::http_helpers::sorted_form_from_json;
use crate::resolved_link::BaiduResolvedLink;

const VERSION: &str = "13.15.4";
const SAPI_KEY: &str = "0c2d71b9d3aee3947c59a7480df05e85";

fn control_char(value: &str) -> bool {
    value.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}')
}

/// Dart `_allowedUrl`: only Baidu download hosts, no credentials/fragments.
pub fn allowed_url(value: &str) -> bool {
    if value
        .chars()
        .any(|c| c <= '\u{20}' || c == '\u{7f}' || c == '\\')
    {
        return false;
    }
    let Ok(uri) = url::Url::parse(value) else {
        return false;
    };
    let host = uri.host_str().unwrap_or("").to_lowercase();
    let scheme = uri.scheme();
    (scheme == "https" || scheme == "http")
        && uri.username().is_empty()
        && uri.password().is_none()
        && uri.fragment().is_none()
        && ["baidu.com", "baidupcs.com", "baidubce.com"]
            .iter()
            .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

/// Account download link resolver (`BaiduLocalPreview`).
pub struct BaiduLocalPreview {
    http: JsonHttp,
}

impl BaiduLocalPreview {
    pub fn new(http: JsonHttp) -> Self {
        Self { http }
    }

    pub async fn resolve(
        &self,
        cookie: &str,
        path: &str,
        file_id: &str,
        app_id: &str,
        device: &Json,
    ) -> AppResult<BaiduResolvedLink> {
        PreviewRequest {
            http: self.http.clone(),
            cookie: cookie.to_string(),
            path: path.to_string(),
            file_id: file_id.to_string(),
            app_id: if app_id.is_empty() {
                "250528".to_string()
            } else {
                app_id.to_string()
            },
            device: device.clone(),
        }
        .resolve()
        .await
    }
}

struct PreviewRequest {
    http: JsonHttp,
    cookie: String,
    path: String,
    file_id: String,
    app_id: String,
    device: Json,
}

impl PreviewRequest {
    fn bduss(&self) -> String {
        cookie_value(&self.cookie, "BDUSS")
    }

    fn id(&self) -> String {
        self.device.str("id")
    }

    fn model(&self) -> String {
        let value = self.device.str("model");
        if value.is_empty() {
            "AsterLink".to_string()
        } else {
            value
        }
    }

    fn release(&self) -> String {
        let value = self.device.str("osVersion");
        if value.is_empty() {
            "13".to_string()
        } else {
            value
        }
    }

    fn download_version(&self) -> String {
        let value = self.device.str("downloadVersion");
        if value.is_empty() {
            VERSION.to_string()
        } else {
            value
        }
    }

    fn channel(&self) -> String {
        format!(
            "android_{}_{}_bd-netdisk_1",
            self.release(),
            self.model()
        )
    }

    fn agent(&self, version: &str) -> String {
        format!(
            "netdisk;{};{};android-android;{};JSbridge4.4.0;jointBridge;1.1.0;",
            version,
            crate::http_helpers::encode_query_component(&self.model()),
            crate::http_helpers::encode_query_component(&self.release())
        )
    }

    fn parameters(&self) -> Json {
        let network = self.device.str("networkType").to_lowercase();
        let valid = Regex::new(r"^[a-z0-9._-]{1,64}$")
            .map(|re| re.is_match(&network))
            .unwrap_or(false);
        let apn = match network.as_str() {
            "wifi" => 1,
            "3gnet" => 21,
            "3gwap" => 22,
            "cmnet" => 31,
            "uninet" => 32,
            "ctnet" => 33,
            "cmwap" => 41,
            "uniwap" => 42,
            "ctwap" => 43,
            _ => 0,
        };
        let subtype = self.device.integer("networkSubtype").clamp(0, 100);
        let mut out = Json::new();
        out.insert("devuid".into(), json!(self.id()));
        out.insert("cuid".into(), json!(self.id()));
        out.insert("freeisp".into(), json!(0));
        out.insert("queryfree".into(), json!(2));
        out.insert(
            "apn_id".into(),
            json!(if valid {
                format!("{apn}_{subtype}")
            } else {
                "0_0".to_string()
            }),
        );
        if valid {
            out.insert("network_type".into(), json!(network));
        }
        out
    }

    fn base(&self) -> Json {
        let mut base = self.parameters();
        base.insert("app_id".into(), json!(self.app_id));
        base.insert("clienttype".into(), json!(1));
        base.insert("version".into(), json!(VERSION));
        base.insert("channel".into(), json!(""));
        base.insert("bdstoken".into(), json!(md5_hex(self.bduss().as_bytes())));
        base
    }

    async fn request(
        &self,
        endpoint: &str,
        query: Option<&Json>,
        body: Option<&Json>,
        user_agent: Option<&str>,
        allow_missing_code: bool,
    ) -> AppResult<Json> {
        let url = match query {
            Some(query) if !query.is_empty() => {
                format!("{}?{}", endpoint, sorted_form_from_json(query))
            }
            _ => endpoint.to_string(),
        };
        let mut headers = std::collections::HashMap::new();
        headers.insert("Cookie".to_string(), self.cookie.clone());
        headers.insert(
            "User-Agent".to_string(),
            user_agent
                .map(str::to_string)
                .unwrap_or_else(|| self.agent(VERSION)),
        );
        let request_body = body.map(|value| RequestBody::Text(sorted_form_from_json(value)));
        let content_type = if body.is_some() {
            Some("application/x-www-form-urlencoded; charset=utf-8")
        } else {
            None
        };
        let response = self
            .http
            .request(
                if body.is_some() { "POST" } else { "GET" },
                &url,
                request_body,
                &headers,
                false,
                content_type,
            )
            .await?;
        if response.status == 401 {
            return Err(AppError::login_required(
                "百度登录已失效，请重新网页登录",
            ));
        }
        if !response.successful() {
            let retryable = matches!(response.status, 408 | 429 | 500 | 502 | 503 | 504);
            return Err(AppError::new("百度本地取链暂不可用，请稍后重试")
                .kind(ErrorKind::HttpConnection)
                .retryable(retryable)
                .status(response.status));
        }
        if response.body.len() > 2 * 1024 * 1024 {
            return Err(AppError::new("百度本地取链响应过大"));
        }
        let data = response.json()?;
        let raw_code = data
            .get("errno")
            .filter(|v| !v.is_null())
            .or_else(|| data.get("error_code").filter(|v| !v.is_null()));
        if raw_code.is_none() && !allow_missing_code {
            return Err(AppError::new("百度本地取链响应缺少状态"));
        }
        if let Some(raw) = raw_code {
            let parsed: Option<i64> = match raw {
                serde_json::Value::Number(n) => n.as_i64(),
                serde_json::Value::String(s) => {
                    static INTEGER: OnceLock<Regex> = OnceLock::new();
                    let re = INTEGER.get_or_init(|| Regex::new(r"^-?\d+$").unwrap());
                    if re.is_match(s) {
                        s.parse::<i64>().ok()
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let Some(code) = parsed else {
                return Err(AppError::new("百度本地取链响应状态无效"));
            };
            if code == -6 {
                return Err(AppError::login_required(
                    "百度登录已失效，请重新网页登录",
                ));
            }
            if code != 0 {
                return Err(AppError::new("百度本地取链失败，请稍后重试")
                    .kind(ErrorKind::HttpConnection)
                    .retryable(true));
            }
        }
        Ok(data)
    }

    async fn resolve(self) -> AppResult<BaiduResolvedLink> {
        if self.cookie.encode_utf16().count() > 32768 || control_char(&self.cookie) {
            return Err(AppError::new("百度登录信息无效"));
        }
        if self.bduss().is_empty() {
            return Err(AppError::login_required("请先登录百度网盘"));
        }
        let id_pattern = Regex::new(r"^[a-fA-F0-9]{32}\|0$").unwrap();
        let numeric = Regex::new(r"^\d{1,32}$").unwrap();
        let download_version = self.download_version();
        if !id_pattern.is_match(&self.id())
            || self.model().encode_utf16().count() > 128
            || self.release().encode_utf16().count() > 32
            || control_char(&format!("{}{}", self.model(), self.release()))
            || !(download_version == VERSION || download_version == "12.1.3")
        {
            return Err(AppError::new("百度客户端参数无效"));
        }
        let numeric_id = numeric.is_match(&self.file_id);
        if !numeric.is_match(&self.app_id)
            || !(self.path.starts_with('/') || numeric_id)
            || self.path.encode_utf16().count() > 8192
            || control_char(&self.path)
        {
            return Err(AppError::new("百度文件标识无效"));
        }

        if self.path.starts_with('/') {
            let mut vip = String::new();
            let mut base_query = self.base();
            base_query.insert("method".into(), json!("uinfo"));
            match self
                .request(
                    "https://pan.baidu.com/rest/2.0/xpan/nas",
                    Some(&base_query),
                    None,
                    None,
                    false,
                )
                .await
            {
                Ok(member) => {
                    let vip_type = member.str("vip_type");
                    if matches!(vip_type.as_str(), "0" | "1" | "2") {
                        vip = vip_type;
                    }
                }
                Err(error) if error.is_login_required() => return Err(error),
                Err(_) => {}
            }

            match self.preview(&vip).await {
                Ok(preview) => match self.locate(&preview).await {
                    Ok(url) => {
                        return Ok(BaiduResolvedLink::new(url, true));
                    }
                    Err(error) if error.is_login_required() => return Err(error),
                    Err(_) => {}
                },
                Err(error) if error.is_login_required() => return Err(error),
                Err(_) => {}
            }

            let mut extra = Json::new();
            if !vip.is_empty() {
                extra.insert("vip".into(), json!(vip));
            }
            match self.locate(&extra).await {
                Ok(url) => return Ok(BaiduResolvedLink::new(url, false)),
                Err(error) if error.is_login_required() => return Err(error),
                Err(error) => {
                    if !numeric_id {
                        return Err(error);
                    }
                }
            }
        }

        let mut query = self.base();
        query.insert("dlink".into(), json!(1));
        query.insert("fsids".into(), json!(serde_json::to_string(&vec![self.file_id.clone()]).unwrap_or_default()));
        let data = self
            .request(
                "https://pan.baidu.com/api/filemetas",
                Some(&query),
                None,
                Some(&self.agent(&self.download_version())),
                false,
            )
            .await?;
        let entries = data.list("info");
        let matching = entries
            .iter()
            .find(|entry| entry.str("fs_id") == self.file_id)
            .cloned();
        let entry = matching.or_else(|| {
            if entries.len() == 1 && entries[0].str("fs_id").is_empty() {
                Some(entries[0].clone())
            } else {
                None
            }
        });
        let url = entry.map(|e| e.str("dlink")).unwrap_or_default();
        if !allowed_url(&url) {
            return Err(AppError::new("百度没有返回可用下载链接"));
        }
        Ok(BaiduResolvedLink::new(url, false))
    }

    async fn preview(&self, vip: &str) -> AppResult<Json> {
        let mut identity_form = Json::new();
        identity_form.insert("bduss".into(), json!(self.bduss()));
        identity_form.insert("client".into(), json!("android"));
        identity_form.insert("tpl".into(), json!("netdisk"));
        identity_form.insert("appid".into(), json!(1));
        identity_form.insert("app_version".into(), json!(VERSION));
        identity_form.insert("sdk_version".into(), json!("9.0.0.0.3"));
        identity_form.insert("sdkversion".into(), json!("9.0.0.0.3"));
        identity_form.insert("clientid".into(), json!(self.id()));
        identity_form.insert("cuid".into(), json!(self.id()));
        let signed = format!(
            "{}&sign_key={}",
            sorted_form_from_json(&identity_form),
            SAPI_KEY
        );
        identity_form.insert("sig".into(), json!(md5_hex(signed.as_bytes())));
        let identity = self
            .request(
                "https://passport.baidu.com/v2/sapi/center/getuinfo",
                None,
                Some(&identity_form),
                Some("tpl:netdisk;android_sapi_v9.0.0.0.3"),
                false,
            )
            .await?;
        let uid = {
            let first = identity.str("uid");
            if first.is_empty() {
                identity.str("userid")
            } else {
                first
            }
        };
        if !Regex::new(r"^\d{1,32}$").unwrap().is_match(&uid) {
            return Err(AppError::new("百度预览会话暂不可用"));
        }
        let mut activation_query = self.base();
        activation_query.insert("channel".into(), json!(self.channel()));
        activation_query.insert("action".into(), json!("ANDROID_ACTIVE_FRONTDESK"));
        activation_query.insert("timestamp".into(), json!(now_millis()));
        if !vip.is_empty() {
            activation_query.insert("vip".into(), json!(vip));
        }
        let activation = self
            .request(
                "https://pan.baidu.com/api/report/user",
                Some(&activation_query),
                None,
                None,
                false,
            )
            .await?;
        let encoded = activation.str("uinfo");
        if encoded.is_empty() || encoded.chars().count() > 4096 {
            return Err(AppError::new("百度预览会话暂不可用"));
        }
        let cipher = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| AppError::new("百度预览会话暂不可用"))?;
        let bytes = rc4(uid.as_bytes(), &cipher);
        let secret = String::from_utf8(bytes).map_err(|_| AppError::new("百度预览会话暂不可用"))?;
        if secret.is_empty() {
            return Err(AppError::new("百度预览会话暂不可用"));
        }
        let stamp = (now_millis() / 1000).to_string();
        let hash = sha1_hex(self.bduss().as_bytes());
        let rand = sha1_hex(format!("{hash}{uid}{secret}{stamp}{}", self.id()).as_bytes());
        let mut out = self.parameters();
        out.insert("channel".into(), json!(self.channel()));
        out.insert("time".into(), json!(stamp));
        out.insert("rand".into(), json!(rand));
        out.insert("use".into(), json!(1));
        if !vip.is_empty() {
            out.insert("vip".into(), json!(vip));
        }
        Ok(out)
    }

    async fn locate(&self, extra: &Json) -> AppResult<String> {
        let mut query = self.base();
        query.insert("method".into(), json!("locatedownload"));
        query.insert("ver".into(), json!("2.0"));
        query.insert("check_blue".into(), json!(1));
        query.insert("esl".into(), json!(1));
        query.insert("dtype".into(), json!(0));
        query.insert("ehps".into(), json!(1));
        query.insert("path".into(), json!(self.path));
        for (key, value) in extra {
            query.insert(key.clone(), value.clone());
        }
        let data = self
            .request(
                "https://d.pcs.baidu.com/rest/2.0/pcs/file",
                Some(&query),
                None,
                Some(&self.agent(&self.download_version())),
                true,
            )
            .await?;
        let mut fallback: Option<String> = None;
        for item in data.list("urls") {
            if item.has("encrypt") && item.str("encrypt") != "0" {
                continue;
            }
            let url = item.str("url");
            if !allowed_url(&url) {
                continue;
            }
            if url.starts_with("https:") {
                return Ok(url);
            }
            if fallback.is_none() {
                fallback = Some(url);
            }
        }
        fallback.ok_or_else(|| AppError::new("百度没有返回可用下载链接"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wenxi_core::json::as_json;

    #[test]
    fn allowed_url_requires_baidu_hosts() {
        assert!(allowed_url("https://d.pcs.baidu.com/file/abc?fid=1"));
        assert!(allowed_url("http://bjbgp01.baidupcs.com/file/x"));
        assert!(allowed_url("https://fz.baidubce.com/obj"));
        assert!(!allowed_url("https://evil.com/file"));
        assert!(!allowed_url("https://baidu.com.evil.com/file"));
        assert!(!allowed_url("https://user@pan.baidu.com/file"));
        assert!(!allowed_url("https://pan.baidu.com/file#frag"));
        assert!(!allowed_url("ftp://pan.baidu.com/file"));
        assert!(!allowed_url("https://pan.baidu.com/a b"));
    }

    #[test]
    fn preview_parameters_and_identity_signature() {
        let device = as_json(&json!({
            "id": "ABCDEF0123456789ABCDEF0123456789|0",
            "model": "Pixel 8",
            "osVersion": "14",
            "downloadVersion": "13.15.4",
            "networkType": "wifi",
            "networkSubtype": 3
        }));
        let request = PreviewRequest {
            http: JsonHttp::new(),
            cookie: "BDUSS=abc".into(),
            path: "/a.txt".into(),
            file_id: "1".into(),
            app_id: "250528".into(),
            device,
        };
        let params = request.parameters();
        assert_eq!(params.str("devuid"), "ABCDEF0123456789ABCDEF0123456789|0");
        assert_eq!(params.str("apn_id"), "1_3");
        let base = request.base();
        assert_eq!(base.str("bdstoken"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(base.integer("clienttype"), 1);
        assert_eq!(base.str("app_id"), "250528");
    }
}
