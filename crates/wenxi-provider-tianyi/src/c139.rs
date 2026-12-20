//! Port of `lib/data/providers/c139.dart`, `c139_passcode.dart`,
//! `domain/c139_passcode.dart` and the C139 upload path from `c139.dart`.
//!
//! Simplifications:
//! * `C139PasscodeProtocol.request` (the legacy XML dispatcher) and
//!   `C139PasscodeProtocol.response` (XML/gzip response decoding) are not used
//!   by the web connector; only the JSON request builders and item helpers are
//!   ported.  Gzip-compressed encrypted responses are rejected with the
//!   original "139 响应无法解密" message because the crate has no gzip
//!   dependency.
//! * The `stageCleanup` callback is represented through `DownloadSpec.cleanup`
//!   (`action.kind = "temporary-folder"`), exactly as the Dart download task
//!   records it.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use wenxi_core::c139_passcode::C139Passcode;
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, objects, Json, JsonExt};
use wenxi_core::models::*;
use wenxi_core::uploads::UploadFile;
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use crate::crypto::{aes_cbc_decrypt_pkcs7, aes_cbc_encrypt_pkcs7, md5_hex, random_bytes};
use crate::upload::{confirm_upload, hash_source, send_part, HashAlg};
use crate::util::*;

const SHARE_BASE: &str = "https://share-kd-njs.yun.139.com/yun-share/richlifeApp/devapp";
const CLOUD_BASE: &str = "https://personal-kd-njs.yun.139.com/hcy";
const FAMILY_BASE: &str = "https://yun.139.com/orchestration/familyCloud-rebuild";
const UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
const PASSCODE_KEY: &str = "2olBaQGYnEKoStYomsd1n7ax";
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

pub struct C139Protocol;

impl C139Protocol {
    pub const KEY: &'static str = "PVGDwmcvfs1uV3d1";

    /// Dart `C139Protocol.calculateSign`.
    pub fn calculate_sign(body: &str, timestamp: &str, random: &str) -> String {
        let encoded = encode_component(body);
        let mut chars: Vec<char> = encoded.chars().collect();
        chars.sort();
        let sorted: String = chars.into_iter().collect();
        let inner1 = md5_hex(encode_base64(sorted.as_bytes()).as_bytes());
        let inner2 = md5_hex(format!("{timestamp}:{random}").as_bytes());
        md5_hex(format!("{inner1}{inner2}").as_bytes()).to_uppercase()
    }

    pub fn sign_header(body: &str) -> String {
        let now = chrono::Local::now();
        let timestamp = now.format("%Y-%m-%d %H:%M:%S").to_string();
        const ALPHABET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let bytes = random_bytes(16);
        let random: String = bytes
            .iter()
            .map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char)
            .collect();
        format!(
            "{timestamp},{random},{}",
            Self::calculate_sign(body, &timestamp, &random)
        )
    }

    pub fn encrypt(body: &str) -> AppResult<String> {
        let nonce = random_bytes(16);
        let cipher = aes_cbc_encrypt_pkcs7(body.as_bytes(), Self::KEY.as_bytes(), &nonce)?;
        let mut raw = nonce;
        raw.extend_from_slice(&cipher);
        Ok(encode_base64(&raw))
    }

    pub fn decrypt(value: &str) -> AppResult<String> {
        let inner = (|| -> AppResult<String> {
            let raw = decode_base64_flexible(value.trim())?;
            if raw.len() <= 16 {
                return Err(AppError::new("139 加密响应长度无效"));
            }
            let decoded = aes_cbc_decrypt_pkcs7(
                &raw[16..],
                Self::KEY.as_bytes(),
                &raw[..16],
            )?;
            if decoded.len() >= 2 && decoded[0] == 0x1f && decoded[1] == 0x8b {
                return Err(AppError::new("139 响应使用了未移植的 gzip 压缩"));
            }
            String::from_utf8(decoded).map_err(|_| AppError::new("139 响应编码无效"))
        })();
        inner.map_err(|_| AppError::new("139 响应无法解密"))
    }
}

pub struct C139Quota;

impl C139Quota {
    fn number(value: Option<&Value>) -> Option<f64> {
        let parsed = match value {
            Some(Value::Number(n)) => n.as_f64(),
            Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
            _ => None,
        }?;
        if parsed.is_finite() && parsed >= 0.0 && parsed <= ((1_u64 << 42) as f64) {
            Some(parsed)
        } else {
            None
        }
    }

    pub fn parse(data: &Json, nickname: &str) -> AppResult<CloudAccount> {
        let values = match data.get("diskInfo") {
            Some(Value::Object(_)) => data.obj("diskInfo"),
            _ => data.clone(),
        };
        let total_mb = Self::number(values.get("diskSize"));
        require(
            total_mb.map(|v| v > 0.0).unwrap_or(false),
            "移动云盘未返回有效总容量，请重试",
        )?;
        let total_mb = total_mb.unwrap();
        let free_mb = Self::number(values.get("freeDiskSize"));
        let mut used_mb = Self::number(values.get("usedSize"));
        if let Some(free) = free_mb {
            if free <= total_mb {
                used_mb = Some(total_mb - free);
            }
        }
        if used_mb.is_none() {
            if let Some(Value::Array(quotas)) = values.get("quotaList") {
                if !quotas.is_empty() {
                    let usages: Option<Vec<f64>> = quotas
                        .iter()
                        .map(|quota| match quota {
                            Value::Object(map) => Self::number(map.get("usedSize")),
                            _ => None,
                        })
                        .collect();
                    if let Some(usages) = usages {
                        used_mb = Some(usages.into_iter().sum());
                    }
                }
            }
        }
        let used_mb = used_mb.ok_or_else(|| AppError::new("移动云盘未返回有效已用容量，请重试"))?;
        const MB: f64 = 1024.0 * 1024.0;
        Ok(CloudAccount::new(
            nickname,
            (used_mb * MB).round() as i64,
            (total_mb * MB).round() as i64,
        ))
    }
}

pub struct C139PasscodeProtocol;

impl C139PasscodeProtocol {
    pub const KEY: &'static str = PASSCODE_KEY;
    pub const MAX_RESPONSE_BYTES: usize = MAX_RESPONSE_BYTES;

    pub fn general_request_data(code: &C139Passcode, account: &str) -> AppResult<Json> {
        require(!account.is_empty(), "移动口令请求参数无效")?;
        require(
            !code.code.is_empty() && code.code.len() <= 128,
            "移动口令无效",
        )?;
        let mut out = json!({
            "account": account,
            "linkCode": code.code,
            "linkCodeType": code.code_type(),
            "isPasswd": 0,
        });
        if let Some(password) = code.password.as_deref().filter(|p| !p.is_empty()) {
            out["passwd"] = json!(password);
        }
        Ok(as_json(&out))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request_data(
        code: &C139Passcode,
        account: &str,
        parent: &str,
        begin: i64,
        end: i64,
        link_id: &str,
    ) -> AppResult<Json> {
        require(
            !account.is_empty() && !parent.is_empty() && begin > 0 && end >= begin,
            "移动口令请求参数无效",
        )?;
        require(
            !code.code.is_empty() && code.code.len() <= 128,
            "移动口令无效",
        )?;
        let mut out = json!({
            "account": account,
            "pCaID": parent,
            "caSrt": 0,
            "coSrt": 0,
            "srtDr": 0,
            "bNum": begin,
            "eNum": end,
            "isPasswd": 0,
        });
        if link_id.is_empty() {
            out["linkCode"] = json!(code.code);
            out["linkCodeType"] = json!(code.code_type());
        } else {
            out["linkID"] = json!(link_id);
        }
        if let Some(password) = code.password.as_deref().filter(|p| !p.is_empty()) {
            out["passwd"] = json!(password);
        }
        Ok(as_json(&out))
    }

    pub fn encrypt(plain: &str) -> AppResult<String> {
        let nonce = random_bytes(16);
        let cipher = aes_cbc_encrypt_pkcs7(plain.as_bytes(), Self::KEY.as_bytes(), &nonce)?;
        let mut raw = nonce;
        raw.extend_from_slice(&cipher);
        Ok(encode_base64(&raw))
    }

    pub fn items(data: &Json, container: &str, name: &str) -> Vec<Json> {
        match data.get(container) {
            Some(Value::Array(items)) => objects(&Value::Array(items.clone())),
            _ => {
                let nested = as_json(data.get(container).unwrap_or(&Value::Null));
                match nested.get(name) {
                    Some(Value::Array(items)) => {
                        objects(&Value::Array(items.clone()))
                    }
                    Some(Value::Object(map)) => vec![map.clone()],
                    _ => Vec::new(),
                }
            }
        }
    }
}

pub struct C139Connector {
    http: JsonHttp,
    task_delay: Duration,
    max_task_polls: usize,
}

impl C139Connector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            task_delay: Duration::from_millis(800),
            max_task_polls: 60,
        }
    }

    pub fn with_task_delay(mut self, delay: Duration) -> Self {
        self.task_delay = delay;
        self
    }

    pub fn with_max_task_polls(mut self, polls: usize) -> Self {
        self.max_task_polls = polls;
        self
    }

    fn required_auth(credential: &Credential) -> AppResult<String> {
        let auth = c139_authorization(credential);
        require(!auth.is_empty(), "移动云盘登录未完成，请重新网页登录")?;
        Ok(auth)
    }

    fn account_id(auth: &str) -> String {
        c139_account_id(auth)
    }

    fn common(account: &str) -> Json {
        as_json(&json!({ "account": account, "accountType": 1 }))
    }

    fn check(response: &HttpResult, j: &Json) -> AppResult<Json> {
        let code = {
            let v = j.str("resultCode");
            if v.is_empty() {
                j.str("code")
            } else {
                v
            }
        };
        if matches!(response.status, 401 | 403)
            || matches!(
                code.as_str(),
                "401"
                    | "403"
                    | "1809111401"
                    | "200000401"
                    | "200000413"
                    | "1909011501"
                    | "200050432"
                    | "1010010002"
                    | "200000415"
                    | "04000005"
                    | "01000003"
                    | "01000002"
                    | "04510001"
            )
        {
            return Err(AppError::login_required(
                "移动云盘登录已失效，请重新网页登录",
            ));
        }
        let message = {
            let desc = j.str("desc");
            if !desc.is_empty() {
                desc
            } else {
                let msg = j.str("message");
                if !msg.is_empty() {
                    msg
                } else {
                    format!("139 请求失败（HTTP {}）", response.status)
                }
            }
        };
        require(
            response.successful()
                && (!j.contains_key("success") || j.boolean("success"))
                && (code.is_empty() || matches!(code.as_str(), "0" | "0000" | "200")),
            message,
        )?;
        Ok(j.clone())
    }

    fn data(j: &Json) -> Json {
        let d = j.obj("data");
        for key in [
            "getOutLinkInfoResp",
            "getOutLinkGeneralResp",
            "getOutLinkRes",
        ] {
            if d.get(key).map(|v| v.is_object()).unwrap_or(false) {
                return d.obj(key);
            }
        }
        d
    }

    #[allow(clippy::too_many_arguments)]
    fn cloud_headers(
        auth: &str,
        body: &str,
        credential: Option<&Credential>,
        include_cookie: bool,
        include_skey: bool,
        family: bool,
        family_user_domain: bool,
    ) -> AppResult<HashMap<String, String>> {
        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), auth.to_string());
        headers.insert("mcloud-sign".to_string(), C139Protocol::sign_header(body));
        headers.insert("x-yun-channel-source".to_string(), "10000034".to_string());
        headers.insert("x-yun-app-channel".to_string(), "10000034".to_string());
        headers.insert(
            "x-huawei-channelSrc".to_string(),
            if family { "10230043" } else { "10000034" }.to_string(),
        );
        headers.insert("mcloud-version".to_string(), "7.17.9".to_string());
        headers.insert("mcloud-client".to_string(), "10701".to_string());
        headers.insert("mcloud-channel".to_string(), "1000101".to_string());
        headers.insert("mcloud-route".to_string(), "001".to_string());
        headers.insert("x-yun-module-type".to_string(), "100".to_string());
        headers.insert("x-yun-api-version".to_string(), "v1".to_string());
        headers.insert(
            "x-yun-svc-type".to_string(),
            if family { "2" } else { "1" }.to_string(),
        );
        headers.insert(
            "x-SvcType".to_string(),
            if family { "2" } else { "1" }.to_string(),
        );
        if family && family_user_domain {
            headers.insert("mcloud-userid-flag".to_string(), "1".to_string());
        }
        headers.insert("caller".to_string(), "web".to_string());
        headers.insert("x-inner-ntwk".to_string(), "2".to_string());
        headers.insert("CMS-DEVICE".to_string(), "default".to_string());
        headers.insert("x-m4c-src".to_string(), "10002".to_string());
        headers.insert("x-m4c-caller".to_string(), "PC".to_string());
        headers.insert(
            "X-Deviceinfo".to_string(),
            "||9|7.17.9|chrome|116.0.0.0|2cdaf7ada9e353c70eba99092e177991||windows 10||zh-CN|||".to_string(),
        );
        headers.insert(
            "x-yun-client-info".to_string(),
            "||9|7.17.9|chrome|116.0.0.0|2cdaf7ada9e353c70eba99092e177991||windows 10||zh-CN|||dW5kZWZpbmVk||".to_string(),
        );
        headers.insert("INNER-HCY-ROUTER-HTTPS".to_string(), "1".to_string());
        headers.insert("Sec-Fetch-Site".to_string(), "same-site".to_string());
        headers.insert("Sec-Fetch-Mode".to_string(), "cors".to_string());
        headers.insert("Sec-Fetch-Dest".to_string(), "empty".to_string());
        headers.insert("X-Requested-With".to_string(), "mark.via".to_string());
        headers.insert(
            "Content-Type".to_string(),
            "application/json;charset=UTF-8".to_string(),
        );
        headers.insert("User-Agent".to_string(), UA.to_string());
        headers.insert("Origin".to_string(), "https://yun.139.com".to_string());
        headers.insert("Referer".to_string(), "https://yun.139.com/".to_string());
        headers.insert(
            "Accept".to_string(),
            "application/json, text/plain, */*".to_string(),
        );
        let cookie = credential.map(|c| c.primary()).unwrap_or_default();
        if include_cookie && !cookie.is_empty() {
            headers.insert("Cookie".to_string(), cookie.clone());
        }
        if include_skey {
            let skey = c139_cookie(&cookie, "skey");
            require(
                include_cookie && !skey.is_empty(),
                "139 登录态缺少 skey，请重新获取完整 Cookie",
            )?;
            headers.insert("mcloud-skey".to_string(), skey);
        }
        Ok(headers)
    }

    #[allow(clippy::too_many_arguments)]
    async fn cloud(
        &self,
        url: &str,
        body: &Json,
        auth: &str,
        credential: Option<&Credential>,
        include_cookie: bool,
        include_skey: bool,
        family: bool,
    ) -> AppResult<Json> {
        require(!auth.is_empty(), "请配置中国移动云盘 Authorization")?;
        let plain = serde_json::to_string(body).unwrap_or_default();
        let read_only = matches!(
            url,
            "https://personal-kd-njs.yun.139.com/hcy/file/getDownloadUrl"
                | "https://personal-kd-njs.yun.139.com/hcy/file/list"
                | "https://personal-kd-njs.yun.139.com/hcy/task/get"
        );
        let headers = Self::cloud_headers(
            auth,
            &plain,
            credential,
            include_cookie,
            include_skey,
            family,
            false,
        )?;
        let _ = read_only;
        let response = self
            .http
            .request(
                "POST",
                url,
                Some(RequestBody::Text(plain)),
                &headers,
                true,
                Some("application/json;charset=UTF-8"),
            )
            .await?;
        if matches!(response.status, 401 | 403) {
            Self::check(&response, &Json::new())?;
        }
        Self::check(&response, &response.json()?)
    }

    async fn share(
        &self,
        url: &str,
        operation: Option<&str>,
        body: &Json,
        auth: Option<&str>,
        anonymous: bool,
    ) -> AppResult<Json> {
        let plain = if let Some(operation) = operation {
            let mut wrapped = Json::new();
            wrapped.insert(operation.to_string(), Value::Object(body.clone()));
            Value::Object(wrapped).to_string()
        } else {
            serde_json::to_string(body).unwrap_or_default()
        };
        let mut headers = HashMap::new();
        headers.insert("hcy-cool-flag".to_string(), "1".to_string());
        headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        headers.insert(
            "x-deviceinfo".to_string(),
            "||3|12.27.0|||||chrome 150.0.0.0|360X444|zh-cn|||".to_string(),
        );
        headers.insert("x-huawei-channelsrc".to_string(), "10245500".to_string());
        headers.insert("x-mm-source".to_string(), "0002".to_string());
        headers.insert(
            "Content-Type".to_string(),
            "application/json;charset=UTF-8".to_string(),
        );
        headers.insert(
            "User-Agent".to_string(),
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Mobile Safari/537.36".to_string(),
        );
        headers.insert("Origin".to_string(), "https://yun.139.com".to_string());
        headers.insert("Referer".to_string(), "https://yun.139.com/".to_string());
        headers.insert(
            "Accept".to_string(),
            "application/json, text/plain, */*".to_string(),
        );
        if !anonymous {
            headers.insert("mcloud-sign".to_string(), C139Protocol::sign_header(&plain));
            if let Some(auth) = auth.filter(|a| !a.is_empty()) {
                headers.insert("Authorization".to_string(), auth.to_string());
            }
        }
        let encrypted = C139Protocol::encrypt(&plain)?;
        let response = self
            .http
            .request(
                "POST",
                url,
                Some(RequestBody::Text(encrypted)),
                &headers,
                true,
                Some("application/json;charset=UTF-8"),
            )
            .await?;
        if !response.successful() {
            Self::check(&response, &Json::new())?;
        }
        require(
            response.body.len() <= MAX_RESPONSE_BYTES,
            "移动分享响应过大",
        )?;
        let j = match response.json() {
            Ok(value) => value,
            Err(_) => {
                let decrypted = C139Protocol::decrypt(&response.body)?;
                serde_json::from_str::<Value>(&decrypted)
                    .map(|v| as_json(&v))
                    .map_err(|_| AppError::new("移动口令响应格式无效"))?
            }
        };
        Self::check(&response, &j)
    }

    async fn resolve_command_share(
        &self,
        session: &BrowseSession,
        credential: &Credential,
    ) -> AppResult<BrowseSession> {
        if !session.meta("linkId").is_empty() || session.meta("linkCode").is_empty() {
            return Ok(session.clone());
        }
        let auth = Self::required_auth(credential)?;
        let password = {
            let p = session.meta("password");
            if p.is_empty() { None } else { Some(p) }
        };
        let command = C139Passcode::new(session.meta("linkCode"), password);
        let account = Self::account_id(&auth);
        let request = C139PasscodeProtocol::general_request_data(&command, &account)?;
        let response = self
            .share(
                &format!("{SHARE_BASE}/IOutLink/getOutLinkGeneral"),
                Some("getOutLinkGeneralReq"),
                &request,
                Some(&auth),
                false,
            )
            .await?;
        let result = Self::data(&response);
        let entries = result.list("outLinkGeneral");
        require(
            entries.len() == 1,
            "移动口令未返回有效分享详情，请重新解析后重试",
        )?;
        let general = entries[0].clone();
        let link_id = {
            let v = general.str("linkID");
            if v.is_empty() {
                general.str("linkId")
            } else {
                v
            }
            .trim()
            .to_string()
        };
        require(
            !link_id.is_empty(),
            "移动口令未返回有效分享 ID，请重新解析后重试",
        )?;
        let mut next = session.clone();
        next.metadata.insert("linkId".to_string(), link_id);
        if next.meta("password").is_empty() {
            let password = {
                let p = general.str("passwd");
                if p.is_empty() {
                    general.str("password")
                } else {
                    p
                }
            };
            if !password.is_empty() {
                next.metadata.insert("password".to_string(), password);
            }
        }
        let title = general.str("lkName");
        if !title.is_empty() {
            next.title = title;
        }
        Ok(next)
    }

    async fn command_page(
        &self,
        command: &C139Passcode,
        parent: &str,
        begin: i64,
        credential: &Credential,
        link_id: &str,
    ) -> AppResult<Json> {
        let auth = Self::required_auth(credential)?;
        let request = C139PasscodeProtocol::request_data(
            command,
            &Self::account_id(&auth),
            parent,
            begin,
            begin + 199,
            link_id,
        )?;
        let response = self
            .share(
                &format!("{SHARE_BASE}/IOutLink/getOutLinkInfoV6"),
                Some("getOutLinkInfoReq"),
                &request,
                Some(&auth),
                false,
            )
            .await?;
        require(
            response.str("resultCode") == "0"
                && response.get("data").map(|v| v.is_object()).unwrap_or(false),
            "移动口令服务未返回有效结果，请刷新重试",
        )?;
        Ok(Self::data(&response))
    }

    fn family_user_domain(credential: &Credential) -> String {
        let from_cookie = c139_cookie(&credential.primary(), "ud_id");
        if from_cookie.is_empty() {
            credential.field("userDomainId")
        } else {
            from_cookie
        }
    }

    fn family_account(credential: &Credential, use_user_domain: bool) -> AppResult<Json> {
        let domain = Self::family_user_domain(credential);
        if use_user_domain {
            return Ok(as_json(&json!({
                "userDomainId": domain,
                "accountType": 1,
            })));
        }
        let account = Self::account_id(&Self::required_auth(credential)?);
        require(!account.is_empty(), "无法读取移动云盘账号，请重新登录")?;
        Ok(Self::common(&account))
    }

    async fn family_request(
        &self,
        path: &str,
        body: &Json,
        credential: &Credential,
    ) -> AppResult<Json> {
        let auth = Self::required_auth(credential)?;
        let use_user_domain = matches!(
            path,
            "cloudManage/v1.0/queryFamilyCloud" | "content/v1.2/queryContentList"
        ) && !Self::family_user_domain(credential).is_empty();
        let mut merged = body.clone();
        merged.insert(
            "commonAccountInfo".to_string(),
            Value::Object(Self::family_account(credential, use_user_domain)?),
        );
        let plain = serde_json::to_string(&Value::Object(merged)).unwrap_or_default();
        let headers = Self::cloud_headers(
            &auth,
            &plain,
            Some(credential),
            true,
            !c139_cookie(&credential.primary(), "skey").is_empty(),
            true,
            use_user_domain,
        )?;
        let response = self
            .http
            .request(
                "POST",
                &format!("{FAMILY_BASE}/{path}"),
                Some(RequestBody::Text(plain)),
                &headers,
                true,
                Some("application/json;charset=UTF-8"),
            )
            .await?;
        if matches!(response.status, 401 | 403) {
            Self::check(&response, &Json::new())?;
        }
        let result = response.json()?;
        Self::check(&response, &result)?;
        require(
            result.get("data").map(|v| v.is_object()).unwrap_or(false),
            "移动家庭云响应不完整，请重试",
        )?;
        let value = result.obj("data");
        require(
            value
                .get("result")
                .map(|v| v.is_null() || v.is_object())
                .unwrap_or(true),
            "移动家庭云状态格式无效，请重试",
        )?;
        if value.get("result").map(|v| v.is_object()).unwrap_or(false) {
            Self::check(&response, &value.obj("result"))?;
        }
        Ok(value)
    }

    fn family_body(session: &BrowseSession) -> AppResult<Json> {
        let valid = session.platform == CloudPlatform::C139
            && session.is_family()
            && regex::Regex::new(r"^[A-Za-z0-9_-]+$")
                .unwrap()
                .is_match(&session.family_id());
        require(valid, "移动家庭云信息已缺失，请重新选择家庭")?;
        Ok(as_json(&json!({
            "catalogType": 3,
            "cloudID": session.family_id(),
            "cloudType": 1,
        })))
    }

    async fn family_page(
        &self,
        session: &BrowseSession,
        parent: &str,
        page: i64,
        size: i64,
        credential: &Credential,
    ) -> AppResult<Json> {
        let mut body = Self::family_body(session)?;
        body.insert(
            "catalogID".to_string(),
            json!(if parent == session.root_id { "" } else { parent }),
        );
        body.insert("contentSortType".to_string(), json!(0));
        body.insert(
            "pageInfo".to_string(),
            json!({"pageNum": page, "pageSize": size}),
        );
        body.insert("sortDirection".to_string(), json!(1));
        self.family_request("content/v1.2/queryContentList", &body, credential)
            .await
    }

    fn family_path(value: &str) -> AppResult<String> {
        let mut path = value.trim().to_string();
        let re_prefix = regex::Regex::new(r"^root:/*").unwrap();
        path = re_prefix.replace(&path, "root:/").to_string();
        let re_trailing = regex::Regex::new(r"/+$").unwrap();
        path = re_trailing.replace(&path, "").to_string();
        let valid = path.starts_with("root:/")
            && path.len() > 6
            && !regex::Regex::new(r"[\x00-\x1f\x7f\\]").unwrap().is_match(&path)
            && path[6..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..");
        require(valid, "移动家庭云未返回有效目录路径，请刷新列表")?;
        Ok(path)
    }

    fn check_family_path(session: &BrowseSession, parent: &str, value: &str) -> AppResult<String> {
        let path = Self::family_path(value)?;
        let root = Self::family_path(&session.meta("familyRootPath"))?;
        let valid = if parent == session.root_id {
            path == root
        } else {
            path.starts_with(&format!("{root}/")) && path.ends_with(&format!("/{parent}"))
        };
        require(valid, "移动家庭云目录不一致，请刷新列表")?;
        Ok(path)
    }

    fn thumbnail(item: &Json) -> String {
        let urls = item.list("thumbnailUrls");
        let large = urls
            .iter()
            .filter(|value| value.str("style").to_lowercase() == "large")
            .map(|value| value.str("url"))
            .find(|url| !url.is_empty());
        if let Some(url) = large {
            return url;
        }
        if let Some(url) = urls
            .iter()
            .map(|value| value.str("url"))
            .find(|url| !url.is_empty())
        {
            return url;
        }
        let big = item.str("bigthumbnailURL");
        if !big.is_empty() {
            return big;
        }
        let mid = item.str("midthumbnailURL");
        if !mid.is_empty() {
            return mid;
        }
        item.str("thumbnailURL")
    }

    async fn family_files(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: &Credential,
    ) -> AppResult<Vec<CloudFile>> {
        let mut files: Vec<CloudFile> = Vec::new();
        let mut seen = HashSet::new();
        for page in 1..=100_i64 {
            let value = self.family_page(session, parent, page, 100, credential).await?;
            let path = Self::check_family_path(session, parent, &value.str("path"))?;
            let total = value.str("totalCount").parse::<i64>().ok();
            require(
                !value.contains_key("totalCount") || total.map(|v| v >= 0).unwrap_or(false),
                "移动家庭云文件数量无效",
            )?;
            let has_list = value.get("cloudCatalogList").map(|v| v.is_array()).unwrap_or(false)
                || value.get("cloudContentList").map(|v| v.is_array()).unwrap_or(false)
                || total == Some(0);
            require(has_list, "移动家庭云文件列表不完整，请重试")?;
            let mut count = 0;
            for (key, directory) in [("cloudCatalogList", true), ("cloudContentList", false)] {
                let valid = match value.get(key) {
                    None | Some(Value::Null) => true,
                    Some(Value::Array(items)) => items.iter().all(|v| v.is_object()),
                    _ => false,
                };
                require(valid, "移动家庭云文件列表格式无效")?;
                for item in value.list(key) {
                    let id = item.str(if directory { "catalogID" } else { "contentID" });
                    let name = item.str(if directory { "catalogName" } else { "contentName" });
                    let size = if directory {
                        0
                    } else {
                        item.str("contentSize").parse::<i64>().ok().ok_or_else(|| {
                            AppError::new("移动家庭云文件信息不完整，请刷新列表")
                        })?
                    };
                    require(
                        !id.is_empty() && !name.is_empty() && size >= 0,
                        "移动家庭云文件信息不完整，请刷新列表",
                    )?;
                    require(
                        seen.insert(id.clone()),
                        "移动家庭云返回重复分页，请刷新列表",
                    )?;
                    let modified = {
                        let v = item.str("lastUpdateTime");
                        if v.is_empty() { item.str("createTime") } else { v }
                    };
                    let mut file = CloudFile::new(id, name)
                        .size(size)
                        .directory(directory)
                        .parent(parent)
                        .modified(modified)
                        .token(path.clone());
                    if !directory {
                        file = file.thumbnail(Self::thumbnail(&item));
                    }
                    files.push(file);
                    count += 1;
                }
            }
            require(
                files.len() <= 10000 && total.map(|t| files.len() as i64 <= t).unwrap_or(true),
                "移动家庭云文件数量不一致或过多，请进入子目录后重试",
            )?;
            let done = if let Some(total) = total {
                files.len() as i64 == total
            } else {
                count < 100
            };
            if done {
                return Ok(files);
            }
            require(count > 0, "移动家庭云文件列表不完整，请刷新重试")?;
        }
        Err(AppError::new(
            "移动家庭云目录分页过多，请进入子目录后重试",
        ))
    }

    async fn temporary_folder(
        &self,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<String> {
        let auth = Self::required_auth(credential)?;
        let body = as_json(&json!({
            "parentFileId": parent,
            "name": name,
            "description": "",
            "type": "folder",
            "fileRenameMode": "force_rename",
        }));
        let result = Self::data(
            &self
                .cloud(
                    &format!("{CLOUD_BASE}/file/create"),
                    &body,
                    &auth,
                    Some(credential),
                    false,
                    false,
                    false,
                )
                .await?,
        );
        let id = result.str("fileId");
        require(
            !id.is_empty() && id != parent,
            "移动云盘未返回临时目录 ID",
        )?;
        Ok(id)
    }

    async fn transfer_download(
        &self,
        share: &BrowseSession,
        file: &CloudFile,
        account: &Credential,
    ) -> AppResult<DownloadSpec> {
        let share = self.resolve_command_share(share, account).await?;
        require(
            !share.meta("linkId").is_empty(),
            "此移动口令未返回可转存的分享 ID，请使用原分享链接下载或转存",
        )?;
        let personal = self.open_personal(account).await?;
        let name = format!("AsterLink临时转存_{}", uuid::Uuid::new_v4());
        let directory = self
            .temporary_folder(&personal.root_id, &name, account)
            .await?;
        let cleanup = DownloadCleanup {
            url: String::new(),
            method: "POST".to_string(),
            body: None,
            action: Some(as_json(&json!({
                "kind": "temporary-folder",
                "platform": "C139",
                "folderId": directory,
                "name": name,
                "accountRevision": account.updated_at,
            }))),
            headers: HashMap::new(),
        };
        self.save_share(&share, std::slice::from_ref(file), &directory, account)
            .await?;
        let mut transferred: Option<CloudFile> = None;
        for _ in 0..8 {
            let files = self.list(&personal, &directory, Some(account)).await?;
            let matches: Vec<CloudFile> = files
                .into_iter()
                .filter(|item| {
                    !item.is_directory
                        && item.name == file.name
                        && (file.size <= 0 || item.size == file.size)
                })
                .collect();
            if matches.len() == 1 {
                let item = matches.into_iter().next().unwrap();
                if file.hash_value.is_some()
                    && item.hash_value.is_some()
                    && file.hash_type == item.hash_type
                {
                    require(
                        file.hash_value.as_deref().unwrap().to_lowercase()
                            == item.hash_value.as_deref().unwrap().to_lowercase(),
                        "转存后的文件校验标识不一致",
                    )?;
                }
                transferred = Some(item);
                break;
            }
            require(
                matches.len() <= 1,
                "转存目录存在多个同名文件，无法确定下载目标",
            )?;
            tokio::time::sleep(self.task_delay).await;
        }
        let Some(transferred) = transferred else {
            return Err(AppError::new(
                "转存已提交，但目标文件暂不可见，请稍后重试",
            ));
        };
        let mut spec = self.download(&personal, &transferred, Some(account)).await?;
        spec.file_name = file.name.clone();
        spec.cleanup = Some(cleanup);
        Ok(spec)
    }

    fn check_personal(session: &BrowseSession, message: &str) -> AppResult<()> {
        require(session.can_manage_files(), message)?;
        Ok(())
    }

    async fn poll(&self, id: &str, credential: &Credential) -> AppResult<()> {
        require(
            !id.is_empty(),
            "移动云盘未返回操作任务 ID，请刷新列表确认",
        )?;
        let auth = Self::required_auth(credential)?;
        for _ in 0..30 {
            let result = Self::data(
                &self
                    .cloud(
                        &format!("{CLOUD_BASE}/task/get"),
                        &as_json(&json!({"taskId": id})),
                        &auth,
                        Some(credential),
                        false,
                        false,
                        false,
                    )
                    .await?,
            );
            require(
                result.get("taskInfo").map(|v| v.is_object()).unwrap_or(false),
                "移动云盘未返回有效任务状态",
            )?;
            let info = result.obj("taskInfo");
            let status = info.str("status").to_lowercase();
            require(
                !matches!(status.as_str(), "failed" | "error" | "cancelled" | "3" | "4"),
                "139 异步任务失败",
            )?;
            require(
                result
                    .list("batchFileResults")
                    .iter()
                    .all(|item| matches!(item.str("errCode").as_str(), "" | "0" | "0000")),
                "移动云盘部分文件操作失败，请刷新列表确认",
            )?;
            if info.integer("progress") >= 100
                || matches!(status.as_str(), "success" | "succeed" | "completed" | "done" | "2")
            {
                return Ok(());
            }
            tokio::time::sleep(self.task_delay).await;
        }
        Err(AppError::new("139 异步任务超时"))
    }
}

#[async_trait]
impl CloudConnector for C139Connector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::C139
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let auth = Self::required_auth(credential)?;
        let user_domain = {
            let v = c139_cookie(&credential.primary(), "ud_id");
            if v.is_empty() {
                credential.field("userDomainId")
            } else {
                v
            }
        };
        let body = as_json(&json!({ "userDomainId": user_domain }));
        let nickname = {
            let n = credential.field("nickname");
            if !n.is_empty() {
                n
            } else {
                let a = Self::account_id(&auth);
                if !a.is_empty() { a } else { "139 用户".to_string() }
            }
        };
        let include_skey = !c139_cookie(&credential.primary(), "skey").is_empty();
        let first = match self
            .cloud(
                "https://user-njs.yun.139.com/user/disk/quota/detail",
                &body,
                &auth,
                Some(credential),
                true,
                include_skey,
                false,
            )
            .await
        {
            Ok(response) => C139Quota::parse(&Self::data(&response), &nickname),
            Err(error) => Err(error),
        };
        match first {
            Ok(account) => Ok(account),
            Err(error) if error.is_login_required() => Err(error),
            Err(_) => {
                let response = self
                    .cloud(
                        "https://user-njs.yun.139.com/user/disk/getPersonalDiskInfo",
                        &body,
                        &auth,
                        Some(credential),
                        true,
                        include_skey,
                        false,
                    )
                    .await?;
                C139Quota::parse(&Self::data(&response), &nickname)
            }
        }
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        let command = C139Passcode::from_link(link);
        if let Some(command) = command {
            let Some(credential) = credential else {
                return Err(AppError::login_required(
                    "移动口令解析需要先登录移动云盘",
                ));
            };
            let auth = Self::required_auth(credential)?;
            let mut session = BrowseSession::new(
                CloudPlatform::C139,
                BrowseMode::Share,
                "移动云盘口令分享",
                "root",
            );
            session = session.with_link(link.clone());
            session.metadata.insert("linkCode".to_string(), command.code.clone());
            session.metadata.insert(
                "linkCodeType".to_string(),
                command.code_type().to_string(),
            );
            session.metadata.insert(
                "password".to_string(),
                command.password.clone().unwrap_or_default(),
            );
            session
                .metadata
                .insert("authorization".to_string(), auth.clone());
            session
                .metadata
                .insert("account".to_string(), Self::account_id(&auth));
            session
                .metadata
                .insert("cookie".to_string(), credential.primary());
            return self.resolve_command_share(&session, credential).await;
        }
        let share_id = link.share_id.clone().unwrap_or_default();
        require(!share_id.is_empty(), "139 分享链接缺少链接 ID")?;
        let request = as_json(&json!({
            "linkID": share_id,
            "isPasswd": 1,
            "account": "",
        }));
        let response = self
            .share(
                &format!("{SHARE_BASE}/IOutLink/getOutLinkGeneral"),
                Some("getOutLinkGeneralReq"),
                &request,
                None,
                true,
            )
            .await?;
        let general = Self::data(&response)
            .list("outLinkGeneral")
            .into_iter()
            .next()
            .unwrap_or_default();
        let auth = credential.map(c139_authorization).unwrap_or_default();
        let title = {
            let name = general.str("lkName");
            if name.is_empty() {
                "中国移动云盘分享".to_string()
            } else {
                name
            }
        };
        let mut session =
            BrowseSession::new(CloudPlatform::C139, BrowseMode::Share, title, "root");
        session = session.with_link(link.clone());
        session.metadata.insert("linkId".to_string(), share_id);
        let password = {
            let p = link.passcode.clone().unwrap_or_default();
            if !p.is_empty() {
                p
            } else {
                let v = general.str("passwd");
                if v.is_empty() { general.str("password") } else { v }
            }
        };
        session.metadata.insert("password".to_string(), password);
        session.metadata.insert("authorization".to_string(), auth.clone());
        session
            .metadata
            .insert("account".to_string(), Self::account_id(&auth));
        session.metadata.insert(
            "cookie".to_string(),
            credential.map(|c| c.primary()).unwrap_or_default(),
        );
        Ok(session)
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        let auth = Self::required_auth(credential)?;
        let mut session = BrowseSession::new(
            CloudPlatform::C139,
            BrowseMode::Personal,
            "我的中国移动云盘",
            "root",
        );
        session
            .metadata
            .insert("authorization".to_string(), auth);
        session
            .metadata
            .insert("cookie".to_string(), credential.primary());
        Ok(session)
    }

    async fn family_spaces(&self, credential: &Credential) -> AppResult<Vec<CloudSpace>> {
        let mut spaces: Vec<CloudSpace> = Vec::new();
        let mut seen = HashSet::new();
        for page in 1..=20_i64 {
            let body = as_json(&json!({
                "pageInfo": {"pageNum": page, "pageSize": 100},
            }));
            let value = self
                .family_request("cloudManage/v1.0/queryFamilyCloud", &body, credential)
                .await?;
            let total = value.str("totalCount").parse::<i64>().ok();
            require(
                !value.contains_key("totalCount") || total.map(|v| v >= 0).unwrap_or(false),
                "移动家庭云数量无效",
            )?;
            let list_valid = match value.get("familyCloudList") {
                Some(Value::Array(items)) => items.iter().all(|v| v.is_object()),
                Some(Value::Null) | None => total == Some(0),
                _ => false,
            };
            require(list_valid, "移动未返回家庭云列表，请重试")?;
            let batch = value.list("familyCloudList");
            for item in &batch {
                let id = item.str("cloudID");
                require(
                    regex::Regex::new(r"^[A-Za-z0-9_-]+$").unwrap().is_match(&id)
                        && seen.insert(id.clone()),
                    "移动家庭云列表重复或编号无效，请刷新重试",
                )?;
                let name = {
                    let n = item.str("cloudName");
                    if n.is_empty() { "家庭云".to_string() } else { n }
                };
                spaces.push(CloudSpace { id, name });
            }
            require(
                total.map(|t| spaces.len() as i64 <= t).unwrap_or(true),
                "移动家庭云数量不一致，请重试",
            )?;
            let done = if let Some(total) = total {
                spaces.len() as i64 == total
            } else {
                batch.len() < 100
            };
            if done {
                return Ok(spaces);
            }
            require(!batch.is_empty(), "移动家庭云列表不完整，请重试")?;
        }
        Err(AppError::new(
            "移动家庭云数量过多，请在官网整理后重试",
        ))
    }

    async fn open_family(
        &self,
        space: &CloudSpace,
        credential: &Credential,
    ) -> AppResult<BrowseSession> {
        let mut candidate = BrowseSession::new(
            CloudPlatform::C139,
            BrowseMode::Personal,
            "移动家庭云",
            "",
        );
        candidate
            .metadata
            .insert("familyId".to_string(), space.id.clone());
        candidate
            .metadata
            .insert("familyName".to_string(), space.name.clone());
        let value = self.family_page(&candidate, "", 1, 1, credential).await?;
        let path = Self::family_path(&value.str("path"))?;
        let mut session = BrowseSession::new(
            CloudPlatform::C139,
            BrowseMode::Personal,
            candidate.title.clone(),
            path[6..].to_string(),
        );
        session.metadata = candidate.metadata.clone();
        session
            .metadata
            .insert("familyRootPath".to_string(), path);
        Ok(session)
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        if session.is_family() {
            let Some(credential) = credential else {
                return Err(AppError::login_required("请先登录移动云盘"));
            };
            let parent = if parent_id.is_empty() {
                session.root_id.clone()
            } else {
                parent_id.to_string()
            };
            return self.family_files(session, &parent, credential).await;
        }
        let mut files: Vec<CloudFile> = Vec::new();
        let mut seen = HashSet::new();
        let dir = if parent_id.is_empty() {
            "root".to_string()
        } else {
            parent_id.to_string()
        };
        if session.mode == BrowseMode::Share && !session.meta("linkCode").is_empty() {
            let Some(credential) = credential else {
                return Err(AppError::login_required(
                    "移动口令解析需要先登录移动云盘",
                ));
            };
            let resolved = self.resolve_command_share(session, credential).await?;
            let command = C139Passcode::new(
                resolved.meta("linkCode"),
                {
                    let p = resolved.meta("password");
                    if p.is_empty() { None } else { Some(p) }
                },
            );
            let link_id = resolved.meta("linkId");
            for begin in (1..=20000_i64).step_by(200) {
                let page = self
                    .command_page(&command, &dir, begin, credential, &link_id)
                    .await?;
                let folders =
                    C139PasscodeProtocol::items(&page, "caLst", "outLinkCaInfo");
                let contents =
                    C139PasscodeProtocol::items(&page, "coLst", "outLinkCoInfo");
                let mut batch: Vec<CloudFile> = Vec::new();
                for item in &folders {
                    let modified = {
                        let v = item.str("udTime");
                        if v.is_empty() { item.str("ctTime") } else { v }
                    };
                    batch.push(
                        CloudFile::new(item.str("caID"), item.str("caName"))
                            .directory(true)
                            .parent(&dir)
                            .modified(modified),
                    );
                }
                for item in &contents {
                    let size = item.str("coSize").parse::<i64>().ok().ok_or_else(|| {
                        AppError::new("移动口令文件大小无效，请刷新重试")
                    })?;
                    let modified = {
                        let v = item.str("udTime");
                        if v.is_empty() { item.str("ctTime") } else { v }
                    };
                    batch.push(
                        CloudFile::new(item.str("coID"), item.str("coName"))
                            .size(size)
                            .parent(&dir)
                            .modified(modified),
                    );
                }
                require(
                    batch.iter().all(|f| !f.id.is_empty() && !f.name.is_empty()),
                    "移动口令文件列表不完整，请刷新重试",
                )?;
                let fresh: Vec<CloudFile> = batch
                    .iter()
                    .filter(|f| seen.insert(f.id.clone()))
                    .cloned()
                    .collect();
                require(
                    fresh.len() == batch.len(),
                    "移动口令目录分页重复，请刷新重试",
                )?;
                files.extend(fresh);
                let total_text = page.str("nodNum");
                let total = total_text.parse::<i64>().ok();
                require(
                    total_text.is_empty() || total.map(|v| v >= 0).unwrap_or(false),
                    "移动口令目录数量无效，请刷新重试",
                )?;
                if page.contains_key("nextPageCursor") {
                    require(
                        page.contains_key("caLst") && page.contains_key("coLst"),
                        "移动口令文件列表不完整，请刷新重试",
                    )?;
                    for (key, value) in [
                        ("caLength", folders.len() as i64),
                        ("coLength", contents.len() as i64),
                    ] {
                        let count_text = page.str(key);
                        if count_text.is_empty() {
                            continue;
                        }
                        require(
                            count_text.parse::<i64>().ok() == Some(value),
                            "移动口令目录数量不一致，请刷新重试",
                        )?;
                    }
                    let raw_next = page.get("nextPageCursor");
                    require(
                        raw_next.map(|v| v.is_null() || v.is_string()).unwrap_or(true),
                        "移动口令分页信息无效，请刷新重试",
                    )?;
                    let next = page.str("nextPageCursor").trim().to_string();
                    if next.is_empty() || next.to_lowercase() == "null" {
                        return Ok(files);
                    }
                    require(
                        !batch.is_empty() && begin < 19801,
                        "移动口令目录分页不完整，请刷新重试",
                    )?;
                    continue;
                }
                if let Some(total) = total {
                    require(
                        files.len() as i64 <= total,
                        "移动口令目录数量不一致，请刷新重试",
                    )?;
                    if files.len() as i64 == total {
                        return Ok(files);
                    }
                } else if batch.len() < 200 {
                    return Ok(files);
                }
                require(
                    batch.len() == 200 && begin < 19801,
                    "移动口令目录分页不完整，请刷新重试",
                )?;
            }
            return Ok(files);
        }
        if session.mode == BrowseMode::Share {
            for begin in (1..=20000_i64).step_by(200) {
                let request = as_json(&json!({
                    "account": "",
                    "linkID": session.meta("linkId"),
                    "passwd": session.meta("password"),
                    "caSrt": 1,
                    "coSrt": 1,
                    "srtDr": 0,
                    "bNum": begin,
                    "pCaID": dir,
                    "eNum": begin + 199,
                }));
                let response = self
                    .share(
                        &format!("{SHARE_BASE}/IOutLink/getOutLinkInfoV6"),
                        Some("getOutLinkInfoReq"),
                        &request,
                        None,
                        true,
                    )
                    .await?;
                let d = Self::data(&response);
                require(
                    d.get("caLst").map(|v| v.is_array()).unwrap_or(false)
                        || d.get("coLst").map(|v| v.is_array()).unwrap_or(false),
                    "移动云盘分享列表响应不完整，请刷新重试",
                )?;
                let mut batch: Vec<CloudFile> = Vec::new();
                for j in d.list("caLst") {
                    let modified = {
                        let v = j.str("udTime");
                        if v.is_empty() { j.str("ctTime") } else { v }
                    };
                    batch.push(
                        CloudFile::new(j.str("caID"), j.str("caName"))
                            .directory(true)
                            .parent(&dir)
                            .modified(modified),
                    );
                }
                for j in d.list("coLst") {
                    let modified = {
                        let v = j.str("udTime");
                        if v.is_empty() { j.str("ctTime") } else { v }
                    };
                    batch.push(
                        CloudFile::new(j.str("coID"), j.str("coName"))
                            .size(j.integer("coSize"))
                            .directory(j.boolean_or("isdir", j.integer("coType") == 2))
                            .parent(&dir)
                            .modified(modified)
                            .thumbnail(Self::thumbnail(&j)),
                    );
                }
                require(
                    batch.iter().all(|file| !file.id.is_empty()),
                    "移动云盘分享文件标识缺失，请刷新列表",
                )?;
                let fresh: Vec<CloudFile> = batch
                    .iter()
                    .filter(|f| !f.id.is_empty() && seen.insert(f.id.clone()))
                    .cloned()
                    .collect();
                if fresh.is_empty() {
                    break;
                }
                files.extend(fresh);
                if batch.len() < 200 {
                    break;
                }
                require(begin < 19801, "目录文件过多，请缩小范围后重试")?;
            }
            return Ok(files);
        }
        let auth = {
            let value = credential.map(c139_authorization).unwrap_or_default();
            if value.is_empty() {
                session.meta("authorization")
            } else {
                value
            }
        };
        let mut cursor: Option<String> = None;
        let mut cursors = HashSet::new();
        for page in 0..100_i64 {
            let mut body = as_json(&json!({
                "orderBy": "updated_at",
                "orderDirection": "DESC",
                "parentFileId": dir,
                "imageThumbnailStyleList": ["Small", "Large"],
            }));
            body.insert(
                "pageInfo".to_string(),
                json!({"pageSize": 100, "pageCursor": cursor}),
            );
            let d = Self::data(
                &self
                    .cloud(
                        &format!("{CLOUD_BASE}/file/list"),
                        &body,
                        &auth,
                        credential,
                        false,
                        false,
                        false,
                    )
                    .await?,
            );
            require(
                d.get("items").map(|v| v.is_array()).unwrap_or(false),
                "移动云盘文件列表响应不完整，请刷新重试",
            )?;
            let items = d.list("items");
            require(
                items.iter().all(|item| !item.str("fileId").is_empty()),
                "移动云盘文件标识缺失，请刷新列表",
            )?;
            for j in items.iter() {
                let id = j.str("fileId");
                if !seen.insert(id.clone()) {
                    continue;
                }
                files.push(
                    CloudFile::new(id, j.str("name"))
                        .size(j.integer("size"))
                        .directory(j.str("type") == "folder" || j.boolean("isFolder"))
                        .parent(&dir)
                        .modified(j.str("updatedAt"))
                        .thumbnail(Self::thumbnail(j)),
                );
            }
            let raw_next = d.str("nextPageCursor").trim().to_string();
            let next = if raw_next.to_lowercase() == "null" {
                String::new()
            } else {
                raw_next
            };
            if next.is_empty() || items.is_empty() || !cursors.insert(next.clone()) {
                break;
            }
            cursor = Some(next);
            require(page < 99, "目录文件过多，请缩小范围后重试")?;
        }
        Ok(files)
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(!file.is_directory, "文件夹不能直接下载")?;
        if session.mode == BrowseMode::Share {
            let Some(credential) = credential else {
                return Err(AppError::login_required("分享下载需要先登录网盘账号"));
            };
            return self.transfer_download(session, file, credential).await;
        }
        let auth = {
            let value = credential.map(c139_authorization).unwrap_or_default();
            if value.is_empty() {
                session.meta("authorization")
            } else {
                value
            }
        };
        let d;
        if session.is_family() {
            let Some(credential) = credential else {
                return Err(AppError::login_required("请先登录移动云盘"));
            };
            let mut body = Self::family_body(session)?;
            body.insert("contentID".to_string(), json!(file.id));
            body.insert(
                "path".to_string(),
                json!(Self::check_family_path(session, &file.parent_id, &file.token)?),
            );
            d = self
                .family_request("content/v1.0/getFileDownLoadURL", &body, credential)
                .await?;
        } else {
            let body = as_json(&json!({"fileId": file.id}));
            d = Self::data(
                &self
                    .cloud(
                        &format!("{CLOUD_BASE}/file/getDownloadUrl"),
                        &body,
                        &auth,
                        credential,
                        false,
                        false,
                        false,
                    )
                    .await?,
            );
        }
        let url = {
            let v = d.str(if session.is_family() {
                "downloadURL"
            } else {
                "downloadUrl"
            });
            if v.is_empty() { d.str("url") } else { v }
        };
        require(!url.is_empty(), "139 没有返回可用下载链接")?;
        let parsed = url::Url::parse(&url)
            .map_err(|_| AppError::new("移动云盘返回的下载地址无效"))?;
        require(
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().map(|h| !h.is_empty()).unwrap_or(false)
                && parsed.username().is_empty()
                && parsed.password().is_none(),
            "移动云盘返回的下载地址无效",
        )?;
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), UA.to_string());
        headers.insert("Referer".to_string(), "https://yun.139.com/".to_string());
        Ok(DownloadSpec {
            url,
            file_name: file.name.clone(),
            headers,
            expected_size: file.size,
            checksum_type: file.hash_type.clone(),
            checksum_value: file.hash_value.clone(),
            ..DownloadSpec::default()
        })
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        Self::check_personal(session, "请在个人网盘中新建文件夹")?;
        require(
            !name.trim().is_empty()
                && !regex::Regex::new(r"[/\\\x00-\x1f]").unwrap().is_match(name),
            "文件夹名称无效",
        )?;
        let id = self.temporary_folder(parent, name, credential).await?;
        Ok(CloudFile::new(id, name).directory(true).parent(parent))
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<wenxi_core::uploads::UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        Self::check_personal(session, "请在个人网盘中上传文件")?;
        let auth = Self::required_auth(credential)?;
        let hash = hash_source(source, 0, source.size, HashAlg::Sha256, &on_progress).await?;
        let part_size: i64 = if source.size > 30 * 1024 * 1024 * 1024 {
            512 * 1024 * 1024
        } else {
            100 * 1024 * 1024
        };
        let count = std::cmp::max(1, (source.size + part_size - 1) / part_size);
        let mut parts: Vec<Value> = Vec::new();
        for i in 0..count {
            parts.push(json!({
                "partNumber": i + 1,
                "partSize": std::cmp::min(source.size - i * part_size, part_size),
                "parallelHashCtx": {"partOffset": i * part_size},
            }));
        }
        let pre_body = as_json(&json!({
            "contentHash": hash,
            "contentHashAlgorithm": "SHA256",
            "contentType": "application/octet-stream",
            "parallelUpload": false,
            "partInfos": parts.iter().take(100).cloned().collect::<Vec<_>>(),
            "size": source.size,
            "parentFileId": parent,
            "name": source.name,
            "type": "file",
            "fileRenameMode": "auto_rename",
        }));
        let pre = Self::data(
            &self
                .cloud(
                    &format!("{CLOUD_BASE}/file/create"),
                    &pre_body,
                    &auth,
                    Some(credential),
                    false,
                    false,
                    false,
                )
                .await?,
        );
        require(!pre.boolean("exist"), "移动云盘已有同名文件，请重新命名后上传")?;
        let id = pre.str("fileId");
        let upload_id = pre.str("uploadId");
        require(!id.is_empty(), "移动云盘未创建上传任务")?;
        if !pre.boolean("rapidUpload") {
            require(!upload_id.is_empty(), "移动云盘未返回上传标识")?;
            let mut first = 0_i64;
            while first < count {
                let batch = if first == 0 {
                    pre.clone()
                } else {
                    let body = as_json(&json!({
                        "fileId": id,
                        "uploadId": upload_id,
                        "partInfos": parts.iter().skip(first as usize).take(100).cloned().collect::<Vec<_>>(),
                    }));
                    Self::data(
                        &self
                            .cloud(
                                &format!("{CLOUD_BASE}/file/getUploadUrl"),
                                &body,
                                &auth,
                                Some(credential),
                                false,
                                false,
                                false,
                            )
                            .await?,
                    )
                };
                let mut addresses = batch.list("partInfos");
                addresses.sort_by_key(|part| part.integer("partNumber"));
                let expected = std::cmp::min(100, count - first) as usize;
                require(
                    addresses.len() == expected,
                    "移动云盘未返回完整上传分段",
                )?;
                for (i, part) in addresses.iter().enumerate() {
                    let index = part.integer("partNumber") - 1;
                    require(
                        index == first + i as i64,
                        "移动云盘上传分段序号无效",
                    )?;
                    let start = index * part_size;
                    let end = std::cmp::min(source.size, (index + 1) * part_size);
                    let mut headers = HashMap::new();
                    headers.insert(
                        "Content-Type".to_string(),
                        "application/octet-stream".to_string(),
                    );
                    headers.insert("Origin".to_string(), "https://yun.139.com".to_string());
                    headers.insert("Referer".to_string(), "https://yun.139.com/".to_string());
                    send_part(
                        &self.http,
                        source,
                        &part.str("uploadUrl"),
                        "PUT",
                        start,
                        end,
                        &headers,
                        None,
                        "file",
                        &on_progress,
                    )
                    .await?;
                }
                first += 100;
            }
            upload_progress(
                &on_progress,
                wenxi_core::uploads::UploadPhase::Finishing,
                source.size,
                source.size,
            );
            let complete_body = as_json(&json!({
                "contentHash": hash,
                "contentHashAlgorithm": "SHA256",
                "fileId": id,
                "uploadId": upload_id,
            }));
            self.cloud(
                &format!("{CLOUD_BASE}/file/complete"),
                &complete_body,
                &auth,
                Some(credential),
                false,
                false,
                false,
            )
            .await?;
        }
        confirm_upload(
            || async { self.list(session, parent, Some(credential)).await },
            &id,
            &source.name,
            source.size,
            None,
            None,
            &on_progress,
        )
        .await
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_personal(session, "请在个人网盘中执行此操作")?;
        let auth = Self::required_auth(credential)?;
        let body = as_json(&json!({
            "fileId": file.id,
            "name": name,
            "description": "",
        }));
        self.cloud(
            &format!("{CLOUD_BASE}/file/update"),
            &body,
            &auth,
            Some(credential),
            false,
            false,
            false,
        )
        .await?;
        Ok(())
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_personal(session, "请在个人网盘中执行此操作")?;
        let auth = Self::required_auth(credential)?;
        let body = as_json(&json!({
            "fileIds": files.iter().map(|f| f.id.clone()).collect::<Vec<_>>(),
            "toParentFileId": target,
        }));
        let d = Self::data(
            &self
                .cloud(
                    &format!("{CLOUD_BASE}/file/batchMove"),
                    &body,
                    &auth,
                    Some(credential),
                    false,
                    false,
                    false,
                )
                .await?,
        );
        self.poll(&d.str("taskId"), credential).await
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_personal(session, "请在个人网盘中执行此操作")?;
        let auth = Self::required_auth(credential)?;
        let body = as_json(&json!({
            "fileIds": files.iter().map(|f| f.id.clone()).collect::<Vec<_>>(),
        }));
        let d = Self::data(
            &self
                .cloud(
                    &format!("{CLOUD_BASE}/recyclebin/batchTrash"),
                    &body,
                    &auth,
                    Some(credential),
                    false,
                    false,
                    false,
                )
                .await?,
        );
        self.poll(&d.str("taskId"), credential).await
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(session.mode == BrowseMode::Share, "请打开分享链接")?;
        let session = self.resolve_command_share(session, credential).await?;
        require(
            !session.meta("linkId").is_empty(),
            "此移动口令未返回可转存的分享 ID，请使用原分享链接下载或转存",
        )?;
        let auth = Self::required_auth(credential)?;
        let account = Self::account_id(&auth);
        require(!account.is_empty(), "无法从 139 Authorization 解析账号")?;
        let link_id = session.meta("linkId");
        let request = as_json(&json!({
            "createOuterLinkBatchOprTaskReq": {
                "msisdn": account,
                "ownerAccount": "",
                "taskType": 1,
                "taskInfo": {
                    "contentInfoList": files.iter().filter(|f| !f.is_directory).map(|f| format!("/{}", f.id)).collect::<Vec<_>>(),
                    "catalogInfoList": files.iter().filter(|f| f.is_directory).map(|f| f.id.clone()).collect::<Vec<_>>(),
                    "newCatalogID": target,
                    "linkID": link_id,
                    "newCatalogName": "文析助手转存",
                    "needPassword": true,
                },
                "linkID": link_id,
                "needPassword": true,
            },
            "commonAccountInfo": Self::common(&account),
        }));
        let response = self
            .share(
                &format!("{SHARE_BASE}/IBatchOprTask/createOuterLinkBatchOprTask"),
                None,
                &request,
                Some(&auth),
                false,
            )
            .await?;
        let task_id = {
            let v = Self::data(&response).str("taskID");
            if v.is_empty() {
                response.obj("data").str("taskID")
            } else {
                v
            }
        };
        require(!task_id.is_empty(), "139 转存未返回任务 ID")?;
        for _ in 0..40 {
            let query = as_json(&json!({
                "queryBatchOprTaskDetailReq": {
                    "taskID": task_id,
                    "msisdn": account,
                    "commonAccountInfo": Self::common(&account),
                },
            }));
            let result = Self::data(
                &self
                    .share(
                        &format!("{SHARE_BASE}/IBatchOprTask/queryBatchOprTaskDetail"),
                        None,
                        &query,
                        Some(&auth),
                        false,
                    )
                    .await?,
            );
            let task = result.obj("batchOprTask");
            let status = task.str("taskStatus").to_lowercase();
            require(
                !matches!(status.as_str(), "3" | "4" | "5" | "failed" | "error"),
                "139 转存任务失败",
            )?;
            if (task.integer("taskStatus") == 2 && task.integer("progress") >= 100)
                || matches!(status.as_str(), "succeed" | "success")
            {
                let entries = result.obj("contentList").list("idRspInfo");
                require(
                    entries
                        .iter()
                        .all(|item| matches!(item.str("reason").as_str(), "0" | "0000")),
                    "移动云盘部分文件转存失败，请刷新目标目录确认",
                )?;
                for file in files.iter().filter(|file| !file.is_directory) {
                    require(
                        entries.iter().any(|entry| {
                            entry.str("srcId") == file.id && !entry.str("rstId").is_empty()
                        }),
                        "移动云盘未确认所选文件的转存结果，请刷新目标目录确认",
                    )?;
                }
                return Ok(());
            }
            tokio::time::sleep(self.task_delay).await;
        }
        Err(AppError::new("139 转存任务超时"))
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        Self::check_personal(session, "请在个人网盘中执行此操作")?;
        let auth = Self::required_auth(credential)?;
        let account = Self::account_id(&auth);
        require(!account.is_empty(), "无法从 139 Authorization 解析账号")?;
        let dedicated_name = {
            let t = options.title.clone();
            if t.is_empty() {
                files
                    .first()
                    .map(|f| f.name.clone())
                    .unwrap_or_else(|| "分享文件".to_string())
            } else {
                t
            }
        };
        let mut request = json!({
            "subLinkType": 0,
            "encrypt": 1,
            "coIDLst": files.iter().filter(|f| !f.is_directory).map(|f| f.id.clone()).collect::<Vec<_>>(),
            "caIDLst": files.iter().filter(|f| f.is_directory).map(|f| f.id.clone()).collect::<Vec<_>>(),
            "pubType": 1,
            "dedicatedName": dedicated_name,
            "periodUnit": 1,
            "viewerLst": [],
            "extInfo": {"isWatermark": 0, "shareChannel": "3001"},
            "commonAccountInfo": Self::common(&account),
        });
        if matches!(options.expiry_days, Some(1) | Some(7) | Some(30)) {
            request["period"] = json!(options.expiry_days);
        }
        let body = as_json(&json!({"getOutLinkReq": request}));
        let response = self
            .cloud(
                "https://yun.139.com/orchestration/personalCloud-rebuild/outlink/v1.0/getOutLink",
                &body,
                &auth,
                Some(credential),
                true,
                !c139_cookie(&credential.primary(), "skey").is_empty(),
                false,
            )
            .await?;
        let result = Self::data(&response)
            .list("getOutLinkResSet")
            .into_iter()
            .next()
            .or_else(|| {
                response
                    .obj("data")
                    .obj("getOutLinkRes")
                    .list("getOutLinkResSet")
                    .into_iter()
                    .next()
            })
            .unwrap_or_default();
        let url = {
            let v = result.str("linkUrl");
            if v.is_empty() { result.str("shareUrl") } else { v }
        };
        require(!url.is_empty(), "139 创建分享未返回链接")?;
        Ok(ShareCreation::new(
            url,
            result.str("passwd"),
            options.title.clone(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::json::as_json;

    #[test]
    fn c139_sign_matches_reference() {
        assert_eq!(
            C139Protocol::calculate_sign(
                r#"{"userDomainId":"13800138000"}"#,
                "2025-01-02 03:04:05",
                "abcdefghijklmnop"
            ),
            "BCA0DDE66F7BB8BAFAE1B91157A0254E"
        );
    }

    #[test]
    fn c139_encrypt_decrypt_roundtrip() {
        let plain = r#"{"account":"13800138000","items":[1,2]}"#;
        let encrypted = C139Protocol::encrypt(plain).unwrap();
        assert_eq!(C139Protocol::decrypt(&encrypted).unwrap(), plain);
    }

    #[test]
    fn quota_parse_prefers_disk_info_and_free_space() {
        let data = as_json(&json!({
            "diskInfo": {"diskSize": "1000", "freeDiskSize": "250"},
            "usedSize": "999",
        }));
        let account = C139Quota::parse(&data, "测试用户").unwrap();
        assert_eq!(account.nickname, "测试用户");
        assert_eq!(account.total, 1000 * 1024 * 1024);
        assert_eq!(account.used, 750 * 1024 * 1024);
    }

    #[test]
    fn quota_parse_sums_quota_list() {
        let data = as_json(&json!({
            "diskSize": "1024",
            "quotaList": [{"usedSize": "100"}, {"usedSize": 200}],
        }));
        let account = C139Quota::parse(&data, "139 用户").unwrap();
        assert_eq!(account.total, 1024 * 1024 * 1024);
        assert_eq!(account.used, 300 * 1024 * 1024);
    }

    #[test]
    fn passcode_protocol_parses_symbolic_code_and_password() {
        let parsed = C139Passcode::parse("/*code123:/ 提取码：ab12", false).unwrap();
        assert_eq!(parsed.code, "code123");
        assert_eq!(parsed.password.as_deref(), Some("ab12"));
        assert_eq!(parsed.code_type(), 1);
    }

    #[test]
    fn passcode_request_uses_link_id_when_known() {
        let code = C139Passcode::new("code123", Some("ab12".to_string()));
        let body = C139PasscodeProtocol::request_data(&code, "13800138000", "root", 1, 200, "L1")
            .unwrap();
        assert_eq!(body.str("linkID"), "L1");
        assert!(!body.contains_key("linkCode"));
        assert_eq!(body.str("passwd"), "ab12");
        assert_eq!(body.integer("eNum"), 200);
    }

    #[test]
    fn passcode_items_accepts_flat_and_nested_lists() {
        let flat = as_json(&json!({"caLst": [{"caID": "a"}]}));
        assert_eq!(C139PasscodeProtocol::items(&flat, "caLst", "outLinkCaInfo").len(), 1);
        let nested = as_json(&json!({"caLst": {"outLinkCaInfo": [{"caID": "b"}]}}));
        assert_eq!(C139PasscodeProtocol::items(&nested, "caLst", "outLinkCaInfo")[0].str("caID"), "b");
        let single = as_json(&json!({"caLst": {"outLinkCaInfo": {"caID": "c"}}}));
        assert_eq!(C139PasscodeProtocol::items(&single, "caLst", "outLinkCaInfo").len(), 1);
    }
}
