//! Port of `lib/data/providers/wopan.dart`, `wopan_login.dart`,
//! `token_session.dart` and `personal_cloud.dart`.
//!
//! Simplifications:
//! * There is no `CredentialStore` in `CloudConnector::new(http)`; refreshed
//!   tokens are cached in memory on the connector, keyed by the original
//!   credential's refresh token.  Restarting the process loses that cache.
//! * `WopanSmsLogin` (SMS login) is a login helper rather than a connector
//!   method and is not ported; the connector keeps the original request shape
//!   and error messages for account/list/share/download/upload.
//! * The short-link resolver performs one attempt per hop instead of the
//!   Dart `ReadRetryScope(retries: 2)` wrapper.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, objects, Json, JsonExt};
use wenxi_core::models::*;
use wenxi_core::uploads::UploadFile;
use wenxi_http::{headers as header_map, HttpResult, JsonHttp, RequestBody};

use crate::crypto::{aes_cbc_decrypt_pkcs7, aes_cbc_encrypt_pkcs7, md5_hex};
use crate::upload::{confirm_upload, send_part};
use crate::util::*;

pub struct WopanProtocol;

impl WopanProtocol {
    pub const ORIGIN: &'static str = "https://panservice.mail.wo.cn";
    pub const CLIENT_ID: &'static str = "1001000021";
    pub const CLIENT_SECRET: &'static str = "XFmi9GS2hzk98jGX";
    pub const WEB_CLIENT_ID: &'static str = "1001000035";
    pub const WEB_CLIENT_SECRET: &'static str = "iELf0UL07o6I8eRK";
    pub const IV: &'static str = "wNSOYIB1k1DjY5lA";

    pub fn client_for(credential: &Credential) -> String {
        if credential.field("clientId") == Self::WEB_CLIENT_ID {
            Self::WEB_CLIENT_ID.to_string()
        } else {
            Self::CLIENT_ID.to_string()
        }
    }

    pub fn secret_for(client: &str) -> &'static str {
        if client == Self::WEB_CLIENT_ID {
            Self::WEB_CLIENT_SECRET
        } else {
            Self::CLIENT_SECRET
        }
    }

    pub fn web_headers(milliseconds: i64, access: &str) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Origin".to_string(), Self::ORIGIN.to_string());
        headers.insert(
            "Referer".to_string(),
            format!("{}/h5/wocloud_ai/login", Self::ORIGIN),
        );
        headers.insert("X-PATH".to_string(), "/h5/wocloud_ai/login".to_string());
        headers.insert("X-CM-SERVICE".to_string(), "PHONE".to_string());
        headers.insert("Client-Id".to_string(), Self::WEB_CLIENT_ID.to_string());
        headers.insert(
            "X-YP-Client-Id".to_string(),
            Self::WEB_CLIENT_ID.to_string(),
        );
        headers.insert("clientId".to_string(), Self::WEB_CLIENT_ID.to_string());
        headers.insert("source-type".to_string(), "woapi".to_string());
        headers.insert("X-YP-Open-Version".to_string(), "v1.0".to_string());
        headers.insert("requestTime".to_string(), milliseconds.to_string());
        if !access.is_empty() {
            headers.insert("Accesstoken".to_string(), access.to_string());
            headers.insert("X-YP-Access-Token".to_string(), access.to_string());
        }
        headers
    }

    fn key(channel: &str, access: &str, client: &str) -> AppResult<Vec<u8>> {
        if channel == "api-user" {
            return Ok(Self::secret_for(client).as_bytes().to_vec());
        }
        require(
            access.len() >= 16,
            "联通云盘访问令牌无效，请重新登录",
        )?;
        Ok(access.as_bytes()[..16].to_vec())
    }

    pub fn encrypt(
        data: &Value,
        channel: &str,
        access: &str,
        client: &str,
    ) -> AppResult<String> {
        let key = Self::key(channel, access, client)?;
        let plain = serde_json::to_string(data).unwrap_or_default();
        let cipher = aes_cbc_encrypt_pkcs7(plain.as_bytes(), &key, Self::IV.as_bytes())?;
        Ok(encode_base64(&cipher))
    }

    pub fn decode_value(
        data: Option<&Value>,
        channel: &str,
        access: &str,
        client: &str,
    ) -> AppResult<Value> {
        let Some(data) = data else {
            return Err(AppError::new("联通云盘返回的数据为空"));
        };
        if data.is_object() || data.is_array() {
            return Ok(data.clone());
        }
        let Some(text) = data.as_str().filter(|s| !s.is_empty()) else {
            return Err(AppError::new("联通云盘返回的数据为空"));
        };
        let inner = (|| -> AppResult<Value> {
            let key = Self::key(channel, access, client)?;
            let raw = decode_base64_flexible(text)?;
            let plain = aes_cbc_decrypt_pkcs7(&raw, &key, Self::IV.as_bytes())?;
            let decoded = String::from_utf8(plain)
                .map_err(|_| AppError::new("联通云盘响应格式错误"))?;
            let value: Value = serde_json::from_str(&decoded)
                .map_err(|_| AppError::new("联通云盘响应格式错误"))?;
            if !value.is_object() && !value.is_array() {
                return Err(AppError::new("联通云盘响应格式错误"));
            }
            Ok(value)
        })();
        inner.map_err(|_| {
            AppError::new("联通云盘响应解密失败，请刷新或重新登录")
        })
    }

    pub fn decode(
        data: Option<&Value>,
        channel: &str,
        access: &str,
        client: &str,
    ) -> AppResult<Json> {
        let value = Self::decode_value(data, channel, access, client)?;
        require(value.is_object(), "联通云盘响应格式错误")?;
        Ok(as_json(&value))
    }

    pub fn header(channel: &str, key: &str, milliseconds: i64, sequence: i64) -> Json {
        as_json(&json!({
            "key": key,
            "resTime": milliseconds,
            "reqSeq": sequence,
            "channel": channel,
            "sign": md5_hex(format!("{key}{milliseconds}{sequence}{channel}").as_bytes()),
            "version": "",
        }))
    }
}

struct WopanSession {
    credential: Credential,
    cache_key: String,
}

impl WopanSession {
    fn access(&self) -> String {
        self.credential.field("accessToken")
    }

    fn refresh(&self) -> String {
        self.credential.field("refreshToken")
    }

    fn field(&self, key: &str) -> String {
        self.credential.field(key)
    }
}

pub struct WopanConnector {
    http: JsonHttp,
    task_delay: Duration,
    max_task_polls: usize,
    sessions: Mutex<HashMap<String, Credential>>,
}

impl WopanConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            task_delay: Duration::from_millis(800),
            max_task_polls: 60,
            sessions: Mutex::new(HashMap::new()),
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

    fn cache_key(credential: &Credential) -> String {
        format!(
            "{}|{}|{}",
            credential.label,
            credential.field("refreshToken"),
            credential.primary()
        )
    }

    fn open_session(&self, credential: &Credential) -> WopanSession {
        let key = Self::cache_key(credential);
        let stored = self
            .sessions
            .lock()
            .ok()
            .and_then(|guard| guard.get(&key).cloned())
            .unwrap_or_else(|| credential.clone());
        WopanSession {
            credential: stored,
            cache_key: key,
        }
    }

    fn store_session(&self, session: &WopanSession) {
        if let Ok(mut guard) = self.sessions.lock() {
            guard.insert(session.cache_key.clone(), session.credential.clone());
        }
    }

    async fn update_session(
        &self,
        session: &mut WopanSession,
        fields: HashMap<String, String>,
    ) -> AppResult<()> {
        if let Some(user_id) = fields.get("userId").filter(|v| !v.is_empty()) {
            let previous = session.field("userId");
            require(
                previous.is_empty() || previous == *user_id,
                "联通返回的账号不一致，请重新登录",
            )?;
        }
        session.credential = credential_with_fields(&session.credential, &fields);
        self.store_session(session);
        Ok(())
    }

    fn is_expired(session: &WopanSession) -> bool {
        token_expired(
            &session.access(),
            &session.field("expiresAt"),
            now_millis(),
        )
    }

    async fn fresh(
        &self,
        session: &mut WopanSession,
        force: bool,
        rejected_access: Option<&str>,
    ) -> AppResult<()> {
        if !force && !Self::is_expired(session) {
            return Ok(());
        }
        if force {
            if let Some(rejected) = rejected_access {
                if session.access() != rejected && !session.access().is_empty() {
                    return Ok(());
                }
            }
        }
        if session.refresh().is_empty() {
            return Err(AppError::login_required(
                "联通登录已过期，请重新网页登录",
            ));
        }
        self.renew(session).await
    }

    async fn renew(&self, session: &mut WopanSession) -> AppResult<()> {
        let client = WopanProtocol::client_for(&session.credential);
        let param = as_json(&json!({
            "refreshToken": session.refresh(),
            "clientSecret": WopanProtocol::secret_for(&client),
        }));
        let (response, data, access) = self
            .request_raw(session, "api-user", "AppRefreshToken", param, false, false)
            .await?;
        if !response.successful()
            || data.str("STATUS") != "200"
            || data.obj("RSP").str("RSP_CODE") != "0000"
        {
            return Err(AppError::login_required(
                "联通云盘续期凭据已失效，请重新登录",
            ));
        }
        let tokens = self.checked(
            &response,
            &data,
            "api-user",
            &access,
            false,
            &client,
        )?;
        let fields = refreshed_token_fields(
            CloudPlatform::Wopan,
            &access,
            &session.refresh(),
            &tokens,
            now_millis(),
        )?;
        self.update_session(session, fields).await
    }

    async fn request_raw(
        &self,
        session: &WopanSession,
        channel: &str,
        key: &str,
        param: Json,
        read: bool,
        classify: bool,
    ) -> AppResult<(HttpResult, Json, String)> {
        let access = session.access();
        let client = WopanProtocol::client_for(&session.credential);
        let milliseconds = now_millis();
        let sequence = 100_000 + (rand::random::<u32>() % 8999) as i64;
        let header = WopanProtocol::header(channel, key, milliseconds, sequence);
        let mut body = serde_json::Map::new();
        if channel == "api-user" {
            body.insert("clientId".to_string(), json!(client));
        }
        if classify {
            body.insert("key".to_string(), json!(true));
        } else {
            body.insert("secret".to_string(), json!(true));
        }
        body.insert(
            "param".to_string(),
            json!(WopanProtocol::encrypt(
                &Value::Object(param),
                channel,
                &access,
                &client
            )?),
        );
        let payload = as_json(&json!({ "header": header, "body": body }));
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Origin".to_string(), "https://pan.wo.cn".to_string());
        headers.insert("Referer".to_string(), "https://pan.wo.cn/".to_string());
        if !access.is_empty() {
            headers.insert("Accesstoken".to_string(), access.clone());
        }
        if client == WopanProtocol::WEB_CLIENT_ID {
            for (k, v) in WopanProtocol::web_headers(milliseconds, &access) {
                headers.insert(k, v);
            }
        }
        let plain = serde_json::to_string(&Value::Object(payload)).unwrap_or_default();
        let response = self
            .http
            .request(
                "POST",
                &format!("{}/{}/dispatcher", WopanProtocol::ORIGIN, channel),
                Some(RequestBody::Text(plain)),
                &headers,
                false,
                Some("application/json; charset=utf-8"),
            )
            .await?;
        let _ = read;
        if matches!(response.status, 401 | 403) {
            return Ok((response, Json::new(), access));
        }
        let data = response.json()?;
        Ok((response, data, access))
    }

    fn unauthorized(response: &HttpResult, data: &Json) -> bool {
        let rsp = data.obj("RSP");
        let message = rsp.str("RSP_DESC");
        matches!(response.status, 401 | 403)
            || (rsp.str("RSP_CODE") != "0000"
                && regex::Regex::new(r"(?i)token|登录|令牌|鉴权")
                    .unwrap()
                    .is_match(&message))
    }

    fn checked(
        &self,
        response: &HttpResult,
        data: &Json,
        channel: &str,
        access: &str,
        list_result: bool,
        client: &str,
    ) -> AppResult<Json> {
        let rsp = data.obj("RSP");
        if Self::unauthorized(response, data) {
            return Err(AppError::login_required(
                "联通云盘登录已失效，请重新登录",
            ));
        }
        let code = {
            let value = rsp.str("RSP_CODE");
            if value.is_empty() {
                let status = data.str("STATUS");
                if status.is_empty() {
                    response.status.to_string()
                } else {
                    status
                }
            } else {
                value
            }
        };
        require(
            response.successful() && data.str("STATUS") == "200" && rsp.str("RSP_CODE") == "0000",
            format!("联通云盘请求失败（{code}），请稍后重试"),
        )?;
        let payload = rsp.get("DATA");
        let empty = match payload {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.is_empty(),
            _ => false,
        };
        if empty {
            return Ok(Json::new());
        }
        let decoded = WopanProtocol::decode_value(payload, channel, access, client)?;
        if list_result && decoded.is_array() {
            return Ok(as_json(&json!({ "list": decoded })));
        }
        require(decoded.is_object(), "联通云盘响应格式错误")?;
        Ok(as_json(&decoded))
    }

    async fn call(
        &self,
        session: &mut WopanSession,
        key: &str,
        param: Json,
        channel: &str,
        read: bool,
    ) -> AppResult<Json> {
        self.fresh(session, false, None).await?;
        for attempt in 0..2 {
            let client = WopanProtocol::client_for(&session.credential);
            let mut full = param.clone();
            if channel == "wohome" && key != "ClassifyRule" {
                full.insert("clientId".to_string(), json!(client));
            }
            if key == "AppQueryUser" {
                full.insert("accessToken".to_string(), json!(session.access()));
            }
            let classify = matches!(key, "ClassifyRule" | "GetZoneInfo");
            let (response, data, access) = self
                .request_raw(session, channel, key, full, read, classify)
                .await?;
            if Self::unauthorized(&response, &data) && attempt == 0 {
                self.fresh(session, true, Some(&access)).await?;
                continue;
            }
            return self.checked(
                &response,
                &data,
                channel,
                &access,
                key == "GetDownloadUrl",
                &client,
            );
        }
        Err(AppError::login_required(
            "联通云盘登录已失效，请重新登录",
        ))
    }

    async fn session(&self, credential: &Credential) -> AppResult<WopanSession> {
        let mut session = self.open_session(credential);
        self.fresh(&mut session, false, None).await?;
        Ok(session)
    }

    async fn account_internal(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let mut session = self.session(credential).await?;
        let user = self
            .call(&mut session, "AppQueryUser", Json::new(), "api-user", true)
            .await?;
        let user_id = user.str("userId");
        require(!user_id.is_empty(), "联通云盘未返回有效账号信息")?;
        let mut fields = HashMap::new();
        fields.insert("userId".to_string(), user_id.clone());
        self.update_session(&mut session, fields).await?;
        let usage = self
            .call(
                &mut session,
                "QueryCloudUsageInfo",
                as_json(&json!({"phoneNum": user_id})),
                "wohome",
                true,
            )
            .await?
            .obj("usageInfo");
        let nickname = {
            let n = user.str("userName");
            if n.is_empty() { "联通云盘用户".to_string() } else { n }
        };
        Ok(CloudAccount::new(
            nickname,
            usage.integer("byteUsedSize"),
            usage.integer("byteTotalSize"),
        ))
    }

    fn family_id(session: &WopanSession) -> String {
        session.field("defaultFamilyId")
    }

    async fn family(&self, session: &mut WopanSession) -> AppResult<Json> {
        let data = self
            .call(
                session,
                "FamilyUserCurrentEncode",
                Json::new(),
                "wohome",
                true,
            )
            .await?;
        let id = data.str("defaultHomeId");
        require(!id.is_empty(), "联通云盘未返回家庭空间信息")?;
        let mut fields = HashMap::new();
        fields.insert("defaultFamilyId".to_string(), id);
        self.update_session(session, fields).await?;
        Ok(data)
    }

    fn space(session: &BrowseSession) -> Json {
        let mut map = json!({
            "spaceType": if session.is_family() { "1" } else { "0" },
        });
        if session.is_family() {
            map["familyId"] = json!(session.family_id());
        }
        as_json(&map)
    }

    async fn owner(
        &self,
        session: &BrowseSession,
        credential: Option<&Credential>,
        manage: bool,
    ) -> AppResult<WopanSession> {
        require(
            session.platform == CloudPlatform::Wopan
                && session.mode == BrowseMode::Personal,
            "请先打开联通个人网盘",
        )?;
        if manage {
            require(
                session.can_manage_files(),
                "请在个人网盘中执行文件管理操作",
            )?;
        }
        let Some(credential) = credential else {
            return Err(AppError::login_required("请先登录中国联通云盘"));
        };
        self.session(credential).await
    }

    fn file_from_json(entry: &Json, parent: &str) -> AppResult<CloudFile> {
        let id = {
            let v = entry.str("id");
            if v.is_empty() { entry.str("fileId") } else { v }
        };
        let name = {
            let v = entry.str("name");
            if v.is_empty() { entry.str("fileName") } else { v }
        };
        let kind = entry.integer_or("type", -1);
        require(
            !id.is_empty() && !name.is_empty() && matches!(kind, 0 | 1),
            "联通云盘文件信息不完整",
        )?;
        let token = json!({
            "fid": entry.str("fid"),
            "fileType": entry.str("fileType"),
        })
        .to_string();
        Ok(CloudFile::new(id, name)
            .parent(parent)
            .directory(kind == 0)
            .size(entry.integer_or("size", entry.integer("fileSize")))
            .modified(personal_cloud_date(&entry.str("createTime")))
            .thumbnail(entry.str("thumbUrl"))
            .token(token))
    }

    fn file_data(file: &CloudFile) -> Json {
        serde_json::from_str::<Value>(&file.token)
            .map(|v| as_json(&v))
            .unwrap_or_default()
    }

    async fn share_location(&self, link: &ParsedLink) -> AppResult<HashMap<String, String>> {
        let mut uri = url::Url::parse(&link.url).map_err(|_| AppError::new("联通分享链接无效"))?;
        let mut passcode = link.passcode.clone().unwrap_or_default();
        let mut visited = HashSet::new();
        for _ in 0..6 {
            let scheme = uri.scheme().to_string();
            let host = uri.host_str().unwrap_or("").to_string();
            let valid = matches!(scheme.as_str(), "http" | "https")
                && matches!(host.as_str(), "pan.wo.cn" | "panservice.mail.wo.cn")
                && uri.username().is_empty()
                && uri.password().is_none()
                && uri.port_or_known_default()
                    == Some(if scheme == "https" { 443 } else { 80 });
            require(valid, "联通分享跳转到了非官方地址，已停止解析")?;
            if scheme == "http" {
                uri.set_scheme("https")
                    .map_err(|_| AppError::new("联通分享链接无效"))?;
                let _ = uri.set_port(None);
            }
            if uri.host_str() == Some("pan.wo.cn")
                && regex::Regex::new(r"^/s/[A-Za-z0-9_-]+/?$")
                    .unwrap()
                    .is_match(uri.path())
            {
                uri.set_host(Some("panservice.mail.wo.cn"))
                    .map_err(|_| AppError::new("联通分享链接无效"))?;
            }
            let mut params: HashMap<String, String> = HashMap::new();
            for (k, v) in uri.query_pairs() {
                params.insert(k.to_lowercase(), v.to_string());
            }
            let fragment = uri.fragment().unwrap_or("").to_string();
            if !fragment.is_empty() {
                let text = if fragment.starts_with('/') || fragment.starts_with('?') {
                    fragment
                } else {
                    format!("?{fragment}")
                };
                if let Ok(base) = url::Url::parse("https://example.invalid/") {
                    if let Ok(frag_url) = base.join(&text) {
                        for (k, v) in frag_url.query_pairs() {
                            params.insert(k.to_lowercase(), v.to_string());
                        }
                    }
                }
            }
            if passcode.is_empty() {
                passcode = params.get("sharecode").cloned().unwrap_or_default();
            }
            let share_id = params
                .get("shareid")
                .or_else(|| params.get("surl"))
                .cloned()
                .unwrap_or_default();
            if !share_id.is_empty() {
                require(
                    regex::Regex::new(r"^[A-Za-z0-9_-]{1,200}$")
                        .unwrap()
                        .is_match(&share_id),
                    "联通分享标识无效",
                )?;
                let client_id = params
                    .get("clientid")
                    .cloned()
                    .unwrap_or_else(|| WopanProtocol::CLIENT_ID.to_string());
                let client_id = if regex::Regex::new(r"^\d{10}$")
                    .unwrap()
                    .is_match(&client_id)
                {
                    client_id
                } else {
                    WopanProtocol::CLIENT_ID.to_string()
                };
                let mut metadata = HashMap::new();
                metadata.insert("shareId".to_string(), share_id);
                metadata.insert("passcode".to_string(), passcode);
                metadata.insert("clientId".to_string(), client_id);
                return Ok(metadata);
            }
            require(
                visited.insert(uri.to_string()),
                "联通分享链接发生循环跳转",
            )?;
            let headers = header_map(&[("User-Agent", DESKTOP_UA)]);
            let response = self
                .http
                .request("GET", uri.as_str(), None, &headers, false, None)
                .await?;
            let location = response.header("location");
            require(
                matches!(response.status, 301 | 302 | 303 | 307 | 308)
                    && !location.is_empty(),
                "联通分享短链接无法解析，请确认链接是否有效",
            )?;
            uri = uri
                .join(&location)
                .map_err(|_| AppError::new("联通分享短链接无法解析，请确认链接是否有效"))?;
        }
        Err(AppError::new(
            "联通分享跳转次数过多，请使用官网完整分享链接",
        ))
    }

    async fn share_root(&self, share: &BrowseSession) -> AppResult<Vec<Json>> {
        let key = "ShareFileDetail";
        let milliseconds = now_millis();
        let sequence = 100_000 + (rand::random::<u32>() % 89999) as i64;
        let client_id = {
            let value = share.meta("clientId");
            if value.is_empty() {
                WopanProtocol::CLIENT_ID.to_string()
            } else {
                value
            }
        };
        let param = json!({
            "shareId": share.meta("shareId"),
            "shareCode": share.meta("passcode"),
        });
        let body = json!({
            "header": WopanProtocol::header("100002", key, milliseconds, sequence),
            "body": {
                "clientId": client_id,
                "secret": true,
                "secretType": "ClientSecret",
                "param": WopanProtocol::encrypt(&param, "api-user", "", WopanProtocol::CLIENT_ID)?,
            },
        });
        let headers = header_map(&[
            ("User-Agent", DESKTOP_UA),
            ("Origin", WopanProtocol::ORIGIN),
            ("Referer", &format!("{}/h5/wocloudshare/", WopanProtocol::ORIGIN)),
        ]);
        let response = self
            .http
            .post_json(&format!("{}/wohome/dispatcher", WopanProtocol::ORIGIN), &body, &headers)
            .await?;
        let data = response.json()?;
        let rsp = data.obj("RSP");
        let code = rsp.str("RSP_CODE");
        require(
            response.successful() && data.str("STATUS") == "200" && code == "0000",
            if code == "130013" {
                "联通分享文件已删除或分享已取消，请使用有效链接".to_string()
            } else {
                let desc = rsp.str("RSP_DESC");
                if desc.is_empty() {
                    format!("联通分享解析失败（{code}），请检查链接和提取码")
                } else {
                    desc
                }
            },
        )?;
        let raw = WopanProtocol::decode_value(
            rsp.get("DATA"),
            "api-user",
            "",
            WopanProtocol::CLIENT_ID,
        )?;
        let valid = raw
            .as_array()
            .map(|items| items.iter().all(|v| v.is_object()))
            .unwrap_or(false);
        require(valid, "联通未返回有效分享文件列表")?;
        Ok(objects(&raw))
    }

    async fn share_files(
        &self,
        share: &BrowseSession,
        parent: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        let entries: Vec<Json> = if parent == share.root_id {
            self.share_root(share).await?
        } else {
            let Some(credential) = credential else {
                return Err(AppError::login_required(
                    "浏览联通分享子目录需要先登录中国联通云盘",
                ));
            };
            let mut session = self.session(credential).await?;
            let data = self
                .call(
                    &mut session,
                    "QueryShareFiles",
                    as_json(&json!({
                        "directoryId": parent,
                        "id": share.meta("shareId"),
                    })),
                    "wohome",
                    true,
                )
                .await?;
            let raw = data.get("files");
            let valid = raw
                .and_then(|v| v.as_array())
                .map(|items| items.iter().all(|v| v.is_object()))
                .unwrap_or(false);
            require(valid, "联通未返回有效分享文件列表")?;
            objects(raw.unwrap())
        };
        let mut ids = HashSet::new();
        let mut files = Vec::new();
        for entry in entries {
            let id = {
                let v = entry.str("id");
                if v.is_empty() { entry.str("fileId") } else { v }
            };
            if ids.insert(id) {
                files.push(Self::file_from_json(&entry, parent)?);
            }
        }
        Ok(files)
    }

    async fn download_available(
        &self,
        address: &str,
        size: i64,
    ) -> AppResult<Option<bool>> {
        let headers = header_map(&[
            ("User-Agent", DESKTOP_UA),
            ("Referer", "https://pan.wo.cn/"),
        ]);
        let probe = match self.http.peek(address, &headers, 1, true).await {
            Ok(probe) => probe,
            Err(error) => {
                if !error.retryable {
                    return Err(error);
                }
                return Ok(if error.status.is_none() {
                    None
                } else {
                    Some(false)
                });
            }
        };
        let range = probe.header("content-range").trim().to_string();
        if probe.status == 206 {
            let re = regex::Regex::new(r"(?i)^bytes 0-0/(\d+)$").unwrap();
            let matched = re
                .captures(&range)
                .and_then(|c| c.get(1))
                .and_then(|m| m.as_str().parse::<i64>().ok());
            return Ok(Some(matched == Some(size)));
        }
        if probe.status == 200 {
            let length = probe.header("content-length").trim().parse::<i64>().ok();
            return Ok(Some(length == Some(size)));
        }
        Ok(Some(size == 0 && probe.status == 416 && range == "bytes */0"))
    }

    fn ids(session: &BrowseSession, files: &[CloudFile]) -> AppResult<Json> {
        require(
            files
                .iter()
                .all(|f| !f.id.is_empty() && f.id != session.root_id),
            "不能操作网盘根目录",
        )?;
        let dir_list: Vec<String> = files
            .iter()
            .filter(|f| f.is_directory)
            .map(|f| f.id.clone())
            .collect();
        let file_list: Vec<String> = files
            .iter()
            .filter(|f| !f.is_directory)
            .map(|f| f.id.clone())
            .collect();
        Ok(as_json(&json!({
            "dirList": dir_list,
            "fileList": file_list,
        })))
    }

    async fn file_type_for(
        &self,
        session: &mut WopanSession,
        name: &str,
    ) -> AppResult<String> {
        let types = self
            .call(session, "ClassifyRule", Json::new(), "wohome", true)
            .await?
            .obj("fileTypes");
        let ext = name
            .rsplit('.')
            .next()
            .unwrap_or(name)
            .to_lowercase();
        let value = types.obj(&ext).str("type");
        Ok(if value.is_empty() { "5".to_string() } else { value })
    }
}

#[async_trait]
impl CloudConnector for WopanConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Wopan
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        self.account_internal(credential).await
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        let metadata = self.share_location(link).await?;
        let mut session = BrowseSession::new(
            CloudPlatform::Wopan,
            BrowseMode::Share,
            "联通云盘分享",
            "0",
        );
        session = session.with_link(link.clone());
        session.metadata.extend(metadata);
        self.share_root(&session).await?;
        Ok(session)
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        self.session(credential).await?;
        Ok(BrowseSession::new(
            CloudPlatform::Wopan,
            BrowseMode::Personal,
            "我的联通云盘",
            "0",
        ))
    }

    async fn family_spaces(&self, credential: &Credential) -> AppResult<Vec<CloudSpace>> {
        let mut session = self.session(credential).await?;
        let data = self.family(&mut session).await?;
        let id = data.str("defaultHomeId");
        if id == "0" {
            return Ok(Vec::new());
        }
        let name = {
            let v = data.str("defaultHomeName");
            if !v.is_empty() {
                v
            } else {
                let g = data.str("groupName");
                if !g.is_empty() { g } else { "家庭云".to_string() }
            }
        };
        Ok(vec![CloudSpace { id, name }])
    }

    async fn open_family(
        &self,
        space: &CloudSpace,
        credential: &Credential,
    ) -> AppResult<BrowseSession> {
        require(
            self.family_spaces(credential)
                .await?
                .iter()
                .any(|item| item.id == space.id),
            "联通家庭空间已变化，请重新选择",
        )?;
        let mut session = BrowseSession::new(
            CloudPlatform::Wopan,
            BrowseMode::Personal,
            space.name.clone(),
            "0",
        );
        session
            .metadata
            .insert("familyId".to_string(), space.id.clone());
        session
            .metadata
            .insert("familyName".to_string(), space.name.clone());
        Ok(session)
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        if session.mode == BrowseMode::Share {
            return self.share_files(session, parent_id, credential).await;
        }
        let mut owner = self.owner(session, credential, false).await?;
        let mut files: Vec<CloudFile> = Vec::new();
        let mut ids = HashSet::new();
        for page in 0..1000_i64 {
            let mut param = Self::space(session);
            param.insert("parentDirectoryId".to_string(), json!(parent_id));
            param.insert("pageNum".to_string(), json!(page));
            param.insert("pageSize".to_string(), json!(100));
            param.insert("sortRule".to_string(), json!(1));
            let data = self
                .call(&mut owner, "QueryAllFiles", param, "wohome", true)
                .await?;
            let raw = data.get("files");
            require(
                raw.map(|v| v.is_array()).unwrap_or(false),
                "联通云盘未返回有效文件列表",
            )?;
            let raw = raw.unwrap();
            let entries = objects(raw);
            require(
                entries.len() == raw.as_array().map(|v| v.len()).unwrap_or(0),
                "联通云盘文件列表包含无效项目",
            )?;
            let mut added = 0;
            for entry in &entries {
                let file = Self::file_from_json(entry, parent_id)?;
                if ids.insert(file.id.clone()) {
                    added += 1;
                    files.push(file);
                }
            }
            if entries.len() < 100 {
                return Ok(files);
            }
            require(added > 0, "联通云盘分页重复，请刷新重试")?;
        }
        Err(AppError::new("联通云盘目录项目过多，请分目录打开"))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(!file.is_directory, "请选择要下载的文件")?;
        if session.mode == BrowseMode::Share && credential.is_none() {
            return Err(AppError::login_required(
                "联通分享下载需要先登录中国联通云盘",
            ));
        }
        let mut owner = if session.mode == BrowseMode::Share {
            self.session(credential.unwrap()).await?
        } else {
            self.owner(session, credential, false).await?
        };
        let mut fid = Self::file_data(file).str("fid");
        if fid.is_empty() && !file.parent_id.is_empty() {
            let listed = self.list(session, &file.parent_id, credential).await?;
            if let Some(current) = listed
                .into_iter()
                .find(|item| item.id == file.id && !item.is_directory)
            {
                fid = Self::file_data(&current).str("fid");
            }
        }
        require(!fid.is_empty(), "联通云盘文件下载标识缺失，请刷新列表")?;
        let data = self
            .call(
                &mut owner,
                "GetDownloadUrlV2",
                as_json(&json!({"type": "1", "fidList": [fid]})),
                "wohome",
                true,
            )
            .await?;
        let result = data
            .list("list")
            .into_iter()
            .find(|item| item.str("fid") == fid)
            .ok_or_else(|| AppError::new("联通云盘未返回该文件的下载地址"))?;
        let mut address = checked_cloud_url(&result.str("downloadUrl"), "联通云盘下载地址无效")?;
        let host = url::Url::parse(&address)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        if host.ends_with(".pan.wo.cn")
            && self.download_available(&address, file.size).await? == Some(false)
        {
            let mut param = Self::space(session);
            param.insert("fidList".to_string(), json!([fid]));
            let alternative = self
                .call(&mut owner, "GetDownloadUrl", param, "wohome", true)
                .await?
                .list("list")
                .into_iter()
                .find(|item| item.str("fid") == fid)
                .ok_or_else(|| AppError::new("联通下载节点暂时不可用，请稍后重试"))?;
            address = checked_cloud_url(
                &alternative.str("downloadUrl"),
                "联通云盘下载地址无效",
            )?;
            if self.download_available(&address, file.size).await? == Some(false) {
                let parsed = url::Url::parse(&address)
                    .map_err(|_| AppError::new("联通云盘下载地址无效"))?;
                require(
                    parsed.host_str() == Some("hydownload.pan.wo.cn"),
                    "联通下载节点暂时不可用，请稍后重试",
                )?;
                let mut candidate = parsed;
                candidate
                    .set_host(Some("tjdownload.pan.wo.cn"))
                    .map_err(|_| AppError::new("联通云盘下载地址无效"))?;
                let _ = candidate.set_port(Some(443));
                let candidate = candidate.to_string();
                require(
                    self.download_available(&candidate, file.size).await? != Some(false),
                    "联通下载节点暂时不可用，请稍后重试",
                )?;
                address = candidate;
            }
        }
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Referer".to_string(), "https://pan.wo.cn/".to_string());
        Ok(DownloadSpec {
            url: address,
            file_name: file.name.clone(),
            expected_size: file.size,
            headers,
            profile: Some("wopan".to_string()),
            ..DownloadSpec::default()
        })
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<wenxi_core::uploads::UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        let mut owner = self.owner(session, Some(credential), true).await?;
        upload_progress(
            &on_progress,
            wenxi_core::uploads::UploadPhase::Preparing,
            0,
            source.size,
        );
        let zone = self
            .call(
                &mut owner,
                "GetZoneInfo",
                as_json(&json!({"appId": "10000001"})),
                "wohome",
                true,
            )
            .await?
            .str("url");
        let zone_text = if zone.is_empty() {
            "https://tjupload.pan.wo.cn".to_string()
        } else {
            zone
        };
        let mut endpoint = url::Url::parse(&zone_text).ok();
        if endpoint
            .as_ref()
            .and_then(|u| u.host_str())
            == Some("gxupload.pan.wo.cn")
        {
            endpoint = url::Url::parse("https://tjupload.pan.wo.cn").ok();
        }
        let valid = endpoint
            .as_ref()
            .map(|u| {
                u.scheme() == "https"
                    && u.username().is_empty()
                    && u.password().is_none()
                    && u.host_str()
                        .map(|h| h.ends_with(".pan.wo.cn") || h.ends_with(".mail.wo.cn"))
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        require(valid, "联通云盘返回的上传地址无效")?;
        let mut endpoint = endpoint.unwrap();
        if endpoint.host_str() != Some("tjupload.pan.wo.cn") {
            let probe_url = endpoint
                .join("/openapi/client/upload2C")
                .map(|u| u.to_string())
                .unwrap_or_default();
            let headers = header_map(&[("User-Agent", DESKTOP_UA)]);
            match self
                .http
                .request("HEAD", &probe_url, None, &headers, false, None)
                .await
            {
                Ok(probe) if probe.status < 500 => {}
                Ok(_) => {
                    endpoint = url::Url::parse("https://tjupload.pan.wo.cn")
                        .map_err(|_| AppError::new("联通云盘返回的上传地址无效"))?;
                }
                Err(error) if error.retryable => {
                    endpoint = url::Url::parse("https://tjupload.pan.wo.cn")
                        .map_err(|_| AppError::new("联通云盘返回的上传地址无效"))?;
                }
                Err(error) => return Err(error),
            }
        }
        let file_type = self.file_type_for(&mut owner, &source.name).await?;
        let now = chrono::Local::now();
        let batch = now.format("%Y%m%d%H%M%S").to_string();
        let unique = now.timestamp_millis().to_string();
        let part_size: i64 = 8 * 1024 * 1024;
        let count = std::cmp::max(1, source.size / part_size);
        let upload_url = endpoint
            .join("/openapi/client/upload2C")
            .map(|u| u.to_string())
            .map_err(|_| AppError::new("联通云盘返回的上传地址无效"))?;
        for i in 0..count {
            let start = i * part_size;
            let end = if i == count - 1 {
                source.size
            } else {
                (i + 1) * part_size
            };
            let file_info = json!({
                "spaceType": "0",
                "directoryId": parent,
                "batchNo": batch,
                "fileName": source.name,
                "fileSize": source.size,
                "fileType": file_type,
            });
            let mut fields = HashMap::new();
            fields.insert("uniqueId".to_string(), unique.clone());
            fields.insert("accessToken".to_string(), owner.access());
            fields.insert("fileName".to_string(), source.name.clone());
            fields.insert("psToken".to_string(), "undefined".to_string());
            fields.insert("fileSize".to_string(), source.size.to_string());
            fields.insert("totalPart".to_string(), count.to_string());
            fields.insert("channel".to_string(), "wocloud".to_string());
            fields.insert("directoryId".to_string(), parent.to_string());
            fields.insert("partSize".to_string(), (end - start).to_string());
            fields.insert("partIndex".to_string(), (i + 1).to_string());
            fields.insert(
                "fileInfo".to_string(),
                WopanProtocol::encrypt(
                    &file_info,
                    "wohome",
                    &owner.access(),
                    WopanProtocol::CLIENT_ID,
                )?,
            );
            let headers = header_map(&[
                ("Origin", "https://pan.wo.cn"),
                ("Referer", "https://pan.wo.cn/"),
                ("User-Agent", DESKTOP_UA),
            ]);
            let response = send_part(
                &self.http,
                source,
                &upload_url,
                "POST",
                start,
                end,
                &headers,
                Some(fields),
                "file",
                &on_progress,
            )
            .await?;
            let result = response.json()?;
            let code = result.str("code");
            require(
                code == "0000",
                format!("联通上传失败（{code}），请稍后重试"),
            )?;
        }
        confirm_upload(
            || async { self.list(session, parent, Some(credential)).await },
            "",
            &source.name,
            source.size,
            None,
            None,
            &on_progress,
        )
        .await
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        cloud_filename(name)?;
        let mut owner = self.owner(session, Some(credential), true).await?;
        if Self::family_id(&owner).is_empty() {
            self.family(&mut owner).await?;
        }
        let mut param = Self::space(session);
        param.insert("familyId".to_string(), json!(Self::family_id(&owner)));
        param.insert("parentDirectoryId".to_string(), json!(parent));
        param.insert("directoryName".to_string(), json!(name));
        let data = self
            .call(&mut owner, "CreateDirectory", param, "wohome", false)
            .await?;
        let id = data.str("id");
        require(!id.is_empty(), "联通云盘未返回新文件夹信息，请刷新确认")?;
        Ok(CloudFile::new(id, name).directory(true).parent(parent))
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        cloud_filename(name)?;
        require(
            !file.id.is_empty() && file.id != session.root_id,
            "不能重命名网盘根目录",
        )?;
        let mut owner = self.owner(session, Some(credential), true).await?;
        let file_type = if file.is_directory {
            "0".to_string()
        } else {
            self.file_type_for(&mut owner, name).await?
        };
        let mut param = Self::space(session);
        param.insert("type".to_string(), json!(if file.is_directory { 0 } else { 1 }));
        param.insert("fileType".to_string(), json!(file_type));
        param.insert("id".to_string(), json!(file.id));
        param.insert("name".to_string(), json!(name));
        self.call(&mut owner, "RenameFileOrDirectory", param, "wohome", false)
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
        let mut owner = self.owner(session, Some(credential), true).await?;
        if files.is_empty() {
            return Ok(());
        }
        require(
            !target.is_empty()
                && !files.iter().any(|f| f.is_directory && f.id == target),
            "不能移动到文件夹自身",
        )?;
        let mut param = Self::ids(session, files)?;
        param.insert("targetDirId".to_string(), json!(target));
        param.insert("sourceType".to_string(), json!("0"));
        param.insert("targetType".to_string(), json!("0"));
        param.insert("secret".to_string(), json!(false));
        self.call(&mut owner, "MoveFile", param, "wohome", false)
            .await?;
        Ok(())
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        let mut owner = self.owner(session, Some(credential), true).await?;
        if files.is_empty() {
            return Ok(());
        }
        let mut param = Self::space(session);
        for (k, v) in Self::ids(session, files)? {
            param.insert(k, v);
        }
        param.insert("vipLevel".to_string(), json!("0"));
        self.call(&mut owner, "DeleteFile", param, "wohome", false)
            .await?;
        Ok(())
    }

    async fn create_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _options: &ShareOptions,
        _credential: &Credential,
    ) -> AppResult<ShareCreation> {
        Err(AppError::new("中国联通云盘暂不支持创建分享"))
    }

    async fn save_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _target: &str,
        _credential: &Credential,
    ) -> AppResult<()> {
        Err(AppError::new("中国联通云盘暂不支持转存分享"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_sign_matches_reference() {
        let header = WopanProtocol::header("100002", "ShareFileDetail", 1_700_000_000_000, 100_001);
        assert_eq!(header.str("sign"), "6d96c34ccb56dc11a378dd1d0fb9c8ec");
        assert_eq!(header.str("channel"), "100002");
        assert_eq!(header.integer("reqSeq"), 100_001);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_for_api_user() {
        let value = json!({"shareId": "abc", "count": 2});
        let encrypted = WopanProtocol::encrypt(
            &value,
            "api-user",
            "",
            WopanProtocol::CLIENT_ID,
        )
        .unwrap();
        let payload = json!(encrypted);
        let decoded = WopanProtocol::decode(
            Some(&payload),
            "api-user",
            "",
            WopanProtocol::CLIENT_ID,
        )
        .unwrap();
        assert_eq!(decoded.str("shareId"), "abc");
        assert_eq!(decoded.integer("count"), 2);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_uses_access_prefix() {
        let access = "0123456789abcdefXYZ";
        let value = json!({"a": 1});
        let encrypted =
            WopanProtocol::encrypt(&value, "wohome", access, WopanProtocol::CLIENT_ID).unwrap();
        let payload = json!(encrypted);
        let decoded =
            WopanProtocol::decode(Some(&payload), "wohome", access, WopanProtocol::CLIENT_ID)
                .unwrap();
        assert_eq!(decoded.integer("a"), 1);
    }

    #[test]
    fn short_token_is_rejected_for_wohome() {
        let error = WopanProtocol::encrypt(
            &json!({}),
            "wohome",
            "short",
            WopanProtocol::CLIENT_ID,
        )
        .unwrap_err();
        assert_eq!(error.message, "联通云盘访问令牌无效，请重新登录");
    }
}
