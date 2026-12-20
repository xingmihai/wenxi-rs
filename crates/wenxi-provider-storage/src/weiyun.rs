//! Port of `lib/data/providers/weiyun.dart` and `uploads/weiyun_upload.dart`.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::DateTime;
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::cloud_file_time::{cloud_file_date, format_cloud_file_time};
use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, objects, Json, JsonExt};
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform,
    Credential, DownloadSpec, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{
    UploadFile, UploadPhase, UploadProgressCallback,
};
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use crate::common::*;
use crate::hash::WeiyunHash;
use crate::weiyun_login;

const WEB: &str = "https://www.weiyun.com";

pub struct WeiyunConnector {
    http: JsonHttp,
    sessions: TokenSessions,
}

fn personal_cloud_date(value: &str) -> String {
    let raw = value.trim();
    if !Regex::new(r"^\d+(?:\.\d+)?$").unwrap().is_match(raw) {
        return value.to_string();
    }
    let Some(date) = cloud_file_date(raw) else {
        return value.to_string();
    };
    if raw.len() == 8 {
        return format_cloud_file_time(raw);
    }
    date.format("%Y-%m-%d %H:%M:%S").to_string()
}

impl WeiyunConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self { http, sessions: TokenSessions::new(CloudPlatform::Weiyun) }
    }

    fn cookies(session: &TokenSession) -> HashMap<String, String> {
        cookie_pairs(&session.credential.primary())
    }

    fn ordered_cookies(session: &TokenSession) -> Vec<(String, String)> {
        cookie_pairs_ordered(&session.credential.primary())
    }

    fn headers(session: &TokenSession) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Referer".to_string(), format!("{WEB}/disk"));
        headers.insert("Origin".to_string(), WEB.to_string());
        headers.insert("Cookie".to_string(), session.credential.primary());
        headers
    }

    fn field_json(session: &TokenSession, key: &str) -> Option<Value> {
        let raw = session.field(key);
        if raw.is_empty() {
            None
        } else {
            Some(Value::String(raw))
        }
    }

    async fn absorb(&self, session: &mut TokenSession, response: &HttpResult) -> AppResult<()> {
        self.sessions.checkpoint(session)?;
        let before = session.credential.primary();
        let mut values = Self::ordered_cookies(session);
        let now = self.sessions.now();
        if let Some(headers) = response.headers.get("set-cookie") {
            for raw in headers {
                if raw.contains('\r') || raw.contains('\n') || raw.contains('\u{0}') {
                    continue;
                }
                let mut parts = raw.split(';');
                let Some(first) = parts.next() else { continue };
                let Some(sep) = first.find('=') else { continue };
                let name = first[..sep].trim().to_string();
                let value = first[sep + 1..].trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let mut domain: Option<String> = None;
                let mut max_age: Option<i64> = None;
                let mut expires: Option<i64> = None;
                for attr in parts {
                    let attr = attr.trim();
                    let Some(eq) = attr.find('=') else { continue };
                    let attr_name = attr[..eq].trim().to_lowercase();
                    let attr_value = attr[eq + 1..].trim();
                    match attr_name.as_str() {
                        "domain" => domain = Some(attr_value.to_lowercase().trim_start_matches('.').to_string()),
                        "max-age" => max_age = attr_value.parse::<i64>().ok(),
                        "expires" => expires = DateTime::parse_from_rfc2822(attr_value).ok().map(|d| d.timestamp_millis()),
                        _ => {}
                    }
                }
                let domain = domain.unwrap_or_else(|| "www.weiyun.com".to_string());
                if domain != "weiyun.com" && domain != "www.weiyun.com" {
                    continue;
                }
                let remove = value.is_empty()
                    || max_age.map(|v| v <= 0).unwrap_or(false)
                    || expires.map(|v| v <= now).unwrap_or(false);
                if remove {
                    values.retain(|(key, _)| key != &name);
                } else if let Some(existing) = values.iter_mut().find(|(key, _)| key == &name) {
                    existing.1 = value;
                } else {
                    values.push((name, value));
                }
            }
        }
        let current = values
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        if current != before {
            let mut fields = HashMap::new();
            fields.insert("primary".to_string(), current);
            self.sessions.update(session, fields).await?;
        }
        Ok(())
    }

    async fn touch(&self, session: &mut TokenSession) -> AppResult<bool> {
        let response = self
            .http
            .request(
                "GET",
                &format!("{WEB}/disk"),
                None,
                &Self::headers(session),
                false,
                None,
            )
            .await?;
        self.sessions.checkpoint(session)?;
        self.absorb(session, &response).await?;
        Ok(response.successful() && !Self::cookies(session).get("wyctoken").cloned().unwrap_or_default().is_empty())
    }

    async fn refresh(
        &self,
        session: &mut TokenSession,
        rejected: Option<&str>,
    ) -> AppResult<()> {
        let _guard = self.sessions.gate.lock().await;
        self.sessions.checkpoint(session)?;
        if let Some(rejected) = rejected {
            if session.credential.primary() != rejected {
                return Ok(());
            }
        }
        if !self.touch(session).await? {
            let cookies = Self::cookies(session);
            let info = weiyun_login::token_info_from_cookies(&cookies);
            if info.integer("token_type") != 1
                || cookies.get("refresh_token").map(|v| v.is_empty()).unwrap_or(true)
                || cookies.get("wy_appid").map(|v| v.is_empty()).unwrap_or(true)
            {
                return Err(AppError::login_required("微云登录已失效，请重新网页登录"));
            }
            let url = dart_query(
                "https://api.weixin.qq.com/sns/oauth2/refresh_token",
                &[
                    ("grant_type", "refresh_token".to_string()),
                    ("appid", cookies.get("wy_appid").cloned().unwrap_or_default()),
                    (
                        "refresh_token",
                        cookies.get("refresh_token").cloned().unwrap_or_default(),
                    ),
                ],
            );
            let mut headers = HashMap::new();
            headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
            let response = self
                .http
                .request("GET", &url, None, &headers, false, None)
                .await?;
            self.sessions.checkpoint(session)?;
            let data = response.json()?;
            if !response.successful()
                || data.integer("errcode") != 0
                || data.str("access_token").is_empty()
                || data.str("refresh_token").is_empty()
                || data.str("openid") != cookies.get("openid").cloned().unwrap_or_default()
            {
                return Err(AppError::login_required(
                    "微云微信登录已失效，请重新网页登录",
                ));
            }
            let mut values = Self::ordered_cookies(session);
            for key in ["access_token", "refresh_token", "openid"] {
                let value = data.str(key);
                require(
                    !Regex::new(r"[;\s\x00-\x1f]").unwrap().is_match(&value),
                    "微云返回的登录凭据无效",
                )?;
                if let Some(existing) = values.iter_mut().find(|(k, _)| k == key) {
                    existing.1 = value;
                } else {
                    values.push((key.to_string(), value));
                }
            }
            let mut fields = HashMap::new();
            fields.insert(
                "primary".to_string(),
                values
                    .iter()
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            );
            fields.insert("weiyunTokenInfo".to_string(), String::new());
            fields.insert("weiyunCsrf".to_string(), String::new());
            self.sessions.update(session, fields).await?;
            if !self.touch(session).await? {
                return Err(AppError::login_required("微云登录已失效，请重新网页登录"));
            }
        }
        let mut fields = HashMap::new();
        fields.insert("csrfCheckedAt".to_string(), self.sessions.now().to_string());
        self.sessions.update(session, fields).await?;
        Ok(())
    }

    async fn session(
        &self,
        credential: &Credential,
        candidate: bool,
    ) -> AppResult<TokenSession> {
        let mut session = self.sessions.open(credential, candidate)?;
        let captured = {
            let mut map = Json::new();
            if let Some(info) = Self::field_json(&session, "weiyunTokenInfo") {
                map.insert("tokenInfo".to_string(), info);
            }
            if let Some(header) = Self::field_json(&session, "weiyunRequestHeader") {
                map.insert("requestHeader".to_string(), header);
            }
            map.insert(
                "csrf".to_string(),
                Value::String(session.field("weiyunCsrf")),
            );
            map
        };
        let encoded = weiyun_login::encode(&session.credential.primary(), &captured);
        require(
            weiyun_login::plausible(&encoded),
            "微云登录信息不完整，请重新网页登录",
        )?;
        let last = session
            .field("csrfCheckedAt")
            .parse::<i64>()
            .unwrap_or(0);
        let info = weiyun_login::token_info(captured.get("tokenInfo"));
        let observed = info.contains_key("token_type")
            && info.contains_key("login_key_type")
            && (!weiyun_login::csrf(captured.get("csrf")).is_empty()
                || !Self::cookies(&session)
                    .get("wyctoken")
                    .cloned()
                    .unwrap_or_default()
                    .is_empty());
        if !observed
            && (Self::cookies(&session)
                .get("wyctoken")
                .cloned()
                .unwrap_or_default()
                .is_empty()
                || self.sessions.now() - last >= 300_000)
        {
            self.refresh(&mut session, None).await?;
        }
        Ok(session)
    }

    fn object(value: Option<&Value>) -> Option<Json> {
        match value {
            Some(Value::Object(_)) => value.map(as_json),
            Some(Value::String(text)) => serde_json::from_str::<Value>(text)
                .ok()
                .and_then(|parsed| match parsed {
                    Value::Object(map) => Some(map),
                    _ => None,
                }),
            _ => None,
        }
    }

    fn response(response: &HttpResult, name: &str) -> AppResult<Json> {
        let data = response.json()?;
        let envelope = Self::object(data.get("data")).or_else(|| Self::object(data.get("result")));
        let header = envelope.as_ref().and_then(|value| Self::object(value.get("rsp_header")));
        let body = envelope.as_ref().and_then(|value| Self::object(value.get("rsp_body")));
        let result = body.as_ref().and_then(|value| Self::object(value.get("RspMsg_body")));
        fn status(value: &Json, key: &str) -> i64 {
            if value.contains_key(key) {
                value.str(key).parse::<i64>().unwrap_or(-1)
            } else {
                0
            }
        }
        let outer = status(&data, "ret");
        let inner = header.as_ref().map(|value| status(value, "retcode"));
        if !response.successful()
            || outer != 0
            || header.is_none()
            || inner != Some(0)
            || result.is_none()
        {
            if !response.successful()
                || outer != 0
                || (inner.is_some() && inner != Some(0))
            {
                let code = if outer != 0 {
                    outer
                } else {
                    inner.unwrap_or(response.status as i64)
                };
                return Err(AppError::new(format!(
                    "微云请求失败（{code}），请稍后重试或重新登录"
                )));
            }
            return Err(AppError::new("微云响应缺少有效数据，请刷新重试"));
        }
        let result = result.unwrap();
        let dotted = format!(".weiyun.{name}MsgRsp_body");
        let plain = format!("weiyun.{name}MsgRsp_body");
        Ok(Self::object(result.get(&dotted))
            .or_else(|| Self::object(result.get(&plain)))
            .unwrap_or(result))
    }

    async fn call(
        &self,
        session: &mut TokenSession,
        name: &str,
        cmd: i64,
        body: &Json,
        protocol: &str,
        read: bool,
    ) -> AppResult<Json> {
        for attempt in 0..2 {
            self.sessions.checkpoint(session)?;
            let cookies = Self::cookies(session);
            let observed = match Self::field_json(session, "weiyunTokenInfo") {
                Some(value) => weiyun_login::token_info(Some(&value)),
                None => Json::new(),
            };
            let mut info = if observed.contains_key("token_type")
                && observed.contains_key("login_key_type")
            {
                observed
            } else {
                weiyun_login::token_info_from_cookies(&cookies)
            };
            let token_type = info.integer_or("token_type", -1);
            if token_type == 0 && cookies.contains_key("p_skey") {
                info.insert(
                    "login_key_value".to_string(),
                    json!(cookies.get("p_skey").cloned().unwrap_or_default()),
                );
            } else if token_type == 1 && cookies.contains_key("access_token") {
                let access = cookies.get("access_token").cloned().unwrap_or_default();
                info.insert("access_token".to_string(), json!(access.clone()));
                info.insert("login_key_value".to_string(), json!(access));
            }
            let rejected = session.credential.primary();
            let gtk = if_empty(
                cookies.get("wyctoken").cloned().unwrap_or_default(),
                session.field("weiyunCsrf"),
            );
            let url = dart_query(
                &format!("{WEB}/webapp/json/{protocol}/{name}"),
                &[("g_tk", gtk), ("cmd", cmd.to_string())],
            );
            let header_fields = {
                let raw = Self::field_json(session, "weiyunRequestHeader");
                weiyun_login::request_header(raw.as_ref())
            };
            let mut req_header = Json::new();
            req_header.insert("seq".to_string(), json!(self.sessions.now() / 1000));
            req_header.insert("cmd".to_string(), json!(cmd));
            req_header.insert(
                "wx_openid".to_string(),
                info.get("openid").cloned().unwrap_or_else(|| json!("")),
            );
            req_header.insert(
                "qq_openid".to_string(),
                info.get("qq_openid").cloned().unwrap_or(Value::Null),
            );
            req_header.insert(
                "user_flag".to_string(),
                info.get("token_type").cloned().unwrap_or(Value::Null),
            );
            req_header.insert(
                "env_id".to_string(),
                info.get("env_id").cloned().unwrap_or(Value::Null),
            );
            req_header.insert("type".to_string(), json!(1));
            req_header.insert("appid".to_string(), json!(30013));
            req_header.insert("version".to_string(), json!(3));
            req_header.insert("major_version".to_string(), json!(3));
            req_header.insert("minor_version".to_string(), json!(3));
            req_header.insert("fix_version".to_string(), json!(3));
            for (key, value) in header_fields {
                req_header.insert(key, value);
            }
            let mut msg_body = Json::new();
            let mut ext_head = Json::new();
            ext_head.insert("token_info".to_string(), Value::Object(info));
            ext_head.insert("language_info".to_string(), json!({"language_type": 2052}));
            msg_body.insert("ext_req_head".to_string(), Value::Object(ext_head));
            msg_body.insert(
                format!(".weiyun.{name}MsgReq_body"),
                Value::Object(body.clone()),
            );
            let req_body = json!({"ReqMsg_body": Value::Object(msg_body)});
            let payload = json!({
                "req_header": serde_json::to_string(&Value::Object(req_header)).unwrap_or_default(),
                "req_body": serde_json::to_string(&req_body).unwrap_or_default(),
            });
            let text = serde_json::to_string(&payload).unwrap_or_default();
            let headers = Self::headers(session);
            let response = if read {
                self.http
                    .read_request(
                        "POST",
                        &url,
                        Some(RequestBody::Text(text)),
                        &headers,
                        false,
                        Some("application/json; charset=utf-8"),
                    )
                    .await?
            } else {
                self.http
                    .request(
                        "POST",
                        &url,
                        Some(RequestBody::Text(text)),
                        &headers,
                        false,
                        Some("application/json; charset=utf-8"),
                    )
                    .await?
            };
            self.sessions.checkpoint(session)?;
            if response.status == 401 || response.status == 403 {
                if attempt == 0 {
                    self.refresh(session, Some(&rejected)).await?;
                    continue;
                }
                return Err(AppError::login_required("微云登录已失效，请重新网页登录"));
            }
            self.absorb(session, &response).await?;
            return Self::response(&response, name);
        }
        Err(AppError::login_required("微云登录已失效，请重新网页登录"))
    }

    async fn account_internal(&self, session: &mut TokenSession) -> AppResult<CloudAccount> {
        let body = as_json(&json!({
            "is_get_upload_flow_flag": false,
            "is_get_high_speed_flow_info": false,
            "is_get_weiyun_flag": false,
            "is_get_space_clean_info": false,
            "is_get_user_reward_info": false,
        }));
        let data = self
            .call(
                session,
                "DiskUserInfoGet",
                2201,
                &body,
                "weiyunQdiskClient",
                true,
            )
            .await?;
        require(
            data.integer("uin") > 0 && !data.str("main_dir_key").is_empty(),
            "微云未返回有效账号和根目录",
        )?;
        let mut fields = HashMap::new();
        fields.insert("userId".to_string(), data.str("uin"));
        fields.insert("rootId".to_string(), data.str("main_dir_key"));
        self.sessions.update(session, fields).await?;
        Ok(CloudAccount::new(
            if_empty(data.str("nick_name"), "微云用户"),
            data.integer("used_space"),
            data.integer("total_space"),
        ))
    }

    async fn owner(
        &self,
        session: &BrowseSession,
        credential: Option<&Credential>,
    ) -> AppResult<TokenSession> {
        personal_guard(session, CloudPlatform::Weiyun)?;
        let credential = credential.ok_or_else(|| AppError::login_required("请先登录微云"))?;
        self.session(credential, false).await
    }

    async fn path(&self, session: &mut TokenSession, id: &str) -> AppResult<Vec<Json>> {
        let body = as_json(&json!({"dir_key": id}));
        let data = self
            .call(
                session,
                "LibDirPathGet",
                26150,
                &body,
                "weiyunFileLibClient",
                true,
            )
            .await?;
        let entries = data.list("items");
        require(
            entries.iter().any(|entry| entry.str("dir_key") == id),
            "微云未返回有效目录路径",
        )?;
        Ok(entries)
    }

    async fn directory(&self, session: &mut TokenSession, id: &str) -> AppResult<Json> {
        let entries = self.path(session, id).await?;
        entries
            .into_iter()
            .find(|entry| entry.str("dir_key") == id)
            .ok_or_else(|| AppError::new("微云未返回有效目录路径"))
    }

    async fn file_param(&self, session: &mut TokenSession, file: &CloudFile) -> AppResult<Json> {
        require(
            !file.id.is_empty() && !file.parent_id.is_empty(),
            "微云文件信息不完整，请刷新列表",
        )?;
        let parent = self.directory(session, &file.parent_id).await?;
        let mut param = Json::new();
        param.insert("ppdir_key".to_string(), json!(parent.str("pdir_key")));
        param.insert("pdir_key".to_string(), json!(file.parent_id));
        if file.is_directory {
            param.insert("dir_key".to_string(), json!(file.id));
            param.insert("dir_name".to_string(), json!(file.name));
        } else {
            param.insert("file_id".to_string(), json!(file.id));
            param.insert("filename".to_string(), json!(file.name));
        }
        Ok(param)
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_call(
        &self,
        session: &mut TokenSession,
        name: &str,
        cmd: i64,
        data: &Json,
        source: Option<&UploadFile>,
        start: i64,
        length: i64,
        completed: i64,
        on_progress: &Option<UploadProgressCallback>,
    ) -> AppResult<Json> {
        let mut req_header = Json::new();
        req_header.insert("cmd".to_string(), json!(cmd));
        req_header.insert("appid".to_string(), json!(30013));
        req_header.insert("major_version".to_string(), json!(3));
        req_header.insert("minor_version".to_string(), json!(0));
        req_header.insert("fix_version".to_string(), json!(0));
        req_header.insert("version".to_string(), json!(3));
        req_header.insert("user_flag".to_string(), json!(0));
        let mut msg_body = Json::new();
        msg_body.insert(
            format!("weiyun.{name}MsgReq_body"),
            Value::Object(data.clone()),
        );
        let payload = json!({
            "req_header": Value::Object(req_header),
            "req_body": {"ReqMsg_body": Value::Object(msg_body)},
        });
        let payload_text = serde_json::to_string(&payload).unwrap_or_default();
        for attempt in 0..2 {
            self.sessions.checkpoint(session)?;
            let rejected = session.credential.primary();
            let cookies = Self::cookies(session);
            let gtk = if_empty(
                cookies.get("wyctoken").cloned().unwrap_or_default(),
                session.field("weiyunCsrf"),
            );
            let base_url = if source.is_none() {
                format!("{WEB}/api/v3/ftn_pre_upload")
            } else {
                "https://upload.weiyun.com/ftnup_v2/weiyun".to_string()
            };
            let url = dart_query(&base_url, &[("g_tk", gtk), ("cmd", cmd.to_string())]);
            let headers = Self::headers(session);
            let response = match source {
                None => {
                    self.http
                        .request(
                            "POST",
                            &url,
                            Some(RequestBody::Text(payload_text.clone())),
                            &headers,
                            false,
                            Some("application/json"),
                        )
                        .await?
                }
                Some(source) => {
                    let mut fields = HashMap::new();
                    fields.insert("json".to_string(), payload_text.clone());
                    let size = source.size;
                    let progress_cb = on_progress.clone();
                    let http_progress: wenxi_http::UploadProgress = Arc::new(move |sent, total| {
                        let offset = if total > 0 { length * sent / total } else { 0 };
                        report_progress(
                            &progress_cb,
                            UploadPhase::Uploading,
                            completed + offset,
                            size,
                        );
                    });
                    let upload = make_http_upload(
                        source,
                        start,
                        start + length,
                        Some(fields),
                        "upload",
                        Some("blob"),
                        Some(http_progress),
                    )?;
                    self.http
                        .request(
                            "POST",
                            &url,
                            Some(RequestBody::Upload(upload)),
                            &headers,
                            false,
                            None,
                        )
                        .await?
                }
            };
            self.sessions.checkpoint(session)?;
            if response.status == 401 || response.status == 403 {
                if attempt == 0 {
                    self.refresh(session, Some(&rejected)).await?;
                    continue;
                }
                return Err(AppError::login_required("微云登录已失效，请重新网页登录"));
            }
            self.absorb(session, &response).await?;
            let raw = response.json()?;
            let result = if raw.contains_key("rsp_header") {
                let wrapped_body = serde_json::to_string(&json!({
                    "ret": 0,
                    "data": Value::Object(raw),
                }))
                .unwrap_or_default();
                let wrapped = HttpResult::new(response.status, wrapped_body);
                Self::response(&wrapped, name)?
            } else {
                Self::response(&response, name)?
            };
            if source.is_none()
                && result
                    .get("weiyunPreUploadMsgRsp_body")
                    .map(|value| value.is_object())
                    .unwrap_or(false)
            {
                return Ok(result.obj("weiyunPreUploadMsgRsp_body"));
            }
            return Ok(result);
        }
        Err(AppError::login_required("微云登录已失效，请重新网页登录"))
    }

    async fn upload_internal(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        let mut token_session = self.owner(session, Some(credential)).await?;
        let directory = self.directory(&mut token_session, parent).await?;
        let hashes = WeiyunHash::plan(source, &on_progress).await?;
        let mut pre_body = Json::new();
        pre_body.insert(
            "common_upload_req".to_string(),
            json!({
                "ppdir_key": directory.str("pdir_key"),
                "pdir_key": parent,
                "file_size": source.size,
                "filename": source.name,
                "file_exist_option": 2,
                "use_mutil_channel": true,
            }),
        );
        pre_body.insert("upload_scr".to_string(), json!(0));
        pre_body.insert("channel_count".to_string(), json!(1));
        for (key, value) in hashes {
            pre_body.insert(key, value);
        }
        let pre = self
            .upload_call(
                &mut token_session,
                "PreUpload",
                247120,
                &pre_body,
                None,
                0,
                0,
                0,
                &on_progress,
            )
            .await?;
        let id = pre.obj("common_upload_rsp").str("file_id");
        if !pre.boolean("file_exist") {
            let upload_key = pre.str("upload_key");
            let mut ex = pre.str("ex");
            let mut completed = pre.integer("uploaded_data_len");
            require(!upload_key.is_empty(), "微云未签发上传授权")?;
            let channels = pre.list("channel_list");
            require(
                !channels.is_empty() || pre.integer("upload_state") == 2,
                "微云未返回上传通道",
            )?;
            let mut ranges: Vec<(i64, i64)> = Vec::new();
            let mut finished = pre.integer("upload_state") == 2;
            for initial in channels {
                let mut channel = initial;
                for _ in 0..100000 {
                    let start = channel.integer_or("offset", -1);
                    let part_size = channel.integer_or("len", -1);
                    require(
                        start >= 0 && start < source.size && part_size > 0,
                        "微云上传分段范围无效或重复",
                    )?;
                    let length = part_size.clamp(1, source.size - start);
                    require(
                        !ranges
                            .iter()
                            .any(|(s, e)| start < *e && start + length > *s),
                        "微云上传分段范围无效或重复",
                    )?;
                    let mut piece_channel = channel.clone();
                    piece_channel.insert("len".to_string(), json!(length));
                    let mut piece_body = Json::new();
                    piece_body.insert("upload_key".to_string(), json!(upload_key));
                    piece_body.insert("ex".to_string(), json!(ex));
                    piece_body.insert(
                        "channel".to_string(),
                        Value::Object(piece_channel),
                    );
                    let result = self
                        .upload_call(
                            &mut token_session,
                            "UploadPiece",
                            247121,
                            &piece_body,
                            Some(source),
                            start,
                            length,
                            completed,
                            &on_progress,
                        )
                        .await?;
                    completed += length;
                    ranges.push((start, start + length));
                    ex = if_empty(result.str("ex"), ex);
                    let state = result.integer("upload_state");
                    require(
                        matches!(state, 1 | 2 | 3),
                        "微云返回的上传状态无效",
                    )?;
                    if state == 2 {
                        finished = true;
                        break;
                    }
                    if state == 3 {
                        break;
                    }
                    channel = result.obj("channel");
                    if channel.integer("len") == 0 {
                        channel.insert("len".to_string(), json!(length));
                    }
                }
                if finished {
                    break;
                }
            }
            require(
                finished,
                "微云尚未确认全部分段上传完成，请刷新列表确认",
            )?;
        }
        report_progress(&on_progress, UploadPhase::Finishing, source.size, source.size);
        confirm_upload(
            &self.http,
            || self.list(session, parent, Some(credential)),
            &id,
            &source.name,
            source.size,
            true,
        )
        .await
    }
}

#[async_trait]
impl CloudConnector for WeiyunConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Weiyun
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let mut session = self.session(credential, false).await?;
        self.account_internal(&mut session).await
    }

    async fn open_share(
        &self,
        _link: &wenxi_core::ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        Err(AppError::new(CloudPlatform::Weiyun.share_unavailable_message()))
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        let mut session = self.sessions.open(credential, false)?;
        if session.field("rootId").is_empty() {
            let mut active = self.session(credential, false).await?;
            self.account_internal(&mut active).await?;
            session = active;
        }
        self.sessions.checkpoint(&session)?;
        Ok(BrowseSession::new(
            CloudPlatform::Weiyun,
            BrowseMode::Personal,
            "我的微云",
            session.field("rootId"),
        ))
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        let mut token_session = self.owner(session, credential).await?;
        let mut result: Vec<CloudFile> = Vec::new();
        let mut ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for _ in 0..1000 {
            let body = as_json(&json!({
                "dir_key": parent_id,
                "start": result.len(),
                "count": 500,
                "sort_field": 1,
                "reverse_order": false,
                "get_type": 0,
                "get_abstract_url": false,
                "get_dir_detail_info": false,
            }));
            let data = self
                .call(
                    &mut token_session,
                    "DiskDirList",
                    2208,
                    &body,
                    "weiyunQdisk",
                    true,
                )
                .await?;
            require(
                data.get("dir_list").map(|v| v.is_array()).unwrap_or(false)
                    || data.get("file_list").map(|v| v.is_array()).unwrap_or(false)
                    || data.boolean("finish_flag"),
                "微云文件列表格式无效",
            )?;
            let mut added = 0;
            for folder in [true, false] {
                let key = if folder { "dir_list" } else { "file_list" };
                let raw = data.get(key);
                require(
                    raw.map(|value| value.is_array() || value.is_null()).unwrap_or(true),
                    "微云文件列表格式无效",
                )?;
                let entries = raw.map(objects).unwrap_or_default();
                require(
                    raw.map(|value| !value.is_array() || entries.len() == value.as_array().unwrap().len())
                        .unwrap_or(true),
                    "微云文件列表包含无效项目",
                )?;
                for entry in entries.iter() {
                    let id = entry.str(if folder { "dir_key" } else { "file_id" });
                    let name = entry.str(if folder { "dir_name" } else { "filename" });
                    require(
                        !id.is_empty() && !name.is_empty(),
                        "微云文件信息不完整",
                    )?;
                    if !ids.insert(id.clone()) {
                        continue;
                    }
                    added += 1;
                    let hash = cloud_checksum("sha1", &entry.str("file_sha"));
                    let mut file = new_cloud_file(id, name)
                        .directory(folder)
                        .parent(parent_id.to_string())
                        .size(if folder { 0 } else { entry.integer("file_size") })
                        .modified(personal_cloud_date(&entry.str(if folder {
                            "dir_mtime"
                        } else {
                            "file_mtime"
                        })))
                        .token(
                            serde_json::to_string(&json!({"ppdir_key": data.str("pdir_key")}))
                                .unwrap_or_default(),
                        )
                        .thumbnail(entry.obj("ext_info").str("thumb_url"));
                    file.is_directory = folder;
                    if let (Some(kind), Some(value)) = (hash.0, hash.1) {
                        file.hash_type = Some(kind);
                        file.hash_value = Some(value);
                    }
                    result.push(file);
                }
            }
            if data.boolean("finish_flag") {
                let mut visible_total = 0i64;
                for kind in ["dir", "file"] {
                    let total = data.integer(&format!("total_{kind}_count"));
                    let hidden = data.integer(&format!("hide_{kind}_count"));
                    require(
                        total >= 0 && hidden >= 0 && hidden <= total,
                        "微云文件列表计数无效，请刷新重试",
                    )?;
                    visible_total += total - hidden;
                }
                require(
                    result.len() as i64 >= visible_total,
                    "微云文件列表不完整，请刷新重试",
                )?;
                return Ok(result);
            }
            require(added > 0, "微云文件分页重复或不完整，请刷新重试")?;
        }
        Err(AppError::new("微云目录项目过多，请分目录打开"))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(
            !file.is_directory && !file.parent_id.is_empty(),
            "微云文件信息不完整，请刷新列表",
        )?;
        let mut token_session = self.owner(session, credential).await?;
        let body = as_json(&json!({
            "file_list": [{"pdir_key": file.parent_id, "file_id": file.id}],
            "download_type": 0,
        }));
        let data = self
            .call(
                &mut token_session,
                "DiskFileBatchDownload",
                2402,
                &body,
                "weiyunQdiskClient",
                true,
            )
            .await?;
        let files = data.list("file_list");
        require(
            files.len() == 1 && files[0].integer("retcode") == 0,
            "微云未返回有效下载信息，请检查文件权限",
        )?;
        let file_info = &files[0];
        let name = file_info.str("cookie_name");
        let value = file_info.str("cookie_value");
        let valid = (name.is_empty() && value.is_empty())
            || (Regex::new(r"^[A-Za-z0-9_.-]+$").unwrap().is_match(&name)
                && !value.is_empty()
                && !Regex::new(r"[;\r\n\x00]").unwrap().is_match(&value));
        require(valid, "微云下载授权信息无效")?;
        let url = checked_cloud_url(&file_info.str("download_url"), "微云下载地址无效")?;
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Referer".to_string(), format!("{WEB}/"));
        if !name.is_empty() {
            headers.insert("Cookie".to_string(), format!("{name}={value}"));
        }
        Ok(DownloadSpec {
            url,
            file_name: file.name.clone(),
            expected_size: file.size,
            checksum_type: file.hash_type.clone(),
            checksum_value: file.hash_value.clone(),
            headers,
            profile: Some("weiyun".to_string()),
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
        cloud_file_name(name)?;
        let mut token_session = self.owner(session, Some(credential)).await?;
        let directory = self.directory(&mut token_session, parent).await?;
        let body = as_json(&json!({
            "ppdir_key": directory.str("pdir_key"),
            "pdir_key": parent,
            "dir_name": name,
            "file_exist_option": 2,
            "create_type": 1,
        }));
        let data = self
            .call(
                &mut token_session,
                "DiskDirCreate",
                2614,
                &body,
                "weiyunQdiskClient",
                false,
            )
            .await?;
        require(!data.str("dir_key").is_empty(), "微云未返回新文件夹信息，请刷新确认")?;
        Ok(new_cloud_file(data.str("dir_key"), if_empty(data.str("dir_name"), name))
            .directory(true)
            .parent(parent.to_string()))
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        cloud_file_name(name)?;
        require(file.id != session.root_id, "不能重命名网盘根目录")?;
        let mut token_session = self.owner(session, Some(credential)).await?;
        let param = self.file_param(&mut token_session, file).await?;
        let mut body = Json::new();
        body.insert("ppdir_key".to_string(), json!(param.str("ppdir_key")));
        body.insert("pdir_key".to_string(), json!(file.parent_id));
        if file.is_directory {
            body.insert("dir_key".to_string(), json!(file.id));
            body.insert("src_dir_name".to_string(), json!(file.name));
            body.insert("dst_dir_name".to_string(), json!(name));
        } else {
            body.insert("file_id".to_string(), json!(file.id));
            body.insert("src_filename".to_string(), json!(file.name));
            body.insert("filename".to_string(), json!(name));
        }
        self.call(
            &mut token_session,
            if file.is_directory {
                "DiskDirAttrModify"
            } else {
                "DiskFileRename"
            },
            if file.is_directory { 2615 } else { 2605 },
            &body,
            "weiyunQdiskClient",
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
        let mut token_session = self.owner(session, Some(credential)).await?;
        if files.is_empty() {
            return Ok(());
        }
        let path = self.path(&mut token_session, target).await?;
        let destination = path
            .iter()
            .find(|entry| entry.str("dir_key") == target)
            .cloned()
            .ok_or_else(|| AppError::new("微云未返回有效目录路径"))?;
        require(
            !files.iter().any(|file| {
                file.id == session.root_id
                    || (file.is_directory
                        && path.iter().any(|entry| entry.str("dir_key") == file.id))
            }),
            "不能移动根目录或移动到文件夹自身及子目录",
        )?;
        for file in files {
            let param = self.file_param(&mut token_session, file).await?;
            let mut body = Json::new();
            body.insert("src_ppdir_key".to_string(), json!(param.str("ppdir_key")));
            body.insert("src_pdir_key".to_string(), json!(file.parent_id));
            if file.is_directory {
                body.insert("dir_list".to_string(), json!([Value::Object(param)]));
            } else {
                body.insert("file_list".to_string(), json!([Value::Object(param)]));
            }
            body.insert(
                "dst_ppdir_key".to_string(),
                json!(destination.str("pdir_key")),
            );
            body.insert("dst_pdir_key".to_string(), json!(target));
            self.call(
                &mut token_session,
                "DiskDirFileBatchMove",
                2618,
                &body,
                "weiyunQdiskClient",
                false,
            )
            .await?;
        }
        Ok(())
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        let mut token_session = self.owner(session, Some(credential)).await?;
        if files.is_empty() {
            return Ok(());
        }
        require(
            files.iter().all(|file| file.id != session.root_id),
            "不能删除网盘根目录",
        )?;
        let mut dirs: Vec<Value> = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        for file in files {
            let param = self.file_param(&mut token_session, file).await?;
            if file.is_directory {
                dirs.push(Value::Object(param));
            } else {
                values.push(Value::Object(param));
            }
        }
        let mut body = Json::new();
        if !dirs.is_empty() {
            body.insert("dir_list".to_string(), Value::Array(dirs));
        }
        if !values.is_empty() {
            body.insert("file_list".to_string(), Value::Array(values));
        }
        self.call(
            &mut token_session,
            "DiskDirFileBatchDeleteEx",
            2509,
            &body,
            "weiyunQdiskClient",
            false,
        )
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
        Err(AppError::new("腾讯微云暂不支持创建分享"))
    }

    async fn save_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _target: &str,
        _credential: &Credential,
    ) -> AppResult<()> {
        Err(AppError::new("腾讯微云暂不支持转存分享"))
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        self.upload_internal(session, parent, source, credential, on_progress)
            .await
    }
}
