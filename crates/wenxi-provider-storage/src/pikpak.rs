//! Port of `lib/data/providers/pikpak.dart`.
//!
//! Protocol reference: NihilDigit/pikpak-kotlin (MIT), used by NihilDigit/piko.
//! Token refresh and captcha retries are preserved; temporary-folder cleanup
//! callbacks from Dart are returned in `DownloadSpec.cleanup` instead.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::links::LinkParser;
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform,
    Credential, DownloadCleanup, DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgressCallback};
use wenxi_http::{HttpResult, JsonHttp};

use crate::common::*;
use crate::hash::{md5_hex, sha1};

const API: &str = "https://api-drive.mypikpak.com";
const USER_API: &str = "https://user.mypikpak.com";
const CLIENT_ID: &str = "YNxT9w7GMdWvEOKa";
const SECRET: &str = "dbw2OtmVEeuUvIptb1Coyg";
const USER_AGENT: &str = "ANDROID-com.pikcloud.pikpak/1.21.0";
const SALTS: [&str; 9] = [
    "",
    "E32cSkYXC2bciKJGxRsE8ZgwmH/YwkvpD6/O9guSOa2irCwciH4xPHaH",
    "QtqgfMgHP2TFl",
    "zOKgHT56L7nIzFzDpUGhpWFrgP53m3G6ML",
    "S",
    "THxpsktzfFXizUv7DK1y/N7NZ1WhayViluBEvAJJ8bA1Wr6",
    "y9PXH3xGUhG/zQI8CaapRw2LhldCaFM9CRlKpZXJvj+pifu",
    "+RaaG7T8FRTI4cP019N5y9ofLyHE9ySFUr",
    "6Pf1l8UTeuzYldGtb/d",
];
const WEB_CLIENT_ID: &str = "YUMx5nI8ZU8Ap8pm";
const WEB_VERSION: &str = "2.0.0";
const WEB_TIMESTAMP: &str = "1792067577543";
const WEB_SALTS: [&str; 15] = [
    "C9qPpZLN8ucRTaTiUMWYS9cQvWOE",
    "+r6CQVxjzJV6LCV",
    "F",
    "pFJRC",
    "9WXYIDGrwTCz2OiVlgZa90qpECPD6olt",
    "/750aCr4lm/Sly/c",
    "RB+DT/gZCrbV",
    "",
    "CyLsf7hdkIRxRm215hl",
    "7xHvLi2tOYP0Y92b",
    "ZGTXXxu8E/MIWaEDB+Sm/",
    "1UI3",
    "E7fP5Pfijd+7K+t6Tg/NhuLq0eEUVChpJSkrKxpO",
    "ihtqpG6FMt65+Xk+tWUH2",
    "NhXXU9rg4XXdzo7u5o",
];

pub struct PikPakConnector {
    http: JsonHttp,
    sessions: TokenSessions,
}

impl PikPakConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self { http, sessions: TokenSessions::new(CloudPlatform::Pikpak) }
    }

    fn id(value: &str) -> AppResult<String> {
        require(
            Regex::new(r"^[A-Za-z0-9_-]+$").unwrap().is_match(value),
            "PikPak 文件标识无效，请刷新列表",
        )?;
        Ok(value.to_string())
    }

    fn client(session: &TokenSession) -> String {
        if session.field("clientId") == WEB_CLIENT_ID {
            WEB_CLIENT_ID.to_string()
        } else {
            CLIENT_ID.to_string()
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn raw(
        &self,
        method: &str,
        url: &str,
        device: &str,
        body: Option<&Json>,
        access: &str,
        captcha: &str,
        client: &str,
    ) -> AppResult<HttpResult> {
        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert(
            "User-Agent".to_string(),
            if client == WEB_CLIENT_ID {
                DESKTOP_UA.to_string()
            } else {
                USER_AGENT.to_string()
            },
        );
        headers.insert("X-Device-Id".to_string(), device.to_string());
        headers.insert("X-Client-Id".to_string(), client.to_string());
        if client == WEB_CLIENT_ID {
            headers.insert("Origin".to_string(), "https://mypikpak.com".to_string());
            headers.insert("Referer".to_string(), "https://mypikpak.com/".to_string());
            headers.insert("X-Sdk-Version".to_string(), "8.1.4".to_string());
            headers.insert("X-Protocol-Version".to_string(), "301".to_string());
        }
        if !access.is_empty() {
            headers.insert("Authorization".to_string(), format!("Bearer {access}"));
        }
        if !captcha.is_empty() {
            headers.insert("X-Captcha-Token".to_string(), captcha.to_string());
        }
        self.http
            .request(
                method,
                url,
                body.map(|value| {
                    wenxi_http::RequestBody::Text(serde_json::to_string(value).unwrap_or_default())
                }),
                &headers,
                false,
                if body.is_some() {
                    Some("application/json")
                } else {
                    None
                },
            )
            .await
    }

    fn checked(response: &HttpResult) -> AppResult<Json> {
        if response.status == 401 {
            return Err(AppError::login_required("PikPak 登录已过期，请重新登录"));
        }
        let data = if response.body.trim().is_empty() && response.successful() {
            Json::new()
        } else {
            response.json()?
        };
        let error = data.str("error");
        if data.integer("error_code") == 4126
            || matches!(
                error.as_str(),
                "unauthenticated" | "invalid_grant" | "invalid_refresh_token"
            )
        {
            return Err(AppError::login_required("PikPak 登录已过期，请重新登录"));
        }
        if !response.successful() || data.integer("error_code") != 0 || !error.is_empty() {
            let message = match error.as_str() {
                "file_restore_own" => "这是当前账号自己的分享，请在个人网盘中下载".to_string(),
                "captcha_required" | "captcha_invalid" | "captcha_token_invalid" => {
                    "PikPak 需要安全验证，请切换网页登录后重试".to_string()
                }
                "invalid_account_or_password" | "invalid_password" => {
                    "PikPak 账号或密码不正确".to_string()
                }
                "space_not_enough" | "storage_space_not_enough" => {
                    "PikPak 空间不足，请清理空间后重试".to_string()
                }
                _ => format!(
                    "PikPak 请求失败（{}），请稍后重试",
                    if Regex::new(r"^[a-zA-Z0-9_]{1,80}$").unwrap().is_match(&error) {
                        error.clone()
                    } else {
                        response.status.to_string()
                    }
                ),
            };
            return Err(AppError::new(message));
        }
        Ok(data)
    }

    #[allow(clippy::too_many_arguments)]
    async fn captcha(
        &self,
        device: &str,
        action: &str,
        username: &str,
        user: &str,
        previous: &str,
        client: &str,
    ) -> AppResult<String> {
        let web = client == WEB_CLIENT_ID;
        let timestamp = if web {
            WEB_TIMESTAMP.to_string()
        } else {
            self.sessions.now().to_string()
        };
        let version = if web { WEB_VERSION } else { "1.21.0" };
        let package = if web { "mypikpak.com" } else { "com.pikcloud.pikpak" };
        let mut sign = format!("{client}{version}{package}{device}{timestamp}");
        let salts: &[&str] = if web { &WEB_SALTS } else { &SALTS };
        for salt in salts {
            sign = md5_hex(format!("{sign}{salt}").as_bytes());
        }
        let mut body = Json::new();
        body.insert("client_id".to_string(), json!(client));
        body.insert("device_id".to_string(), json!(device));
        body.insert("action".to_string(), json!(action));
        if username.is_empty() {
            body.insert("captcha_token".to_string(), json!(previous));
        }
        if !username.is_empty() {
            body.insert("meta".to_string(), json!({"username": username}));
        } else {
            body.insert(
                "meta".to_string(),
                json!({
                    "captcha_sign": format!("1.{sign}"),
                    "user_id": user,
                    "package_name": package,
                    "client_version": version,
                    "timestamp": timestamp,
                }),
            );
            body.insert(
                "redirect_uri".to_string(),
                json!(if web {
                    "https://mypikpak.com/loading"
                } else {
                    "https://api.mypikpak.com/v1/auth/callback"
                }),
            );
        }
        let response = self
            .raw(
                "POST",
                &format!("{USER_API}/v1/shield/captcha/init"),
                device,
                Some(&body),
                "",
                "",
                client,
            )
            .await?;
        let result = Self::checked(&response)?;
        require(
            result.str("url").is_empty(),
            "PikPak 需要安全验证，请切换网页登录完成验证",
        )?;
        let token = result.str("captcha_token");
        require(
            valid_token(&token),
            "PikPak 未返回验证凭据，请使用网页登录",
        )?;
        Ok(token)
    }

    async fn renew_credential(&self, credential: Credential) -> AppResult<HashMap<String, String>> {
        let client = if credential.field("clientId") == WEB_CLIENT_ID {
            WEB_CLIENT_ID
        } else {
            CLIENT_ID
        };
        let mut body = Json::new();
        body.insert("client_id".to_string(), json!(client));
        if client == CLIENT_ID {
            body.insert("client_secret".to_string(), json!(SECRET));
        }
        body.insert("grant_type".to_string(), json!("refresh_token"));
        body.insert(
            "refresh_token".to_string(),
            json!(credential.field("refreshToken")),
        );
        let response = self
            .raw(
                "POST",
                &format!("{USER_API}/v1/auth/token"),
                &credential.field("deviceId"),
                Some(&body),
                "",
                "",
                client,
            )
            .await?;
        let data = Self::checked(&response)?;
        let temp = TokenSession {
            credential,
            managed: false,
            source_updated_at: 0,
        };
        self.sessions.refreshed_fields(&temp, &data)
    }

    async fn session(
        &self,
        credential: &Credential,
        candidate: bool,
    ) -> AppResult<TokenSession> {
        let mut session = self.sessions.open(credential, candidate)?;
        if session.field("deviceId").is_empty() {
            let _guard = self.sessions.gate.lock().await;
            self.sessions.checkpoint(&session)?;
            if session.field("deviceId").is_empty() {
                let mut fields = HashMap::new();
                fields.insert(
                    "deviceId".to_string(),
                    uuid::Uuid::new_v4().to_string().replace('-', ""),
                );
                self.sessions.update(&mut session, fields).await?;
            }
        }
        self.sessions
            .fresh(&mut session, |cred| self.renew_credential(cred), false, None)
            .await?;
        Ok(session)
    }

    async fn call(
        &self,
        session: &mut TokenSession,
        method: &str,
        path: &str,
        body: Option<&Json>,
        params: &[(&str, String)],
        user: bool,
    ) -> AppResult<Json> {
        self.sessions
            .fresh(session, |cred| self.renew_credential(cred), false, None)
            .await?;
        let base = if user { USER_API } else { API };
        let url = dart_query(&format!("{base}{path}"), params);
        let mut refreshed = false;
        let mut recaptcha = false;
        loop {
            self.sessions.checkpoint(session)?;
            let access = session.access();
            let captcha = session.field("captchaToken");
            let client = Self::client(session);
            let response = self
                .raw(
                    method,
                    &url,
                    &session.field("deviceId"),
                    body,
                    &access,
                    &captcha,
                    &client,
                )
                .await?;
            self.sessions.checkpoint(session)?;
            if response.status == 401 && !refreshed {
                refreshed = true;
                self.sessions
                    .fresh(
                        session,
                        |cred| self.renew_credential(cred),
                        true,
                        Some(&access),
                    )
                    .await?;
                continue;
            }
            let data = if response.body.trim().is_empty() && response.successful() {
                Json::new()
            } else {
                response.json()?
            };
            if !recaptcha
                && matches!(
                    data.str("error").as_str(),
                    "captcha_required" | "captcha_invalid" | "captcha_token_invalid"
                )
            {
                recaptcha = true;
                {
                    let _guard = self.sessions.gate.lock().await;
                    self.sessions.checkpoint(session)?;
                    if session.field("captchaToken") != captcha {
                        continue;
                    }
                    let action_path = if path.starts_with("/drive/v1/files/") {
                        "/drive/v1/files"
                    } else {
                        path
                    };
                    let action = if user {
                        format!("{method}:{USER_API}{path}")
                    } else {
                        format!("{method}:{action_path}")
                    };
                    let token = self
                        .captcha(
                            &session.field("deviceId"),
                            &action,
                            "",
                            &session.field("userId"),
                            &captcha,
                            &client,
                        )
                        .await?;
                    let mut fields = HashMap::new();
                    fields.insert("captchaToken".to_string(), token);
                    self.sessions.update(session, fields).await?;
                }
                continue;
            }
            return Self::checked(&response);
        }
    }

    async fn account_internal(&self, session: &mut TokenSession) -> AppResult<CloudAccount> {
        let user = self
            .call(session, "GET", "/v1/user/me", None, &[], true)
            .await?;
        require(!user.str("sub").is_empty(), "PikPak 未返回账号标识")?;
        let mut fields = HashMap::new();
        fields.insert("userId".to_string(), user.str("sub"));
        fields.insert(
            "nickname".to_string(),
            if_empty(user.str("name"), "PikPak 用户"),
        );
        self.sessions.update(session, fields).await?;
        let quota = self
            .call(session, "GET", "/drive/v1/about", None, &[], false)
            .await?
            .obj("quota");
        Ok(CloudAccount::new(
            session.field("nickname"),
            quota.integer("usage"),
            quota.integer("limit"),
        ))
    }

    fn file(data: &Json, parent: Option<&str>, token: &str) -> AppResult<CloudFile> {
        let name = data.str("name");
        require(!name.is_empty(), "PikPak 文件名称缺失，请刷新列表")?;
        let parent_id = parent
            .map(str::to_string)
            .unwrap_or_else(|| data.str("parent_id"));
        let mut file = new_cloud_file(Self::id(&data.str("id"))?, name)
            .size(data.integer("size"))
            .directory(data.str("kind") == "drive#folder")
            .parent(parent_id)
            .modified(if_empty(data.str("modified_time"), data.str("created_time")))
            .token(token.to_string())
            .thumbnail(data.str("thumbnail_link"));
        file.is_directory = data.str("kind") == "drive#folder";
        Ok(file)
    }

    fn share_status(data: &Json) -> AppResult<()> {
        let status = data.str("share_status");
        if status.is_empty() || status == "OK" {
            return Ok(());
        }
        let message = match status.as_str() {
            "PASS_CODE_EMPTY" => "PikPak 分享需要提取码，请填写后重试".to_string(),
            "PASS_CODE_ERROR" => "PikPak 分享提取码错误，请重新填写".to_string(),
            "DELETED" | "EXPIRED" | "NOT_FOUND" => "PikPak 分享已失效或被取消".to_string(),
            _ => format!("PikPak 分享暂不可访问（{status}）"),
        };
        Err(AppError::new(message))
    }

    async fn share_read(
        &self,
        session: &BrowseSession,
        parent: &str,
        page: &str,
        opening: bool,
    ) -> AppResult<Json> {
        let mut params: Vec<(&str, String)> = vec![
            ("share_id", session.meta("shareId")),
            ("limit", "100".to_string()),
            ("thumbnail_size", "SIZE_SMALL".to_string()),
        ];
        if opening && !session.meta("code").is_empty() {
            params.push(("pass_code", session.meta("code")));
        }
        if !opening {
            params.push(("pass_code_token", session.meta("passCodeToken")));
        }
        if !parent.is_empty() {
            params.push(("parent_id", parent.to_string()));
        }
        if !page.is_empty() {
            params.push(("page_token", page.to_string()));
        }
        let url = dart_query(
            &format!(
                "{API}/drive/v1/share{}",
                if opening { "" } else { "/detail" }
            ),
            &params,
        );
        let response = self
            .raw("GET", &url, &session.meta("deviceId"), None, "", "", CLIENT_ID)
            .await?;
        let data = Self::checked(&response)?;
        Self::share_status(&data)?;
        require(
            data.get("files").map(|value| value.is_array()).unwrap_or(false),
            "PikPak 分享列表格式异常",
        )?;
        Ok(data)
    }

    async fn personal_list(
        &self,
        session: &mut TokenSession,
        parent: &str,
    ) -> AppResult<Vec<CloudFile>> {
        let mut result: Vec<CloudFile> = Vec::new();
        let mut pages: HashSet<String> = HashSet::new();
        let mut page = String::new();
        loop {
            require(pages.insert(page.clone()), "PikPak 分页重复，请稍后刷新")?;
            let filters = serde_json::to_string(&json!({"trashed": {"eq": false}})).unwrap_or_default();
            let data = self
                .call(
                    session,
                    "GET",
                    "/drive/v1/files",
                    None,
                    &[
                        ("parent_id", parent.to_string()),
                        ("limit", "500".to_string()),
                        ("page_token", page.clone()),
                        ("thumbnail_size", "SIZE_SMALL".to_string()),
                        ("with_audit", "false".to_string()),
                        ("filters", filters),
                    ],
                    false,
                )
                .await?;
            require(
                data.get("files").map(|value| value.is_array()).unwrap_or(false),
                "PikPak 文件列表格式异常",
            )?;
            for row in data.list("files") {
                result.push(Self::file(&row, None, "")?);
            }
            page = data.str("next_page_token");
            if page.is_empty() {
                break;
            }
        }
        Ok(result)
    }

    async fn folder(
        &self,
        session: &mut TokenSession,
        parent: &str,
        name: &str,
    ) -> AppResult<CloudFile> {
        cloud_file_name(name)?;
        let body = as_json(&json!({
            "kind": "drive#folder",
            "name": name,
            "parent_id": parent,
        }));
        let data = self
            .call(session, "POST", "/drive/v1/files", Some(&body), &[], false)
            .await?;
        Self::file(&data.obj("file"), None, "")
    }

    async fn batch(
        &self,
        session: &mut TokenSession,
        files: &[CloudFile],
        op: &str,
        target: Option<&str>,
    ) -> AppResult<()> {
        let mut offset = 0usize;
        while offset < files.len() {
            let mut ids: Vec<String> = Vec::new();
            for file in files.iter().skip(offset).take(100) {
                ids.push(Self::id(&file.id)?);
            }
            let mut body = Json::new();
            body.insert("ids".to_string(), json!(ids));
            if let Some(target) = target {
                body.insert("to".to_string(), json!({"parent_id": target}));
            }
            self.call(
                session,
                "POST",
                &format!("/drive/v1/files:{op}"),
                Some(&body),
                &[],
                false,
            )
            .await?;
            offset += 100;
        }
        Ok(())
    }

    async fn restore(
        &self,
        session: &mut TokenSession,
        browse: &BrowseSession,
        files: &[CloudFile],
        target: &str,
    ) -> AppResult<()> {
        require(
            browse.mode == BrowseMode::Share && browse.platform == CloudPlatform::Pikpak,
            "请先打开 PikPak 分享",
        )?;
        let mut groups: Vec<(String, Vec<CloudFile>)> = Vec::new();
        for file in files {
            let key = if file.token.is_empty() {
                "[]".to_string()
            } else {
                file.token.clone()
            };
            if let Some(group) = groups.iter_mut().find(|(k, _)| *k == key) {
                group.1.push(file.clone());
            } else {
                groups.push((key, vec![file.clone()]));
            }
        }
        for (key, group_files) in groups {
            let parsed: Value = serde_json::from_str(&key).unwrap_or_else(|_| json!([]));
            let mut ancestors: Vec<String> = Vec::new();
            if let Some(items) = parsed.as_array() {
                for item in items {
                    let text = match item {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    ancestors.push(Self::id(&text)?);
                }
            }
            let mut offset = 0usize;
            while offset < group_files.len() {
                let mut ids: Vec<String> = Vec::new();
                for file in group_files.iter().skip(offset).take(100) {
                    let last = file.id.split('/').last().unwrap_or("");
                    ids.push(Self::id(last)?);
                }
                let body = as_json(&json!({
                    "share_id": browse.meta("shareId"),
                    "pass_code_token": browse.meta("passCodeToken"),
                    "file_ids": ids,
                    "ancestor_ids": ancestors,
                    "parent_id": target,
                    "specify_parent_id": true,
                }));
                let data = self
                    .call(
                        session,
                        "POST",
                        "/drive/v1/share/restore",
                        Some(&body),
                        &[],
                        false,
                    )
                    .await?;
                Self::share_status(&data)?;
                let task = data.str("restore_task_id");
                require(!task.is_empty(), "PikPak 未返回转存任务，请刷新目标目录确认")?;
                let mut complete = false;
                for _ in 0..60 {
                    let status = self
                        .call(
                            session,
                            "GET",
                            &format!("/drive/v1/tasks/{}", Self::id(&task)?),
                            None,
                            &[],
                            false,
                        )
                        .await?;
                    let phase = status.str("phase");
                    if phase == "PHASE_TYPE_COMPLETE" {
                        complete = true;
                        break;
                    }
                    require(
                        phase != "PHASE_TYPE_ERROR" && phase != "PHASE_TYPE_CANCELED",
                        "PikPak 转存失败，请检查容量或分享状态",
                    )?;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                require(complete, "PikPak 转存仍在处理中，请稍后查看网盘")?;
                offset += 100;
            }
        }
        Ok(())
    }

    async fn upload_cleanup(
        &self,
        session: &mut TokenSession,
        file: &CloudFile,
        source: &UploadFile,
        parent: &str,
    ) {
        let _ = async {
            let detail = self
                .call(
                    session,
                    "GET",
                    &format!("/drive/v1/files/{}", Self::id(&file.id)?),
                    None,
                    &[],
                    false,
                )
                .await?;
            if detail.str("phase") == "PHASE_TYPE_COMPLETE" {
                return Ok::<(), AppError>(());
            }
            require(
                detail.str("id") == file.id
                    && detail.str("name") == source.name
                    && detail.str("parent_id") == parent,
                "PikPak 上传文件已变化，停止清理",
            )?;
            self.call(
                session,
                "DELETE",
                &format!("/drive/v1/files/{}", Self::id(&file.id)?),
                None,
                &[],
                false,
            )
            .await?;
            Ok(())
        }
        .await;
    }

    pub async fn authenticate(
        &self,
        credential: &Credential,
    ) -> AppResult<(Credential, CloudAccount)> {
        let mut session = self.session(credential, true).await?;
        let account = self.account_internal(&mut session).await?;
        Ok((session.credential, account))
    }

    /// Dart `PikPakConnector.password`.
    pub async fn password(
        &self,
        username: &str,
        password: &str,
    ) -> AppResult<(Credential, CloudAccount)> {
        let username = username.trim();
        require(
            !username.is_empty() && !password.is_empty(),
            "请输入 PikPak 账号和密码",
        )?;
        let device = uuid::Uuid::new_v4().to_string().replace('-', "");
        let captcha = self
            .captcha(
                &device,
                &format!("POST:{USER_API}/v1/auth/signin"),
                username,
                "",
                "",
                CLIENT_ID,
            )
            .await?;
        let mut body = Json::new();
        body.insert("client_id".to_string(), json!(CLIENT_ID));
        body.insert("client_secret".to_string(), json!(SECRET));
        body.insert("grant_type".to_string(), json!("password"));
        body.insert("username".to_string(), json!(username));
        body.insert("password".to_string(), json!(password));
        body.insert("captcha_token".to_string(), json!(captcha));
        let response = self
            .raw(
                "POST",
                &format!("{USER_API}/v1/auth/signin"),
                &device,
                Some(&body),
                "",
                "",
                CLIENT_ID,
            )
            .await?;
        let data = Self::checked(&response)?;
        let mut credential_fields = HashMap::new();
        credential_fields.insert("deviceId".to_string(), device);
        credential_fields.insert("username".to_string(), username.to_string());
        let credential = Credential::new(CloudPlatform::Pikpak.label(), credential_fields);
        let mut session = self.sessions.open(&credential, true)?;
        let mut fields = self.sessions.refreshed_fields(&session, &data)?;
        fields.insert("captchaToken".to_string(), captcha);
        fields.insert("authType".to_string(), "webToken".to_string());
        self.sessions.update(&mut session, fields).await?;
        let account = self.account_internal(&mut session).await?;
        Ok((session.credential, account))
    }

    pub async fn delete_temporary_folder(
        &self,
        id: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        let mut session = self.session(credential, false).await?;
        let folders = self.personal_list(&mut session, "").await?;
        let folder = folders.into_iter().find(|file| file.id == id);
        let Some(folder) = folder else { return Ok(()) };
        require(
            folder.is_directory && folder.name == name,
            "PikPak 临时目录已变化，停止清理",
        )?;
        self.call(
            &mut session,
            "DELETE",
            &format!("/drive/v1/files/{}", Self::id(id)?),
            None,
            &[],
            false,
        )
        .await?;
        Ok(())
    }
}

#[async_trait]
impl CloudConnector for PikPakConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Pikpak
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let mut session = self.session(credential, false).await?;
        self.account_internal(&mut session).await
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        let share_id = LinkParser::share_id(CloudPlatform::Pikpak, &link.url)
            .ok_or_else(|| AppError::new("无法识别 PikPak 分享链接"))?;
        let device_id = uuid::Uuid::new_v4().to_string().replace('-', "");
        let draft = {
            let mut session = BrowseSession::new(
                CloudPlatform::Pikpak,
                BrowseMode::Share,
                "PikPak 分享",
                "",
            );
            session
                .metadata
                .insert("shareId".to_string(), share_id);
            session.metadata.insert(
                "code".to_string(),
                link.passcode.clone().unwrap_or_default(),
            );
            session
                .metadata
                .insert("deviceId".to_string(), device_id);
            session
        };
        let data = self.share_read(&draft, "", "", true).await?;
        require(
            !data.str("pass_code_token").is_empty(),
            "PikPak 未返回分享访问凭据",
        )?;
        let mut session = draft.clone();
        session.title = if_empty(data.str("title"), "PikPak 分享");
        session
            .metadata
            .insert("passCodeToken".to_string(), data.str("pass_code_token"));
        session.source_link = Some(link.clone());
        Ok(session)
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        self.session(credential, false).await?;
        Ok(BrowseSession::new(
            CloudPlatform::Pikpak,
            BrowseMode::Personal,
            "我的 PikPak",
            "",
        ))
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        require(session.platform == CloudPlatform::Pikpak, "网盘来源不一致")?;
        if session.mode == BrowseMode::Personal {
            let credential = credential
                .ok_or_else(|| AppError::login_required("请先登录 PikPak"))?;
            let mut token_session = self.session(credential, false).await?;
            return self.personal_list(&mut token_session, parent_id).await;
        }
        let ancestors: Vec<String> = if parent_id.is_empty() {
            Vec::new()
        } else {
            parent_id
                .split('/')
                .map(Self::id)
                .collect::<AppResult<Vec<String>>>()?
        };
        let token = serde_json::to_string(&ancestors).unwrap_or_else(|_| "[]".to_string());
        let mut result: Vec<CloudFile> = Vec::new();
        let mut pages: HashSet<String> = HashSet::new();
        let mut page = String::new();
        loop {
            require(pages.insert(page.clone()), "PikPak 分享分页重复，请重新解析")?;
            let parent = ancestors.last().map(String::as_str).unwrap_or("");
            let data = self.share_read(session, parent, &page, false).await?;
            for row in data.list("files") {
                let file = Self::file(&row, Some(parent_id), &token)?;
                if file.is_directory {
                    let mut ids = ancestors.clone();
                    ids.push(file.id.clone());
                    let mut folder = new_cloud_file(ids.join("/"), file.name.clone())
                        .directory(true)
                        .parent(parent_id.to_string())
                        .modified(file.modified_at.clone())
                        .token(token.clone());
                    folder.is_directory = true;
                    result.push(folder);
                } else {
                    result.push(file);
                }
            }
            page = data.str("next_page_token");
            if page.is_empty() {
                break;
            }
        }
        Ok(result)
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        personal_guard(session, CloudPlatform::Pikpak)?;
        let mut token_session = self.session(credential, false).await?;
        self.folder(&mut token_session, parent, name).await
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        personal_guard(session, CloudPlatform::Pikpak)?;
        cloud_file_name(name)?;
        let mut token_session = self.session(credential, false).await?;
        let body = as_json(&json!({"name": name}));
        self.call(
            &mut token_session,
            "PATCH",
            &format!("/drive/v1/files/{}", Self::id(&file.id)?),
            Some(&body),
            &[],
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
        personal_guard(session, CloudPlatform::Pikpak)?;
        let mut token_session = self.session(credential, false).await?;
        self.batch(&mut token_session, files, "batchMove", Some(target))
            .await
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        personal_guard(session, CloudPlatform::Pikpak)?;
        let mut token_session = self.session(credential, false).await?;
        self.batch(&mut token_session, files, "batchTrash", None)
            .await
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        let mut token_session = self.session(credential, false).await?;
        self.restore(&mut token_session, session, files, target)
            .await
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        personal_guard(session, CloudPlatform::Pikpak)?;
        require(!files.is_empty(), "请选择要分享的文件")?;
        let code = options.passcode.clone().unwrap_or_default();
        require(
            code.is_empty()
                || Regex::new(r"^[A-Za-z0-9]{4,10}$").unwrap().is_match(&code),
            "PikPak 提取码需要 4–10 位字母或数字",
        )?;
        let mut body = Json::new();
        let mut ids: Vec<String> = Vec::new();
        for file in files {
            ids.push(Self::id(&file.id)?);
        }
        body.insert("file_ids".to_string(), json!(ids));
        body.insert(
            "expiration_days".to_string(),
            json!(options.expiry_days.unwrap_or(-1)),
        );
        body.insert(
            "share_to".to_string(),
            json!(if code.is_empty() { "publiclink" } else { "encryptedlink" }),
        );
        body.insert(
            "pass_code_option".to_string(),
            json!(if code.is_empty() { "NOT_REQUIRED" } else { "REQUIRED" }),
        );
        if !code.is_empty() {
            body.insert("custom_pass_code".to_string(), json!(code));
        }
        let mut token_session = self.session(credential, false).await?;
        let data = self
            .call(
                &mut token_session,
                "POST",
                "/drive/v1/share",
                Some(&body),
                &[],
                false,
            )
            .await?;
        let url = data.str("share_url");
        require(
            LinkParser::share_id(CloudPlatform::Pikpak, &url).is_some(),
            "PikPak 未返回有效分享链接",
        )?;
        Ok(ShareCreation::new(
            url,
            data.str("pass_code"),
            options.title.clone(),
        ))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(
            session.platform == CloudPlatform::Pikpak && !file.is_directory,
            "请选择 PikPak 文件",
        )?;
        let credential = credential.ok_or_else(|| {
            AppError::login_required("请先登录 PikPak，分享文件需转存后下载")
        })?;
        let mut token_session = self.session(credential, false).await?;
        let mut id = file.id.clone();
        let mut cleanup: Option<DownloadCleanup> = None;
        if session.mode == BrowseMode::Share {
            let folder_name = format!("AsterLink临时转存_{}", uuid::Uuid::new_v4());
            let folder = self
                .folder(&mut token_session, "", &folder_name)
                .await?;
            let action = as_json(&json!({
                "kind": "temporary-folder",
                "platform": CloudPlatform::Pikpak.key(),
                "folderId": folder.id,
                "name": folder.name,
                "accountRevision": token_session.credential.updated_at,
            }));
            cleanup = Some(DownloadCleanup {
                url: String::new(),
                method: "POST".to_string(),
                body: None,
                action: Some(action),
                headers: HashMap::new(),
            });
            self.restore(
                &mut token_session,
                session,
                std::slice::from_ref(file),
                &folder.id,
            )
            .await?;
            let mut copied: Vec<CloudFile> = Vec::new();
            for _ in 0..8 {
                copied = self
                    .personal_list(&mut token_session, &folder.id)
                    .await?
                    .into_iter()
                    .filter(|item| {
                        !item.is_directory
                            && item.name == file.name
                            && item.size == file.size
                    })
                    .collect();
                if !copied.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(750)).await;
            }
            require(copied.len() == 1, "PikPak 转存后的文件尚未就绪，请稍后重试")?;
            id = copied[0].id.clone();
        }
        let data = self
            .call(
                &mut token_session,
                "GET",
                &format!("/drive/v1/files/{}", Self::id(&id)?),
                None,
                &[("thumbnail_size", "SIZE_SMALL".to_string())],
                false,
            )
            .await?;
        let url = {
            let from_links = data
                .obj("links")
                .obj("application/octet-stream")
                .str("url");
            if_empty(from_links, data.str("web_content_link"))
        };
        require(
            file.size <= 0 || data.integer_or("size", file.size) == file.size,
            "PikPak 返回的文件大小与所选文件不一致",
        )?;
        let url = checked_cloud_url(
            &url,
            "PikPak 尚未生成下载地址，请稍后重试或检查账号权益",
        )?;
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), USER_AGENT.to_string());
        Ok(DownloadSpec {
            url,
            file_name: file.name.clone(),
            expected_size: data.integer_or("size", file.size),
            headers,
            profile: Some("pikpak".to_string()),
            cleanup,
            ..DownloadSpec::default()
        })
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        personal_guard(session, CloudPlatform::Pikpak)?;
        cloud_file_name(&source.name)?;
        let mut token_session = self.session(credential, false).await?;
        let size = source.size;
        let block: i64 = if size > 0 && size < 0x8000000 {
            0x40000
        } else if size >= 0x8000000 && size < 0x10000000 {
            0x80000
        } else if size <= 0x10000000 || size > 0x20000000 {
            0x200000
        } else {
            0x100000
        };
        let mut hashes: Vec<u8> = Vec::new();
        let mut offset = 0i64;
        while offset < size {
            self.sessions.checkpoint(&token_session)?;
            let end = std::cmp::min(offset + block, size);
            let bytes = upload_bytes(source, offset, end).await?;
            require(
                bytes.len() == (end - offset) as usize,
                "本地文件已变化，请重新选择",
            )?;
            hashes.extend_from_slice(&sha1(&bytes));
            report_progress(&on_progress, UploadPhase::Preparing, end, size);
            offset += block;
        }
        let hash = hex::encode(sha1(&hashes)).to_uppercase();
        let body = as_json(&json!({
            "kind": "drive#file",
            "name": source.name,
            "size": size.to_string(),
            "hash": hash,
            "upload_type": "UPLOAD_TYPE_RESUMABLE",
            "parent_id": parent,
            "body": {"duration": "", "width": "", "height": ""},
            "objProvider": {"provider": "UPLOAD_TYPE_UNKNOWN"},
        }));
        let data = self
            .call(
                &mut token_session,
                "POST",
                "/drive/v1/files",
                Some(&body),
                &[],
                false,
            )
            .await?;
        let file = Self::file(&data.obj("file"), None, "")?;
        let mut completed = data.obj("file").str("phase") == "PHASE_TYPE_COMPLETE";
        let outcome: AppResult<CloudFile> = async {
            if !completed {
                let params = data.obj("resumable").obj("params");
                oss_upload(
                    &self.http,
                    source,
                    &on_progress,
                    &params.str("endpoint"),
                    &params.str("bucket"),
                    &params.str("key"),
                    &params.str("access_key_id"),
                    &params.str("access_key_secret"),
                    &params.str("security_token"),
                    true,
                    Some("application/octet-stream"),
                    true,
                )
                .await?;
            }
            report_progress(&on_progress, UploadPhase::Finishing, size, size);
            for _ in 0..15 {
                let detail = self
                    .call(
                        &mut token_session,
                        "GET",
                        &format!("/drive/v1/files/{}", Self::id(&file.id)?),
                        None,
                        &[],
                        false,
                    )
                    .await?;
                if detail.str("phase") == "PHASE_TYPE_COMPLETE" {
                    require(detail.integer("size") == size, "PikPak 上传后的文件大小不一致")?;
                    completed = true;
                    return Self::file(&detail, None, "");
                }
                require(detail.str("phase") != "PHASE_TYPE_ERROR", "PikPak 上传处理失败")?;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(AppError::new("PikPak 仍在处理上传文件，请稍后刷新"))
        }
        .await;
        if outcome.is_err() && !completed {
            self.upload_cleanup(&mut token_session, &file, source, parent)
                .await;
        }
        outcome
    }
}
