//! Port of `lib/data/providers/ilanzou.dart` and `uploads/ilanzou_upload.dart`.
//!
//! Lanzou Pro (优享版) uses an encrypted timestamp query, JSON credentials and
//! Qiniu upload endpoints. Token rotation is kept in memory by `TokenSessions`.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform,
    Credential, DownloadSpec, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgressCallback};
use wenxi_http::{HttpResult, JsonHttp, RequestBody};

use crate::common::*;

const API: &str = "https://apis.ilanzou.com";
const WEB: &str = "https://www.ilanzou.com";
const CRED_KEY: &[u8] = b"lanZouY-disk-app";

pub struct ILanzouConnector {
    http: JsonHttp,
    sessions: TokenSessions,
}

impl ILanzouConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self { http, sessions: TokenSessions::new(CloudPlatform::ILanzou) }
    }

    pub fn id(value: &str) -> AppResult<String> {
        let raw = Regex::new(r"^[df]:").unwrap().replace(value, "").to_string();
        require(
            Regex::new(r"^\d+$").unwrap().is_match(&raw),
            "蓝奏优享文件标识无效，请刷新列表",
        )?;
        Ok(raw)
    }

    pub fn encrypt(value: &str) -> AppResult<String> {
        Ok(hex::encode(aes128_ecb_encrypt(CRED_KEY, value.as_bytes())?))
    }

    pub fn token_query_value(value: &str) -> String {
        encode_query_component(value).replace("%3A", ":")
    }

    fn url(
        &self,
        path: &str,
        uuid: &str,
        token: &str,
        extra: &[(&str, String)],
        timestamp: Option<i64>,
    ) -> AppResult<String> {
        let mut values: Vec<(String, String)> = vec![
            ("uuid".to_string(), uuid.to_string()),
            ("devType".to_string(), "6".to_string()),
            ("devCode".to_string(), uuid.to_string()),
            ("devModel".to_string(), "chrome".to_string()),
            ("devVersion".to_string(), "125".to_string()),
            ("appVersion".to_string(), String::new()),
            (
                "timestamp".to_string(),
                Self::encrypt(&(timestamp.unwrap_or_else(|| self.sessions.now())).to_string())?,
            ),
        ];
        if !token.is_empty() {
            values.push(("appToken".to_string(), token.to_string()));
        }
        if path != "/unproved/file/redirect" {
            values.push(("extra".to_string(), "2".to_string()));
        }
        for (key, value) in extra {
            if let Some(existing) = values.iter_mut().find(|(k, _)| k == key) {
                existing.1 = value.clone();
            } else {
                values.push(((*key).to_string(), value.clone()));
            }
        }
        let query = values
            .iter()
            .map(|(key, value)| {
                let encoded = if key == "appToken" {
                    Self::token_query_value(value)
                } else {
                    encode_query_component(value)
                };
                format!("{}={}", encode_query_component(key), encoded)
            })
            .collect::<Vec<_>>()
            .join("&");
        Ok(format!("{API}{path}?{query}"))
    }

    fn headers() -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Origin".to_string(), WEB.to_string());
        headers.insert("Referer".to_string(), format!("{WEB}/"));
        headers.insert("Accept-Language".to_string(), "zh-CN".to_string());
        headers
    }

    async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&Json>,
    ) -> AppResult<HttpResult> {
        let uri = url::Url::parse(url).map_err(|_| AppError::new("请求地址无效"))?;
        let mut jar = LoginCookieJar::new(&["ilanzou.com", "www.ilanzou.com", "apis.ilanzou.com"]);
        for attempt in 0..2 {
            self.http.checkpoint()?;
            let cookies = jar.header(&uri);
            let mut headers = Self::headers();
            if !cookies.is_empty() {
                headers.insert("Cookie".to_string(), cookies);
            }
            let response = self
                .http
                .request(
                    method,
                    url,
                    body.map(|value| RequestBody::Text(serde_json::to_string(value).unwrap_or_default())),
                    &headers,
                    false,
                    if body.is_some() {
                        Some("application/json; charset=utf-8")
                    } else {
                        None
                    },
                )
                .await?;
            self.http.checkpoint()?;
            jar.absorb(&uri, &response.headers);
            if response.status == 409
                && response.header("content-type").contains("text/html")
            {
                if attempt == 0 {
                    continue;
                }
                return Err(AppError::new(
                    "蓝奏优享的访问验证未通过，请稍后重试或使用网页登录",
                ));
            }
            return Ok(response);
        }
        Err(AppError::new("蓝奏优享请求失败，请稍后重试"))
    }

    fn checked(response: &HttpResult) -> AppResult<Json> {
        if response.status == 401 || response.status == 403 {
            return Err(AppError::login_required("蓝奏优享登录已过期，请重新登录"));
        }
        let data = response.json()?;
        let code = data.integer("code");
        if code == -1 || code == -2 || response.status == 401 {
            return Err(AppError::login_required("蓝奏优享登录已过期，请重新登录"));
        }
        require(
            response.successful() && code == 200,
            format!(
                "蓝奏优享请求失败（{}），请检查登录信息或稍后重试",
                if_empty(data.str("code"), response.status.to_string())
            ),
        )?;
        Ok(data)
    }

    async fn fetch_uuid(&self) -> AppResult<String> {
        let url = self.url("/unproved/getUuid", "", "", &[], None)?;
        let data = Self::checked(&self.request("GET", &url, None).await?)?;
        let value = data.str("uuid");
        require(
            Regex::new(r"^[A-Za-z0-9_-]{8,128}$").unwrap().is_match(&value),
            "蓝奏优享未返回有效设备标识",
        )?;
        Ok(value)
    }

    async fn login(&self, username: &str, password: &str, uuid: &str) -> AppResult<String> {
        let url = self.url("/unproved/login", uuid, "", &[], None)?;
        let body = as_json(&json!({"loginName": username, "loginPwd": password}));
        let data = Self::checked(&self.request("POST", &url, Some(&body)).await?)?;
        let token = data.obj("data").str("appToken");
        require(
            valid_ilanzou_token(&token),
            "蓝奏优享未返回登录凭据，请切换网页登录",
        )?;
        Ok(token)
    }

    async fn session(
        &self,
        credential: &Credential,
        candidate: bool,
    ) -> AppResult<TokenSession> {
        let mut session = self.sessions.open(credential, candidate)?;
        if session.field("uuid").is_empty() {
            let _guard = self.sessions.gate.lock().await;
            self.sessions.checkpoint(&session)?;
            if session.field("uuid").is_empty() {
                let uuid = self.fetch_uuid().await?;
                let mut fields = HashMap::new();
                fields.insert("uuid".to_string(), uuid);
                self.sessions.update(&mut session, fields).await?;
            }
        }
        Ok(session)
    }

    async fn renew(&self, session: &mut TokenSession, rejected: &str) -> AppResult<()> {
        let _guard = self.sessions.gate.lock().await;
        self.sessions.checkpoint(session)?;
        let access = session.access();
        if access != rejected && !access.is_empty() {
            return Ok(());
        }
        let username = session.field("username");
        let password = session.field("password");
        if username.is_empty() || password.is_empty() {
            return Err(AppError::login_required("蓝奏优享登录已过期，请重新登录"));
        }
        let token = self
            .login(&username, &password, &session.field("uuid"))
            .await?;
        let mut fields = HashMap::new();
        fields.insert("primary".to_string(), token.clone());
        fields.insert("accessToken".to_string(), token);
        self.sessions.update(session, fields).await
    }

    async fn call(
        &self,
        session: &mut TokenSession,
        path: &str,
        body: Option<&Json>,
        extra: &[(&str, String)],
    ) -> AppResult<Json> {
        for attempt in 0..2 {
            self.sessions.checkpoint(session)?;
            let token = session.access();
            let url = self.url(
                &format!("/proved{path}"),
                &session.field("uuid"),
                &token,
                extra,
                None,
            )?;
            let response = self
                .request(if body.is_some() { "POST" } else { "GET" }, &url, body)
                .await?;
            self.sessions.checkpoint(session)?;
            match Self::checked(&response) {
                Ok(data) => return Ok(data),
                Err(error) if error.is_login_required() => {
                    if attempt != 0 {
                        return Err(error);
                    }
                    self.renew(session, &token).await?;
                }
                Err(error) => return Err(error),
            }
        }
        Err(AppError::login_required("蓝奏优享登录已过期，请重新登录"))
    }

    async fn account_internal(&self, session: &mut TokenSession) -> AppResult<CloudAccount> {
        let data = self
            .call(session, "/user/account/map", None, &[])
            .await?
            .obj("map");
        let user = data.str("userId");
        require(!user.is_empty(), "蓝奏优享未返回有效账号信息")?;
        let mut fields = HashMap::new();
        fields.insert("userId".to_string(), user);
        fields.insert("account".to_string(), data.str("account"));
        self.sessions.update(session, fields).await?;
        Ok(CloudAccount::new(
            if_empty(
                if_empty(
                    data.str("nickName"),
                    data.str("nickname"),
                ),
                if_empty(data.str("account"), "蓝奏优享用户"),
            ),
            data.integer("usedSize") * 1024,
            (data.integer("totalSize")
                + data.integer("vipSize")
                + data.integer("rewardSize"))
                * 1024,
        ))
    }

    pub async fn authenticate(
        &self,
        credential: &Credential,
    ) -> AppResult<(Credential, CloudAccount)> {
        let mut session = self.session(credential, true).await?;
        let account = self.account_internal(&mut session).await?;
        Ok((session.credential, account))
    }

    /// Dart `ILanzouConnector.password`.
    pub async fn password(
        &self,
        username: &str,
        password: &str,
    ) -> AppResult<(Credential, CloudAccount)> {
        let username = username.trim();
        require(
            !username.is_empty() && !password.is_empty(),
            "请输入蓝奏优享账号和密码",
        )?;
        require(
            text_len(username) <= 254 && text_len(password) <= 256,
            "账号或密码过长",
        )?;
        let uuid = self.fetch_uuid().await?;
        let token = self.login(username, password, &uuid).await?;
        let mut fields = HashMap::new();
        fields.insert("primary".to_string(), token.clone());
        fields.insert("accessToken".to_string(), token);
        fields.insert("uuid".to_string(), uuid);
        fields.insert("username".to_string(), username.to_string());
        fields.insert("password".to_string(), password.to_string());
        fields.insert("authType".to_string(), "passwordToken".to_string());
        let credential = Credential::new(CloudPlatform::ILanzou.label(), fields);
        self.authenticate(&credential).await
    }

    fn personal(session: &BrowseSession) -> AppResult<()> {
        personal_guard(session, CloudPlatform::ILanzou)
    }

    fn ids(files: &[CloudFile]) -> AppResult<Json> {
        let mut folder_ids: Vec<String> = Vec::new();
        let mut file_ids: Vec<String> = Vec::new();
        for file in files {
            require(Self::id(&file.id)? != "0", "不能操作网盘根目录")?;
            if file.is_directory {
                folder_ids.push(Self::id(&file.id)?);
            } else {
                file_ids.push(Self::id(&file.id)?);
            }
        }
        Ok(as_json(&json!({
            "folderIds": folder_ids.join(","),
            "fileIds": file_ids.join(","),
        })))
    }

    async fn upload_internal(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        Self::personal(session)?;
        let mut token_session = self.session(credential, false).await?;
        let md5 = upload_hash_md5(source, 0, source.size).await?;
        let pre_body = as_json(&json!({
            "fileId": "",
            "fileName": source.name,
            "fileSize": std::cmp::max(1, (source.size as f64 / 1024.0).ceil() as i64),
            "folderId": Self::id(parent)?,
            "md5": md5,
            "type": 1,
        }));
        let pre = self
            .call(&mut token_session, "/7n/getUpToken", Some(&pre_body), &[])
            .await?;
        let up_token = pre.str("upToken");
        require(!up_token.is_empty(), "蓝奏优享未返回上传授权")?;
        if up_token == "-1" {
            let id = pre.obj("map").str("fileId");
            require(!id.is_empty(), "蓝奏优享未确认秒传文件")?;
            report_progress(&on_progress, UploadPhase::Finishing, source.size, source.size);
            return confirm_upload(
                &self.http,
                || self.list(session, parent, Some(credential)),
                &format!("f:{id}"),
                &source.name,
                source.size,
                false,
            )
            .await;
        }
        if token_session.field("account").is_empty() {
            self.account_internal(&mut token_session).await?;
        }
        let account = token_session.field("account");
        require(!account.is_empty(), "蓝奏优享未返回上传账号信息")?;
        let (year, month, day, ms) = local_date_parts();
        let key = format!(
            "disk/{year}/{month:02}/{day:02}/{account}/{ms}.rar"
        );
        const PART_SIZE: i64 = 8 * 1024 * 1024;
        let token = if source.size <= PART_SIZE {
            let mut fields = HashMap::new();
            fields.insert("token".to_string(), up_token.clone());
            fields.insert("key".to_string(), key.clone());
            fields.insert("fname".to_string(), source.name.clone());
            let response = send_upload(
                &self.http,
                "https://upload.qiniup.com/",
                "POST",
                source,
                0,
                source.size,
                &HashMap::new(),
                Some(fields),
                "file",
                None,
                true,
                false,
                &on_progress,
            )
            .await?;
            response.json()?.str("token")
        } else {
            let mut headers = HashMap::new();
            headers.insert(
                "Authorization".to_string(),
                format!("UpToken {up_token}"),
            );
            let object = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE,
                key.as_bytes(),
            );
            let base = format!(
                "https://upload.qiniup.com/buckets/wpanstore-lanzou/objects/{object}/uploads"
            );
            let init = self
                .http
                .request("POST", &base, None, &headers, false, None)
                .await?;
            require(init.successful(), "蓝奏优享无法创建分段上传")?;
            let upload_id = init.json()?.str("uploadId");
            require(!upload_id.is_empty(), "蓝奏优享未返回分段上传标识")?;
            let mut parts: Vec<Value> = Vec::new();
            let mut start = 0i64;
            while start < source.size {
                self.sessions.checkpoint(&token_session)?;
                let number = parts.len() + 1;
                let end = std::cmp::min(source.size, start + PART_SIZE);
                let response = send_upload(
                    &self.http,
                    &format!("{base}/{upload_id}/{number}"),
                    "PUT",
                    source,
                    start,
                    end,
                    &headers,
                    None,
                    "file",
                    Some(&source.mime_type),
                    false,
                    true,
                    &on_progress,
                )
                .await?;
                let etag = response.json()?.str("etag");
                require(!etag.is_empty(), "蓝奏优享未确认上传分段")?;
                parts.push(json!({"partNumber": number, "etag": etag}));
                start += PART_SIZE;
            }
            report_progress(&on_progress, UploadPhase::Finishing, source.size, source.size);
            let commit = self
                .http
                .post_json(
                    &format!("{base}/{upload_id}"),
                    &json!({"fname": source.name, "parts": parts}),
                    &headers,
                )
                .await?;
            require(commit.successful(), "蓝奏优享无法合并上传分段")?;
            commit.json()?.str("token")
        };
        require(!token.is_empty(), "蓝奏优享未返回上传结果")?;
        report_progress(&on_progress, UploadPhase::Finishing, source.size, source.size);
        for _ in 0..30 {
            self.sessions.checkpoint(&token_session)?;
            let url = self.url(
                "/unproved/7n/results",
                &token_session.field("uuid"),
                "",
                &[
                    ("tokenList", token.clone()),
                    ("tokenTime", local_now_iso()),
                ],
                None,
            )?;
            let data = Self::checked(&self.request("POST", &url, None).await?)?;
            if let Some(result) = data.list("list").into_iter().next() {
                if result.integer("status") == 1 {
                    let id = result.str("fileId");
                    require(!id.is_empty(), "蓝奏优享未确认上传文件标识")?;
                    return confirm_upload(
                        &self.http,
                        || self.list(session, parent, Some(credential)),
                        &format!("f:{id}"),
                        &source.name,
                        source.size,
                        false,
                    )
                    .await;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Err(AppError::new("蓝奏优享仍在处理上传，请稍后刷新列表"))
    }
}

#[async_trait]
impl CloudConnector for ILanzouConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::ILanzou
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
        Err(AppError::new(CloudPlatform::ILanzou.share_unavailable_message()))
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        self.session(credential, false).await?;
        Ok(BrowseSession::new(
            CloudPlatform::ILanzou,
            BrowseMode::Personal,
            "我的蓝奏云优享版",
            "0",
        ))
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        Self::personal(session)?;
        let credential =
            credential.ok_or_else(|| AppError::login_required("请先登录蓝奏云优享版"))?;
        let mut token_session = self.session(credential, false).await?;
        let mut result = Vec::new();
        let mut ids: HashSet<String> = HashSet::new();
        for page in 1..=1000i64 {
            let data = self
                .call(
                    &mut token_session,
                    "/record/file/list",
                    None,
                    &[
                        ("offset", page.to_string()),
                        ("limit", "60".to_string()),
                        ("folderId", Self::id(parent_id)?),
                        ("type", "0".to_string()),
                    ],
                )
                .await?;
            let raw_list = data
                .get("list")
                .and_then(|value| value.as_array())
                .ok_or_else(|| AppError::new("蓝奏优享文件列表格式无效"))?;
            let entries = data.list("list");
            require(
                entries.len() == raw_list.len(),
                "蓝奏优享文件列表包含无效项目",
            )?;
            let mut added = 0;
            for entry in entries.iter() {
                let folder = entry.integer("fileType") == 2;
                let file_id = format!(
                    "{}:{}",
                    if folder { "d" } else { "f" },
                    Self::id(&entry.str(if folder { "folderId" } else { "fileId" }))?
                );
                let name = entry.str(if folder { "folderName" } else { "fileName" });
                require(!name.is_empty(), "蓝奏优享未返回有效文件名")?;
                if !ids.insert(file_id.clone()) {
                    continue;
                }
                added += 1;
                let mut file = new_cloud_file(file_id, name)
                    .directory(folder)
                    .parent(parent_id.to_string())
                    .size(if folder { 0 } else { entry.integer("fileSize") * 1024 })
                    .modified(if_empty(entry.str("updTime"), entry.str("addTime")));
                file.is_directory = folder;
                result.push(file);
            }
            let pages = data.integer("totalPage");
            if pages > 0 {
                if page >= pages {
                    return Ok(result);
                }
            } else if entries.len() < 60 {
                return Ok(result);
            }
            require(added > 0, "蓝奏优享分页重复或不完整，请重新打开目录")?;
        }
        Err(AppError::new("蓝奏优享目录项目过多，请分目录打开"))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        Self::personal(session)?;
        require(!file.is_directory, "请选择要下载的文件")?;
        let credential =
            credential.ok_or_else(|| AppError::login_required("请先登录蓝奏云优享版"))?;
        let mut token_session = self.session(credential, false).await?;
        if token_session.field("userId").is_empty() {
            self.account_internal(&mut token_session).await?;
        }
        for attempt in 0..2 {
            self.sessions.checkpoint(&token_session)?;
            let ts = self.sessions.now();
            let token = token_session.access();
            let file_id = Self::id(&file.id)?;
            let user_id = token_session.field("userId");
            let url = self.url(
                "/unproved/file/redirect",
                &token_session.field("uuid"),
                &token,
                &[
                    ("enable", "1".to_string()),
                    ("downloadId", Self::encrypt(&format!("{file_id}|{user_id}"))?),
                    ("auth", Self::encrypt(&format!("{file_id}|{ts}"))?),
                ],
                Some(ts),
            )?;
            let response = self.request("GET", &url, None).await?;
            self.sessions.checkpoint(&token_session)?;
            if response.status == 401 || response.status == 403 {
                if attempt == 0 {
                    self.renew(&mut token_session, &token).await?;
                    continue;
                }
                return Err(AppError::login_required("蓝奏优享登录已过期，请重新登录"));
            }
            let mut location = response.header("location");
            if response.successful() && location.is_empty() {
                let data = response.json()?;
                let code = data.integer("code");
                if code == -1 || code == -2 {
                    if attempt == 0 {
                        self.renew(&mut token_session, &token).await?;
                        continue;
                    }
                    return Err(AppError::login_required("蓝奏优享登录已过期，请重新登录"));
                }
                location = if_empty(data.str("url"), data.obj("data").str("url"));
            }
            require(
                response.successful()
                    || matches!(response.status, 301 | 302 | 303 | 307 | 308),
                "蓝奏优享未返回下载地址",
            )?;
            require(!location.is_empty(), "蓝奏优享未返回下载地址，请检查文件权限")?;
            let joined = url::Url::parse(API)
                .and_then(|base| base.join(&location))
                .map_err(|_| AppError::new("蓝奏优享下载地址无效"))?;
            let location = checked_cloud_url(joined.as_str(), "蓝奏优享下载地址无效")?;
            return Ok(DownloadSpec {
                url: location,
                file_name: file.name.clone(),
                headers: Self::headers(),
                profile: Some("ilanzou".to_string()),
                ..DownloadSpec::default()
            });
        }
        Err(AppError::new("蓝奏优享下载地址获取失败"))
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        Self::personal(session)?;
        cloud_file_name(name)?;
        let mut token_session = self.session(credential, false).await?;
        let data = self
            .call(
                &mut token_session,
                "/file/folder/save",
                Some(&as_json(&json!({
                    "folderDesc": "",
                    "folderId": Self::id(parent)?,
                    "folderName": name,
                }))),
                &[],
            )
            .await?;
        let entries = data.list("list");
        require(entries.len() == 1, "蓝奏优享未返回新文件夹信息，请刷新确认")?;
        Ok(new_cloud_file(
            format!("d:{}", Self::id(&entries[0].str("id"))?),
            name,
        )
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
        Self::personal(session)?;
        cloud_file_name(name)?;
        require(Self::id(&file.id)? != "0", "不能重命名网盘根目录")?;
        let kind = if file.is_directory { "folder" } else { "file" };
        let path = if file.is_directory {
            "/file/folder/edit"
        } else {
            "/file/edit"
        };
        let mut token_session = self.session(credential, false).await?;
        let mut body = serde_json::Map::new();
        body.insert(format!("{kind}Desc"), json!(""));
        body.insert(format!("{kind}Id"), json!(Self::id(&file.id)?));
        body.insert(format!("{kind}Name"), json!(name));
        self.call(&mut token_session, path, Some(&body), &[])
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
        Self::personal(session)?;
        if files.is_empty() {
            return Ok(());
        }
        let target_id = Self::id(target)?;
        require(
            !files
                .iter()
                .any(|file| file.is_directory && Self::id(&file.id).ok() == Some(target_id.clone())),
            "不能移动到文件夹自身",
        )?;
        let mut body = Self::ids(files)?;
        body.insert("targetId".to_string(), Value::String(target_id));
        let mut token_session = self.session(credential, false).await?;
        self.call(&mut token_session, "/file/folder/move", Some(&body), &[])
            .await?;
        Ok(())
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        Self::personal(session)?;
        if files.is_empty() {
            return Ok(());
        }
        let mut body = Self::ids(files)?;
        body.insert("status".to_string(), json!(0));
        let mut token_session = self.session(credential, false).await?;
        self.call(&mut token_session, "/file/delete", Some(&body), &[])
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
        Err(AppError::new("蓝奏云优享版暂不支持创建分享"))
    }

    async fn save_share(
        &self,
        _session: &BrowseSession,
        _files: &[CloudFile],
        _target: &str,
        _credential: &Credential,
    ) -> AppResult<()> {
        Err(AppError::new("蓝奏云优享版暂不支持转存分享"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_timestamp_like_dart() {
        assert_eq!(
            ILanzouConnector::encrypt("1700000000000").unwrap(),
            "6e34576a3615fb11ef81f07a050bb9a3"
        );
        assert_eq!(
            ILanzouConnector::encrypt("1|12345").unwrap(),
            "f349c4af5229a53a53057ac61641502f"
        );
    }

    #[test]
    fn token_query_keeps_colons() {
        assert_eq!(ILanzouConnector::token_query_value("a:b c"), "a:b+c");
    }

    #[test]
    fn validates_prefixed_ids() {
        assert_eq!(ILanzouConnector::id("f:123").unwrap(), "123");
        assert_eq!(ILanzouConnector::id("d:0").unwrap(), "0");
        assert!(ILanzouConnector::id("x:123").is_err());
        assert!(ILanzouConnector::id("f:abc").is_err());
    }
}
