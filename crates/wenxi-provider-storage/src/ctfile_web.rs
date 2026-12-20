//! Port of `lib/data/providers/ctfile_web.dart`.
//!
//! The current website exchanges its login cookie for a short-lived v4 token.
//! Legacy OpenAPI session tokens use a different API and cannot substitute it.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::links::LinkParser;
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudFile, CloudPlatform, CloudSpace, Credential,
    DownloadSpec, LinkKind, ShareCreation,
};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgressCallback};
use wenxi_http::{HttpResult, JsonHttp};

use crate::common::*;
use crate::hash::md5_hex;

const BASE: &str = "https://api.ctfile.com/v4";

#[derive(Clone)]
struct WebSession {
    token: String,
    expires: i64,
}

pub struct CtfileWeb {
    pub http: JsonHttp,
    sessions: Mutex<HashMap<String, WebSession>>,
    poll_delay_ms: u64,
}

impl CtfileWeb {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            sessions: Mutex::new(HashMap::new()),
            poll_delay_ms: 500,
        }
    }

    pub fn headers() -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Referer".to_string(), "https://my.ctfile.com/".to_string());
        headers.insert("Accept-Language".to_string(), "zh-CN".to_string());
        headers
    }

    pub fn accepts(credential: Option<&Credential>) -> bool {
        let Some(credential) = credential else { return false };
        credential.field("authType") == "webCookie"
            || cookie_pairs(&credential.primary()).contains_key("ctfile_session")
    }

    fn checked(response: &HttpResult) -> AppResult<Json> {
        if response.status == 401 {
            return Err(AppError::login_required("城通登录已过期，请重新登录"));
        }
        let data = response.json()?;
        let code = data.integer("code");
        let message = data.str("message");
        if code == 401 {
            return Err(AppError::login_required(if_empty(
                message,
                "城通登录已过期，请重新登录",
            )));
        }
        require(
            response.successful() && code == 200,
            if_empty(message, format!("城通请求失败（{code}）")),
        )?;
        let mut out = data.clone();
        for (key, value) in data.obj("data") {
            out.insert(key, value);
        }
        Ok(out)
    }

    async fn exchange(&self, credential: &Credential) -> AppResult<WebSession> {
        let mut headers = Self::headers();
        headers.insert("Cookie".to_string(), credential.primary());
        let response = self
            .http
            .post_json_read(
                &format!("{BASE}/user/auth/exchange-token"),
                &json!({"rotate_token": false}),
                &headers,
            )
            .await?;
        let data = Self::checked(&response)?;
        let token = data.str("token");
        let id = if_empty(data.str("userid"), data.obj("user").str("userid"));
        require(
            !token.is_empty() && !id.is_empty(),
            "城通未返回有效登录信息，请重新登录",
        )?;
        let saved = credential.field("userId");
        require(
            saved.is_empty() || saved == id,
            "城通登录身份已变化，请重新登录",
        )?;
        let expires_in = std::cmp::max(1, data.integer_or("expires_in", 900) - 30);
        Ok(WebSession {
            token,
            expires: now_millis() + expires_in * 1000,
        })
    }

    async fn session(&self, credential: &Credential) -> AppResult<WebSession> {
        {
            let sessions = self.sessions.lock().unwrap();
            if let Some(existing) = sessions.get(&credential.primary()) {
                if now_millis() < existing.expires {
                    return Ok(existing.clone());
                }
            }
        }
        let fresh = self.exchange(credential).await?;
        {
            let mut sessions = self.sessions.lock().unwrap();
            if sessions.len() >= 32 {
                if let Some(first) = sessions.keys().next().cloned() {
                    sessions.remove(&first);
                }
            }
            sessions.insert(credential.primary(), fresh.clone());
        }
        Ok(fresh)
    }

    pub async fn request(
        &self,
        credential: &Credential,
        path: &str,
        body: &Json,
        read: bool,
    ) -> AppResult<Json> {
        let mut attempt = 0usize;
        loop {
            let session = self.session(credential).await?;
            self.http.checkpoint()?;
            let mut headers = Self::headers();
            headers.insert(
                "Authorization".to_string(),
                format!("Bearer {}", session.token),
            );
            let value = Value::Object(body.clone());
            let response = if read {
                self.http
                    .post_json_read(&format!("{BASE}/{path}"), &value, &headers)
                    .await?
            } else {
                self.http
                    .post_json(&format!("{BASE}/{path}"), &value, &headers)
                    .await?
            };
            match Self::checked(&response) {
                Ok(data) => return Ok(data),
                Err(error) if error.is_login_required() => {
                    if attempt > 0 {
                        return Err(error);
                    }
                    self.sessions.lock().unwrap().remove(&credential.primary());
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn workspaces(&self, credential: &Credential) -> AppResult<Vec<Json>> {
        let mut result: Vec<Json> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut start = 0i64;
        for _ in 0..1000 {
            let data = self
                .request(
                    credential,
                    "workspace/manage/list",
                    &as_json(&json!({"start": start, "pagesize": 100})),
                    true,
                )
                .await?;
            let raw = data
                .get("workspaces")
                .and_then(|value| value.as_array())
                .ok_or_else(|| AppError::new("城通未返回存储空间"))?;
            let rows = data.list("workspaces");
            let _ = raw;
            for row in rows.iter() {
                let id = row.str("id");
                require(
                    Regex::new(r"^[1-9]\d*$").unwrap().is_match(&id) && seen.insert(id),
                    "城通存储空间列表异常",
                )?;
                result.push(row.clone());
            }
            if !data.boolean("has_more") {
                return Ok(result);
            }
            let next = data.integer_or("next_start", start + rows.len() as i64);
            require(
                !rows.is_empty() && next > start,
                "城通存储空间分页未前进",
            )?;
            start = next;
        }
        Err(AppError::new("城通存储空间过多，请稍后重试"))
    }

    pub async fn authenticate(&self, credential: &Credential) -> AppResult<(Credential, CloudAccount)> {
        let profile = self
            .request(credential, "user/profile/info", &Json::new(), true)
            .await?;
        let spaces = self.workspaces(credential).await?;
        let id = profile.str("userid");
        require(!id.is_empty(), "城通未返回账号标识，请重新登录")?;
        let mut used = 0i64;
        let mut total = 0i64;
        for row in spaces.iter() {
            if row.str("owner_id") == id {
                used += row.integer("space_used");
                total += row.integer("space_quota");
            }
        }
        let nickname = if_empty(
            profile.str("nick_name"),
            if_empty(
                profile.str("display_name"),
                if_empty(profile.str("username"), "城通用户"),
            ),
        );
        let account = CloudAccount::new(nickname.clone(), used, total);
        let mut fields = HashMap::new();
        fields.insert("userId".to_string(), id);
        fields.insert("nickname".to_string(), nickname);
        fields.insert("authType".to_string(), "webCookie".to_string());
        Ok((credential.with_fields(fields), account))
    }

    pub async fn spaces(&self, credential: &Credential) -> AppResult<Vec<CloudSpace>> {
        let mut rows = self.workspaces(credential).await?;
        rows.sort_by(|a, b| {
            let a_default = if a.boolean("is_default") { 1 } else { 0 };
            let b_default = if b.boolean("is_default") { 1 } else { 0 };
            b_default
                .cmp(&a_default)
                .then_with(|| a.integer("is_private").cmp(&b.integer("is_private")))
        });
        require(!rows.is_empty(), "城通账号暂无可访问的存储空间")?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let name = if_empty(
                    row.str("name"),
                    if row.integer("is_private") == 1 {
                        "私有空间"
                    } else {
                        "公开空间"
                    },
                );
                CloudSpace { id: row.str("id"), name }
            })
            .collect())
    }

    pub async fn open(
        &self,
        credential: &Credential,
        space: Option<&CloudSpace>,
    ) -> AppResult<BrowseSession> {
        let available = self.spaces(credential).await?;
        let selected = match space {
            None => available.first().cloned(),
            Some(space) => available.into_iter().find(|item| item.id == space.id),
        };
        let selected = selected.ok_or_else(|| AppError::new("城通存储空间不可用，请重新选择"))?;
        let mut session = BrowseSession::new(
            CloudPlatform::Ctfile,
            BrowseMode::Personal,
            format!("城通网盘 · {}", selected.name),
            "d0",
        );
        session
            .metadata
            .insert("driveId".to_string(), selected.id.clone());
        session
            .metadata
            .insert("driveName".to_string(), selected.name.clone());
        Ok(session)
    }

    async fn workspace(&self, session: &BrowseSession, credential: &Credential) -> AppResult<String> {
        let id = session.personal_space_id();
        if id.is_empty() {
            return Ok(self
                .spaces(credential)
                .await?
                .first()
                .map(|space| space.id.clone())
                .unwrap_or_default());
        }
        require(
            Regex::new(r"^[1-9]\d*$").unwrap().is_match(&id),
            "城通存储空间标识无效",
        )?;
        Ok(id)
    }

    pub async fn list(
        &self,
        session: &BrowseSession,
        parent: &str,
        credential: &Credential,
    ) -> AppResult<Vec<CloudFile>> {
        let workspace = self.workspace(session, credential).await?;
        require(
            Regex::new(r"^d\d+$").unwrap().is_match(parent),
            "城通目录标识无效",
        )?;
        let mut result: Vec<CloudFile> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let data = self
                .request(
                    credential,
                    "file/browse/list",
                    &as_json(&json!({
                        "workspace_id": workspace,
                        "folder_id": parent,
                        "start": result.len(),
                        "pagesize": 100,
                        "orderby": "old",
                    })),
                    true,
                )
                .await?;
            let raw = data
                .get("results")
                .and_then(|value| value.as_array())
                .ok_or_else(|| AppError::new("城通文件列表响应不完整"))?;
            let _ = raw;
            let rows = data.list("results");
            for row in rows.iter() {
                let id = if_empty(row.str("fid"), row.str("key"));
                require(
                    Regex::new(r"^[fd][1-9]\d*$").unwrap().is_match(&id)
                        && !row.str("name").is_empty(),
                    "城通文件列表缺少有效标识或名称",
                )?;
                require(seen.insert(id.clone()), "城通分页未前进，请刷新文件列表")?;
                let mut file = new_cloud_file(id.clone(), row.str("name"))
                    .size(row.integer("size"))
                    .directory(id.starts_with('d'))
                    .parent(parent.to_string())
                    .modified(row.str("date"))
                    .thumbnail(row.str("imgsrc"));
                file.is_directory = id.starts_with('d');
                result.push(file);
            }
            let total = data.integer_or("totalNum", -1);
            if rows.is_empty() {
                require(
                    total < 0 || result.len() as i64 >= total,
                    "城通目录分页不完整，请刷新",
                )?;
                return Ok(result);
            }
            if total >= 0 && result.len() as i64 >= total {
                return Ok(result);
            }
        }
        Err(AppError::new("城通目录过大，请分目录浏览"))
    }

    pub async fn in_space(
        &self,
        session: &BrowseSession,
        credential: &Credential,
        path: &str,
        body: &Json,
        read: bool,
    ) -> AppResult<Json> {
        let mut merged = body.clone();
        merged.insert(
            "workspace_id".to_string(),
            Value::String(self.workspace(session, credential).await?),
        );
        self.request(credential, path, &merged, read).await
    }

    pub async fn complete(&self, credential: &Credential, result: &Json) -> AppResult<()> {
        let job = result.str("job_id");
        require(
            result.get("success").and_then(|value| value.as_bool()) != Some(false),
            if_empty(result.str("message"), "城通文件操作失败"),
        )?;
        if job.is_empty() {
            require(
                !result.boolean("background"),
                "城通后台操作缺少任务标识，请刷新确认",
            )?;
            return Ok(());
        }
        for _ in 0..120 {
            let data = self
                .request(
                    credential,
                    "file/bulk/status",
                    &as_json(&json!({"job_id": job})),
                    true,
                )
                .await?;
            let state = if_empty(data.str("operation_status"), data.str("status"));
            if state == "completed" {
                let ok = match data.get("errors") {
                    None | Some(Value::Null) => true,
                    Some(Value::Array(items)) => items.is_empty(),
                    _ => false,
                };
                require(ok, "城通部分文件操作失败，请刷新后检查")?;
                return Ok(());
            }
            require(
                matches!(state.as_str(), "queued" | "running" | "processing"),
                format!("城通文件操作未成功（{state}），请刷新后检查"),
            )?;
            tokio::time::sleep(Duration::from_millis(self.poll_delay_ms)).await;
        }
        Err(AppError::new("城通仍在后台处理，请稍后刷新确认"))
    }

    pub async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: &Credential,
    ) -> AppResult<DownloadSpec> {
        let data = self
            .in_space(
                session,
                credential,
                "file/browse/fetch-url",
                &as_json(&json!({"file_id": file.id})),
                true,
            )
            .await?;
        let url = checked_cloud_url(&data.str("download_url"), "城通未返回有效下载地址")?;
        Ok(DownloadSpec {
            url,
            file_name: file.name.clone(),
            expected_size: file.size,
            headers: Self::headers(),
            profile: Some("ctfile".to_string()),
            ..DownloadSpec::default()
        })
    }

    pub async fn share(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        let data = self
            .in_space(
                session,
                credential,
                "file/share/create-individual-links",
                &as_json(&json!({"ids": file.id})),
                false,
            )
            .await?;
        let rows = data.list("share_links");
        require(
            rows.len() == 1 && rows[0].str("id") == file.id,
            "城通分享结果与所选文件不一致",
        )?;
        let row = &rows[0];
        let links = LinkParser::parse(&row.str("url"));
        require(
            links.len() == 1
                && links[0].platform == Some(CloudPlatform::Ctfile)
                && links[0].kind == LinkKind::CloudShare,
            "城通未返回有效分享链接",
        )?;
        let passcode = if_empty(
            row.str("passcode"),
            if_empty(
                data.str("passcode"),
                links[0].passcode.clone().unwrap_or_default(),
            ),
        );
        Ok(ShareCreation::new(
            links[0].url.clone(),
            passcode,
            file.name.clone(),
        ))
    }

    pub async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        report_progress(&progress, UploadPhase::Preparing, 0, source.size);
        let existing = self.list(session, parent, credential).await?;
        require(
            !existing.iter().any(|file| file.name == source.name),
            "城通目录已有同名文件，请重命名后上传",
        )?;
        let checksum = upload_hash_md5(source, 0, std::cmp::min(source.size, 1_000_000)).await?;
        let data = self
            .in_space(
                session,
                credential,
                "file/manage/upload",
                &as_json(&json!({
                    "folder_id": parent,
                    "path": source.name,
                    "size": source.size,
                    "checksum": checksum,
                    "carrier": 0,
                })),
                false,
            )
            .await?;
        require(
            data.str_or("file_name", &source.name) == source.name,
            "城通已调整上传文件名，请刷新目录后重试",
        )?;
        let mut id = String::new();
        if data.integer("exists") != 1 && !data.boolean("instant_upload") {
            let url = data.str("uploadUrl");
            let uri = Url::parse(&url).map_err(|_| AppError::new("城通上传地址无效"))?;
            require(
                uri.scheme() == "https"
                    && uri.username().is_empty()
                    && uri.password().is_none()
                    && uri
                        .host_str()
                        .map(|host| host.ends_with(".ctfile.com"))
                        .unwrap_or(false),
                "城通上传地址无效",
            )?;
            let mut random = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut random);
            let hash = md5_hex(&random);
            let address = dart_query(
                &url,
                &[
                    ("hash", hash),
                    ("path", source.name.clone()),
                    ("contentlength", source.size.to_string()),
                ],
            );
            let response = send_upload(
                &self.http,
                &address,
                "PUT",
                source,
                0,
                source.size,
                &Self::headers(),
                None,
                "file",
                Some("application/octet-stream"),
                true,
                false,
                &progress,
            )
            .await?;
            let uploaded = Self::checked(&response)?;
            require(
                uploaded.str("message") == "upload complete"
                    && uploaded.str("name") == source.name
                    && uploaded.integer_or("size", -1) == source.size,
                "城通上传未完整完成，请刷新目录后确认",
            )?;
            let raw_id = uploaded.str("id");
            require(
                Regex::new(r"^[1-9]\d*$").unwrap().is_match(&raw_id),
                "城通上传结果缺少文件标识",
            )?;
            id = format!("f{raw_id}");
        }
        report_progress(&progress, UploadPhase::Finishing, source.size, source.size);
        confirm_upload(
            &self.http,
            || self.list(session, parent, credential),
            &id,
            &source.name,
            source.size,
            true,
        )
        .await
    }
}
