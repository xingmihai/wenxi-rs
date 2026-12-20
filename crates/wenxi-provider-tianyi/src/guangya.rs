//! Port of `lib/data/providers/guangya.dart`, `guangya_login.dart` (protocol
//! helpers), `uploads/guangya_upload.dart`, `token_session.dart` and
//! `personal_cloud.dart`.
//!
//! Simplifications:
//! * `GuangyaPasswordLogin` / `GuangyaSmsLogin` / `GuangyaCaptchaChallenge`
//!   are login UI flows and are not ported; the connector keeps token refresh
//!   and the original "登录已过期/需要验证" errors.  Automatic password re-login
//!   after a refresh failure is therefore not attempted.
//! * Tokens refreshed in memory are cached on the connector keyed by the
//!   original refresh token; without a `CredentialStore` they are not persisted.
//! * The optional `stageCleanup` callback is represented by
//!   `DownloadSpec.cleanup` (`kind: temporary-folder`), like C139.
//! * OSS multipart upload is implemented sequentially rather than with the
//!   Dart `UploadIO.parts` concurrency pool.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use wenxi_core::error::{require, AppError, AppResult, ErrorKind};
use wenxi_core::json::{as_json, objects, Json, JsonExt};
use wenxi_core::models::*;
use wenxi_core::rapid_transfer::{content_md5, RapidTransferFile, RapidTransferResult};
use wenxi_core::uploads::UploadFile;
use wenxi_http::{JsonHttp, RequestBody};

use crate::crypto::md5_hex;
use crate::upload::{confirm_upload, hash_source, oss_upload, HashAlg};
use crate::util::*;

const API: &str = "https://api.guangyapan.com";
const AUTH_API: &str = "https://account.guangyapan.com";
const WEB: &str = "https://www.guangyapan.com";
const CLIENT_ID: &str = "aMe-8VSlkrbQXpUR";

#[derive(Debug)]
struct GErr {
    error: AppError,
    code: String,
}

impl GErr {
    fn new(message: impl Into<String>, code: impl Into<String>) -> Self {
        Self { error: AppError::new(message), code: code.into() }
    }
}

impl From<AppError> for GErr {
    fn from(value: AppError) -> Self {
        Self { error: value, code: String::new() }
    }
}

impl From<GErr> for AppError {
    fn from(value: GErr) -> Self {
        value.error
    }
}

fn accepted(codes: &[&str]) -> HashSet<String> {
    codes.iter().map(|c| c.to_string()).collect()
}

struct GuangyaSession {
    credential: Credential,
    cache_key: String,
}

impl GuangyaSession {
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

pub struct GuangyaConnector {
    http: JsonHttp,
    task_delay: Duration,
    sessions: Mutex<HashMap<String, Credential>>,
    public_device: String,
}

impl GuangyaConnector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            task_delay: Duration::from_millis(750),
            sessions: Mutex::new(HashMap::new()),
            public_device: uuid::Uuid::new_v4().to_string().replace('-', ""),
        }
    }

    pub fn with_task_delay(mut self, delay: Duration) -> Self {
        self.task_delay = delay;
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

    fn account_device(device: &str, sign: &str) -> String {
        if let Some(separator) = sign.find('.') {
            if let Some(tail) = sign.get(separator + 1..separator + 33) {
                if tail.len() == 32 {
                    return tail.to_string();
                }
            }
        }
        device.to_string()
    }

    fn device_headers(device: &str, sign: &str) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("X-Client-Id".to_string(), CLIENT_ID.to_string());
        headers.insert("X-Client-Version".to_string(), "0.0.1".to_string());
        headers.insert(
            "X-Device-Id".to_string(),
            encode_component(&Self::account_device(device, sign)),
        );
        headers.insert(
            "X-Device-Model".to_string(),
            "chrome%2F131.0.0.0".to_string(),
        );
        headers.insert("X-Device-Name".to_string(), "PC-Chrome".to_string());
        if !sign.is_empty() {
            headers.insert(
                "X-Device-Sign".to_string(),
                encode_component(sign),
            );
        }
        headers.insert("X-Os-Version".to_string(), "Win32".to_string());
        headers.insert("X-Platform-Version".to_string(), "1".to_string());
        headers.insert("X-Protocol-Version".to_string(), "301".to_string());
        headers.insert("X-Sdk-Version".to_string(), "9.1.3".to_string());
        headers
    }

    fn headers(&self, session: Option<&GuangyaSession>, account: bool) -> HashMap<String, String> {
        let device = session
            .map(|s| s.field("deviceId"))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| self.public_device.clone());
        let sign = session.map(|s| s.field("deviceSign")).unwrap_or_default();
        let mut headers = HashMap::new();
        headers.insert(
            "Accept".to_string(),
            "application/json, text/plain, */*".to_string(),
        );
        headers.insert("Content-Type".to_string(), "application/json".to_string());
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Origin".to_string(), WEB.to_string());
        headers.insert("Referer".to_string(), format!("{WEB}/"));
        if let Some(session) = session {
            if !session.access().is_empty() {
                headers.insert(
                    "Authorization".to_string(),
                    format!("Bearer {}", session.access()),
                );
            }
        }
        if account {
            for (k, v) in Self::device_headers(&device, &sign) {
                headers.insert(k, v);
            }
        } else {
            headers.insert("did".to_string(), device);
            headers.insert("dt".to_string(), "4".to_string());
            let trace_id = uuid::Uuid::new_v4().to_string().replace('-', "");
            let parent_id = uuid::Uuid::new_v4().to_string().replace('-', "");
            headers.insert(
                "traceparent".to_string(),
                format!("00-{trace_id}-{}-01", &parent_id[..16]),
            );
        }
        headers
    }

    fn unauthorized(response: &wenxi_http::HttpResult, data: &Json) -> bool {
        response.status == 401
            || data.integer("code") == 401
            || data.str("error") == "unauthenticated"
            || regex::Regex::new(
                r"(?i)access\s*token.*(?:invalid|expired)|accessToken.*(?:无效|过期)",
            )
            .unwrap()
            .is_match(&{
                let m = data.str("message");
                if m.is_empty() { data.str("msg") } else { m }
            })
    }

    fn checked(&self, response: &wenxi_http::HttpResult, data: &Json) -> Result<Json, GErr> {
        if Self::unauthorized(response, data) {
            return Err(GErr::from(AppError::login_required(
                "光鸭登录已过期，请重新网页登录",
            )));
        }
        let code = data.str("code");
        let success = response.successful()
            && data.get("success").map(|v| !matches!(v, Value::Bool(false))).unwrap_or(true)
            && data.str("error").is_empty()
            && (code.is_empty() || code == "0");
        let mut message = {
            let m = data.str("msg");
            if !m.is_empty() {
                m
            } else {
                let m = data.str("message");
                if !m.is_empty() {
                    m
                } else {
                    data.str("error_description")
                }
            }
        };
        if message.is_empty() {
            message = match code.as_str() {
                "209" => "光鸭分享提取码错误或缺失".to_string(),
                "200" | "201" | "202" => "光鸭分享已取消、过期或不可访问".to_string(),
                "205" | "206" | "207" | "504" => {
                    "光鸭分享下载受限，请在官网确认该分享的下载权限".to_string()
                }
                "157" => "光鸭网盘空间不足".to_string(),
                _ => format!(
                    "光鸭请求失败（HTTP {}{}）",
                    response.status,
                    if code.is_empty() {
                        String::new()
                    } else {
                        format!("，{code}")
                    }
                ),
            };
        }
        if !success {
            return Err(GErr::new(message, code));
        }
        if data.get("data").map(|v| v.is_object()).unwrap_or(false) {
            Ok(data.obj("data"))
        } else {
            Ok(data.clone())
        }
    }

    fn store_session(&self, session: &GuangyaSession) {
        if let Ok(mut guard) = self.sessions.lock() {
            guard.insert(session.cache_key.clone(), session.credential.clone());
        }
    }

    fn open_session(&self, credential: &Credential) -> GuangyaSession {
        let key = Self::cache_key(credential);
        let mut stored = self
            .sessions
            .lock()
            .ok()
            .and_then(|guard| guard.get(&key).cloned())
            .unwrap_or_else(|| credential.clone());
        let mut changed = false;
        let mut fields = HashMap::new();
        if stored.field("deviceId").is_empty() {
            fields.insert(
                "deviceId".to_string(),
                uuid::Uuid::new_v4().to_string().replace('-', ""),
            );
        }
        if stored.field("deviceSign").is_empty() {
            fields.insert(
                "deviceSign".to_string(),
                format!(
                    "wdi10.{}xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                    uuid::Uuid::new_v4().to_string().replace('-', "")
                ),
            );
        }
        if !fields.is_empty() {
            stored = credential_with_fields(&stored, &fields);
            changed = true;
        }
        let session = GuangyaSession { credential: stored, cache_key: key };
        if changed {
            self.store_session(&session);
        }
        session
    }

    async fn update_session(
        &self,
        session: &mut GuangyaSession,
        fields: HashMap<String, String>,
    ) -> AppResult<()> {
        if let Some(user_id) = fields.get("userId").filter(|v| !v.is_empty()) {
            let previous = session.field("userId");
            require(
                previous.is_empty() || previous == *user_id,
                "光鸭返回的账号不一致，请重新登录",
            )?;
        }
        session.credential = credential_with_fields(&session.credential, &fields);
        self.store_session(session);
        Ok(())
    }

    fn expired(session: &GuangyaSession) -> bool {
        token_expired(
            &session.access(),
            &session.field("expiresAt"),
            now_millis(),
        )
    }

    async fn fresh(
        &self,
        session: &mut GuangyaSession,
        force: bool,
        rejected_access: Option<&str>,
    ) -> Result<(), GErr> {
        if !force && !Self::expired(session) {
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
            return Err(GErr::from(AppError::login_required(
                "光鸭登录已过期，请重新网页登录",
            )));
        }
        self.renew(session).await
    }

    async fn renew(&self, session: &mut GuangyaSession) -> Result<(), GErr> {
        if session.field("autoLoginBlocked") == "1" {
            return Err(GErr::from(AppError::login_required(
                "光鸭自动登录需要验证，请重新登录",
            )));
        }
        self.refresh_token(session).await
    }

    async fn refresh_token(&self, session: &mut GuangyaSession) -> Result<(), GErr> {
        let body = json!({
            "client_id": CLIENT_ID,
            "grant_type": "refresh_token",
            "refresh_token": session.refresh(),
        });
        let mut headers = self.headers(Some(session), true);
        headers.remove("Authorization");
        headers.insert("X-Action".to_string(), "401".to_string());
        let response = self
            .http
            .post_json(&format!("{AUTH_API}/v1/auth/token"), &body, &headers)
            .await?;
        if response.status == 400 || response.status == 401 {
            return Err(GErr::from(AppError::login_required(
                "光鸭登录凭据已失效，请重新网页登录",
            )));
        }
        let data = response.json()?;
        if data.str("error") == "invalid_grant" {
            return Err(GErr::from(AppError::login_required(
                "光鸭登录凭据已失效，请重新网页登录",
            )));
        }
        let checked = self.checked(&response, &data)?;
        let fields = refreshed_token_fields(
            CloudPlatform::Guangya,
            &session.access(),
            &session.refresh(),
            &checked,
            now_millis(),
        )?;
        self.update_session(session, fields).await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn post(
        &self,
        mut session: Option<&mut GuangyaSession>,
        path: &str,
        body: Json,
        read: bool,
        account: bool,
        get: bool,
        accepted_codes: &HashSet<String>,
    ) -> Result<Json, GErr> {
        if let Some(session) = session.as_deref_mut() {
            self.fresh(session, false, None).await?;
        }
        for attempt in 0..2 {
            let access = session.as_deref().map(|s| s.access()).unwrap_or_default();
            let headers = self.headers(session.as_deref(), account);
            let url = format!("{}{path}", if account { AUTH_API } else { API });
            let response = if get {
                self.http.request("GET", &url, None, &headers, false, None).await?
            } else {
                self.http
                    .request(
                        "POST",
                        &url,
                        Some(RequestBody::Text(Value::Object(body.clone()).to_string())),
                        &headers,
                        true,
                        Some("application/json;charset=UTF-8"),
                    )
                    .await?
            };
            let _ = read;
            let data = match response.json() {
                Ok(data) => data,
                Err(error) => {
                    if response.status != 401 {
                        return Err(GErr::from(error));
                    }
                    Json::new()
                }
            };
            if Self::unauthorized(&response, &data)
                && session.is_some()
                && attempt == 0
            {
                let session = session.as_deref_mut().unwrap();
                self.fresh(session, true, Some(&access)).await?;
                continue;
            }
            if response.successful() && accepted_codes.contains(&data.str("code")) {
                let mut result = data.obj("data");
                result.insert("_uploadCode".to_string(), json!(data.str("code")));
                return Ok(result);
            }
            return self.checked(&response, &data);
        }
        Err(GErr::from(AppError::login_required(
            "光鸭登录已失效，请重新网页登录",
        )))
    }

    async fn session(&self, credential: &Credential) -> Result<GuangyaSession, GErr> {
        let mut session = self.open_session(credential);
        self.fresh(&mut session, false, None).await?;
        Ok(session)
    }

    async fn account_internal(&self, credential: &Credential) -> AppResult<CloudAccount> {
        let mut session = self.session(credential).await?;
        let data = self
            .post(
                Some(&mut session),
                "/v1/user/me",
                Json::new(),
                true,
                true,
                true,
                &accepted(&[]),
            )
            .await?;
        let user = {
            let v = first_nonempty(&data, &["sub", "user_id"]);
            if v.is_empty() {
                data.str("userId")
            } else {
                v
            }
        };
        require(!user.is_empty(), "光鸭未返回有效账号信息，请重新登录")?;
        let mut fields = HashMap::new();
        fields.insert("userId".to_string(), user);
        self.update_session(&mut session, fields).await?;
        let assets = self
            .post(
                Some(&mut session),
                "/assets/v1/get_assets",
                Json::new(),
                true,
                false,
                false,
                &accepted(&[]),
            )
            .await?;
        let total = assets.str("totalSpaceSize").parse::<i64>().ok();
        let used = if assets.contains_key("usedSpaceSize") {
            assets.str("usedSpaceSize").parse::<i64>().ok()
        } else {
            Some(0)
        };
        require(
            total.map(|v| v >= 0).unwrap_or(false) && used.map(|v| v >= 0).unwrap_or(false),
            "光鸭未返回有效容量信息，请稍后刷新",
        )?;
        let nickname = {
            let names = [
                data.str("nickname"),
                data.str("nick_name"),
                data.str("name"),
                data.str("username"),
                session.field("nickname"),
            ];
            names
                .into_iter()
                .find(|v| !v.is_empty())
                .unwrap_or_else(|| "光鸭用户".to_string())
        };
        Ok(CloudAccount::new(nickname, used.unwrap_or(0), total.unwrap_or(0)))
    }

    fn parent(id: &str) -> String {
        if matches!(id, "root" | "0" | "/" | "guangya_root") {
            String::new()
        } else {
            id.to_string()
        }
    }

    async fn share_access(&self, session: &BrowseSession) -> Result<String, GErr> {
        let id = {
            let v = session.meta("shareId");
            if v.is_empty() {
                session
                    .source_link
                    .as_ref()
                    .and_then(|l| l.share_id.clone())
                    .unwrap_or_default()
            } else {
                v
            }
        };
        require(!id.is_empty(), "光鸭分享信息缺失，请重新解析")?;
        let code = session
            .source_link
            .as_ref()
            .and_then(|l| l.passcode.clone())
            .unwrap_or_else(|| session.meta("passcode"));
        let body = as_json(&json!({"shareId": id, "code": code}));
        let data = self
            .post(
                None,
                "/userres/v1/get_share_access_token",
                body,
                true,
                false,
                false,
                &accepted(&[]),
            )
            .await?;
        let token = {
            let v = data.str("accessToken");
            if v.is_empty() {
                data.str("access_token")
            } else {
                v
            }
        };
        require(!token.is_empty(), "光鸭未返回分享凭据，请检查提取码")?;
        Ok(token)
    }

    #[allow(clippy::too_many_arguments)]
    fn file(data: &Json, parent: &str, share: bool) -> AppResult<CloudFile> {
        fn first(data: &Json, names: &[&str]) -> String {
            for name in names {
                let value = data.str(name);
                if !value.is_empty() {
                    return value;
                }
            }
            String::new()
        }
        let id = first(data, &["fileId", "file_id", "id", "resId", "resourceId"]);
        let name = first(data, &["fileName", "name", "filename", "dirName", "title"]);
        let file_type = first(data, &["type", "fileType"]).to_lowercase();
        let res_type = first(data, &["resType", "res_type"]);
        let directory = res_type == "2"
            || (res_type != "1"
                && (["isDir", "isdir", "dir", "isFolder", "folder"]
                    .iter()
                    .any(|key| data.boolean(key))
                    || !data.str("dirName").is_empty()
                    || matches!(file_type.as_str(), "folder" | "dir" | "directory" | "0")
                    || (!regex::Regex::new(r"\.[a-zA-Z0-9]{1,16}$")
                        .unwrap()
                        .is_match(&name)
                        && first(data, &["dirType", "dir_type"]) == "1")));
        let mut checksum = cloud_checksum(
            &first(data, &["contentHashAlgorithm", "content_hash_name"]),
            &first(data, &["contentHash", "content_hash"]),
        );
        for kind in ["sha1", "md5", "sha256"] {
            if checksum.0.is_some() {
                break;
            }
            checksum = cloud_checksum(kind, &data.str(kind));
        }
        let modified = first(
            data,
            &[
                "updatedAt",
                "updateAt",
                "updated_at",
                "updateTime",
                "mtime",
                "utime",
                "createdAt",
                "createTime",
                "ctime",
            ],
        );
        require(!id.is_empty() && !name.is_empty(), "光鸭返回的文件信息不完整")?;
        let parent_id = if share {
            parent.to_string()
        } else {
            let v = first(data, &["parentId", "parentFileId", "parent_id"]);
            if v.is_empty() { parent.to_string() } else { v }
        };
        let size = data.integer_or(
            "fileSize",
            data.integer_or("size", data.integer("file_size")),
        );
        let thumbnail = first(data, &["thumbnail", "thumbnailUrl", "thumbnailURL", "cover"]);
        let mut file = CloudFile::new(id, name)
            .size(size)
            .directory(directory)
            .parent(parent_id)
            .modified(personal_cloud_date(&modified))
            .thumbnail(thumbnail);
        if let (Some(kind), Some(value)) = (checksum.0, checksum.1) {
            file = file.hash(kind, value);
        }
        Ok(file)
    }

    async fn wait_task(
        &self,
        result: &Json,
        session: &mut GuangyaSession,
    ) -> Result<(), GErr> {
        let id = result.str("taskId");
        if id.is_empty() {
            return Ok(());
        }
        for _ in 0..80 {
            tokio::time::sleep(self.task_delay).await;
            let data = self
                .post(
                    Some(session),
                    "/userres/v1/get_task_status",
                    as_json(&json!({"taskId": id})),
                    true,
                    false,
                    false,
                    &accepted(&[]),
                )
                .await?;
            let status = data.integer_or("status", -1);
            let detail = data.obj("detail");
            if status == 2 || status == 3 {
                let message = {
                    let m = detail.str("msg");
                    if m.is_empty() {
                        "光鸭文件操作失败，请刷新列表后重试".to_string()
                    } else {
                        m
                    }
                };
                require(status == 2 && detail.integer("code") == 0, message)?;
                return Ok(());
            }
            require(
                status == 0 || status == 1,
                "光鸭返回的任务状态无效，请刷新列表确认",
            )?;
        }
        Err(GErr::from(AppError::new(
            "光鸭操作仍在处理中，请稍后刷新列表确认结果",
        )))
    }

    fn check_personal(session: &BrowseSession) -> AppResult<()> {
        require(session.can_manage_files(), "请在个人网盘中执行此操作")?;
        Ok(())
    }

    async fn share_download(
        &self,
        share: &BrowseSession,
        source: &CloudFile,
        session: GuangyaSession,
    ) -> AppResult<DownloadSpec> {
        let personal = BrowseSession::new(
            CloudPlatform::Guangya,
            BrowseMode::Personal,
            "我的光鸭云盘",
            "root",
        );
        let name = format!("AsterLink临时转存_{}", uuid::Uuid::new_v4());
        let folder = self
            .create_folder(&personal, "root", &name, &session.credential)
            .await?;
        let cleanup = DownloadCleanup {
            url: String::new(),
            method: "POST".to_string(),
            body: None,
            action: Some(as_json(&json!({
                "kind": "temporary-folder",
                "platform": "Guangya",
                "accountRevision": session.credential.updated_at,
                "folderId": folder.id,
                "name": name,
            }))),
            headers: HashMap::new(),
        };
        let outcome: AppResult<DownloadSpec> = async {
            self.save_share(share, std::slice::from_ref(source), &folder.id, &session.credential)
                .await?;
            let mut copied: Option<CloudFile> = None;
            for _ in 0..30 {
                let files = self
                    .list(&personal, &folder.id, Some(&session.credential))
                    .await?;
                let matches: Vec<CloudFile> = files
                    .into_iter()
                    .filter(|f| !f.is_directory && f.name == source.name)
                    .collect();
                require(
                    matches.len() <= 1,
                    "光鸭临时目录出现同名文件，无法确定下载目标",
                )?;
                if let Some(file) = matches.into_iter().next() {
                    require(
                        source.size <= 0 || file.size == source.size,
                        "光鸭转存文件大小不一致",
                    )?;
                    if source.hash_value.is_some()
                        && file.hash_value.is_some()
                        && source.hash_type == file.hash_type
                    {
                        require(
                            source.hash_value == file.hash_value,
                            "光鸭转存文件校验信息不一致",
                        )?;
                    }
                    copied = Some(file);
                    break;
                }
                tokio::time::sleep(self.task_delay).await;
            }
            let Some(copied) = copied else {
                return Err(AppError::new(
                    "光鸭转存已提交，目标文件暂不可见，请稍后重试",
                ));
            };
            let mut spec = self
                .download(&personal, &copied, Some(&session.credential))
                .await?;
            spec.file_name = source.name.clone();
            spec.cleanup = Some(cleanup);
            Ok(spec)
        }
        .await;
        if outcome.is_err() {
            // Best-effort cleanup of the temporary folder created above.
            let _ = self
                .delete(&personal, std::slice::from_ref(&folder), &session.credential)
                .await;
        }
        outcome
    }
}

#[async_trait]
impl CloudConnector for GuangyaConnector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Guangya
    }

    fn provides_transfer_md5(&self) -> bool {
        true
    }

    fn can_rapid_transfer_to(&self, session: &BrowseSession) -> bool {
        session.can_manage_files()
    }

    async fn rapid_transfer(
        &self,
        session: &BrowseSession,
        parent: &str,
        file: &RapidTransferFile,
        credential: &Credential,
    ) -> AppResult<RapidTransferResult> {
        Self::check_personal(session)?;
        cloud_filename(&file.name)?;
        let mut owner = self.session(credential).await?;
        let pre = self
            .post(
                Some(&mut owner),
                "/nd.bizuserres.s/v1/get_res_center_token",
                as_json(&json!({
                    "capacity": 2,
                    "name": file.name,
                    "parentId": Self::parent(parent),
                    "res": {"fileSize": file.size, "md5": file.md5},
                })),
                false,
                false,
                false,
                &accepted(&["156"]),
            )
            .await?;
        if pre.str("_uploadCode") != "156" {
            return Ok(RapidTransferResult::missed());
        }
        let task_id = pre.str("taskId");
        require(!task_id.is_empty(), "光鸭秒传回执缺少任务信息")?;
        for _ in 0..30 {
            let result = self
                .post(
                    Some(&mut owner),
                    "/nd.bizuserres.s/v1/file/get_info_by_task_id",
                    as_json(&json!({"taskId": task_id})),
                    true,
                    false,
                    false,
                    &accepted(&["145", "146", "147", "155", "163"]),
                )
                .await?;
            let id = result.str("fileId");
            if !id.is_empty() {
                let files = self.list(session, parent, Some(credential)).await?;
                let matched: Vec<CloudFile> = files
                    .into_iter()
                    .filter(|f| {
                        f.id == id
                            && !f.is_directory
                            && f.name == file.name
                            && f.size == file.size
                    })
                    .collect();
                require(
                    matched.len() == 1
                        && content_md5(matched[0].hash_value.as_deref())
                            == Some(file.md5.clone()),
                    "光鸭秒传结果未能确认，请刷新目标目录",
                )?;
                return Ok(RapidTransferResult::reused(id));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let mut error = AppError::new("光鸭仍在确认秒传结果，请稍后继续任务")
            .kind(ErrorKind::RapidTransferUnavailable);
        error.may_have_saved = false;
        Err(error)
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        self.account_internal(credential).await
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        _credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        let Some(share_id) = link.share_id.clone().filter(|v| !v.is_empty()) else {
            return Err(AppError::new("光鸭分享链接无效"));
        };
        let data = self
            .post(
                None,
                "/userres/v1/get_share_summary",
                as_json(&json!({"shareId": share_id})),
                true,
                false,
                false,
                &accepted(&[]),
            )
            .await?;
        let title = {
            let t = data.str("title");
            if !t.is_empty() {
                t
            } else {
                let s = data.str("shareName");
                if !s.is_empty() { s } else { "光鸭分享".to_string() }
            }
        };
        let mut session =
            BrowseSession::new(CloudPlatform::Guangya, BrowseMode::Share, title, "root");
        session = session.with_link(link.clone());
        session.metadata.insert("shareId".to_string(), share_id);
        session.metadata.insert(
            "passcode".to_string(),
            link.passcode.clone().unwrap_or_default(),
        );
        self.share_access(&session).await?;
        Ok(session)
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        self.session(credential).await?;
        Ok(BrowseSession::new(
            CloudPlatform::Guangya,
            BrowseMode::Personal,
            "我的光鸭云盘",
            "root",
        ))
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        let share = session.mode == BrowseMode::Share;
        if !share && credential.is_none() {
            return Err(AppError::login_required("请先登录光鸭云盘"));
        }
        let mut owner = if share {
            None
        } else {
            Some(self.session(credential.unwrap()).await?)
        };
        let token = if share {
            self.share_access(session).await?
        } else {
            String::new()
        };
        let mut result: Vec<CloudFile> = Vec::new();
        let mut ids = HashSet::new();
        let mut cursors = HashSet::new();
        let mut cursor: Option<Value> = None;
        for page in 0..1000_i64 {
            let mut body = json!({
                "parentId": Self::parent(parent_id),
                "pageSize": 100,
                "orderBy": 0,
                "sortType": 0,
            });
            if share {
                body["accessToken"] = json!(token);
                if let Some(cursor) = &cursor {
                    body["cursor"] = cursor.clone();
                }
            } else {
                body["page"] = json!(page);
            }
            let data = self
                .post(
                    owner.as_mut(),
                    if share {
                        "/userres/v1/get_share_page_files_list"
                    } else {
                        "/userres/v1/file/get_file_list"
                    },
                    as_json(&body),
                    true,
                    false,
                    false,
                    &accepted(&[]),
                )
                .await?;
            let raw = data
                .get("list")
                .or_else(|| data.get("items"))
                .or_else(|| data.get("files"))
                .or_else(|| data.get("records"))
                .or_else(|| data.get("content"))
                .cloned();
            if raw.is_none() && data.is_empty() && page == 0 && !share {
                return Ok(Vec::new());
            }
            let raw = raw.ok_or_else(|| AppError::new("光鸭未返回有效文件列表，请重试"))?;
            let array = raw
                .as_array()
                .ok_or_else(|| AppError::new("光鸭未返回有效文件列表，请重试"))?;
            let entries = objects(&raw);
            require(
                entries.len() == array.len(),
                "光鸭文件列表包含无效项目，请重试",
            )?;
            let mut added = 0;
            for item in &entries {
                let value = Self::file(item, parent_id, share)?;
                if ids.insert(value.id.clone()) {
                    added += 1;
                    result.push(value);
                }
            }
            if share {
                let next = data.get("cursor").cloned();
                let next_text = data.str("cursor");
                let next_offset = next_text.parse::<i64>().ok();
                let more = if data.contains_key("hasMore") {
                    data.boolean("hasMore")
                } else if data.contains_key("total") {
                    next_offset.unwrap_or(result.len() as i64) < data.integer("total")
                } else {
                    entries.len() >= 100 && !next_text.is_empty()
                };
                if !more {
                    return Ok(result);
                }
                let previous_offset = cursor
                    .as_ref()
                    .and_then(|v| match v {
                        Value::String(s) => s.parse::<i64>().ok(),
                        Value::Number(n) => n.as_i64(),
                        _ => None,
                    })
                    .unwrap_or(0);
                require(
                    !next_text.is_empty()
                        && cursors.insert(next_text.clone())
                        && match next_offset {
                            Some(offset) => offset > previous_offset,
                            None => added > 0,
                        },
                    "光鸭分享分页异常，请重试",
                )?;
                cursor = next;
            } else {
                let total = data.integer_or("total", data.integer("totalCount"));
                require(
                    !entries.is_empty() || total <= result.len() as i64,
                    "光鸭文件列表分页不完整，请刷新重试",
                )?;
                if (total > 0 && result.len() as i64 >= total)
                    || (total == 0 && entries.len() < 100)
                {
                    return Ok(result);
                }
                require(added > 0, "光鸭文件列表分页重复，请重试")?;
            }
        }
        Err(AppError::new("光鸭目录项目过多，请分目录打开"))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        require(
            !file.is_directory && !file.id.is_empty(),
            "请选择要下载的文件",
        )?;
        let share = session.mode == BrowseMode::Share;
        if !share && credential.is_none() {
            return Err(AppError::login_required("请先登录光鸭云盘"));
        }
        let mut owner = if let Some(credential) = credential {
            Some(self.session(credential).await?)
        } else {
            None
        };
        let mut body = as_json(&json!({"fileId": file.id}));
        if share {
            body.insert("accessToken".to_string(), json!(self.share_access(session).await?));
        }
        let data = match self
            .post(
                owner.as_mut(),
                if share {
                    "/userres/v1/get_share_download_url"
                } else {
                    "/userres/v1/get_res_download_url"
                },
                body,
                true,
                false,
                false,
                &accepted(&[]),
            )
            .await
        {
            Ok(data) => data,
            Err(error) if share && error.code == "207" => {
                let Some(owner) = owner else {
                    return Err(AppError::login_required(
                        "该光鸭分享需登录并转存后下载，请先登录光鸭云盘",
                    ));
                };
                return self.share_download(session, file, owner).await;
            }
            Err(error) => return Err(AppError::from(error)),
        };
        let url = {
            let mut value = String::new();
            for key in [
                "signedURL",
                "signedUrl",
                "downloadUrl",
                "download_url",
                "url",
                "cdnUrl",
            ] {
                value = data.str(key);
                if !value.is_empty() {
                    break;
                }
            }
            value
        };
        let url = checked_cloud_url(&url, "光鸭未返回有效下载地址，请确认下载权限")?;
        let size = if file.size > 0 {
            file.size
        } else {
            data.integer("size")
        };
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), DESKTOP_UA.to_string());
        headers.insert("Referer".to_string(), format!("{WEB}/"));
        Ok(DownloadSpec {
            url,
            file_name: file.name.clone(),
            expected_size: size,
            checksum_type: file.hash_type.clone(),
            checksum_value: file.hash_value.clone(),
            headers,
            profile: Some("guangya".to_string()),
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
        Self::check_personal(session)?;
        cloud_filename(name)?;
        let mut owner = self.session(credential).await?;
        let data = self
            .post(
                Some(&mut owner),
                "/userres/v1/file/create_dir",
                as_json(&json!({
                    "parentId": Self::parent(parent),
                    "dirName": name,
                    "failIfNameExist": true,
                })),
                false,
                false,
                false,
                &accepted(&[]),
            )
            .await?;
        let id = {
            let v = data.str("fileId");
            if v.is_empty() { data.str("id") } else { v }
        };
        require(
            !id.is_empty() && data.str("resType") != "1",
            "光鸭未创建文件夹，请检查是否存在同名文件",
        )?;
        let mut map = data.clone();
        if map.str("fileName").is_empty() {
            map.insert("fileName".to_string(), json!(name));
        }
        map.insert("resType".to_string(), json!("2"));
        Self::file(&map, parent, false)
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<wenxi_core::uploads::UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        Self::check_personal(session)?;
        cloud_filename(&source.name)?;
        let mut owner = self.session(credential).await?;
        let md5 = hash_source(source, 0, source.size, HashAlg::Md5, &on_progress).await?;
        let pre = self
            .post(
                Some(&mut owner),
                "/nd.bizuserres.s/v1/get_res_center_token",
                as_json(&json!({
                    "capacity": 2,
                    "name": source.name,
                    "parentId": Self::parent(parent),
                    "res": {"fileSize": source.size, "md5": md5},
                })),
                false,
                false,
                false,
                &accepted(&["156"]),
            )
            .await?;
        let task_id = pre.str("taskId");
        require(!task_id.is_empty(), "光鸭未创建上传任务")?;
        if pre.str("_uploadCode") != "156" {
            let creds = pre.obj("creds");
            let field = |key: &str| {
                let v = pre.str(key);
                if v.is_empty() { creds.str(key) } else { v }
            };
            let endpoint = {
                let v = pre.str("fullEndPoint");
                if v.is_empty() { pre.str("endPoint") } else { v }
            };
            oss_upload(
                &self.http,
                source,
                &endpoint,
                &pre.str("bucketName"),
                &pre.str("objectPath"),
                &field("accessKeyID"),
                &field("secretAccessKey"),
                &field("sessionToken"),
                &on_progress,
            )
            .await?;
        }
        upload_progress(
            &on_progress,
            wenxi_core::uploads::UploadPhase::Finishing,
            source.size,
            source.size,
        );
        for _ in 0..180 {
            let result = self
                .post(
                    Some(&mut owner),
                    "/nd.bizuserres.s/v1/file/get_info_by_task_id",
                    as_json(&json!({"taskId": task_id})),
                    true,
                    false,
                    false,
                    &accepted(&["145", "146", "147", "155", "163"]),
                )
                .await?;
            let id = result.str("fileId");
            if !id.is_empty() {
                return confirm_upload(
                    || async { self.list(session, parent, Some(credential)).await },
                    &id,
                    &source.name,
                    source.size,
                    None,
                    None,
                    &on_progress,
                )
                .await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Err(AppError::new("光鸭正在校验上传内容，请稍后刷新列表"))
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_personal(session)?;
        cloud_filename(name)?;
        let mut owner = self.session(credential).await?;
        let result = self
            .post(
                Some(&mut owner),
                "/userres/v1/file/rename",
                as_json(&json!({"fileId": file.id, "newName": name})),
                false,
                false,
                false,
                &accepted(&[]),
            )
            .await?;
        self.wait_task(&result, &mut owner).await?;
        Ok(())
    }

    async fn move_file(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_personal(session)?;
        if files.is_empty() {
            return Ok(());
        }
        require(
            !files.iter().any(|f| f.is_directory && f.id == target),
            "不能移动到文件夹自身",
        )?;
        let mut owner = self.session(credential).await?;
        let result = self
            .post(
                Some(&mut owner),
                "/userres/v1/file/move_file",
                as_json(&json!({
                    "fileIds": files.iter().map(|f| f.id.clone()).collect::<Vec<_>>(),
                    "parentId": Self::parent(target),
                })),
                false,
                false,
                false,
                &accepted(&[]),
            )
            .await?;
        self.wait_task(&result, &mut owner).await?;
        Ok(())
    }

    async fn delete(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_personal(session)?;
        if files.is_empty() {
            return Ok(());
        }
        require(
            files.iter().all(|f| !Self::parent(&f.id).is_empty()),
            "不能删除网盘根目录",
        )?;
        let mut owner = self.session(credential).await?;
        let result = self
            .post(
                Some(&mut owner),
                "/userres/v1/file/delete_file",
                as_json(&json!({
                    "fileIds": files.iter().map(|f| f.id.clone()).collect::<Vec<_>>(),
                })),
                false,
                false,
                false,
                &accepted(&[]),
            )
            .await?;
        self.wait_task(&result, &mut owner).await?;
        Ok(())
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        Self::check_personal(session)?;
        require(!files.is_empty(), "请先选择文件")?;
        let mut owner = self.session(credential).await?;
        let passcode = options.passcode.clone().unwrap_or_default();
        let data = self
            .post(
                Some(&mut owner),
                "/userres/v1/share_file",
                as_json(&json!({
                    "fileIds": files.iter().map(|f| f.id.clone()).collect::<Vec<_>>(),
                    "title": options.title.clone(),
                    "validateDuration": options.expiry_days.unwrap_or(0),
                    "shareType": if passcode.is_empty() { 0 } else { 1 },
                    "code": passcode,
                    "autoFillCode": false,
                    "trafficLimit": "0",
                    "maxRestoreCount": 0,
                    "downloadType": 1,
                })),
                false,
                false,
                false,
                &accepted(&[]),
            )
            .await?;
        let id = {
            let v = data.str("shareId");
            if v.is_empty() { data.str("id") } else { v }
        };
        let url = {
            let v = data.str("shareUrl");
            if !v.is_empty() {
                v
            } else if id.is_empty() {
                String::new()
            } else {
                format!("{WEB}/s/{id}")
            }
        };
        let url = checked_cloud_url(&url, "光鸭未返回分享链接")?;
        let code = {
            let v = data.str("code");
            if v.is_empty() {
                options.passcode.clone().unwrap_or_default()
            } else {
                v
            }
        };
        Ok(ShareCreation::new(url, code, options.title.clone()))
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        require(session.mode == BrowseMode::Share, "请先打开分享链接")?;
        if files.is_empty() {
            return Ok(());
        }
        let token = self.share_access(session).await?;
        let mut owner = self.session(credential).await?;
        let result = self
            .post(
                Some(&mut owner),
                "/userres/v1/restore_share",
                as_json(&json!({
                    "accessToken": token,
                    "fileIds": files.iter().map(|f| f.id.clone()).collect::<Vec<_>>(),
                    "parentId": Self::parent(target),
                })),
                false,
                false,
                false,
                &accepted(&[]),
            )
            .await?;
        self.wait_task(&result, &mut owner).await?;
        Ok(())
    }
}

#[allow(dead_code)]
fn _md5_marker() -> String {
    md5_hex(b"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::json::as_json;

    #[test]
    fn device_headers_use_sign_tail() {
        let sign = "wdi10.0123456789abcdef0123456789abcdefxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
        assert_eq!(
            GuangyaConnector::account_device("device", sign),
            "0123456789abcdef0123456789abcdef"
        );
        let headers = GuangyaConnector::device_headers("device", sign);
        assert_eq!(headers.get("X-Client-Id").unwrap(), CLIENT_ID);
        assert_eq!(
            headers.get("X-Device-Id").unwrap(),
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(headers.get("X-Sdk-Version").unwrap(), "9.1.3");
    }

    #[test]
    fn file_parses_share_parent_and_checksum() {
        let data = as_json(&json!({
            "fileId": "f1",
            "fileName": "video.mp4",
            "fileSize": "123",
            "resType": "1",
            "contentHashAlgorithm": "MD5",
            "contentHash": "ABCDEF0123456789ABCDEF0123456789",
            "parentId": "secret-parent"
        }));
        let file = GuangyaConnector::file(&data, "p1", true).unwrap();
        assert_eq!(file.id, "f1");
        assert_eq!(file.size, 123);
        assert!(!file.is_directory);
        assert_eq!(file.parent_id, "p1");
        assert_eq!(file.hash_type.as_deref(), Some("md5"));
        assert_eq!(
            file.hash_value.as_deref(),
            Some("abcdef0123456789abcdef0123456789")
        );
    }

    #[test]
    fn file_detects_directory_by_res_type() {
        let data = as_json(&json!({
            "fileId": "d1",
            "title": "folder",
            "resType": "2"
        }));
        let file = GuangyaConnector::file(&data, "root", false).unwrap();
        assert!(file.is_directory);
        assert_eq!(file.name, "folder");
    }

    #[test]
    fn parent_mapping_normalizes_roots() {
        assert_eq!(GuangyaConnector::parent("root"), "");
        assert_eq!(GuangyaConnector::parent("0"), "");
        assert_eq!(GuangyaConnector::parent("/"), "");
        assert_eq!(GuangyaConnector::parent("guangya_root"), "");
        assert_eq!(GuangyaConnector::parent("abc"), "abc");
    }
}
