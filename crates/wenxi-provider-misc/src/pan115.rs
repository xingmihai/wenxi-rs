//! 115 网盘 connector. Port of `lib/data/providers/pan115.dart`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{AsyncGate, Json, JsonExt};
use wenxi_core::links::LinkParser;
use wenxi_core::models::{
    BrowseMode, BrowseSession, CloudAccount, CloudConnector, CloudFile, CloudPlatform, Credential,
    DownloadSpec, ParsedLink, ShareCreation, ShareOptions,
};
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgress, UploadProgressCallback};
use wenxi_http::{headers as http_headers, HttpResult, HttpUpload, JsonHttp, RequestBody};

use crate::helpers::{
    checked_cloud_url, cloud_checksum, cloud_file_name, json_form, json_query, plausible_pan115,
    report_progress, upload_stream, value_to_text, StringExt, DESKTOP_UA,
};
use crate::pan115_crypto::Pan115Cipher;

const API: &str = "https://webapi.115.com";
const SHARE_API: &str = "https://115cdn.com/webapi";
const SHARE_UA_SUFFIX: &str = " 115Browser/27.0.5.7";

pub type CipherFactory = Arc<dyn Fn() -> Pan115Cipher + Send + Sync>;

/// `Pan115Connector`.
pub struct Pan115Connector {
    http: JsonHttp,
    cipher_factory: CipherFactory,
    mutations: AsyncGate,
}

impl Pan115Connector {
    pub fn new(http: JsonHttp) -> Self {
        Self {
            http,
            cipher_factory: Arc::new(Pan115Cipher::new),
            mutations: AsyncGate::new(),
        }
    }

    pub fn with_cipher_factory(http: JsonHttp, factory: CipherFactory) -> Self {
        Self {
            http,
            cipher_factory: factory,
            mutations: AsyncGate::new(),
        }
    }

    fn share_ua() -> String {
        format!("{DESKTOP_UA}{SHARE_UA_SUFFIX}")
    }

    fn headers(&self, credential: Option<&Credential>) -> AppResult<HashMap<String, String>> {
        let Some(c) = credential else {
            return Err(AppError::login_required("请先登录 115 网盘"));
        };
        if !plausible_pan115(&c.primary()) {
            return Err(AppError::login_required("请先登录 115 网盘"));
        }
        Ok(http_headers(&[
            ("User-Agent", DESKTOP_UA),
            ("Referer", "https://115.com/"),
            ("Cookie", c.primary().as_str()),
        ]))
    }

    fn checked(&self, response: &HttpResult) -> AppResult<Json> {
        if response.status == 401 {
            return Err(AppError::login_required("115 登录已失效，请重新网页登录"));
        }
        require(
            response.successful(),
            format!("115 请求失败（HTTP {}），请稍后重试", response.status),
        )?;
        let data = response
            .json()
            .map_err(|_| AppError::new("115 返回了验证页面，请在网页登录中完成验证后重试"))?;
        let code = data.integer_or("errno", data.integer_or("errNo", data.integer("code")));
        let message = data
            .str("error")
            .if_empty(data.str("errmsg"))
            .if_empty(data.str("message"));
        let state = data.boolean("state");
        let login_message = Regex::new(r"未登录|请.*登录|登录.*失效").unwrap();
        if matches!(code, 99 | 401 | 990001) || (!state && login_message.is_match(&message)) {
            return Err(AppError::login_required("115 登录已失效，请重新网页登录"));
        }
        if !state {
            if code == 4_100_001 || message.contains("同意分享协议") {
                return Err(AppError::new("请先在 115 官网同意分享协议，再返回创建分享"));
            }
            if Regex::new(r"提取码|访问码|密码|口令").unwrap().is_match(&message) {
                return Err(AppError::new("115 提取码错误或缺失，请检查后重试"));
            }
            if Regex::new(r"取消|过期|不存在").unwrap().is_match(&message) {
                return Err(AppError::new(
                    "115 文件或分享已失效，请刷新或重新获取分享链接",
                ));
            }
            if Regex::new(r"频繁|验证|风控").unwrap().is_match(&message) {
                return Err(AppError::new(
                    "115 请求受限，请稍后重试或在官方网页完成验证",
                ));
            }
        }
        require(
            state,
            format!("115 请求未成功（{code}），请检查登录状态、提取码或官方网页中的限制提示"),
        )?;
        Ok(data)
    }

    async fn request(
        &self,
        url: &str,
        credential: Option<&Credential>,
        body: Option<&Json>,
        params: &Json,
        user_agent: Option<&str>,
    ) -> AppResult<HttpResult> {
        self.http.checkpoint()?;
        let method = if body.is_some() { "POST" } else { "GET" };
        let full_url = json_query(url, params);
        let mut request_headers = self.headers(credential)?;
        if let Some(ua) = user_agent {
            request_headers.insert("User-Agent".to_string(), ua.to_string());
        }
        let response = match body {
            Some(body) => {
                self.http
                    .request(
                        method,
                        &full_url,
                        Some(RequestBody::Text(json_form(body))),
                        &request_headers,
                        false,
                        Some("application/x-www-form-urlencoded"),
                    )
                    .await?
            }
            None => {
                self.http
                    .request(method, &full_url, None, &request_headers, false, None)
                    .await?
            }
        };
        self.http.checkpoint()?;
        Ok(response)
    }

    async fn call(
        &self,
        path: &str,
        credential: Option<&Credential>,
        body: Option<&Json>,
        params: &Json,
    ) -> AppResult<Json> {
        let url = if path == "/share/snap" {
            format!("{SHARE_API}{path}")
        } else {
            format!("{API}{path}")
        };
        let response = self
            .request(&url, credential, body, params, None)
            .await?;
        self.checked(&response)
    }

    async fn account_pair(&self, credential: &Credential) -> AppResult<(String, CloudAccount)> {
        let nav = self
            .request(
                "https://my.115.com/?ct=ajax&ac=nav",
                Some(credential),
                None,
                &Json::new(),
                None,
            )
            .await?;
        let user = self.checked(&nav)?.obj("data");
        let uid = user.str("user_id");
        require(
            Regex::new(r"^\d+$").unwrap().is_match(&uid),
            "115 未返回账号身份，请重新登录",
        )?;
        let pairs = crate::helpers::cookie_pairs(&credential.primary());
        let cookie_uid = pairs
            .get("UID")
            .map(|v| v.split('_').next().unwrap_or("").to_string())
            .ok_or_else(|| AppError::login_required("请先登录 115 网盘"))?;
        require(
            uid == cookie_uid,
            "115 返回的账号与当前登录不一致，请重新登录",
        )?;
        let info = self
            .call("/files/index_info", Some(credential), None, &Json::new())
            .await?
            .obj("data")
            .obj("space_info");
        let used = Self::space_bytes(&info, "all_use")?;
        let total = Self::space_bytes(&info, "all_total")?;
        let nickname = user
            .str("user_name")
            .if_empty(user.str("nick_name"))
            .if_empty(format!("115 用户 {uid}"));
        Ok((uid, CloudAccount::new(nickname, used, total)))
    }

    fn space_bytes(info: &Json, key: &str) -> AppResult<i64> {
        let raw = info.obj(key).get("size").cloned().unwrap_or(Value::Null);
        let value: f64 = value_to_text(&raw)
            .trim()
            .parse()
            .map_err(|_| AppError::new("115 容量信息无效"))?;
        require(
            value.is_finite() && value >= 0.0 && value <= 9_223_372_036_854_775_807.0,
            "115 容量信息无效",
        )?;
        Ok(value as i64)
    }

    fn session(&self, s: &BrowseSession) -> AppResult<()> {
        require(
            s.platform == CloudPlatform::Pan115,
            "115 文件来源不匹配",
        )
    }

    fn check_id(value: &str) -> AppResult<()> {
        require(
            Regex::new(r"^\d+$").unwrap().is_match(value),
            "115 文件或目录标识无效",
        )
    }

    fn share_params(&self, s: &BrowseSession) -> AppResult<Json> {
        self.session(s)?;
        let code = s.meta("shareCode");
        require(
            s.mode == BrowseMode::Share
                && !code.is_empty()
                && code.chars().all(|c| c.is_ascii_alphanumeric()),
            "115 分享信息已失效，请重新解析",
        )?;
        let mut map = Json::new();
        map.insert("share_code".to_string(), json!(code));
        map.insert("receive_code".to_string(), json!(s.meta("receiveCode")));
        Ok(map)
    }

    fn personal(s: &BrowseSession) -> AppResult<()> {
        require(
            s.platform == CloudPlatform::Pan115 && s.mode == BrowseMode::Personal,
            "请先打开115个人网盘",
        )
    }

    fn file_from_json(j: &Json, parent: &str) -> AppResult<CloudFile> {
        let folder = j.str("fid").is_empty() && j.str("file_id").is_empty();
        let id = if folder {
            j.str("cid").if_empty(j.str("category_id"))
        } else {
            j.str("fid").if_empty(j.str("file_id"))
        };
        Self::check_id(&id)?;
        let name = j
            .str("n")
            .if_empty(j.str("file_name"))
            .if_empty(j.str("category_name"));
        require(!name.is_empty(), "115 文件信息不完整")?;
        let (hash_type, hash_value) = cloud_checksum("sha1", &j.str("sha").if_empty(j.str("sha1")));
        let mut file = CloudFile::new(id, name)
            .size(j.integer_or("s", j.integer("file_size")))
            .directory(folder)
            .parent(parent)
            .token(j.str("pc").if_empty(j.str("pick_code")))
            .modified(j.str("t").if_empty(j.str("user_ptime")));
        file.hash_type = hash_type;
        file.hash_value = hash_value;
        Ok(file)
    }

    fn ids_body(files: &[CloudFile]) -> AppResult<Json> {
        require(!files.is_empty(), "请先选择文件")?;
        let mut body = Json::new();
        for (i, file) in files.iter().enumerate() {
            Self::check_id(&file.id)?;
            body.insert(format!("fid[{i}]"), json!(file.id));
        }
        Ok(body)
    }

    fn upload_policy(&self, response: &HttpResult) -> AppResult<Json> {
        if !response.successful() {
            return self.checked(response);
        }
        let data = response.json()?;
        let has_state = data.contains_key("state");
        let errno = data.integer("errno");
        let code = data.integer("code");
        let keys_ok = ["object", "accessid", "host", "policy", "signature", "callback"]
            .iter()
            .all(|key| {
                data.get(*key)
                    .and_then(|v| v.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false)
            });
        if has_state || errno != 0 || code != 0 || !keys_ok {
            return self.checked(response);
        }
        Ok(data)
    }

    async fn confirm_upload(
        &self,
        s: &BrowseSession,
        parent: &str,
        credential: &Credential,
        source: &UploadFile,
        id: &str,
        progress: &Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        report_progress(progress, UploadPhase::Finishing, source.size, source.size);
        for attempt in 0..8 {
            self.http.checkpoint()?;
            let files = match self.list(s, parent, Some(credential)).await {
                Ok(files) => files,
                Err(error) => {
                    if !error.retryable || attempt == 7 {
                        return Err(error);
                    }
                    tokio::time::sleep(Duration::from_millis(750)).await;
                    continue;
                }
            };
            let matches: Vec<&CloudFile> = files
                .iter()
                .filter(|f| {
                    !f.is_directory
                        && if !id.is_empty() {
                            f.id == id
                        } else {
                            f.name == source.name
                        }
                })
                .collect();
            require(
                matches.len() <= 1,
                "上传目录中出现同名文件，请刷新后确认",
            )?;
            if let Some(found) = matches.first() {
                require(
                    found.size == source.size,
                    "上传后的文件大小不一致，请重新检查",
                )?;
                return Ok((*found).clone());
            }
            if attempt < 7 {
                tokio::time::sleep(Duration::from_millis(750)).await;
            }
        }
        Err(AppError::new(
            "上传已提交，网盘仍在处理，请稍后刷新文件列表",
        ))
    }
}

#[async_trait]
impl CloudConnector for Pan115Connector {
    fn platform(&self) -> CloudPlatform {
        CloudPlatform::Pan115
    }

    async fn account(&self, credential: &Credential) -> AppResult<CloudAccount> {
        Ok(self.account_pair(credential).await?.1)
    }

    async fn open_share(
        &self,
        link: &ParsedLink,
        credential: Option<&Credential>,
    ) -> AppResult<BrowseSession> {
        require(
            link.platform == Some(CloudPlatform::Pan115)
                && link.share_id.is_some()
                && LinkParser::share_id(CloudPlatform::Pan115, &link.url) == link.share_id,
            "115 分享链接无效",
        )?;
        let share_code = link.share_id.clone().unwrap_or_default();
        let mut metadata = HashMap::new();
        metadata.insert("shareCode".to_string(), share_code);
        metadata.insert(
            "receiveCode".to_string(),
            link.passcode.clone().unwrap_or_default(),
        );
        let s = BrowseSession {
            platform: CloudPlatform::Pan115,
            mode: BrowseMode::Share,
            title: "115 分享".to_string(),
            root_id: "0".to_string(),
            metadata,
            source_link: Some(link.clone()),
        };
        let mut params = self.share_params(&s)?;
        params.insert("cid".to_string(), json!(0));
        params.insert("offset".to_string(), json!(0));
        params.insert("limit".to_string(), json!(1));
        self.call("/share/snap", credential, None, &params).await?;
        Ok(s)
    }

    async fn open_personal(&self, credential: &Credential) -> AppResult<BrowseSession> {
        self.headers(Some(credential))?;
        Ok(BrowseSession::new(
            CloudPlatform::Pan115,
            BrowseMode::Personal,
            CloudPlatform::Pan115.label(),
            "0",
        ))
    }

    async fn list(
        &self,
        session: &BrowseSession,
        parent_id: &str,
        credential: Option<&Credential>,
    ) -> AppResult<Vec<CloudFile>> {
        self.session(session)?;
        Self::check_id(parent_id)?;
        let share = session.mode == BrowseMode::Share;
        let mut files = Vec::new();
        let mut seen = HashSet::new();
        let mut offset: i64 = 0;
        for _page in 0..10_000 {
            let mut params = Json::new();
            if share {
                for (key, value) in self.share_params(session)? {
                    params.insert(key, value);
                }
            }
            params.insert("cid".to_string(), json!(parent_id));
            params.insert("offset".to_string(), json!(offset));
            params.insert("limit".to_string(), json!(500));
            params.insert("asc".to_string(), json!(1));
            params.insert("o".to_string(), json!("file_name"));
            if !share {
                params.insert("aid".to_string(), json!(1));
                params.insert("show_dir".to_string(), json!(1));
                params.insert("count_folders".to_string(), json!(1));
                params.insert("cur".to_string(), json!(1));
                params.insert("custom_order".to_string(), json!(1));
            }
            let response = self
                .call(
                    if share { "/share/snap" } else { "/files" },
                    credential,
                    None,
                    &params,
                )
                .await?;
            let data = if share { response.obj("data") } else { response };
            if !share && data.contains_key("cid") {
                require(
                    data.str("cid") == parent_id,
                    "115 返回了其他目录，请刷新后重试",
                )?;
            }
            let list_key = if share { "list" } else { "data" };
            require(
                data.get(list_key).map(|v| v.is_array()).unwrap_or(false),
                "115 文件列表格式异常，请稍后重试",
            )?;
            let rows = data.list(list_key);
            let total = data.integer_or("count", -1);
            require(
                !rows.is_empty() || total < 0 || offset >= total,
                "115 文件列表不完整，请稍后重试",
            )?;
            if rows.is_empty() {
                return Ok(files);
            }
            for row in &rows {
                let file = Self::file_from_json(row, parent_id)?;
                require(
                    seen.insert(format!("{}:{}", file.is_directory, file.id)),
                    "115 目录内容发生变化，请重新刷新",
                )?;
                files.push(file);
            }
            offset += rows.len() as i64;
            if total >= 0 {
                if offset >= total {
                    return Ok(files);
                }
            } else if rows.len() < 500 {
                return Ok(files);
            }
        }
        Err(AppError::new("115 目录内容过多，请进入子目录查看"))
    }

    async fn download(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        credential: Option<&Credential>,
    ) -> AppResult<DownloadSpec> {
        self.session(session)?;
        Self::check_id(&file.id)?;
        require(!file.is_directory, "请选择文件下载")?;
        let share = session.mode == BrowseMode::Share;
        require(
            share
                || (!file.token.is_empty()
                    && file.token.chars().all(|c| c.is_ascii_alphanumeric())),
            "115 下载标识缺失，请刷新文件列表",
        )?;
        let cipher = (self.cipher_factory)();
        let mut payload = if share {
            self.share_params(session)?
        } else {
            Json::new()
        };
        if share {
            payload.insert("file_id".to_string(), json!(file.id));
        } else {
            payload.insert("pickcode".to_string(), json!(file.token));
        }
        let mut body = Json::new();
        body.insert("data".to_string(), json!(cipher.encode(&payload)?));
        let mut params = Json::new();
        params.insert(
            "t".to_string(),
            json!(chrono::Utc::now().timestamp()),
        );
        let ua = if share {
            Self::share_ua()
        } else {
            DESKTOP_UA.to_string()
        };
        let url = format!(
            "https://proapi.115.com/app/{}/downurl",
            if share { "share" } else { "chrome" }
        );
        let response = self
            .request(&url, credential, Some(&body), &params, Some(&ua))
            .await?;
        let checked = self.checked(&response)?;
        let decoded = cipher.decode(&checked.str("data"))?;
        let info = if share {
            require(
                decoded.str("fid").if_empty(decoded.str("file_id")) == file.id,
                "115 返回了其他文件的下载信息",
            )?;
            decoded
        } else {
            let info = decoded.obj(&file.id);
            require(
                !info.is_empty()
                    && (info.str("pick_code").is_empty() || info.str("pick_code") == file.token),
                "115 返回的下载信息与所选文件不一致",
            )?;
            info
        };
        require(
            info.integer_or("file_size", info.integer_or("fs", -1)) == file.size,
            "115 返回的文件大小不一致，请刷新后重试",
        )?;
        let download_url = checked_cloud_url(
            &info.obj("url").str("url"),
            "115 未返回可用下载地址，请检查官方网页中的下载权限",
        )?;
        let connection_limit = url::Url::parse(&download_url)
            .ok()
            .and_then(|parsed| {
                parsed
                    .query_pairs()
                    .find(|(key, _)| key == "c")
                    .and_then(|(_, value)| value.parse::<i64>().ok())
            })
            .filter(|limit| *limit > 0);
        let mut cookies: Vec<(String, String)> = Vec::new();
        if let Some(values) = response.headers.get("set-cookie") {
            for raw in values {
                let Some((name, value)) = parse_set_cookie(raw) else {
                    continue;
                };
                if name.starts_with("acw_tc") {
                    cookies.push((name, value));
                }
            }
        }
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), ua);
        headers.insert("Referer".to_string(), "https://115.com/".to_string());
        if !cookies.is_empty() {
            headers.insert(
                "Cookie".to_string(),
                cookies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            );
        }
        let mut spec = DownloadSpec::new(download_url, file.name.clone());
        spec.expected_size = file.size;
        spec.checksum_type = file.hash_type.clone();
        spec.checksum_value = file.hash_value.clone();
        spec.max_playback_connections = connection_limit;
        spec.headers = headers;
        Ok(spec)
    }

    async fn create_folder(
        &self,
        session: &BrowseSession,
        parent: &str,
        name: &str,
        credential: &Credential,
    ) -> AppResult<CloudFile> {
        Self::personal(session)?;
        Self::check_id(parent)?;
        cloud_file_name(name)?;
        let mut body = Json::new();
        body.insert("pid".to_string(), json!(parent));
        body.insert("cname".to_string(), json!(name));
        let result = self
            .mutations
            .run(|| async {
                self.call("/files/add", Some(credential), Some(&body), &Json::new())
                    .await
            })
            .await?;
        let id = result
            .str("cid")
            .if_empty(result.obj("data").str("cid"));
        Self::check_id(&id)?;
        Ok(CloudFile::new(id, name)
            .parent(parent)
            .directory(true))
    }

    async fn rename(
        &self,
        session: &BrowseSession,
        file: &CloudFile,
        name: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::personal(session)?;
        Self::check_id(&file.id)?;
        cloud_file_name(name)?;
        let mut body = Json::new();
        body.insert(format!("files_new_name[{}]", file.id), json!(name));
        self.mutations
            .run(|| async {
                self.call(
                    "/files/batch_rename",
                    Some(credential),
                    Some(&body),
                    &Json::new(),
                )
                .await
            })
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
        Self::check_id(target)?;
        // A missing directory can otherwise silently produce orphaned files.
        self.list(session, target, Some(credential)).await?;
        let mut body = Self::ids_body(files)?;
        body.insert("pid".to_string(), json!(target));
        self.mutations
            .run(|| async {
                self.call("/files/move", Some(credential), Some(&body), &Json::new())
                    .await
            })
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
        let body = Self::ids_body(files)?;
        self.mutations
            .run(|| async {
                self.call("/rb/delete", Some(credential), Some(&body), &Json::new())
                    .await
            })
            .await?;
        Ok(())
    }

    async fn upload(
        &self,
        session: &BrowseSession,
        parent: &str,
        source: &UploadFile,
        credential: &Credential,
        on_progress: Option<UploadProgressCallback>,
    ) -> AppResult<CloudFile> {
        Self::personal(session)?;
        Self::check_id(parent)?;
        cloud_file_name(&source.name)?;
        require(
            source.size <= 5 * 1024 * 1024 * 1024,
            "115 网页上传单文件最大 5 GB，更大的文件请使用官方客户端上传",
        )?;
        report_progress(&on_progress, UploadPhase::Preparing, 0, source.size);
        let mut body = Json::new();
        body.insert("filename".to_string(), json!(source.name.clone()));
        body.insert("filesize".to_string(), json!(source.size));
        body.insert("target".to_string(), json!(format!("U_1_{parent}")));
        body.insert("path".to_string(), json!(""));
        let init_response = self
            .request(
                "https://uplb.115.com/3.0/sampleinitupload.php",
                Some(credential),
                Some(&body),
                &Json::new(),
                None,
            )
            .await?;
        let init = self.upload_policy(&init_response)?;
        let host_raw = init.str("host");
        let mut host = url::Url::parse(&host_raw)
            .map_err(|_| AppError::new("115 返回的上传服务器无效"))?;
        let host_ok = matches!(host.scheme(), "http" | "https")
            && host
                .host_str()
                .map(|h| h.ends_with(".aliyuncs.com"))
                .unwrap_or(false)
            && host.username().is_empty()
            && host.password().is_none();
        require(host_ok, "115 返回的上传服务器无效")?;
        host.set_scheme("https")
            .map_err(|_| AppError::new("115 返回的上传服务器无效"))?;
        for key in ["object", "policy", "accessid", "callback", "signature"] {
            require(
                !init.str(key).is_empty(),
                "115 上传凭据不完整",
            )?;
        }
        let mut fields = HashMap::new();
        fields.insert("name".to_string(), source.name.clone());
        fields.insert("key".to_string(), init.str("object"));
        fields.insert("policy".to_string(), init.str("policy"));
        fields.insert("OSSAccessKeyId".to_string(), init.str("accessid"));
        fields.insert("success_action_status".to_string(), "200".to_string());
        fields.insert("callback".to_string(), init.str("callback"));
        fields.insert("signature".to_string(), init.str("signature"));

        let size = source.size;
        let progress_for_http = on_progress.clone();
        let on_http_progress: wenxi_http::UploadProgress = Arc::new(move |sent, total| {
            if let Some(cb) = &progress_for_http {
                let bytes = if total > 0 {
                    (size.saturating_mul(sent) / total).clamp(0, size)
                } else {
                    0
                };
                cb(UploadProgress::new(UploadPhase::Uploading, bytes, size));
            }
        });
        let upload = HttpUpload {
            open: upload_stream(source.clone(), 0, source.size, 256 * 1024),
            length: source.size,
            fields: Some(fields),
            file_name: source.name.clone(),
            field_name: "file".to_string(),
            on_progress: Some(on_http_progress),
            binary_response: false,
        };
        let headers = http_headers(&[("User-Agent", DESKTOP_UA)]);
        let response = self
            .http
            .request(
                "POST",
                host.as_str(),
                Some(RequestBody::Upload(upload)),
                &headers,
                false,
                None,
            )
            .await?;
        let result = self.checked(&response)?;
        let id = result
            .obj("data")
            .str("file_id")
            .if_empty(result.str("file_id"));
        self.confirm_upload(session, parent, credential, source, &id, &on_progress)
            .await
    }

    async fn save_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        target: &str,
        credential: &Credential,
    ) -> AppResult<()> {
        Self::check_id(target)?;
        let ids = Self::ids_body(files)?;
        let mut body = self.share_params(session)?;
        let file_ids = files
            .iter()
            .map(|f| f.id.as_str())
            .collect::<Vec<_>>()
            .join(",");
        body.insert("file_id".to_string(), json!(file_ids));
        body.insert("cid".to_string(), json!(target));
        // `ids_body` only validates identifiers; keep the original field names.
        let _ = ids;
        self.mutations
            .run(|| async {
                self.call(
                    "/share/receive",
                    Some(credential),
                    Some(&body),
                    &Json::new(),
                )
                .await
            })
            .await?;
        Ok(())
    }

    async fn create_share(
        &self,
        session: &BrowseSession,
        files: &[CloudFile],
        options: &ShareOptions,
        credential: &Credential,
    ) -> AppResult<ShareCreation> {
        Self::personal(session)?;
        Self::ids_body(files)?;
        let passcode = options
            .passcode
            .clone()
            .unwrap_or_default()
            .trim()
            .to_string();
        require(
            passcode.is_empty()
                || (passcode.len() == 4 && passcode.chars().all(|c| c.is_ascii_alphanumeric())),
            "115 提取码需为 4 位字母或数字",
        )?;
        if let Some(days) = options.expiry_days {
            require(days >= 0, "分享有效期无效")?;
        }
        let days = options.expiry_days;
        let title = options.title.clone();
        self.mutations
            .run(|| async {
                let file_ids = files
                    .iter()
                    .map(|f| f.id.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                let mut send_body = Json::new();
                send_body.insert("file_ids".to_string(), json!(file_ids));
                send_body.insert("ignore_warn".to_string(), json!(1));
                send_body.insert("is_asc".to_string(), json!(1));
                send_body.insert("order".to_string(), json!("file_name"));
                let data = self
                    .call(
                        "/share/send",
                        Some(credential),
                        Some(&send_body),
                        &Json::new(),
                    )
                    .await?
                    .obj("data");
                let code = data.str("share_code");
                require(
                    !code.is_empty() && code.chars().all(|c| c.is_ascii_alphanumeric()),
                    "115 未返回分享标识",
                )?;
                let mut update_body = Json::new();
                update_body.insert("share_code".to_string(), json!(code));
                update_body.insert(
                    "share_duration".to_string(),
                    json!(match days {
                        None | Some(0) => -1,
                        Some(value) => value,
                    }),
                );
                if !passcode.is_empty() {
                    update_body.insert("receive_code".to_string(), json!(passcode.clone()));
                }
                self.call(
                    "/share/updateshare",
                    Some(credential),
                    Some(&update_body),
                    &Json::new(),
                )
                .await?;
                Ok(ShareCreation::new(
                    format!("https://115cdn.com/s/{code}"),
                    passcode.clone().if_empty(data.str("receive_code")),
                    title,
                ))
            })
            .await
    }
}

fn parse_set_cookie(raw: &str) -> Option<(String, String)> {
    let first = raw.split(';').next()?;
    let (name, value) = first.split_once('=')?;
    let name = name.trim();
    let value = value.trim();
    if name.is_empty() {
        return None;
    }
    if name.chars().any(|c| c == '\r' || c == '\n')
        || value.chars().any(|c| c == '\r' || c == '\n')
    {
        return None;
    }
    Some((name.to_string(), value.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wenxi_core::json::as_json;

    #[test]
    fn set_cookie_parser_only_keeps_simple_pairs() {
        assert_eq!(
            parse_set_cookie("acw_tc=abc; Path=/; HttpOnly"),
            Some(("acw_tc".to_string(), "abc".to_string()))
        );
        assert_eq!(parse_set_cookie("=value"), None);
        assert_eq!(parse_set_cookie("acw_tc=a\r\nb"), None);
    }

    #[test]
    fn file_json_parses_folder_and_file_shapes() {
        let folder = as_json(&json!({"cid": "123", "n": "目录"}));
        let parsed = Pan115Connector::file_from_json(&folder, "0").unwrap();
        assert!(parsed.is_directory);
        assert_eq!(parsed.id, "123");
        assert_eq!(parsed.name, "目录");

        let file = as_json(&json!({
            "fid": "456",
            "file_name": "a.bin",
            "file_size": 42,
            "pick_code": "pc123",
            "sha1": "0123456789abcdef0123456789abcdef01234567",
            "user_ptime": "1700000000"
        }));
        let parsed = Pan115Connector::file_from_json(&file, "123").unwrap();
        assert!(!parsed.is_directory);
        assert_eq!(parsed.size, 42);
        assert_eq!(parsed.token, "pc123");
        assert_eq!(parsed.hash_type.as_deref(), Some("sha1"));
    }

    #[test]
    fn invalid_identifiers_are_rejected() {
        assert_eq!(
            Pan115Connector::check_id("abc").unwrap_err().message,
            "115 文件或目录标识无效"
        );
        assert!(Pan115Connector::check_id("12345").is_ok());
    }
}
